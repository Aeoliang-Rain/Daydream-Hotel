import { createPrivateKey, sign, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

function requireValid(ok) {
  if (!ok) throw Error("Invalid signing input");
}
const hex = /^[a-f0-9]{64}$/;
const id = /^[1-9][0-9]*$/;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const artifactPath = /^(?:[\w-][\w.-]*\/)*[\w-][\w.-]*$/;
const versionRe = /^[0-9][0-9A-Za-z.-]{0,63}$/;
const slugRe = /^[a-z0-9][a-z0-9-]{0,63}$/;
const sourceIdRe = /^(?:[a-z0-9][a-z0-9_.-]{0,63}|src:[a-f0-9]{64})$/;
const isoUtc = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const MAX_TIER1_TTL_MS = 8 * 86400 * 1000;
const MAX_CLOCK_SKEW_MS = 86400 * 1000;

const PROTECTED_TAG_PROOF_KEYS = [
  "artifact_sha256_map",
  "base_image_digest",
  "event",
  "full_ref",
  "immutable_actor_id",
  "immutable_repo_id",
  "instance_id",
  "resolved_commit_sha",
  "run_attempt",
  "run_id",
  "total_bytes",
  "trusted_workflow_digest",
];
const IMPORT_PROOF_KEYS = [
  "artifact_sha256_map",
  "envelope_sha256",
  "event",
  "import_id",
  "instance_id",
  "local_app_uuid",
  "source_id",
  "total_bytes",
  "upstream_id",
  "version",
];
const TIER1_KEYS = [
  "catalogSequence",
  "expiresAt",
  "instanceId",
  "issuedAt",
  "items",
  "kid",
  "revokedKids",
];

function jcs(v) {
  if (typeof v === "number") requireValid(Number.isSafeInteger(v) && !Object.is(v, -0));
  if (typeof v === "string") requireValid(!/[\ud800-\udfff]/u.test(v));
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  return `{${Object.keys(v)
    .sort()
    .map((k) => `${jcs(k)}:${jcs(v[k])}`)
    .join(",")}}`;
}

function hasExactKeys(obj, expectedKeys) {
  if (obj === null || typeof obj !== "object" || Array.isArray(obj)) return false;
  const keys = Object.keys(obj);
  return keys.length === expectedKeys.length && expectedKeys.every((k) => Object.hasOwn(obj, k));
}

export function validateArtifactMap(map) {
  requireValid(
    map !== null &&
      typeof map === "object" &&
      !Array.isArray(map) &&
      Object.getPrototypeOf(map) === Object.prototype,
  );
  const entries = Object.entries(map);
  requireValid(entries.length > 0 && entries.length <= 256);
  for (const [path, digest] of entries) {
    requireValid(
      typeof path === "string" &&
        path.length > 0 &&
        path.length <= 256 &&
        !path.split("/").some((segment) => segment === "." || segment === "..") &&
        artifactPath.test(path) &&
        typeof digest === "string" &&
        hex.test(digest),
    );
  }
}

function validateProof(p, pins) {
  requireValid(hasExactKeys(p, PROTECTED_TAG_PROOF_KEYS));
  requireValid(typeof p.instance_id === "string" && p.instance_id.length > 0);
  for (const key of ["immutable_repo_id", "immutable_actor_id", "run_id"])
    requireValid(typeof p[key] === "string" && id.test(p[key]));
  requireValid(
    p.event === "protected_tag" &&
      typeof p.full_ref === "string" &&
      /^refs\/tags\/v[0-9][0-9A-Za-z.-]*$/.test(p.full_ref),
  );
  requireValid(
    typeof p.resolved_commit_sha === "string" &&
      /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(p.resolved_commit_sha) &&
      typeof p.trusted_workflow_digest === "string" &&
      hex.test(p.trusted_workflow_digest) &&
      typeof p.base_image_digest === "string" &&
      /^sha256:[a-f0-9]{64}$/.test(p.base_image_digest),
  );
  if (pins.trustedWorkflowDigest !== undefined)
    requireValid(p.trusted_workflow_digest === pins.trustedWorkflowDigest);
  if (pins.builderImageDigest !== undefined)
    requireValid(p.base_image_digest === pins.builderImageDigest);
  requireValid(
    Number.isSafeInteger(p.run_attempt) &&
      p.run_attempt > 0 &&
      Number.isSafeInteger(p.total_bytes) &&
      p.total_bytes > 0 &&
      p.total_bytes <= 8388608,
  );
  validateArtifactMap(p.artifact_sha256_map);
}

function validateImportProof(p) {
  requireValid(hasExactKeys(p, IMPORT_PROOF_KEYS));
  requireValid(
    p.event === "catalog_import" &&
      typeof p.instance_id === "string" &&
      p.instance_id.length > 0 &&
      typeof p.envelope_sha256 === "string" &&
      hex.test(p.envelope_sha256) &&
      typeof p.source_id === "string" &&
      p.source_id !== "self" &&
      sourceIdRe.test(p.source_id) &&
      typeof p.upstream_id === "string" &&
      p.upstream_id.length > 0 &&
      p.upstream_id.length <= 128 &&
      typeof p.import_id === "string" &&
      uuid.test(p.import_id) &&
      typeof p.local_app_uuid === "string" &&
      uuid.test(p.local_app_uuid) &&
      typeof p.version === "string" &&
      versionRe.test(p.version) &&
      Number.isSafeInteger(p.total_bytes) &&
      p.total_bytes > 0 &&
      p.total_bytes <= 8388608,
  );
  validateArtifactMap(p.artifact_sha256_map);
}

export function signer({
  key,
  token,
  kid,
  instanceId,
  trustedWorkflowDigest = process.env.TRUSTED_WORKFLOW_DIGEST,
  builderImageDigest = process.env.BUILDER_IMAGE_DIGEST,
  strict = false,
  monotonicSequence,
}) {
  const secret = Buffer.from(`Bearer ${token}`);
  requireValid(
    typeof token === "string" &&
      token.length >= 32 &&
      key.asymmetricKeyType === "ed25519" &&
      typeof kid === "string" &&
      kid.length > 0 &&
      typeof instanceId === "string" &&
      instanceId.length > 0,
  );
  const workflowPin = trustedWorkflowDigest || undefined;
  const builderPin = builderImageDigest || undefined;
  if (strict) {
    requireValid(workflowPin !== undefined && builderPin !== undefined);
  }
  if (workflowPin !== undefined)
    requireValid(typeof workflowPin === "string" && hex.test(workflowPin));
  if (builderPin !== undefined)
    requireValid(typeof builderPin === "string" && /^sha256:[a-f0-9]{64}$/.test(builderPin));
  const pins = { trustedWorkflowDigest: workflowPin, builderImageDigest: builderPin };
  const enforceMonotonic =
    monotonicSequence ?? Boolean(strict || workflowPin !== undefined || builderPin !== undefined);
  let lastCatalogSequence = 0;

  const server = createServer(async (req, res) => {
    const auth = Buffer.from(req.headers.authorization ?? "");
    if (auth.length !== secret.length || !timingSafeEqual(auth, secret))
      return res.writeHead(401).end();
    const first = req.url === "/sign/tier1";
    if (req.method !== "POST" || (!first && req.url !== "/sign/tier2"))
      return res.writeHead(404).end();
    const timeout = setTimeout(() => req.destroy(), 5000);
    try {
      const chunks = [];
      let n = 0;
      for await (const chunk of req) {
        n += chunk.length;
        if (n > 524288) return res.writeHead(413).end();
        chunks.push(chunk);
      }
      const raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
        Buffer.concat(chunks, n),
      );
      const [a, b, ...extra] = raw.split("\n");
      requireValid(
        !extra.length &&
          Buffer.byteLength(a) <= 65536 &&
          Buffer.byteLength(b) <= (first ? 262144 : 65536),
      );
      const proof = JSON.parse(a);
      const payload = JSON.parse(b);
      requireValid(
        proof !== null &&
          typeof proof === "object" &&
          !Array.isArray(proof) &&
          payload !== null &&
          typeof payload === "object" &&
          !Array.isArray(payload) &&
          jcs(proof) === a &&
          jcs(payload) === b &&
          payload.kid === kid &&
          payload.instanceId === instanceId &&
          proof.instance_id === instanceId,
      );
      const imported = proof.event === "catalog_import";
      if (imported) validateImportProof(proof);
      else validateProof(proof, pins);
      if (first) {
        requireValid(
          hasExactKeys(payload, TIER1_KEYS) &&
            Number.isSafeInteger(payload.catalogSequence) &&
            payload.catalogSequence > 0 &&
            (!enforceMonotonic || payload.catalogSequence > lastCatalogSequence),
        );
        requireValid(
          typeof payload.issuedAt === "string" &&
            isoUtc.test(payload.issuedAt) &&
            typeof payload.expiresAt === "string" &&
            isoUtc.test(payload.expiresAt),
        );
        const now = Date.now();
        const issuedMs = Date.parse(payload.issuedAt);
        const expiresMs = Date.parse(payload.expiresAt);
        requireValid(
          Number.isFinite(issuedMs) &&
            Number.isFinite(expiresMs) &&
            Math.abs(issuedMs - now) <= MAX_CLOCK_SKEW_MS &&
            expiresMs > issuedMs &&
            expiresMs > now &&
            expiresMs - issuedMs <= MAX_TIER1_TTL_MS,
        );
        requireValid(Array.isArray(payload.revokedKids) && payload.revokedKids.length <= 64);
        const seenRevoked = new Set();
        for (const revokedKid of payload.revokedKids) {
          requireValid(
            typeof revokedKid === "string" &&
              revokedKid.length > 0 &&
              revokedKid.length <= 512 &&
              revokedKid !== kid &&
              !seenRevoked.has(revokedKid),
          );
          seenRevoked.add(revokedKid);
        }
        requireValid(
          Array.isArray(payload.items) && payload.items.length > 0 && payload.items.length <= 64,
        );
        const seenUuids = new Set();
        const seenSlugs = new Set();
        const seenUpstream = new Set();
        for (const item of payload.items) {
          requireValid(
            item !== null &&
              typeof item === "object" &&
              !Array.isArray(item) &&
              typeof item.sourceId === "string" &&
              (item.sourceId === "self" || sourceIdRe.test(item.sourceId)) &&
              typeof item.localAppUuid === "string" &&
              uuid.test(item.localAppUuid) &&
              typeof item.immutableUpstreamAppId === "string" &&
              item.immutableUpstreamAppId.length > 0 &&
              item.immutableUpstreamAppId.length <= 128 &&
              typeof item.slug === "string" &&
              slugRe.test(item.slug) &&
              typeof item.version === "string" &&
              versionRe.test(item.version) &&
              Buffer.byteLength(jcs(item)) <= 2800 &&
              typeof item.packageManifestDigest === "string" &&
              hex.test(item.packageManifestDigest) &&
              Number.isSafeInteger(item.packageManifestSize) &&
              item.packageManifestSize > 0 &&
              item.packageManifestSize <= 65536,
          );
          const upstreamKey = `${item.sourceId}\0${item.immutableUpstreamAppId}`;
          requireValid(
            !seenUuids.has(item.localAppUuid) &&
              !seenSlugs.has(item.slug) &&
              !seenUpstream.has(upstreamKey),
          );
          seenUuids.add(item.localAppUuid);
          seenSlugs.add(item.slug);
          seenUpstream.add(upstreamKey);
        }
        requireValid(
          payload.items.some((i) =>
            imported
              ? i.sourceId === proof.source_id &&
                i.localAppUuid === proof.local_app_uuid &&
                i.immutableUpstreamAppId === proof.upstream_id &&
                i.version === proof.version
              : i.sourceId === "self" &&
                i.immutableUpstreamAppId === proof.immutable_repo_id &&
                i.version === proof.full_ref.slice(11),
          ),
        );
      } else {
        const requiredKeys = [
          "sourceId",
          "localAppUuid",
          "version",
          "platforms",
          "formFactors",
          "capabilities",
          "wasiVersion",
          "instanceId",
          "kid",
          "description",
          "assets",
          "sdkRange",
          "permissions",
        ];
        const allowedKeys = new Set([...requiredKeys, "sourceCommitSha"]);
        requireValid(
          Object.keys(payload).every((key) => allowedKeys.has(key)) &&
            requiredKeys.every((key) => Object.hasOwn(payload, key)) &&
            (imported
              ? payload.localAppUuid === proof.local_app_uuid &&
                payload.sourceId === proof.source_id &&
                payload.version === proof.version
              : payload.sourceId === "self" &&
                payload.version === proof.full_ref.slice(11) &&
                typeof payload.sourceCommitSha === "string" &&
                payload.sourceCommitSha === proof.resolved_commit_sha) &&
            Array.isArray(payload.assets) &&
            payload.assets.length === Object.keys(proof.artifact_sha256_map).length,
        );
        if (Object.hasOwn(payload, "sourceCommitSha"))
          requireValid(
            typeof payload.sourceCommitSha === "string" &&
              /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(payload.sourceCommitSha),
          );
        let size = 0;
        const paths = new Set();
        for (const asset of payload.assets) {
          requireValid(
            asset !== null &&
              typeof asset === "object" &&
              !Array.isArray(asset) &&
              typeof asset.path === "string" &&
              !paths.has(asset.path),
          );
          paths.add(asset.path);
          requireValid(
            Object.hasOwn(proof.artifact_sha256_map, asset.path) &&
              proof.artifact_sha256_map[asset.path] === asset.sha256 &&
              Number.isSafeInteger(asset.size) &&
              asset.size > 0,
          );
          size += asset.size;
        }
        requireValid(size === proof.total_bytes);
      }
      const domain = first ? "daydream-catalog-v2\0" : "daydream-pkg-manifest-v2\0";
      const signatureBase64 = sign(null, Buffer.from(domain + b), key).toString("base64");
      const wire = Buffer.from(JSON.stringify({ payload, signatureBase64 }));
      requireValid(wire.length <= (first ? 262144 : 65536));
      if (first && enforceMonotonic) lastCatalogSequence = payload.catalogSequence;
      res
        .writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" })
        .end(wire);
    } catch {
      res.writeHead(400).end();
    } finally {
      clearTimeout(timeout);
    }
  });
  server.requestTimeout = 5000;
  return server;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  signer({
    key: createPrivateKey(readFileSync("/run/secrets/signing_key")),
    token: readFileSync("/run/secrets/signing_token", "utf8").trim(),
    kid: process.env.SIGNING_KID,
    instanceId: process.env.INSTANCE_ID,
    trustedWorkflowDigest: process.env.TRUSTED_WORKFLOW_DIGEST,
    builderImageDigest: process.env.BUILDER_IMAGE_DIGEST,
    strict: true,
  }).listen(9092);
}
