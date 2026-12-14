import { createPrivateKey, sign, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

function requireValid(ok) {
  if (!ok) throw Error("Invalid signing input");
}
const hex = /^[a-f0-9]{64}$/;
const id = /^[1-9][0-9]*$/;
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
function validateProof(p) {
  requireValid(
    Object.keys(p).length === 12 && typeof p.instance_id === "string" && p.instance_id.length > 0,
  );
  for (const key of ["immutable_repo_id", "immutable_actor_id", "run_id"])
    requireValid(typeof p[key] === "string" && id.test(p[key]));
  requireValid(
    p.event === "protected_tag" && /^refs\/tags\/v[0-9][0-9A-Za-z.-]*$/.test(p.full_ref),
  );
  requireValid(
    /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(p.resolved_commit_sha) &&
      hex.test(p.trusted_workflow_digest) &&
      /^sha256:[a-f0-9]{64}$/.test(p.base_image_digest),
  );
  requireValid(
    Number.isSafeInteger(p.run_attempt) &&
      p.run_attempt > 0 &&
      Number.isSafeInteger(p.total_bytes) &&
      p.total_bytes > 0 &&
      p.total_bytes <= 8388608,
  );
  requireValid(
    Object.getPrototypeOf(p.artifact_sha256_map) === Object.prototype &&
      Object.keys(p.artifact_sha256_map).length > 0,
  );
  for (const [path, digest] of Object.entries(p.artifact_sha256_map))
    requireValid(/^(?:[\w-][\w.-]*\/)*[\w-][\w.-]*$/.test(path) && hex.test(digest));
}
export function signer({ key, token, kid, instanceId }) {
  const secret = Buffer.from(`Bearer ${token}`);
  requireValid(token.length >= 32 && key.asymmetricKeyType === "ed25519" && kid && instanceId);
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
        jcs(proof) === a &&
          jcs(payload) === b &&
          payload.kid === kid &&
          payload.instanceId === instanceId &&
          proof.instance_id === instanceId,
      );
      const imported = proof.event === "catalog_import";
      if (imported) {
        requireValid(
          Object.keys(proof).length === 10 &&
            hex.test(proof.envelope_sha256) &&
            proof.source_id &&
            proof.source_id !== "self" &&
            proof.upstream_id &&
            proof.import_id &&
            proof.local_app_uuid &&
            proof.version &&
            Number.isSafeInteger(proof.total_bytes) &&
            proof.total_bytes > 0 &&
            proof.total_bytes <= 8388608,
        );
      } else validateProof(proof);
      if (first) {
        requireValid(
          Object.keys(payload).length === 7 &&
            Number.isSafeInteger(payload.catalogSequence) &&
            payload.catalogSequence > 0 &&
            payload.items.length <= 64 &&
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
        for (const item of payload.items)
          requireValid(
            Buffer.byteLength(jcs(item)) <= 2800 &&
              hex.test(item.packageManifestDigest) &&
              item.packageManifestSize > 0 &&
              item.packageManifestSize <= 65536,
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
          requireValid(!paths.has(asset.path));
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
  }).listen(9092);
}
