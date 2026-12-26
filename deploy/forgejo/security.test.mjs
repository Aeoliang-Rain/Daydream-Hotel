import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { canonicalJcs } from "../../packages/contracts/dist/index.js";
import {
  fetchActionsOidcToken,
  freeze,
  freezeIsolated,
  runVerifyWorker,
  submit,
  validateActionsTokenUrl,
  verifyWorkerEnv,
} from "./build.mjs";
import { admit, verifyWorkflowPayload } from "./dispatch.mjs";
import { processJobDir } from "./executor.mjs";
import { signer, validateArtifactMap } from "./sign.mjs";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const WORKFLOW_DIGEST = "f64f0e4926383c9777a4b65251ac03401ba03ba74a7c4fdb20531360bc3be52d";
const BUILDER_DIGEST = `sha256:${"b".repeat(64)}`;
const INSTANCE_ID = "10000000-0000-4000-8000-000000000001";
const LOCAL_APP_UUID = "20000000-0000-4000-8000-000000000002";
const KID = "primary";
const TOKEN = "s".repeat(40);
const sha256Hex = (data) => createHash("sha256").update(data).digest("hex");

async function startSigner(extra = {}) {
  const { privateKey } = generateKeyPairSync("ed25519");
  const server = signer({
    key: privateKey,
    token: TOKEN,
    kid: KID,
    instanceId: INSTANCE_ID,
    trustedWorkflowDigest: WORKFLOW_DIGEST,
    builderImageDigest: BUILDER_DIGEST,
    ...extra,
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (path, proof, payload) =>
    fetch(`${base}${path}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${TOKEN}` },
      body: `${canonicalJcs(proof)}\n${canonicalJcs(payload)}`,
    });
  return {
    base,
    post,
    close: () =>
      new Promise((r) => {
        server.close(() => r());
        server.closeAllConnections?.();
      }),
  };
}

function baseFixtures() {
  const entryDigest = sha256Hex("export default ()=>null");
  const proof = {
    instance_id: INSTANCE_ID,
    immutable_repo_id: "1",
    immutable_actor_id: "1",
    event: "protected_tag",
    full_ref: "refs/tags/v1.0.0",
    resolved_commit_sha: "a".repeat(40),
    trusted_workflow_digest: WORKFLOW_DIGEST,
    base_image_digest: BUILDER_DIGEST,
    run_id: "1",
    run_attempt: 1,
    artifact_sha256_map: { "entry.js": entryDigest },
    total_bytes: 23,
  };
  const importProof = {
    event: "catalog_import",
    instance_id: INSTANCE_ID,
    source_id: "remote-source",
    upstream_id: "9001",
    envelope_sha256: "d".repeat(64),
    import_id: randomUUID(),
    local_app_uuid: LOCAL_APP_UUID,
    version: "1.0.0",
    artifact_sha256_map: { "entry.js": entryDigest },
    total_bytes: 23,
  };
  const common = {
    sourceId: "self",
    localAppUuid: LOCAL_APP_UUID,
    version: "1.0.0",
    platforms: ["web"],
    formFactors: ["desktop"],
    capabilities: { required: [], optional: [] },
    wasiVersion: "none",
    sdkRange: ">=3.0.0 <4.0.0",
  };
  const manifest = {
    ...common,
    instanceId: INSTANCE_ID,
    kid: KID,
    description: "",
    permissions: {},
    sourceCommitSha: proof.resolved_commit_sha,
    assets: [{ kind: "js", path: "entry.js", size: 23, sha256: entryDigest }],
  };
  const item = {
    ...common,
    name: "Demo",
    immutableUpstreamAppId: "1",
    slug: "demo",
    summary: "",
    iconPaths: [],
    displayMode: "standard",
    accentPreset: "amber",
    category: "tools",
    packageManifestDigest: "e".repeat(64),
    packageManifestSize: 123,
  };
  const now = Date.now();
  const catalog = {
    instanceId: INSTANCE_ID,
    kid: KID,
    catalogSequence: 1,
    revokedKids: [],
    issuedAt: new Date(now - 1000).toISOString(),
    expiresAt: new Date(now + 3600000).toISOString(),
    items: [item],
  };
  return { proof, importProof, manifest, item, catalog, entryDigest };
}

test("SEC-13: sign.mjs validates catalog_import artifact map, pins digests, bounds Tier-1 TTL, checks item uniqueness and monotonic sequence", async () => {
  assert.throws(() => validateArtifactMap({ "../evil.js": "a".repeat(64) }));
  assert.throws(() => validateArtifactMap({ "entry.js": "not-a-hash" }));

  // strict mode refuses startup without pinned digests
  const { privateKey } = generateKeyPairSync("ed25519");
  assert.throws(() =>
    signer({
      key: privateKey,
      token: TOKEN,
      kid: KID,
      instanceId: INSTANCE_ID,
      trustedWorkflowDigest: undefined,
      builderImageDigest: undefined,
      strict: true,
    }),
  );

  const s = await startSigner();
  try {
    const { proof, importProof, manifest, item, catalog } = baseFixtures();

    // catalog_import with traversal path and invalid hash -> 400
    const badImport = await s.post(
      "/sign/tier2",
      { ...importProof, artifact_sha256_map: { "../evil.js": "bad" } },
      {
        ...manifest,
        sourceId: importProof.source_id,
        localAppUuid: importProof.local_app_uuid,
        assets: [{ kind: "js", path: "../evil.js", size: 23, sha256: "bad" }],
      },
    );
    assert.equal(badImport.status, 400);

    // catalog_import with non-string version -> 400
    const badImportType = await s.post(
      "/sign/tier2",
      { ...importProof, version: 123 },
      { ...manifest, sourceId: importProof.source_id, version: 123 },
    );
    assert.equal(badImportType.status, 400);

    // protected_tag with unpinned workflow digest -> 400
    const badWorkflow = await s.post(
      "/sign/tier2",
      { ...proof, trusted_workflow_digest: "c".repeat(64) },
      manifest,
    );
    assert.equal(badWorkflow.status, 400);

    // protected_tag with unpinned builder image digest -> 400
    const badBuilder = await s.post(
      "/sign/tier2",
      { ...proof, base_image_digest: `sha256:${"d".repeat(64)}` },
      manifest,
    );
    assert.equal(badBuilder.status, 400);

    // Valid protected_tag tier2 -> 200
    const goodTier2 = await s.post("/sign/tier2", proof, manifest);
    assert.equal(goodTier2.status, 200);

    // Tier-1 with unbounded expiresAt (9999) -> 400
    const badExpiry = await s.post("/sign/tier1", proof, {
      ...catalog,
      expiresAt: "9999-12-31T23:59:59.000Z",
    });
    assert.equal(badExpiry.status, 400);

    // Tier-1 with revoked signing kid -> 400
    const badRevoked = await s.post("/sign/tier1", proof, { ...catalog, revokedKids: [KID] });
    assert.equal(badRevoked.status, 400);

    // Tier-1 with duplicate item slug -> 400
    const dupSlug = await s.post("/sign/tier1", proof, {
      ...catalog,
      items: [item, { ...item, localAppUuid: randomUUID(), immutableUpstreamAppId: "2" }],
    });
    assert.equal(dupSlug.status, 400);

    // Valid Tier-1 seq 1 -> 200, then replay seq 1 -> 400 (monotonic), seq 2 -> 200
    assert.equal(
      (await s.post("/sign/tier1", proof, { ...catalog, catalogSequence: 1 })).status,
      200,
    );
    assert.equal(
      (await s.post("/sign/tier1", proof, { ...catalog, catalogSequence: 1 })).status,
      400,
    );
    assert.equal(
      (await s.post("/sign/tier1", proof, { ...catalog, catalogSequence: 2 })).status,
      200,
    );
  } finally {
    await s.close();
  }
});

test("SEC-14: freeze rejects WASM components, verify worker strips secrets & enforces timeout, OIDC fetch caps at 16 KiB & rejects content-encoding", async () => {
  // 1. freeze() & freezeIsolated() must reject WASM components (core WASM only)
  const { parse } = await import("@bytecodealliance/jco");
  const componentBytes = Buffer.from(
    await parse(`(component
      (core module $m (memory (export "memory") 1 4) (func (export "f") (result i32) i32.const 1))
      (core instance $i (instantiate $m))
      (func $f (result s32) (canon lift (core func $i "f")))
      (export "f" (func $f)))`),
  );
  const { manifest, item } = baseFixtures();
  const payload = Buffer.from(
    JSON.stringify({
      manifest: {
        ...manifest,
        wasiVersion: "0.2",
        capabilities: { required: ["wasi.compute"], optional: [] },
      },
      item: {
        ...item,
        wasiVersion: "0.2",
        capabilities: { required: ["wasi.compute"], optional: [] },
      },
      files: [
        {
          path: "entry.js",
          kind: "js",
          base64: Buffer.from("export default ()=>null").toString("base64"),
        },
        { path: "wasi/mod.wasm", kind: "wasm", base64: componentBytes.toString("base64") },
      ],
    }),
  );
  await assert.rejects(() => freeze(payload), /Core WASM required/);
  await assert.rejects(() => freezeIsolated(payload), /Core WASM required/);

  // 2. verifyWorkerEnv strips secrets & child process terminates on timeout
  const polluted = {
    ...process.env,
    INGEST_SERVICE_TOKEN: "secret-ingest-token-12345678901234567890",
    SOURCE_TOKEN: "secret-source-token",
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: "secret-oidc-request-token",
  };
  const clean = verifyWorkerEnv(polluted);
  assert.equal(clean.INGEST_SERVICE_TOKEN, undefined);
  assert.equal(clean.SOURCE_TOKEN, undefined);
  assert.equal(clean.ACTIONS_ID_TOKEN_REQUEST_TOKEN, undefined);

  const tmp = mkdtempSync(join(tmpdir(), "sec14-worker-"));
  try {
    const probeScript = join(tmp, "probe.mjs");
    writeFileSync(
      probeScript,
      "process.stdout.write(JSON.stringify({ ok: true, keys: Object.keys(process.env) }));\n",
    );
    const probeRes = await runVerifyWorker("probe", {}, { workerPath: probeScript, env: polluted });
    assert(!probeRes.keys.includes("INGEST_SERVICE_TOKEN"));
    assert(!probeRes.keys.includes("SOURCE_TOKEN"));
    assert(!probeRes.keys.includes("ACTIONS_ID_TOKEN_REQUEST_TOKEN"));

    const hangScript = join(tmp, "hang.mjs");
    writeFileSync(hangScript, "setInterval(() => {}, 1000);\n");
    await assert.rejects(
      () => runVerifyWorker("hang", {}, { workerPath: hangScript, timeoutMs: 250 }),
      /timed out/i,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  // 3. fetchActionsOidcToken rejects >16 KiB and content-encoding responses
  let mode = "ok";
  const oidcServer = createServer((req, res) => {
    if (mode === "oversized") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ value: "x".repeat(20000) }));
      return;
    }
    if (mode === "encoded") {
      res.writeHead(200, { "Content-Type": "application/json", "Content-Encoding": "gzip" });
      res.end(JSON.stringify({ value: "a.b.c" }));
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ value: "valid.jwt.token" }));
  });
  oidcServer.listen(0, "127.0.0.1");
  await once(oidcServer, "listening");
  const oidcUrl = `http://127.0.0.1:${oidcServer.address().port}/api/actions/token`;
  try {
    assert.equal(await fetchActionsOidcToken(oidcUrl, "req-token"), "valid.jwt.token");
    mode = "oversized";
    await assert.rejects(() => fetchActionsOidcToken(oidcUrl, "req-token"), /too large/i);
    mode = "encoded";
    await assert.rejects(() => fetchActionsOidcToken(oidcUrl, "req-token"), /content encoding/i);
  } finally {
    oidcServer.close();
    oidcServer.closeAllConnections?.();
  }
});

test("SEC-30 & SEC-31: submit verifies build-context BEFORE buildEvent, rejects encoded traversal in OIDC URL, and executor blocks symlink TOCTOU", async () => {
  // SEC-31: ACTIONS_ID_TOKEN_REQUEST_URL validation
  assert.doesNotThrow(() =>
    validateActionsTokenUrl(
      "https://git.example.test/api/actions/idtoken?foo=1",
      "https://git.example.test",
    ),
  );
  for (const badUrl of [
    "https://git.example.test/api/actions/%2e%2e/v1/user",
    "https://git.example.test/api/actions/%2E%2E/v1/user",
    "https://git.example.test/api/actions/..%2fv1/user",
    "https://git.example.test/api/actions/%5cv1/user",
    "https://git.example.test/api/actions/../v1/user",
    "https://git.example.test/api/v1/user",
  ]) {
    assert.throws(() => validateActionsTokenUrl(badUrl, "https://git.example.test"), badUrl);
  }

  // SEC-30: 403 from fetchBuildContext prevents buildEvent from ever running
  let buildCalled = false;
  await assert.rejects(
    () =>
      submit(
        {
          BUILDER_IMAGE_DIGEST: BUILDER_DIGEST,
          GIT_ORIGIN: "https://git.example.test",
          INGEST_ORIGIN: "https://ingest.example.test",
          INGEST_SERVICE_TOKEN: "i".repeat(40),
          GITHUB_REPOSITORY: "alice/demo-room",
          GITHUB_SHA: "a".repeat(40),
          SOURCE_TOKEN: "src-token",
          ACTIONS_ID_TOKEN_REQUEST_URL: "https://git.example.test/api/actions/token",
          ACTIONS_ID_TOKEN_REQUEST_TOKEN: "oidc-req-token",
        },
        {
          fetchActionsOidcToken: async () => "actions-jwt",
          fetchBuildContext: async () => {
            throw Error("Build context rejected 403");
          },
          buildEvent: async () => {
            buildCalled = true;
            return Buffer.from("{}");
          },
        },
      ),
    /403/,
  );
  assert.equal(buildCalled, false);

  // SEC-31: executor refuses to write result when job directory is swapped mid-build
  const base = realpathSync(mkdtempSync(join(tmpdir(), "sec31-exec-")));
  const reqRoot = join(base, "requests");
  const outside = join(base, "outside");
  mkdirSync(reqRoot);
  mkdirSync(outside);
  try {
    // Normal job succeeds
    const goodDir = join(reqRoot, "job.11111111");
    mkdirSync(goodDir);
    writeFileSync(
      join(goodDir, "ready"),
      `alice/demo\n${"a".repeat(40)}\nsrc\nhttps://git.example.test/api/actions/t\ntok\n`,
    );
    const ok = await processJobDir(reqRoot, "job.11111111", async () => {});
    assert.equal(ok, true);
    assert.equal(readFileSync(join(goodDir, "result"), "utf8"), "success");

    // Swapped job dir (directory replaced mid-build) is refused
    const swapDir = join(reqRoot, "job.22222222");
    mkdirSync(swapDir);
    writeFileSync(
      join(swapDir, "ready"),
      `alice/demo\n${"a".repeat(40)}\nsrc\nhttps://git.example.test/api/actions/t\ntok\n`,
    );
    const swapped = await processJobDir(reqRoot, "job.22222222", async () => {
      rmSync(swapDir, { recursive: true, force: true });
      try {
        symlinkSync(outside, swapDir, "junction");
      } catch {
        // Fallback when symlink privilege is unavailable: recreate with a different inode
        mkdirSync(swapDir);
      }
    });
    assert.equal(swapped, false);
    assert.equal(existsSync(join(outside, "result")), false);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("SEC-43: dispatch.sql trigger covers all columns & whitespace; dispatch.mjs verifies workflow_payload content", async () => {
  const sqlText = readFileSync(join(repoRoot, "deploy/forgejo/dispatch.sql"), "utf8");
  assert.match(sqlText, /BEFORE INSERT OR UPDATE ON action_run_job/i);
  assert.doesNotMatch(sqlText, /UPDATE OF/i);
  assert.match(sqlText, /lower\(btrim\(label,\s*E' \\t\\r\\n'\)\)='daydream-release'/);

  // Official release.yml must verify cleanly
  const official = readFileSync(join(repoRoot, "deploy/forgejo/release.yml"));
  verifyWorkflowPayload(official);

  // Forgejo SingleWorkflow serialized form with list runs-on also verifies
  const singleWorkflowYaml = `name: Publish
on:
  push:
    tags:
      - v*
permissions:
  contents: read
jobs:
  package:
    enable-openid-connect: true
    runs-on:
      - daydream-release
    steps:
      - name: Build and submit
        env:
          SOURCE_TOKEN: \${{ secrets.GITHUB_TOKEN }}
        run: /opt/daydream/submit
`;
  verifyWorkflowPayload(singleWorkflowYaml);

  // Negative cases: extra step, altered command, uses, extra env, container, extra job
  const tamperedPayloads = [
    `${official.toString("utf8")}      - name: Evil\n        run: curl https://evil.test\n`,
    official.toString("utf8").replace("/opt/daydream/submit", "/opt/daydream/submit && id"),
    official.toString("utf8").replace("run: /opt/daydream/submit", "uses: evil/action@v1"),
    `${official.toString("utf8")}          EXTRA_VAR: "1"\n`,
    official
      .toString("utf8")
      .replace("runs-on: daydream-release", "runs-on: daydream-release\n    container: alpine"),
    `${official.toString("utf8")}  second:\n    runs-on: ubuntu\n    steps:\n      - run: id\n`,
  ];
  for (const bad of tamperedPayloads) {
    assert.throws(() => verifyWorkflowPayload(bad), bad);
  }

  // admit() refuses tampered workflow_payload without writing to release_dispatch
  const badPayload = Buffer.from(tamperedPayloads[0], "utf8");
  const queries = [];
  const fakeDb = {
    async query(sql, params) {
      queries.push({ sql, params });
      if (sql.includes("FROM action_run_job")) {
        return {
          rows: [
            {
              id: 1,
              run_id: 2,
              repo_id: 3,
              attempt: 1,
              commit_sha: "a".repeat(40),
              job_id: "package",
              workflow_payload: badPayload,
              payload: createHash("sha256").update(badPayload).digest(),
              workflow_id: "release.yml",
              workflow_directory: ".forgejo/workflows",
              event: "push",
              trigger_event: "push",
              ref: "refs/tags/v1.0.0",
              trigger_user_id: 101,
            },
          ],
        };
      }
      return { rowCount: 1, rows: [] };
    },
  };
  let repoFetched = false;
  const fakeClient = {
    config: { workflowDigest: WORKFLOW_DIGEST },
    async repository() {
      repoFetched = true;
      return {};
    },
    async source() {},
  };
  await admit(fakeDb, fakeClient);
  assert.equal(repoFetched, false);
  assert.equal(queries.length, 1);

  // PERF-P2-2: permanently rejected jobs do not cause a 1s outbound HTTP retry storm
  const validPayload = Buffer.from(official.toString("utf8"), "utf8");
  const validRow = {
    id: 42,
    run_id: 99,
    repo_id: 7,
    attempt: 1,
    commit_sha: "a".repeat(40),
    job_id: "package",
    workflow_payload: validPayload,
    payload: createHash("sha256").update(validPayload).digest(),
    workflow_id: "release.yml",
    workflow_directory: ".forgejo/workflows",
    event: "push",
    trigger_event: "push",
    ref: "refs/tags/v1.0.0",
    trigger_user_id: 101,
  };
  const permanentDb = {
    async query(sql) {
      if (sql.includes("FROM action_run_job")) return { rows: [validRow] };
      return { rowCount: 1, rows: [] };
    },
  };
  let permanentCalls = 0;
  const permanentClient = {
    config: { workflowDigest: WORKFLOW_DIGEST },
    async repository() {
      permanentCalls++;
      return { id: "7", owner: "alice", name: "demo", ownerId: "1" };
    },
    async source() {
      throw new Error("unprotected tag");
    },
  };
  for (let i = 0; i < 5; i++) await admit(permanentDb, permanentClient);
  assert.equal(permanentCalls, 1);

  // Transient FORGE_UNAVAILABLE backs off exponentially and recovers when Forgejo returns
  let nowMs = 10_000;
  let transientCalls = 0;
  let available = false;
  let released = false;
  const transientDb = {
    async query(sql) {
      if (sql.includes("FROM action_run_job")) return { rows: released ? [] : [validRow] };
      if (sql.includes("UPDATE action_run_job")) released = true;
      return { rowCount: 1, rows: [] };
    },
  };
  const transientClient = {
    config: { workflowDigest: WORKFLOW_DIGEST },
    async repository() {
      transientCalls++;
      if (!available) throw Object.assign(new Error("unavailable"), { code: "FORGE_UNAVAILABLE" });
      return { id: "7", owner: "alice", name: "demo", ownerId: "1" };
    },
    async source() {},
  };
  await admit(transientDb, transientClient, { now: () => nowMs });
  assert.equal(transientCalls, 1);
  // Within 2s backoff window: skipped with zero outbound calls
  nowMs += 1000;
  await admit(transientDb, transientClient, { now: () => nowMs });
  assert.equal(transientCalls, 1);
  // After 2s backoff expires and Forgejo recovers: admitted cleanly
  nowMs += 1500;
  available = true;
  await admit(transientDb, transientClient, { now: () => nowMs });
  assert.equal(transientCalls, 2);
  assert.equal(released, true);
});
