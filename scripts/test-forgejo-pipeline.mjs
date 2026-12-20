import assert from "node:assert/strict";
import {
  createHash,
  sign as cryptoSign,
  generateKeyPairSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { once } from "node:events";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import https from "node:https";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { createApp } from "../apps/api/dist/app.js";
import { loadConfig } from "../apps/api/dist/config.js";
import {
  MIGRATIONS_FOLDER,
  createDatabase,
  ensureBootstrapAdmin,
} from "../apps/api/dist/db/index.js";
import { Coordinator, SigningService } from "../apps/api/dist/modules/catalog/coordinator.js";
import { PackageStorage, unpack } from "../apps/api/dist/modules/catalog/pack.js";
import {
  allocateForgeIdentity,
  credentialSchema,
} from "../apps/api/dist/modules/forgejo/access.js";
import { ForgeClient } from "../apps/api/dist/modules/forgejo/client.js";
import { rows } from "../apps/api/dist/modules/forgejo/common.js";
import { SmartHttp, parseReceiveCommands } from "../apps/api/dist/modules/forgejo/smart-http.js";
import { renderStarterRepositoryFiles } from "../apps/api/dist/modules/forgejo/starter.js";
import { StorageQuota } from "../apps/api/dist/modules/quota/index.js";
import { fetchBuildContext, freeze, isolatedBuild } from "../deploy/forgejo/build.mjs";
import { compileMiniAppTree } from "../deploy/forgejo/compile-miniapp.mjs";
import { materializeDeps } from "../deploy/forgejo/materialize-deps.mjs";
import { checkRegistryDestination, fetchLockedTarballs } from "../deploy/forgejo/npm-fetch.mjs";
import { signer } from "../deploy/forgejo/sign.mjs";
import {
  ForgeBuildContextSchema,
  ForgePortableBuildOutputSchema,
  MiniAppPluginManifestSchema,
  canonicalJcs,
  validateForgeManifest,
  verifyCatalog,
  verifyPackage,
} from "../packages/contracts/dist/index.js";
import { guardCompiledCss } from "./check-guards.mjs";
import { inspectBundleAst } from "./plugin-build.mjs";

const repoRoot = fileURLToPath(new URL("../", import.meta.url));
const WORKFLOW_SHA256 = "f64f0e4926383c9777a4b65251ac03401ba03ba74a7c4fdb20531360bc3be52d";
const LICENSE_SHA256 = "613830ba7d7724e761c445f06458c9a747d27008499f8d5d500c283985ed792f";
const BUILDER_DIGEST = `sha256:${"b".repeat(64)}`;
const INSTANCE_ID = "10000000-0000-4000-8000-000000000001";
const LOCAL_APP_UUID = "20000000-0000-4000-8000-000000000002";
const ALICE_ID = "30000000-0000-4000-8000-000000000003";
const KID = "primary";
const SOURCE_COMMIT_SHA = "a".repeat(40);
const READ_TOKEN = "r".repeat(40);
const ADMIN_TOKEN = "a".repeat(40);
const PUBLISHER_TOKEN = "p".repeat(40);
const INBOUND_TOKEN = "i".repeat(40);
const SIGNER_TOKEN = "s".repeat(40);
const AUTH_SECRET = "h".repeat(40);
const EMOJI_PATTERN =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20E3|\uFE0F/u;
const apiRequire = createRequire(new URL("../apps/api/package.json", import.meta.url));
const { sql } = apiRequire("drizzle-orm");
const { Client: PgClient } = apiRequire("pg");

const BUILD_CONTEXT = ForgeBuildContextSchema.parse({
  instanceId: INSTANCE_ID,
  kid: KID,
  sourceId: "self",
  localAppUuid: LOCAL_APP_UUID,
  immutableRepoId: "9001",
  slug: "demo-room",
  version: "1.0.0",
  sourceCommitSha: SOURCE_COMMIT_SHA,
  builderDigest: BUILDER_DIGEST,
});

const DEMO_INDEX_TSX = `import { Button, Card, toast } from "@daydream/ui";
import { LightbulbRegular } from "@fluentui/react-icons";

export default function Room() {
  return (
    <Card className="p-4 shadow-xs">
      <div className="sm:flex md:flex md:grid-cols-2">
        <LightbulbRegular aria-hidden="true" />
        <h1 className="text-lg font-semibold">演示房间</h1>
        <Button onClick={() => toast.success("通知已送达")}>发送通知</Button>
      </div>
    </Card>
  );
}
`;

const STARTER_UTILITIES_TSX = `import { LightbulbRegular } from "@fluentui/react-icons";

export default function Room() {
  return (
    <div className="p-4 text-lg font-semibold flex gap-2 rounded-md border shadow-xs">
      <LightbulbRegular aria-hidden="true" />
    </div>
  );
}
`;

const EXTERNAL_INDEX_TSX = `import { Button, Card, toast } from "@daydream/ui";
import { LightbulbRegular } from "@fluentui/react-icons";
import { add, label } from "demo-math";
import { formatCount } from "@demo/helper/sub";

export default function Room() {
  const value = add(window.innerWidth, 2);
  return (
    <Card className="p-4">
      <LightbulbRegular aria-hidden="true" />
      <h1 className="text-lg font-semibold">{label}</h1>
      <p>{formatCount(value)}</p>
      <Button onClick={() => toast.success("通知已送达")}>发送通知</Button>
    </Card>
  );
}
`;

const sha256Hex = (bytes) => createHash("sha256").update(bytes).digest("hex");
const sri512 = (bytes) => `sha512-${createHash("sha512").update(bytes).digest("base64")}`;

function removeTree(target) {
  if (!existsSync(target)) return;
  try {
    rmSync(target, { recursive: true, force: true });
    return;
  } catch {}
  for (const entry of readdirSync(target, { withFileTypes: true })) {
    const child = join(target, entry.name);
    if (entry.isDirectory()) {
      removeTree(child);
      continue;
    }
    try {
      chmodSync(child, 0o600);
    } catch {}
    try {
      rmSync(child, { force: true });
    } catch {}
  }
  try {
    rmSync(target, { recursive: true, force: true });
  } catch {}
}

function jsonReply(body, status = 200, headers = {}) {
  return {
    status,
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  };
}

function emptyReply(status = 204) {
  return { status };
}

async function startHttpServer(handler) {
  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      void Promise.resolve()
        .then(() =>
          handler({
            method: req.method ?? "GET",
            url: new URL(req.url ?? "/", "http://127.0.0.1"),
            headers: req.headers,
            body: Buffer.concat(chunks),
          }),
        )
        .then((reply) => {
          if (!reply) {
            res.writeHead(404, { "Content-Length": "0" });
            res.end();
            return;
          }
          const status = reply.status ?? 200;
          const headers = { ...(reply.headers ?? {}) };
          let payload = Buffer.alloc(0);
          if (reply.body !== undefined) {
            if (Buffer.isBuffer(reply.body)) payload = reply.body;
            else if (typeof reply.body === "string") payload = Buffer.from(reply.body);
            else if (reply.body instanceof Uint8Array) payload = Buffer.from(reply.body);
            else payload = Buffer.from(JSON.stringify(reply.body));
            const hasLength = Object.keys(headers).some(
              (key) => key.toLowerCase() === "content-length",
            );
            if (!hasLength) headers["Content-Length"] = String(payload.length);
          }
          res.writeHead(status, headers);
          res.end(reply.body === undefined ? undefined : payload);
        })
        .catch(() => {
          if (!res.headersSent) res.writeHead(500, { "Content-Length": "0" });
          res.end();
        });
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address === "object");
  return { origin: `http://127.0.0.1:${address.port}`, port: address.port, server };
}

function closeServer(server) {
  return new Promise((resolvePromise) => {
    server.close(() => resolvePromise());
    server.closeAllConnections?.();
  });
}

function base64urlJson(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function createActionsOidc() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const kid = "actions-key-1";
  const jwk = {
    kty: "OKP",
    crv: "Ed25519",
    x: raw.toString("base64url"),
    kid,
    alg: "EdDSA",
    use: "sig",
  };
  return {
    jwk,
    token(claims) {
      const now = Math.floor(Date.now() / 1000);
      const header = base64urlJson({ alg: "EdDSA", kid });
      const payload = base64urlJson({
        iss: `${claims.gitOrigin}/api/actions`,
        aud: "daydream-package-ingest",
        sub: `repo:${claims.repository}:ref:${claims.ref}`,
        repository: claims.repository,
        actor: claims.actor,
        event_name: "push",
        ref: claims.ref,
        sha: claims.sha,
        workflow_ref: `${claims.repository}/.forgejo/workflows/release.yml@${claims.ref}`,
        run_number: claims.runNumber,
        run_id: claims.runId,
        run_attempt: claims.runAttempt,
        exp: now + 600,
        iat: now,
      });
      const signature = cryptoSign(null, Buffer.from(`${header}.${payload}`), privateKey);
      return `${header}.${payload}.${signature.toString("base64url")}`;
    },
  };
}

function makeForgeClientConfig(internalOrigin) {
  return {
    instanceId: INSTANCE_ID,
    gitOrigin: "https://git.example.test",
    internalOrigin,
    readToken: READ_TOKEN,
    adminToken: ADMIN_TOKEN,
    publisherToken: PUBLISHER_TOKEN,
    publisherId: "501",
    builderDigest: BUILDER_DIGEST,
    workflowDigest: WORKFLOW_SHA256,
  };
}

async function createSigningFixture() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const pin = {
    kid: KID,
    publicKeyBase64: raw.toString("base64"),
    sha256Fingerprint: sha256Hex(raw),
  };
  const server = signer({
    key: privateKey,
    token: SIGNER_TOKEN,
    kid: KID,
    instanceId: INSTANCE_ID,
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address === "object");
  const base = `http://127.0.0.1:${address.port}`;
  return {
    base,
    pin,
    trust: { instanceId: INSTANCE_ID, roots: [pin], endorsements: [] },
    service: new SigningService(base, SIGNER_TOKEN, pin),
    close: () => closeServer(server),
  };
}

function makeAppConfig(databaseUrl, uploadDir) {
  return loadConfig({
    platformOrigin: "https://app.example.test",
    appOrigin: "https://app.example.test",
    gitOrigin: "https://git.example.test",
    authOrigin: "https://auth.example.test",
    oidcIssuerUrl: "https://auth.example.test/auth/v1/",
    instanceId: INSTANCE_ID,
    instanceTimezone: "UTC",
    webClientSecret: "w".repeat(40),
    introspectionClientId: "daydream-web",
    introspectionSecret: "n".repeat(40),
    rauthyAdminKey: "k".repeat(40),
    verifierToken: "v".repeat(40),
    verifierUrl: "http://rauthy-revocation-verifier:9091",
    bootstrapAdminUsername: "admin",
    bootstrapAdminSubject: "admin-subject",
    subjectBindings: "{}",
    registrationPolicy: "closed",
    databaseUrl,
    authSecret: AUTH_SECRET,
    internalProxySecret: null,
    pluginDir: join(uploadDir, "plugins"),
    builtinPluginDir: join(uploadDir, "builtin"),
    uploadDir,
    maxUploadSizeMb: 5,
    enableApiDocs: false,
    isProduction: false,
    singleOriginNative: false,
    authInternalOrigin: null,
    gitInternalOrigin: null,
    deploymentRuntime: "bare",
    nodeId: "forge-pipeline-test",
  });
}

function createMemoryDatabase() {
  const previous = process.env.NODE_ENV;
  if (previous === "production") process.env.NODE_ENV = "test";
  try {
    return createDatabase("pglite://memory");
  } finally {
    if (previous === undefined) Reflect.deleteProperty(process.env, "NODE_ENV");
    else process.env.NODE_ENV = previous;
  }
}

async function migratePgliteHandle(handle, config) {
  const client = handle.db.$client;
  const journal = JSON.parse(readFileSync(join(MIGRATIONS_FOLDER, "meta/_journal.json"), "utf8"));
  await client.query("SELECT set_config('daydream.subject_bindings',$1,false)", [
    config?.subjectBindings ?? "{}",
  ]);
  try {
    for (const entry of journal.entries) {
      await client.exec(readFileSync(join(MIGRATIONS_FOLDER, `${entry.tag}.sql`), "utf8"));
    }
  } finally {
    await client.query("RESET daydream.subject_bindings");
  }
}

async function seedForgeDatabase(db, config) {
  await ensureBootstrapAdmin(db, config);
  await db.execute(
    sql`insert into users(id, username, display_name, email, role, instance_id, oidc_issuer, oidc_subject) values(${ALICE_ID}, 'alice', 'Alice', 'alice@example.test', 'member', ${INSTANCE_ID}, ${config.oidcIssuerUrl}, 'alice-subject')`,
  );
  await db.execute(
    sql`insert into forge_principals(instance_id, user_id, login, forge_id) values(${INSTANCE_ID}, ${ALICE_ID}, 'alice', 101)`,
  );
  await db.execute(
    sql`insert into app_identities(local_app_uuid, instance_id, app_slug, trusted_source_id, immutable_upstream_app_id, immutable_repo_id) values(${LOCAL_APP_UUID}, ${INSTANCE_ID}, 'demo-room', 'self', '9001', '9001')`,
  );
  await db.execute(
    sql`insert into forge_repositories(instance_id, immutable_repo_id, local_app_uuid, slug) values(${INSTANCE_ID}, 9001, ${LOCAL_APP_UUID}, 'demo-room')`,
  );
  await db.execute(
    sql`insert into catalog_instance_state(instance_id) values(${INSTANCE_ID}) on conflict do nothing`,
  );
  await db.execute(
    sql`update instances set immutable_package_org_id=501, package_org_name='daydream-packages' where instance_id=${INSTANCE_ID} and immutable_package_org_id is null`,
  );
}

function createApiStack({ db, config, mock, signing, uploadDir, publishObject = async () => {} }) {
  const forgeConfig = makeForgeClientConfig(mock.origin);
  const client = new ForgeClient(forgeConfig);
  const quota = new StorageQuota(db, uploadDir, "UTC");
  const store = new PackageStorage(db, quota, uploadDir);
  const coordinator = new Coordinator(db, client, store, signing.service, publishObject);
  const forge = {
    client,
    coordinator,
    sources: [],
    allocate: allocateForgeIdentity,
    gateway: new SmartHttp(db, client, async () => new Response(null, { status: 500 })),
    internal(req) {
      const supplied = Buffer.from(req.headers.get("x-catalog-service") ?? "");
      const expected = Buffer.from(INBOUND_TOKEN);
      return supplied.length === expected.length && timingSafeEqual(supplied, expected);
    },
    stop() {},
  };
  const app = createApp({ db, config, forge });
  return { app, client, coordinator, forgeConfig, store, quota };
}

function createDemoTree(
  root,
  name,
  { manifest = {}, indexTsx, packageJson, lock, extraFiles = {} } = {},
) {
  const dir = join(root, name);
  cpSync(join(repoRoot, "templates/miniapp-starter"), dir, { recursive: true });
  const baseManifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
  const nextManifest = {
    ...baseManifest,
    slug: "demo-room",
    version: "1.0.0",
    name: "demo-room",
    description: "演示房间",
    summary: "演示房间",
    author: "测试成员",
    roomCode: "DEMO",
    ...manifest,
  };
  writeFileSync(join(dir, "manifest.json"), `${JSON.stringify(nextManifest, null, 2)}\n`);
  const pkg = packageJson ?? {
    name: "demo-room",
    private: true,
    version: "1.0.0",
    type: "module",
    license: "MIT",
  };
  writeFileSync(join(dir, "package.json"), `${JSON.stringify(pkg, null, 2)}\n`);
  if (indexTsx !== undefined) writeFileSync(join(dir, "index.tsx"), `${indexTsx.trimEnd()}\n`);
  if (lock !== undefined) writeFileSync(join(dir, "pnpm-lock.yaml"), lock);
  for (const [relativePath, content] of Object.entries(extraFiles)) {
    const target = join(dir, ...relativePath.split("/"));
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, content);
  }
  return dir;
}

function createDependencySource(root, name, { dependencies, lock, indexTsx, extraFiles } = {}) {
  return createDemoTree(root, name, {
    packageJson: {
      name: "demo-room",
      private: true,
      version: "1.0.0",
      type: "module",
      license: "MIT",
      ...(dependencies ? { dependencies } : {}),
    },
    lock,
    indexTsx,
    extraFiles,
  });
}

function buildDependencyLock(options = {}) {
  const {
    mathIntegrity,
    helperIntegrity,
    importerMathSpecifier = "1.0.0",
    importerHelperSpecifier = "2.1.0",
    extraPackages = "",
    extraSnapshots = "",
    overrides = "",
  } = options;
  const lines = [
    "lockfileVersion: '9.0'",
    "importers:",
    "  .:",
    "    dependencies:",
    "      '@demo/helper':",
    `        specifier: ${importerHelperSpecifier}`,
    "        version: 2.1.0",
    "      demo-math:",
    `        specifier: ${importerMathSpecifier}`,
    "        version: 1.0.0",
    "packages:",
    "  '@demo/helper@2.1.0':",
    `    resolution: {integrity: ${helperIntegrity}}`,
    "  demo-math@1.0.0:",
    `    resolution: {integrity: ${mathIntegrity}}`,
  ];
  if (extraPackages) lines.push(extraPackages.trimEnd());
  lines.push("snapshots:", "  '@demo/helper@2.1.0': {}", "  demo-math@1.0.0: {}");
  if (extraSnapshots) lines.push(extraSnapshots.trimEnd());
  if (overrides) lines.push(overrides.trimEnd());
  return `${lines.join("\n")}\n`;
}

function singleDependencyLock(name, version, integrity) {
  const scoped = name.startsWith("@");
  const key = scoped ? `'${name}@${version}'` : `${name}@${version}`;
  const importerKey = scoped ? `'${name}'` : name;
  return [
    "lockfileVersion: '9.0'",
    "importers:",
    "  .:",
    "    dependencies:",
    `      ${importerKey}:`,
    `        specifier: ${version}`,
    `        version: ${version}`,
    "packages:",
    `  ${key}:`,
    `    resolution: {integrity: ${integrity}}`,
    "snapshots:",
    `  ${key}: {}`,
  ].join("\n");
}

function paxRecord(key, value) {
  let length = 1;
  for (;;) {
    const record = `${length} ${key}=${value}\n`;
    const actual = Buffer.byteLength(record);
    if (actual === length) return record;
    length = actual;
  }
}

function tarHeader({ name, type = "0", size = 0, linkname = "" }) {
  assert(Buffer.byteLength(name) <= 100 && Buffer.byteLength(linkname) <= 100);
  const header = Buffer.alloc(512);
  header.write(name, 0, 100, "utf8");
  header.write("0000644\0", 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  header.write(`${size.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
  header.write("00000000000\0", 136, 12, "ascii");
  header.fill(0x20, 148, 156);
  header.write(type, 156, 1, "ascii");
  header.write(linkname, 157, 100, "utf8");
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  header.write("user", 265, 32, "ascii");
  header.write("group", 297, 32, "ascii");
  header.write("0000000\0", 329, 8, "ascii");
  header.write("0000000\0", 337, 8, "ascii");
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return header;
}

function buildTar(entries) {
  const blocks = [];
  for (const [index, entry] of entries.entries()) {
    const data = entry.data === undefined ? Buffer.alloc(0) : Buffer.from(entry.data);
    if (entry.pax) {
      const paxText = Object.entries(entry.pax)
        .map(([key, value]) => paxRecord(key, value))
        .join("");
      const paxData = Buffer.from(paxText);
      blocks.push(tarHeader({ name: `PaxHeaders/${index}`, type: "x", size: paxData.length }));
      blocks.push(paxData, Buffer.alloc((512 - (paxData.length % 512)) % 512));
    }
    blocks.push(
      tarHeader({
        name: entry.name,
        type: entry.type ?? "0",
        size: data.length,
        linkname: entry.linkname ?? "",
      }),
    );
    if (data.length) blocks.push(data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}

function packageTarball(packageJson, files) {
  return gzipSync(
    buildTar([
      { name: "package/package.json", data: Buffer.from(JSON.stringify(packageJson)) },
      ...files.map(([path, data]) => ({
        name: `package/${path}`,
        data: Buffer.from(data),
      })),
    ]),
  );
}

function writeTarballIndex(tarballDir, packages) {
  mkdirSync(tarballDir, { recursive: true });
  const index = { packages: {} };
  for (const [pkgId, tgz] of Object.entries(packages)) {
    const file = `${sha256Hex(tgz)}.tgz`;
    writeFileSync(join(tarballDir, file), tgz);
    index.packages[pkgId] = { file, integrity: sri512(tgz), size: tgz.length };
  }
  writeFileSync(join(tarballDir, "index.json"), `${JSON.stringify(index, null, 2)}\n`);
  return index;
}

function pktLine(oldOid, newOid, ref, capabilities) {
  const line = capabilities
    ? `${oldOid} ${newOid} ${ref}\0${capabilities}\n`
    : `${oldOid} ${newOid} ${ref}\n`;
  return `${(Buffer.byteLength(line) + 4).toString(16).padStart(4, "0")}${line}`;
}

function receivePack(...lines) {
  return Buffer.from(`${lines.join("")}0000`, "latin1");
}

async function startRepoCreationMock(fault = null) {
  const calls = [];
  const started = await startHttpServer(({ method, url, headers, body }) => {
    const payload = body.length ? JSON.parse(body.toString("utf8")) : undefined;
    calls.push({
      method,
      path: url.pathname,
      authorization: headers.authorization,
      body: payload,
    });
    if (method === "GET" && url.pathname === "/api/v1/users/alice") {
      return jsonReply({ id: "101", login: "alice" });
    }
    if (method === "POST" && url.pathname === "/api/v1/admin/users/alice/repos") {
      if (headers.authorization !== `token ${ADMIN_TOKEN}`) return emptyReply(401);
      return jsonReply(
        {
          id: "9001",
          name: payload.name,
          owner: { id: "101", login: "alice" },
          default_branch: "main",
        },
        201,
      );
    }
    if (method === "POST" && url.pathname === "/api/v1/repos/alice/demo-room/contents") {
      if (headers.authorization !== `token ${ADMIN_TOKEN}`) return emptyReply(401);
      return emptyReply(fault === "contents" ? 500 : 201);
    }
    if (method === "POST" && url.pathname === "/api/v1/repos/alice/demo-room/tag_protections") {
      if (headers.authorization !== `token ${ADMIN_TOKEN}`) return emptyReply(401);
      return emptyReply(fault === "tag_protections" ? 500 : 201);
    }
    if (method === "GET" && url.pathname === "/api/v1/repos/alice/demo-room/tag_protections") {
      if (headers.authorization !== `token ${READ_TOKEN}`) return emptyReply(401);
      return fault === "tag_protections" ? emptyReply(500) : jsonReply([{ name_pattern: "v*" }]);
    }
    if (method === "DELETE" && url.pathname === "/api/v1/repos/alice/demo-room") {
      if (headers.authorization !== `token ${ADMIN_TOKEN}`) return emptyReply(401);
      return emptyReply(204);
    }
    return jsonReply({ message: "not found" }, 404);
  });
  return { ...started, calls };
}

async function testStarterAndRepoCreation() {
  const templateRelease = readFileSync(
    join(repoRoot, "templates/miniapp-starter/.forgejo/workflows/release.yml"),
  );
  const deployRelease = readFileSync(join(repoRoot, "deploy/forgejo/release.yml"));
  assert(templateRelease.equals(deployRelease));
  assert.equal(sha256Hex(templateRelease), WORKFLOW_SHA256);
  assert.equal(
    sha256Hex(readFileSync(join(repoRoot, "templates/miniapp-starter/LICENSE"))),
    LICENSE_SHA256,
  );

  const files = renderStarterRepositoryFiles({
    slug: "demo-room",
    description: "示例房间",
    authorDisplayName: "测试成员",
    authorLogin: "alice",
  });
  assert.equal(files.length, 7);
  const byPath = new Map(files.map((file) => [file.path, file.content]));
  assert.deepEqual([...byPath.keys()].sort(), [
    ".forgejo/workflows/release.yml",
    ".gitignore",
    "LICENSE",
    "index.tsx",
    "manifest.json",
    "package.json",
    "tsconfig.json",
  ]);
  for (const relativePath of [
    ".forgejo/workflows/release.yml",
    ".gitignore",
    "LICENSE",
    "index.tsx",
  ]) {
    assert(
      Buffer.from(byPath.get(relativePath), "utf8").equals(
        readFileSync(join(repoRoot, "templates/miniapp-starter", relativePath)),
      ),
      relativePath,
    );
  }
  assert(Buffer.from(byPath.get(".forgejo/workflows/release.yml"), "utf8").equals(deployRelease));
  const tsconfigText = byPath.get("tsconfig.json");
  assert(tsconfigText && !tsconfigText.includes("../../"));
  assert.doesNotThrow(() => JSON.parse(tsconfigText));
  const manifestText = byPath.get("manifest.json");
  const manifest = JSON.parse(manifestText);
  assert.equal(manifest.author, "测试成员");
  assert.equal(manifest.description, "示例房间");
  assert(!EMOJI_PATTERN.test(manifestText));
  MiniAppPluginManifestSchema.parse(manifest);
  const requirements = {
    limits: {
      requiredMin: { maxCollectionRecords: 5000 },
      preferredMin: { maxNetConcurrency: 4 },
      selfMax: { maxVaultKeys: 10 },
    },
  };
  assert.throws(() =>
    MiniAppPluginManifestSchema.parse({ ...manifest, sdk: "^3.0.0", requirements }),
  );
  const modern = { ...manifest, sdk: "^3.1.0", requirements };
  assert.deepEqual(validateForgeManifest(modern).requirements, requirements);
  validateForgeManifest(manifest);

  const emojiName = "\u{1f600}\u{1f680}";
  const fallbackFiles = renderStarterRepositoryFiles({
    slug: "emoji-room",
    description: emojiName,
    authorDisplayName: emojiName,
    authorLogin: "alice",
  });
  const fallbackManifestText = fallbackFiles.find((file) => file.path === "manifest.json").content;
  const fallbackManifest = JSON.parse(fallbackManifestText);
  assert(fallbackManifest.author.trim().length > 0);
  assert(fallbackManifest.description.trim().length > 0);
  assert(!EMOJI_PATTERN.test(fallbackManifest.author));
  assert(!EMOJI_PATTERN.test(fallbackManifest.description));
  assert(!EMOJI_PATTERN.test(fallbackManifestText));
  MiniAppPluginManifestSchema.parse(fallbackManifest);
  validateForgeManifest(fallbackManifest);

  const boundaryName = "n".repeat(63);
  const boundaryAuthor = "a".repeat(63);
  const boundaryDescription = "d".repeat(299);
  const boundaryFiles = renderStarterRepositoryFiles({
    slug: "unicode-boundary",
    name: `${boundaryName}\u{20000}tail`,
    authorDisplayName: `${boundaryAuthor}\u{20000}tail`,
    description: `${boundaryDescription}\u{20000}tail`,
    authorLogin: "alice",
  });
  const boundaryManifestText = boundaryFiles.find((file) => file.path === "manifest.json").content;
  const boundaryManifest = JSON.parse(boundaryManifestText);
  assert.equal(boundaryManifest.name, boundaryName);
  assert.equal(boundaryManifest.author, boundaryAuthor);
  assert.equal(boundaryManifest.description, boundaryDescription);
  assert(boundaryManifest.name.length <= 64);
  assert(boundaryManifest.author.length <= 64);
  assert(boundaryManifest.description.length <= 300);
  for (const value of [
    boundaryManifest.name,
    boundaryManifest.author,
    boundaryManifest.description,
  ]) {
    assert(value.isWellFormed());
    assert(!/[\uD800-\uDFFF]/.test(value));
  }
  MiniAppPluginManifestSchema.parse(boundaryManifest);
  validateForgeManifest(boundaryManifest);

  const principal = {
    instanceId: INSTANCE_ID,
    userId: ALICE_ID,
    epoch: "0",
    subject: "alice-subject",
    actorId: "101",
    login: "alice",
    sessionId: "",
  };
  const success = await startRepoCreationMock();
  try {
    const client = new ForgeClient(makeForgeClientConfig(success.origin));
    const result = await client.create(
      principal,
      { slug: "demo-room", description: "示例房间" },
      { authorDisplayName: "测试成员" },
    );
    assert.deepEqual(result, {
      immutableRepoId: "9001",
      owner: "alice",
      repoName: "demo-room",
      cloneUrlHttps: "https://git.example.test/alice/demo-room.git",
      defaultBranch: "main",
    });
    assert.deepEqual(
      success.calls.map((call) => `${call.method} ${call.path}`),
      [
        "GET /api/v1/users/alice",
        "POST /api/v1/admin/users/alice/repos",
        "POST /api/v1/repos/alice/demo-room/contents",
        "POST /api/v1/repos/alice/demo-room/tag_protections",
      ],
    );
    const [createCall, contentsCall, protectionCall] = success.calls.slice(1);
    assert.equal(createCall.authorization, `token ${ADMIN_TOKEN}`);
    assert.deepEqual(createCall.body, {
      name: "demo-room",
      description: "示例房间",
      private: true,
      auto_init: true,
      default_branch: "main",
    });
    assert.equal(contentsCall.authorization, `token ${ADMIN_TOKEN}`);
    assert.equal(contentsCall.body.branch, "main");
    assert.equal(contentsCall.body.message, "chore: initialize miniapp starter template");
    assert.equal(contentsCall.body.files.length, 7);
    for (const file of contentsCall.body.files) {
      assert.equal(file.operation, "create");
      const decoded = Buffer.from(file.content, "base64");
      assert.equal(decoded.toString("base64"), file.content);
      if (file.path === ".forgejo/workflows/release.yml") {
        assert.equal(sha256Hex(decoded), WORKFLOW_SHA256);
      }
    }
    assert.deepEqual(contentsCall.body.files.map((file) => file.path).sort(), [
      ".forgejo/workflows/release.yml",
      ".gitignore",
      "LICENSE",
      "index.tsx",
      "manifest.json",
      "package.json",
      "tsconfig.json",
    ]);
    assert.equal(protectionCall.authorization, `token ${ADMIN_TOKEN}`);
    assert.deepEqual(protectionCall.body, {
      name_pattern: "v*",
      whitelist_usernames: ["alice"],
    });
  } finally {
    await closeServer(success.server);
  }

  for (const fault of ["contents", "tag_protections"]) {
    const failing = await startRepoCreationMock(fault);
    try {
      const client = new ForgeClient(makeForgeClientConfig(failing.origin));
      await assert.rejects(() =>
        client.create(
          principal,
          { slug: "demo-room", description: "示例房间" },
          { authorDisplayName: "测试成员" },
        ),
      );
      const cleanup = failing.calls.find(
        (call) => call.method === "DELETE" && call.path === "/api/v1/repos/alice/demo-room",
      );
      assert(!cleanup, `${fault} must preserve the remote repository`);
      if (fault === "contents") {
        assert(!failing.calls.some((call) => call.path.endsWith("/tag_protections")));
      } else {
        assert(
          failing.calls.some(
            (call) => call.method === "POST" && call.path.endsWith("/tag_protections"),
          ),
        );
      }
    } finally {
      await closeServer(failing.server);
    }
  }
}

async function testReactPipeline(workRoot, signing) {
  const sourceDir = createDemoTree(workRoot, "demo-app", { indexTsx: DEMO_INDEX_TSX });
  const decoyMarker = join(sourceDir, "executed.marker");
  writeFileSync(
    join(sourceDir, "build.mjs"),
    `import { writeFileSync } from "node:fs";
writeFileSync(${JSON.stringify(decoyMarker)}, "executed");
throw new Error("decoy build script must never execute");
`,
  );

  const portable = await compileMiniAppTree(sourceDir);
  ForgePortableBuildOutputSchema.parse(portable);
  assert.equal(portable.formatVersion, 1);
  assert.equal(portable.appManifest.slug, "demo-room");
  assert.equal(portable.appManifest.version, "1.0.0");
  assert(!existsSync(decoyMarker));
  const assets = new Map(portable.files.map((file) => [file.path, file]));
  assert.equal(assets.get("entry.js")?.kind, "js");
  assert.equal(assets.get("style.css")?.kind, "css");
  assert.equal(portable.files.filter((file) => file.kind === "wasm").length, 0);
  const css = Buffer.from(assets.get("style.css").base64, "base64").toString("utf8");
  for (const snippet of [
    ".sm\\:flex",
    ".md\\:flex",
    ".md\\:grid-cols-2",
    "shadow-xs",
    "font-semibold",
    "p-4",
    "text-lg",
    "--dh-safe-top",
  ]) {
    assert(css.includes(snippet), `compiled CSS must include ${snippet}`);
  }

  const frozen = await freeze(Buffer.from(JSON.stringify(portable)), BUILD_CONTEXT);
  assert.equal(frozen.base_image_digest, BUILD_CONTEXT.builderDigest);
  const unpacked = unpack(frozen.data);
  assert.equal(unpacked.total, frozen.total_bytes);
  assert.equal(canonicalJcs(unpacked.map), canonicalJcs(frozen.artifact_sha256_map));
  for (const [path, hash] of Object.entries(frozen.artifact_sha256_map)) {
    assert.equal(unpacked.map[path], hash);
    assert.equal(sha256Hex(unpacked.files.get(path)), hash);
  }

  const signed = await signAndVerify(portable, BUILD_CONTEXT, signing);
  assert.equal(signed.frozen.base_image_digest, BUILD_CONTEXT.builderDigest);
  return { portable, css, frozen, signed };
}

async function signAndVerify(portable, context, signing) {
  const frozen = await freeze(Buffer.from(JSON.stringify(portable)), context);
  const unpacked = unpack(frozen.data);
  assert.equal(unpacked.total, frozen.total_bytes);
  assert.equal(canonicalJcs(unpacked.map), canonicalJcs(frozen.artifact_sha256_map));
  const proof = {
    instance_id: context.instanceId,
    immutable_repo_id: context.immutableRepoId,
    immutable_actor_id: "101",
    event: "protected_tag",
    full_ref: `refs/tags/v${context.version}`,
    resolved_commit_sha: context.sourceCommitSha,
    trusted_workflow_digest: WORKFLOW_SHA256,
    base_image_digest: context.builderDigest,
    run_id: "1",
    run_attempt: 1,
    artifact_sha256_map: frozen.artifact_sha256_map,
    total_bytes: frozen.total_bytes,
  };
  assert.equal(Object.keys(proof).length, 12);
  const tier2Raw = await signing.service.sign("tier2", proof, unpacked.manifest);
  const item = {
    ...unpacked.item,
    packageManifestDigest: sha256Hex(tier2Raw),
    packageManifestSize: tier2Raw.length,
  };
  const now = Date.now();
  const catalogPayload = {
    instanceId: context.instanceId,
    catalogSequence: 1,
    issuedAt: new Date(now - 1000).toISOString(),
    expiresAt: new Date(now + 3600000).toISOString(),
    kid: context.kid,
    revokedKids: [],
    items: [item],
  };
  const tier1Raw = await signing.service.sign("tier1", proof, catalogPayload);
  const verified = await verifyCatalog(tier1Raw, signing.trust);
  assert.equal(verified.catalog.items.length, 1);
  assert.equal(canonicalJcs(verified.catalog.items[0]), canonicalJcs(item));
  const verifiedManifest = await verifyPackage(
    tier2Raw,
    signing.trust,
    verified.catalog,
    verified.catalog.items[0],
  );
  assert.equal(canonicalJcs(verifiedManifest), canonicalJcs(unpacked.manifest));
  return {
    frozen,
    unpacked,
    proof,
    tier2Raw,
    tier1Raw,
    item,
    verified,
    verifiedPackage: verifiedManifest,
  };
}
async function testRegistrySsrfPolicy() {
  const origin = "https://registry.example.test";
  const redirectOrigin = "https://cdn.example.test";
  const basePolicy = {
    origin,
    redirects: [redirectOrigin],
    privateAddresses: {},
  };
  const unconditional = [
    "127.0.0.1",
    "127.1.2.3",
    "0.0.0.0",
    "169.254.169.254",
    "168.63.129.16",
    "100.64.0.1",
    "::1",
    "::ffff:127.0.0.1",
    "fd00:ec2::254",
  ];
  const target = new URL(`${origin}/demo-math/-/demo-math-1.0.0.tgz`);
  for (const address of unconditional) {
    const policy = {
      ...basePolicy,
      privateAddresses: { [origin]: [address] },
    };
    assert.throws(
      () => checkRegistryDestination(target, address, policy),
      `${address} must remain rejected even when configured private`,
    );
  }
  assert.throws(() => checkRegistryDestination(target, "10.0.0.5", basePolicy));
  assert.throws(() => checkRegistryDestination(target, "192.168.1.10", basePolicy));
  assert.doesNotThrow(() =>
    checkRegistryDestination(target, "10.0.0.5", {
      ...basePolicy,
      privateAddresses: { [origin]: ["10.0.0.5"] },
    }),
  );
  assert.throws(() =>
    checkRegistryDestination(target, "192.168.1.10", {
      ...basePolicy,
      privateAddresses: { [origin]: ["10.0.0.5"] },
    }),
  );
  assert.throws(() =>
    checkRegistryDestination(target, "10.0.0.5", {
      ...basePolicy,
      privateAddresses: { [redirectOrigin]: ["10.0.0.5"] },
    }),
  );
  const publicAddress = "93.184.216.34";
  assert.doesNotThrow(() =>
    checkRegistryDestination(new URL(`${origin}/x.tgz`), publicAddress, basePolicy),
  );
  assert.doesNotThrow(() =>
    checkRegistryDestination(new URL(`${redirectOrigin}/x.tgz`), publicAddress, basePolicy),
  );
  assert.throws(() =>
    checkRegistryDestination(new URL(`${redirectOrigin}/x.tgz`), publicAddress, { origin }),
  );
  assert.throws(() =>
    checkRegistryDestination(new URL("https://evil.example.test/x.tgz"), publicAddress, basePolicy),
  );
  assert.throws(() =>
    checkRegistryDestination(
      new URL("http://registry.example.test/x.tgz"),
      publicAddress,
      basePolicy,
    ),
  );
}

async function testExternalNpmPipeline(workRoot, signing) {
  await testRegistrySsrfPolicy();
  const mathTgz = packageTarball(
    {
      name: "demo-math",
      version: "1.0.0",
      type: "module",
      main: "index.js",
      exports: "./index.js",
    },
    [
      [
        "index.js",
        'import "./style.css";\nexport function add(a, b) { return a + b; }\nexport const label = "demo-math";\n',
      ],
      ["style.css", "path { fill: url(#icon-id); }\n"],
    ],
  );
  const helperTgz = packageTarball(
    {
      name: "@demo/helper",
      version: "2.1.0",
      type: "module",
      exports: { "./sub": "./sub.js" },
    },
    [["sub.js", 'export function formatCount(value) { return "count:" + value; }\n']],
  );
  const mathIntegrity = sri512(mathTgz);
  const helperIntegrity = sri512(helperTgz);
  const baseDependencies = { "demo-math": "1.0.0", "@demo/helper": "2.1.0" };
  const baseLock = buildDependencyLock({ mathIntegrity, helperIntegrity });
  const positiveSource = createDependencySource(workRoot, "npm-positive", {
    dependencies: baseDependencies,
    lock: baseLock,
    indexTsx: EXTERNAL_INDEX_TSX,
  });
  const disabledTarballs = join(workRoot, "npm-disabled");
  await assert.rejects(
    () => fetchLockedTarballs(positiveSource, disabledTarballs, {}),
    (error) => error?.code === "EXTERNAL_NPM_FETCH_DISABLED",
  );

  const transportMap = new Map([
    ["/demo-math/-/demo-math-1.0.0.tgz", mathTgz],
    ["/@demo/helper/-/helper-2.1.0.tgz", helperTgz],
  ]);
  const transport = async (url, maxBytes) => {
    const bytes = transportMap.get(url.pathname);
    assert(bytes, `unexpected registry URL ${url.href}`);
    assert(bytes.length <= maxBytes);
    return { status: 200, headers: {}, body: bytes };
  };
  const fetchEnv = { EXTERNAL_NPM_REGISTRY_ORIGIN: "https://registry.example.test" };
  const tarballsDir = join(workRoot, "npm-tarballs");
  const fetched = await fetchLockedTarballs(positiveSource, tarballsDir, fetchEnv, {
    transport,
  });
  assert.equal(fetched.count, 2);
  assert.equal(fetched.totalBytes, mathTgz.length + helperTgz.length);
  const tarIndex = JSON.parse(readFileSync(join(tarballsDir, "index.json"), "utf8"));
  assert.equal(tarIndex.packages["demo-math@1.0.0"].integrity, mathIntegrity);
  assert.equal(tarIndex.packages["@demo/helper@2.1.0"].integrity, helperIntegrity);

  const materialized = materializeDeps(
    positiveSource,
    tarballsDir,
    join(workRoot, "npm-materialized"),
  );
  assert(materialized);
  assert(existsSync(join(materialized.depsRoot, "demo-math")));
  assert(existsSync(join(materialized.depsRoot, "@demo/helper")));
  const externalPortable = await compileMiniAppTree(positiveSource, {
    tarballDir: tarballsDir,
    depsStageDir: join(workRoot, "npm-compile-stage"),
  });
  ForgePortableBuildOutputSchema.parse(externalPortable);
  const externalEntryFile = externalPortable.files.find((file) => file.path === "entry.js");
  const externalEntry = Buffer.from(externalEntryFile.base64, "base64").toString("utf8");
  assert(externalEntry.includes("demo-math"));
  assert(externalEntry.includes("count:"));
  const externalSigned = await signAndVerify(externalPortable, BUILD_CONTEXT, signing);
  assert.equal(externalSigned.verified.catalog.instanceId, INSTANCE_ID);

  const requireTransport = async () => {
    throw Error("unexpected network transport");
  };
  const negativeSources = [
    [
      "specifier mismatch",
      createDependencySource(workRoot, "npm-specifier", {
        dependencies: { ...baseDependencies, "demo-math": "^1.0.0" },
        lock: buildDependencyLock({
          mathIntegrity,
          helperIntegrity,
          importerMathSpecifier: "1.0.0",
        }),
      }),
    ],
    [
      "orphan package",
      createDependencySource(workRoot, "npm-orphan", {
        dependencies: baseDependencies,
        lock: buildDependencyLock({
          mathIntegrity,
          helperIntegrity,
          extraPackages: `  orphan@9.9.9:\n    resolution: {integrity: ${mathIntegrity}}`,
          extraSnapshots: "  orphan@9.9.9: {}",
        }),
      }),
    ],
    [
      "overrides",
      createDependencySource(workRoot, "npm-overrides", {
        dependencies: baseDependencies,
        lock: buildDependencyLock({
          mathIntegrity,
          helperIntegrity,
          overrides: "overrides:\n  demo-math: 1.0.0",
        }),
      }),
    ],
    [
      "git dependency",
      createDependencySource(workRoot, "npm-git", {
        dependencies: {
          ...baseDependencies,
          "demo-math": "git+https://example.test/demo-math.git",
        },
        lock: baseLock,
      }),
    ],
    [
      "shadow react",
      createDependencySource(workRoot, "npm-react", {
        dependencies: { ...baseDependencies, react: "1.0.0" },
        lock: baseLock,
      }),
    ],
    [
      "shadow sdk",
      createDependencySource(workRoot, "npm-sdk", {
        dependencies: { ...baseDependencies, "@daydream/sdk": "2.0.0" },
        lock: baseLock,
      }),
    ],
  ];
  for (const [label, sourceDir] of negativeSources) {
    await assert.rejects(
      () =>
        fetchLockedTarballs(
          sourceDir,
          join(workRoot, `npm-reject-${label.replaceAll(" ", "-")}`),
          fetchEnv,
          { transport: requireTransport },
        ),
      Error,
      label,
    );
  }
  await assert.rejects(() =>
    fetchLockedTarballs(positiveSource, join(workRoot, "npm-encoding"), fetchEnv, {
      transport: async (url) => ({
        status: 200,
        headers: { "Content-Encoding": "gzip" },
        body: transportMap.get(url.pathname),
      }),
    }),
  );
  const tamperedMath = Buffer.from(mathTgz);
  tamperedMath[tamperedMath.length - 1] ^= 1;
  await assert.rejects(() =>
    fetchLockedTarballs(positiveSource, join(workRoot, "npm-tampered"), fetchEnv, {
      transport: async (url) => ({
        status: 200,
        headers: {},
        body: url.pathname.includes("demo-math") ? tamperedMath : helperTgz,
      }),
    }),
  );

  const validPackageJson = {
    name: "demo-math",
    version: "1.0.0",
    type: "module",
    main: "index.js",
  };
  const maliciousArchives = [
    [
      "bundled node_modules",
      [
        { name: "package/package.json", data: Buffer.from(JSON.stringify(validPackageJson)) },
        { name: "package/index.js", data: Buffer.from("export const x = 1;\n") },
        { name: "package/node_modules/evil/index.js", data: Buffer.from("export const x = 2;\n") },
      ],
    ],
    [
      "path traversal",
      [
        { name: "package/package.json", data: Buffer.from(JSON.stringify(validPackageJson)) },
        { name: "package/../escape.js", data: Buffer.from("export const x = 1;\n") },
      ],
    ],
    [
      "symlink",
      [
        { name: "package/package.json", data: Buffer.from(JSON.stringify(validPackageJson)) },
        { name: "package/link.js", type: "2", linkname: "../../escape.js" },
      ],
    ],
    [
      "hardlink",
      [
        { name: "package/package.json", data: Buffer.from(JSON.stringify(validPackageJson)) },
        { name: "package/index.js", data: Buffer.from("export const x = 1;\n") },
        { name: "package/hard.js", type: "1", linkname: "package/index.js" },
      ],
    ],
    [
      "PAX linkpath",
      [
        { name: "package/package.json", data: Buffer.from(JSON.stringify(validPackageJson)) },
        {
          name: "package/index.js",
          data: Buffer.from("export const x = 1;\n"),
          pax: { linkpath: "../escape.js" },
        },
      ],
    ],
    [
      "whiteout",
      [
        { name: "package/package.json", data: Buffer.from(JSON.stringify(validPackageJson)) },
        { name: "package/.wh.index.js", data: Buffer.from("x") },
      ],
    ],
  ];
  for (const [label, entries] of maliciousArchives) {
    const tgz = gzipSync(buildTar(entries));
    const integrity = sri512(tgz);
    const slug = label.toLowerCase().replaceAll(" ", "-");
    const sourceDir = createDependencySource(workRoot, `tar-source-${slug}`, {
      dependencies: { "demo-math": "1.0.0" },
      lock: singleDependencyLock("demo-math", "1.0.0", integrity),
    });
    const tarDir = join(workRoot, `tar-bundle-${slug}`);
    writeTarballIndex(tarDir, { "demo-math@1.0.0": tgz });
    assert.throws(
      () => materializeDeps(sourceDir, tarDir, join(workRoot, `tar-deps-${slug}`)),
      label,
    );
  }

  const emoji = "\u{1f600}";
  const maliciousContents = [
    ["bare fetch", [["index.js", 'export function probe() { fetch("/x"); return 1; }\n']]],
    [
      "globalThis eval",
      [["index.js", 'export function probe() { return globalThis["eval"]("1"); }\n']],
    ],
    [
      "constructor",
      [["index.js", 'export function probe() { return (() => {}).constructor("return 1")(); }\n']],
    ],
    [
      "CSS import",
      [
        ["index.js", 'import "./evil.css";\nexport function probe() { return "ok"; }\n'],
        ["evil.css", '@import "x.css";\n.ok { color: var(--colorNeutralForeground1); }\n'],
      ],
    ],
    [
      "CSS URL",
      [
        ["index.js", 'import "./evil.css";\nexport function probe() { return "ok"; }\n'],
        ["evil.css", "body { background: url(https://evil.example/a.png); }\n"],
      ],
    ],
    [
      "escaped CSS import",
      [
        ["index.js", 'import "./evil.css";\nexport function probe() { return "ok"; }\n'],
        [
          "evil.css",
          '@\\69mport "https://evil.example/a.css";\n.ok { color: var(--colorNeutralForeground1); }\n',
        ],
      ],
    ],
    [
      "escaped CSS URL",
      [
        ["index.js", 'import "./evil.css";\nexport function probe() { return "ok"; }\n'],
        ["evil.css", "body { cursor: u\\72l(https://evil.example/a.png); }\n"],
      ],
    ],
    [
      "commented CSS URL",
      [
        ["index.js", 'import "./evil.css";\nexport function probe() { return "ok"; }\n'],
        ["evil.css", "body { cursor: url/*x*/(https://evil.example/a.png); }\n"],
      ],
    ],
    ["raw color JS", [["index.js", 'export function probe() { return "#ff0000"; }\n']]],
    [
      "raw color CSS",
      [
        ["index.js", 'import "./evil.css";\nexport function probe() { return "ok"; }\n'],
        ["evil.css", "body { color: #ff0000; }\n"],
      ],
    ],
    ["emoji", [["index.js", `export function probe() { return "${emoji}"; }\n`]]],
  ];
  const contentIndexTsx = `import { probe } from "demo-math";

export default function Room() {
  return <div className="p-4">{probe()}</div>;
}
`;
  for (const [label, packageFiles] of maliciousContents) {
    const slug = label.toLowerCase().replaceAll(" ", "-");
    const tgz = packageTarball(
      { name: "demo-math", version: "1.0.0", type: "module", main: "index.js" },
      packageFiles,
    );
    const integrity = sri512(tgz);
    const sourceDir = createDependencySource(workRoot, `content-source-${slug}`, {
      dependencies: { "demo-math": "1.0.0" },
      lock: singleDependencyLock("demo-math", "1.0.0", integrity),
      indexTsx: contentIndexTsx,
    });
    const tarDir = join(workRoot, `content-bundle-${slug}`);
    writeTarballIndex(tarDir, { "demo-math@1.0.0": tgz });
    await assert.rejects(
      () =>
        compileMiniAppTree(sourceDir, {
          tarballDir: tarDir,
          depsStageDir: join(workRoot, `content-deps-${slug}`),
        }),
      Error,
      label,
    );
  }
}

async function testWasiPipeline(workRoot, signing) {
  const { parse: parseWat } = await import("@bytecodealliance/jco");
  const preview1CoreWat = `(module
    (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
    (memory (export "memory") 1 4)
    (func (export "sum") (result i32)
      i32.const 0
      i32.const 4
      call $sizes
      drop
      i32.const 42))
`;
  const componentWat = `(component
    (core module $m
      (memory (export "memory") 1 4)
      (func (export "sum") (result i32) i32.const 42))
    (core instance $i (instantiate $m))
    (func $sum (result s32) (canon lift (core func $i "sum")))
    (export "sum" (func $sum)))
`;
  const wasi02CoreWat = `(module
    (import "wasi:clocks/monotonic-clock@0.2.0" "now" (func $now (result i64)))
    (memory (export "memory") 1 4)
    (func (export "probe") (result i32)
      call $now
      drop
      i32.const 1))
`;
  const socketsWat = `(module
    (import "wasi:sockets/tcp@0.2.0" "connect" (func $connect))
    (memory (export "memory") 1 4)
    (func (export "probe") (result i32) i32.const 1))
`;
  const memoryWat = `(module
    (memory (export "memory") 1 1025)
    (func (export "sum") (result i32) i32.const 42))
`;
  const wasiManifest = (version, entry, output) => ({
    wasiVersion: version,
    capabilities: { required: ["kv.storage", "members", "wasi.compute"], optional: [] },
    wasi: {
      modules: [
        {
          kind: entry.endsWith(".wat") ? "wat" : "wasm",
          entry,
          output,
        },
      ],
    },
  });
  const componentBytes = Buffer.from(await parseWat(componentWat));
  const wasi02CoreBytes = Buffer.from(await parseWat(wasi02CoreWat));
  const preview1CoreBytes = Buffer.from(await parseWat(preview1CoreWat));
  assert.deepEqual([...componentBytes.subarray(0, 8)], [0, 97, 115, 109, 13, 0, 1, 0]);
  for (const bytes of [wasi02CoreBytes, preview1CoreBytes]) {
    assert.deepEqual([...bytes.subarray(0, 8)], [0, 97, 115, 109, 1, 0, 0, 0]);
  }

  const positiveCases = [
    [
      "wat-preview1",
      wasiManifest("preview1", "wasi/main.wat", "wasi/main.wasm"),
      { "wasi/main.wat": preview1CoreWat },
      "wasi/main.wasm",
    ],
    [
      "wat-02-component",
      wasiManifest("0.2", "wasi/main.wat", "wasi/main.wasm"),
      { "wasi/main.wat": componentWat },
      "wasi/main.wasm",
    ],
    [
      "wasm-02-component",
      wasiManifest("0.2", "wasi/module.wasm", "wasi/module.wasm"),
      { "wasi/module.wasm": componentBytes },
      "wasi/module.wasm",
    ],
    [
      "wasm-02-core",
      wasiManifest("0.2", "wasi/module.wasm", "wasi/module.wasm"),
      { "wasi/module.wasm": wasi02CoreBytes },
      "wasi/module.wasm",
    ],
    [
      "wasm-preview1-core",
      wasiManifest("preview1", "wasi/module.wasm", "wasi/module.wasm"),
      { "wasi/module.wasm": preview1CoreBytes },
      "wasi/module.wasm",
    ],
  ];
  for (const [label, manifest, extraFiles, outputPath] of positiveCases) {
    const sourceDir = createDemoTree(workRoot, `wasi-${label}`, {
      manifest,
      extraFiles,
    });
    const portable = await compileMiniAppTree(sourceDir);
    ForgePortableBuildOutputSchema.parse(portable);
    const wasmAsset = portable.files.find((file) => file.path === outputPath);
    assert.equal(wasmAsset?.kind, "wasm");
    const signed = await signAndVerify(portable, BUILD_CONTEXT, signing);
    const packedWasm = signed.unpacked.files.get(outputPath);
    assert(packedWasm);
    assert.deepEqual([...packedWasm.subarray(0, 8)], [0, 97, 115, 109, 1, 0, 0, 0]);
    assert.equal(signed.verifiedPackage.wasiVersion, manifest.wasiVersion);
  }

  const invalidPrefix = "wasi-invalid";
  const randomHeader = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]);
  const randomTree = createDemoTree(workRoot, `${invalidPrefix}-header-02`, {
    manifest: wasiManifest("0.2", "wasi/module.wasm", "wasi/module.wasm"),
    extraFiles: { "wasi/module.wasm": randomHeader },
  });
  await assert.rejects(() => compileMiniAppTree(randomTree));
  const componentHeaderTree = createDemoTree(workRoot, `${invalidPrefix}-component-preview1`, {
    manifest: wasiManifest("preview1", "wasi/module.wasm", "wasi/module.wasm"),
    extraFiles: { "wasi/module.wasm": componentBytes },
  });
  await assert.rejects(() => compileMiniAppTree(componentHeaderTree));
  const malformedPortable = {
    formatVersion: 1,
    appManifest: {
      ...JSON.parse(
        readFileSync(join(repoRoot, "templates/miniapp-starter/manifest.json"), "utf8"),
      ),
      slug: "demo-room",
      version: "1.0.0",
      name: "demo-room",
      description: "演示房间",
      summary: "演示房间",
      author: "测试成员",
      roomCode: "DEMO",
      ...wasiManifest("0.2", "wasi/module.wasm", "wasi/module.wasm"),
    },
    files: [
      {
        path: "entry.js",
        kind: "js",
        base64: Buffer.from("export default () => null;").toString("base64"),
      },
      {
        path: "wasi/module.wasm",
        kind: "wasm",
        base64: Buffer.from([0, 97, 115, 109, 1, 0, 0, 1]).toString("base64"),
      },
    ],
  };
  await assert.rejects(() => freeze(Buffer.from(JSON.stringify(malformedPortable)), BUILD_CONTEXT));

  const noneWithWasi = createDemoTree(workRoot, `${invalidPrefix}-none`, {
    manifest: {
      wasiVersion: "none",
      capabilities: { required: ["kv.storage", "members"], optional: [] },
      wasi: { modules: [{ kind: "wat", entry: "wasi/main.wat", output: "wasi/main.wasm" }] },
    },
    extraFiles: { "wasi/main.wat": preview1CoreWat },
  });
  await assert.rejects(() => compileMiniAppTree(noneWithWasi));

  const missingCapability = createDemoTree(workRoot, `${invalidPrefix}-capability`, {
    manifest: {
      wasiVersion: "0.2",
      capabilities: { required: ["kv.storage", "members"], optional: [] },
      wasi: { modules: [{ kind: "wat", entry: "wasi/main.wat", output: "wasi/main.wasm" }] },
    },
    extraFiles: { "wasi/main.wat": componentWat },
  });
  await assert.rejects(() => compileMiniAppTree(missingCapability));

  const socketsTree = createDemoTree(workRoot, `${invalidPrefix}-sockets`, {
    manifest: wasiManifest("0.2", "wasi/main.wat", "wasi/main.wasm"),
    extraFiles: { "wasi/main.wat": socketsWat },
  });
  const socketsPortable = await compileMiniAppTree(socketsTree);
  await assert.rejects(
    () => freeze(Buffer.from(JSON.stringify(socketsPortable)), BUILD_CONTEXT),
    /UNSUPPORTED_WASI_IMPORT/,
  );

  const memoryTree = createDemoTree(workRoot, `${invalidPrefix}-memory`, {
    manifest: wasiManifest("preview1", "wasi/main.wat", "wasi/main.wasm"),
    extraFiles: { "wasi/main.wat": memoryWat },
  });
  const memoryPortable = await compileMiniAppTree(memoryTree);
  await assert.rejects(
    () => freeze(Buffer.from(JSON.stringify(memoryPortable)), BUILD_CONTEXT),
    /MEMORY_LIMIT_EXCEEDED/,
  );

  const oversized = Buffer.alloc(4 * 1024 * 1024 + 1);
  oversized.set([0, 97, 115, 109, 1, 0, 0, 0], 0);
  const oversizedTree = createDemoTree(workRoot, `${invalidPrefix}-oversized`, {
    manifest: wasiManifest("preview1", "wasi/module.wasm", "wasi/module.wasm"),
    extraFiles: { "wasi/module.wasm": oversized },
  });
  await assert.rejects(() => compileMiniAppTree(oversizedTree));
}
async function startForgeApiMock() {
  const gitOrigin = "https://git.example.test";
  const oidc = createActionsOidc();
  const workflow = readFileSync(join(repoRoot, "deploy/forgejo/release.yml"));
  const issuer = `${gitOrigin}/api/actions`;
  const state = {
    users: new Map([["alice", { id: "101", login: "alice" }]]),
    repository: {
      id: "9001",
      name: "demo-room",
      owner: { id: "101", login: "alice" },
      default_branch: "main",
    },
    tagProtections: [{ name_pattern: "v*" }],
    workflow,
    tagSha: SOURCE_COMMIT_SHA,
    tasks: [{ id: "77", run_number: "7", status: "success" }],
    run: {
      id: "1",
      index_in_repo: "7",
      commit_sha: SOURCE_COMMIT_SHA,
      workflow_id: "release.yml",
      status: "running",
      repository: { id: "9001" },
      trigger_user: { id: "101" },
    },
    jobs: [{ id: "501", repo_id: "9001", attempt: "1", task_id: "77", status: "running" }],
    dynamicRepos: new Map(),
    nextRepoId: 9002,
    conflictRepoId: "9001",
    collaboratorPermission: null,
    contentStatus: 201,
    tagProtectionPostStatus: 201,
    onRepositoryGet: null,
  };
  const calls = [];
  function repositoryFor(owner, name) {
    if (state.repository.owner.login === owner && state.repository.name === name) {
      return state.repository;
    }
    return state.dynamicRepos.get(`${owner}/${name}`);
  }
  const started = await startHttpServer(async ({ method, url, headers, body }) => {
    const payload = body.length ? JSON.parse(body.toString("utf8")) : undefined;
    calls.push({ method, path: url.pathname, search: url.search, headers, body: payload });
    if (method === "GET" && url.pathname === "/api/actions/.well-known/openid-configuration") {
      return jsonReply({ issuer, jwks_uri: `${issuer}/jwks` });
    }
    if (method === "GET" && url.pathname === "/api/actions/jwks") {
      return jsonReply({ keys: [oidc.jwk] });
    }
    const segments = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
    if (segments[0] !== "api" || segments[1] !== "v1") {
      return jsonReply({ message: "not found" }, 404);
    }
    if (method === "GET" && segments[2] === "users" && segments.length === 4) {
      const user = state.users.get(segments[3]);
      return user ? jsonReply(user) : emptyReply(404);
    }
    if (method === "GET" && url.pathname === "/api/v1/admin/actions/runners/jobs") {
      return jsonReply(state.jobs);
    }
    if (method === "GET" && segments[2] === "repositories" && segments.length === 4) {
      const repo = [state.repository, ...state.dynamicRepos.values()].find(
        (item) => item.id === segments[3],
      );
      if (!repo) return emptyReply(404);
      if (state.onRepositoryGet) await state.onRepositoryGet(repo);
      return jsonReply(repo);
    }
    if (
      method === "POST" &&
      segments[2] === "admin" &&
      segments[3] === "users" &&
      segments[5] === "repos" &&
      segments.length === 6
    ) {
      const login = segments[4];
      const user = state.users.get(login);
      if (!user) return emptyReply(404);
      const name = payload?.name;
      if (typeof name !== "string") return emptyReply(422);
      let id;
      if (name === "conflict-room") id = state.conflictRepoId;
      else {
        id = String(state.nextRepoId);
        state.nextRepoId += 1;
      }
      const repo = {
        id,
        name,
        owner: { id: user.id, login: user.login },
        default_branch: "main",
      };
      state.dynamicRepos.set(`${login}/${name}`, repo);
      return jsonReply(repo, 201);
    }
    if (segments[2] === "repos" && segments.length >= 5) {
      const owner = segments[3];
      const name = segments[4];
      const repo = repositoryFor(owner, name);
      if (!repo) return emptyReply(404);
      const rest = segments.slice(5);
      if (method === "POST" && rest.length === 1 && rest[0] === "contents") {
        return emptyReply(state.contentStatus);
      }
      if (rest.length === 1 && rest[0] === "tag_protections") {
        if (method === "GET") return jsonReply(state.tagProtections);
        if (method === "POST") {
          if (state.tagProtectionPostStatus === 201) state.tagProtections.push(payload);
          return emptyReply(state.tagProtectionPostStatus);
        }
      }
      if (method === "DELETE" && rest.length === 0) {
        state.dynamicRepos.delete(`${owner}/${name}`);
        return emptyReply(204);
      }
      if (method === "GET" && rest.length === 2 && rest[0] === "actions" && rest[1] === "tasks") {
        return jsonReply({
          workflow_runs: state.tasks,
          total_count: String(state.tasks.length),
        });
      }
      if (method === "GET" && rest.length === 3 && rest[0] === "actions" && rest[1] === "runs") {
        return rest[2] === state.run.id ? jsonReply(state.run) : emptyReply(404);
      }
      if (method === "GET" && rest.length === 2 && rest[0] === "tags") {
        return jsonReply({ commit: { sha: state.tagSha } });
      }
      if (method === "GET" && rest.join("/") === "raw/.forgejo/workflows/release.yml") {
        return {
          status: 200,
          headers: { "Content-Type": "text/plain" },
          body: state.workflow,
        };
      }
      if (
        method === "GET" &&
        rest.length === 3 &&
        rest[0] === "collaborators" &&
        rest[2] === "permission"
      ) {
        return state.collaboratorPermission
          ? jsonReply(state.collaboratorPermission)
          : emptyReply(404);
      }
    }
    return jsonReply({ message: "not found" }, 404);
  });
  return {
    ...started,
    close: () => closeServer(started.server),
    oidc,
    state,
    calls,
    token(claims) {
      return oidc.token({ gitOrigin, ...claims });
    },
  };
}

function buildContextJwt(mock, overrides = {}) {
  return mock.token({
    repository: "alice/demo-room",
    ref: "refs/tags/v1.0.0",
    sha: SOURCE_COMMIT_SHA,
    actor: "alice",
    runNumber: 7,
    runId: 1,
    runAttempt: 1,
    ...overrides,
  });
}

async function exerciseBuildContextSuite({ app, mock, db, config }) {
  const validJob = {
    id: "501",
    repo_id: "9001",
    attempt: "1",
    task_id: "77",
    status: "running",
  };
  mock.state.jobs = [validJob];
  mock.state.tasks = [{ id: "77", run_number: "7", status: "success" }];
  mock.state.run = {
    id: "1",
    index_in_repo: "7",
    commit_sha: SOURCE_COMMIT_SHA,
    workflow_id: "release.yml",
    status: "running",
    repository: { id: "9001" },
    trigger_user: { id: "101" },
  };
  mock.state.tagSha = SOURCE_COMMIT_SHA;
  const endpoint = "/api/v1/internal/catalog/build-context";
  const authHeaders = (extra = {}) => ({
    Authorization: `Bearer ${buildContextJwt(mock)}`,
    "X-Catalog-Service": INBOUND_TOKEN,
    ...extra,
  });
  for (const service of [undefined, "x".repeat(40)]) {
    const headers = { Authorization: `Bearer ${buildContextJwt(mock)}` };
    if (service !== undefined) headers["X-Catalog-Service"] = service;
    const response = await app.request(endpoint, { headers });
    assert.equal(response.status, 403);
  }
  for (const browserHeader of [
    { "Sec-Fetch-Mode": "cors" },
    { Origin: config.appOrigin },
    { Cookie: "a=1" },
  ]) {
    const response = await app.request(endpoint, {
      headers: authHeaders(browserHeader),
    });
    assert.notEqual(response.status, 200);
    assert.equal(response.status, 403);
  }
  const valid = await app.request(endpoint, { headers: authHeaders() });
  assert.equal(valid.status, 200);
  const context = ForgeBuildContextSchema.parse(await valid.json());
  assert.deepEqual(context, {
    instanceId: INSTANCE_ID,
    kid: KID,
    sourceId: "self",
    localAppUuid: LOCAL_APP_UUID,
    immutableRepoId: "9001",
    slug: "demo-room",
    version: "1.0.0",
    sourceCommitSha: SOURCE_COMMIT_SHA,
    builderDigest: BUILDER_DIGEST,
  });
  assert.equal(context.builderDigest, BUILDER_DIGEST);
  assert.equal(context.localAppUuid, LOCAL_APP_UUID);
  assert.equal(context.immutableRepoId, "9001");
  assert.equal(context.slug, "demo-room");
  assert.equal(context.version, "1.0.0");
  assert.equal(context.sourceCommitSha, SOURCE_COMMIT_SHA);

  for (const jobs of [[], [{ ...validJob, status: "waiting" }]]) {
    mock.state.jobs = jobs;
    const response = await app.request(endpoint, { headers: authHeaders() });
    assert.equal(response.status, 409);
    assert.equal((await response.json()).error.code, "AMBIGUOUS_OR_MISSING_PRODUCER_JOB");
  }
  mock.state.jobs = [validJob];

  mock.state.repository.owner.id = "202";
  try {
    const response = await app.request(endpoint, { headers: authHeaders() });
    assert.equal(response.status, 403);
  } finally {
    mock.state.repository.owner.id = "101";
  }
  mock.state.onRepositoryGet = async () => {
    await db.execute(
      sql`update forge_principals set forge_id=202 where instance_id=${INSTANCE_ID} and user_id=${ALICE_ID}`,
    );
  };
  try {
    const response = await app.request(endpoint, { headers: authHeaders() });
    assert.equal(response.status, 403);
  } finally {
    mock.state.onRepositoryGet = null;
    await db.execute(
      sql`update forge_principals set forge_id=101 where instance_id=${INSTANCE_ID} and user_id=${ALICE_ID}`,
    );
  }
}

async function testFetchBuildContext(context) {
  let mode = "valid";
  const local = await startHttpServer(({ url }) => {
    if (url.pathname !== "/api/v1/internal/catalog/build-context") {
      return jsonReply({ message: "not found" }, 404);
    }
    if (mode === "encoding") {
      return {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Content-Encoding": "gzip",
        },
        body: JSON.stringify(context),
      };
    }
    if (mode === "invalid-drift") {
      return jsonReply({ ...context, builderDigest: "sha256:drift" });
    }
    if (mode === "drift") {
      return jsonReply({ ...context, builderDigest: `sha256:${"d".repeat(64)}` });
    }
    return jsonReply(context);
  });
  const originalRequest = https.request;
  https.request = (input, options, callback) => {
    const url = input instanceof URL ? input : new URL(String(input));
    return httpRequest(
      {
        hostname: "127.0.0.1",
        port: local.port,
        path: `${url.pathname}${url.search}`,
        method: options?.method ?? "GET",
        headers: options?.headers,
        signal: options?.signal,
      },
      callback,
    );
  };
  syncBuiltinESMExports();
  try {
    const ingest = new URL("https://ingest.example.test");
    mode = "valid";
    const got = await fetchBuildContext(ingest, "actions-jwt", "service-token");
    assert.deepEqual(got, context);
    mode = "encoding";
    await assert.rejects(
      () => fetchBuildContext(ingest, "actions-jwt", "service-token"),
      /content encoding/i,
    );
    mode = "invalid-drift";
    await assert.rejects(() => fetchBuildContext(ingest, "actions-jwt", "service-token"));
    mode = "drift";
    const drifted = await fetchBuildContext(ingest, "actions-jwt", "service-token");
    assert.notEqual(drifted.builderDigest, BUILDER_DIGEST);
    // The executor binds the fetched context to BUILDER_IMAGE_DIGEST before freezing.
    const verifyDrift = (value) => {
      if (value.builderDigest !== BUILDER_DIGEST) throw Error("BUILDER_DIGEST_DRIFT");
    };
    assert.throws(() => verifyDrift(drifted), /BUILDER_DIGEST_DRIFT/);
  } finally {
    https.request = originalRequest;
    syncBuiltinESMExports();
    await closeServer(local.server);
  }
}

async function testBuildContextAndFetch(workRoot, signing) {
  const uploadDir = join(workRoot, "pglite-uploads");
  mkdirSync(uploadDir, { recursive: true });
  const config = makeAppConfig("pglite://memory", uploadDir);
  const handle = createMemoryDatabase();
  const mock = await startForgeApiMock();
  try {
    await migratePgliteHandle(handle, config);
    await seedForgeDatabase(handle.db, config);
    const stack = createApiStack({
      db: handle.db,
      config,
      mock,
      signing,
      uploadDir,
    });
    await exerciseBuildContextSuite({
      app: stack.app,
      mock,
      db: handle.db,
      config,
    });
  } finally {
    await mock.close();
    await handle.close();
  }
  await testFetchBuildContext(BUILD_CONTEXT);
}

async function testCompiledCssGuards(workRoot) {
  const starterDir = join(workRoot, "starter-template");
  cpSync(join(repoRoot, "templates/miniapp-starter"), starterDir, { recursive: true });
  const starterPortable = await compileMiniAppTree(starterDir);
  const starterCssAsset = starterPortable.files.find((file) => file.path === "style.css");
  assert(starterCssAsset?.kind === "css");
  await guardCompiledCss(
    Buffer.from(starterCssAsset.base64, "base64").toString("utf8"),
    "style.css",
  );

  const utilitiesDir = createDemoTree(workRoot, "starter-utilities", {
    indexTsx: STARTER_UTILITIES_TSX,
  });
  const utilitiesPortable = await compileMiniAppTree(utilitiesDir);
  const utilitiesCssAsset = utilitiesPortable.files.find((file) => file.path === "style.css");
  assert(utilitiesCssAsset?.kind === "css");
  const utilitiesCss = Buffer.from(utilitiesCssAsset.base64, "base64").toString("utf8");
  for (const snippet of [
    "p-4",
    "text-lg",
    "font-semibold",
    "flex",
    "gap-2",
    "rounded-md",
    "border",
    "shadow-xs",
  ]) {
    assert(utilitiesCss.includes(snippet), `compiled CSS must include ${snippet}`);
  }
  await guardCompiledCss(utilitiesCss, "style.css");

  const composedDir = createDemoTree(workRoot, "composed-utilities", {
    indexTsx: `export default function Room() {
  return <div className="bg-gradient-to-r from-primary to-transparent ring-2 ring-primary blur-sm md:flex sm:grid-cols-2 shadow-xs font-semibold" />;
}
`,
  });
  const composedPortable = await compileMiniAppTree(composedDir);
  const composedCssAsset = composedPortable.files.find((file) => file.path === "style.css");
  assert(composedCssAsset?.kind === "css");
  const composedCss = Buffer.from(composedCssAsset.base64, "base64").toString("utf8");
  await guardCompiledCss(composedCss, "style.css");
}

async function testCssDirectiveGuards(workRoot) {
  const safeDir = createDemoTree(workRoot, "css-icon-ref", {
    extraFiles: { "style.css": "path { fill: url(#icon-id); }\n" },
  });
  const safePortable = await compileMiniAppTree(safeDir);
  const safeCssAsset = safePortable.files.find((file) => file.path === "style.css");
  assert(safeCssAsset?.kind === "css");
  const safeCss = Buffer.from(safeCssAsset.base64, "base64").toString("utf8");
  assert(safeCss.includes("url(#icon-id)"));
  const localImportDir = createDemoTree(workRoot, "css-local-import", {
    indexTsx: `import "./extra.css";

export default function Room() {
  return <svg><path d="M0 0" /></svg>;
}
`,
    extraFiles: { "extra.css": "path { fill: url(#icon-id); }\n" },
  });
  const localImportPortable = await compileMiniAppTree(localImportDir);
  const localImportCssAsset = localImportPortable.files.find((file) => file.path === "style.css");
  assert(localImportCssAsset?.kind === "css");
  const localImportCss = Buffer.from(localImportCssAsset.base64, "base64").toString("utf8");
  assert(localImportCss.includes("url(#icon-id)"));
  const externalImportDir = createDemoTree(workRoot, "css-local-import-url", {
    indexTsx: `import "./extra.css";

export default function Room() {
  return <div />;
}
`,
    extraFiles: { "extra.css": "body { background: url(https://evil.example/a.png); }\n" },
  });
  await assert.rejects(() => compileMiniAppTree(externalImportDir), /CSS-URL/);
  const directives = [
    ...["\r\n", "\r", "\f"].flatMap((newline) => [
      [`@\\69${newline}mport "https://invalid.example/a.css";`, /CSS-IMPORT/],
      [`body { cursor: u\\72${newline}l(https://invalid.example/a.png); }`, /CSS-URL/],
    ]),
    ['@\\69mport "https://evil.example/a.css";', /CSS-IMPORT/],
    ["body { cursor: u\\72l(https://evil.example/a.png); }", /CSS-URL/],
    ["body { cursor: url/*x*/(https://evil.example/a.png); }", /CSS-URL/],
  ];
  for (const [index, [css, pattern]] of directives.entries()) {
    const dir = createDemoTree(workRoot, `css-local-${index}`, {
      extraFiles: { "style.css": `${css}\n` },
    });
    await assert.rejects(() => compileMiniAppTree(dir), pattern);
  }
}

async function testEscapedCssGuards() {
  const escapedCss = [
    ".x { cOlor: #ff0000; }",
    ".x { c\\4Flor: #ff0000; }",
    ".x { bAcKgRoUnD: #ff0000; }",
    "--\\74w-gradient-stops: #ff0000, #00ff00;\n@layer utilities { .x { background-image: linear-gradient(var(--tw-gradient-stops)); } }",
    "--\\74w-ring-shadow: 0 0 20px #ff0000;\n@layer utilities { .x { box-shadow: var(--tw-inset-shadow), var(--tw-inset-ring-shadow), var(--tw-ring-offset-shadow), var(--tw-ring-shadow), var(--tw-shadow); } }",
    "--\\74w-blur: drop-shadow(0 0 10px #ff0000);\n@layer utilities { .x { filter: var(--tw-blur, ); } }",
    ":root, :host { --\\63olorNeutralBackground1: #ff0000; }",
    "@layer theme { :root, :host { --\\63olorNeutralBackground1: #ff0000; } }",
    ".x { c\\6flor: #ff0000; }",
    ".x { b\\61ckground: #ff0000; }",
    ".x { b\\61 ckground: #ff0000; }",
    ".x { b\\000061ckground: #ff0000; }",
    '@property --\\63olorNeutralBackground1 { syntax: "*"; inherits: false; initial-value: #ff0000; }',
  ];
  for (const css of escapedCss) {
    await assert.rejects(() => guardCompiledCss(css, "escaped.css"), /USE-TOKEN/, css);
  }
}

async function testCssAstAndGitPolicy(demoCss) {
  for (const snippet of [
    ".md\\:flex",
    "shadow-xs",
    "font-semibold",
    "p-4",
    "text-lg",
    "--dh-safe-top",
  ]) {
    assert(demoCss.includes(snippet), `compiled CSS must include ${snippet}`);
  }
  await guardCompiledCss(demoCss, "style.css");
  const cssNegatives = [
    [":root, :host { --colorNeutralBackground1: #ff0000 }", /USE-TOKEN/],
    [":root { --fontSizeBase300: 99px }", /USE-TOKEN/],
    ["div { color: #336699 }", /USE-TOKEN/],
    ["div { background: rgb(1, 2, 3) }", /USE-TOKEN/],
    ["div { font-size: 23px }", /USE-TOKEN/],
    [".evil { --tw-font-weight: 900 }", /USE-TOKEN/],
    [".evil { --tw-shadow-color: #ff0000 }", /USE-TOKEN/],
    [
      '@property --tw-shadow-color { syntax: "*"; inherits: false; initial-value: #ff0000; }',
      /USE-TOKEN/,
    ],
    ['@import "x.css";', /CSS-IMPORT/],
    ["div { background: url(https://evil.example/a.png); }", /CSS-URL/],
    ["@layer utilities { :root, :host { --colorNeutralBackground1: #ff0000; } }", /USE-TOKEN/],
    ["div { background: \\75 rl(https://evil.example.test/x); }", /CSS-URL/],
    [`div { content: "${"\u{1f600}"}"; }`, /ZERO-EMOJI/],
  ];
  for (const [css, pattern] of cssNegatives) {
    await assert.rejects(() => guardCompiledCss(css, "invalid.css"), pattern);
  }
  const invalidTwDeclarations = [
    "--tw-gradient-stops: #ff0000, #00ff00",
    "--tw-ring-shadow: 0 0 20px #ff0000",
    "--tw-inset-ring-shadow: inset 0 0 12px #ff0000",
    "--tw-ring-offset-shadow: 0 0 0 4px #ff0000",
    "--tw-blur: drop-shadow(0 0 10px #ff0000)",
    "--tw-backdrop-blur: drop-shadow(0 0 10px #ff0000)",
    "--tw-drop-shadow: #ff0000",
  ];
  for (const declaration of invalidTwDeclarations) {
    await assert.rejects(
      () => guardCompiledCss(`.evil { ${declaration} }`, "invalid.css"),
      /USE-TOKEN/,
      `top-level ${declaration}`,
    );
    await assert.rejects(
      () => guardCompiledCss(`@layer utilities { .evil { ${declaration} } }`, "invalid.css"),
      /USE-TOKEN/,
      `layer ${declaration}`,
    );
  }
  await assert.rejects(
    () => guardCompiledCss(".user { --tw-font-weight: var(--fontWeightSemibold); }", "invalid.css"),
    /USE-TOKEN/,
  );
  const legacyPayloadWithAsset = {
    manifest: JSON.parse(
      readFileSync(join(repoRoot, "templates/miniapp-starter/manifest.json"), "utf8"),
    ),
    item: { slug: "demo-room", version: "1.0.0" },
    files: [
      {
        path: "entry.js",
        kind: "asset",
        base64: Buffer.from("export default () => null;").toString("base64"),
      },
    ],
  };
  await assert.rejects(
    () => freeze(Buffer.from(JSON.stringify(legacyPayloadWithAsset)), BUILD_CONTEXT),
    /Portable build output required/,
  );

  inspectBundleAst("const obj = { fetch: () => 1 }; export default obj.fetch();", "safe-fetch.tsx");
  inspectBundleAst("const width = window.innerWidth; export default width;", "safe-window.tsx");
  inspectBundleAst('const el = window.document.createElement("div");', "safe-dom.tsx");
  inspectBundleAst(
    'const icon = globalThis.__runtime["@daydream/ui"].createFluentIcon;',
    "entry.js",
    { compiled: true },
  );
  const astNegatives = [
    ["bare fetch", 'fetch("/x");', {}],
    ["sendBeacon", 'navigator.sendBeacon("/x");', {}],
    ["indexed sendBeacon", 'navigator["sendBeacon"]("/x");', {}],
    ["global alias", "const g = globalThis; g.fetch();", {}],
    ["destructured fetch", "const { fetch: f } = window;", {}],
    ["computed fetch", 'globalThis["fe" + "tch"]("/x");', {}],
    ["reflect get", 'Reflect.get(globalThis, "fetch");', {}],
    ["frames fetch", "frames.fetch();", {}],
    ["constructor", '(() => {}).constructor("return 1")();', {}],
    ["dynamic import", 'const load = () => import("./x");', {}],
    ["require", 'require("fs");', {}],
    ["evil runtime", 'globalThis.__runtime["evil"];', { compiled: true }],
  ];
  for (const [name, code, options] of astNegatives) {
    assert.throws(() => inspectBundleAst(code, `${name}.tsx`, options), /FORBIDDEN_API/, name);
  }
  const b2Negatives = [
    '(() => {})[("constructor")]("return this")();',
    'navigator[("sendBeacon")]("/x");',
    'const { [("constructor")]: C } = () => {};',
    'const { [("fetch")]: f } = obj;',
    'const F = (() => {})["con" + "structor"];',
    'const { ["con" + "structor"]: C } = () => {};',
    'const k = "constructor"; const F = (() => {})[k];',
    'navigator["send" + "Beacon"]("/x");',
    "const g = window.document.defaultView;",
    "const g = document.defaultView;",
    "const w = iframe.contentWindow;",
  ];
  for (const code of b2Negatives) {
    for (const compiled of [false, true]) {
      assert.throws(
        () => inspectBundleAst(code, "entry.js", { compiled }),
        /FORBIDDEN_API/,
        `${compiled ? "compiled" : "source"} must reject ${code}`,
      );
    }
  }

  for (const prefix of ["refs/heads/feat/", "refs/heads/main", "refs/tags/v"]) {
    const parsed = credentialSchema.parse({
      mode: "write",
      allowedRefPrefix: prefix,
    });
    assert.equal(parsed.allowedRefPrefix, prefix);
    assert.equal(parsed.mode, "write");
    assert.equal(parsed.ttlSeconds, 300);
  }
  for (const rejected of ["refs/heads/", "refs/tags/"]) {
    assert.equal(
      credentialSchema.safeParse({ mode: "write", allowedRefPrefix: rejected }).success,
      false,
    );
  }
  assert.equal(credentialSchema.safeParse({ mode: "write" }).success, false);
  assert.equal(
    credentialSchema.safeParse({ mode: "read", allowedRefPrefix: "refs/heads/main" }).success,
    false,
  );
  assert.equal(credentialSchema.safeParse({ mode: "read" }).success, true);

  const zero40 = "0".repeat(40);
  const zero64 = "0".repeat(64);
  assert.deepEqual(
    parseReceiveCommands(
      receivePack(pktLine("1".repeat(40), "2".repeat(40), "refs/heads/main", "report-status")),
      "refs/heads/main",
    ),
    ["refs/heads/main"],
  );
  assert.throws(() =>
    parseReceiveCommands(
      receivePack(pktLine("1".repeat(40), "2".repeat(40), "refs/heads/main-evil", "report-status")),
      "refs/heads/main",
    ),
  );
  assert.throws(() =>
    parseReceiveCommands(
      receivePack(pktLine("1".repeat(40), zero40, "refs/heads/main", "report-status")),
      "refs/heads/main",
    ),
  );
  for (const tag of ["refs/tags/v1.0.0", "refs/tags/v2.0.0-beta.1"]) {
    assert.deepEqual(
      parseReceiveCommands(
        receivePack(pktLine(zero40, "3".repeat(40), tag, "report-status")),
        "refs/tags/v",
      ),
      [tag],
    );
  }
  for (const [oldOid, newOid, ref] of [
    ["3".repeat(40), "4".repeat(40), "refs/tags/v1.0.0"],
    ["3".repeat(40), zero40, "refs/tags/v1.0.0"],
    [zero40, zero40, "refs/tags/v1.0.0"],
    [zero40, "3".repeat(40), "refs/tags/v01.0.0"],
    [zero40, "3".repeat(40), "refs/tags/v1.0.0-.foo"],
    [zero40, "3".repeat(40), "refs/tags/v1.0.0-foo."],
    [zero40, "3".repeat(40), "refs/tags/vbad"],
  ]) {
    assert.throws(() =>
      parseReceiveCommands(
        receivePack(pktLine(oldOid, newOid, ref, "report-status")),
        "refs/tags/v",
      ),
    );
  }
  assert.throws(() =>
    parseReceiveCommands(
      receivePack(
        pktLine(zero40, "3".repeat(40), "refs/heads/feat/x", "report-status"),
        pktLine(zero40, "4".repeat(40), "refs/heads/feat/x"),
      ),
      "refs/heads/feat/",
    ),
  );
  assert.throws(() =>
    parseReceiveCommands(
      receivePack(pktLine(zero40, "3".repeat(64), "refs/heads/feat/mixed", "report-status")),
      "refs/heads/feat/",
    ),
  );
  assert.throws(() =>
    parseReceiveCommands(
      receivePack(pktLine(zero64, "3".repeat(40), "refs/heads/feat/mixed", "report-status")),
      "refs/heads/feat/",
    ),
  );
}
async function testPostgresSuite(workRoot, signing, demo) {
  const baseUrl = new URL(process.env.TEST_DATABASE_URL);
  assert.equal(baseUrl.hostname, "127.0.0.1");
  assert.equal(baseUrl.pathname, "/daydream_test");
  assert.equal(baseUrl.search, "");
  assert.equal(baseUrl.hash, "");
  const admin = new PgClient({ connectionString: baseUrl.href });
  await admin.connect();
  const dbName = `forge_pipe_${randomBytes(8).toString("hex")}`;
  await admin.query(`CREATE DATABASE "${dbName}"`);
  const tempUrl = new URL(baseUrl.href);
  tempUrl.pathname = `/${dbName}`;
  let handle;
  let mock;
  try {
    const serverVersion = await admin.query("SHOW server_version_num");
    assert.match(serverVersion.rows[0].server_version_num, /^17/);
    const uploadDir = join(workRoot, "pg-uploads");
    mkdirSync(uploadDir, { recursive: true });
    const config = makeAppConfig(tempUrl.href, uploadDir);
    handle = createDatabase(tempUrl.href);
    await handle.migrate(config);
    await seedForgeDatabase(handle.db, config);
    mock = await startForgeApiMock();
    const publishedObjects = [];
    const publishObject = async (orgId, slug, version, digest, bytes) => {
      assert.equal(orgId, "501");
      assert.equal(slug, "demo-room");
      assert.equal(version, "1.0.0");
      assert.equal(sha256Hex(bytes), digest);
      publishedObjects.push({ orgId, slug, version, digest, bytes });
    };
    const stack = createApiStack({
      db: handle.db,
      config,
      mock,
      signing,
      uploadDir,
      publishObject,
    });
    const nativeToken = randomBytes(32).toString("base64url");
    assert.match(nativeToken, /^[\w-]{43}$/);
    await handle.db.execute(
      sql`insert into sessions(user_id, channel, session_epoch, token_digest, expires_at, absolute_expires_at) values(${ALICE_ID}, 'native_rust', 0, ${sha256Hex(nativeToken)}, now()+interval '1 hour', now()+interval '24 hours')`,
    );
    const nativeHeaders = {
      Authorization: `Bearer ${nativeToken}`,
      "X-Daydream-Client": "native-rust/2",
      "Content-Type": "application/json",
    };
    const createdResponse = await stack.app.request("/api/v1/forgejo/repos", {
      method: "POST",
      headers: nativeHeaders,
      body: JSON.stringify({
        slug: "created-room",
        description: "新建房间",
        visibility: "private",
        template: "starter",
      }),
    });
    assert.equal(createdResponse.status, 201);
    assert.deepEqual(await createdResponse.json(), {
      ok: true,
      data: {
        immutableRepoId: "9002",
        owner: "alice",
        repoName: "created-room",
        cloneUrlHttps: "https://git.example.test/alice/created-room.git",
        defaultBranch: "main",
      },
    });
    const repoRows = await rows(
      handle.db,
      sql`select immutable_repo_id::text as id, slug from forge_repositories where instance_id=${INSTANCE_ID} and slug='created-room'`,
    );
    assert.deepEqual(repoRows, [{ id: "9002", slug: "created-room" }]);
    const identityRows = await rows(
      handle.db,
      sql`select app_slug, trusted_source_id, immutable_upstream_app_id from app_identities where instance_id=${INSTANCE_ID} and app_slug='created-room'`,
    );
    assert.deepEqual(identityRows, [
      {
        app_slug: "created-room",
        trusted_source_id: "self",
        immutable_upstream_app_id: "9002",
      },
    ]);
    assert(
      mock.calls.some(
        (call) =>
          call.method === "POST" &&
          call.path === "/api/v1/repos/alice/created-room/tag_protections",
      ),
    );

    const conflictMarker = mock.calls.length;
    const conflictResponse = await stack.app.request("/api/v1/forgejo/repos", {
      method: "POST",
      headers: nativeHeaders,
      body: JSON.stringify({
        slug: "conflict-room",
        description: "冲突房间",
        visibility: "private",
        template: "starter",
      }),
    });
    assert.equal(conflictResponse.status, 503);
    const conflictCalls = mock.calls.slice(conflictMarker);
    assert(
      !conflictCalls.some(
        (call) => call.method === "DELETE" && call.path === "/api/v1/repos/alice/conflict-room",
      ),
      "DB failure must retain the remote repository",
    );
    const conflictRows = await rows(
      handle.db,
      sql`select 1 from forge_repositories where instance_id=${INSTANCE_ID} and slug='conflict-room' union all select 1 from app_identities where instance_id=${INSTANCE_ID} and app_slug='conflict-room'`,
    );
    assert.equal(conflictRows.length, 0);
    const create = (slug) =>
      stack.app.request("/api/v1/forgejo/repos", {
        method: "POST",
        headers: nativeHeaders,
        body: JSON.stringify({ slug }),
      });
    const beforeRetry = mock.calls.length;
    assert.equal((await create("bad_Name")).status, 400);
    mock.state.contentStatus = 503;
    assert.equal((await create("resume-test")).status, 503);
    mock.state.contentStatus = 201;
    const resumed = await create("resume-test");
    assert.equal(resumed.status, 201);
    assert.equal(
      mock.calls.slice(beforeRetry).filter((c) => c.method === "POST" && c.path.endsWith("/repos"))
        .length,
      1,
    );
    assert(!mock.calls.slice(beforeRetry).some((c) => c.method === "DELETE"));

    await exerciseBuildContextSuite({
      app: stack.app,
      mock,
      db: handle.db,
      config,
    });

    mock.state.jobs = [
      { id: "501", repo_id: "9001", attempt: "1", task_id: "77", status: "running" },
    ];
    mock.state.tasks = [{ id: "77", run_number: "7", status: "success" }];
    mock.state.run = {
      id: "1",
      index_in_repo: "7",
      commit_sha: SOURCE_COMMIT_SHA,
      workflow_id: "release.yml",
      status: "running",
      repository: { id: "9001" },
      trigger_user: { id: "101" },
    };
    mock.state.tagSha = SOURCE_COMMIT_SHA;
    const provenanceResponse = await stack.app.request(
      "/api/v1/internal/catalog/provenance-drafts",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${buildContextJwt(mock)}`,
          "X-Catalog-Service": INBOUND_TOKEN,
          "Content-Type": "application/octet-stream",
          "Content-Length": String(demo.frozen.data.length),
        },
        body: new Uint8Array(demo.frozen.data),
      },
    );
    assert.equal(provenanceResponse.status, 202);
    const provenanceBody = await provenanceResponse.json();
    assert.equal(provenanceBody.ok, true);
    assert.equal(provenanceBody.data.state, "STAGED_AWAITING_RUN_SUCCESS");
    const draftId = provenanceBody.data.id;
    const draftRows = await rows(
      handle.db,
      sql`select * from provenance_drafts where id=${draftId}`,
    );
    assert.equal(draftRows.length, 1);
    const draft = draftRows[0];
    assert.equal(draft.state, "STAGED_AWAITING_RUN_SUCCESS");

    await stack.coordinator.consume(draft);
    const waitingRows = await rows(
      handle.db,
      sql`select state from provenance_drafts where id=${draftId}`,
    );
    assert.equal(waitingRows[0].state, "STAGED_AWAITING_RUN_SUCCESS");
    mock.state.run.status = "success";
    await stack.coordinator.consume(draft);
    const consumedRows = await rows(
      handle.db,
      sql`select state from provenance_drafts where id=${draftId}`,
    );
    assert.equal(consumedRows[0].state, "CONSUMED_SIGNING");
    await stack.coordinator.freeze(draftId);
    const frozenRows = await rows(
      handle.db,
      sql`select state, frozen_tier2_envelope_utf8, package_manifest_digest, package_manifest_size from provenance_drafts where id=${draftId}`,
    );
    assert.equal(frozenRows[0].state, "CONSUMED_SIGNING");
    assert(Buffer.isBuffer(frozenRows[0].frozen_tier2_envelope_utf8));
    assert.equal(
      sha256Hex(frozenRows[0].frozen_tier2_envelope_utf8),
      frozenRows[0].package_manifest_digest,
    );
    await stack.coordinator.publish(draftId);
    const publishedRows = await rows(
      handle.db,
      sql`select state, frozen_tier2_envelope_utf8, package_manifest_digest, package_manifest_size from provenance_drafts where id=${draftId}`,
    );
    const publishedDraft = publishedRows[0];
    assert.equal(publishedDraft.state, "PUBLISHED");
    assert.equal(
      publishedDraft.package_manifest_size,
      publishedDraft.frozen_tier2_envelope_utf8.length,
    );
    assert.equal(publishedObjects.length, 1);
    assert.equal(publishedObjects[0].digest, publishedDraft.package_manifest_digest);
    const catalogRows = await rows(
      handle.db,
      sql`select local_app_uuid, version, active, item, tier2_envelope_utf8, catalog_sequence::text as seq from catalog_packages where instance_id=${INSTANCE_ID}`,
    );
    assert.equal(catalogRows.length, 1);
    assert.equal(catalogRows[0].active, true);
    assert.equal(catalogRows[0].seq, "1");
    assert.equal(catalogRows[0].local_app_uuid, LOCAL_APP_UUID);
    const catalogStateRows = await rows(
      handle.db,
      sql`select highest_catalog_sequence::text as seq, tier1_envelope_utf8 from catalog_instance_state where instance_id=${INSTANCE_ID}`,
    );
    const catalogState = catalogStateRows[0];
    assert.equal(catalogState.seq, "1");
    const verifiedCatalog = await verifyCatalog(catalogState.tier1_envelope_utf8, signing.trust);
    assert.equal(verifiedCatalog.catalog.catalogSequence, 1);
    assert.equal(verifiedCatalog.catalog.items.length, 1);
    const verifiedPackage = await verifyPackage(
      publishedDraft.frozen_tier2_envelope_utf8,
      signing.trust,
      verifiedCatalog.catalog,
      verifiedCatalog.catalog.items[0],
    );
    assert.equal(verifiedPackage.version, "1.0.0");
  } finally {
    try {
      try {
        await mock?.close();
      } finally {
        await handle?.close();
      }
      // The pool can resolve end() before PostgreSQL finishes disconnecting
      // the last idle backend. Never terminate an active client during teardown.
      for (let n = 0; n < 50; n++) {
        const active = await admin.query(
          "SELECT 1 FROM pg_stat_activity WHERE datname=$1 LIMIT 1",
          [dbName],
        );
        if (!active.rowCount) break;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      await admin.query(`DROP DATABASE IF EXISTS "${dbName}"`);
    } finally {
      await admin.end();
    }
  }
}

function openTreeForContainer(target) {
  chmodSync(target, 0o755);
  for (const entry of readdirSync(target, { withFileTypes: true })) {
    const child = join(target, entry.name);
    if (entry.isDirectory()) openTreeForContainer(child);
    else chmodSync(child, 0o644);
  }
}

async function testPodmanProbe(workRoot) {
  assert(process.env.BUILDER_IMAGE, "BUILDER_IMAGE is required");
  assert.match(process.env.BUILDER_IMAGE_DIGEST ?? "", /^sha256:[a-f0-9]{64}$/);
  const sourceDir = createDemoTree(workRoot, "podman-probe", {
    indexTsx: DEMO_INDEX_TSX,
  });
  chmodSync(workRoot, 0o755);
  openTreeForContainer(sourceDir);
  const output = await isolatedBuild(sourceDir, process.env);
  assert(Buffer.isBuffer(output));
  const portable = ForgePortableBuildOutputSchema.parse(JSON.parse(output.toString("utf8")));
  assert.equal(portable.formatVersion, 1);
  assert(portable.files.some((file) => file.path === "entry.js"));
  assert(portable.files.some((file) => file.path === "style.css"));
}

const workRoot = mkdtempSync(join(tmpdir(), "forge-pipeline-"));
try {
  await testStarterAndRepoCreation();
  const signing = await createSigningFixture();
  try {
    const demo = await testReactPipeline(workRoot, signing);
    await testExternalNpmPipeline(workRoot, signing);
    await testWasiPipeline(workRoot, signing);
    await testCompiledCssGuards(workRoot);
    await testCssDirectiveGuards(workRoot);
    await testEscapedCssGuards();
    await testCssAstAndGitPolicy(demo.css);
    await testBuildContextAndFetch(workRoot, signing);
    if (process.env.TEST_DATABASE_URL) await testPostgresSuite(workRoot, signing, demo);
    if (process.env.DAYDREAM_TEST_PODMAN === "1") await testPodmanProbe(workRoot);
  } finally {
    await signing.close();
  }
  console.log("Forgejo pipeline integration, signing, dependencies and WASI checks passed");
} finally {
  removeTree(workRoot);
}
