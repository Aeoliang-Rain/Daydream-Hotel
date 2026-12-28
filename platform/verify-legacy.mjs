// V19. Use a disposable database, the pre-upgrade binaries/SDK from the
// recorded revision and the new binary. Never import this key into production.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import pg from "../apps/api/node_modules/pg/esm/index.mjs";
import { bindHost } from "./sdk/dist/host.js";
import * as current from "./sdk/dist/index.js";
import { testPort } from "./transfer/test-port.mjs";
import { prepareEditionTerms, readyAccounts } from "./verify-legal.mjs";
import { fixtureSource, sourceFixture } from "./checks/verify-source.mjs";

const url = process.env.TEST_DATABASE_URL;
assert(/^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/daydream_test$/.test(url));
const file = (name) => JSON.parse(readFileSync(new URL(name, import.meta.url)));
const digest = (data) => createHash("sha256").update(data).digest("hex");
const fixture = file("./examples/library/protocol4.fixture.json");
const revision = "88eb406a1fa6fd9057b0312ac34ed994920d8e30c4ae15dfb479650eb8cc08a3";
assert.equal(fixture.revision, revision);
assert.deepEqual(fixture.manifest, file("./examples/library/dream.json"));
const [, , binary, oldBinary, oldSdkDirectory] = process.argv;
const oldSdk = await import(pathToFileURL(resolve(oldSdkDirectory, "index.js")));
const original = await import(pathToFileURL(resolve(oldSdkDirectory, "host.js")));
assert.equal(oldSdk.protocolVersion, 4);
assert.equal(current.protocolVersion, 5);
assert.equal(oldSdk.sdkVersion, "0.4.1");
const db = new pg.Client({ connectionString: url });
const registry = await sourceFixture(db);
const instance = fixture.instance;
const root = mkdtempSync(join(tmpdir(), "daydream-protocols-"));
writeFileSync(join(root, "daydream.volume"), instance);
const keys = Object.fromEntries(
  ["admin", "traveler", "studio"].map((p) => [p, randomBytes(32).toString("hex")]),
);
let schema;
async function isolate() {
  schema = `legacy_${randomBytes(8).toString("hex")}`;
  await db.query(`CREATE SCHEMA ${schema}`);
  await db.query(`SET search_path=${schema}`);
}
async function server(dir, key, earlier, work) {
  const port = await testPort();
  const base = `http://127.0.0.1:${port}`;
  const target = new URL(url);
  target.searchParams.set("options", `-csearch_path=${schema}`);
  const child = spawn(resolve(dir, process.platform === "win32" ? "hotel.exe" : "hotel"), [], {
    windowsHide: true,
    cwd: root,
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TEMP: root,
      TMP: root,
      DATABASE_URL: target.href,
      HOTEL_BIND: `127.0.0.1:${port}`,
      HOTEL_ID: instance,
      HOTEL_EARLIER_PROTOCOLS: earlier,
      BUILDER_PUBLIC_KEY: key,
      PUBLIC_GIT_ORIGIN: registry.origin,
      FILE_ROOT: root,
      FILE_RESERVE_PERCENT: "0",
      KEY_TRAVELER: keys.traveler,
      KEY_ADMIN: keys.admin,
      KEY_STUDIO: keys.studio,
      HOTEL_VISIT_KEY: randomBytes(32).toString("base64url"),
    },
    stdio: "inherit",
  });
  async function rpc(command, data = {}, product = "traveler", expected = 200, subject = "alice") {
    const reply = await fetch(`${base}/v2`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-hotel-key": keys[product] },
      body: JSON.stringify({
        instance,
        subject,
        product,
        authenticated: Math.floor(Date.now() / 1000),
        visitExpires: Math.floor(Date.now() / 1000) + 600,
        command,
        data,
      }),
    });
    const text = await reply.text();
    let result = {};
    if (text) {
      try {
        result = JSON.parse(text);
      } catch {
        result = { error: reply.ok ? "INVALID_RESPONSE" : reply.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
      }
    } else if (!reply.ok) {
      result = { error: reply.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
    }
    assert.equal(reply.status, expected, `${command} ${reply.status} ${result.error}`);
    return result;
  }
  try {
    let health;
    for (let i = 0; i < 100 && !health; i++) {
      assert.equal(child.exitCode, null);
      health = await fetch(`${base}/ready`)
        .then((r) => (r.ok ? r.json() : null))
        .catch(() => null);
      if (!health) await sleep(100);
    }
    assert.equal(health?.id, instance);
    await work(rpc, health);
  } finally {
    if (child.exitCode === null && child.pid) {
      const exited = once(child, "exit");
      child.kill();
      await exited;
    }
  }
}
async function owner() {
  await db.query(
    "INSERT INTO traveler(subject,name,creator) VALUES ('alice','旅者',true),('bob','另一旅者',false)",
  );
}
// Pre-policy databases cannot manufacture an operator's publication or consent.
// Record the decisions explicitly, in this isolated verification database only.
async function currentTerms() {
  await db.query("INSERT INTO traveler(subject,name,operator) VALUES ('test-operator','测试运营者',true)");
  await readyAccounts(db, false);
  await prepareEditionTerms(db);
}
async function install(pkg, slug = "library") {
  await db.query(
    "INSERT INTO dream(id,owner_id,slug,title,about,category,source) SELECT $1,id,$3,'书库','阅读','文学',$2 FROM traveler WHERE subject='alice'",
    [pkg.dream, pkg.source, slug],
  );
  await db.query(
    "INSERT INTO edition(dream_id,digest,version,revision,sdk,manifest,signature) VALUES($1,$2,$3,$4,$5,$6,$7)",
    [
      pkg.dream,
      pkg.digest,
      pkg.manifest.version,
      pkg.revision,
      pkg.manifest.sdk,
      pkg.manifest,
      Buffer.from(pkg.signature, "hex"),
    ],
  );
  await db.query(
    "INSERT INTO build_job(dream_id,revision,status,digest) VALUES($1,$2,'verified',$3)",
    [pkg.dream, pkg.revision, pkg.digest],
  );
}
const publication = (pkg) => ({ dream: pkg.dream, digest: pkg.digest, policy: "compatible" });
const grants = async (rpc, pkg) => {
  for (const cap of ["open", "read", "write"]) await rpc("grant", { dream: pkg.dream, cap });
};
const identity = (pkg, sdk) => ({
  dream: pkg.dream,
  version: pkg.manifest.version,
  digest: pkg.digest,
  sdk: pkg.manifest.sdk,
  protocolVersion: pkg.manifest.sdk,
  hostSdkVersion: sdk.sdkVersion,
  manifestVersion: 1,
});
async function library(rpc, sdk, adapter, pkg, afterUpgrade) {
  const entry = (await rpc("catalog")).find((x) => x.id === pkg.dream);
  assert.ok(sdk.supportsLibrary(entry.manifest, entry.protocols));
  const ctx = identity(pkg, sdk);
  const { result, epoch } = await rpc("open", ctx);
  assert.deepEqual(result, pkg.manifest);
  if (sdk === current) await sdk.verifyLibrary(result, pkg.digest, entry.protocols);
  const me = await rpc("me");
  if (!afterUpgrade) await rpc("favorites", { ids: [pkg.dream], revision: me.revision });
  assert.deepEqual((await rpc("me")).favorites, [pkg.dream]);
  const host = adapter(
    ctx,
    {},
    async () => ({}),
    async (op, data) => {
      for (const [key, value] of Object.entries(ctx)) assert.equal(data[key], value);
      return rpc(op, data);
    },
    async () => {},
    () => {},
  );
  try {
    const notes = sdk.dream(host.bridge).records;
    const saved = await notes.read("reading-notes");
    assert.equal(saved.revision, afterUpgrade ? 1 : 0);
    if (afterUpgrade) assert.equal(saved.value, "原宿主笔记");
    const value = afterUpgrade ? "升级后的笔记" : "原宿主笔记";
    const written = await notes.write("reading-notes", value, saved.revision);
    assert.equal(written.revision, saved.revision + 1);
    assert.equal((await notes.read("reading-notes")).value, value);
    await rpc("read", { ...ctx, epoch, key: "reading-notes" }, "traveler", 403, "bob");
  } finally {
    host.close();
  }
  const row = (
    await db.query(
      "SELECT d.id,e.revision,e.digest,e.signature,e.manifest FROM dream d JOIN edition e ON e.dream_id=d.id AND e.digest=d.current_digest WHERE d.id=$1",
      [pkg.dream],
    )
  ).rows[0];
  assert.equal(row.id, pkg.dream);
  assert.deepEqual(row.manifest, pkg.manifest);
  assert.equal(row.signature.toString("hex"), pkg.signature);
  assert.equal(row.digest, pkg.digest);
  assert.equal(row.revision, pkg.revision);
  console.log(
    JSON.stringify({
      sdk: sdk.sdkVersion,
      protocol: pkg.manifest.sdk,
      instance,
      app: pkg.dream,
      signatureHash: digest(row.signature),
      digest: row.digest,
      books: result.books.length,
      notes: afterUpgrade ? "read previous and updated" : "saved and read",
      favorites: true,
    }),
  );
}
async function executable(rpc) {
  const pkg = file("./examples/manual/dream.json");
  const lock = file("./examples/manual/dream.lock.json");
  const ctx = identity(
    { dream: program.dream, manifest: pkg, digest: lock.packageManifestDigest },
    current,
  );
  await rpc("allowProgram", { dream: ctx.dream, digest: ctx.digest, allow: [] });
  const { result } = await rpc("open", ctx);
  await current.verifyProgram(result, ctx.digest);
  const web = createRequire(new URL("../apps/web/package.json", import.meta.url));
  const engine = await web("quickjs-emscripten-core").newQuickJSWASMModuleFromVariant(
    web("@jitl/quickjs-wasmfile-release-sync").default,
  );
  const source = Buffer.from(result.layers[result.defaultFrontend].body, "base64url").toString(
    "utf8",
  );
  const runtime = engine.newRuntime();
  runtime.setMemoryLimit(8 * 1024 * 1024);
  runtime.setMaxStackSize(256 * 1024);
  const end = performance.now() + 1000;
  runtime.setInterruptHandler(() => performance.now() > end);
  const sandbox = runtime.newContext();
  try {
    const value = sandbox.unwrapResult(
      sandbox.evalCode(
        `${source}\n;JSON.stringify([Dream.view({}),Dream.view(Dream.interact("0").state)])`,
      ),
    );
    try {
      const [first, next] = JSON.parse(sandbox.getString(value));
      assert.equal(first.title, "旅者手册");
      assert.equal(next.title, first.actions[0].label);
      assert.notEqual(first.text, next.text);
    } finally {
      value.dispose();
    }
  } finally {
    sandbox.dispose();
    runtime.dispose();
  }
  console.log("Protocol 5 signed manual executed", ctx.digest);
}
const builder = generateKeyPairSync("ed25519");
const publicKey = builder.publicKey.export({ format: "jwk" }).x;
function signed(manifest, hash, prefix, url) {
  const dream = randomUUID();
  const revision = digest(url).slice(0, 40);
  return {
    dream,
    manifest,
    digest: hash,
    revision,
    source: url,
    signature: sign(
      null,
      Buffer.from([prefix, instance, dream, revision, url, hash].join("\n")),
      builder.privateKey,
    ).toString("hex"),
  };
}
const three = {
  books: fixture.manifest.books.map(({ author, title }) => ({ author, title })),
  format: "daydream.library/1",
  sdk: 3,
  version: "1.0.0",
};
const legacy = signed(
  three,
  digest(JSON.stringify(three)),
  "ddh-library-v1",
  fixtureSource(db, "archive"),
);
const program = signed(
  file("./examples/manual/dream.json"),
  file("./examples/manual/dream.lock.json").packageManifestDigest,
  "ddh-program-v1",
  fixtureSource(db, "manual"),
);
try {
  await db.connect();
  await isolate();
  await server(oldBinary, fixture.publicKey, "", async (rpc, health) => {
    assert.deepEqual(health.protocols, [4, 3]);
    await owner();
    await install(fixture);
    await rpc("publish", publication(fixture), "studio");
    await grants(rpc, fixture);
    await library(rpc, oldSdk, original.bindHost, fixture, false);
  });
  // Same volume and DB, identical release, signature, UUID, favorites and
  // pre-existing private notes. Do not republish or resign the old edition.
  await server(binary, fixture.publicKey, "", async (rpc, health) => {
    assert.deepEqual(health.protocols, [5, 4]);
    assert.equal((await rpc("catalog", {}, "traveler", 409)).error, "POLICY_NOT_PUBLISHED");
    await currentTerms();
    await library(rpc, current, bindHost, fixture, true);
    const ctx = { ...identity(fixture, current), epoch: 1, key: "reading-notes" };
    await rpc("open", { ...ctx, protocolVersion: 3 }, "traveler", 409);
    await rpc("open", { ...ctx, manifestVersion: 5 }, "traveler", 409);
    const changed = structuredClone(fixture.manifest);
    changed.books[0].title = "已改动";
    await assert.rejects(current.verifyLibrary(changed, fixture.digest), /PACKAGE_DIGEST_MISMATCH/);
    await db.query("UPDATE edition SET signature=$1 WHERE dream_id=$2", [
      Buffer.alloc(64),
      fixture.dream,
    ]);
    for (const op of ["open", "check", "read", "write"])
      await rpc(
        op,
        { ...ctx, request: randomUUID(), value: "forbidden", revision: 2 },
        "traveler",
        409,
      );
  });
  // A later restart must never resurrect a withdrawn publication, even with
  // the original signature and approved source restored.
  await db.query("UPDATE edition SET signature=$1 WHERE dream_id=$2", [
    Buffer.from(fixture.signature, "hex"),
    fixture.dream,
  ]);
  await db.query("UPDATE build_job SET published=false WHERE dream_id=$1", [fixture.dream]);
  await server(binary, fixture.publicKey, "", async (rpc) => {
    await rpc("open", identity(fixture, current), "traveler", 410);
  });
  await isolate();
  await server(oldBinary, publicKey, "", async () => {
    await owner();
    const rejected = {
      revoked: "UPDATE edition SET revoked=true WHERE dream_id=$1",
      expired: "UPDATE edition SET until_time=now()-interval '1 second' WHERE dream_id=$1",
      blocked: "UPDATE build_job SET status='blocked' WHERE dream_id=$1",
      pending: "UPDATE dream SET published=null WHERE id=$1",
      inactive: "UPDATE dream SET current_digest=null WHERE id=$1",
      forged: "UPDATE edition SET signature=decode(repeat('00',64),'hex') WHERE dream_id=$1",
      changed:
        "UPDATE edition SET manifest=jsonb_set(manifest,'{books,0,title}', to_jsonb('changed'::text)) WHERE dream_id=$1",
    };
    for (const [slug, sql] of Object.entries(rejected)) {
      const pkg = signed(
        three,
        legacy.digest,
        "ddh-library-v1",
        `https://github.com/example/${slug}`,
      );
      await install(pkg, slug);
      await db.query("UPDATE dream SET published=now(),current_digest=$2 WHERE id=$1", [
        pkg.dream,
        pkg.digest,
      ]);
      await db.query(sql, [pkg.dream]);
    }
  });
  await server(binary, publicKey, "3", async () => {
    const releases = await db.query("SELECT published FROM build_job");
    assert.equal(releases.rowCount, 7);
    assert.ok(releases.rows.every((r) => r.published === false));
    console.log(
      "Legacy migration: no withdrawn, revoked, expired, blocked, pending, inactive, forged or changed release enabled",
    );
  });
  await isolate();
  await server(binary, publicKey, "", async (rpc, health) => {
    assert.deepEqual(health.protocols, [5, 4]);
    await owner();
    await registry.setup();
    await install(legacy);
    await currentTerms();
    await rpc("publish", publication(legacy), "studio", 409);
    assert(!current.supportsLibrary(three, health.protocols));
  });
  await server(binary, publicKey, "3", async (rpc, health) => {
    assert.deepEqual(health.protocols, [5, 4, 3]);
    await rpc("publish", publication(legacy), "studio");
    await grants(rpc, legacy);
    await library(rpc, current, bindHost, legacy, false);
    await db.query("UPDATE dream SET slug='archive' WHERE id=$1", [legacy.dream]);
    await install(program);
    await prepareEditionTerms(db);
    await rpc("publish", publication(program), "studio");
    await executable(rpc);
  });
  await server(binary, publicKey, "", async (rpc, health) => {
    assert.deepEqual(health.protocols, [5, 4]);
    await rpc("open", identity(legacy, current), "traveler", 409);
    await rpc(
      "read",
      { ...identity(legacy, current), epoch: 1, key: "reading-notes" },
      "traveler",
      409,
    );
    assert(!current.supportsLibrary(three, health.protocols));
    await executable(rpc);
  });
  console.log(
    "V19: protocol 4 original signed release upgraded, protocol 5 executed, protocol 3 opt-in and revocation checked",
  );
} finally {
  registry.close();
  await db.end();
}
