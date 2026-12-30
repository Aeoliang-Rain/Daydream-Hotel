// S6.1. Real builders on two disposable hotels. Requires CREATEDB on the
// isolated test server for a whole-database takeover after both servers stop.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import pg from "pg";
import { workspaceSamples } from "./checks/workspace-samples.mjs";
import { developer } from "./sdk/dist/developer.js";
import { testPort } from "./transfer/test-port.mjs";
import { signerRole, startBuilder } from "./verify-builder.mjs";
import { agreement, prepareEditionTerms, readyAccounts } from "./verify-legal.mjs";

const url = process.env.TEST_DATABASE_URL;
assert(/^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/daydream_test$/.test(url));
const bin = resolve(process.argv[2], process.platform === "win32" ? "hotel.exe" : "hotel");
const token = () => randomBytes(32).toString("hex");
const dbName = () => `id_${token().slice(0, 18)}`;
const maint = new pg.Client({ connectionString: url });
const make = () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    instance: randomUUID(),
    name: dbName(),
    alice: randomUUID(),
    public: publicKey.export({ format: "jwk" }).x,
    seed: Buffer.from(privateKey.export({ format: "jwk" }).d, "base64url"),
  };
};
const upstream = make();
const target = make();
const clone = { ...target, name: dbName() };
const [journey] = workspaceSamples();
const first = token();
const second = token();
const bad = token();
const novel = (title) => {
  const copy = structuredClone(journey);
  copy.layers.main.label = title;
  return copy;
};
const files = new Map([
  [first, journey],
  [second, novel("第二批")],
  [bad, novel("第三批")],
]);
const git = createServer((req, res) => {
  const rev = /^\/example\/journey\/raw\/commit\/([a-f0-9]{64})\/dream.json$/.exec(req.url)?.[1];
  if (!files.has(rev) || req.headers.authorization || req.headers.cookie)
    return res.writeHead(404).end();
  res.end(JSON.stringify(files.get(rev)));
});
git.listen(await testPort(), "127.0.0.1");
await once(git, "listening");
const origin = `http://127.0.0.1:${git.address().port}`;
const details = { title: "旅途记录", slug: "journey", category: "旅行", summary: "旅途手记" };
async function server(hotel, pins, work) {
  const port = await testPort();
  const base = `http://127.0.0.1:${port}`;
  const connection = new URL(url);
  connection.pathname = `/${hotel.name}`;
  const root = mkdtempSync(join(tmpdir(), "ddh-origin-"));
  const volume = join(root, "volume");
  mkdirSync(volume);
  writeFileSync(join(volume, "daydream.volume"), hotel.instance);
  const secret = join(root, "key");
  writeFileSync(secret, hotel.seed, { mode: 0o600 });
  const keys = { traveler: token(), studio: token() };
  const db = new pg.Client({ connectionString: connection.href });
  await db.connect();
  let stopBuilder;
  let signer;
  const child = spawn(bin, [], {
    windowsHide: true,
    cwd: root,
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TEMP: root,
      TMP: root,
      DATABASE_URL: connection.href,
      HOTEL_BIND: `127.0.0.1:${port}`,
      HOTEL_ID: hotel.instance,
      BUILDER_PUBLIC_KEY: hotel.public,
      PUBLIC_GIT_ORIGIN: origin,
      FILE_ROOT: volume,
      FILE_RESERVE_PERCENT: "0",
      KEY_STUDIO: keys.studio,
      KEY_TRAVELER: keys.traveler,
      HOTEL_VISIT_KEY: randomBytes(32).toString("base64url"),
      ...(pins ? { HOTEL_IMPORT_ORIGINS: JSON.stringify(pins) } : {}),
    },
    stdio: "inherit",
  });
  async function rpc(command, data = {}, expected = 200, subject = "alice", product = "studio") {
    if (command === "publish") await prepareEditionTerms(db, false);
    const reply = await fetch(`${base}/v2`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-hotel-key": keys[product] },
      body: JSON.stringify({ instance: hotel.instance, subject, product, command, data }),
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
  const dev = developer(rpc);
  async function build(dream, revision, expected = "verified") {
    const { id } = await dev.queue(dream, revision);
    for (let i = 0; i < 125; i++) {
      const job = (await dev.jobs(dream)).find((x) => x.id === id);
      if (!["queued", "building"].includes(job.status)) {
        assert.equal(job.status, expected);
        return job.digest;
      }
      await sleep(200);
    }
    throw Error("builder timeout");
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
    assert.equal(health?.id, hotel.instance);
    signer = await signerRole(db, connection);
    stopBuilder = await startBuilder(bin, {
      HOTEL_ID: hotel.instance,
      DATABASE_URL: signer.url,
      PUBLIC_GIT_ORIGIN: origin,
      BUILDER_PRIVATE_FILE: secret,
      BUILDER_PUBLIC_KEY: hotel.public,
    });
    await db.query(
      "INSERT INTO traveler(id,subject,name,creator) VALUES ($1,'alice','甲',true),(gen_random_uuid(),'bob','乙',true) ON CONFLICT DO NOTHING",
      [hotel.alice],
    );
    await db.query(
      "INSERT INTO traveler(subject,name,operator) VALUES('admin','Admin',true) ON CONFLICT DO NOTHING",
    );
    await readyAccounts(db, false);
    await work({ rpc, dev, build, travel: (c, d, e) => rpc(c, d, e, "alice", "traveler") });
  } finally {
    await stopBuilder?.();
    await signer?.close();
    if (child.exitCode === null && child.pid) {
      const exited = once(child, "exit");
      child.kill();
      await exited;
    }
    await db.end();
    rmSync(root, { recursive: true, force: true, maxRetries: 3 });
  }
}
const ctx = (dream, digest) => ({
  dream,
  digest,
  version: journey.version,
  sdk: 5,
  protocolVersion: 5,
  hostSdkVersion: "0.5.1",
  manifestVersion: 1,
});
// Package terms and runtime permissions are separate even for identical
// version labels. Never transfer a receipt, a grant or an acceptance to a
// different local UUID just because the package bytes match.
async function accept(travel, dream, digest, version = journey.version) {
  const scope = { dream, digest };
  const { snapshot, state } = await travel("legalRead", scope);
  assert.equal(snapshot.scope, [dream, digest].join("@"));
  assert.equal(state.accepted, false);
  const before = await travel("permissions", { dream });
  assert.equal((await travel("open", { ...ctx(dream, digest), version }, 403)).error, "DREAM_TERMS_REQUIRED");
  assert.ok((await travel("legalAccept", { ...scope, ...agreement(snapshot) })).accepted);
  assert.equal((await travel("legalRead", scope)).state.accepted, true);
  assert.deepEqual(await travel("permissions", { dream }), before);
}
const created = [];
await maint.connect();
async function create(h, from) {
  await maint.query(`CREATE DATABASE ${h.name}${from ? ` TEMPLATE ${from.name}` : ""}`);
  created.push(h.name);
}
try {
  await create(upstream);
  await create(target);
  let a;
  let b;
  let c;
  await server(upstream, null, async ({ rpc, dev, build, travel }) => {
    const { id } = await dev.create({ ...details, source: `${origin}/example/journey` });
    await rpc("originReceipt", { dream: id }, 403);
    const hash = await build(id, first);
    await dev.publish(id, hash, null, "compatible");
    await accept(travel, id, hash);
    await travel("allowProgram", { dream: id, digest: hash, allow: [] });
    a = await dev.originReceipt(id);
    assert.deepEqual(
      Object.keys(a).sort(),
      [
        "instanceId",
        "immutableUpstreamAppId",
        "revision",
        "source",
        "signature",
        "format",
        "packageManifestDigest",
      ].sort(),
    );
    assert.equal(a.packageManifestDigest, hash);
    assert.equal(a.immutableUpstreamAppId, id);
    assert.equal(a.instanceId, upstream.instance);
    await rpc("originReceipt", { dream: id }, 403, "bob");
    const next = await build(id, second);
    await dev.publish(id, next, hash, "compatible");
    b = await dev.originReceipt(id);
    assert.notEqual(next, hash);
    const mismatch = await build(id, bad);
    await dev.publish(id, mismatch, next, "compatible");
    c = await dev.originReceipt(id);
    await dev.withdraw(id, mismatch);
    await rpc("originReceipt", { dream: id }, 403);
    const { verifyLayerReleases } = await import("./verify-layer-releases.mjs");
    await verifyLayerReleases({ files, origin, dev, travel, build, accept });
    console.log(
      "Source: signed public builds, same label, different digests. Unauthorized and withdrawn export denied.",
    );
  });
  const pin = {
    instanceId: upstream.instance,
    immutableUpstreamAppId: a.immutableUpstreamAppId,
    builderPublicKey: upstream.public,
    localCreatorId: target.alice,
  };
  const initial = { ...details, receipt: a };
  await server(target, null, async ({ rpc }) => rpc("importOrigin", initial, 403));
  await server(target, [{ ...pin, builderPublicKey: make().public }], async ({ rpc }) =>
    rpc("importOrigin", initial, 409),
  );
  let app;
  await server(target, [pin], async ({ dev, rpc, travel, build }) => {
    await rpc("importOrigin", initial, 403, "bob");
    await travel("importOrigin", initial, 403);
    for (const [key, value, code] of [
      ["instanceId", randomUUID(), 403],
      ["immutableUpstreamAppId", randomUUID(), 403],
      ["revision", second, 409],
      ["source", `${origin}/example/fake`, 409],
      ["packageManifestDigest", token(), 409],
      ["builderPublicKey", upstream.public, 400],
      ["signature", b.signature, 409],
    ]) {
      await rpc("importOrigin", { ...initial, receipt: { ...a, [key]: value } }, code);
    }
    const local = await dev.create({ ...details, source: `${origin}/example/journey` });
    await rpc("importOrigin", initial, 409);
    const localDigest = await build(local.id, first);
    await dev.publish(local.id, localDigest, null, "compatible");
    await accept(travel, local.id, localDigest);
    await travel("allowProgram", { dream: local.id, digest: localDigest, allow: [] });
    const fresh = { ...details, slug: "imported" };
    app = (await dev.importOrigin(a, fresh)).id;
    assert.notEqual(app, a.immutableUpstreamAppId);
    assert.notEqual(app, local.id);
    assert.equal((await dev.importOrigin(a, fresh)).id, app);
    await rpc("queue", { dream: app, revision: second }, 409);
    assert.equal(await build(app, first), a.packageManifestDigest);
    await dev.publish(app, a.packageManifestDigest, null, "compatible");
    const v1 = ctx(app, a.packageManifestDigest);
    const v2 = ctx(app, b.packageManifestDigest);
    await travel("open", ctx(a.immutableUpstreamAppId, a.packageManifestDigest), 403);
    await accept(travel, app, v1.digest);
    await travel("open", v1, 403);
    await travel("allowProgram", { dream: app, digest: v1.digest, allow: [] });
    await travel("open", v1);
    await rpc("renameDream", { dream: app, base: "imported", slug: "journey" }, 409);
    await rpc("renameDream", { dream: app, base: "imported", slug: "owned" }, 409, "bob");
    await dev.renameDream(app, "imported", "renewed");
    await travel("open", v1);
    console.log(
      "Target: pin, creator, signature, authority, local identity, route and same-label isolation passed.",
    );
    const update = { dream: app, base: a.packageManifestDigest };
    await rpc("importOrigin", { ...update, receipt: b }, 403, "bob");
    await rpc("importOrigin", { ...update, dream: local.id, receipt: b }, 409);
    await rpc("importOrigin", { ...update, base: token(), receipt: b }, 409);
    await rpc("importOrigin", { ...initial, receipt: b }, 409);
    assert.equal((await dev.importOrigin(b, update)).id, app);
    await rpc("importOrigin", initial, 409);
    assert.equal(await build(app, second), b.packageManifestDigest);
    await dev.publish(app, b.packageManifestDigest, a.packageManifestDigest, "compatible");
    await accept(travel, app, v2.digest);
    assert.deepEqual((await travel("open", v2)).result, files.get(second));
    await travel("open", ctx(local.id, b.packageManifestDigest), 403);
    await dev.publish(app, a.packageManifestDigest, b.packageManifestDigest, "force");
    await travel("open", v2, 409);
    await travel("open", v1);
    await travel("open", ctx(local.id, localDigest));
    assert.equal(
      (await dev.importOrigin(c, { dream: app, base: b.packageManifestDigest })).id,
      app,
    );
    files.set(bad, novel("同一提交内容被替换"));
    assert.equal(await build(app, bad, "blocked"), null);
    files.set(bad, novel("第三批"));
    assert.equal(await build(app, bad), c.packageManifestDigest);
    await dev.importOrigin(b, { dream: app, base: c.packageManifestDigest });
    assert.equal(
      (
        await rpc(
          "publish",
          {
            dream: app,
            digest: c.packageManifestDigest,
            base: a.packageManifestDigest,
            policy: "compatible",
          },
          409,
        )
      ).error,
      "ORIGIN_CONFLICT",
    );
    await dev.importOrigin(c, { dream: app, base: b.packageManifestDigest });
    console.log(
      "Target: stale update denied, stable local UUID on upgrade, approved rollback, wrong digest denied.",
    );
  });
  await create(clone, target);
  await server(clone, [pin], async ({ dev, travel }) => {
    const project = (await dev.projects()).find((p) => p.id === app);
    assert.equal(project.slug, "renewed");
    assert.deepEqual(project.origin, c);
    assert.equal(project.current_digest, a.packageManifestDigest);
    await travel("open", ctx(app, a.packageManifestDigest));
    console.log(
      "Whole DB takeover: retained instance UUID, local UUID, route, upstream binding, publication and grant.",
    );
  });
} finally {
  git.close();
  git.closeAllConnections();
  for (const name of created) await maint.query(`DROP DATABASE ${name}`);
  await maint.end();
}
