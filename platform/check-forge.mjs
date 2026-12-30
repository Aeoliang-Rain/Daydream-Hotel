// Exercise the packaged worker, a fresh schema and either the local HTTP
// fixture or the project's isolated Forgejo laboratory.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomBytes, randomUUID as uuid } from "node:crypto";
import { once } from "node:events";
import { chmodSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as wait } from "node:timers/promises";
import pg from "pg";
import { currentProgram } from "./checks/program-fixture.mjs";
import { signerRole, startBuilder } from "./verify-builder.mjs";
import { prepareEditionTerms, readyAccounts } from "./verify-legal.mjs";
const database = process.env.TEST_DATABASE_URL;
assert(/^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/daydream_test$/.test(database));
const instance = uuid();
const service = uuid();
const maker = uuid();
const secret = () => randomBytes(32).toString("hex");
const signing = generateKeyPairSync("ed25519");
const privateKey = Buffer.from(signing.privateKey.export({ format: "jwk" }).d, "base64url");
const keys = { studio: secret(), admin: secret(), traveler: secret() };
const external = process.env.TEST_DDH_FORGE === "loopback";
const reader = external ? process.env.TEST_DDH_FORGE_READER : secret();
const revisions = external
  ? JSON.parse(process.env.TEST_DDH_FORGE_REVISIONS)
  : [1, 2, 3, 4, 5].map((n) => String(n).repeat(40));
const published = external ? process.env.TEST_DDH_FORGE_PUBLIC : "b".repeat(40);
const db = new pg.Client({ connectionString: database });
const root = mkdtempSync(join(tmpdir(), "ddh-forge-"));
chmodSync(root, 0o700);
const schema = `f_${secret().slice(0, 25)}`;
const file = join(root, `${maker}.json`);
const writeReader = () =>
  writeFileSync(file, JSON.stringify({ account: 1, token: reader }), { mode: 0o600 });
let repository = 1;
let changedInput = false;
let intercept;
const fixture = createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  const auth = req.headers.authorization === `token ${reader}`;
  const name = url.pathname.split("/")[5];
  function reply(data) {
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(data));
  }
  if (url.pathname === "/api/v1/user" && auth) return reply({ id: 1 });
  const closed = name === "privatebook";
  if (!["privatebook", "publicbook"].includes(name) || (closed && !auth)) {
    res.statusCode = 404;
    res.end();
    return;
  }
  if (!closed) assert.equal(req.headers.authorization, undefined);
  if (url.pathname.endsWith("/dream.json")) {
    const n = Math.max(0, revisions.indexOf(url.searchParams.get("ref")));
    if (intercept) await intercept(n);
    const obj = currentProgram({ version: `0.1.${n + 1}`, title: "Source approval" });
    const raw = Buffer.from(JSON.stringify(obj) + (changedInput ? "\n" : ""));
    return reply({
      type: "file",
      encoding: "base64",
      size: raw.length,
      path: "dream.json",
      content: raw.toString("base64"),
    });
  }
  if (url.pathname.includes("/git/commits/")) return reply({ sha: url.pathname.split("/").pop() });
  return reply({
    full_name: `testwriter/${name}`,
    private: closed,
    id: closed ? repository : 2,
    permissions: { pull: auth },
  });
});
let child;
let stopBuilder;
let signer;
let endpoint;
async function rpc(command, data = {}, product = "studio", status = 200, age = 0) {
  if (command === "publish") await prepareEditionTerms(db);
  const r = await fetch(`${endpoint}/v2`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-hotel-key": keys[product] },
    body: JSON.stringify({
      instance,
      subject: product,
      authenticated: Math.floor(Date.now() / 1000) - age,
      product,
      command,
      data,
    }),
  });
  const out = await r.json();
  assert.equal(
    r.status,
    status,
    `${command} got ${r.status}: ${out.error ?? "unexpected success"}`,
  );
  return out;
}
const admin = (cmd, v, status, age) => rpc(cmd, v, "admin", status, age);
const within = async (dream, revision, status = "verified") => {
  let r;
  for (let i = 0; i < 120; i++) {
    r = (await rpc("jobs")).find((j) => j.dream_id === dream && j.revision === revision);
    if (!["building", "queued"].includes(r?.status)) break;
    await wait(220);
  }
  assert.equal(r?.status, status);
  return r.digest;
};
try {
  await db.connect();
  await db.query(`CREATE SCHEMA ${schema}`);
  await db.query(`SET search_path=${schema}`);
  const url = new URL(database);
  url.searchParams.set("options", `-csearch_path=${schema}`);
  if (!external) {
    fixture.listen(0, "127.0.0.1");
    await once(fixture, "listening");
  }
  const forge = external ? "http://127.0.0.1:39651" : `http://127.0.0.1:${fixture.address().port}`;
  const seed = join(root, "seed");
  writeFileSync(seed, privateKey, { mode: 0o600 });
  child = spawn(
    resolve(process.argv[2], process.platform === "win32" ? "hotel.exe" : "hotel"),
    [],
    {
      cwd: root,
      windowsHide: true,
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        TMP: root,
        TEMP: root,
        HOME: root,
        HOTEL_BIND: "127.0.0.1:0",
        HOTEL_ID: instance,
        DATABASE_URL: url.href,
        KEY_STUDIO: keys.studio,
        KEY_ADMIN: keys.admin,
        KEY_TRAVELER: keys.traveler,
        FORGEJO_ENDPOINT: forge,
        FORGEJO_SERVICE_ID: service,
        FORGEJO_READERS: root,
        BUILDER_PUBLIC_KEY: signing.publicKey.export({ format: "jwk" }).x,
      },
      stdio: ["ignore", "pipe", "inherit"],
    },
  );
  endpoint = await new Promise((resolve, reject) => {
    child.on("error", reject);
    child.once("exit", () => reject(Error("hotel startup failed")));
    child.stdout.on("data", (buf) => {
      const m = buf.toString().match(/listening on (127\.0\.0\.1:\d+)/);
      if (m) resolve(`http://${m[1]}`);
    });
  });
  signer = await signerRole(db, url);
  stopBuilder = await startBuilder(
    resolve(process.argv[2], process.platform === "win32" ? "hotel.exe" : "hotel"),
    {
      HOTEL_ID: instance,
      DATABASE_URL: signer.url,
      FORGEJO_ENDPOINT: forge,
      FORGEJO_SERVICE_ID: service,
      FORGEJO_READERS: root,
      BUILDER_PRIVATE_FILE: seed,
      BUILDER_PUBLIC_KEY: signing.publicKey.export({ format: "jwk" }).x,
    },
  );
  await db.query(
    "INSERT INTO traveler(id,subject,name,operator,creator) VALUES ($1,'studio','Creator',false,true),(gen_random_uuid(),'admin','Manager',true,false),(gen_random_uuid(),'traveler','Reader',false,false)",
    [maker],
  );
  await readyAccounts(db, false);
  const create = (slug, name = "privatebook", status = 200) =>
    rpc(
      "create",
      {
        title: "Test",
        summary: "for test",
        slug,
        category: "Test",
        source: `forgejo:testwriter/${name}`,
      },
      "studio",
      status,
    );
  await create("denied", "privatebook", 403);
  const pub = await create("public", "publicbook");
  writeReader();
  const { id: dream } = await create("private");
  const other = await create("separate");
  const state = () => admin("forgeState");
  assert.equal((await state()).mode, "request");
  await rpc("forgeState", {}, "traveler", 403);
  const scope = { service, generation: 1 };
  await rpc("forgeMode", { ...scope, mode: "allow" }, "studio", 403);
  await admin("forgeMode", { ...scope, mode: "allow" }, 403, 500);
  const approve = (id, options = {}) =>
    admin("decideForge", { ...scope, id, status: "approved", ...options });
  const ask = async (revision) => {
    const info = await rpc("previewForge", { dream, revision });
    assert.equal(info.private, true);
    await rpc("askForge", { ...info, snapshot: "x" }, "studio", 409);
    return (await rpc("askForge", info)).id;
  };
  const first = { dream, revision: revisions[0] };
  await rpc("queue", first, "studio", 403);
  const id = await ask(first.revision);
  await approve(id, { scope: "once" });
  await admin("decideForge", { ...scope, id, status: "approved" }, 409);
  await rpc("queue", { ...first, dream: other.id }, "studio", 403);
  await rpc("queue", { dream, revision: revisions[1] }, "studio", 403);
  await rpc("queue", first);
  const digest = await within(dream, first.revision);
  const publish = { dream, digest, policy: "compatible" };
  await rpc("publish", { ...publish, policy: "invalid" }, "studio", 400);
  assert.equal((await state()).requests.find((r) => r.id === id).status, "approved");
  unlinkSync(file);
  await rpc("publish", publish, "studio", 403);
  writeReader();
  if (!external) {
    repository = 7;
    await rpc("publish", publish, "studio", 403);
    repository = 1;
  }
  const raced = await Promise.allSettled([rpc("publish", publish), rpc("publish", publish)]);
  assert.equal(raced.filter((r) => r.status === "fulfilled").length, 1);
  assert.match(raced.find((r) => r.status === "rejected").reason.message, /publish got (403|409)/);
  assert.equal((await db.query("SELECT 1 FROM event_log WHERE action='forgeUsed'")).rowCount, 1);
  assert.equal((await state()).requests.find((r) => r.id === id).status, "used");
  await rpc("publish", publish, "studio", 403);
  console.log("Forge: fixed revision, repository and dream, single use, lost access and retry OK");
  const history = async () =>
    (
      await db.query(
        "SELECT id,run_id,source_guard FROM build_job WHERE dream_id=$1 AND digest=$2",
        [dream, digest],
      )
    ).rows[0];
  const signed = await history();
  assert.equal(signed.source_guard.approval, id);
  await rpc("withdraw", { dream, base: digest });
  assert.equal((await rpc("studioCapabilities", publish)).candidate.sourcePolicy, false);
  await rpc("publish", publish, "studio", 403);
  const interim = await ask(first.revision);
  await approve(interim, { scope: "once" });
  await admin("decideForge", { ...scope, id: interim, status: "revoked" });
  await rpc("publish", publish, "studio", 403);
  const approvedAgain = await ask(first.revision);
  await approve(approvedAgain, { scope: "once" });
  const ready = await rpc("studioCapabilities", publish);
  assert.equal(ready.candidate.sourcePolicy, true);
  assert.equal(ready.candidate.eligible, true);
  assert.equal(ready.inputSha256, signed.source_guard.snapshot);
  await rpc("publish", { ...publish, dream: other.id }, "studio", 403);
  await rpc("publish", { ...publish, policy: "invalid" }, "studio", 400);
  unlinkSync(file);
  await rpc("publish", publish, "studio", 403);
  writeReader();
  if (!external) {
    changedInput = true;
    await rpc("publish", publish, "studio", 409);
    changedInput = false;
  }
  assert.equal((await state()).requests.find((r) => r.id === approvedAgain).status, "approved");
  const receipt = await rpc("publish", publish);
  assert.equal(receipt.digest, digest);
  assert.equal(receipt.inputSha256, signed.source_guard.snapshot);
  assert.equal(receipt.job, signed.id);
  assert.equal(receipt.revision, first.revision);
  assert.equal(receipt.publisher, maker);
  assert.deepEqual(await history(), signed);
  assert.equal((await state()).requests.find((r) => r.id === approvedAgain).status, "used");
  const used = (
    await db.query("SELECT detail FROM event_log WHERE action='forgeUsed' AND detail->>'id'=$1", [
      approvedAgain,
    ])
  ).rows;
  assert.equal(used.length, 1);
  assert.equal(used[0].detail.buildApproval, id);
  assert.equal(used[0].detail.republished, true);
  console.log("Forge: fresh permission republished exactly the signed, withdrawn snapshot");
  const second = { dream, revision: revisions[1] };
  const ongoing = await ask(second.revision);
  await approve(ongoing);
  assert.equal((await state()).requests.find((r) => r.id === ongoing).scope, "ongoing");
  await rpc("queue", second);
  const digest2 = await within(dream, second.revision);
  await admin("decideForge", { ...scope, id: ongoing, status: "revoked" });
  const update = { ...publish, digest: digest2, base: digest };
  await rpc("publish", update, "studio", 403);
  const expiring = await ask(second.revision);
  await approve(expiring, { scope: "until", until: Math.floor(Date.now() / 1000) + 30 });
  await db.query(
    "UPDATE forge_permission SET expires=clock_timestamp()-interval '1 second' WHERE id=$1",
    [expiring],
  );
  await rpc("queue", second, "studio", 403);
  await admin("forgeMode", { ...scope, mode: "allow" });
  await admin("forgeMode", { ...scope, mode: "deny" }, 409);
  await rpc("publish", update, "studio", 409);
  await rpc("queue", second);
  assert.equal(await within(dream, second.revision), digest2);
  await admin("forgeMode", { ...scope, generation: 2, mode: "deny" });
  await rpc("publish", update, "studio", 403);
  await rpc("queue", { dream, revision: revisions[2] }, "studio", 403);
  await rpc("queue", { dream: pub.id, revision: published });
  const publicDigest = await within(pub.id, published);
  await rpc("publish", { dream: pub.id, digest: publicDigest, policy: "compatible" });
  const catalog = JSON.stringify(await rpc("catalog", {}, "traveler"));
  assert(
    catalog.includes(digest) &&
      catalog.includes(publicDigest) &&
      !catalog.includes("privatebook") &&
      !catalog.includes(reader),
  );
  await admin("forgeMode", { ...scope, generation: 3, mode: "request" });
  await rpc("publish", update, "studio", 403);
  // Emergency revocation of a previous edition is irreversible even after
  // approving the same source again. Changing source policy does not unlist.
  scope.generation = 4;
  const ongoingSecond = await ask(second.revision);
  await approve(ongoingSecond);
  await rpc("queue", second);
  assert.equal(await within(dream, second.revision), digest2);
  await rpc("publish", { ...update, policy: "revoke" });
  await admin("decideForge", { ...scope, id: ongoingSecond, status: "revoked" });
  assert(JSON.stringify(await rpc("catalog", {}, "traveler")).includes(digest2));
  const cannotRestore = await ask(first.revision);
  await approve(cannotRestore, { scope: "once" });
  await rpc("publish", { ...publish, base: digest2 }, "studio", 409);
  assert.equal((await state()).requests.find((r) => r.id === cannotRestore).status, "approved");
  assert.deepEqual(await history(), signed);
  if (!external) {
    scope.generation = 4;
    const third = { dream, revision: revisions[2] };
    const approval = await ask(third.revision);
    await approve(approval);
    // Hold the worker's second read after queue validation. Revoking must
    // complete without waiting for the source, and must block the signature.
    const rejectWhileReading = async (action) => {
      let reads = 0;
      const pending = Promise.withResolvers();
      const resume = Promise.withResolvers();
      intercept = async (n) => {
        if (n === 2 && ++reads === 2) {
          pending.resolve();
          await resume.promise;
        }
      };
      const timer = new AbortController();
      try {
        await rpc("queue", third);
        await Promise.race([
          pending.promise,
          wait(18000, null, { signal: timer.signal }).then(() =>
            assert.fail("worker did not start"),
          ),
        ]);
        await action();
      } finally {
        timer.abort();
        resume.resolve();
        intercept = undefined;
      }
      assert.equal(await within(dream, third.revision, "blocked"), null);
    };
    await rejectWhileReading(() =>
      admin("decideForge", { ...scope, id: approval, status: "revoked" }),
    );
    const short = await ask(third.revision);
    await approve(short, { scope: "until", until: Math.floor(Date.now() / 1000) + 60 });
    await rejectWhileReading(() =>
      db.query(
        "UPDATE forge_permission SET expires=clock_timestamp()-interval '1 second' WHERE id=$1",
        [short],
      ),
    );
    await rpc("queue", third, "studio", 403);
    const restored = await ask(third.revision);
    await approve(restored);
    await rejectWhileReading(() => admin("forgeMode", { ...scope, mode: "allow" }));
    await db.query("SELECT pg_advisory_lock(208031)");
    try {
      await rpc("queue", third);
      await admin("forgeMode", { ...scope, generation: 5, mode: "deny" });
    } finally {
      await db.query("SELECT pg_advisory_unlock(208031)");
    }
    assert.equal(await within(dream, third.revision, "blocked"), null);
    await rpc("queue", third, "studio", 403);
    assert.equal(
      (
        await db.query("SELECT 1 FROM edition WHERE dream_id=$1 AND revision=$2", [
          dream,
          third.revision,
        ])
      ).rowCount,
      0,
    );
    console.log(
      "Forge: in-flight expiry, revocation, queue and build mode changes stopped signatures",
    );
  }
  const rows = (await db.query("SELECT count(*)::int AS n FROM build_source")).rows[0];
  assert.equal(rows.n, 3);
  console.log(
    "Forge: ongoing, expiry, revoke, policy switches, snapshots and public path OK",
    external ? "Forgejo" : "fixture",
  );
} finally {
  await stopBuilder?.();
  await signer?.close();
  if (child && child.exitCode === null) {
    const closed = once(child, "exit");
    child.kill();
    await closed;
  }
  if (fixture.listening) {
    fixture.closeAllConnections();
    fixture.close();
  }
  try {
    await db.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
  } finally {
    await db.end();
    rmSync(root, { recursive: true, force: true });
  }
}
