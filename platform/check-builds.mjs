// Only an ephemeral schema in the disposable integration database is touched.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, randomBytes, randomUUID as uuid } from "node:crypto";
import { once } from "node:events";
import {
  chmodSync,
  closeSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as wait } from "node:timers/promises";
import pg from "pg";
import { processFor, signerRole, startBuilder } from "./verify-builder.mjs";
import { prepareEditionTerms, readyAccounts } from "./verify-legal.mjs";

const database = process.env.TEST_DATABASE_URL;
assert(/^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/daydream_test$/.test(database));
const db = new pg.Client({ connectionString: database });
const schema = `b_${randomBytes(12).toString("hex")}`;
const root = mkdtempSync(join(tmpdir(), "ddh-build-"));
chmodSync(root, process.env.TEST_ISOLATED_UIDS === "1" ? 0o711 : 0o700);
const instance = uuid();
const bin = resolve(process.argv[2], process.platform === "win32" ? "hotel.exe" : "hotel");
const key = randomBytes(32).toString("hex");
const signing = generateKeyPairSync("ed25519");
const seed = join(root, "seed");
writeFileSync(seed, Buffer.from(signing.privateKey.export({ format: "jwk" }).d, "base64url"), {
  mode: 0o600,
});
const adminKey = randomBytes(32).toString("hex");
const travelerKey = randomBytes(32).toString("hex");
const samples = new Map();
const relay = readFileSync(new URL("./fixtures/programs/relay/dream.json", import.meta.url));
const revision = (n) => n.toString(16).padStart(40, "0");
const unavailable = new Set();
const blocked = new Set();
const live = new Map();
const source = createServer((req, res) => {
  const m = /^\/maker\/([a-z][a-z0-9-]+)\/raw\/commit\/([0-9a-f]{40})\/dream.json$/.exec(req.url);
  assert(m && !req.headers.authorization && !req.headers.cookie);
  const commit = m[2];
  if (unavailable.has(commit)) {
    res.writeHead(404);
    res.end();
    return;
  }
  if (blocked.has(commit)) {
    live.set(commit, res);
    res.on("close", () => {
      if (live.get(commit) === res) live.delete(commit);
    });
  } else res.end(samples.get(commit) ?? relay);
});
function release(n) {
  const rev = revision(n);
  blocked.delete(rev);
  live.get(rev)?.end(relay);
}
let child;
let stopBuilder;
let signer;
let url;
let base;
let endpoint;
let output = "";
function assertCredentialRejection() {
  const malformed = spawnSync(bin, [], {
    cwd: root,
    windowsHide: true,
    timeout: 20000,
    env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, BUILDER_PRIVATE_FILE: seed },
  });
  assert(malformed.status && malformed.stderr.toString().includes("Remove BUILDER_PRIVATE_FILE"));
  const len = Buffer.alloc(4);
  len.writeUInt32BE(relay.length);
  const input = Buffer.concat([len, Buffer.alloc(64, 42), relay]);
  const frame = join(root, "challenge");
  writeFileSync(frame, input, { mode: 0o600 });
  const run = (env) => {
    const fd = openSync(frame, "r");
    try {
      return spawnSync(bin, ["compiler"], {
        cwd: root,
        windowsHide: true,
        timeout: 20000,
        stdio: [fd, "pipe", "pipe"],
        env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, ...env },
      });
    } finally {
      closeSync(fd);
    }
  };
  const clean = run({});
  assert(clean.status === 0 && clean.stdout.length === 33 && clean.stdout[0] === 1);
  for (const setting of ["BUILDER_PRIVATE_FILE", "DATABASE_URL", "KEY_STUDIO"]) {
    const invalid = run({ [setting]: seed });
    assert.equal(invalid.status, 1);
    assert.equal(invalid.stdout.length, 0);
  }
  console.log(
    "API rejects signing configuration. Valid compiler frame accepted only without credentials",
  );
}
async function rejectBroadSeed() {
  if (process.platform === "win32") return;
  const dummy = join(root, "invalid-seed");
  writeFileSync(dummy, randomBytes(32), { mode: 0o600 });
  chmodSync(dummy, 0o640);
  const capture = [];
  const run = async (file, dbUrl) => {
    const stop = await startBuilder(
      bin,
      {
        HOTEL_ID: instance,
        DATABASE_URL: dbUrl,
        PUBLIC_GIT_ORIGIN: base,
        BUILDER_PRIVATE_FILE: file,
        BUILDER_PUBLIC_KEY: signing.publicKey.export({ format: "jwk" }).x,
      },
      (buf) => capture.push(buf),
    );
    await stop();
  };
  await assert.rejects(run(dummy, signer.url), /build coordinator startup failed/);
  assert(Buffer.concat(capture).toString().includes("signing seed must be private"));
  await assert.rejects(run(seed, url.href), /build coordinator startup failed/);
  assert(Buffer.concat(capture).toString().includes("restricted builder role"));
  console.log("Signer refuses group-readable key and API database role");
}
async function start() {
  child = processFor(bin, "api", seed, {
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
      KEY_STUDIO: key,
      KEY_ADMIN: adminKey,
      KEY_TRAVELER: travelerKey,
      PUBLIC_GIT_ORIGIN: base,
      BUILDER_PUBLIC_KEY: signing.publicKey.export({ format: "jwk" }).x,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stderr.on("data", (buf) => {
    output += buf;
  });
  endpoint = await new Promise((resolve, reject) => {
    child.on("error", reject);
    child.once("exit", () => reject(Error("hotel startup failed")));
    child.stdout.on("data", (buf) => {
      output += buf;
      const m = buf.toString().match(/listening on (127\.0\.0\.1:\d+)/);
      if (m) resolve(`http://${m[1]}`);
    });
  });
}
async function startSigning(socket) {
  stopBuilder = await startBuilder(
    resolve(process.argv[2], process.platform === "win32" ? "hotel.exe" : "hotel"),
    {
      HOTEL_ID: instance,
      DATABASE_URL: signer.url,
      PUBLIC_GIT_ORIGIN: base,
      BUILDER_PRIVATE_FILE: seed,
      BUILDER_PUBLIC_KEY: signing.publicKey.export({ format: "jwk" }).x,
      BUILDER_WORKERS: "2",
      ...(socket ? { BUILDER_RUST_SOCKET: socket } : {}),
    },
    (buf) => {
      output += buf;
    },
  );
}
async function stop() {
  await stopBuilder?.();
  stopBuilder = undefined;
  if (child && child.exitCode === null && child.signalCode === null) {
    const closed = once(child, "exit");
    child.kill();
    await closed;
  }
}
async function rpc(command, data = {}, status = 200, subject = "maker", asTraveler = false) {
  if (command === "publish") await prepareEditionTerms(db);
  const admin = subject === "admin" || subject === "old";
  const traveler = asTraveler || subject === "sample-reader";
  const res = await fetch(`${endpoint}/v2`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-hotel-key": admin ? adminKey : traveler ? travelerKey : key,
    },
    body: JSON.stringify({
      instance,
      subject: admin ? "admin" : subject,
      command,
      authenticated: subject === "admin" ? Math.floor(Date.now() / 1000) : 0,
      product: admin ? "admin" : traveler ? "traveler" : "studio",
      data,
    }),
  });
  const result = await res.json();
  assert.equal(res.status, status, `${command} got ${res.status} ${result.error ?? "success"}`);
  return result;
}
async function until(condition, ms = 21000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    const v = await condition();
    if (v) return v;
    await wait(100);
  }
  assert.fail(`wait expired for ${condition.toString()}`);
}
const rows = async () => rpc("jobs");
const get = async (id) => (await rows()).find((r) => r.id === id);
const state = (id, status) =>
  until(async () => {
    const j = await get(id);
    return j?.status === status && j;
  });
const queue = async (dream, n, status = 200) =>
  (await rpc("queue", { dream, revision: revision(n) }, status)).id;
const cancel = ({ id, dream_id: dream, runId }, status, subject) =>
  rpc("cancelBuild", { id, dream, runId }, status, subject);
const expire = (id) =>
  db.query("UPDATE build_job SET claimed=clock_timestamp()-interval '91 seconds' WHERE id=$1", [
    id,
  ]);
const lease = async (id) =>
  (await db.query("SELECT lease FROM build_job WHERE id=$1", [id])).rows[0].lease;
try {
  await db.connect();
  assertCredentialRejection();
  await db.query(`CREATE SCHEMA ${schema}`);
  await db.query(`SET search_path=${schema}`);
  url = new URL(database);
  url.searchParams.set("options", `-csearch_path=${schema}`);
  source.listen(0, "127.0.0.1");
  await once(source, "listening");
  base = `http://127.0.0.1:${source.address().port}`;
  await start();
  signer = await signerRole(db, url);
  await rejectBroadSeed();
  await db.query(`SET ROLE ${signer.name}`);
  try {
    for (const sql of [
      "SELECT subject FROM traveler",
      "SELECT * FROM journal",
      "UPDATE dream SET current_digest=NULL",
      "UPDATE traveler SET creator=true",
      "UPDATE forge_policy SET mode='allow'",
      "UPDATE build_job SET published=true",
      "UPDATE hotel_instance SET allow_rust=true",
    ]) {
      await assert.rejects(db.query(sql), (e) => e.code === "42501");
    }
  } finally {
    await db.query("RESET ROLE");
  }
  await startSigning();
  console.log(
    "Isolated signer role cannot read identities or records, publish, elevate or change Forgejo policy",
  );
  await db.query(
    "INSERT INTO traveler(subject,name,creator) VALUES('maker','Maker',true),('second','Second',true),('sample-reader','Sample Reader',false)",
  );
  await db.query(
    "INSERT INTO traveler(subject,name,operator) VALUES('admin','Admin',true) ON CONFLICT DO NOTHING",
  );
  await readyAccounts(db, false);
  const create = async (slug) =>
    (
      await rpc("create", {
        slug,
        title: slug,
        summary: slug,
        category: "demo",
        source: `${base}/maker/${slug}`,
      })
    ).id;
  const a = await create("one");
  const b = await create("two");
  if (process.env.TEST_RUST_KIT) {
    const { run } = await import("./verify-rust-node.mjs");
    await run({
      db,
      root,
      start: startSigning,
      stop: async () => {
        await stopBuilder?.();
        stopBuilder = undefined;
      },
      serve: (n, bytes) => samples.set(revision(n), bytes),
      rpc,
      a,
      b,
      queue,
      get,
      cancel,
      until,
    });
  } else if (process.argv[3] !== "--examples") {
    // Pause reservation, race the per-actor limit, and ensure stale cancel
    // requests cannot affect a requeued build.
    await db.query("SELECT pg_advisory_lock(208031)");
    for (let n = 1; n <= 10; n++) blocked.add(revision(n));
    const first = await queue(a, 1);
    const rest = await Promise.all(Array.from({ length: 9 }, (_, i) => queue(a, i + 2)));
    await queue(b, 11, 429);
    const queued = await state(first, "queued");
    await cancel(queued, 409, "second");
    await cancel(queued);
    await cancel(queued, 409);
    for (const id of rest) await cancel(await get(id));
    assert.equal(first, await queue(a, 1));
    await cancel(queued, 409);
    const second = await queue(b, 2);
    const waiting = await queue(a, 3);
    assert.equal((await get(first)).attempt, 0);
    await db.query("SELECT pg_advisory_unlock(208031)");
    await until(() => live.has(revision(1)) && live.has(revision(2)));
    assert.equal((await get(waiting)).status, "queued");
    const active = await state(first, "building");
    const oldLease = await lease(first);
    assert(oldLease && active.phase === "fetch");
    assert(!JSON.stringify(await rows()).includes(oldLease));
    await cancel(active);
    release(1);
    await until(() => live.has(revision(3)));
    assert.equal(await lease(first), null);
    console.log(
      "Queue: per-user limit, two workers, queued and in-flight cancellation, owner-only, stale run, no lease disclosure OK",
    );
    // Restart while two requests have uncommitted fetches. Accelerate only
    // the age of those leases, leaving all authorization checks in place.
    const before = await lease(second);
    await stopBuilder();
    stopBuilder = undefined;
    await until(() => live.size === 0);
    await expire(second);
    await expire(waiting);
    await startSigning();
    await until(() => live.has(revision(2)) && live.has(revision(3)));
    const current = await lease(second);
    assert(current && current !== before);
    assert.equal((await get(second)).attempt, 2);
    // Inject an old same-job credential, and a fresh cross-job credential.
    await db.query(
      "UPDATE build_job SET lease=CASE WHEN id=$1 THEN $2 ELSE $3 END WHERE id IN ($1,$4)",
      [second, before, current, waiting],
    );
    const closed = once(live.get(revision(2)), "close");
    release(2);
    release(3);
    await closed;
    await wait(900);
    assert.equal((await db.query("SELECT 1 FROM edition")).rowCount, 0);
    assert.equal((await get(second)).phase, "fetch");
    assert.equal((await get(waiting)).phase, "fetch");
    await expire(second);
    await expire(waiting);
    const candidate = await state(second, "verified");
    assert.equal(candidate.attempt, 3);
    assert.equal(candidate.protocolVersion, 5);
    assert.equal((await state(waiting, "verified")).digest, candidate.digest);
    assert.equal((await db.query("SELECT 1 FROM edition")).rowCount, 2);
    assert.equal(
      (await db.query("SELECT 1 FROM dream WHERE current_digest IS NOT NULL")).rowCount,
      0,
    );
    await cancel(candidate, 409);
    await queue(b, 2, 403);
    // A validated build does not authorize publishing a private or replaced
    // public source. Only the exact pinned version is fetched, even after a
    // newer revision becomes available.
    const publish = { dream: b, digest: candidate.digest, policy: "compatible" };
    unavailable.add(revision(2));
    assert.equal((await rpc("publish", publish, 502)).error, "SOURCE_NOT_AVAILABLE");
    unavailable.delete(revision(2));
    samples.set(revision(2), Buffer.concat([relay, Buffer.from("\n")]));
    assert.equal((await rpc("publish", publish, 409)).error, "SOURCE_CHANGED");
    assert.equal(
      (await db.query("SELECT 1 FROM dream WHERE current_digest IS NOT NULL")).rowCount,
      0,
    );
    assert.equal((await db.query("SELECT 1 FROM build_job WHERE published")).rowCount, 0);
    samples.delete(revision(2));
    samples.set(revision(12), Buffer.from("unrelated later revision"));
    await rpc("publish", publish);
    console.log(
      "T09 public source no longer available or hash changed: fail closed; original exact revision accepted",
    );
    await rpc("publish", { dream: b, digest: candidate.digest, policy: "compatible" }, 409);
    assert.equal((await db.query("SELECT 1 FROM event_log WHERE action='publish'")).rowCount, 1);
    console.log(
      "Queue: abrupt restart, stale and cross-project receipt rejected, bounded retry, signed three-layer candidate and publish exactly once OK",
    );
    const slow = await queue(a, 4);
    await until(() => live.has(revision(4)));
    const timed = await state(slow, "timeout");
    assert(timed.finished && !timed.digest && !timed.phase);
    assert.equal(await lease(slow), null);
    release(4);
    await queue(a, 4);
    await cancel(timed, 409);
    await state(slow, "duplicate");
    const stale = await queue(a, 5);
    await until(() => live.has(revision(5)));
    await db.query("UPDATE build_job SET attempt=3 WHERE id=$1", [stale]);
    await expire(stale);
    await state(stale, "timeout");
    assert(
      !output.includes(oldLease) &&
        !output.includes(before) &&
        !output.includes(current) &&
        !output.includes(key) &&
        !output.includes(url.href),
    );
    console.log(
      "Queue: live HTTP timeout, explicit retry, duplicate suppressed, exhausted restart budget and sanitized logs OK",
    );
  }
  if (!process.env.TEST_RUST_KIT) {
    const { verifyCreators } = await import("./verify-creators.mjs");
    await verifyCreators({
      instance,
      root,
      rpc,
      db,
      until,
      base,
      revision,
      serve: (n, bytes) => samples.set(revision(n), bytes),
    });
    const { verifyExamples } = await import("./verify-examples.mjs");
    await verifyExamples({
      db,
      create,
      queue,
      until,
      publish: (data) => rpc("publish", data),
      traveler: (cmd, data) => rpc(cmd, data, 200, "sample-reader"),
      serve: (n, bytes) => samples.set(revision(n), bytes),
    });
  }
} finally {
  await stop();
  source.closeAllConnections();
  source.close();
  await signer?.close();
  try {
    await db.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
  } finally {
    await db.end();
    rmSync(root, { recursive: true, force: true });
  }
}
