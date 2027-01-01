// Only disposable loopback databases. All secrets and actor identities are generated here.
import { strict as assert } from "node:assert";
import { fork, spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, randomUUID as uuid } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import {
  exerciseFiles,
  folderSession,
  recoveryProgram,
  verifyRecoveryPoint,
} from "../checks/check-files.mjs";
import { stageProgram } from "../checks/program-fixture.mjs";
import { fixtureSource, sourceFixture } from "../checks/verify-source.mjs";
import { readyAccounts } from "../verify-legal.mjs";
import { retimePoint } from "./check-points.mjs";
import { checkTableRecovery, missingTable } from "./check-table-recovery.mjs";
import { checkManagedRoom, seedManagedRoom } from "./managed-room.mjs";
import { recoveryPort } from "./test-port.mjs";
const url = new URL(process.env.TRANSFER_TEST_URL);
assert.equal(url.hostname, "127.0.0.1");
assert.equal(process.env.TRANSFER_TEST_DISPOSABLE, "isolated");
assert.equal(url.pathname, "/postgres");
const base = new pg.Client({ connectionString: url.href });
await base.connect();
const name = `recovery_${randomBytes(6).toString("hex")}`;
await base.query(`CREATE DATABASE ${name}`);
await base.end();
url.pathname = `/${name}`;
const db = new pg.Client({ connectionString: url.href });
await db.connect();
const instance = uuid();
const memberTest = process.env.TRANSFER_MEMBERS === "1";
const dataTest = memberTest || process.env.TRANSFER_STUDIO_DATA === "1";
const registry = await sourceFixture(db);
const dataKey = randomBytes(32).toString("base64url");
const keys = Object.fromEntries(
  ["admin", "traveler", "studio"].map((k) => [k, randomBytes(32).toString("hex")]),
);
const builder = generateKeyPairSync("ed25519");
const visit = randomBytes(32).toString("base64url");
const root = mkdtempSync(join(tmpdir(), "recovery-"));
writeFileSync(join(root, "daydream.volume"), instance);
const exec = resolve(process.argv[2]);
let backend;
const s3 = {};
if (process.env.TRANSFER_STORAGE === "source-s3") {
  const access = randomBytes(10).toString("hex");
  const child = fork(new URL("./object-fixture.mjs", import.meta.url), [root, instance, access], {
    windowsHide: true,
    env: {},
    stdio: ["ignore", "inherit", "inherit", "ipc"],
  });
  backend = child;
  const port = await new Promise((ok, fail) => {
    child.once("message", ok);
    child.once("exit", () => fail(Error("object fixture exited")));
  });
  Object.assign(s3, {
    FILE_BACKEND: "s3",
    FILE_S3_ACCESS_KEY: access,
    FILE_S3_SECRET_KEY: randomBytes(32).toString("hex"),
    FILE_S3_ENDPOINT: `http://127.0.0.1:${port}`,
    FILE_S3_PREFIX: "isolated",
    FILE_S3_BUCKET: "ddh-qa",
    FILE_S3_REGION: "us-east-1",
  });
}
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
let child;
let server;
const now = () => Math.floor(Date.now() / 1000);
const one = async (q, p = []) => (await db.query(q, p)).rows[0];
async function stop() {
  if (child && child.exitCode === null) {
    const done = once(child, "exit");
    child.kill();
    await done;
  }
  child = undefined;
}
async function start(reserve = "0") {
  const bind = `127.0.0.1:${await recoveryPort()}`;
  server = `http://${bind}`;
  child = spawn(exec, [], {
    windowsHide: true,
    cwd: root,
    stdio: "inherit",
    env: {
      SystemRoot: process.env.SystemRoot,
      TEMP: root,
      TMP: root,
      PATH: process.env.PATH,
      HOTEL_ID: instance,
      PUBLIC_GIT_ORIGIN: registry.origin,
      HOTEL_BIND: bind,
      KEY_ADMIN: keys.admin,
      KEY_STUDIO: keys.studio,
      KEY_TRAVELER: keys.traveler,
      HOTEL_VISIT_KEY: visit,
      ...(dataTest ? { HOTEL_DATA_KEY: dataKey } : {}),
      BUILDER_PUBLIC_KEY: builder.publicKey.export({ format: "jwk" }).x,
      ...s3,
      FILE_ROOT: root,
      FILE_RESERVE_BYTES: reserve,
      FILE_WARNING_PERCENT: "1",
      FILE_RESERVE_PERCENT: "0",
      DATABASE_URL: url.href,
    },
  });
  for (let i = 0; i < 150; i++) {
    if (child.exitCode !== null) throw Error("hotel stopped");
    if ((await fetch(`${server}/ready`).catch(() => null))?.ok) return;
    await delay(100);
  }
  throw Error("hotel readiness timeout");
}
async function rpc(
  command,
  data = {},
  product = "traveler",
  status = 200,
  subject = "alice",
  authenticated = now(),
  pushSession = undefined,
  signal = undefined,
  extra = {},
) {
  const legalSequence = pushSession
    ? Number(
        (
          await db.query(
            "SELECT e.sequence FROM legal_event e JOIN traveler a ON a.id=e.account WHERE a.subject=$1 AND e.issue=(SELECT digest FROM legal_issue WHERE scope='hotel' ORDER BY revision DESC LIMIT 1) AND e.purpose='' AND e.action='accepted' ORDER BY e.sequence DESC LIMIT 1",
            [subject],
          )
        ).rows[0].sequence,
      )
    : undefined;
  const r = await fetch(`${server}/v2`, {
    signal,
    method: "POST",
    headers: { "content-type": "application/json", "x-hotel-key": keys[product] },
    body: JSON.stringify({
      ...extra,
      command,
      data,
      product,
      subject,
      authenticated,
      instance,
      pushSession,
      legalSequence,
    }),
  });
  const outText = await r.text();
  let out = {};
  if (outText) {
    try {
      out = JSON.parse(outText);
    } catch {
      out = {
        error: r.ok
          ? "INVALID_RESPONSE"
          : r.status === 408
            ? "REQUEST_TIMEOUT"
            : "UPSTREAM_UNAVAILABLE",
      };
    }
  } else if (!r.ok) {
    out = { error: r.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
  }
  assert(
    [status].flat().includes(r.status),
    `${command}: ${r.status} ${out.error || "unexpected success"}`,
  );
  return out;
}
const admin = (cmd, data, status) => rpc(cmd, data, "admin", status);
const studio = (cmd, data, status, user) => rpc(cmd, data, "studio", status, user);
const inspect = (scope) => admin("inspect", scope);
const confirm = (scope, plan, others = {}) => ({
  ...scope,
  confirmScope: scope.scope,
  confirm: plan.plan,
  ...others,
});
const checkpoint = async () => (await admin("checkpoint")).point;
async function run() {
  await start();
  await db.query(
    "INSERT INTO traveler(subject,name,operator,creator) VALUES ('alice','A',true,true),('bob','B',false,false),('carol','C',false,true)",
  );
  await readyAccounts(db);
  const alice = (await rpc("me")).id;
  const bob = (await rpc("me", {}, "traveler", 200, "bob")).id;
  const carol = (await rpc("me", {}, "studio", 200, "carol")).id;
  await registry.setup();
  if (dataTest) {
    if (memberTest) {
      const { verifyMembers } = await import("./check-members.mjs");
      await verifyMembers({
        db,
        rpc,
        studio,
        admin,
        instance,
        alice,
        bob,
        carol,
        builder,
        start,
        stop,
      });
      return;
    }
    const { verifyStudio } = await import("./check-studio-data.mjs");
    await verifyStudio({
      registry,
      db,
      rpc,
      studio,
      admin,
      instance,
      alice,
      bob,
      carol,
      builder,
      start,
      stop,
    });
    return;
  }
  const source = fixtureSource(db, "archive");
  const { id: dream } = await studio("create", {
    slug: "archive",
    summary: "整理记录和附件",
    category: "工具",
    title: "旅行手记",
    source,
  });
  if (process.env.TRANSFER_RIGHTS === "1") {
    const { verifyRightsRollback } = await import("../verify-legal.mjs");
    await verifyRightsRollback({ db, rpc, dream });
    return;
  }
  const publish = async (dream, source) => {
    const pkg = recoveryProgram();
    const tables = pkg.resources.find((r) => r.id === "notebook").schema.tables;
    for (const [name, permission] of Object.entries({
      personal: "own",
      bulletin: "readOnly",
      staff: "admin",
    })) {
      tables[name] = { permission, columns: { title: { type: "text", required: true } } };
    }
    const ctx = await stageProgram(
      { rpc, db, builder, instance },
      { dream, source, revision: randomBytes(20).toString("hex"), pkg },
    );
    await studio("publish", { dream, digest: ctx.digest, policy: "compatible" });
    return ctx;
  };
  const allow = async (ctx, subject) => {
    const { digest, dream } = ctx;
    await rpc(
      "allowProgram",
      { dream, digest, allow: ["localCompute", "read", "write"] },
      "traveler",
      200,
      subject,
    );
    ctx.epoch = (await rpc("open", ctx, "traveler", 200, subject)).epoch;
  };
  const data = await publish(dream, source);
  for (const subject of ["alice", "bob"]) await allow(data, subject);
  const request = (ctx, operation, subject = "alice", status = 200) =>
    rpc("records", { ...ctx, resource: "notebook", operation }, "traveler", status, subject);
  const commit = (ctx, action, requestId = uuid()) =>
    request(ctx, { kind: "commit", request: requestId, actions: [action] });
  await exerciseFiles({ rpc, data, root, instance, db, backend: backend ? "s3" : "local" });
  if (process.env.TRANSFER_PRESSURE === "1") {
    const { pressure } = await import("./check-pressure.mjs");
    await pressure({ db, rpc, admin, data, start, stop, backend, root });
    return;
  }
  const person = { scope: "traveler", traveler: bob, point: await checkpoint() };
  await db.query(
    "UPDATE traveler SET name='New',favorites=ARRAY[$2::uuid],creator=true WHERE id=$1",
    [bob, dream],
  );
  const before = await inspect(person);
  assert.equal(before.profiles, 1);
  const reverted = await admin("restore", confirm(person, before));
  assert.deepEqual(await one("SELECT name,favorites,creator FROM traveler WHERE id=$1", [bob]), {
    name: "B",
    favorites: [],
    creator: true,
  });
  await admin("setPointLock", { point: reverted.guard, locked: false, releaseManual: true }, 409);
  const undo = { ...person, point: reverted.guard };
  await admin("restore", confirm(undo, await inspect(undo)));
  assert.equal((await one("SELECT name FROM traveler WHERE id=$1", [bob])).name, "New");
  console.log("Profile rollback, guard, authority retained and recovery undo OK");

  const project = { scope: "dream", dream, point: await checkpoint() };
  const currentEpoch = async () => Number((await one("SELECT epoch FROM hotel_instance")).epoch);
  data.epoch = await currentEpoch();
  const action = { kind: "kvSet", key: "independent", value: "after" };
  await commit(data, action);
  const delegation = { dream, maintainer: carol, hours: 1 };
  await studio("setRecoveryDelegate", delegation, 403, "carol");
  await rpc("setRecoveryDelegate", delegation, "studio", 403, "alice", now() - 300);
  await studio("setRecoveryDelegate", delegation);
  assert.equal((await studio("recoverableDreams", {}, 200, "carol")).length, 1);
  await studio("points", { dream: uuid() }, 403, "carol");
  await studio("inspect", { ...project, traveler: alice }, 403, "carol");
  await studio("inspect", person, 403, "carol");
  const all = { scope: "hotel", point: project.point };
  await studio("inspect", all, 403, "carol");
  const otherSource = fixtureSource(db, "elsewhere");
  const unrelated = await studio("create", {
    slug: "elsewhere",
    summary: "独立",
    category: "工具",
    title: "另一个手记",
    source: otherSource,
  });
  const otherData = await publish(unrelated.id, otherSource);
  await allow(otherData, "alice");
  const latest = (id) =>
    one(
      "SELECT j.digest FROM journal j JOIN managed_item m ON m.ledger=j.k AND m.dream=j.dream_id " +
        "WHERE m.owner=$1 AND m.dream=$2 AND m.resource='notebook' AND m.alias=$3 " +
        "ORDER BY j.change_id DESC LIMIT 1",
      [alice, id, action.key],
    );
  const originalHash = (await latest(dream)).digest;
  assert.match(originalHash, /^[a-f0-9]{64}$/);
  // Two real applications reference the same value through distinct managed IDs.
  const otherValue = (await commit(otherData, action)).changes[0];
  assert.equal((await latest(unrelated.id)).digest, originalHash);
  const delegated = await studio("inspect", project, 200, "carol");
  await studio("setRecoveryDelegate", { ...delegation, hours: 0 });
  await studio("restore", confirm(project, delegated), 403, "carol");
  await studio("setRecoveryDelegate", delegation);
  await studio("restore", confirm(project, delegated), 409, "carol");
  const clean = await studio("inspect", project, 200, "carol");
  const restoredProject = await studio("restore", confirm(project, clean), 200, "carol");
  assert.equal((await latest(dream)).digest, null);
  assert.equal((await latest(unrelated.id)).digest, originalHash);
  await studio("restore", confirm(project, clean), 409, "carol");
  console.log("Scoped delegate, reauthentication, revocation, reissue and single-use check OK");
  // Leave only historical references to this blob. Restore it through the
  // actual guard with scoped authority, without reviving the unrelated record.
  otherData.epoch = await currentEpoch();
  await commit(otherData, { kind: "kvDelete", key: action.key, revision: otherValue.revision });
  assert.equal((await latest(unrelated.id)).digest, null);
  const rollback = { ...project, point: restoredProject.guard };
  const guardPlan = await studio("inspect", rollback, 200, "carol");
  assert.equal(guardPlan.changes, 1);
  await studio("restore", confirm(all, guardPlan), 403, "carol");
  await studio("restore", confirm(person, guardPlan), 403, "carol");
  await studio("restore", confirm(rollback, guardPlan), 200, "carol");
  assert.equal((await latest(dream)).digest, originalHash);
  assert.equal((await latest(unrelated.id)).digest, null);
  console.log(
    "T23 history-only guard restored by delegate, hotel and traveler denied, other project unchanged",
  );
  const put = async (k, body, owner = alice) => {
    const bytes = Buffer.from(JSON.stringify(body));
    const digest = hash(bytes);
    await db.query("INSERT INTO record_blob VALUES($1,$2,$2) ON CONFLICT DO NOTHING", [
      digest,
      bytes,
    ]);
    return (
      await one(
        "INSERT INTO journal(traveler_id,dream_id,k,digest,request_id) VALUES($1,$2,$3,$4,gen_random_uuid()) RETURNING change_id",
        [owner, dream, k, digest],
      )
    ).change_id;
  };
  await checkTableRecovery({
    db, data, alice, bob, rpc, admin, studio, allow, currentEpoch,
    inspect, confirm, checkpoint, request, commit, put,
  });
  data.epoch = await currentEpoch();
  const item = (await commit(data, { kind: "create", table: "docs", values: { title: "before" } }))
    .changes[0];
  const member = (
    await one("SELECT member FROM app_member WHERE dream=$1 AND account=$2", [dream, bob])
  ).member;
  const photo = await one(
    "SELECT id FROM visible_attachment WHERE traveler_id=$1 AND dream_id=$2 AND kind='image/png'",
    [alice, dream],
  );
  const file = folderSession(rpc, data);
  await file("fileShare", {
    id: photo.id,
    revision: 0,
    linked: item.id,
    ceiling: [member],
    independent: [],
  });
  const photoBefore = await file("fileRead", { id: photo.id, variant: "thumbnail" }, 200, "bob");
  const received = () =>
    admin("fileStorage", { traveler: bob, dream, kind: "image/png", role: "recipient" });
  assert.equal((await received()).files, 1);
  {
    // Deletion tears down a file link. Take a checkpoint before uploading
    // this separate file so only its journal entry changes while the real
    // association, record and recipient still exist at inspection time.
    const attachmentOnly = { scope: "dream", dream, point: await checkpoint() };
    const login = uuid();
    const upload = folderSession(rpc, data, login);
    const content = Buffer.from("linked recovery fixture");
    const draft = {
      request: uuid(),
      name: "linked.bin",
      bytes: content.length,
      kind: "application/octet-stream",
      checksum: hash(hash(content)),
    };
    await rpc(
      "consentUpload",
      { dream, folder: "archive", ...draft },
      "traveler",
      200,
      "alice",
      undefined,
      login,
    );
    const { id } = await upload("fileBegin", draft);
    const request = draft.request;
    await upload("filePart", {
      id, request, part: 0, sha256: hash(content), data: content.toString("base64"),
    });
    await upload("fileCommit", { id, request });
    await upload("fileShare", {
      id, revision: 0, linked: item.id, ceiling: [member], independent: [],
    });
    const readLinked = () => upload("fileRead", { id, part: 0 }, 200, "bob");
    assert.equal((await readLinked()).data, content.toString("base64"));
    const filePlan = await inspect(attachmentOnly);
    assert.equal(filePlan.changes, 1);
    assert.equal(filePlan.files, 1);
    assert.equal(filePlan.conflicts.length, 1);
    assert.equal(filePlan.conflicts[0].object, item.id);
    assert.deepEqual(filePlan.conflicts[0].related, [bob]);
    await missingTable({ db, admin, confirm }, attachmentOnly, filePlan, "docs");
    assert.equal((await readLinked()).data, content.toString("base64"));
    await upload("fileDelete", { id, request: uuid() });
    await upload("fileRead", { id, part: 0 }, 404, "bob");
    assert.equal((await inspect(attachmentOnly)).changes, 0);
  }
  const checkpointShared = { scope: "dream", dream, point: await checkpoint() };
  const middle = (
    await commit(data, { kind: "update", table: "docs", ...item, values: { title: "middle" } })
  ).changes[0];
  await commit(data, { kind: "update", table: "docs", ...middle, values: { title: "after" } });
  const docs = () => request(data, { kind: "list", selection: { table: "docs" } });
  assert.equal((await docs()).rows[0].values.title, "after");
  const limited = await studio("inspect", checkpointShared, 200, "carol");
  assert.equal(limited.requiresAdmin, true);
  assert.equal(limited.plan, undefined);
  assert.deepEqual(limited.conflicts, []);
  const original = await inspect(checkpointShared);
  assert.equal(original.conflicts.length, 1);
  assert.equal(original.conflicts[0].kind, "document");
  // Two edits to one ledger key still constitute one rollback decision.
  assert.equal(original.conflicts[0].later, 2);
  assert.equal(original.conflicts[0].affected, 1);
  assert.deepEqual(original.conflicts[0].related, [bob]);
  assert(!JSON.stringify(original).includes("before"));
  const outcome = { id: original.conflicts[0].id, choice: "restore", reason: "管理员逐项确认" };
  await admin("restore", confirm(checkpointShared, original), 409);
  await admin(
    "restore",
    confirm(checkpointShared, original, { decisions: [outcome, outcome] }),
    409,
  );
  await admin(
    "restore",
    confirm(checkpointShared, original, { decisions: [{ ...outcome, reason: "  " }] }),
    409,
  );
  // Compact just the intermediate revision on this disposable database. A
  // preview showing two edits no longer describes the remaining revision.
  const preCompact = await inspect(checkpointShared);
  const compact = await db.query(
    "WITH removed AS (DELETE FROM journal WHERE change_id=(" +
      "SELECT j.change_id FROM journal j JOIN managed_item m ON m.ledger=j.k " +
      "WHERE m.id=$1 ORDER BY j.change_id DESC OFFSET 1 LIMIT 1) RETURNING *) " +
      "INSERT INTO recovery_receipt(traveler_id,dream_id,request_id,change_id,k,digest) " +
      "SELECT traveler_id,dream_id,request_id,change_id,k,digest FROM removed",
    [item.id],
  );
  assert.equal(compact.rowCount, 1);
  await admin("restore", confirm(checkpointShared, preCompact, { decisions: [outcome] }), 409);
  const afterCompact = await inspect(checkpointShared);
  assert.equal(afterCompact.conflicts[0].later, 1);
  assert.equal((await docs()).rows[0].values.title, "after");
  await rpc("revoke", { dream, cap: "open" }, "traveler", 200, "bob");
  assert.equal((await received()).files, 0);
  await admin("restore", confirm(checkpointShared, afterCompact, { decisions: [outcome] }), 409);
  const keep = await inspect(checkpointShared);
  assert.equal(
    (
      await admin(
        "restore",
        confirm(checkpointShared, keep, { decisions: [{ ...outcome, choice: "keep" }] }),
      )
    ).count,
    0,
  );
  const beforeDelete = { scope: "dream", dream, point: await checkpoint() };
  await file("fileDelete", { id: photo.id, request: uuid() });
  const detached = await inspect(beforeDelete);
  assert.equal(detached.changes, 1);
  assert.equal(detached.files, 1);
  assert.deepEqual(detached.conflicts, []);
  const fresh = await inspect(checkpointShared);
  assert.equal(fresh.changes, 2);
  assert.equal(fresh.files, 1);
  assert.equal(fresh.conflicts.length, 1);
  assert.deepEqual(fresh.conflicts[0].related, []);
  await admin("restore", confirm(checkpointShared, fresh, { decisions: [outcome] }));
  await request(data, { kind: "kvGet", key: action.key }, "alice", 409);
  data.epoch = await currentEpoch();
  assert.equal((await docs()).rows[0].values.title, "before");
  assert.deepEqual(await file("fileRead", { id: photo.id, variant: "thumbnail" }), photoBefore);
  assert.equal((await inspect(checkpointShared)).changes, 0);
  await rpc("open", data, "traveler", 403, "bob");
  await allow(data, "bob");
  const reopened = folderSession(rpc, data);
  await reopened("fileRead", { id: photo.id, variant: "thumbnail" }, 404, "bob");
  assert.equal((await received()).files, 0);
  console.log(
    "Shared document and photo restored, administrator decisions, revocation invalidates review and no file access revival OK",
  );

  // A message at epoch one is accessible to the sender and Bob's enrolled
  // device, never to another trusted device admitted at epoch two.
  const sender = uuid();
  const receiver = uuid();
  const later = uuid();
  for (const [device, account] of [[sender, alice], [receiver, bob], [later, bob]]) {
    await db.query(
      "INSERT INTO device_identity(id,traveler_id,signing,exchange,state) VALUES($1,$2,$3,$4,'trusted')",
      [device, account, randomBytes(32), randomBytes(32)],
    );
  }
  const managed = await seedManagedRoom(db, dream, alice, sender, [
    [bob, receiver, 1],
    [bob, later, 2],
  ]);
  const { room, seq: n, ledger: chat } = managed;
  const attachment = await one(
    "SELECT id,bytes,ledger_key FROM visible_attachment WHERE traveler_id=$1 AND kind='application/octet-stream' ORDER BY bytes DESC LIMIT 1",
    [alice],
  );
  await db.query("INSERT INTO secure_media VALUES($1,$2,$3,$4)", [attachment.id, room, sender, n]);
  const query = { traveler: alice, dream, room, min: attachment.bytes, max: attachment.bytes };
  const report = await admin("fileStorage", query);
  assert.equal(report.files, 1);
  assert.equal(report.references, 2);
  assert.equal(report.physical, attachment.bytes);
  assert.equal(report.reclaimable, 0);
  assert.equal((await admin("fileStorage", { ...query, traveler: bob })).files, 0);
  assert.equal(
    (await admin("fileStorage", { ...query, traveler: bob, role: "recipient" })).files,
    1,
  );
  assert.equal((await admin("fileStorage", { ...query, room: uuid() })).files, 0);
  await admin("fileStorage", { ...query, max: 0 }, 400);
  await rpc("fileStorage", query, "traveler", 403);
  await studio("fileStorage", query, 403);
  console.log(
    "Traveler × dream × conversation and recipient, two references, one object, no reclaim OK",
  );
  const beforeRoomEpoch = await currentEpoch();
  const staleRoom = uuid();
  await db.query(
    "INSERT INTO secure_room(id,dream,owner,data_epoch) VALUES ($1,$2,$3,$4)",
    [staleRoom, dream, alice, beforeRoomEpoch - 1],
  );
  await db.query(
    "INSERT INTO mls_group(id,dream_id,owner_id,epoch,tree_hash,data_epoch) SELECT id,dream,owner,1,$2,data_epoch FROM secure_room WHERE id=$1",
    [staleRoom, hash(staleRoom)],
  );
  const independent = uuid();
  const expired = uuid();
  for (const [group, generation] of [
    [independent, beforeRoomEpoch],
    [expired, beforeRoomEpoch - 1],
  ]) {
    await db.query(
      "INSERT INTO mls_group(id,dream_id,owner_id,epoch,tree_hash,data_epoch) VALUES ($1,$2,$3,7,$4,$5)",
      [group, dream, alice, hash(group), generation],
    );
  }
  const otherScope = { scope: "dream", dream: unrelated.id, point: await checkpoint() };
  otherData.epoch = beforeRoomEpoch;
  await commit(otherData, { ...action, key: "independent-rollback" });
  await admin("restore", confirm(otherScope, await inspect(otherScope)));
  assert.equal(await currentEpoch(), beforeRoomEpoch + 1);
  // An unrelated rollback invalidates transient purpose tickets. It cannot
  // hide live conversations, promote a new device or revive a stale group.
  await checkManagedRoom(db, managed, [sender, receiver], true);
  assert.equal(
    (
      await one(
        "SELECT r.data_epoch=g.data_epoch AND r.data_epoch=$2 AS stale FROM secure_room r JOIN mls_group g ON g.id=r.id WHERE r.id=$1",
        [staleRoom, beforeRoomEpoch - 1],
      )
    ).stale,
    true,
  );
  // Independently routed groups keep their current MLS generation and tree.
  // Only a formerly live group may follow the hotel's new data generation.
  for (const [group, generation] of [
    [independent, beforeRoomEpoch + 1],
    [expired, beforeRoomEpoch - 1],
  ]) {
    const { valid } = await one(
      "SELECT epoch=7 AND tree_hash=$2 AND data_epoch=$3 AS valid FROM mls_group WHERE id=$1",
      [group, hash(group), generation],
    );
    assert.equal(valid, true);
  }
  console.log("Unrelated rollback retained live MLS groups without reviving expired ones");
  const chatScope = { scope: "hotel", point: await checkpoint() };
  const hideMessage = async () => {
    for (const k of [chat, attachment.ledger_key]) {
      await db.query(
        "INSERT INTO journal(traveler_id,dream_id,k,request_id) VALUES($1,$2,$3,gen_random_uuid())",
        [alice, dream, k],
      );
    }
    await checkManagedRoom(db, managed, [], true);
  };
  await hideMessage();
  const chatPlan = await inspect(chatScope);
  assert.equal(chatPlan.conflicts.length, 1);
  assert.equal(chatPlan.conflicts[0].affected, 2);
  assert.deepEqual(chatPlan.conflicts[0].related, [alice, bob].sort());
  const decide = { ...outcome, id: chatPlan.conflicts[0].id };
  const applyChat = (plan, status = 200) =>
    admin("restore", confirm(chatScope, plan, { decisions: [decide] }), status);
  await db.query("UPDATE device_identity SET state='revoked' WHERE id=$1", [receiver]);
  await applyChat(chatPlan, 409);
  const restrictedChat = await inspect(chatScope);
  assert.deepEqual(restrictedChat.conflicts[0].related, [alice]);
  assert.equal((await applyChat(restrictedChat)).count, 2);
  await checkManagedRoom(db, managed, [sender], true);
  assert.equal(
    (await admin("fileStorage", { ...query, traveler: bob, role: "recipient" })).files,
    0,
  );
  await hideMessage();
  const retractionPlan = await inspect(chatScope);
  await db.query("UPDATE secure_message SET retracted=true WHERE n=$1", [n]);
  await applyChat(retractionPlan, 409);
  const withdrawn = await inspect(chatScope);
  assert.equal(withdrawn.changes, 0);
  assert.equal(withdrawn.protected, 2);
  console.log("Room rollback preserved current MLS epoch, membership limits and withdrawal OK");
  const sec = uuid();
  const object = uuid();
  const version = uuid();
  const itemId = uuid();
  await db.query(
    "INSERT INTO cloud_object(dream,resource,kind,object_id,declaration,revision,encrypted) VALUES($1,'vault','document',$2,'{}',1,true)",
    [dream, object],
  );
  const key = `@sealed/storage/${object}/${itemId}`;
  const first = await put(key, { cipher: "prior" });
  await db.query(
    "INSERT INTO encrypted_edition(version,owner,object_id,item,change_id,digest) VALUES($1,$2,$3,$4,$5,'fixture')",
    [version, alice, object, itemId, first],
  );
  await db.query(
    "INSERT INTO encrypted_recipient(owner,object_id,item,actor,history,snapshot,boundary) VALUES($1,$2,$3,$4,'future',$5,$6)",
    [alice, object, itemId, bob, sec, first],
  );
  const vaultScope = { scope: "dream", dream, point: await checkpoint() };
  await put(key, { cipher: "new" });
  const sharing = await inspect(vaultScope);
  assert.equal(sharing.conflicts[0].kind, "encrypted");
  await db.query("DELETE FROM encrypted_recipient WHERE owner=$1 AND actor=$2", [alice, bob]);
  await admin(
    "restore",
    confirm(vaultScope, sharing, { decisions: [{ ...outcome, id: sharing.conflicts[0].id }] }),
    409,
  );
  await db.query(
    "INSERT INTO sync_object_key(actor,object_id,key_version,nonce_b64,wrapped_b64) VALUES($1,$2,1,$3,$4)",
    [alice, object, randomBytes(12).toString("base64"), randomBytes(48).toString("base64")],
  );
  const privateData = await inspect(vaultScope);
  assert.equal(privateData.conflicts.length, 0);
  await admin("restore", confirm(vaultScope, privateData));
  assert.equal((await one("SELECT count(*) FROM encrypted_recipient")).count, "0");
  assert.equal(
    (
      await one(
        "SELECT revoked_at IS NOT NULL retired FROM sync_object_key WHERE actor=$1 AND object_id=$2",
        [alice, object],
      )
    ).retired,
    true,
  );
  assert.equal((await one("SELECT count(*) FROM cloud_run WHERE dream=$1", [dream])).count, "0");
  console.log(
    "Message and media atomic decision, retraction, encrypted withdrawal and unchanged admission OK",
  );

  {
    const target = { scope: "dream", dream, point: await checkpoint() };
    const usage = () =>
      one(
        "SELECT coalesce(sum(bytes),0) AS used,(SELECT count(*) FROM visible_attachment WHERE dream_id=$1) AS files FROM billed_size WHERE dream_id=$1",
        [dream],
      );
    const before = await usage();
    assert.notEqual(before.files, "0");
    const value = Buffer.from(JSON.stringify({ test: "many" }));
    await db.query("INSERT INTO record_blob VALUES($1,$2,$2)", [hash(value), value]);
    await db.query(
      "WITH ids AS (SELECT gen_random_uuid() id,n FROM generate_series(1,10005)n), " +
        "items AS (INSERT INTO managed_item(id,dream,resource,collection,owner,ledger,alias) " +
        "SELECT id,$2,'notebook','',$1,'@record/'||id,'multiple-'||n FROM ids RETURNING ledger) " +
        "INSERT INTO journal(traveler_id,dream_id,k,digest,request_id) SELECT $1,$2,ledger,$3,gen_random_uuid() FROM items",
      [alice, dream, hash(value)],
    );
    assert.deepEqual(await usage(), {
      ...before,
      used: String(BigInt(before.used) + BigInt(value.length * 10005)),
    });
    const review = await inspect(target);
    assert.equal(review.changes, 10005);
    const applied = await admin("restore", confirm(target, review));
    assert.equal(applied.count, 10005);
    assert.equal(
      (
        await one(
          "SELECT count(*) FROM live_record_size l JOIN managed_item i ON i.ledger=l.k WHERE i.alias LIKE 'multiple-%'",
        )
      ).count,
      "0",
    );
    assert.deepEqual(await usage(), before);
    console.log("10005 revisions streamed and restored atomically OK");
  }
  const { verifyInspection } = await import("./check-inspection.mjs");
  await verifyInspection({
    db,
    rpc,
    admin,
    studio,
    checkpoint,
    confirm,
    alice,
    delegation,
    data: { ...data, epoch: await currentEpoch() },
  });
  const snapshot = await checkpoint();
  assert.equal((await verifyRecoveryPoint(rpc, snapshot)).valid, true);
  const hour = Math.floor(now() / 3600);
  const rotate = async (slot, locked = false) => {
    const id = await retimePoint(db, await checkpoint(), slot, locked);
    assert.equal((await verifyRecoveryPoint(rpc, id)).valid, true);
    return id;
  };
  const hours = [await rotate(hour - 10), await rotate(hour - 11)];
  const pairs = [];
  const days = Math.floor(hour / 24);
  for (const age of [2, 18, 92, 540, 930]) {
    const slot = (days - age) * 24;
    pairs.push([await rotate(slot + 1), await rotate(slot + 2)]);
  }
  const locked = await rotate((days - 18) * 24 + 3, true);
  data.epoch = await currentEpoch();
  const initialKey = "test-intermediate";
  const initialValue = uuid();
  const initialRequest = uuid();
  const change = { kind: "kvSet", key: initialKey, value: initialValue };
  const beforeCompact = (await one("SELECT coalesce(max(n),0) n FROM event_log")).n;
  const firstWrite = await commit(data, change, initialRequest);
  const firstInternal = await one(
    "SELECT j.k,j.request_id,j.change_id FROM journal j JOIN managed_item m ON m.ledger=j.k " +
      "WHERE m.id=$1 AND j.dream_id=$2",
    [firstWrite.changes[0].id, dream],
  );
  let revisionBefore = firstWrite.changes[0].revision;
  for (let i = 0; i < 25; i++) {
    const result = await commit(data, { ...change, value: uuid(), revision: revisionBefore });
    revisionBefore = result.changes[0].revision;
  }
  const missing = await one("SELECT id FROM checkpoint WHERE slot=$1", [hour]);
  if (missing)
    for (const [table, field] of [
      ["checkpoint_health", "point"],
      ["checkpoint_seal", "point"],
      ["checkpoint_mirror", "point"],
      ["checkpoint", "id"],
    ]) {
      await db.query(`DELETE FROM ${table} WHERE ${field}=$1`, [missing.id]);
    }
  const waitFor = async (statement, description, params = []) => {
    for (let i = 0; i < 120; i++) {
      if ((await one(statement, params))?.ok) return;
      await delay(80);
    }
    throw Error(description);
  };
  await stop();
  await start();
  // Other objects may have receipts from an earlier compaction.
  await waitFor(
    "SELECT count(*)=25 AS ok FROM recovery_receipt WHERE dream_id=$1 AND k=$2",
    "hourly compaction failed",
    [dream, firstInternal.k],
  );
  const retained = new Map((await admin("points")).map((p) => [p.id, p]));
  for (const [older, newer] of pairs) {
    assert(!retained.has(older), "redundant prior point");
    assert(retained.has(newer));
    assert.equal((await verifyRecoveryPoint(rpc, newer)).valid, true);
  }
  assert.deepEqual([...new Set(pairs.map(([, p]) => retained.get(p).tier))], [1, 2, 3, 4]);
  for (const h of hours) assert.equal(retained.get(h).tier, 0);
  assert(retained.has(locked));
  assert.equal(
    (await one("SELECT count(*) FROM journal WHERE k=$1", [firstInternal.k])).count,
    "1",
  );
  assert.deepEqual(await commit(data, change, initialRequest), { ...firstWrite, replay: true });
  assert.equal(
    (await one("SELECT count(*) FROM journal WHERE k=$1", [firstInternal.k])).count,
    "1",
  );
  assert.equal(
    (
      await one("SELECT count(*) FROM managed_receipt WHERE actor=$1 AND request=$2", [
        alice,
        initialRequest,
      ])
    ).count,
    "1",
  );
  const receiptCount = await one(
    `SELECT count(*)::int AS versions, count(*) FILTER (
       WHERE request_id=$3 AND change_id=$4 AND digest=$5)::int AS original
     FROM recovery_receipt WHERE dream_id=$1 AND k=$2`,
    [
      dream,
      firstInternal.k,
      firstInternal.request_id,
      firstInternal.change_id,
      hash(JSON.stringify(initialValue)),
    ],
  );
  assert.deepEqual(receiptCount, { versions: 25, original: 1 });
  const auditCount = await one(
    "SELECT sum((detail->>'versions')::bigint) AS n FROM event_log WHERE action='compactVersions' AND n>$1",
    [beforeCompact],
  );
  assert.ok(Number(auditCount.n) >= receiptCount.versions);
  assert.equal(
    (
      await one("SELECT count(*) FROM record_blob WHERE digest=$1", [
        hash(JSON.stringify(initialValue)),
      ])
    ).count,
    "0",
  );
  await db.query("UPDATE checkpoint_seal SET checksum='damaged' WHERE point=$1", [hours[0]]);
  assert.equal((await verifyRecoveryPoint(rpc, hours[0])).repairs, 1);
  for (const id of [hours[1], pairs[2][1], pairs[4][1]])
    assert.equal((await verifyRecoveryPoint(rpc, id)).valid, true);
  console.log(
    "Five UTC tiers, yearly representatives, protected point, 25 compacted versions, replay, isolated repair OK",
  );

  const staged = randomBytes(8192);
  data.epoch = await currentEpoch();
  const params = {
    request: uuid(),
    name: "stage.bin",
    bytes: staged.length,
    kind: "application/octet-stream",
    checksum: hash(hash(staged)),
  };
  const uploadLogin = uuid();
  const stage = folderSession(rpc, data, uploadLogin);
  await rpc(
    "consentUpload",
    { dream, folder: "archive", ...params },
    "traveler",
    200,
    "alice",
    undefined,
    uploadLogin,
  );
  const { id } = await stage("fileBegin", params);
  await stage("filePart", {
    ...params,
    id,
    part: 0,
    sha256: hash(staged),
    data: staged.toString("base64"),
  });
  await db.query("UPDATE attachment SET expires=now()-interval '1 hour' WHERE id=$1", [id]);
  await stop();
  await start("100000000000000000");
  if (backend) {
    const report = await admin("fileStorage");
    assert.equal(report.free, null);
    assert.equal(report.metrics.pressure, null);
    assert.equal(report.thresholds, null);
    await admin(
      "setStorageThresholds",
      { target: "bucket", revision: 0, warning: 20, reserve: 15, minimum: 0 },
      409,
    );
    assert.equal(
      (await one("SELECT count(*) FROM attachment_chunk WHERE file_id=$1", [id])).count,
      "1",
    );
    console.log("Unknown S3 capacity retained expired assets; no inferred pressure OK");
  } else {
    await waitFor("SELECT phase='warning' ok FROM recovery_pressure", "expected capacity warning");
    assert((await admin("fileStorage")).shortfall > 0);
    await stop();
    await start("100000000000000000");
    await waitFor(
      "SELECT EXISTS(SELECT FROM event_log WHERE action='automaticCleanup' AND detail->>'phase'='expired') ok",
      "expected expired cleanup",
    );
    await waitFor(
      "SELECT NOT EXISTS(SELECT FROM chunk_retirement) ok",
      "retirement queue did not drain",
    );
    assert.equal(
      (await one("SELECT count(*) FROM attachment_chunk WHERE file_id=$1", [id])).count,
      "0",
    );
    assert((await verifyRecoveryPoint(rpc, locked)).valid);
    await stop();
    await start();
    await waitFor(
      "SELECT NOT EXISTS(SELECT FROM recovery_pressure) ok",
      "expected pressure recovery",
    );
    console.log(
      "Pressure warning, restart, expired first, physical release, protected file and water recovery OK",
    );
    const config = (await admin("fileStorage")).thresholds;
    assert.equal(config.revision, 0);
    const next = { ...config, warning: 12, reserve: 4, minimum: 1048576 };
    await studio("setStorageThresholds", next, 403);
    await rpc("setStorageThresholds", next, "admin", 403, "alice", now() - 300);
    await admin("setStorageThresholds", { ...next, warning: 4 }, 400);
    await admin("setStorageThresholds", { ...next, minimum: -1 }, 400);
    await admin("setStorageThresholds", { ...next, target: "different" }, 409);
    const settings = await admin("setStorageThresholds", next);
    assert.equal(settings.revision, 1);
    assert.deepEqual((await admin("fileStorage")).thresholds, settings);
    await admin("setStorageThresholds", next, 409);
    await stop();
    await start();
    const live = await admin("fileStorage");
    assert.deepEqual(live.thresholds, settings);
    assert.equal(live.reserve, Math.max(1048576, Math.floor(live.total / 100) * 4));
    assert.equal(live.warning, Math.floor(live.total / 100) * 12);
    console.log(
      "Administrative limits, stale write, reauthentication, target mismatch and restart OK",
    );
  }
}
try {
  await run();
} finally {
  await stop();
  registry.close();
  backend?.kill();
  await db.end();
}
