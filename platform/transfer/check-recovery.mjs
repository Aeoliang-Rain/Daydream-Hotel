// Only disposable loopback databases. All secrets and actor identities are generated here.
import { strict as assert } from "node:assert";
import { fork, spawn } from "node:child_process";
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign,
  randomUUID as uuid,
} from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import pg from "../../apps/api/node_modules/pg/esm/index.mjs";
import { exerciseFiles, verifyRecoveryPoint } from "../checks/check-files.mjs";
import { readyAccounts } from "../verify-legal.mjs";
import { sourceFixture } from "../checks/verify-source.mjs";
import { testPort } from "./test-port.mjs";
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
const registry = dataTest ? await sourceFixture(db) : undefined;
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
  const bind = `127.0.0.1:${await testPort()}`;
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
      PUBLIC_GIT_ORIGIN: registry?.origin,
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
      out = { error: r.ok ? "INVALID_RESPONSE" : r.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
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
  if (dataTest) {
    await registry.setup();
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
  const source = "https://github.com/example/book";
  const { id: dream } = await studio("create", {
    slug: "book",
    summary: "阅读",
    category: "书籍",
    title: "书库",
    source,
  });
  if (process.env.TRANSFER_RIGHTS === "1") {
    const { verifyRightsRollback } = await import("../verify-legal.mjs");
    await verifyRightsRollback({ db, rpc, dream });
    return;
  }
  const manifest = {
    books: [{ author: "作者", title: "书" }],
    format: "daydream.library/1",
    sdk: 4,
    version: "1.0.0",
  };
  const digest = hash(JSON.stringify(manifest));
  const revision = "a".repeat(40);
  const signature = sign(
    null,
    Buffer.from(["ddh-library-v1", instance, dream, revision, source, digest].join("\n")),
    builder.privateKey,
  );
  await db.query(
    "INSERT INTO edition(dream_id,digest,version,revision,sdk,manifest,signature) VALUES($1,$2,'1.0.0',$3,4,$4,$5)",
    [dream, digest, revision, manifest, signature],
  );
  await db.query(
    "INSERT INTO build_job(dream_id,digest,revision,status,published) VALUES($1,$2,$3,'verified',true)",
    [dream, digest, revision],
  );
  await db.query("UPDATE dream SET current_digest=$2,published=now() WHERE id=$1", [dream, digest]);
  for (const subject of ["alice", "bob"])
    for (const cap of ["open", "read", "write"])
      await rpc("grant", { dream, cap }, "traveler", 200, subject);
  const data = { dream, digest, version: "1.0.0", sdk: 4, epoch: 1 };
  for (const u of ["alice", "bob"]) await rpc("open", data, "traveler", 200, u);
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
  const request = {
    ...data,
    epoch: await currentEpoch(),
    key: "independent",
    request: uuid(),
    revision: 0,
    value: "after",
  };
  await rpc("write", request);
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
  const unrelated = await studio("create", {
    slug: "elsewhere",
    summary: "独立",
    category: "书籍",
    title: "另一本书",
    source,
  });
  const latest = (id) =>
    one(
      "SELECT digest FROM journal WHERE traveler_id=$1 AND dream_id=$2 AND k=$3 ORDER BY change_id DESC LIMIT 1",
      [alice, id, request.key],
    );
  const originalHash = (await latest(dream)).digest;
  assert.match(originalHash, /^[a-f0-9]{64}$/);
  // A second project references the same content, with its own ownership.
  await db.query(
    "INSERT INTO journal(traveler_id,dream_id,k,digest,request_id) VALUES($1,$2,$3,$4,gen_random_uuid())",
    [alice, unrelated.id, request.key, originalHash],
  );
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
  await db.query(
    "INSERT INTO journal(traveler_id,dream_id,k,request_id) VALUES($1,$2,$3,gen_random_uuid())",
    [alice, unrelated.id, request.key],
  );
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
  const item = uuid();
  const ledger = `@record/${item}`;
  const member = (
    await one("SELECT member FROM app_member WHERE dream=$1 AND account=$2", [dream, bob])
  ).member;
  await db.query("INSERT INTO managed_contract VALUES($1,'test','sample','{}','{}')", [dream]);
  await db.query(
    "INSERT INTO managed_item(id,dream,resource,collection,owner,ledger,readers) VALUES($1,$2,'test','docs',$3,$4,ARRAY[$5::uuid])",
    [item, dream, alice, ledger, member],
  );
  await put(ledger, { a: "before" });
  const checkpointShared = { scope: "dream", dream, point: await checkpoint() };
  await put(ledger, { a: "after" });
  const limited = await studio("inspect", checkpointShared, 200, "carol");
  assert.equal(limited.requiresAdmin, true);
  assert.equal(limited.plan, undefined);
  assert.deepEqual(limited.conflicts, []);
  const original = await inspect(checkpointShared);
  assert.equal(original.conflicts.length, 1);
  assert.equal(original.conflicts[0].kind, "document");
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
  await db.query("UPDATE managed_item SET grant_version=grant_version+1 WHERE id=$1", [item]);
  await admin("restore", confirm(checkpointShared, original, { decisions: [outcome] }), 409);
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
  const fresh = await inspect(checkpointShared);
  await admin("restore", confirm(checkpointShared, fresh, { decisions: [outcome] }));
  assert.equal(
    (await one("SELECT grant_version FROM managed_item WHERE id=$1", [item])).grant_version,
    "1",
  );
  assert.equal((await inspect(checkpointShared)).changes, 0);
  console.log(
    "Shared document hidden from delegates, per-item choice, ACL change invalidation and retained ACL OK",
  );

  const room = uuid();
  const sender = uuid();
  const message = uuid();
  const chat = `@sealed/${message}`;
  await db.query(
    "INSERT INTO device_identity(id,traveler_id,signing,exchange,state) VALUES($1,$2,$3,$4,'trusted')",
    [sender, alice, randomBytes(32), randomBytes(32)],
  );
  await db.query("INSERT INTO secure_room(id,dream,owner) VALUES ($1,$2,$3)", [room, dream, alice]);
  await db.query(
    "INSERT INTO secure_member(room,account,admitted) VALUES ($1,$2,true),($1,$3,true)",
    [room, alice, bob],
  );
  const n = (
    await one(
      "INSERT INTO secure_message(room,channel,context,sender,step,message_id,packet_hash,ledger_key) VALUES ($1,'test','{}',$2,1,$3,'fixture',$4) RETURNING n",
      [room, sender, message, chat],
    )
  ).n;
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
  await put(chat, { cipher: "synthetic" });
  const chatScope = { scope: "hotel", point: await checkpoint() };
  for (const k of [chat, attachment.ledger_key]) {
    await db.query(
      "INSERT INTO journal(traveler_id,dream_id,k,request_id) VALUES($1,$2,$3,gen_random_uuid())",
      [alice, dream, k],
    );
  }
  const chatPlan = await inspect(chatScope);
  assert.equal(chatPlan.conflicts.length, 1);
  assert.equal(chatPlan.conflicts[0].affected, 2);
  const decide = { ...outcome, id: chatPlan.conflicts[0].id };
  await db.query("UPDATE secure_message SET retracted=true WHERE n=$1", [n]);
  await admin("restore", confirm(chatScope, chatPlan, { decisions: [decide] }), 409);
  const withdrawn = await inspect(chatScope);
  assert.equal(withdrawn.changes, 0);
  assert.equal(withdrawn.protected, 2);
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
  const privateData = await inspect(vaultScope);
  assert.equal(privateData.conflicts.length, 0);
  await admin("restore", confirm(vaultScope, privateData));
  assert.equal((await one("SELECT count(*) FROM encrypted_recipient")).count, "0");
  console.log(
    "Message and media atomic decision, retraction, encrypted withdrawal and unchanged admission OK",
  );

  // Re-date real verified point metadata inside this throwaway cluster. Each
  // point keeps its own seal and an authentic computed journal/profile root.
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
      "INSERT INTO journal(traveler_id,dream_id,k,digest,request_id) SELECT $1,$2,'multiple-'||n,$3,gen_random_uuid() FROM generate_series(1,10005)n",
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
      (await one("SELECT count(*) FROM live_record_size WHERE k LIKE 'multiple-%'")).count,
      "0",
    );
    assert.deepEqual(await usage(), before);
    console.log("10005 revisions streamed and restored atomically OK");
  }
  const { verifyInspection } = await import("./check-inspection.mjs");
  await verifyInspection({
    db, rpc, admin, studio, checkpoint, confirm, alice, delegation,
    data: { ...data, epoch: await currentEpoch() },
  });
  const snapshot = await checkpoint();
  assert.equal((await verifyRecoveryPoint(rpc, snapshot)).valid, true);
  const { document } = await one("SELECT document FROM checkpoint_seal WHERE point=$1", [snapshot]);
  const hour = Math.floor(now() / 3600);
  const rotate = async (id, slot, locked = false) => {
    const at = new Date(slot * 3600000);
    const captured = `${at.toISOString().slice(0, -1).replace("T", " ")}000`;
    const seal = {
      id,
      boundary: document.boundary,
      slot,
      captured,
      locked,
      root: document.root,
      profiles: { through: document.profiles.through, root: document.profiles.root },
    };
    await db.query(
      "INSERT INTO checkpoint(id,boundary,captured,slot,locked) VALUES($1,$2,$3,$4,$5)",
      [id, document.boundary, at, slot, locked],
    );
    for (const table of ["checkpoint_seal", "checkpoint_mirror"])
      await db.query(`INSERT INTO ${table} VALUES($1,$2,$3)`, [
        id,
        seal,
        hash(JSON.stringify(seal)),
      ]);
    assert.equal((await verifyRecoveryPoint(rpc, id)).valid, true);
    return id;
  };
  const hours = [await rotate(uuid(), hour - 10), await rotate(uuid(), hour - 11)];
  const pairs = [];
  const days = Math.floor(hour / 24);
  for (const age of [2, 18, 92, 540, 930]) {
    const slot = (days - age) * 24;
    pairs.push([await rotate(uuid(), slot + 1), await rotate(uuid(), slot + 2)]);
  }
  const locked = await rotate(uuid(), (days - 18) * 24 + 3, true);
  const duplicateScope = {
    ...data,
    epoch: await currentEpoch(),
    key: "test-intermediate",
    revision: 0,
    request: uuid(),
    value: uuid(),
  };
  const beforeCompact = (await one("SELECT coalesce(max(n),0) n FROM event_log")).n;
  const firstWrite = await rpc("write", duplicateScope);
  let revisionBefore = firstWrite.result.revision;
  for (let i = 0; i < 25; i++) {
    const result = await rpc("write", {
      ...duplicateScope,
      value: uuid(),
      revision: revisionBefore,
      request: uuid(),
    });
    revisionBefore = result.result.revision;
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
  const waitFor = async (statement, description) => {
    for (let i = 0; i < 120; i++) {
      if ((await one(statement))?.ok) return;
      await delay(80);
    }
    throw Error(description);
  };
  await stop();
  await start();
  await waitFor("SELECT EXISTS(SELECT FROM recovery_receipt) ok", "hourly compaction failed");
  const retained = new Map((await admin("points")).map((p) => [p.id, p]));
  for (const [older, newer] of pairs) {
    assert(!retained.has(older), "redundant prior point");
    assert(retained.has(newer));
    assert.equal((await verifyRecoveryPoint(rpc, newer)).valid, true);
  }
  assert.deepEqual([...new Set(pairs.map(([, p]) => retained.get(p).tier))], [1, 2, 3, 4]);
  for (const h of hours) assert.equal(retained.get(h).tier, 0);
  assert(retained.has(locked));
  assert.equal((await one("SELECT count(*) FROM journal WHERE k='test-intermediate'")).count, "1");
  assert.deepEqual(await rpc("write", duplicateScope), firstWrite);
  const receiptCount = await one(
    `SELECT count(*)::int AS versions, count(*) FILTER (
       WHERE request_id=$3 AND change_id=$4 AND digest=$5)::int AS original
     FROM recovery_receipt WHERE dream_id=$1 AND k=$2`,
    [
      dream,
      duplicateScope.key,
      duplicateScope.request,
      firstWrite.result.revision,
      hash(JSON.stringify(duplicateScope.value)),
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
        hash(JSON.stringify(duplicateScope.value)),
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
  const params = {
    ...data,
    epoch: await currentEpoch(),
    request: uuid(),
    name: "stage.bin",
    bytes: staged.length,
    kind: "application/octet-stream",
    checksum: hash(hash(staged)),
  };
  const uploadLogin = uuid();
  const stage = (cmd, data) => rpc(cmd, data, "traveler", 200, "alice", undefined, uploadLogin);
  await stage("consentUpload", params);
  const {
    result: { id },
  } = await stage("fileBegin", params);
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
  registry?.close();
  backend?.kill();
  await db.end();
}
