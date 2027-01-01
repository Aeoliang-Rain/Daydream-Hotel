import { strict as assert } from "node:assert";
import { createHash, sign, randomUUID as uuid } from "node:crypto";
import { readFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { verifyBulletin } from "./checks/verify-bulletin.mjs";
import { fixtureSource } from "./checks/verify-source.mjs";
import { verifyTandem } from "./checks/verify-tandem.mjs";
// Exercise the real authenticated hotel route with a short-lived test signer.
import { cloudRecords } from "./sdk/dist/records.js";
import { agreement } from "./verify-legal.mjs";

function canonical(v) {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object")
    return Object.fromEntries(
      Object.keys(v)
        .sort()
        .map((k) => [k, canonical(v[k])]),
    );
  return v;
}
function digest(pkg) {
  const meta = structuredClone(pkg);
  for (const layer of Object.values(meta.layers)) layer.body = undefined;
  return createHash("sha256")
    .update(JSON.stringify(canonical(meta)))
    .digest("hex");
}
function fixture() {
  const pkg = JSON.parse(
    readFileSync(new URL("./fixtures/programs/manual/dream.json", import.meta.url), "utf8"),
  );
  const bridge = JSON.parse(
    readFileSync(new URL("./fixtures/programs/reminder/dream.json", import.meta.url), "utf8"),
  ).layers.bridge;
  pkg.layers.bridge = bridge;
  pkg.layers.main.requires = { bridge: 1 };
  const title = { type: "text", required: true };
  const schema = {
    version: 1,
    kv: true,
    tables: {
      tasks: {
        permission: "members",
        overwrite: true,
        columns: {
          title,
          done: { type: "boolean", required: true },
          parent: { type: "uuid" },
        },
      },
      tags: { mode: "mixed", columns: { title, extra: { type: "json" } } },
      notes: { columns: { taskId: { type: "uuid", required: true }, text: title } },
      ownRows: { columns: { title } },
      memberRows: { permission: "members", columns: { title } },
      publishedRows: { permission: "readOnly", columns: { title } },
      staffRows: { permission: "admin", columns: { title } },
      ideas: { mode: "free" },
    },
    queries: {
      pending: { version: 1, sql: "SELECT title FROM tasks WHERE done=:flag" },
      staffCount: { version: 1, sql: "SELECT COUNT(*) FROM staffRows" },
      staffLink: {
        version: 1,
        sql: "SELECT COUNT(*) FROM tasks JOIN staffRows ON parent=staffRows.id",
      },
      linked: {
        version: 1,
        sql: "SELECT COUNT(*) FROM tasks JOIN tags ON parent=tags.id WHERE done=:flag",
      },
    },
  };
  const real = {
    id: "workspace",
    kind: "database",
    label: "日程与标签",
    access: "owner",
    location: "cloud",
    encrypted: false,
    classification: "ordinary",
    schema,
  };
  pkg.requirements.offline = "verified";
  pkg.resources = [
    real,
    {
      ...real,
      id: "personal",
      label: "旅者日记",
      classification: "private",
      privacy: {
        purpose: "回顾旅途中记录的心情",
        contents: ["日记正文内容", "日记记录日期"],
        revision: 1,
      },
      schema: { version: 1, kv: true },
    },
    {
      ...real,
      id: "diary",
      label: "私密随笔",
      classification: "private",
      privacy: {
        purpose: "按标题查找个人随笔",
        contents: ["个人随笔标题"],
        revision: 1,
      },
      schema: { version: 1, tables: { entries: { columns: { title } } } },
    },
  ];
  return pkg;
}
export async function verifyRecords({ rpc, db, builder, instance }) {
  const policy = await rpc("recordPolicy", {}, "studio");
  assert.deepEqual(policy.modes, ["strict", "mixed", "free"]);
  await rpc("setRecordPolicy", policy, "studio", 403);
  let active = await rpc(
    "setRecordPolicy",
    { ...policy, intervalMs: 250, subscriptions: 3 },
    "admin",
  );
  const pkg = fixture();
  const source = fixtureSource(db, "timetable");
  const { id: dream } = await rpc(
    "create",
    { slug: "timetable", title: "云间日程", summary: "整理日程与标签", category: "效率", source },
    "studio",
  );
  const h = digest(pkg);
  const revision = "2c".repeat(32);
  const signature = sign(
    null,
    Buffer.from(["ddh-program-v1", instance, dream, revision, source, h].join("\n")),
    builder.privateKey,
  );
  await rpc("queue", { dream, revision }, "studio");
  await db.query(
    "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)",
    [dream, h, pkg.version, revision, pkg, signature],
  );
  await db.query("update build_job set status='verified',digest=$1 where dream_id=$2", [h, dream]);
  await rpc("publish", { dream, digest: h, policy: "compatible" }, "studio");
  const previewDetails = await rpc("releaseDetails", { dream, digest: h }, "studio");
  const tableModes = previewDetails.recordTables.workspace;
  for (const [id, permission] of Object.entries({
    ownRows: "own",
    memberRows: "members",
    publishedRows: "readOnly",
    staffRows: "admin",
  })) {
    assert.deepEqual(tableModes[id], { mode: "strict", permission });
  }
  assert.deepEqual(previewDetails.recordTables.personal, {});
  assert.deepEqual(previewDetails.recordTables.diary, {
    entries: { mode: "strict", permission: "own" },
  });
  const ctx = {
    dream,
    digest: h,
    version: pkg.version,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
    hostSdkVersion: "0.6.0",
  };
  assert.equal((await rpc("catalog")).find((x) => x.id === dream).manifest.managedRecords, true);
  for (const u of ["alice", "bob"]) {
    await rpc(
      "allowProgram",
      { dream, digest: h, allow: ["localCompute", "read", "write"] },
      "traveler",
      200,
      u,
    );
    ctx.epoch = (await rpc("open", ctx, "traveler", 200, u)).epoch;
  }
  const request = (operation, subject = "alice", status = 200, extras = {}) =>
    rpc(
      "records",
      { ...ctx, resource: "workspace", operation, ...extras },
      "traveler",
      status,
      subject,
    );
  const batch = (actions, subject = "alice", status = 200, id = uuid()) =>
    request({ kind: "commit", request: id, actions }, subject, status);
  const write = async (change, subject = "alice") => (await batch([change], subject)).changes[0];
  const named = (name, parameters = { flag: false }) => ({
    kind: "query",
    name,
    parameters,
    version: 1,
  });
  const list = (table = "tasks", filter = {}) => ({ kind: "list", selection: { table, filter } });
  const count = { kind: "count", selection: { table: "tasks" } };
  const records = cloudRecords(rpc, ctx, "workspace");
  const ac = new AbortController();
  const watch = records.watch({ table: "ideas" }, ac.signal);
  const initial = await watch.next();
  assert.equal(initial.value.reset, true);
  assert.deepEqual(initial.value.rows, []);
  const id = (
    await records.commit([{ kind: "create", table: "ideas", values: { text: "从 SDK 写入" } }])
  ).changes[0].id;
  const delta = await watch.next();
  assert.equal(delta.value.rows[0].id, id);
  ac.abort();
  assert.equal((await watch.next()).done, true);
  assert.equal((await records.get("ideas", id)).values.text, "从 SDK 写入");
  assert.equal((await records.list({ table: "ideas" })).rows.length, 1);
  assert.equal((await records.count({ table: "ideas" })).count, 1);
  assert.deepEqual((await records.query("pending", 1, { flag: false })).rows, []);
  await records.kv.set("sample", { color: "blue" });
  const sample = await records.kv.get("sample");
  assert.deepEqual(sample.value, { color: "blue" });
  await records.kv.remove("sample", sample.revision);
  assert.deepEqual((await records.kv.list()).keys, []);
  const slots = await Promise.all([1, 2, 3].map(() => records.subscribe({ table: "ideas" })));
  await request({ kind: "subscribe", selection: { table: "ideas" } }, "alice", 429);
  for (const item of slots) await records.unsubscribe(item.cursor);
  const watched = await records.subscribe({ table: "ideas" });
  const quota = { scope: "dream", target: dream, item: 65536, bytes: 0 };
  const initialPolicy = (await rpc("sdkPolicy", {}, "admin")).revision;
  const budget = await rpc("setQuota", { ...quota, dream, revision: initialPolicy }, "admin");
  assert.equal(
    (await batch([{ kind: "kvSet", key: "newKey", value: "not saved" }], "alice", 409)).error,
    "QUOTA_EXCEEDED",
  );
  assert.equal((await records.kv.get("newKey")).value, null);
  assert.equal(
    (
      await request(
        { kind: "poll", selection: { table: "ideas" }, cursor: watched.cursor },
        "alice",
        409,
      )
    ).error,
    "SUBSCRIPTION_RESET",
  );
  await records.unsubscribe(watched.cursor);
  await rpc("setQuota", { ...quota, dream, inherit: true, revision: budget.revision }, "admin");
  const limits = await request({ kind: "limits" });
  assert.equal(limits.intervalMs, 250);
  assert.equal(limits.subscriptions, 3);
  const hidden = await request(list(), "alice", 403, { resource: "personal" });
  assert.equal(hidden.error, "PRIVACY_REQUIRED");
  assert.equal(
    (await request(list("entries"), "alice", 403, { resource: "diary" })).error,
    "PRIVACY_REQUIRED",
  );
  await request(list(), "alice", 403, { resource: "another" });
  await request({ ...named("pending"), sql: "SELECT * FROM tasks" }, "alice", 400);
  await request(named("other"), "alice", 403);
  await request({ ...named("pending"), version: 2 }, "alice", 403);
  await request(named("pending", { flag: 0 }), "alice", 400);
  await request(named("pending", { flag: true, extra: true }), "alice", 400);
  await request(list("tasks", { notes: "memo" }), "bob", 400);

  const kv = { kind: "kvSet", key: "accent", value: "blue" };
  const receipt = uuid();
  const first = await batch([kv], "alice", 200, receipt);
  const duplicate = await batch([kv], "alice", 200, receipt);
  assert.deepEqual(duplicate.changes, first.changes);
  assert.equal(duplicate.replay, true);
  await batch([{ ...kv, value: "red" }], "alice", 409, receipt);
  const ledger = await db.query(
    `SELECT r.result, (SELECT count(*)::int FROM event_log e
       WHERE e.actor=r.actor AND e.action='recordCommit'
         AND e.detail->>'dream'=r.dream::text AND e.detail->>'request'=r.request::text) AS events
     FROM managed_receipt r WHERE r.dream=$1 AND r.request=$2`,
    [dream, receipt],
  );
  assert.deepEqual(ledger.rows, [{ result: first, events: 1 }]);
  assert.deepEqual((await request({ kind: "kvList" })).keys, ["accent"]);
  assert.equal((await request({ kind: "kvGet", key: "accent" })).value, "blue");
  assert.equal((await request({ kind: "kvGet", key: "accent" }, "bob")).value, null);
  const snapshot = { kind: "cacheGet", key: "accent" };
  const cached = await request(snapshot);
  assert.equal(cached.value, "blue");
  assert.equal(cached.revision, first.changes[0].revision);
  assert.equal(cached.cache.source, "hotel");
  assert.equal(cached.cache.validUntil - cached.cache.updatedAt, 3600);
  assert.equal((await request(snapshot, "bob")).value, null);
  assert.equal(
    (await request(snapshot, "alice", 403, { resource: "personal" })).error,
    "CACHE_DENIED",
  );
  await request({ ...snapshot, sql: "hidden" }, "alice", 403);
  await request(snapshot, "alice", 409, { epoch: 0 });
  const policyBefore = await rpc("offlinePolicy", {}, "admin");
  const disabled = await rpc(
    "setOfflinePolicy",
    { days: 0, revision: policyBefore.revision },
    "admin",
  );
  assert.equal((await request(snapshot, "alice", 403)).error, "OFFLINE_DISABLED");
  await rpc("setOfflinePolicy", { days: policyBefore.days, revision: disabled.revision }, "admin");
  console.log("Account-scoped ordinary cache lease, private exclusion, generation and policy OK");
  await batch([{ ...kv, value: "red" }], "alice", 409);
  await write({ kind: "kvDelete", key: "accent", revision: first.changes[0].revision });
  assert.deepEqual((await request({ kind: "kvList" })).keys, []);
  const create = (table, values) => ({ kind: "create", table, values });
  await batch([create("tasks", { title: "x", done: false, other: true })], "alice", 400);
  await batch([create("tags", { title: "x", other: true })], "alice", 400);
  await batch([create("ideas", { owner: uuid() })], "alice", 400);
  await write(create("ideas", { other: true }));
  const tag = await write(create("tags", { title: "学习", extra: { other: true } }));
  for (const table of ["ownRows", "memberRows"]) {
    const a = await write(create(table, { title: "甲" }));
    const b = await write(create(table, { title: "乙" }), "bob");
    const selection = { table };
    const expected = table === "ownRows" ? 1 : 2;
    for (const [subject, own, other] of [
      ["alice", a, b],
      ["bob", b, a],
    ]) {
      assert.equal((await request({ kind: "count", selection }, subject)).count, expected);
      assert.equal((await request(list(table), subject)).rows.length, expected);
      await batch([{ kind: "update", table, ...other, values: { title: "不可写" } }], subject, 403);
      await batch([{ kind: "delete", table, ...other }], subject, 403);
      const edited = await write(
        { kind: "update", table, ...own, values: { title: "本人修改" } },
        subject,
      );
      assert.equal(
        (await request({ kind: "list", selection: { table, id: own.id } }, subject)).rows[0].values
          .title,
        "本人修改",
      );
      await batch(
        [{ kind: "update", table, ...edited, owner: uuid(), values: { title: "换归属" } }],
        subject,
        400,
      );
      await batch([{ kind: "share", table, ...edited, readers: [], writers: [] }], subject, 400);
    }
    for (const [subject, own] of [
      ["alice", a],
      ["bob", b],
    ]) {
      const row = (await request({ kind: "list", selection: { table, id: own.id } }, subject))
        .rows[0];
      await write({ kind: "delete", table, id: row.id, revision: row.revision }, subject);
    }
  }
  const deniedCreate = create("publishedRows", { title: "越权公告" });
  await batch([{ kind: "kvSet", key: "rollback", value: true }, deniedCreate], "alice", 403);
  assert.equal((await request({ kind: "kvGet", key: "rollback" })).value, null);
  await batch([create("staffRows", { title: "越权写" })], "bob", 403);
  assert.deepEqual((await request(list("publishedRows"), "bob")).rows, []);
  for (const denied of [
    list("staffRows"),
    { kind: "count", selection: { table: "staffRows" } },
    { kind: "subscribe", selection: { table: "staffRows" } },
    named("staffCount", {}),
    named("staffLink", {}),
  ])
    await request(denied, "bob", 403);

  const selection = { table: "tasks", filter: { done: false } };
  const start = await request({ kind: "subscribe", selection }, "bob");
  assert.deepEqual(start.rows, []);
  const poll = async (cursor) => {
    await delay(275);
    return request({ kind: "poll", selection, cursor }, "bob");
  };
  await request({ kind: "poll", selection, cursor: start.cursor }, "alice", 409);
  const values = { title: "读书", done: false, parent: tag.id };
  const task = await write(create("tasks", values));
  const memo = await write(create("notes", { taskId: task.id, text: "内部记录" }));
  const add = await poll(start.cursor);
  assert.equal(add.rows.length, 1);
  assert.deepEqual(add.rows[0].values, values);
  assert.equal(add.rows[0].revision, task.revision);
  assert.deepEqual((await request(list("notes"), "bob")).rows, []);
  assert.equal((await request(list("notes"))).rows[0].id, memo.id);
  await request({ kind: "poll", selection, cursor: start.cursor }, "bob", 409);
  await request({ kind: "poll", selection: { table: "tasks" }, cursor: add.cursor }, "bob", 409);
  assert.equal((await request(named("linked"))).count, 1);
  assert.equal((await request(named("linked"), "bob")).count, 0);
  assert.deepEqual((await request(named("pending"), "bob")).rows[0].values, { title: "读书" });
  const update = { kind: "update", table: "tasks", ...task, values: { title: "第二版" } };
  await batch([update], "bob", 403);
  await batch([update, create("tasks", { invalid: true })], "alice", 400);
  const byId = (id) => request({ kind: "list", selection: { table: "tasks", id } }, "bob");
  assert.equal((await byId(task.id)).rows[0].values.title, values.title);
  const secondTag = await write(create("tags", { title: "其它" }), "bob");
  const secondTask = await write(
    create("tasks", { title: "听书", done: false, parent: secondTag.id }),
    "bob",
  );
  const second = await poll(add.cursor);
  assert.equal(second.rows.length, 1);
  assert.equal(second.rows[0].id, secondTask.id);
  assert.equal((await request(count, "bob")).count, 2);
  assert.equal((await request(count)).count, 2);
  assert.equal((await request(named("pending"), "bob")).rows.length, 2);
  assert.equal((await request(named("linked"), "bob")).count, 1);
  assert.equal((await request(named("linked"))).count, 1);
  await batch([{ ...update, ...secondTask }, update], "bob", 403);
  assert.equal((await byId(secondTask.id)).rows[0].values.title, "听书");
  const clash = await Promise.all(
    ["甲", "乙"].map((title) => batch([{ ...update, values: { title } }], "alice", [200, 409])),
  );
  assert.equal(clash.filter((x) => x.error === "WRITE_CONFLICT").length, 1);
  const finish = {
    kind: "update",
    table: "tasks",
    id: task.id,
    overwrite: true,
    values: { done: true },
  };
  await batch([finish], "bob", 403);
  const latest = await write(finish);
  const gone = await poll(second.cursor);
  assert.deepEqual(gone.removed, [task.id]);
  assert.deepEqual(gone.rows, []);
  const reopened = await write({ ...update, ...latest, values: { done: false } });
  const back = await poll(gone.cursor);
  assert.equal(back.rows.length, 1);
  const point = (await rpc("checkpoint", {}, "admin")).point;
  await batch([{ ...update, ...reopened }], "bob", 403);
  const overwrite = { ...finish, values: { title: "回档前" } };
  await write(overwrite);
  const restore = { dream, point, scope: "dream", confirmScope: "dream" };
  const plan = await rpc("inspect", restore, "admin");
  assert.equal(plan.changes, 1);
  assert.equal(plan.conflicts.length, 1);
  const decisions = plan.conflicts.map(({ id }) => ({
    id,
    choice: "restore",
    reason: "确认共享行程回档",
  }));
  await rpc("restore", { ...restore, confirm: plan.plan, decisions }, "admin");
  assert.equal((await batch([overwrite], "alice", 409)).error, "DATA_GENERATION_CHANGED");
  ctx.epoch = (await rpc("check", ctx)).epoch;
  await request({ kind: "poll", selection, cursor: back.cursor }, "bob", 409);
  assert.equal((await request(count, "bob")).count, 2);
  assert.notEqual((await byId(task.id)).rows[0].values.title, "回档前");
  assert.equal((await request(list("notes"))).rows[0].values.text, "内部记录");
  assert.deepEqual((await request(list("notes"), "bob")).rows, []);
  const draft = async (table, status = 200, privateData = false) =>
    rpc(
      "recordPolicy",
      {
        draft: { version: 1, tables: { travel: table } },
        private: privateData,
      },
      "studio",
      status,
    );
  const strict = { columns: { title: { type: "text" } } };
  assert.deepEqual((await draft(strict)).tables.travel, { mode: "strict", permission: "own" });
  assert.deepEqual((await draft({ mode: "free" })).tables.travel, {
    mode: "free",
    permission: "own",
  });
  assert.deepEqual(
    (await draft({ mode: "mixed", columns: { extra: { type: "json" } } })).tables.travel,
    { mode: "mixed", permission: "own" },
  );
  for (const permission of ["own", "members", "readOnly", "admin"]) {
    for (const privateData of [false, true]) {
      assert.deepEqual((await draft({ ...strict, permission }, 200, privateData)).tables.travel, {
        mode: "strict",
        permission,
      });
    }
  }
  for (const shape of [strict, { ...strict, permission: "own" }]) {
    assert.deepEqual((await draft(shape, 200, true)).tables.travel, {
      mode: "strict",
      permission: "own",
    });
  }
  await draft({ ...strict, permission: "write" }, 400);
  await draft({ ...strict, policy: { row: "custom" } }, 400);
  await draft({ columns: { title: { type: "text", ownerOnly: true } } }, 400);
  await draft({ mode: "strict", columns: { id: { type: "text" } } }, 400);
  await draft({ ...strict, share: "read" }, 400, true);
  await draft({ mode: "strict", columns: { extra: { type: "json" } } }, 400);
  const proposed = { ...active, modes: ["strict"] };
  await rpc("setRecordPolicy", proposed, "admin", 409);
  const preview = await rpc("recordPolicy", { modes: proposed.modes }, "admin");
  assert.ok(preview.affected > 0);
  assert.deepEqual(preview.databases.find((d) => d.dream === dream).tables.tags, {
    mode: "mixed",
    permission: "own",
  });
  active = await rpc(
    "setRecordPolicy",
    { ...proposed, confirmAffected: preview.affected },
    "admin",
  );
  await request(list("ideas"), "alice", 403);
  assert.equal((await draft({ mode: "free" }, 409)).error, "TABLE_MODE_DISABLED");
  assert.deepEqual((await draft(strict)).tables.travel, { mode: "strict", permission: "own" });
  await request(named("linked"), "alice", 403);
  active = await rpc("setRecordPolicy", { ...active, modes: policy.modes, perMinute: 0 }, "admin");
  await request(list(), "alice", 429);
  await request(named("pending"), "alice", 429);
  await rpc("setRecordPolicy", { ...policy, revision: active.revision }, "admin");
  assert.equal(
    (await request(list("ideas"))).rows.some((row) => row.values.other === true),
    true,
  );
  assert.ok((await request(named("pending"))).rows.length);
  console.log(
    "Records: default strict and mixed/free drafts, tightened modes, persisted data, metered named queries, four table permissions, private notes and atomic denied batch OK",
  );
  const old = await request({ kind: "subscribe", selection });
  await rpc("revoke", { dream, cap: "read" });
  for (const cap of ["read", "write"]) {
    const denied = await rpc("grant", { dream, cap }, "traveler", 403);
    assert.equal(denied.error, "CAPABILITY_UNAVAILABLE");
  }
  assert.equal((await rpc("permissions", { dream })).includes("read"), false);
  assert.equal((await rpc("capabilities", { dream })).available.includes("read"), false);
  await request(count, "alice", 403);
  await rpc("allowProgram", { dream, digest: h, allow: ["localCompute", "read", "write"] });
  await request({ kind: "poll", selection, cursor: old.cursor }, "alice", 409);
  const all = await request({ kind: "subscribe", selection: { table: "tasks" } });
  const single = await request({ kind: "subscribe", selection: { table: "tasks", id: task.id } });
  assert.equal(all.rows.length, 2);
  assert.equal(single.rows.length, 1);
  await request({ kind: "unsubscribe", cursor: all.cursor });
  await request({ kind: "poll", selection: { table: "tasks" }, cursor: all.cursor }, "alice", 409);
  await rpc("revoke", { dream, cap: "open" });
  await request(
    { kind: "poll", selection: { table: "tasks", id: task.id }, cursor: single.cursor },
    "alice",
    403,
  );
  console.log(
    "Records: schema modes, private denial, KV, named projections and joins, creator-only writes, CAS, snapshot deltas, policy, restore and generation OK",
  );
  await verifySharingLifecycle({ rpc, db, ctx, request, write, batch });
  await verifyTandem({ rpc, db, builder, instance });
  await verifyBulletin({ rpc, db, builder, instance }, digest);
}

async function verifySharingLifecycle({ rpc, db, ctx, request, write, batch }) {
  const { dream, digest } = ctx;
  const owner = "records-owner";
  const reader = "records-reader";
  const peer = "records-peer";
  const join = async (subject) => {
    await rpc(
      "allowProgram",
      { dream, digest, allow: ["localCompute", "read", "write"] },
      "traveler",
      200,
      subject,
    );
    assert.equal((await rpc("open", ctx, "traveler", 200, subject)).epoch, ctx.epoch);
  };
  for (const subject of [owner, peer]) {
    await db.query("INSERT INTO traveler(subject,name) VALUES ($1,$1)", [subject]);
    await join(subject);
  }
  const table = "tasks";
  const create = (subject) =>
    write({ kind: "create", table, values: { title: subject, done: false } }, subject);
  const target = await create(owner);
  const other = await create(peer);
  await db.query("INSERT INTO traveler(subject,name) VALUES ($1,$1)", [reader]);
  await join(reader);
  const rows = async (subject, id) =>
    (await request({ kind: "list", selection: { table, id } }, subject)).rows;
  const update = {
    kind: "update",
    table,
    id: target.id,
    overwrite: true,
    values: { title: "a longer title saved by the creator" },
  };
  // Keep storage billing separate from request metering. An authorized list
  // costs a read even when empty, a rejected mutation must leave both intact.
  const usage = async () =>
    (
      await db.query(
        "SELECT t.subject, (SELECT coalesce(sum(bytes),0)::int FROM billed_size " +
          "WHERE traveler_id=t.id AND dream_id=$1) AS bytes, m.minute, m.units, " +
          "(SELECT count(*) FROM managed_receipt WHERE dream=$1 AND actor=t.id) AS receipts, " +
          "(SELECT count(*) FROM journal WHERE traveler_id=t.id AND dream_id=$1) AS changes " +
          "FROM traveler t LEFT JOIN managed_meter m ON m.actor=t.id AND m.dream=$1 " +
          "WHERE t.subject IN ($2,$3) ORDER BY t.subject",
        [dream, owner, reader],
      )
    ).rows;
  const hidden = async () => {
    assert.equal(
      (await rows(reader)).some((row) => row.id === target.id),
      false,
    );
    assert.deepEqual(await rows(reader, target.id), []);
    assert.equal((await rows(reader, other.id))[0].values.title, peer);
    const before = await usage();
    await batch([update], reader, 403);
    assert.deepEqual(await usage(), before);
  };
  const visible = async () => {
    assert.equal((await rows(reader, target.id))[0].values.title, update.values.title);
    assert.equal((await rows(reader, other.id))[0].values.title, peer);
    const before = await usage();
    await batch([update], reader, 403);
    assert.deepEqual(await usage(), before);
  };
  assert.equal((await rows(reader, target.id))[0].values.title, owner);
  assert.equal((await rows(reader, other.id))[0].values.title, peer);
  const prior = await usage();
  await write(update, owner);
  const after = await usage();
  assert.ok(after[0].bytes > prior[0].bytes);
  assert.equal(after[1].bytes, prior[1].bytes);
  assert.equal((await rows(owner, target.id))[0].values.title, update.values.title);
  await visible();

  await rpc("revoke", { dream, cap: "open" }, "traveler", 200, owner);
  await hidden();
  await join(owner);
  await visible();

  const { snapshot } = await rpc("legalRead", { dream, digest }, "traveler", 200, owner);
  const terms = { dream, digest, ...agreement(snapshot) };
  await rpc("legalWithdraw", terms, "traveler", 200, owner);
  await hidden();
  await rpc("legalAccept", terms, "traveler", 200, owner);
  await join(owner);
  await visible();

  const { id } = await rpc(
    "legalRights",
    {
      op: "request",
      kind: "restrict",
      confirm: "restrict",
      reason: "Synthetic records lifecycle",
    },
    "traveler",
    200,
    owner,
  );
  await rpc("legalRights", { op: "verify", id, revision: 1, response: "Checked" }, "admin");
  await rpc(
    "legalRights",
    {
      op: "complete",
      id,
      revision: 2,
      confirm: "restrict",
      response: "Limited",
    },
    "admin",
  );
  await hidden();
  assert.equal(
    (await request({ kind: "list", selection: { table } }, owner, 403)).error,
    "PROCESSING_LIMITED",
  );
  console.log(
    "PASS shared records, owner billing, revoke, leave/rejoin, withdrawal, restriction and unaffected peer",
  );
}
