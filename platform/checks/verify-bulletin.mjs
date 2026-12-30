import assert from "node:assert/strict";
import { createHash, sign, randomUUID as uuid } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { cloudFunctions, functionApproval } from "../sdk/dist/functions.js";
import { cloudRecords } from "../sdk/dist/records.js";
import { signedExample } from "../verify-sessions.mjs";
import { businessLayer } from "./business.mjs";

const role = "04ff3457-6a9a-454a-81c5-55d2ea4ec9ab";
const name = "news.post";
const table = "stories";
const values = { title: "公共阅览室", body: "周末照常开放。" };

async function participant(rpc, ctx, subject) {
  const { dream, digest } = ctx;
  await rpc(
    "allowProgram",
    { dream, digest, allow: ["localCompute", "read", "write"] },
    "traveler",
    200,
    subject,
  );
  const { epoch, result } = await rpc("open", ctx, "traveler", 200, subject);
  assert(!("body" in result.layers.issuer));
  const session = { ...ctx, epoch };
  const call = async (cmd, data) => {
    const reply = await rpc(cmd, data, "traveler", [200, 400, 403, 409, 410, 422, 429], subject);
    if (reply.error) throw Error(reply.error);
    return reply;
  };
  const fn = cloudFunctions(call, session, ctx.source);
  return {
    db: cloudRecords(call, session, "news"),
    consent: (allow, action = name) => functionApproval(call, session, ctx.source)(action, 1, allow),
    invoke: (action, input = {}) => fn.invoke(action, 1, input),
    post: (request = uuid(), input = values, version = 1, action = name) =>
      fn.invoke(action, version, input, request),
  };
}

const notice = { title: "A", body: "Posted" };

// A test-only Wasm guest using the ddh_input / ddh_invoke ABI, as in
// verify-read-own.mjs. The single cloud layer has no imports. It accepts one
// editor role, proposes a fixed change per case and copies the one-character
// title from state.current on reads. Only the hotel can supply that field.
function recordGuest() {
  // Encode nonnegative LEB128 immediates, including packed output pointers.
  const leb = (n, signed = false) =>
    n < (signed ? 64 : 128) ? [n] : [128 + (n % 128), ...leb(Math.floor(n / 128), signed)];
  const vector = (bytes) => [...leb(bytes.length), ...bytes];
  const i32 = (n) => [0x41, ...leb(n, true)];
  const data = [];
  const store = (text) => {
    const start = data.length;
    data.push(...Buffer.from(text));
    return start;
  };
  const reply = (value) => {
    const start = store(JSON.stringify(value));
    return [0x42, ...leb(start * 2 ** 32 + (data.length - start), true)];
  };
  const cursor = [0x20, 0];
  const choose = (value) => [...reply(value), 0x21, 2]; // result = pointer | length
  // Compare a fixed ASCII marker at the cursor in 8-byte chunks, overlapping
  // the last chunk when needed. The compact envelope contains no NUL bytes.
  const on = (marker, then) => {
    assert(marker.length >= 8);
    const start = store(marker);
    const compare = [];
    for (let i = 0; i < marker.length; i += 8) {
      const offset = Math.min(i, marker.length - 8);
      compare.push(
        ...cursor, 0x29, 0, ...leb(offset), ...i32(0), 0x29, 0, ...leb(start + offset), 0x51,
      );
      if (i) compare.push(0x71); // i32.and
    }
    return [...compare, 0x04, 0x40, ...then, 0x0b];
  };
  const read = choose({ value: { title: "_" } });
  const titleOffset = data.indexOf("_".charCodeAt(0));
  const title = '"title":"';
  const base = 1024;
  const input = [0, ...i32(base), 0x0b];
  const invoke = [
    2, 2, 0x7f, 1, 0x7e, // cursor, editor flag and packed result
    ...choose({ values: notice }),
    ...i32(base), 0x21, 0,
    0x03, 0x40, // loop over the hotel's envelope
    ...on('"roles":["' + role + '"]', [...i32(1), 0x21, 1]),
    ...on('"proposal":"delete"', choose({ delete: true })),
    ...on('"proposal":"redirect"', choose({ table: "archive", values: notice })),
    ...on('"name":"news.remove"', choose({ delete: true })),
    ...on('"name":"staff.remove"', choose({ delete: true })),
    ...on('"name":"staff.edit"', choose({ values: { title: "B" } })),
    ...on(title, [
      ...i32(titleOffset), ...cursor, 0x2d, 0, title.length, 0x3a, 0, 0, ...read,
    ]),
    ...cursor, ...i32(1), 0x6a, 0x22, 0, 0x2d, 0, 0, 0x0d, 0, 0x0b,
    0x20, 2, ...reply({ error: "BUSINESS_DENIED" }), 0x20, 1, 0x1b, 0x0b, // select
  ];
  assert(data.length < base);
  const wasm = Buffer.concat([
    Buffer.from(
      "0061736d01000000010a0260017f017f6000017e03030200010503010001072303066d656d6f72790200096464685f696e70757400000a6464685f696e766f6b650001",
      "hex",
    ),
    Buffer.from([
      10, ...vector([2, ...vector(input), ...vector(invoke)]),
      11, ...vector([1, 0, ...i32(0), 0x0b, ...vector(data)]),
    ]),
  ]);
  assert(WebAssembly.validate(wasm));
  return wasm;
}

// All of these actions run the same signed code in one release. Only
// news.post can create a story. The management grants apply solely to staff.
const operations = [
  [name, table, "create", true],
  ["news.second", table, "create", false],
  ["news.remove", table, "delete", false],
  ["news.archive", "archive", "create", false],
  ["staff.add", "staff", "create", true],
  ["staff.read", "staff", "read", true],
  ["staff.edit", "staff", "update", true],
  ["staff.remove", "staff", "delete", true],
];

function withManagement(pkg) {
  const { tables, queries } = pkg.resources[0].schema;
  tables.archive = structuredClone(tables.stories);
  tables.staff = { ...structuredClone(tables.stories), permission: "admin" };
  queries.staffCount = { version: 1, sql: "SELECT COUNT(*) FROM staff" };
  const [base] = pkg.actions;
  const inputs = {
    create: {},
    read: { id: "string" },
    update: { id: "string", revision: "string" },
    delete: { id: "string", revision: "string" },
  };
  pkg.actions = operations.map(([action, target, verb, elevated]) => ({
    ...base,
    name: action,
    permission: action,
    input: action === name ? { proposal: "string" } : inputs[verb],
    output: verb === "read" ? { title: "string" } : base.output,
    sideEffect: verb === "read" ? "none" : "write",
    cloud: {
      operation: "record", resource: "news", table: target, verb,
      ...(elevated && { elevate: [verb] }),
    },
  }));
  const guest = recordGuest();
  pkg.layers.issuer.body = guest.toString("base64url");
  pkg.layers.issuer.sha256 = createHash("sha256").update(guest).digest("hex");
  pkg.layers.main.allow = pkg.actions.map((a) => a.name);
  const routes = pkg.actions.map(({ name, input }) => ({
    intent: "desk." + name,
    operation: name,
    input: Object.fromEntries(Object.keys(input).map((key) => [key, { $: key }])),
    display: "all",
  }));
  pkg.layers.bridge = businessLayer(pkg, routes, { issuer: 1 });
}

async function membership({ db, rpc }, dream, subject, roles) {
  const { member } = (
    await db.query(
      "SELECT member FROM app_member m JOIN traveler t ON m.account=t.id WHERE m.dream=$1 AND t.subject=$2",
      [dream, subject],
    )
  ).rows[0];
  const { revision } = await rpc("sdkPolicy", { dream }, "studio");
  await rpc("setMembership", { dream, revision, person: member, roles, groups: [] }, "studio");
}

async function installedScopes(db, dream) {
  const result = await db.query(
    "SELECT package,action,version::int,resource,collection,effect FROM managed_function_scope WHERE dream=$1 ORDER BY action",
    [dream],
  );
  return result.rows;
}

async function verifyRecordActions(args) {
  const { rpc, db } = args;
  const ctx = await signedExample(args, "bulletin", "公告与管理", "bulletindesk", withManagement);
  const { dream, digest } = ctx;
  assert.deepEqual(
    await installedScopes(db, dream),
    [
      [name, table, "create"],
      ["staff.add", "staff", "create"],
      ["staff.edit", "staff", "update"],
      ["staff.read", "staff", "read"],
      ["staff.remove", "staff", "delete"],
    ].map(([action, collection, effect]) => ({
      package: digest, action, version: 1, resource: "news", collection, effect,
    })),
  );
  const editor = await participant(rpc, ctx, "alice");
  const reader = await participant(rpc, ctx, "bob");
  await membership(args, dream, "alice", [role]);
  for (const [action] of operations) {
    assert.equal((await editor.consent(true, action)).allowed, true);
  }
  await reader.consent(true);
  const publish = (proposal) => editor.invoke(name, { proposal });
  await assert.rejects(reader.invoke(name, { proposal: "create" }), /BUSINESS_DENIED/);
  const story = (await publish("create")).value;
  assert.deepEqual((await reader.db.get(table, story.id)).values, notice);
  await assert.rejects(
    editor.db.commit([{ kind: "create", table, values: notice }]),
    /RECORD_DENIED/,
  );
  // Even the approved publisher cannot change its signed effect or target.
  // Other declared, consented actions must fail at the table permission check.
  await assert.rejects(publish("delete"), /FUNCTION_RESULT_DENIED/);
  await assert.rejects(publish("redirect"), /FUNCTION_RESULT_DENIED/);
  await assert.rejects(editor.invoke("news.second"), /RECORD_DENIED/);
  await assert.rejects(editor.invoke("news.remove", story), /RECORD_DENIED/);
  await assert.rejects(editor.invoke("news.archive"), /RECORD_DENIED/);
  assert.deepEqual((await reader.db.list({ table: "archive" })).rows, []);
  const rows = (await reader.db.list({ table })).rows;
  assert.equal(rows.length, 1);
  assert.equal(rows[0].id, story.id);
  assert.equal(rows[0].revision, story.revision);
  assert.deepEqual(rows[0].values, notice);

  const entry = (await editor.invoke("staff.add")).value;
  const target = { id: entry.id };
  const read = async (account) => (await account.invoke("staff.read", target)).value;
  assert.deepEqual(await read(editor), { title: "A" });
  await reader.consent(true, "staff.read");
  await assert.rejects(read(reader), /BUSINESS_DENIED/);
  const staff = { table: "staff" };
  for (const { db } of [editor, reader]) {
    await assert.rejects(db.list(staff), /RECORD_DENIED/);
    await assert.rejects(db.get(staff.table, entry.id), /RECORD_DENIED/);
    await assert.rejects(db.count(staff), /RECORD_DENIED/);
    await assert.rejects(db.query("staffCount", 1, {}), /RECORD_DENIED/);
    await assert.rejects(db.subscribe(staff), /RECORD_DENIED/);
    for (const change of [
      { kind: "create", ...staff, values: notice },
      { kind: "update", ...staff, ...entry, values: { title: "C" } },
      { kind: "delete", ...staff, ...entry },
    ]) {
      await assert.rejects(db.commit([change]), /RECORD_DENIED/);
    }
    await assert.rejects(
      db.commit([
        { kind: "kvSet", key: "staffBatch", value: true },
        { kind: "update", ...staff, ...entry, values: { title: "C" } },
      ]),
      /RECORD_DENIED/,
    );
    assert.equal((await db.kv.get("staffBatch")).value, null);
  }
  assert.deepEqual(await read(editor), { title: "A" });
  // A second editor can manage this row only via individually granted actions.
  await membership(args, dream, "bob", [role]);
  assert.deepEqual(await read(reader), { title: "A" });
  await assert.rejects(reader.invoke("staff.edit", entry), /FUNCTION_CONSENT_REQUIRED/);
  await reader.consent(true, "staff.edit");
  const changed = (await reader.invoke("staff.edit", entry)).value;
  assert.equal(changed.id, entry.id);
  assert.notEqual(changed.revision, entry.revision);
  assert.deepEqual(await read(editor), { title: "B" });
  await assert.rejects(reader.db.get(staff.table, changed.id), /RECORD_DENIED/);
  await assert.rejects(
    reader.db.commit([{ kind: "delete", ...staff, ...changed }]),
    /RECORD_DENIED/,
  );
  await reader.consent(true, "staff.remove");
  assert.equal((await reader.invoke("staff.remove", changed)).value.id, entry.id);
  await assert.rejects(read(editor), /RECORD_DENIED/);
  assert.equal((await reader.db.get(table, story.id)).revision, story.revision);
  console.log(
    "Bulletin: same-release function, effect and table isolation, managed staff CRUD and member denial OK",
  );
}

// Sign editions with unchanged tables and the same business WASM. A disabled
// hotel must refuse extra privileges without changing the current release.
async function nextEdition({ builder, instance, db, rpc }, ctx, hash, elevated) {
  const { dream, digest: base } = ctx;
  const { source, manifest } = (
    await db.query(
      "SELECT source,manifest FROM dream d JOIN edition e ON d.id=e.dream_id WHERE d.id=$1 AND e.digest=$2",
      [dream, base],
    )
  ).rows[0];
  const revision = (elevated ? "3a" : "3b").repeat(20);
  manifest.version = elevated ? "0.1.1" : "0.1.2";
  if (!elevated) Reflect.deleteProperty(manifest.actions[0].cloud, "elevate");
  const digest = hash(manifest);
  const signature = sign(
    null,
    Buffer.from(["ddh-program-v1", instance, dream, revision, source, digest].join("\n")),
    builder.privateKey,
  );
  await rpc("queue", { dream, revision }, "studio");
  await db.query(
    "INSERT INTO edition(dream_id,digest,version,revision,sdk,manifest,signature) VALUES($1,$2,$3,$4,5,$5,$6)",
    [dream, digest, manifest.version, revision, manifest, signature],
  );
  await db.query(
    "UPDATE build_job SET status='verified',digest=$1 WHERE dream_id=$2 AND revision=$3",
    [digest, dream, revision],
  );
  const result = await rpc(
    "publish",
    { dream, digest, policy: "compatible", base },
    "studio",
    elevated ? 403 : 200,
  );
  if (elevated) assert.equal(result.error, "FUNCTION_SCOPE_DENIED");
  return { ...ctx, digest, version: manifest.version };
}

export async function verifyBulletin(args, hash) {
  const { rpc, db } = args;
  const policy = await rpc("functionPolicy", {}, "admin");
  const enable = async (enabled) => {
    const { revision } = await rpc("functionPolicy", {}, "admin");
    await rpc("setFunctionPolicy", { ...policy, enabled, revision }, "admin");
  };
  try {
    await enable(true);
    const ctx = await signedExample(args, "bulletin", "酒店公告栏", "bulletincheck");
    const { dream, digest } = ctx;
    const scopes = () => installedScopes(db, dream);
    assert.deepEqual(await scopes(), [
      {
        package: digest,
        action: name,
        version: 1,
        resource: "news",
        collection: table,
        effect: "create",
      },
    ]);
    const editor = await participant(rpc, ctx, "alice");
    const reader = await participant(rpc, ctx, "bob");
    const assign = (roles) => membership(args, dream, "alice", roles);
    await assign([role]);
    await assert.rejects(editor.post(), /FUNCTION_CONSENT_REQUIRED/);
    await editor.consent(true);
    await reader.consent(true);
    await assert.rejects(reader.post(), /BUSINESS_DENIED/);
    await assert.rejects(reader.post(uuid(), { ...values, roles: [role] }), /INVALID_FUNCTION/);
    await assert.rejects(editor.post(uuid(), values, 2), /FUNCTION_DENIED/);
    await assert.rejects(editor.post(uuid(), values, 1, "news.other"), /FUNCTION_DENIED/);
    await assert.rejects(editor.post(uuid(), { ...values, title: " " }), /BUSINESS_DENIED/);
    const scope = { table };
    for (const account of [editor, reader]) {
      await assert.rejects(
        account.db.commit([
          { kind: "kvSet", key: "announced", value: true },
          { kind: "create", table, values },
        ]),
        /RECORD_DENIED/,
      );
      assert.equal((await account.db.kv.get("announced")).value, null);
    }
    const first = await reader.db.subscribe(scope);
    assert.deepEqual(first.rows, []);
    const key = uuid();
    const publication = await editor.post(key);
    const { id, revision } = publication.value;
    assert.equal((await editor.post(key)).replay, true);
    await delay(first.intervalMs + 40);
    const delta = await reader.db.poll(scope, first.cursor);
    assert.deepEqual(
      delta.rows.map((r) => r.values),
      [values],
    );
    await reader.db.unsubscribe(delta.cursor);
    for (const account of [editor, reader]) {
      assert.deepEqual((await account.db.get(table, id)).values, values);
      assert.equal((await account.db.count(scope)).count, 1);
      assert.equal((await account.db.query("total", 1, {})).count, 1);
      assert.deepEqual((await account.db.query("headlines", 1, {})).rows[0].values, {
        title: values.title,
      });
      await assert.rejects(
        account.db.commit([{ kind: "update", table, id, revision, values }]),
        /RECORD_DENIED/,
      );
      await assert.rejects(
        account.db.commit([{ kind: "delete", table, id, revision }]),
        /RECORD_DENIED/,
      );
    }
    await db.query("INSERT INTO traveler(subject,name) VALUES ($1,$1)", ["bulletinreader"]);
    const late = await participant(rpc, ctx, "bulletinreader");
    assert.deepEqual((await late.db.get(table, id)).values, values);
    await assign([]);
    await assert.rejects(editor.post(), /BUSINESS_DENIED/);
    await assert.rejects(editor.post(key), /IDEMPOTENCY_CONFLICT/);
    await assign([role]);
    const separate = await signedExample(args, "bulletin", "独立公告栏", "bulletinother");
    const other = await participant(rpc, separate, "alice");
    await other.consent(true);
    await assert.rejects(other.post(), /BUSINESS_DENIED/);
    assert.deepEqual((await other.db.list(scope)).rows, []);
    await editor.consent(false);
    await assert.rejects(editor.post(key), /FUNCTION_CONSENT_REQUIRED/);
    await editor.consent(true);
    await enable(false);
    await assert.rejects(editor.post(key), /FUNCTION_DISABLED/);
    const rejected = await nextEdition(args, ctx, hash, true);
    assert(!(await scopes()).some((s) => s.package === rejected.digest));
    assert.equal(
      (await db.query("SELECT current_digest FROM dream WHERE id=$1", [dream])).rows[0]
        .current_digest,
      digest,
    );
    await enable(true);
    await assert.rejects(editor.post(), /FUNCTION_CONSENT_REQUIRED/);
    await editor.consent(true);
    const next = await nextEdition(args, ctx, hash, false);
    await assert.rejects(editor.post(), /FUNCTION_SCOPE_DENIED/);
    const inherited = await participant(rpc, next, "alice");
    await inherited.consent(true);
    await assert.rejects(inherited.post(), /RECORD_DENIED/);
    assert.equal((await inherited.db.count(scope)).count, 1);
    assert(!(await scopes()).some((s) => s.package === next.digest));
    await verifyRecordActions(args);
    console.log(
      "Bulletin: read-only list, query and subscription, role checks, publication-scoped create and inherited denial OK",
    );
  } finally {
    await enable(policy.enabled);
  }
}
