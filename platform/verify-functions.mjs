import { strict as assert } from "node:assert";
import { createHash, sign, randomUUID as uuid } from "node:crypto";
import { readFileSync } from "node:fs";
import { cloudFunctions, functionAdministration, functionApproval } from "./sdk/dist/functions.js";
import { verifyProgram } from "./sdk/dist/program.js";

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

export async function verifyFunctions({ rpc, db, builder, instance }) {
  const admin = functionAdministration((name, data = {}) => rpc(name, data, "admin"));
  const settings = await admin.settings();
  assert.equal(settings.enabled, false);
  assert.equal(settings.network, "off");
  await rpc("setFunctionPolicy", { ...settings, enabled: true }, "studio", 403);
  const source = "https://github.com/example/cloud-points";
  const { id: dream } = await rpc(
    "create",
    {
      slug: "cloud-points",
      title: "晨光积分",
      summary: "每天领取一份积分",
      category: "生活",
      source,
    },
    "studio",
  );
  const pkg = JSON.parse(
    readFileSync(new URL("./examples/points/dream.json", import.meta.url), "utf8"),
  );
  assert.equal(pkg.layers.issuer.kind, "wasm");
  async function publish(pkg, revision, base) {
    const h = digest(pkg);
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
    await db.query(
      "update build_job set status='verified',digest=$1 where dream_id=$2 and revision=$3",
      [h, dream, revision],
    );
    await rpc("publish", { dream, digest: h, policy: "compatible", base }, "studio");
    const ctx = {
      dream,
      digest: h,
      version: pkg.version,
      sdk: 5,
      protocolVersion: 5,
      manifestVersion: 1,
      hostSdkVersion: "0.5.0",
    };
    const listing = (await rpc("catalog")).find((v) => v.id === dream);
    assert.equal(listing.manifest.managedRecords, false);
    assert(!JSON.stringify(listing).includes(pkg.layers.issuer.body));
    for (const actor of ["alice", "bob"]) {
      await rpc("allowProgram", { dream, digest: h, allow: [] }, "traveler", 200, actor);
      const reply = await rpc("open", ctx, "traveler", 200, actor);
      assert(!("body" in reply.result.layers.issuer));
      await verifyProgram(reply.result, h);
      ctx.epoch = reply.epoch;
    }
    return ctx;
  }
  const ctx = await publish(pkg, "4d".repeat(32));
  const name = "points.claim";
  const target = { ...ctx, name, source: "main", actionVersion: 1 };
  const operate = (extra = {}, status = 200, actor = "alice") =>
    rpc(
      "callFunction",
      { ...target, request: uuid(), input: {}, ...extra },
      "traveler",
      status,
      actor,
    );
  const access = cloudFunctions(rpc, ctx);
  const consent = functionApproval(rpc, ctx, "main");
  assert.equal((await access.access(name, 1)).enabled, false);
  assert.equal((await operate({}, 403)).error, "FUNCTION_DISABLED");
  await rpc("allowFunction", { ...target, allow: true }, "traveler", 403);
  let enabled = await admin.save({ ...settings, enabled: true });
  assert.equal(enabled.network, "off");
  await rpc("setFunctionPolicy", settings, "admin", 409);
  assert.equal((await access.access(name, 1)).allowed, false);
  assert.equal((await operate({}, 403)).error, "FUNCTION_CONSENT_REQUIRED");
  await consent(name, 1, true);
  assert.equal((await access.access(name, 1)).allowed, true);
  assert.equal((await operate({}, 403, "bob")).error, "FUNCTION_CONSENT_REQUIRED");
  for (const extra of [
    { actor: uuid() },
    { operation: "daily" },
    { amount: 100 },
    { input: { amount: 100 } },
    { day: "2000-01-01" },
    { member: uuid() },
    { input: { balance: 100 } },
    { url: "https://example.com/" },
  ]) {
    await operate(extra, 400);
  }
  for (const extra of [
    { source: "issuer" },
    { name: "points.mint" },
    { actionVersion: 2 },
    { source: "missing" },
  ])
    await operate(extra, 403);
  await operate({ epoch: ctx.epoch + 1 }, 409);
  await operate({ dream: uuid() }, 403);
  await rpc(
    "write",
    { ...ctx, key: "@record/function/balance", request: uuid(), revision: 0, value: 100 },
    "traveler",
    403,
  );
  await rpc(
    "records",
    {
      ...ctx,
      resource: "ledger",
      operation: {
        kind: "commit",
        request: uuid(),
        actions: [{ kind: "kvSet", key: "balance", value: 100 }],
      },
    },
    "traveler",
    403,
  );
  const quota = { scope: "dream", target: dream, item: 65536, bytes: 0, dream };
  const revision = (await rpc("sdkPolicy", {}, "admin")).revision;
  const limit = await rpc("setQuota", { ...quota, revision }, "admin");
  const request = uuid();
  assert.equal((await operate({ request }, 409)).error, "QUOTA_EXCEEDED");
  const counts = async () =>
    (
      await db.query(
        "select (select count(*)::int from function_award where dream=$1) awards,(select count(*)::int from journal where dream_id=$1) entries,(select count(*)::int from function_receipt where dream=$1) receipts",
        [dream],
      )
    ).rows[0];
  assert.deepEqual(await counts(), { awards: 0, entries: 0, receipts: 0 });
  await rpc("setQuota", { ...quota, inherit: true, revision: limit.revision }, "admin");
  const [one, two] = await Promise.all([access.invoke(name, 1, {}, request), operate()]);
  assert.equal(Number(one.value.awarded) + Number(two.value.awarded), 1);
  assert.equal(one.value.amount + two.value.amount, 10);
  assert.equal(one.value.balance, 10);
  assert.equal(two.value.balance, 10);
  assert.deepEqual(await access.invoke(name, 1, {}, request), { ...one, replay: true });
  assert.deepEqual(await counts(), { awards: 1, entries: 1, receipts: 2 });
  await rpc("allowFunction", { ...target, allow: true }, "traveler", 200, "bob");
  assert.equal((await operate({ request }, 200, "bob")).value.awarded, true);
  assert.deepEqual(await counts(), { awards: 2, entries: 2, receipts: 3 });
  enabled = await admin.save({ ...enabled, perMinute: 0 });
  await operate({}, 429);
  assert.equal((await operate({ request })).replay, true);
  enabled = await admin.save({ ...enabled, perMinute: 60 });
  await consent(name, 1, false);
  await operate({ request }, 403);
  await consent(name, 1, true);
  const replacement = structuredClone(pkg);
  replacement.version = "0.1.1";
  replacement.actions[0].version = 2;
  replacement.layers.viewer = { ...replacement.layers.main, allow: [] };
  const next = await publish(replacement, "4e".repeat(32), ctx.digest);
  const changed = { ...next, actionVersion: 2 };
  await operate(changed, 403);
  await rpc(
    "allowFunction",
    { ...target, ...changed, source: "viewer", allow: true },
    "traveler",
    403,
  );
  await rpc("allowFunction", { ...target, ...changed, allow: true });
  assert.equal((await operate({ ...changed, request }, 409)).error, "IDEMPOTENCY_CONFLICT");
  assert.equal((await operate(changed)).value.awarded, false);
  assert.equal((await operate(changed)).value.balance, 10);
  const audit = (
    await db.query(
      "select detail from event_log where action='callFunction' and detail->>'dream'=$1",
      [dream],
    )
  ).rows;
  assert.equal(audit.length, 5);
  for (const { detail } of audit) {
    assert(detail.fuel > 0 && detail.fuel <= 2000000);
    assert.equal(detail.network, "off");
    assert(!("input" in detail));
  }
  await rpc("revoke", { dream, cap: "open" });
  await operate(changed, 403);
  await rpc("allowProgram", { dream, digest: next.digest, allow: [] });
  await operate(changed, 403);
  await admin.save({ ...settings, revision: enabled.revision });
  assert.equal((await counts()).awards, 2);
  assert.equal(
    (await db.query("select count(*)::int n from function_grant where dream=$1", [dream])).rows[0]
      .n,
    0,
  );
  console.log(
    "Functions: signed hotel Wasm, default denial, package and frontend scope, two actors, concurrent daily claims, replay, grant revocation, generation, quota rollback and fuel audit",
  );
}
