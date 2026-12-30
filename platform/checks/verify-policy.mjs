import assert from "node:assert/strict";
import { randomUUID as uuid } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { cloudFunctions, functionApproval } from "../sdk/dist/functions.js";
import { dream as client, limitsRequest } from "../sdk/dist/index.js";
import { cloudRecords } from "../sdk/dist/records.js";
import { signedExample } from "../verify-sessions.mjs";

export async function verifyPolicy(args) {
  const { rpc, db } = args;
  const ctx = await signedExample(args, "tandem", "策略观测", "policytest");
  const { dream, digest } = ctx;
  const users = ["policyowner", "policyguest"];
  const accounts = [];
  for (const subject of users) {
    await db.query("INSERT INTO traveler(subject,name) VALUES ($1,$1)", [subject]);
    const user = await rpc("me", {}, "traveler", 200, subject);
    accounts.push(user.id);
    await rpc(
      "allowProgram",
      { dream, digest, allow: ["localCompute", "read", "write"] },
      "traveler",
      200,
      subject,
    );
    ctx.epoch = (await rpc("open", ctx, "traveler", 200, subject)).epoch;
  }
  const [person] = accounts;
  const principal = (
    await db.query("SELECT member FROM app_member WHERE account=$1 AND dream=$2", [person, dream])
  ).rows[0].member;
  const call = (subject) => async (cmd, data) => {
    const v = await rpc(cmd, data, "traveler", [200, 403, 409, 429], subject);
    if (v.error) throw Error(v.error);
    return v;
  };
  const settings = async (product = "admin", extra = {}) =>
    rpc("sdkPolicy", { dream, ...extra }, product);
  const cap = "read";
  let { revision } = await settings();
  async function update(cmd, body, product = "admin", status = 200) {
    const value = await rpc(cmd, { dream, revision, ...body }, product, status);
    if (status === 200) revision = value.revision;
    return value;
  }
  const rules = (rules, extra = {}, product = "admin") =>
    update("setSdkPolicy", { cap, mode: "open", rules, ...extra }, product);
  const preview = async (product = "admin", draft = undefined) =>
    settings(product, {
      preview: { cap, person: product === "admin" ? person : principal, target: dream, draft },
    });
  const role = uuid();
  const review = uuid();
  const group = uuid();
  const directory = (kind, id, label, roles = [], product = "admin") =>
    update("setMembership", { directory: { kind, id, label, roles } }, product);
  await directory("role", role, "旅者编辑");
  await directory("role", review, "审核员");
  await directory("group", group, "夜班组", [review]);
  await update("setMembership", { people: accounts, roles: [role], groups: [group] });
  const direct = { who: { Role: role }, effect: "Allow" };
  const inherited = { who: { Role: review }, effect: "Deny" };
  const personal = { who: { Person: person }, effect: "Allow" };
  const forced = { who: { Group: group }, effect: "Block" };
  const scope = { forDream: dream };
  const clients = users.map((u) => cloudRecords(call(u), ctx, "itinerary"));
  const [a, b] = clients;
  const table = "routes";
  const selection = { table };
  const task = await a.subscribe(selection);
  const stopped = await rules([direct, inherited], { ...scope, caps: ["read", "write"] });
  assert.equal(stopped.stopped.closedSubscriptions, 1);
  await assert.rejects(a.poll(selection, task.cursor), /POLICY_DENIED/);
  await assert.rejects(b.list(selection), /POLICY_DENIED/);
  const draft = { targeted: true, rules: [direct, inherited, personal] };
  const view = await preview("admin", draft);
  assert.equal(view.current.layer.level, "membership");
  assert.equal(view.current.layer.conflict, true);
  assert.equal(view.current.allowed, false);
  assert.equal(view.proposed.allowed, true);
  assert.equal(view.proposed.layer.level, "person");
  assert(view.proposed.layer.matched.some((m) => m.status === "broader"));
  await rules(draft.rules, { ...scope, caps: ["read", "write"] });
  await a.list(selection);
  await assert.rejects(b.list(selection), /POLICY_DENIED/);
  await rules([{ who: { Person: principal }, effect: "Allow" }], {}, "studio");
  await rules([...draft.rules, forced], scope);
  assert.equal((await preview()).current.layer.level, "forced");
  const studio = await preview("studio");
  assert.equal(studio.current.otherAllowed, false);
  assert(!JSON.stringify(studio).includes(person));
  assert(!JSON.stringify(studio).includes(group));
  await assert.rejects(a.list(selection), /POLICY_DENIED/);
  await directory("group", group, "夜班组", []);
  await rules([direct, inherited], { ...scope, caps: ["read", "write"] });
  await a.list(selection);
  await b.list(selection);
  await directory("role", review, "应用编辑", [], "studio");
  await directory("group", group, "应用夜班组", [review], "studio");
  await update("setMembership", { person: principal, roles: [], groups: [group] }, "studio");
  await rules([inherited], {}, "studio");
  await assert.rejects(a.list(selection), /POLICY_DENIED/);
  await b.list(selection);
  await update("setMembership", { person, roles: [], groups: [] }, "studio", 403);
  await update(
    "setSdkPolicy",
    { cap, mode: "open", rules: [], caps: [cap, "publish"] },
    "studio",
    403,
  );
  await rules([], {}, "studio");
  await rules([], { ...scope, caps: ["read", "write"] });
  const revoke = await rules([], { mode: "disabled" });
  await assert.rejects(a.list(selection), /CAPABILITY_DISABLED/);
  await update(
    "setSdkPolicy",
    { cap, mode: "open", rules: [], revision: revoke.revision - 1 },
    "admin",
    409,
  );
  await rules([], { mode: "specified" });
  await assert.rejects(a.list(selection), /CAPABILITY_DISABLED/);
  await update("decideAccess", { cap, target: dream, status: "specified" });
  await a.list(selection);
  await rules([], { mode: "approval" });
  await assert.rejects(a.list(selection), /APPROVAL_REQUIRED/);
  await update("requestAccess", { cap, reason: "行程共编" }, "studio");
  await update("decideAccess", { cap, target: dream, status: "approved" });
  await a.list(selection);
  await update("decideAccess", { cap, target: dream, status: "revoked" });
  await assert.rejects(a.list(selection), /APPROVAL_REQUIRED/);
  await rules([]);
  const budget = (scope, target, runtime, product = "admin", status = 200) =>
    update("setQuota", { scope, target, runtime }, product, status);
  await budget("member", principal, { subscriptions: 1 }, "admin", 403);
  await budget("person", person, { computeSlots: 9 }, "admin", 400);
  await budget("dream", dream, { computeIdleMs: 999 }, "admin", 400);
  await budget("dream", dream, { computeSlots: 5, computeInput: 300, computeTimeMs: 1250 });
  await budget("person", person, {
    computeMemoryMiB: 8,
    computeBuffer: 10000,
    computeTimeMs: 1500,
  });
  await budget(
    "member",
    principal,
    { computeOutput: 900, computeIdleMs: 2000, computeSlots: 2 },
    "studio",
  );
  const { runtime: compute } = await call(users[0])("capabilities", { dream });
  assert.equal(compute.computeSlots, 2);
  assert.equal(compute.computeBuffer, 10000);
  assert.equal(compute.computeInput, 300);
  assert.equal(compute.computeOutput, 900);
  assert.equal(compute.computeMemoryMiB, 8);
  assert.equal(compute.computeTimeMs, 1250);
  assert.equal(compute.computeIdleMs, 2000);
  await budget("instance", null, { computeMemoryMiB: 6, computeTimeMs: 980, recordsPerMinute: 0 });
  const instance = (await call(users[0])("capabilities", { dream })).runtime;
  assert.equal(instance.computeMemoryMiB, 6);
  assert.equal(instance.computeTimeMs, 980);
  assert.equal(instance.computeBuffer, 10000);
  assert.equal(instance.computeOutput, 900);
  assert.equal(instance.remainingRecordUnits, 0);
  await assert.rejects(a.list(selection), /RECORD_RATE_LIMIT/);
  await assert.rejects(b.list(selection), /RECORD_RATE_LIMIT/);
  await budget("instance", null, null);
  await a.list(selection);
  console.log("Compute limits combine the hotel, traveler, dream and member rules");
  await budget("dream", dream, { subscriptions: 1 }, "studio", 403);
  await budget("member", person, { subscriptions: 1 }, "studio", 403);
  await budget("member", principal, { subscriptions: 1, intervalMs: 1200 }, "studio");
  await budget("person", person, { subscriptions: 2, intervalMs: 1500 });
  await budget("dream", dream, { subscriptions: 1, intervalMs: 1100, uploadBytes: 8192 });
  const values = await a.limits();
  assert.equal(values.subscriptions, 1);
  assert.equal(values.intervalMs, 1500);
  const effective = await call(users[0])("capabilities", { dream });
  assert.equal(effective.runtime.uploadBytes, 8192);
  const race = await Promise.allSettled(clients.map((x) => x.subscribe(selection)));
  const winner = race.findIndex((r) => r.status === "fulfilled");
  assert.notEqual(winner, -1);
  assert.equal(race[1 - winner].reason.message, "SUBSCRIPTION_LIMIT");
  const liveLimits = async () =>
    (await call(users[winner])("check", { ...ctx, limits: true })).result;
  assert.equal(limitsRequest().name, "env.getLimits");
  assert.equal((await liveLimits()).remainingSubscriptions, 0);
  assert.equal(
    (
      await client({
        capabilities: () => call(users[0])("capabilities", { dream }),
      }).env.getLimits()
    ).remainingSubscriptions,
    0,
  );
  await clients[winner].unsubscribe(race[winner].value.cursor);
  assert.equal((await liveLimits()).remainingSubscriptions, 1);
  const active = await clients[winner].subscribe(selection);
  const tightened = await budget("dream", dream, { subscriptions: 0 });
  assert.equal(tightened.stopped.closedSubscriptions, 1);
  assert.equal((await liveLimits()).remainingSubscriptions, 0);
  await clients[winner].unsubscribe(active.cursor);
  await budget("dream", dream, { subscriptions: 1, intervalMs: 1100, uploadBytes: 8192 });
  await assert.rejects(
    call(users[0])("check", { ...ctx, epoch: ctx.epoch + 1, limits: true }),
    /DATA_GENERATION_CHANGED/,
  );
  const policy = await rpc("functionPolicy", {}, "admin");
  const changed = await rpc("setFunctionPolicy", { ...policy, enabled: true }, "admin");
  const configs = [];
  for (const [i, u] of users.entries()) {
    const row = (
      await clients[i].commit([{ kind: "create", table, values: { title: "测试行程", steps: 0 } }])
    ).changes[0];
    await functionApproval(call(u), ctx, "main")("journey.advance", 1, true);
    configs.push(() => cloudFunctions(call(u), ctx).merge("journey.advance", 1, row, {}));
  }
  await budget("dream", dream, { functionsPerMinute: 1 });
  if (Date.now() % 60000 > 58000) await delay(2050);
  const ops = await Promise.allSettled(configs.map((invoke) => invoke()));
  assert.equal(ops.filter((x) => x.status === "fulfilled").length, 1);
  assert.equal(ops.find((x) => x.status === "rejected").reason.message, "FUNCTION_RATE_LIMIT");
  await budget("member", principal, { functionsPerMinute: 0, recordsPerMinute: 0 }, "studio");
  await assert.rejects(a.list(selection), /RECORD_RATE_LIMIT/);
  await assert.rejects(configs[0](), /FUNCTION_RATE_LIMIT/);
  await b.list(selection);
  await budget("member", principal, null, "studio");
  await budget("person", person, null);
  await budget("dream", dream, null);
  // No user or dream is individually at its limit. Each accepted cloud
  // merge must nevertheless spend one slot from the single hotel meter.
  const second = await signedExample(args, "tandem", "共同预算", "policybudget");
  await call(users[1])("allowProgram", {
    dream: second.dream, digest: second.digest, allow: ["localCompute", "read", "write"],
  });
  second.epoch = (await call(users[1])("open", second)).epoch;
  const contenders = [ctx, second].map((project, i) => {
    const send = call(users[i]);
    return {
      records: cloudRecords(send, project, "itinerary"),
      limits: async () => (await send("check", { ...project, limits: true })).result,
      approve: () => functionApproval(send, project, "main")("journey.advance", 1, true),
      invoke: (row) => cloudFunctions(send, project).merge("journey.advance", 1, row, {}),
    };
  });
  revision = (await settings()).revision;
  try {
    const live = (await db.query(
      "SELECT count(*)::int AS n FROM managed_subscription WHERE generation=(SELECT epoch FROM hotel_instance) AND touched>=clock_timestamp()-interval '5 minutes'",
    )).rows[0].n;
    await budget("instance", null, { subscriptions: live + 1 });
    const results = await Promise.allSettled(contenders.map((p) => p.records.subscribe(selection)));
    const held = results.findIndex((entry) => entry.status === "fulfilled");
    assert.notEqual(held, -1);
    assert.equal(results[1 - held].reason.message, "SUBSCRIPTION_LIMIT");
    assert.equal((await contenders[1 - held].limits()).remainingSubscriptions, 0);
    await contenders[held].records.unsubscribe(results[held].value.cursor);
    assert.equal((await contenders[1 - held].limits()).remainingSubscriptions, 1);
    const rows = await Promise.all(contenders.map(async (p) => {
      await p.approve();
      return (await p.records.commit([
        { kind: "create", table, values: { title: "预算内行程", steps: 0 } },
      ])).changes[0];
    }));
    const offset = Date.now() % 60000;
    if (offset > 50000) await delay(60100 - offset);
    const baseline = (await db.query(
      "SELECT coalesce(sum(units),0)::int AS n FROM function_meter WHERE operation='' AND minute=floor(extract(epoch from clock_timestamp())/60)::bigint",
    )).rows[0].n;
    await budget("instance", null, { functionsPerMinute: baseline + 1 });
    const actions = await Promise.allSettled(contenders.map((p, i) => p.invoke(rows[i])));
    const done = actions.findIndex((x) => x.status === "fulfilled");
    assert.notEqual(done, -1);
    assert.equal(actions[1 - done].reason.message, "FUNCTION_RATE_LIMIT");
    for (const p of contenders) {
      assert.equal((await p.limits()).remainingFunctions, 0);
      await p.records.list(selection);
    }
    await budget("instance", null, null);
    await contenders[1 - done].invoke(rows[1 - done]);
  } finally {
    await budget("instance", null, null);
  }
  await rpc("setFunctionPolicy", { ...policy, revision: changed.revision }, "admin");
  const report = await settings("studio");
  assert(report.audit.some((e) => e.action === "setQuota"));
  assert(!JSON.stringify(report.audit).includes(person));
  // Delegates can hold either authority, both or neither. Roles,
  // audit records and storage usage stay in their authorized scope.
  const maintainer = accounts[1];
  const subject = users[1];
  await db.query("UPDATE traveler SET creator=true WHERE id=$1", [maintainer]);
  const delegate = (cmd, data = {}, status = 200) =>
    rpc(cmd, { dream, revision, ...data }, "studio", status, subject);
  const grant = async (permissions) => {
    const { authority } = await rpc("studioData", { dream, op: "status" }, "studio");
    return rpc(
      "studioData",
      { dream, op: "grant", authority, maintainer, permissions, hours: permissions.length ? 1 : 0 },
      "studio",
    );
  };
  await delegate("sdkPolicy", {}, 403);
  const another = (
    await rpc(
      "create",
      {
        slug: "policyother",
        title: "其他项目",
        summary: "委派隔离",
        category: "生活",
        source: "https://github.com/example/policyother",
      },
      "studio",
    )
  ).id;
  await grant(["quota"]);
  const quotaView = await delegate("sdkPolicy");
  assert.deepEqual(quotaView.management, { owner: false, quota: true, policy: false });
  assert.equal(quotaView.policies, undefined);
  assert.equal(quotaView.directory, undefined);
  assert(quotaView.people.find((p) => p.id === principal).used >= 0);
  assert(quotaView.audit.every((e) => e.action === "setQuota"));
  await delegate("sdkPolicy", { dream: another }, 403);
  await delegate("sdkPolicy", { preview: { person: principal, cap } }, 403);
  await delegate("setMembership", { person: principal, roles: [], groups: [] }, 403);
  await delegate("setSdkPolicy", { cap, rules: [] }, 403);
  await delegate("setQuota", { scope: "person", target: person, runtime: null }, 403);
  await delegate("setQuota", { scope: "instance", target: null, runtime: null }, 403);
  const limited = { scope: "member", target: principal, runtime: { functionsPerMinute: 0 } };
  revision = (await delegate("setQuota", limited)).revision;
  await grant(["policy"]);
  const policyView = await delegate("sdkPolicy");
  assert.deepEqual(policyView.management, { owner: false, quota: false, policy: true });
  assert.equal(policyView.quotas, undefined);
  assert.equal(policyView.budgets, undefined);
  assert.equal(policyView.people.find((p) => p.id === principal).used, undefined);
  assert(
    policyView.audit.every((e) => e.action === "setSdkPolicy" || e.action === "setMembership"),
  );
  await delegate("setQuota", limited, 403);
  await delegate("requestAccess", { cap, reason: "for owner" }, 403);
  await delegate(
    "studioData",
    { op: "grant", maintainer: person, permissions: ["quota"], authority: 0, hours: 1 },
    403,
  );
  revision = (
    await delegate("setSdkPolicy", { cap, rules: [{ who: { Person: principal }, effect: "Deny" }] })
  ).revision;
  await assert.rejects(a.list(selection), /POLICY_DENIED/);
  await grant([], 0);
  await delegate("setSdkPolicy", { cap, rules: [] }, 403);
  await assert.rejects(a.list(selection), /POLICY_DENIED/);
  await rules([], {}, "studio");
  await budget("member", principal, null, "studio");
  await grant(["policy", "quota"]);
  assert((await delegate("sdkPolicy")).management.quota);
  await db.query(
    "UPDATE studio_delegate SET expires=clock_timestamp()-interval '1 second' WHERE dream=$1 AND actor=$2",
    [dream, maintainer],
  );
  await delegate("sdkPolicy", {}, 403);
  await delegate("setQuota", limited, 403);
  await grant([], 0);
  console.log(
    "Delegation: owner-only grants, per-dream policy vs quota, filtered audit, expiry, revocation and no transitive grant OK",
  );
  const rev = revision;
  const concurrent = await Promise.all(
    ["alpha", "beta"].map((label) =>
      rpc(
        "setMembership",
        {
          revision: rev,
          directory: { kind: "role", id: uuid(), label, roles: [] },
        },
        "admin",
        [200, 409],
      ),
    ),
  );
  assert.equal(concurrent.filter((v) => v.error === "STALE_POLICY").length, 1);
  console.log(
    "Policy: 2 roles and group inheritance, forced deny, personal exception, same-level conflict, scoped preview, 4 admission modes, concurrent subscriptions and metered functions, immediate revocation, audit isolation OK",
  );
}
