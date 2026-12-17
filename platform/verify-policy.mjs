import assert from "node:assert/strict";
import { randomUUID as uuid } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { cloudFunctions, functionApproval } from "./sdk/dist/functions.js";
import { cloudRecords } from "./sdk/dist/records.js";
import { signedExample } from "./verify-sessions.mjs";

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
      { dream, digest, allow: ["read", "write"] },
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
  await clients[winner].unsubscribe(race[winner].value.cursor);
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
  await rpc("setFunctionPolicy", { ...policy, revision: changed.revision }, "admin");
  const report = await settings("studio");
  assert(report.audit.some((e) => e.action === "setQuota"));
  assert(!JSON.stringify(report.audit).includes(person));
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
