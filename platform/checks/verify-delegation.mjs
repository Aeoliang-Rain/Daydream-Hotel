import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { cloudRecords } from "../sdk/dist/records.js";
import { signedExample } from "../verify-sessions.mjs";

export async function verifyDelegation(args) {
  const { db, rpc } = args;
  const subject = "matrix_delegate";
  await db.query("INSERT INTO traveler(subject,name) VALUES($1,$1)", [subject]);
  const call = (cmd, data, status = 200) => rpc(cmd, data, "traveler", status, subject);
  const actor = (await call("me", {})).id;
  async function load(name, allow) {
    const ctx = await signedExample(args, name, "独立委托验收", `boundary-${name}`);
    await call("allowProgram", { dream: ctx.dream, digest: ctx.digest, allow });
    ctx.epoch = (await call("open", ctx)).epoch;
    return ctx;
  }
  const start = await load("conductor", ["localCompute"]);
  const report = await load("report", ["localCompute","localState"]);
  const journal = await load("tandem", ["localCompute", "read", "write"]);
  const records = cloudRecords(call, journal, "itinerary");
  const table = "memos";
  const route = (await records.commit([
    { kind: "create", table: "routes", values: { title: "目的地", steps: 2 } },
  ])).changes[0];
  const note = randomUUID();
  const { id } = (
    await records.commit([
      { kind: "create", table, values: { routeId: route.id, memo: note } },
    ])
  ).changes[0];
  const before = await records.get(table, id);
  assert.equal(before.values.memo, note);
  const probe = {
    cap: "dreamInvoke",
    depth: 1,
    from: { ...start, layer: "main" },
    origin: start.dream,
    name: "report.show",
    version: 1,
  };
  const check = (payload, status = 200) =>
    call("check", { ...report, validationOnly: true, delegationProbe: payload }, status);
  const accepted = await check(probe);
  assert.equal(accepted.result.spec.kind, "route");
  assert.equal((await check({ ...probe, name: "report.inspect" })).result.spec.kind, "invoke");
  const month=(await check({...probe,name:"report.month"})).result.spec;
  assert.equal(month.kind,"invoke");
  assert.deepEqual(month.output,{count:"integer",total:"integer"});
  const denied = async (response, code) => {
    const result = await response;
    assert.deepEqual(result, { error: code });
  };
  // Rejections contain no private row, hidden display or extra identity.
  const refused = async (ctx, operation, extra = {}) =>
    call("records", { ...ctx, resource: "itinerary", operation, ...extra }, 403);
  const read = { kind: "list", selection: { table, id } };
  for (const ctx of [start, report]) await denied(refused(ctx, read), "RECORD_DENIED");
  await denied(check({ ...probe, name: "capture.screen" }, 403), "UNDECLARED_OPERATION");
  const chain = "DELEGATION_CHAIN_DENIED";
  const relayed = { ...probe, from: { ...report, layer: "main" }, origin: start.dream, depth: 2 };
  await denied(refused(journal, read, { delegationProbe: relayed }), chain);
  await denied(
    refused(
      journal,
      {
        kind: "commit",
        request: randomUUID(),
        actions: [{ kind: "delete", table, id, revision: before.revision }],
      },
      { delegationProbe: relayed },
    ),
    chain,
  );
  await denied(
    check({ ...probe, from: { ...report, layer: "main" }, origin: report.dream }, 403),
    chain,
  );
  await denied(
    check({ ...probe, from: { ...journal, layer: "main" }, origin: journal.dream }, 403),
    "UNDECLARED_IMPORT",
  );
  const nested = {
    ...probe,
    origin: journal.dream,
    depth: 2,
    chain: [journal.dream, start.dream, report.dream],
  };
  await Promise.all(Array.from({ length: 5 }, () => denied(check(nested, 403), chain)));
  assert.deepEqual(await records.get(table, id), before);
  assert.equal((await check(probe)).result.allowed, true);
  await call("revoke", { dream: start.dream, cap: "open" });
  await denied(check(probe, 403), "DENIED");
  const { rows } = await db.query(
    "SELECT detail FROM event_log WHERE actor=$1 AND action='boundaryDenied' ORDER BY detail->>'command',detail->>'reason'",
    [actor],
  );
  assert.deepEqual(
    rows.map((r) => r.detail),
    [
      { command: "check", reason: chain },
      { command: "check", reason: "UNDECLARED_IMPORT" },
      { command: "check", reason: "UNDECLARED_OPERATION" },
      { command: "records", reason: chain },
      { command: "records", reason: "RECORD_DENIED" },
    ],
  );
  console.log(
    "Delegation: signed route and file action eligible. Direct cross-table read, three-party relay, write, visual, loop and revoked caller denied. Original private value and revision unchanged; daily first denials only, no untrusted fields in audit",
  );
}
