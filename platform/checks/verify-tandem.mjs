import assert from "node:assert/strict";
import { randomUUID as uuid } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { cloudFunctions, functionApproval } from "../sdk/dist/functions.js";
import { cloudRecords } from "../sdk/dist/records.js";
import { signedExample } from "../verify-sessions.mjs";

// Two isolated HTTP transports, each with its own connection failures.
// Requests remain in process, the test socket carries only a one-use id.
// This is not a general-purpose authenticated relay.
async function device(rpc, ctx, subject) {
  const requests = new Map();
  let drop;
  let reconnect;
  let fault;
  const server = createServer(async (request, response) => {
    const token = request.url;
    const pending = requests.get(token);
    if (request.method !== "POST" || !pending) {
      response.writeHead(404).end();
      return;
    }
    requests.delete(token);
    const { command, data } = pending;
    const failure = drop?.kind === (data.operation?.kind ?? command) ? drop : undefined;
    if (failure) drop = undefined;
    const when = failure?.when;
    if (when === "before") {
      response.destroy();
      return;
    }
    try {
      const reply = await rpc(
        command,
        data,
        "traveler",
        [200, 400, 403, 409, 410, 413, 422, 429],
        subject,
      );
      if (when === "after") {
        if (failure.offline)
          reconnect = failure.offline().catch((error) => {
            fault = error;
          });
        response.destroy();
        return;
      }
      response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(reply));
    } catch (error) {
      fault = error;
      response.writeHead(500).end("{}");
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  const call = async (command, data) => {
    if (reconnect) await reconnect;
    if (fault) throw fault;
    const token = `/${uuid()}`;
    requests.set(token, { command, data });
    try {
      const response = await fetch(base + token, { method: "POST" });
      if (fault) throw fault;
      assert.equal(response.status, 200);
      const text = await response.text();
      let result = {};
      if (text) {
        try {
          result = JSON.parse(text);
        } catch {
          throw Error("INVALID_RESPONSE");
        }
      }
      if (result.error) throw Error(result.error);
      return result;
    } finally {
      requests.delete(token);
    }
  };
  return {
    db: cloudRecords(call, ctx, "itinerary"),
    merge: (row, request) =>
      cloudFunctions(call, ctx, "main").merge("journey.advance", 1, row, {}, request),
    approve: (allow) => functionApproval(call, ctx, "main")("journey.advance", 1, allow),
    cut: (kind, when, offline) => {
      drop = { kind, when, offline };
    },
    close: async () => {
      const closed = once(server, "close");
      server.close();
      server.closeAllConnections();
      await closed;
      if (fault) throw fault;
    },
  };
}

export async function verifyTandem(args) {
  const { rpc, db } = args;
  const ctx = await signedExample(args, "tandem", "云端同行");
  const { dream, digest } = ctx;
  for (const subject of ["alice", "bob"]) {
    await rpc(
      "allowProgram",
      { dream, digest, allow: ["localCompute", "read", "write"] },
      "traveler",
      200,
      subject,
    );
    const { epoch, result } = await rpc("open", ctx, "traveler", 200, subject);
    assert(!("body" in result.layers.issuer));
    ctx.epoch = epoch;
  }
  const a = await device(rpc, ctx, "alice");
  const b = await device(rpc, ctx, "alice");
  const guest = await device(rpc, ctx, "bob");
  const config = await rpc("functionPolicy", {}, "admin");
  const policy = await rpc("recordPolicy", {}, "admin");
  const table = "routes";
  try {
    await rpc("setRecordPolicy", { ...policy, subscriptions: 1, intervalMs: 250 }, "admin");
    const { id } = (
      await a.db.commit([{ kind: "create", table, values: { title: "起点", steps: 0 } }])
    ).changes[0];
    const scope = { table, id };
    const first = await a.db.get(table, id);
    const second = await b.db.get(table, id);
    assert.equal(second.revision, first.revision);
    const edit = (client, row, title) =>
      client.db.commit([{ kind: "update", table, id, revision: row.revision, values: { title } }]);
    const overwrite = (client, title) =>
      client.db.commit([{ kind: "update", table, id, overwrite: true, values: { title } }]);
    const race = await Promise.allSettled([edit(a, first, "先走"), edit(b, second, "后走")]);
    assert.equal(race.filter((x) => x.status === "fulfilled").length, 1);
    assert.equal(race.find((x) => x.status === "rejected").reason.message, "WRITE_CONFLICT");
    await Promise.all([overwrite(a, "甲"), overwrite(b, "乙")]);
    assert(["甲", "乙"].includes((await b.db.get(table, id)).values.title));
    await assert.rejects(a.merge(first), /FUNCTION_DISABLED/);
    await rpc("setFunctionPolicy", { ...config, enabled: true }, "admin");
    await assert.rejects(a.merge(first), /FUNCTION_CONSENT_REQUIRED/);
    await a.approve(true);
    const snapshot = await b.db.get(table, id);
    const pair = await Promise.all([a.merge(snapshot), b.merge(snapshot)]);
    assert.notEqual(pair[0].value.revision, pair[1].value.revision);
    assert.deepEqual(Object.keys(pair[0].value).sort(), ["id", "revision"]);
    assert.equal((await a.db.get(table, id)).values.steps, 2);
    await assert.rejects(b.merge({ id, revision: "not-a-base" }), /WRITE_CONFLICT/);
    const key = uuid();
    b.cut("callFunction", "after");
    await assert.rejects(b.merge(snapshot, key), TypeError);
    assert.equal((await a.db.get(table, id)).values.steps, 3);
    assert.equal((await b.merge(snapshot, key)).replay, true);
    assert.equal((await a.db.get(table, id)).values.steps, 3);
    await b.approve(false);
    await assert.rejects(a.merge(snapshot), /FUNCTION_CONSENT_REQUIRED/);
    await b.approve(true);
    const memo = (
      await a.db.commit([
        {
          kind: "create",
          table: "memos",
          values: { routeId: id, memo: "不可共享" },
        },
      ])
    ).changes[0];
    await guest.approve(true);
    const row = await guest.db.get(table, id);
    assert(!("memo" in row.values));
    await assert.rejects(guest.merge(row), /RECORD_DENIED/);
    await a.merge(row);
    assert.equal((await a.db.get(table, id)).values.steps, 4);
    assert.equal((await a.db.get("memos", memo.id)).values.memo, "不可共享");
    assert.equal(await guest.db.get("memos", memo.id), null);
    const stop = new AbortController();
    const notices = [];
    const list = guest.db.watch({ table, filter: { steps: 4 } }, stop.signal, {
      onInvalidate: ({ reason }) => notices.push(reason),
    });
    guest.cut("subscribe", "after");
    const initial = (await list.next()).value;
    assert.equal(initial.reset, true);
    assert.equal(initial.rows.length, 1);
    assert.deepEqual(notices, ["offline"]);
    const count = async () =>
      (await db.query("SELECT count(*)::int n FROM managed_subscription WHERE dream=$1", [dream]))
        .rows[0].n;
    assert.equal(await count(), 1);
    await overwrite(a, "重连后的行程");
    guest.cut("poll", "before");
    const recovered = (await list.next()).value;
    assert.equal(recovered.reset, true);
    assert.equal(recovered.rows[0].values.title, "重连后的行程");
    assert.equal(await count(), 1);
    await db.query(
      "UPDATE managed_subscription SET touched=clock_timestamp()-interval '6 minutes' WHERE dream=$1",
      [dream],
    );
    const fresh = (await list.next()).value;
    assert.equal(fresh.reset, true);
    assert.deepEqual(notices, ["offline", "offline", "reset"]);
    await overwrite(a, "断线期间内容");
    const setSteps = (steps) =>
      a.db.commit([{ kind: "update", table, id, overwrite: true, values: { steps } }]);
    guest.cut("poll", "after", () => setSteps(5));
    const restricted = (await list.next()).value;
    assert.equal(notices.at(-1), "offline");
    assert.equal(restricted.reset, true);
    assert.deepEqual(restricted.rows, []);
    assert.deepEqual(restricted.removed, []);
    await assert.rejects(guest.merge(row), /RECORD_DENIED/);
    await setSteps(4);
    await assert.rejects(guest.merge(row), /RECORD_DENIED/);
    const returned = (await list.next()).value;
    assert.equal(returned.reset, false);
    assert.equal(returned.rows.length, 1);
    assert(!("memo" in returned.rows[0].values));
    await setSteps(5);
    const withdrawn = (await list.next()).value;
    assert.deepEqual(withdrawn.removed, [id]);
    assert.deepEqual(withdrawn.rows, []);
    await rpc("revoke", { dream, cap: "read" }, "traveler", 200, "bob");
    await assert.rejects(list.next(), /CONSENT_REQUIRED|DENIED/);
    assert.equal(notices.at(-1), "closed");
    stop.abort();
    await setSteps(4);

    const mine = new AbortController();
    const byId = b.db.watch(scope, mine.signal);
    const visible = (await byId.next()).value;
    assert.equal(visible.rows.length, 1);
    const point = (await rpc("checkpoint", {}, "admin")).point;
    const paused = visible.rows[0];
    await overwrite(a, "回档前修改");
    const restore = { point, dream, scope: "dream", confirmScope: "dream" };
    const plan = await rpc("inspect", restore, "admin");
    assert.equal(plan.changes, 1);
    const decisions = plan.conflicts.map(({ id }) => ({
      id,
      choice: "restore",
      reason: "确认共享行程回档",
    }));
    await rpc("restore", { ...restore, confirm: plan.plan, decisions }, "admin");
    await assert.rejects(byId.next(), /DATA_GENERATION_CHANGED/);
    await assert.rejects(edit(b, paused, "旧写"), /DATA_GENERATION_CHANGED/);
    await assert.rejects(overwrite(b, "强行覆盖"), /DATA_GENERATION_CHANGED/);
    await assert.rejects(b.merge(paused), /DATA_GENERATION_CHANGED/);
    const epoch = (await rpc("check", ctx)).epoch;
    assert.notEqual(epoch, ctx.epoch);
    const restored = cloudRecords(rpc, { ...ctx, epoch }, "itinerary");
    const watch = restored.watch(scope, mine.signal);
    const reset = (await watch.next()).value;
    assert.equal(reset.reset, true);
    assert.equal(reset.rows[0].values.title, paused.values.title);
    assert.equal(reset.rows[0].values.steps, 4);
    mine.abort();
    assert((await watch.next()).done);
    console.log(
      "Tandem: independent HTTP clients, CAS and overwrite races, signed Wasm merge, consent and creator checks, dropped socket before and after commit, one-slot reconnect, cursor expiry, revocation and generation barrier OK",
    );
  } finally {
    await Promise.all([a.close(), b.close(), guest.close()]);
    const current = await rpc("functionPolicy", {}, "admin");
    await rpc("setFunctionPolicy", { ...config, revision: current.revision }, "admin");
    const rules = await rpc("recordPolicy", {}, "admin");
    await rpc("setRecordPolicy", { ...policy, revision: rules.revision }, "admin");
  }
}
