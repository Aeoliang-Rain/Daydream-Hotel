import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { notificationPreferences, notifications, pushDelivery } from "../sdk/dist/push.js";
import { signedExample } from "../verify-sessions.mjs";
import { agreement } from "../verify-legal.mjs";
import { attachBusiness } from "./business.mjs";

// In the disposable database each inbox check takes a share lock on its
// binding. Holding those two bindings lets us count actual refresh queries,
// without polling production statistics or adding a diagnostic endpoint.
async function verifyWakeScope(db, sender, recipient, send) {
  const hold = async () => {
    await db.query("BEGIN");
    await db.query("SELECT actor FROM push_binding WHERE actor IN ($1,$2) FOR UPDATE",
      [sender.uid, recipient.uid]);
  };
  const waiting = async () => (await db.query(
    "SELECT DISTINCT pid FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))",
  )).rowCount;
  const waitFor = async (expected) => {
    for (let n = 0; n < 150 && await waiting() < expected; n++) await delay(10);
    assert.equal(await waiting(), expected);
  };
  const waitMs = 2000;
  const poll = async (who) => {
    const start = performance.now();
    const { pending } = await who.call("pushInbox", { op: "wake", waitMs });
    return { pending, elapsed: performance.now() - start };
  };
  let polls;
  try {
    await hold();
    polls = Promise.allSettled([poll(sender), poll(recipient)]);
    await waitFor(2); // Both subscribed before entering the first inbox query.
    await db.query("ROLLBACK");
    await hold(); // Wait for both initial reads to release their share locks.
    await Promise.all([sender.api.list(), recipient.api.list()]);
    await delay(40);
    assert.equal(await waiting(), 0, "reading preferences woke an inbox");
    await send();
    await waitFor(1);
  } finally {
    await db.query("ROLLBACK");
  }
  const replies = await polls;
  for (const reply of replies) if (reply.status === "rejected") throw reply.reason;
  const [other, target] = replies.map((reply) => reply.value);
  assert.equal(other.pending, false);
  assert.ok(other.elapsed >= waitMs - 20, "unrelated inbox woke before its timeout");
  assert.equal(target.pending, true);
  console.log("PASS inbox queries: 2 initial, 0 after preference lists, 1 after targeted notification");
}

export async function verifyPush(args) {
  const { rpc, db } = args;
  const ctx = await signedExample(args, "reminder", "窗边计时");
  const { dream, digest } = ctx;
  const session = randomUUID();
  const device2 = randomUUID();
  let legal = agreement((await rpc("legalRead")).snapshot);
  const actor = async (subject, visit) => {
    await db.query("INSERT INTO traveler(subject,name) VALUES($1,$1) ON CONFLICT DO NOTHING", [
      subject,
    ]);
    // Use this login's actual acceptance sequence. Concurrent polls then need
    // no competing lookups on the fixture's single database connection.
    const confirm = () => rpc("me", { legal }, "traveler", 200, subject, undefined, visit, true);
    const { id: uid, legalSequence: initial } = await confirm();
    assert.ok(Number.isSafeInteger(initial) && initial > 0);
    let legalSequence = initial;
    const reconfirm = async () => {
      const refreshed = await confirm();
      assert.equal(refreshed.id, uid);
      assert.ok(Number.isSafeInteger(refreshed.legalSequence) && refreshed.legalSequence > legalSequence);
      legalSequence = refreshed.legalSequence;
    };
    const call = (command, data, status = 200) =>
      rpc(command, data, "traveler", status, subject, undefined, visit, false, legalSequence);
    if (subject === "push-a") {
      const approval={dream,digest,allow:["localCompute"],temporary:["localCompute"]};
      await call("allowProgram",{...approval,temporary:["read"]},409);
      await call("allowProgram",{...approval,temporary:["localCompute","localCompute"]},409);
      await call("allowProgram",approval);
      assert(!(await call("permissions",{dream})).includes("localCompute"));
      await call("check",ctx,403);
      await call("open",{...ctx,download:true},403);
      const once=await call("open",ctx);
      assert.equal(once.offline,undefined);
      assert.equal((await call("check",ctx)).state,"CURRENT");
      assert.ok((await call("capabilities",{dream})).available.includes("localCompute"));
      await call("open",ctx,403);
      const otherLogin=randomUUID();
      const other=(command,data,status)=>rpc(command,data,"traveler",status,subject,undefined,otherLogin,false,legalSequence);
      await other("check",{...ctx,pushSession:visit},403);
      assert.ok(!(await other("capabilities",{dream},200)).available.includes("localCompute"));
      await other("allowProgram",{...approval,review:["localCompute"]},200);
      await other("open",ctx,200);
      await other("endCloudLogin",{},200);
      await other("check",ctx,403);
      await other("close",{dream},200);
      await call("check",ctx);
      await call("close",{dream});
      assert.ok(!(await call("capabilities",{dream})).available.includes("localCompute"));
      await call("check",ctx,403);
      await call("open",ctx,403);
      await call("allowProgram",{...approval,review:["localCompute"]});
      await db.query("UPDATE program_run_grant SET pending_until=now()-interval '5 minutes' WHERE traveler_id=$1 AND dream_id=$2",[uid,dream]);
      await call("open",ctx,403);
      await call("allowProgram",{...approval,review:["localCompute"]});
      await call("open",ctx);
      for(const mode of ["disabled","open"]){
        const {revision}=await rpc("sdkPolicy",{dream},"admin");
        await rpc("setSdkPolicy",{dream,revision,cap:"localCompute",mode,rules:[]},"admin");
        await call("check",ctx,403);
      }
      await call("allowProgram",{...approval,review:["localCompute"]});
      await call("open",ctx);
      await call("revoke",{dream,cap:"localCompute"});
      await call("check",ctx,403);
      assert(!(await call("permissions",{dream})).includes("localCompute"));
      console.log("PASS run approval consumed by one open, not by download, isolated by login, close, expiry and revocation");
    }
    await call("allowProgram", { dream, digest, allow: ["localCompute"] });
    ctx.epoch = (await call("open", ctx)).epoch;
    const member = (
      await db.query("SELECT member FROM app_member WHERE dream=$1 AND account=$2", [dream, uid])
    ).rows[0].member;
    return {
      call,
      member,
      uid,
      reconfirm,
      api: notificationPreferences(call, ctx),
      inbox: pushDelivery(call),
    };
  };
  const a = await actor("push-a", session);
  const b = await actor("push-b", randomUUID());
  const b2 = await actor("push-b", device2);
  const confirmRouteChange = async () => {
    // The isolated fixture publishes revised terms for each new recipient.
    // Confirm the old login is stale before submitting the new agreement.
    const current = agreement((await rpc("legalRead")).snapshot);
    if (current.issue === legal.issue) return;
    const stale = await b.call("pushDevice", { op: "list" }, 401);
    assert.equal(stale.error, "LEGAL_LOGIN_REQUIRED");
    legal = current;
    for (const who of [a, b, b2]) await who.reconfirm();
    console.log("PASS push recipient change rejected stale login, three sessions reconfirmed");
  };
  const request = (kind, input = {}, status = 200) =>
    a.call(
      "notifications",
      { ...ctx, op: "send", kind, category: "timer", request: randomUUID(), ...input },
      status,
    );
  const remote = (requestId = randomUUID(), status = 200) =>
    request("remote", { member: b.member, request: requestId }, status);
  const allow = {
    kinds: ["instant", "scheduled", "remote"],
    muted: false,
    from: 0,
    to: 0,
    utcOffset: 0,
    perHour: 60,
    senders: [],
  };
  const peer = { ...allow, senders: [a.member] };
  const control = async (cap, mode) => {
    const { revision } = await rpc("sdkPolicy", {}, "admin");
    await rpc("setSdkPolicy", { revision, cap, mode, rules: [] }, "admin");
  };
  assert.equal(notifications.send("timer").name, "notifications.send");
  const items = async (who = b) => (await who.inbox.pull()).items;
  assert.equal((await a.api.list()).items.find((s)=>s.category.id==="timer").state.instant, "CONSENT_REQUIRED");
  await request("instant", {}, 403);
  const atOnce = Math.floor(Date.now() / 1000) + 10800;
  const onePlan = { ...ctx, category: "timer", kind: "scheduled", at: atOnce, request: randomUUID(), decision: "once" };
  const consent = (body, code = 200) => a.call("notifications", { ...body, op: "consent" }, code);
  await consent({ ...onePlan, repeat: "weekly" }, 400);
  await consent({ ...onePlan, kind: "remote", at: undefined, member: b.member }, 403);
  const { receipt } = await consent(onePlan);
  assert.ok(receipt);
  const sendOnce = (overrides = {}, code = 200) =>
    a.call("notifications", { ...onePlan, receipt, op: "send", ...overrides }, code);
  await sendOnce({ at: atOnce + 60 }, 403);
  await sendOnce({ request: randomUUID() }, 403);
  await sendOnce({ category: "bills" }, 403);
  await sendOnce({ decision: "login" }, 403);
  await b.call("notifications", { ...onePlan, receipt, op: "send" }, 403);
  assert.equal((await sendOnce()).basis, "once");
  await sendOnce({}, 403);
  await request("scheduled", { at: atOnce + 10 }, 403);
  assert.equal((await a.api.list()).items.find((s) => s.category.id === "timer").preference, undefined);
  const clickOnce = (code = 200) =>
    a.call("notifications", { ...ctx, op: "status", category: "timer", receipt }, code);
  await clickOnce(403);
  await db.query("UPDATE push_consent SET due=extract(epoch FROM now())::bigint-10 WHERE receipt=$1", [receipt]);
  assert.equal((await clickOnce()).scheduled, "AUTHORIZED");
  const deny = { ...onePlan, category: "bills", request: randomUUID(), decision: "deny" };
  await consent(deny);
  await consent({ ...deny, decision: "login" }, 403);
  const categoryStates = (await a.api.list()).items;
  assert.equal(categoryStates.find((s) => s.category.id === "bills").state.scheduled, "DENIED");
  assert.equal(categoryStates.find((s) => s.category.id === "timer").state.scheduled, "CONSENT_REQUIRED");
  await consent({ ...onePlan, decision: "always", request: randomUUID() });
  const scheduled = (await a.api.list()).items.find((s) => s.category.id === "timer");
  assert.equal(scheduled.state.scheduled, "AUTHORIZED");
  assert.equal(scheduled.state.remote, "CONSENT_REQUIRED");
  await request("scheduled", { at: atOnce + 100 });
  await a.api.save("timer", { ...scheduled.preference, denied: ["remote"] });
  assert.equal((await clickOnce()).scheduled, "AUTHORIZED");
  await a.api.save("timer", { ...scheduled.preference, denied: ["scheduled"], kinds: [] });
  await clickOnce(403);
  await request("scheduled", { at: atOnce + 200 }, 403);
  console.log("PASS single consent, immutable account, mode, category and due time, no replay or periodic use, independent revocation");
  assert.deepEqual(
    (await b.inbox.device()).channels.filter((c) => c.enabled).map((c) => c.channel),
    ["hotel"],
  );
  await b.call("pushDevice", { op: "bind", channel: "system", registration: "a".repeat(32) }, 403);
  if (!args.pushGateway) {
    await rpc("pushChannel", { channel: "system", enabled: true }, "admin", 409);
  }
  await rpc(
    "pushDevice",
    { op: "bind", channel: "hotel" },
    "admin",
    403,
    "alice",
    undefined,
    randomUUID(),
  );
  for (const target of [a, b, b2]) await target.inbox.local();
  await a.api.save("timer", allow);
  await request("instant", { source: "other" }, 403);
  await request("instant", { epoch: ctx.epoch - 1 }, 409);
  await request("instant", { category: "unknown" }, 403);
  await request("instant");
  await control("notifyScheduled", "disabled");
  await request("scheduled", {}, 403);
  await request("instant");
  const reduced = { ...allow, kinds: ["scheduled", "remote"], denied: ["instant"] };
  const saved = await a.api.save("timer", reduced);
  assert.deepEqual(saved.cleared, ["instant"]);
  assert.deepEqual(saved.preference.kinds, reduced.kinds);
  assert.equal(saved.state.instant, "DENIED");
  assert.notEqual(saved.state.scheduled, "AUTHORIZED");
  await request("instant", {}, 403);
  await request("scheduled", {}, 403);
  assert.equal((await a.api.save("timer", { ...reduced, muted: true })).preference.muted, true);
  await a.api.save("timer", { ...reduced, kinds: ["remote"] });
  // Saving the stale copy would now re-add the disabled mode.
  await a.call("notifications", { ...ctx, op: "save", category: "timer", preference: reduced }, 403);
  const current = (await a.api.list()).items.find((item) => item.category.id === "timer");
  assert.deepEqual(current.preference.kinds, ["remote"]);
  assert.equal(current.state.instant, "DENIED");
  await control("notifyScheduled", "open");
  await a.api.save("timer", allow);
  console.log("PASS disabled mode remains suspended without blocking other refusals or allowing stale restoration");
  await request("scheduled", {}, 400);
  const at = Math.floor(Date.now() / 1000) + 7200;
  const dueMinute = Math.floor(at / 60) % 1440;
  await a.api.save("timer", { ...allow, from: dueMinute, to: (dueMinute + 5) % 1440 });
  await request("scheduled", { at }, 403);
  await a.api.save("timer", allow);
  assert.equal((await request("scheduled", { at })).authorized, true);
  await db.query(
    "UPDATE push_meter SET stamp=now()-interval '2 hours' WHERE sender=$1 AND dream=$2",
    [a.uid, dream],
  );
  await a.api.save("timer", { ...allow, perHour: 1 });
  await request("scheduled", { at: at + 3599 }, 429);
  await a.api.save("timer", allow);
  await b.api.save("timer", allow);
  await remote();
  assert.equal((await items()).length, 0);
  await b.api.save("timer", peer);
  await b.inbox.forget();
  const id = randomUUID();
  await remote(id);
  await remote(id, 409);
  await b.call("pushInbox", { op: "pull" }, 403);
  await b.inbox.local();
  assert.equal((await b.call("pushInbox", { op: "wake" })).pending, true);
  assert.deepEqual(await items(a), []);
  const pending = await items();
  assert.equal(pending.length, 1);
  assert.deepEqual(Object.keys(pending[0]).sort(), ["category", "digest", "dream", "epoch", "id"]);
  assert.deepEqual(await items(), []);
  const event = pending[0].id;
  assert.deepEqual(await b.inbox.click(event), pending[0]);
  await a.call("pushInbox", { op: "click", id: event }, 403);
  await b2.call("pushInbox", { op: "click", id: event }, 403);
  await b.inbox.read(event);
  assert.deepEqual(await items(b2), []);
  await verifyWakeScope(db, a, b, remote);
  const dropped = (await items())[0].id;
  await control("notifyRemote", "disabled");
  await b.call("pushInbox", { op: "click", id: dropped }, 403);
  await remote(undefined, 403);
  assert.deepEqual(await items(b2), []);
  await control("notifyRemote", "open");
  await b.api.save("timer", { ...peer, muted: true });
  await remote();
  assert.deepEqual(await items(), []);
  const minute = Math.floor(Date.now() / 60000) % 1440;
  await b.api.save("timer", { ...peer, from: (minute + 1438) % 1440, to: (minute + 2) % 1440 });
  await remote();
  assert.deepEqual(await items(), []);
  await b.api.save("timer", { ...peer, perHour: 1 });
  await remote();
  await remote();
  assert.equal((await items()).length, 1);
  // A peer reminder and the recipient's own reminder share one preference.
  // All three sends have valid sender budgets. Count actual inbox arrivals.
  const limited = await b.api.save("timer", { ...peer, perHour: 2 });
  assert.equal(limited.preference.perHour, 2);
  const peerRequest = randomUUID();
  const ownRequest = randomUUID();
  assert.equal((await remote(peerRequest)).accepted, true);
  const own = await b.call("notifications", {
    ...ctx, op: "send", kind: "remote", category: "timer", member: b.member, request: ownRequest,
  });
  assert.equal(own.accepted, true);
  assert.equal((await remote()).accepted, true);
  const received = await items();
  assert.equal(received.length, 2);
  const senders = (await db.query(
    "SELECT request,sender FROM push_notice WHERE dream=$1 AND actor=$2 AND id=ANY($3::uuid[])",
    [dream, b.uid, received.map((item) => item.id)],
  )).rows;
  assert.deepEqual(new Map(senders.map(({ request, sender }) => [request, sender])),
    new Map([[peerRequest, a.uid], [ownRequest, b.uid]]));
  assert.deepEqual(await items(), []);
  console.log("PASS recipient frequency", {
    requests: 3, senders: new Set(senders.map((row) => row.sender)).size,
    perHour: limited.preference.perHour, delivered: received.length,
  });
  await b.api.save("timer", peer);
  await remote();
  await db.query("UPDATE push_notice SET expires=now()-interval '1 hour' WHERE dream=$1", [dream]);
  assert.deepEqual(await items(), []);
  await remote();
  await db.query("UPDATE push_notice SET epoch=epoch-1 WHERE dream=$1", [dream]);
  assert.deepEqual(await items(), []);
  await remote();
  if (args.pushGateway) {
    await b.api.save("timer", peer);
    await args.pushGateway.verify({ b, rpc, remote, db, dream, confirmRouteChange });
  }
  await b.call("revoke", { dream, cap: "open" });
  assert.deepEqual(await items(), []);
  await rpc("pushChannel", { channel: "hotel", enabled: false }, "admin");
  await b.call("pushInbox", { op: "pull" }, 403);
  await rpc("pushChannel", { channel: "hotel", enabled: true }, "admin");
  assert.equal((await b.inbox.device()).selected, null);
  console.log(
    "Push policy: signed category, 2 members, 3 sessions, no 3rd-party fallback, separate channel policy, replay, reconnect, quiet hours, quota, revocation, account isolation, epoch and expiry OK",
  );
}

// Actual OIDC-authenticated client and long-lived POST stream. No arbitrary
// credentials from the caller are forwarded to the platform.
export async function verifyPushStream({ db, alice, session, send }) {
  const {
    rows: [ctx],
  } = await db.query(
    "SELECT d.id AS dream,d.current_digest AS digest,e.version FROM dream d JOIN edition e ON e.dream_id=d.id AND e.digest=d.current_digest WHERE d.slug='reminder'",
  );
  Object.assign(ctx, {
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
    hostSdkVersion: "0.5.1",
    source: "main",
  });
  const request = (command, data = {}) => send("rpc", session, alice.context, { command, data });
  const call = async (command, data) => {
    const r = await request(command, data);
    const text = await r.text();
    let reply = {};
    if (text) {
      try {
        reply = JSON.parse(text);
      } catch {
        reply = { error: r.ok ? "INVALID_RESPONSE" : r.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
      }
    } else if (!r.ok) {
      reply = { error: r.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
    }
    assert.equal(r.status, 200, `${command} ${reply.error ?? ""}`);
    return reply;
  };
  await call("allowProgram", { dream: ctx.dream, digest: ctx.digest, allow: ["localCompute"] });
  const opened = await call("open", ctx);
  ctx.epoch = opened.epoch;
  const dispatch = await attachBusiness(call, ctx, opened);
  const {
    rows: [{ member }],
  } = await db.query("SELECT member FROM app_member WHERE account=$1 AND dream=$2", [
    alice.id,
    ctx.dream,
  ]);
  await notificationPreferences(call, ctx).save("timer", {
    kinds: ["remote"],
    muted: false,
    from: 0,
    to: 0,
    utcOffset: 0,
    perHour: 2,
    senders: [],
  });
  assert.equal((await request("pushListen")).status, 403);
  const inbox = pushDelivery(call);
  await inbox.local();
  assert.equal((await send("rpc", session, randomUUID(), { command: "pushListen" })).status, 409);
  const sse = await request("pushListen");
  assert.equal(sse.status, 200);
  assert.match(sse.headers.get("content-type"), /^text\/event-stream/);
  const reader = sse.body.pipeThrough(new TextDecoderStream()).getReader();
  const timeout = AbortSignal.timeout(18000);
  timeout.onabort = () => {
    void reader.cancel();
  };
  try {
    let pending = "";
    async function event() {
      while (!pending.includes("\n\n")) {
        const next = await reader.read();
        assert(!next.done, "notification stream ended early");
        pending += next.value.replaceAll("\r", "");
      }
      const index = pending.indexOf("\n\n");
      const value = pending.slice(0, index);
      pending = pending.slice(index + 2);
      return value;
    }
    assert.match(await event(), /^: ?live$/);
    const {ticket,present} = await dispatch("timer.remote", {member});
    const receipt = await call("notifications", {
      ...ctx, dreamCall:ticket,
      category: "timer",
      kind: "remote",
      member,
      op: "send",
      request: randomUUID(),
    });
    await present(receipt);
    assert.match(await event(), /^event: ?wake\ndata: ?1$/);
    const { items } = await inbox.pull();
    assert.equal(items.length, 1);
    await inbox.read(items[0].id);
    await inbox.forget();
    assert.equal((await reader.read()).done, true);
    assert(!timeout.aborted, "stream did not disconnect after revoke");
    console.log(
      "OIDC traveler SSE: session isolation, heartbeat, bodyless wake, authorized read, revoke disconnect OK",
    );
  } finally {
    timeout.onabort = null;
    await reader.cancel();
  }
}

// Dedicated test origins and one-use credentials. No connection to real
// vendor infrastructure, even when the local external adapter check is enabled.
export function testGateway() {
  const system = randomBytes(36).toString("hex");
  const hosted = randomBytes(36).toString("hex");
  const receipts = [];
  let unavailable = false;
  return {
    config: ({ testOrigin, certificate }) => ({
      PUSH_ADAPTER_CA: certificate,
      PUSH_SYSTEM_URL: `${testOrigin}/wake/system`,
      PUSH_HOSTED_URL: `${testOrigin}/wake/hosted`,
      PUSH_SYSTEM_KEY: system,
      PUSH_HOSTED_KEY: hosted,
    }),
    async handle(req, res) {
      const data = [];
      for await (const chunk of req) data.push(chunk);
      receipts.push({
        path: req.url,
        method: req.method,
        body: JSON.parse(Buffer.concat(data)),
        headers: req.headers,
      });
      res.writeHead(unavailable ? 503 : 200);
      res.end();
    },
    async verify({ b, rpc, remote, db, dream, confirmRouteChange }) {
      const snapshot = async (request) =>
        (
          await db.query(
            "SELECT b.xmin::text AS binding, r.xmin::text AS receipt, r.attempts, r.delivered, " +
              "r.retry IS NULL AS completed, r.retry > clock_timestamp() AS waiting " +
              "FROM push_binding b JOIN push_notice n ON n.actor=b.actor " +
              "JOIN push_receipt r ON r.visit=b.visit AND r.notice=n.id " +
              "WHERE b.actor=$1 AND n.dream=$2 AND n.request=$3 AND b.channel<>'hotel'",
            [b.uid, dream, request],
          )
        ).rows[0];
      const expectStable = async (request, state) => {
        await delay(5400); // Keep the notification unread across another sweep.
        assert.equal(receipts.length, 0);
        assert.deepEqual(await snapshot(request), state);
      };
      const nextWake = async () => {
        for (let i = 0; i < 100 && !receipts.length; i++) await delay(250);
        assert.equal(receipts.length, 1);
        return receipts.pop();
      };
      for (const [channel, path, key] of [
        ["system", "/wake/system", system],
        ["selfHosted", "/wake/hosted", hosted],
      ]) {
        const registration = randomBytes(36).toString("base64url");
        const register = (code) =>
          b.call("pushDevice", { op: "bind", channel, registration }, code);
        await register(403);
        await rpc("pushChannel", { channel, enabled: true }, "admin");
        await confirmRouteChange();
        await register(200);
        const request = randomUUID();
        unavailable = channel === "selfHosted";
        await remote(request);
        if (unavailable) {
          assert.equal((await nextWake()).path, path);
          const waiting = await snapshot(request);
          assert.equal(waiting.attempts, 1);
          assert.equal(waiting.waiting, true);
          await expectStable(request, waiting);
          unavailable = false;
          // Advance only the disposable fixture's retry deadline, never the system clock.
          const due = await db.query(
            "UPDATE push_receipt r SET retry=clock_timestamp()-interval '1 second' " +
              "FROM push_notice n WHERE n.id=r.notice AND n.actor=$1 AND n.dream=$2 " +
              "AND n.request=$3 AND NOT r.delivered AND r.attempts=1 AND r.retry IS NOT NULL",
            [b.uid, dream, request],
          );
          assert.equal(due.rowCount, 1);
        }
        const got = await nextWake();
        assert.equal(got.method, "POST");
        assert.equal(got.path, path);
        assert.deepEqual(got.body, { registration, wake: true });
        assert(got.headers.authorization === `Bearer ${key}`);
        for (const name of [
          "cookie",
          "x-hotel-key",
          "x-daydream",
          "x-hotel-visit",
          "x-native-session",
          "origin",
        ])
          assert(!got.headers[name]);
        let state = await snapshot(request);
        for (let i = 0; i < 60 && !state?.completed; i++) {
          await delay(100);
          state = await snapshot(request);
        }
        assert.equal(state.completed, true);
        assert.equal(state.attempts, channel === "system" ? 1 : 2);
        assert.equal(state.delivered, false);
        await expectStable(request, state);
        await b.call("pushInbox", { op: "wake" }, 403);
        const { items } = await b.inbox.pull();
        assert.equal(items.length, 1);
        const delivered = await snapshot(request);
        assert.equal(delivered.delivered, true);
        assert.equal(delivered.completed, true);
        assert.deepEqual((await b.inbox.pull()).items, []);
        await expectStable(request, delivered);
        await b.inbox.read(items[0].id);
        await rpc("pushChannel", { channel, enabled: false }, "admin");
        assert.equal((await b.inbox.device()).selected, null);
      }
      await remote();
      await delay(5300);
      assert.equal(receipts.length, 0);
      await b.inbox.local();
      console.log(
        "HTTPS system and self-hosted gateways: default denial, channel choice, credential isolation, opaque wake, bounded retry, no unread rewrites, pull, read, admin shutdown, no fallback OK",
      );
    },
  };
}
