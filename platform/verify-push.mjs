import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { notificationPreferences, notifications, pushDelivery } from "./sdk/dist/push.js";
import { signedExample } from "./verify-sessions.mjs";

export async function verifyPush(args) {
  const { rpc, db } = args;
  const ctx = await signedExample(args, "reminder", "窗边计时");
  const { dream, digest } = ctx;
  const session = randomUUID();
  const device2 = randomUUID();
  const actor = async (subject, visit) => {
    await db.query("INSERT INTO traveler(subject,name) VALUES($1,$1) ON CONFLICT DO NOTHING", [
      subject,
    ]);
    const call = (command, data, status = 200) =>
      rpc(command, data, "traveler", status, subject, undefined, visit);
    await call("allowProgram", { dream, digest, allow: ["localCompute"] });
    ctx.epoch = (await call("open", ctx)).epoch;
    const uid = (await call("me")).id;
    const member = (
      await db.query("SELECT member FROM app_member WHERE dream=$1 AND account=$2", [dream, uid])
    ).rows[0].member;
    return {
      call,
      member,
      uid,
      api: notificationPreferences(call, ctx),
      inbox: pushDelivery(call),
    };
  };
  const a = await actor("push-a", session);
  const b = await actor("push-b", randomUUID());
  const b2 = await actor("push-b", device2);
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
  assert.equal((await a.api.list()).items[0].state.instant, "CONSENT_REQUIRED");
  await request("instant", {}, 403);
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
  await control("notifyScheduled", "open");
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
  await remote();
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
    await args.pushGateway.verify({ b, rpc, remote });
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
    hostSdkVersion: "0.5.0",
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
  ctx.epoch = (await call("open", ctx)).epoch;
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
    await call("notifications", {
      ...ctx,
      category: "timer",
      kind: "remote",
      member,
      op: "send",
      request: randomUUID(),
    });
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
      res.writeHead(200);
      res.end();
    },
    async verify({ b, rpc, remote }) {
      for (const [channel, path, key] of [
        ["system", "/wake/system", system],
        ["selfHosted", "/wake/hosted", hosted],
      ]) {
        const registration = randomBytes(36).toString("base64url");
        const register = (code) =>
          b.call("pushDevice", { op: "bind", channel, registration }, code);
        await register(403);
        await rpc("pushChannel", { channel, enabled: true }, "admin");
        await register(200);
        await remote();
        for (let i = 0; i < 80 && !receipts.length; i++) await delay(250);
        assert.equal(receipts.length, 1);
        const got = receipts.pop();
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
        await b.call("pushInbox", { op: "wake" }, 403);
        const { items } = await b.inbox.pull();
        assert.equal(items.length, 1);
        await b.inbox.read(items[0].id);
        await rpc("pushChannel", { channel, enabled: false }, "admin");
        assert.equal((await b.inbox.device()).selected, null);
      }
      await remote();
      await delay(5300);
      assert.equal(receipts.length, 0);
      await b.inbox.local();
      console.log(
        "HTTPS system and self-hosted gateways: default denial, channel choice, credential isolation, opaque wake, pull, read, admin shutdown, no fallback OK",
      );
    },
  };
}
