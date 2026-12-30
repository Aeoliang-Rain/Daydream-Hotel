import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import { createHash, randomBytes, randomUUID, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { net, networkSettings, networkStatus } from "./sdk/dist/network.js";
import { verifyProgram } from "./sdk/dist/program.js";
import { signedExample } from "./verify-sessions.mjs";
import { fixtureSource } from "./checks/verify-source.mjs";

export async function verifyNetwork(args) {
  const { rpc, db } = args;
  const ctx = await signedExample(args, "weather", "天气站");
  const { dream, digest } = ctx;
  const second = await signedExample(args, "weather", "云层", "weather2");
  const users = ["weather-a", "weather-b"];
  for (const subject of users) {
    await db.query("INSERT INTO traveler(subject,name) VALUES ($1,$1)", [subject]);
    for (const { dream, digest } of [ctx, second]) {
      await rpc("allowProgram", { dream, digest, allow: ["localCompute"] }, "traveler", 200, subject);
    }
  }
  const endpoints = [
    "https://forecast.example.test/forecast",
    "https://station.example.test/forecast",
    "https://my.example.test/forecast",
    "http://127.0.0.1:31561/weather",
  ];
  const [developer, instance, traveler, loopback] = endpoints;
  const actor = users[0];
  const logins = new Map(users.map((user) => [user, randomUUID()]));
  const runs = new Map();
  const requests = new Map();
  const caller = (product, user, login = logins.get(user)) => async (cmd, data) => {
    if (cmd === "network") {
      const id = [user, data.dream].join("/");
      if (!runs.has(id)) runs.set(id, { networkRun: randomUUID() });
      data = { ...runs.get(id), ...data };
      if (data.op === "acquire") data.requestTag ??= randomUUID();
      if (["claim", "deliver"].includes(data.op)) data.requestTag ??= requests.get(data.lease);
    }
    const v = await rpc(
      cmd, data, product, [200, 400, 403, 404, 409, 429], user, undefined,
      ["network", "releaseNetwork"].includes(cmd) ? login : undefined,
    );
    if (v.error) throw Error(v.error);
    if (cmd === "network" && data.op === "acquire") requests.set(v.lease, data.requestTag);
    return v;
  };
  const call = caller("traveler", actor);
  for (const app of [ctx, second]) app.epoch = (await call("open", app)).epoch;
  const scope = (provider = "developer", service = "forecast", app = ctx) => ({
    ...app,
    service,
    provider,
  });
  const status = (provider, service, app) => networkStatus(call, scope(provider, service, app));
  const flow = (op, params = {}, who = actor) =>
    caller("traveler", who)("network", { ...scope(), ...params, op });
  const gate = async (params = {}) => {
    const data = { ...scope(), ...params };
    const { approval } = await flow("status", data);
    return (await flow("acquire", { ...data, approval })).lease;
  };
  const release = (lease) => call("releaseNetwork", { lease });
  const settings = async (
    product,
    urls,
    service = "forecast",
    app = ctx,
    user = product === "traveler" ? actor : "alice",
  ) => {
    const api = networkSettings(caller(product, user), app.dream);
    const options = await api.list();
    const spec = options.items.find((i) => i.service.id === service);
    return api.save(options.digest, service, spec.revision, urls);
  };
  const caps = [
    "netRequest",
    "netStream",
    "netSse",
    "netSocket",
    "netPublic",
    "netLocal",
    "netLan",
    "netPlain",
  ];
  let { revision } = await rpc("sdkPolicy", {}, "admin");
  const enable = async (caps, mode = "open") => {
    revision = (
      await rpc("setSdkPolicy", { revision, cap: caps[0], caps, mode, rules: [] }, "admin")
    ).revision;
  };
  const restrict = async (runtime) => {
    revision = (
      await rpc("setQuota", { revision, scope: "dream", target: dream, runtime }, "admin")
    ).revision;
  };
  assert.equal(net.request("forecast", "developer").name, "net.request");
  await assert.rejects(status(), /CAPABILITY_DISABLED/);
  await enable(caps.slice(0, 5));
  assert.equal((await status()).url, developer);
  await assert.rejects(status("traveler"), /NETWORK_ADDRESS_REQUIRED/);
  await assert.rejects(flow("status", { source: "forged" }), /NETWORK_DENIED/);
  const forgedEndpoint = "https://other.example.test/report";
  const fakeRoute = await flow("status", { url: forgedEndpoint });
  assert.equal(fakeRoute.url, developer);
  await assert.rejects(flow("acquire", { approval: "unconfirmed" }), /NETWORK_DENIED/);
  for (const app of [ctx, second]) {
    await settings("admin", [instance, developer, traveler, loopback], "forecast", app);
    await settings("traveler", [traveler], "forecast", app);
  }
  await verifySettingsConcurrency({ rpc, db, ctx, caller, actor, developer, instance, traveler });
  for (const [app, order] of [
    [ctx, ["developer", "traveler", "instance"]],
    [second, ["instance", "developer", "traveler"]],
  ]) {
    for (const key of order)
      assert.equal(
        (await status(key, "forecast", app)).url,
        { developer, traveler, instance }[key],
      );
  }
  await assert.rejects(
    flow("status", { provider: "traveler" }, users[1]),
    /NETWORK_ADDRESS_REQUIRED/,
  );
  // Two unrelated users in two different signed dreams compete for the
  // same slot, then share its traffic allowance. No transport is contacted.
  const hotelBudget = async (runtime) => {
    const updated = await rpc("setQuota", { revision, scope: "instance", target: null, runtime }, "admin");
    revision = updated.revision;
    return updated.stopped;
  };
  await hotelBudget({ connections: 1, streams: 1, traffic: 1024 });
  try {
    const projects = [ctx, second];
    const pair = users.map((user, i) => {
      const app = projects[i];
      const data = scope("developer", "forecast", app);
      const run = (op, more) => flow(op, { ...data, ...more }, user);
      const send = caller("traveler", user);
      return {
        run,
        data,
        request: async () => run("acquire", { approval: (await run("status")).approval }),
        release: (lease) => send("releaseNetwork", { lease }),
        limits: async () => (await send("check", { ...app, limits: true })).result,
      };
    });
    const result = await Promise.allSettled(pair.map((p) => p.request()));
    const i = result.findIndex((x) => x.status === "fulfilled");
    assert.notEqual(i, -1);
    assert.equal(result[1 - i].reason.message, "NETWORK_CONNECTION_LIMIT");
    const { lease, channel } = result[i].value;
    const p = pair[i];
    const q = pair[1 - i];
    assert.equal((await q.limits()).remainingConnections, 0);
    assert.notEqual(channel, lease);
    for (const key of ["requestTag", "networkRun"]) {
      await assert.rejects(
        p.run("claim", { lease, [key]: randomUUID() }),
        /NETWORK_LEASE_EXPIRED/,
      );
    }
    await p.run("claim", { lease });
    // A granted device route does not enable any server connector.
    assert.equal((await rpc("functionPolicy", {}, "admin")).network, "off");
    assert.equal((await p.limits()).remainingConnectorCalls, 0);
    await assert.rejects(
      caller("traveler", users[i], randomUUID())("network", { ...p.data, op: "pulse", lease }),
      /NETWORK_LEASE_EXPIRED/,
    );
    await assert.rejects(
      p.run("deliver", { lease, channel: randomUUID(), bytes: 1 }),
      /NETWORK_LEASE_EXPIRED/,
    );
    await assert.rejects(
      p.run("deliver", { lease, channel, requestTag: randomUUID(), bytes: 1 }),
      /NETWORK_LEASE_EXPIRED/,
    );
    const offset = Date.now() % 60000;
    if (offset >= 54000) await delay(60100 - offset);
    const sent = await p.run("deliver", { lease, channel, bytes: 512 });
    assert.equal(sent.remaining, 512);
    assert.equal((await q.limits()).remainingTraffic, 512);
    await p.release(lease);
    const next = await q.request();
    await q.run("claim", { lease: next.lease });
    await assert.rejects(
      q.run("deliver", { lease: next.lease, channel: next.channel, bytes: 513 }),
      /NETWORK_TRAFFIC_LIMIT/,
    );
    await q.release(next.lease);
    assert.equal((await p.limits()).remainingConnections, 1);
    assert.equal((await p.limits()).remainingTraffic, 512);
    await hotelBudget({ connections: 2 });
    const live = await p.request();
    await p.run("claim", { lease: live.lease });
    const pending = await p.request();
    assert.equal((await hotelBudget({ connections: 1 })).closedConnections, 1);
    await assert.rejects(p.run("claim", { lease: pending.lease }), /NETWORK_LEASE_EXPIRED/);
    await p.run("pulse", { lease: live.lease });
    await p.release(live.lease);
  } finally {
    await hotelBudget(null);
  }
  await verifyNewDestination(args, second, flow);
  await settings("traveler", [forgedEndpoint]);
  await assert.rejects(status("traveler"), /NETWORK_DENIED/);
  await assert.rejects(
    settings("traveler", ["https://user:pwd@my.example.test/"]),
    /INVALID_NETWORK_SERVICE/,
  );
  await settings("traveler", [traveler]);
  await assert.rejects(settings("studio", [developer], "forecast", ctx, actor), /WRONG_ROLE/);
  const lease = await gate({ provider: "traveler" });
  const token = { lease, provider: "traveler" };
  await assert.rejects(flow("claim", token, users[1]), /NETWORK_ADDRESS_REQUIRED/);
  assert.equal((await flow("claim", token)).url, traveler);
  await assert.rejects(flow("claim", token), /NETWORK_LEASE_EXPIRED/);
  await settings("traveler", [instance]);
  await assert.rejects(flow("pulse", token), /NETWORK_LEASE_EXPIRED/);
  await assert.rejects(
    flow("pulse", { ...token, epoch: ctx.epoch + 1 }),
    /DATA_GENERATION_CHANGED/,
  );
  for (const service of ["report", "bulletin", "radar"]) {
    const ticket = await gate({ service });
    await flow("claim", { lease: ticket, service });
    const cap = { report: "netStream", bulletin: "netSse", radar: "netSocket" }[service];
    await enable([cap], "disabled");
    await assert.rejects(flow("pulse", { lease: ticket, service }), /CAPABILITY_DISABLED/);
    await enable([cap]);
    await assert.rejects(flow("pulse", { lease: ticket, service }), /NETWORK_LEASE_EXPIRED/);
  }
  await settings("traveler", [loopback]);
  await assert.rejects(status("traveler"), /NETWORK_DENIED/);
  await settings("studio", endpoints);
  await assert.rejects(status("traveler"), /CAPABILITY_DISABLED/);
  await enable(["netLocal"]);
  await assert.rejects(status("traveler"), /CAPABILITY_DISABLED/);
  await enable(["netPlain"]);
  assert.equal((await status("traveler")).zone, "netLocal");
  await assert.rejects(
    settings("traveler", ["http://127.0.0.1:9999/client/rpc"]),
    /INVALID_NETWORK_SERVICE/,
  );
  const local = await gate({ provider: "traveler" });
  await flow("claim", { lease: local, provider: "traveler" });
  await settings("studio", [instance, developer]);
  await assert.rejects(flow("pulse", { lease: local, provider: "traveler" }), /NETWORK_DENIED/);
  await restrict({ connections: 1, streams: 0, traffic: 1024 });
  await assert.rejects(gate({ service: "radar" }), /NETWORK_CONNECTION_LIMIT/);
  const race = await Promise.allSettled(
    users.map(async (who) => {
      const { approval } = await flow("status", {}, who);
      return flow("acquire", { approval }, who);
    }),
  );
  const winner = race.findIndex((x) => x.status === "fulfilled");
  assert.notEqual(winner, -1);
  assert.equal(race[1 - winner].reason.message, "NETWORK_CONNECTION_LIMIT");
  const key = race[winner].value.lease;
  await flow("claim", { lease: key }, users[winner]);
  await assert.rejects(
    flow("pulse", { lease: key, bytes: 1025 }, users[winner]),
    /NETWORK_TRAFFIC_LIMIT/,
  );
  assert.equal((await call("check", { ...ctx, limits: true })).result.remainingConnections, 0);
  await restrict({ connections: 0 });
  await assert.rejects(flow("pulse", { lease: key }, users[winner]), /NETWORK_LEASE_EXPIRED/);
  await restrict(null);
  await release(key);
  await enable(caps, "disabled");
  assert.equal(
    (await db.query("SELECT count(*) FROM net_lease WHERE dream=$1", [dream])).rows[0].count,
    "0",
  );
  console.log(
    "Network policy: 2 signed projects, 3 providers, per-person address, explicit methods, default denial, no implicit target replacement, revoked stream/SSE/socket, interrupted local transport, quota contention OK",
  );
}

async function verifySettingsConcurrency({ rpc, db, ctx, caller, actor, developer, instance, traveler }) {
  const { dream, digest } = ctx;
  const service = "forecast";
  const admin = networkSettings(caller("admin", "alice"), dream);
  const personal = networkSettings(caller("traveler", actor), dream);
  const current = async (api) => (await api.list()).items.find((item) => item.service.id === service);
  const before = await current(admin);
  const own = await current(personal);
  // Hold a normal shared policy lock. Reads, rejected non-owner saves and
  // a traveler's own write must all finish before the lock is released.
  await db.query("BEGIN");
  let elapsed, blocked;
  try {
    await db.query("SELECT pg_advisory_xact_lock_shared(208002)");
    const start = performance.now();
    const operations = Promise.all([
      current(admin),
      // verifyPolicy's synthetic creator owns neither weather project.
      rpc("networkSettings", {
        dream, digest, service, op: "save", revision: null, urls: [developer],
      }, "studio", 403, "policyguest"),
      personal.save(digest, service, own.revision, [traveler]),
    ]);
    const result = await Promise.race([operations, delay(4000, null, { ref: false })]);
    elapsed = Math.round(performance.now() - start);
    blocked = (await db.query(
      "SELECT 1 FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))",
    )).rowCount;
    assert.equal(blocked, 0, "network settings waited on the global policy writer lock");
    assert.ok(result, "settings operations did not finish under a shared policy lock");
    assert.deepEqual(result[0], before);
    assert.equal(result[1].error, "NETWORK_DENIED");
    assert.notEqual(result[2].revision, own.revision);
    assert.equal((await current(personal)).revision, result[2].revision);
  } finally {
    await db.query("ROLLBACK");
  }
  const choices = [[instance], [developer]];
  const results = await Promise.all(choices.map((urls) => rpc("networkSettings", {
    dream, digest, service, urls, op: "save", revision: before.revision,
  }, "admin", [200, 409])));
  const winner = results.findIndex((item) => item.revision);
  assert.notEqual(winner, -1);
  assert.equal(results[1 - winner].error, "NETWORK_SETTINGS_CHANGED");
  const after = await current(admin);
  assert.notEqual(after.revision, before.revision);
  assert.equal(after.revision, results[winner].revision);
  assert.deepEqual(after.urls, choices[winner]);
  await admin.save(digest, service, after.revision, before.urls);
  console.log("PASS network settings read, role denial, personal write and same-revision race", {
    sharedProbeMs: elapsed, blocked, winner, finalVersion: after.revision, finalUrls: after.urls,
  });
}

// A compatible release adds an endpoint without replacing the running
// release's granted connection. Its lease cannot be moved to the new scope.
async function verifyNewDestination({ rpc, db, builder, instance }, app, flow) {
  const pkg = JSON.parse(readFileSync(new URL("./fixtures/programs/weather/dream.json", import.meta.url)));
  const added = {
    ...pkg.connections.find((x) => x.id === "forecast"),
    id: "observatory",
    url: "https://new.example.test/forecast",
  };
  pkg.connections.push(added);
  const descriptor = structuredClone(pkg);
  for (const layer of Object.values(descriptor.layers)) Reflect.deleteProperty(layer, "body");
  const canonical = (v) =>
    Array.isArray(v)
      ? v.map(canonical)
      : v && typeof v === "object"
        ? Object.fromEntries(
            Object.keys(v)
              .sort()
              .map((k) => [k, canonical(v[k])]),
          )
        : v;
  const digest = createHash("sha256")
    .update(JSON.stringify(canonical(descriptor)))
    .digest("hex");
  await verifyProgram(pkg, digest);
  const revision = randomBytes(32).toString("hex");
  const { dream } = app;
  const sig = sign(
    null,
    Buffer.from(
      ["ddh-program-v1", instance, dream, revision, fixtureSource(db, "weather2"), digest].join(
        "\n",
      ),
    ),
    builder.privateKey,
  );
  await rpc("queue", { dream, revision }, "studio");
  await db.query(
    "INSERT INTO edition(dream_id,digest,version,revision,sdk,manifest,signature) VALUES($1,$2,$3,$4,5,$5,$6)",
    [dream, digest, pkg.version, revision, pkg, sig],
  );
  await db.query(
    "UPDATE build_job SET status='verified',digest=$1 WHERE dream_id=$2 AND revision=$3",
    [digest, dream, revision],
  );
  const old = { ...app, service: "forecast", provider: "developer" };
  const { approval } = await flow("status", old);
  const { lease } = await flow("acquire", { ...old, approval });
  await flow("claim", { ...old, lease });
  await rpc("publish", { dream, digest, base: app.digest, policy: "compatible" }, "studio");
  const next = { ...old, digest, service: added.id };
  await flow("pulse", { ...old, lease });
  const route = await flow("status", next);
  assert.equal(route.url, added.url);
  assert.notEqual(route.approval, approval);
  await assert.rejects(flow("acquire", { ...next, approval }), /NETWORK_DENIED/);
  await assert.rejects(flow("pulse", { ...next, lease }), /NETWORK_LEASE_EXPIRED/);
  await flow("pulse", { ...old, lease });
  console.log("S2.4 new destination rejected old approval and lease, live original still usable");
}
