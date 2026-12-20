import assert from "node:assert/strict";
import { net, networkSettings, networkStatus } from "./sdk/dist/network.js";
import { signedExample } from "./verify-sessions.mjs";

export async function verifyNetwork(args) {
  const { rpc, db } = args;
  const ctx = await signedExample(args, "weather", "天气站");
  const { dream, digest } = ctx;
  const second = await signedExample(args, "weather", "云层", "weather2");
  const users = ["weather-a", "weather-b"];
  for (const subject of users) {
    await db.query("INSERT INTO traveler(subject,name) VALUES ($1,$1)", [subject]);
    for (const { dream, digest } of [ctx, second]) {
      await rpc("allowProgram", { dream, digest, allow: [] }, "traveler", 200, subject);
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
  const caller = (product, user) => async (cmd, data) => {
    const v = await rpc(cmd, data, product, [200, 400, 403, 404, 409, 429], user);
    if (v.error) throw Error(v.error);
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
