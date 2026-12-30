// Two isolated, loopback-only fixtures. Each permits exactly one channel URL.
// A channel transports an opaque rendezvous, never a command or a user secret.
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, request } from "node:http";

export async function accountRoutes(origin, nextPort, product) {
  const channel = new URL("/client/channel", origin);
  assert.equal(channel.hostname, "127.0.0.1");
  assert.equal(channel.protocol, "http:");
  const servers = [];
  const entries = new Map();
  const issues = [];
  async function start(pool) {
    const server = createServer(async (req, res) => {
      try {
        assert.equal(req.url, channel.href);
        assert.equal(req.method, "POST");
        assert.equal(req.headers["x-hotel-product"], product);
        assert.equal(req.headers["x-routing"], pool);
        assert.equal(req.headers.cookie, "ddh_route=" + pool);
        assert.equal(req.headers.origin, undefined);
        assert.equal(req.headers.authorization, undefined);
        assert(
          !Object.keys(req.headers).some((key) =>
            /^x-(daydream|identity|native|hotel-key|hotel-visit)/.test(key),
          ),
        );
        let text = "";
        for await (const chunk of req) text += chunk;
        const body = JSON.parse(text);
        assert.deepEqual(Object.keys(body), ["reference"]);
        assert.match(body.reference, /^[A-Za-z0-9_-]{43}$/);
        const row = entries.get(pool);
        row.count++;
        if (row.offline) {
          res.writeHead(503);
          res.end();
          return;
        }
        const downstream = request(
          channel,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
          },
          (reply) => {
            res.writeHead(reply.statusCode);
            reply.pipe(res);
          },
        );
        downstream.on("error", (e) => res.destroy(e));
        downstream.end(text);
      } catch (e) {
        issues.push(e);
        res.writeHead(400);
        res.end();
      }
    });
    servers.push(server);
    server.listen(await nextPort(), "127.0.0.1");
    await once(server, "listening");
    entries.set(pool, {
      count: 0,
      proxy: "http://127.0.0.1:" + server.address().port,
      offline: false,
    });
  }
  const close = () => {
    for (const server of servers) {
      server.closeAllConnections();
      server.close();
    }
  };
  try {
    await start("first");
    await start("second");
  } catch (e) {
    close();
    throw e;
  }
  const policy = {
    entry: origin,
    proxies: [...entries.values()].map((e) => e.proxy),
    headers: ["X-Routing", "X-Hotel-Product"],
    cookies: ["ddh_route"],
  };
  const probe = async (pool, jar, override = {}) => {
    const res = await fetch(origin + "/client/connection", {
      method: "POST",
      redirect: "manual",
      headers: { origin, "content-type": "application/json", "x-daydream": "4", cookie: jar },
      body: JSON.stringify({
        entry: policy.entry,
        proxy: entries.get(pool).proxy,
        headers: {
          "X-Hotel-Product": product,
          "X-Routing": pool,
          Cookie: "ddh_route=" + pool,
        },
        ...override,
      }),
    });
    if (issues.length) throw issues[0];
    return res;
  };
  return {
    policy: JSON.stringify(policy),
    close,
    async prepare(pool, jar = "") {
      const res = await probe(pool, jar);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.product, product);
      assert.match(body.route, /^[A-Za-z0-9_-]{43}$/);
      assert(!Object.hasOwn(body, "headers") && !Object.hasOwn(body, "proxy"));
      const route = res.headers.getSetCookie().find((c) => c.includes("-route="));
      assert.match(route, /HttpOnly/);
      return { route: body.route, cookie: [jar, route.split(";")[0]].filter(Boolean).join("; ") };
    },
    async rejectedSettings() {
      for (const change of [
        { entry: "https://other.example.test" },
        { proxy: "https://other.example.test" },
        { headers: { "X-Hotel-Product": "studio" } },
        { headers: { Cookie: "session=one" } },
        { headers: { "X-Forwarded-For": "127.0.0.1" } },
      ]) {
        const failed = await probe("first", "", change);
        assert.equal(failed.status, 403);
        assert.equal(failed.headers.get("set-cookie"), null);
      }
      for (const row of entries.values()) assert.equal(row.count, 0);
    },
    async ensure(pool, run) {
      const before = entries.get(pool).count;
      const other = entries.get(pool === "first" ? "second" : "first");
      const otherBefore = other.count;
      const result = await run();
      if (issues.length) throw issues[0];
      assert(entries.get(pool).count > before, "Expected a routed hotel request");
      assert.equal(other.count, otherBefore, "Unexpected traffic on the inactive account's route");
      return result;
    },
    async unavailable(pool, run) {
      const row = entries.get(pool);
      row.offline = true;
      try {
        const r = await run();
        assert.equal(r.ok, false);
        assert.equal(r.headers.get("set-cookie"), null);
      } finally {
        row.offline = false;
      }
    },
  };
}
