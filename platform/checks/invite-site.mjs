// HTTPS loopback edge, account-specific CONNECT proxies, real product service
// and identity gateway. No ingress target is read from a request or the environment.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { rm } from "node:fs/promises";
import { createServer as http, request } from "node:http";
import { createServer } from "node:https";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { testPort } from "../transfer/test-port.mjs";
import { syntheticPolicy } from "../verify-legal.mjs";
import { id, processesIn, testIssuer } from "./loopback-login.mjs";

export async function withCertificate(run) {
  const parent = realpathSync(tmpdir());
  const root = mkdtempSync(join(parent, "ddh-invite-"));
  try {
    const ca = join(root, "cert.pem");
    execFileSync(
      process.env.OPENSSL || "openssl",
      [
        "req",
        "-newkey",
        "rsa:2048",
        "-x509",
        "-nodes",
        "-days",
        "1",
        "-batch",
        "-subj",
        "/CN=127.0.0.1",
        "-addext",
        "subjectAltName=IP:127.0.0.1,IP:127.0.0.2",
        "-addext",
        "basicConstraints=critical,CA:FALSE",
        "-keyout",
        "key.pem",
        "-out",
        "cert.pem",
      ],
      { cwd: root, stdio: "ignore", windowsHide: true },
    );
    return await run({
      root,
      ca,
      tls: { key: readFileSync(join(root, "key.pem")), cert: readFileSync(ca) },
    });
  } finally {
    const path = realpathSync(root);
    assert(
      dirname(path) === parent &&
        path === root &&
        /^ddh-invite-[a-zA-Z0-9]{6}$/.test(basename(path)),
    );
    await rm(path, { recursive: true, maxRetries: 8, retryDelay: 300 });
  }
}

// Match completed channels to observations while the channel was open.
// An unused slot can only be a public /client/info cache hit.
function fits(slots, calls) {
  if (calls.length > slots.length) return false;
  const optional = slots.filter((s) => !s.pool);
  while (calls.length < slots.length) calls.push(optional);
  const assigned = new Map();
  function match(options, seen) {
    for (const candidate of options) {
      if (seen.has(candidate)) continue;
      seen.add(candidate);
      const previous = assigned.get(candidate);
      if (!previous || match(previous, seen)) {
        assigned.set(candidate, options);
        return true;
      }
    }
    return false;
  }
  return calls.every((choices) => match(choices, new Set()));
}

// Only a routed /ready observed on a channel wholly inside the corresponding
// foreground request proves a policy check. Concurrent /v2 requests may cross
// either boundary. They must match once, regardless of when they returned.
function matches(slots, calls, phases) {
  const phase = phases[0];
  if (!phase) {
    return fits(
      slots,
      calls.map((c) => (c.op === "/ready" ? c.choices.filter((s) => !s.pool) : c.choices)),
    );
  }
  for (const call of calls) {
    if (call.op !== "/ready") continue;
    for (const slot of call.choices) {
      if (slot.phase !== phase) continue;
      // Try alternatives when a public inventory refresh overlaps the check.
      if (
        matches(
          slots.filter((other) => other !== slot),
          calls
            .filter((other) => other !== call)
            .map((other) => ({
              op: other.op,
              choices: other.choices.filter((s) => s !== slot),
            })),
          phases.slice(1),
        )
      )
        return true;
    }
  }
  return false;
}

export function channelAudit({ policy = false } = {}) {
  const active = new Set();
  const foreground = new Map();
  const required = [];
  const slots = [];
  const calls = [];
  function finish() {
    if (active.size || foreground.size) return;
    assert(calls.length <= slots.length, "Too many upstream requests");
    const valid = policy
      ? matches(slots, calls, required)
      : fits(
          slots,
          calls.map((c) => c.choices),
        );
    assert(valid, "Upstream calls do not match active channels and policy phases");
    slots.length = calls.length = required.length = 0;
  }
  return {
    phase(action, events) {
      if (!action || !["connection", "login", "callback", "confirm"].includes(action.op)) return;
      const { pool, op } = action;
      assert(policy && pool && !foreground.has(pool), "Ambiguous foreground action");
      const first = events.length;
      foreground.set(pool, action);
      return () => {
        assert(foreground.get(pool) === action);
        foreground.delete(pool);
        // A channel closing after this response cannot have provided its policy.
        for (const slot of active) if (slot.phase === action) slot.phase = undefined;
        const accepted = events.slice(first).some((e) => e.pool === pool && e.confirmed);
        if (op === "connection" ? action.status === 200 : op !== "confirm" || accepted)
          required.push(action);
        finish();
      };
    },
    atArrival(pool) {
      return foreground.get(pool) ?? null;
    },
    begin(pool, at = foreground.get(pool)) {
      const phase = foreground.get(pool);
      const slot = { pool, phase: phase === at ? phase : undefined };
      slots.push(slot);
      active.add(slot);
      return () => {
        assert(active.delete(slot));
        finish();
      };
    },
    observe(op, pool) {
      const choices = [...active].filter((slot) =>
        slot.pool ? slot.pool === pool : op === "/ready",
      );
      assert(choices.length > 0, `No routed request for ${op}`);
      calls.push({ op, choices });
      // Do not attribute ambiguous public inventory to a particular user.
      return choices.every((s) => s.pool) ? pool : undefined;
    },
    settled() {
      assert(
        !active.size && !foreground.size && !slots.length,
        "Unfinished channel or policy phase",
      );
    },
  };
}

function checkProbes(pool, routes, events, expected, stage) {
  const routed = routes.filter((r) => r.pool === pool && r.status === 204);
  const privateCalls = events.filter(
    (e) => e.pool === pool && e.op.startsWith("/") && e.op !== "/ready",
  );
  assert.equal(
    routed.length - privateCalls.length,
    expected,
    `Incorrect number of account-bound policy checks during ${stage}`,
  );
}

export async function inviteSite({
  bins,
  dist,
  certificate,
  product,
  architecture,
  site,
  shared = false,
  scenario,
}) {
  const { root, ca, tls } = certificate;
  const { start, stop } = processesIn(root, bins);
  const servers = [];
  const streams = new Set();
  const errors = [];
  const labels = new Map();
  let receipt;
  const pending = new Set();
  const forwarding = new Set();
  const audit = channelAudit({ policy: true });
  const inspect = (op) => {
    const pool = op.startsWith("/auth/") ? undefined : audit.observe(op, activity.pool);
    events.push({ op, pool });
  };
  const events = [];
  const identitySteps = [];
  const edge = [];
  const routes = [];
  const users = new Map(["first", "second"].map((pool) => [pool, randomUUID()]));
  const accounts = new Map([...users].map(([pool, user]) => [`${pool}@example.test`, user]));
  const instance = randomUUID();
  const guest = randomUUID();
  if (scenario && product === "admin") accounts.set("visitor@example.test", guest);
  const prefix = shared || site === "hotel" ? `/${product}/` : "/daydream/hotel/";
  const keys = id();
  const group = product === "traveler" ? "dreams" : product;
  const activity = { pool: null, offline: false };
  const proxies = {};
  const tunnels = new Map();
  const channel = `${prefix}client/channel`;
  const legal = {
    ...syntheticPolicy,
    instance,
    scope: "hotel",
    date: "2000-01-01",
    revision: 1,
    name: "回环酒店",
    operator: "回环测试",
    contact: "fixture@example.test",
    terms: "仅供本地验收",
    privacy: "仅限合成输入",
    rights: "测试结束清理",
    optional: [],
  };
  const operations = scenario?.({ instance, users, product, architecture, legal });
  const watching = (socket) => {
    streams.add(socket);
    socket.once("close", () => streams.delete(socket));
    socket.on("error", () => socket.destroy());
    return socket;
  };
  async function listen(server, host = "127.0.0.1") {
    // This fixture reuses the provider while a fresh browser starts for each
    // flow. Avoid a short idle close racing the next anonymous session POST.
    server.keepAliveTimeout = 120_000;
    servers.push(server);
    server.on("connection", watching);
    server.listen(await testPort(), host);
    await once(server, "listening");
    return `${host}:${server.address().port}`;
  }
  async function close() {
    for (const server of servers) server.close();
    for (const stream of streams) stream.destroy();
    await stop();
  }
  const ensure = () => {
    if (errors.length) throw errors[0];
  };
  async function settled() {
    const until = Date.now() + 15000;
    while (pending.size || forwarding.size) {
      ensure();
      assert(Date.now() < until, "Requests did not finish before the next account scenario");
      await new Promise((done) => setTimeout(done, 20));
    }
    ensure();
    assert(
      routes.every((r) => r.status === 204 || r.status === 503),
      "Unfinished channel",
    );
    audit.settled();
    // Each connection probe, login, callback and accepted confirmation
    // checks the current policy through that account's own channel. Public
    // inventory refreshes must not stand in for these policy checks.
    for (const pool of users.keys()) {
      const probes = edge.filter(
        (e) =>
          e.pool === pool &&
          ((e.op === "connection" && e.status === 200) || e.op === "login" || e.op === "callback"),
      );
      const accepted = events.filter((e) => e.pool === pool && e.confirmed);
      checkProbes(pool, routes, events, probes.length + accepted.length, "the full account flow");
    }
  }
  const reject = (res, error) => {
    errors.push(error);
    if (!res.headersSent) res.writeHead(500);
    res.end();
  };
  // Keep all destinations fixed. Forward the original browser metadata and
  // cookies unmodified. Only the reverse proxy's public path prefix is removed.
  function forward(req, res, target, path, action) {
    assert.match(target, /^http:\/\/127\.0\.0\.1:\d+$/);
    const { headers, method } = req;
    const verifyPhase = target === endpoint ? audit.phase(action, events) : undefined;
    const chunks = [];
    if (action && ["rpc", "accounts", "login"].includes(action.op))
      req.on("data", (part) => chunks.push(part));
    const inventory =
      target === endpoint && method === "GET" && path.split("?")[0] === "/client/info"
        ? audit.begin()
        : undefined;
    const upstream = request(target + path, { headers, method }, (reply) => {
      try {
        inventory?.();
        if (action) action.status = reply.statusCode;
        verifyPhase?.();
        if (target === gateway && action) {
          // Diagnostic flags only. Do not log URLs, credentials or response bodies.
          reply.once("end", () => {
            action.complete = reply.complete;
          });
          reply.once("aborted", () => {
            action.aborted = true;
          });
          res.once("close", () => {
            action.written = res.writableFinished;
          });
          if (action.status === 502 && action.op === "authorize") {
            let detail = "";
            reply.on("data", (chunk) => {
              if (detail.length < 128) detail += chunk.toString("utf8", 0, 128);
            });
            reply.once("end", () => {
              if (detail.includes('"UPSTREAM_UNAVAILABLE"')) action.fault = "transport";
              if (detail.includes('"IDENTITY_SCREEN_UNAVAILABLE"')) action.fault = "screen";
            });
          }
        }
        if (path === "/private/finish") {
          assert.equal(reply.statusCode, 204);
          receipt = reply.headers["x-hotel-cloud-receipt"];
          // These scenarios cancel on the local confirmation screen, after
          // the callback. All completed callbacks must have an identity proof.
          assert(receipt, "Missing login proof");
        }
        if (chunks.length) {
          const body = JSON.parse(Buffer.concat(chunks));
          action.command = body.command || body.action || body.mode;
          if (action.op === "login") {
            assert(body.route && body.route === labels.get(action.pool));
            assert.equal(action.route, architecture === "browser");
          }
          if (action.route) assert(headers["x-daydream-route"] === labels.get(action.pool));
          if (action.op === "rpc") assert.equal(action.worker, architecture === "browser");
          if (action.op === "accounts" && action.command === "switch" && action.status === 200) {
            const parked = action.pool === "second" ? "first" : "second";
            assert.equal(body.target, users.get(parked));
            activity.pool = parked;
          }
        }
        if (action?.op === "connection" && action.status === 200) {
          const received = [];
          reply.on("data", (bytes) => received.push(bytes));
          reply.on("end", () => {
            try {
              const route = JSON.parse(Buffer.concat(received)).route;
              assert(/^[\w-]{43}$/.test(route));
              labels.set(action.pool, route);
            } catch (error) {
              errors.push(error);
            }
          });
        }
        res.writeHead(reply.statusCode, reply.headers);
        reply.pipe(res);
      } catch (error) {
        reply.resume();
        reject(res, error);
      }
    });
    // Confirmation tabs and sibling tabs can close while the product page,
    // runtime or an asset is still downloading. Cancel only abandoned static
    // traffic. Keep observing every client action, channel and identity request.
    forwarding.add(upstream);
    upstream.once("close", () => forwarding.delete(upstream));
    const abandoned = Error("Static download cancelled by browser");
    if (target === endpoint && method === "GET" && !action) {
      res.once("close", () => {
        if (res.writableFinished) return;
        upstream.destroy(abandoned);
      });
    }
    upstream.on("error", (error) => {
      if (error !== abandoned) reject(res, error);
    });
    upstream.setTimeout(15000, () => {
      const area = action?.op ?? (target === endpoint ? "site" : "gateway");
      const state = [area, method, req.complete, res.headersSent, res.destroyed].join("/");
      upstream.destroy(Error(`Loopback request timed out (${state})`));
    });
    req.pipe(upstream);
  }
  let origin;
  let auth;
  let endpoint;
  let gateway;
  function identity(req, res) {
    assert.equal(req.headers.host, new URL(auth).host);
    const path = req.url.split("?")[0];
    assert(path.startsWith("/_ddh/") || path.startsWith("/auth/v1/") || path === "/favicon.ico");
    assert(
      !/ddh-(traveler|admin|studio)-(?:session|pending|visit|route)=/.test(
        req.headers.cookie || "",
      ),
    );
    assert(!req.headers["x-route"] && !req.headers["x-hotel-product"]);
    if (path === "/favicon.ico") return res.writeHead(204).end();
    if (path.startsWith("/_ddh/start/") || path === "/auth/v1/oidc/authorize") {
      assert.equal(!!req.headers["sec-daydream-isolated"], shared);
    }
    // Match the synthetic issuer's opaque test challenge. This worker belongs
    // only to the fixture provider. The product backend Worker is never replaced.
    if (path === "/auth/v1/hotel/proof.js") {
      res.writeHead(200, { "content-type": "text/javascript", "cache-control": "no-store" });
      return res.end(
        "self.onmessage = ({data}) => { if (/^fixture-[\\w-]{43}$/.test(data)) self.postMessage(data); };",
      );
    }
    const log = { op: path.startsWith("/_ddh/") ? "start" : path.split("/").at(-1) };
    identitySteps.push(log);
    forward(req, res, gateway, req.url, log);
  }
  async function productEdge(req, res) {
    const path = req.url.split("?")[0];
    assert.equal(req.headers.host, new URL(origin).host);
    if (shared && !path.startsWith(prefix)) return identity(req, res);
    if (path === "/favicon.ico") return res.writeHead(204).end();
    assert(path.startsWith(prefix));
    const h = req.headers;
    const pool = tunnels.get(req.socket.remotePort);
    const upstream = req.url.slice(prefix.length - 1);
    if (path === channel) {
      assert(pool, "No direct fallback to an unproxied channel");
      assert.equal(req.method, "POST");
      assert.equal(h["x-hotel-product"], product);
      assert.equal(h["x-route"], pool);
      assert.equal(h.cookie, `ddh_route=${pool}`);
      assert(
        !Object.keys(h).some((key) =>
          /^origin$|^authorization$|^x-(?:daydream|identity|native|hotel-key|hotel-visit)/.test(
            key,
          ),
        ),
      );
      assert.equal(pool, activity.pool, "Traffic on the inactive account's route");
      const row = { pool };
      routes.push(row);
      if (activity.offline) {
        row.status = 503;
        return res.writeHead(503).end();
      }
      pending.add(row);
      const arrival = audit.atArrival(pool);
      let text = "";
      for await (const part of req) text += part;
      const body = JSON.parse(text);
      assert.deepEqual(Object.keys(body), ["reference"]);
      assert(/^[A-Za-z0-9_-]{43}$/.test(body.reference));
      const finish = audit.begin(pool, arrival);
      const reply = await fetch(`${endpoint}/client/channel`, {
        method: "POST",
        redirect: "error",
        headers: { "content-type": "application/json" },
        body: text,
      });
      pending.delete(row);
      assert.equal(reply.status, 204);
      finish();
      row.status = reply.status;
      return res.writeHead(reply.status).end();
    }
    assert(!pool && !h["x-route"] && !h["x-hotel-product"]);
    const isolated =
      shared && ["callback", "confirmation", "confirm"].includes(path.split("/").at(-1));
    assert.equal(!!h["sec-daydream-isolated"], isolated);
    if (!isolated) assert(!/ddh_route=|ddh-identity=|ddh-privacy-/.test(h.cookie || ""));
    else if (path.endsWith("/callback")) {
      assert(new RegExp(`^__Host-ddh-${product}-pending=[A-Za-z0-9_-]{43}$`).test(h.cookie || ""));
    }
    const local = path.slice(prefix.length);
    let action;
    if (local.startsWith("client/") || local.endsWith("browser-worker.js")) {
      action = {
        pool: activity.pool,
        op: local.split("/").at(-1),
        mode: h["sec-fetch-mode"],
        origin: h.origin,
        worker: !!h["x-daydream-worker"],
        route: !!h["x-daydream-route"],
        dest: h["sec-fetch-dest"],
        isolated: !!h["sec-daydream-isolated"],
        gesture: h["sec-fetch-user"],
      };
      edge.push(action);
    }
    forward(req, res, endpoint, upstream, action);
  }
  const secure = (fn) =>
    createServer(tls, (req, res) =>
      Promise.resolve()
        .then(() => fn(req, res))
        .catch((e) => reject(res, e)),
    );
  try {
    origin = `https://${await listen(secure(productEdge))}`;
    auth = shared ? origin : `https://${await listen(secure(identity), "127.0.0.2")}`;
    const cb = () => `${origin + prefix}client/callback`;
    const { provider, codes } = testIssuer({
      auth,
      accounts,
      legal,
      instance,
      products: [product],
      cb,
      observe: inspect,
      onError: reject,
      business(message, status) {
        const ordinary = product === "admin" && message.subject === guest;
        const pool = ordinary
          ? "first"
          : [...users].find(([, value]) => value === message.subject)?.[0];
        assert.equal(product, message.product);
        assert.equal(pool, activity.pool);
        assert(
          [...pending].some((r) => r.pool === pool),
          "Business call bypassed its assigned channel",
        );
        const op = message.command;
        assert.equal(message.fromClientProxy, true);
        if (message.interactive) {
          assert.equal(op, "me");
          assert(receipt && message.visitReceipt === receipt && message.visit);
          receipt = undefined;
        }
        if (message.confirmedLogin) {
          assert.equal(op, "me");
          assert(message.visitVerified && message.visit);
        }
        if (op === "catalog" || op === "projects")
          assert.equal(message.browserBackend, architecture === "browser");
        events.push({
          op,
          pool,
          interactive: message.interactive,
          confirmed: message.confirmedLogin,
        });
        if (ordinary) {
          assert(message.interactive && op === "me");
          status(403);
          return { error: "WRONG_ROLE" };
        }
        if (op === "endCloudLogin") return { closed: true };
        const result = operations?.reply(message, pool);
        if (result !== undefined) return result;
        const marker = `回环业务-${pool}`;
        if (op === "sdkPolicy")
          return {
            revision: 1,
            self: message.subject,
            modes: [],
            access: [],
            dreams: [],
            people: [],
          };
        if (op === "forgeState") return { enabled: false, gitSupported: false, community: false };
        if (op === "buildPolicy")
          return { allowRust: false, allowWasm: false, rustOnline: false, revision: 1 };
        if (op === "me")
          return {
            visitConfigured: true,
            visitActive: !!message.visit,
            loginChoices: { preset: "personal", cloudAllowed: [] },
            id: message.subject,
            instance,
            product,
            name: `测试旅者-${pool}`,
            admin: product === "admin",
            developer: product === "studio",
            revision: 1,
            favorites: [],
            version: "0.3.3",
            channel: "preview",
            legalSequence: 1,
            platform: "web",
            loginMode: "internal",
          };
        if (op === "catalog" || op === "projects")
          return [
            {
              id: message.subject,
              title: marker,
              name: marker,
              slug: `sample-${pool}`,
              source: `${origin}/project-${pool}`,
              current_digest: null,
              category: "test",
              description: marker,
              summary: marker,
              version: "1.0.0",
              platforms: ["web"],
              digest: "a".repeat(64),
              published: "2000-01-01",
              rating: null,
              uses: 0,
              online: 0,
              manifest: { platforms: ["web"] },
              protocols: [5],
              owner: message.subject,
              supported: true,
              recommended: true,
              revision: 1,
              tags: [],
              ...(operations && product === "traveler" ? operations.listing : {}),
            },
          ];
        return [];
      },
    });
    const base = `http://${await listen(provider)}`;
    for (const pool of users.keys()) {
      const proxy = secure((req, res) => reject(res, Error("Only CONNECT is allowed")));
      proxy.on("connect", (req, socket, first) => {
        if (req.url !== new URL(origin).host || req.headers["proxy-authorization"]) {
          errors.push(Error("Unexpected CONNECT destination"));
          return socket.destroy();
        }
        const upstream = watching(connect({ host: "127.0.0.1", port: +new URL(origin).port }));
        upstream.once("connect", () => {
          const port = upstream.localPort;
          tunnels.set(port, pool);
          upstream.once("close", () => tunnels.delete(port));
          socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          if (first.length) upstream.write(first);
          upstream.pipe(socket).pipe(upstream);
        });
      });
      proxies[pool] = `https://${await listen(proxy)}`;
    }
    const extension = shared ? { WEB_ISOLATED_EXTENSION: "firefox-container" } : {};
    gateway = await start("identity", {
      ...extension,
      IDENTITY_ORIGIN: auth,
      IDENTITY_UPSTREAM: base,
      IDENTITY_UI: "hotel",
      HOTEL_VISIT_KEY: id(),
      PRIVACY_HOTEL_ENTRY: base,
      [`IDENTITY_KEY_${product.toUpperCase()}`]: keys,
      [`IDENTITY_WEB_CALLBACK_${product.toUpperCase()}`]: cb(),
    });
    const grant = `http://${await listen(
      http((req, res) => {
        try {
          if (req.url === "/private/status" && req.method === "GET")
            return forward(req, res, gateway, req.url);
          assert(["/private/grant", "/private/finish"].includes(req.url));
          assert.equal(req.method, "POST");
          inspect(req.url);
          forward(req, res, gateway, req.url);
        } catch (error) {
          reject(res, error);
        }
      }),
    )}`;
    endpoint = await start(product, {
      ...extension,
      ENABLE_WEB: "1",
      WEB_SITE: site,
      WEB_RUNTIME: architecture,
      WEB_ROOT: join(dist, product),
      PUBLIC_ORIGIN: origin,
      PUBLIC_PATH: prefix,
      HOTEL_ID: instance,
      HOTEL_ENTRY: base,
      WEB_CAPABILITIES:
        operations && product === "traveler" ? "dreams,localCompute,functions" : group,
      CLIENT_KEY: id(),
      OIDC_CLIENT: product,
      OIDC_ISSUER: `${auth}/auth/v1/`,
      OIDC_AUTHORIZE: `${auth}/auth/v1/oidc/authorize`,
      OIDC_TOKEN: `${base}/token`,
      OIDC_JWKS: `${base}/jwks`,
      IDENTITY_GATEWAY: grant,
      IDENTITY_KEY: keys,
      AUTH_METHODS: "internal",
      ...(site === "universal" && {
        WEB_HOTELS: JSON.stringify([
          {
            instance: randomUUID(),
            name: "另一家准入酒店",
            entry: "https://127.0.0.3",
            site: `https://127.0.0.3/${product}/`,
          },
        ]),
      }),
      WEB_CHANNEL_CA: ca,
      WEB_CHANNEL_PUBLIC: "1",
      WEB_CONNECTION_POLICY: JSON.stringify({
        entry: origin,
        proxies: Object.values(proxies),
        headers: ["X-Route", "X-Hotel-Product"],
        cookies: ["ddh_route"],
      }),
    });
    return {
      origin,
      auth,
      prefix,
      group,
      product,
      site,
      architecture,
      instance,
      users,
      proxies,
      routes,
      edge,
      events,
      identitySteps,
      operations,
      codes,
      labels,
      activity,
      ensure,
      settled,
      close,
    };
  } catch (error) {
    await close();
    throw error;
  }
}
export function verifyAccountFlow(s, reconnected = false, start = "first") {
  s.ensure();
  const other = start === "first" ? "second" : "first";
  const full = [start, other, start];
  const attempts = [start, start, other, ...(reconnected ? [start] : [])];
  // The first local confirmation is cancelled. No business read may be
  // attributed to that attempt. Both admitted accounts are then used in turn.
  for (const op of ["/private/grant", "/private/finish", "/token"]) {
    assert.deepEqual(
      s.events.filter((e) => e.op === op).map((e) => e.pool),
      attempts,
    );
  }
  assert.deepEqual(
    s.events.filter((e) => e.interactive).map((e) => e.pool),
    attempts,
  );
  assert.deepEqual(
    s.events.filter((e) => e.confirmed).map((e) => e.pool),
    reconnected ? full : [start, other],
  );
  for (const op of ["login", "callback", "confirmation", "confirm"]) {
    assert.deepEqual(
      s.edge.filter((e) => e.op === op).map((e) => e.pool),
      attempts,
    );
  }
  for (const event of s.edge.filter((e) => e.op === "confirm")) {
    assert.equal(event.origin, "null");
    assert.equal(event.mode, "navigate");
    assert.equal(event.gesture, "?1");
    assert.equal(event.status, 303);
  }
  // Cancellation retires the pending visit. Parking, reconfiguring and
  // signing out must also use the login's own route, including on return.
  assert.deepEqual(
    s.events.filter((e) => e.op === "endCloudLogin").map((e) => e.pool),
    [start, ...(s.product === "traveler" ? full : [start, other]), ...(reconnected ? [start] : [])],
  );
  const command = s.product === "studio" ? "projects" : "catalog";
  assert.deepEqual(
    s.events
      .filter((e) => e.op === command)
      .map((e) => e.pool)
      .filter((v, i, a) => !i || v !== a[i - 1]),
    full,
  );
  assert.equal(
    s.edge.some((e) => e.op === "browser-worker.js" && e.dest === "worker" && e.status === 200),
    s.architecture === "browser",
  );
  assert.equal(s.codes.size, 0);
  assert.equal(s.labels.size, 2);
  assert(s.labels.get("first") !== s.labels.get("second"));
}
