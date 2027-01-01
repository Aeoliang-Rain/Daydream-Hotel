// Real product and identity binaries, synthetic OIDC provider and hotel.
// The HTTP fixture replaces only the public TLS terminator. It never contacts
// a configured hotel. Browser isolation itself is exercised separately.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { request } from "node:http";
import { join } from "node:path";
import { confirmWeb } from "./web-confirm.mjs";
import { browserSmoke } from "./browser-smoke.mjs";
import { callbackDestination } from "../identity/connections.js";

function throughEdge(gateway, publicUrl, headers, body) {
  const path = new URL(publicUrl);
  return new Promise((resolve, reject) => {
    const req = request(
      gateway + path.pathname + path.search,
      {
        method: body === undefined ? "GET" : "POST",
        headers: { host: path.host, ...headers },
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (part) => { text += part; });
        res.on("error", reject);
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text }));
      },
    );
    req.on("error", reject);
    req.setTimeout(12000, () => req.destroy(Error("Identity request timed out")));
    req.end(body);
  });
}
const pair = (entries, name) =>
  entries.find((entry) => entry.startsWith(name + "="))?.split(";")[0];

// Use the same ticket, private session and hotel POST as the shipped page.
// The synthetic issuer checks the submitted proof and every bound OIDC field.
export async function throughHotel({ gateway, startUrl, product, extra = {}, complete = true }) {
  const shared = !!extra["sec-daydream-isolated"];
  assert.match(startUrl.pathname, /^\/_ddh\/start\/[A-Za-z0-9_-]{43}$/);
  assert.equal(startUrl.search, "");
  if (shared) assert.equal((await throughEdge(gateway, startUrl, {})).status, 403);
  const launched = await throughEdge(gateway, startUrl, extra);
  assert.equal(launched.status, 303);
  assert.equal((await throughEdge(gateway, startUrl, extra)).status, 403);
  const cookie = pair(launched.headers["set-cookie"], "__Host-ddh-identity");
  assert(cookie);
  const request = new URL(launched.headers.location);
  assert.equal(request.origin, startUrl.origin);
  assert.equal(request.pathname, "/auth/v1/oidc/authorize");
  const q = request.searchParams;
  assert.equal(q.get("client_id"), product);
  assert.equal(q.get("code_challenge_method"), "S256");
  const page = await throughEdge(gateway, request, { ...extra, cookie });
  assert.equal(page.status, 200);
  assert.match(page.text, /\/auth\/v1\/hotel\/access\.js/);
  assert(!page.text.includes("private-issuer-document"));
  assert.equal(page.headers["cache-control"], "no-store");
  assert(!page.headers["set-cookie"]);
  if (!complete) {
    const target = new URL(q.get("redirect_uri"));
    target.searchParams.set("state", q.get("state"));
    return { q, target };
  }
  const headers = { ...extra, cookie, origin: request.origin, "x-hotel-identity": "1" };
  const configuration = await throughEdge(gateway, request.origin + "/auth/v1/hotel/registration", {
    ...extra, cookie, "x-hotel-identity": "1",
  });
  assert.equal(configuration.status, 200);
  assert.equal(JSON.parse(configuration.text).visit.client, product);
  const challenge = await throughEdge(gateway, request.origin + "/auth/v1/pow", headers, "");
  assert.equal(challenge.status, 200);
  const payload = JSON.stringify({
    email: "fixture@example.test", password: "synthetic-test-only", pow: challenge.text,
    preset: "personal", cloudAllowed: [],
  });
  const destination = request.origin + request.pathname;
  const submit = { ...headers, "content-type": "application/json" };
  if (shared) {
    const { ["sec-daydream-isolated"]: omitted, ...unbound } = submit;
    assert(omitted);
    assert.equal((await throughEdge(gateway, destination, unbound, payload)).status, 403);
  }
  const authorized = await throughEdge(gateway, destination, submit, payload);
  assert.equal(authorized.status, 202, authorized.text.slice(0, 120));
  assert.equal(authorized.headers.location, undefined);
  assert(authorized.headers["set-cookie"].some((x) => x.startsWith("__Host-ddh-privacy-")));
  assert(!authorized.headers["set-cookie"].some((x) => x.includes("private-issuer-session")));
  const out = JSON.parse(authorized.text);
  assert.equal(out.result, "return");
  assert.equal(out.isolatedProduct, shared ? product : undefined);
  const target = new URL(callbackDestination(request.href, out));
  assert.equal((await throughEdge(gateway, destination, submit, payload)).status, 403);
  return { q, target };
}

export async function admissionMatrix({
  products,
  base,
  auth,
  keys,
  start,
  root,
  id,
  instance,
  member,
  syntheticReceipt,
}) {
  for (const site of ["hotel", "universal"]) {
    const shared = site === "hotel";
    const extension = shared ? { WEB_ISOLATED_EXTENSION: "firefox-container" } : {};
    const identity = {
      ...extension,
      IDENTITY_ORIGIN: auth,
      IDENTITY_UPSTREAM: base,
      HOTEL_VISIT_KEY: id(),
      PRIVACY_HOTEL_ENTRY: base,
      IDENTITY_UI: "hotel",
    };
    const originFor = (p) => (shared ? auth : "https://" + p + ".example.test");
    const prefixFor = (p) => (shared ? "/" + p + "/" : "/daydream/hotel/");
    for (const p of products) {
      identity["IDENTITY_KEY_" + p.toUpperCase()] = keys[p];
      identity["IDENTITY_WEB_CALLBACK_" + p.toUpperCase()] =
        originFor(p) + prefixFor(p) + "client/callback";
    }
    if (shared) {
      await start("identity", { ...identity, WEB_ISOLATED_EXTENSION: "" }, false);
    }
    const gateway = await start("identity", identity);
    for (const product of products) {
      const origin = originFor(product);
      const prefix = prefixFor(product);
      const other = {
        instance: randomUUID(),
        name: "第二家酒店",
        entry: "https://hotel-two.example.test",
        site: "https://" + product + ".second.example.test/",
      };
      const config = {
        ...extension,
        ENABLE_WEB: "1",
        WEB_SITE: site,
        WEB_ROOT: join(root, product),
        PUBLIC_ORIGIN: origin,
        PUBLIC_PATH: prefix,
        HOTEL_ID: instance,
        HOTEL_ENTRY: base,
        WEB_CAPABILITIES: "dreams,studio,admin",
        CLIENT_KEY: id(),
        OIDC_CLIENT: product,
        OIDC_ISSUER: auth + "/auth/v1/",
        OIDC_AUTHORIZE: auth + "/auth/v1/oidc/authorize",
        OIDC_TOKEN: base + "/token",
        OIDC_JWKS: base + "/jwks",
        IDENTITY_GATEWAY: gateway,
        IDENTITY_KEY: keys[product],
        AUTH_METHODS: "internal",
        ...(!shared && { WEB_HOTELS: JSON.stringify([other]) }),
      };
      if (shared) {
        await start(product, { ...config, WEB_ISOLATED_EXTENSION: "" }, false);
        await start(product, { ...config, WEB_HOTELS: JSON.stringify([other]) }, false);
        await start(product, { ...config, WEB_CHANNEL_PUBLIC: "1", WEB_CHANNEL_LOOPBACK_PORT: "8443" }, false);
        await start(product, { ...config, WEB_CHANNEL_PUBLIC: "invalid" }, false);
      }
      for (const architecture of ["browser", "compatibility"]) {
        const endpoint = await start(product, { ...config, WEB_RUNTIME: architecture });
        const info = async (cookie = "") => {
          const r = await fetch(endpoint + "/client/info", { headers: { cookie } });
          assert.equal(r.status, 200);
          return r.json();
        };
        const before = await info();
        assert.equal(before.authenticated, false);
        assert.equal(before.architecture, architecture);
        assert.equal(before.site, site);
        assert.equal(before.hotels.length, shared ? 1 : 2);
        assert(before.hotels.some((r) => r.instance === instance && r.site === origin + prefix));
        assert.deepEqual(before.modes, ["internal"]);
        assert.deepEqual(before.webCapabilities, [product === "traveler" ? "dreams" : product]);
        const post = (path, body, headers = {}) =>
          fetch(endpoint + "/client/" + path, {
            method: "POST",
            redirect: "manual",
            headers: { origin, "content-type": "application/json", "x-daydream": "4", ...headers },
            body: JSON.stringify(body),
          });
        // Selecting another admitted hotel opens the registered independent
        // service. Current credentials may not be routed there.
        const conflict = await post("connection", { entry: other.entry, proxy: "", headers: {} });
        assert.equal(conflict.status, 403);
        assert.equal((await conflict.json()).error, "CONNECTION_ENTRY");
        const denied = await post("login?mode=external", { legal: syntheticReceipt });
        assert.equal(denied.status, 403);
        for (const marker of [
          { "sec-daydream-native": "1" },
          { "x-hotel-interaction": id() },
          { "x-loopback-port": "43210", "sec-daydream-native": "1", "sec-fetch-site": "same-origin" },
        ]) {
          const blocked = await post("login?mode=internal", { legal: syntheticReceipt }, marker);
          assert.equal(blocked.status, 403);
          assert.equal(blocked.headers.get("set-cookie"), null);
        }
        for (const decision of ["cancel", "allow"]) {
          const login = await post("login?mode=internal", { legal: syntheticReceipt });
          assert.equal(login.status, 200);
          const body = await login.json();
          assert.equal(body.loginRevision, before.loginRevision);
          assert(!Object.hasOwn(body, "nativeProof") && !Object.hasOwn(body, "nativeState"));
          const startUrl = new URL(body.authorize);
          assert.equal(startUrl.origin, auth);
          assert.match(startUrl.pathname, /^\/_ddh\/start\/[A-Za-z0-9_-]{43}$/);
          assert.equal(body.webIsolation, shared ? "firefox-container" : "separate-origin");
          const prefixName = "__Host-ddh-" + product + "-";
          const pending = pair(login.headers.getSetCookie(), prefixName + "pending");
          const isolated = pair(login.headers.getSetCookie(), prefixName + "isolation");
          assert(pending);
          assert.equal(!!isolated, shared);
          const extra = shared ? { "sec-daydream-isolated": isolated.split("=")[1] } : {};
          const { target } = await throughHotel({ gateway, startUrl, product, extra });
          assert.equal(target.origin + target.pathname, origin + prefix + "client/callback");
          const callback = (proof) =>
            fetch(endpoint + "/client/callback" + target.search, {
              redirect: "manual",
              headers: { cookie: pending, ...proof },
            });
          if (shared) assert.equal((await callback({})).status, 403);
          const cb = await callback(extra);
          assert.equal(cb.status, 303);
          assert.equal((await callback(extra)).status, 401);
          const challenge = pair(cb.headers.getSetCookie(), prefixName + "confirmation");
          assert.equal((await info(challenge)).authenticated, false);
          const session = await confirmWeb(endpoint, cb, { product, prefix, decision, extra });
          const after = await info(session);
          assert.equal(after.authenticated, decision === "allow");
          if (decision === "cancel") continue;
          if (architecture === "browser") {
            await browserSmoke({ endpoint, origin, product, session, instance, member, prefix });
          } else {
            const me = await post(
              "rpc",
              { command: "me", data: { loginAttempt: body.loginAttempt } },
              { cookie: session },
            );
            assert.equal(me.status, 200);
            const actor = await me.json();
            assert.equal(actor.id, member);
            assert.deepEqual(actor.webCapabilities, before.webCapabilities);
            const headers = { cookie: session, "x-daydream-context": actor.context };
            const cmd =
              product === "admin" ? "loginPolicy" : product === "studio" ? "projects" : "catalog";
            const read = await post("rpc", { command: cmd, data: {} }, headers);
            assert.equal(read.status, 200);
            assert.equal((await read.json()).operation, cmd);
            const unavailable = await post("rpc", { command: "beginDevice", data: {} }, headers);
            assert.equal(unavailable.status, 403);
            assert.equal((await unavailable.json()).error, "WEB_CAPABILITY_DISABLED");
          }
        }
        console.log(
          product,
          architecture,
          site,
          "isolated internal login, cancel, activation and read OK",
        );
      }
    }
  }
}
