// Run with the directory containing the identity binary. The synthetic
// private issuer and the TLS edge replacement listen only on loopback.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer, request } from "node:http";
import { join } from "node:path";

const origin = "https://login.example.test";
const issuer = origin + "/auth/v1";
const callback = "/auth/v1/providers/callback";
const path = "/auth/v1/hotel/";
const authorize = "/auth/v1/oidc/authorize";
const product = "https://stay.example.test/client/callback";
const operator = "https://admin.example.test/client/callback";
const id = () => randomBytes(32).toString("base64url");
const privateKey = id();
const adminKey = id();
const csrf = id();
const privateJar = "test-issuer=" + id();
const providerJar = "private-provider=" + id();
const person = "A".repeat(24);
const code = "X".repeat(48);
const upstreamCode = "unexposed-upstream-code";
const xsrf = "a".repeat(32);
const state = "s".repeat(32);
const proof = "unexposed-consent-snapshot";
const accountId = "public-idp";
const publicProvider = { id: accountId, name: "Example", hide_login: false, updated: 1 };
let linked;
let current;
let provider;
let approved;
let read = 0;
let revoke = 0;
let exchange = 0;
let factors = false;
let requireConsent = false;
let scopes = "openid";
let malformed = false;
let changed = false;
let admin = false;
const syntheticProofs = new Set();
const privateIssuer = createServer(async (req, res) => {
  const target = new URL(req.url, origin);
  const suffix = target.pathname.slice("/auth/v1".length);
  const json = (status, data, headers = {}) =>
    res.writeHead(status, { "content-type": "application/json", ...headers }).end(JSON.stringify(data));
  assert.equal(req.headers.host, new URL(origin).host);
  assert.equal(req.headers["x-identity-key"], undefined);
  assert.ok(req.headers["user-agent"]?.trim());
  assert.equal(req.headers["x-hotel-identity"], undefined);
  const login = () => {
    const next = new URL(current.redirect_uri);
    next.searchParams.set("state", current.state);
    next.searchParams.set("code", "downstream");
    return next.href;
  };
  if (suffix === "/oidc/session") {
    assert.equal(req.method, "POST");
    return json(201, { csrf_token: csrf }, { "set-cookie": privateJar + "; Path=/; HttpOnly; Secure" });
  }
  assert(req.headers.cookie?.includes(privateJar));
  if (req.method === "GET") {
    if (suffix === "/oidc/authorize") {
      current = Object.fromEntries(target.searchParams);
      return res.writeHead(200, { "content-type": "text/html" }).end("private-upstream-document");
    }
    if (suffix === "/providers/minimal")
      return json(200, [publicProvider, { ...publicProvider, id: "not-listed", hide_login: true }]);
    if (suffix === "/users/" + person + "/revoke/" + code) {
      assert.equal(target.searchParams.get("ip"), "192.0.2.10");
      revoke++;
      return res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end("private-upstream-error");
    }
    if (suffix === "/oidc/sessioninfo/xsrf")
      return json(200, { user_id: person, csrf_token: csrf });
    if (suffix === "/users/" + person) return json(200, {
      id: person, enabled: true, email: changed ? "other@example.test" : "test@example.test",
      roles: admin ? ["rauthy_admin"] : [], auth_provider_id: linked,
    });
    if (suffix === "/providers/" + accountId + "/delete_safe")
      return json(406, [{ id: "listed", email: "linked@example.test", token: "never-return" }]);
    if (suffix === "/health")
      return json(500, { db_healthy: false, cache_healthy: true, token: "never-return" });
    if (suffix === "/login_time") return json(200, { login_time: 100 });
    if (suffix === "/users/" + person + "/self/delete") return json(406, { error: "never-return" });
    if (suffix === "/timezones") {
      assert.equal(req.headers["accept-encoding"], "identity");
      return json(200, ["UTC"]);
    }
    assert.fail("unexpected upstream GET " + suffix);
  }
  assert.equal(req.method, "POST");
  assert.equal(req.headers["x-csrf-token"], csrf);
  if (suffix === "/pow") return res.writeHead(200).end("fresh-test-proof");
  let raw = "";
  for await (const item of req) raw += item;
  const data = JSON.parse(raw);
  const mfa = () => json(200, [{ code: "one-use", active_otps: [{ otp_kind: "email", otp_id: "mail" }] }]);
  if (suffix === "/oidc/authorize") {
    assert.equal(data.email, "test@example.test");
    return factors ? mfa() : res.writeHead(202, { location: login() }).end();
  }
  if (suffix === "/users/otp_start") {
    assert.deepEqual(data, { purpose: { Login: "one-use" }, otp_id: "mail" });
    return json(200, { code: "mfa-private", exp: Math.floor(Date.now() / 1000) + 90 });
  }
  if (suffix === "/users/otp_finish") {
    assert.deepEqual(data, { code: "mfa-private", otp_code: "123456" });
    return json(202, { loc: login() });
  }
  if (suffix === "/oidc/device/verify") {
    assert.equal(data.user_code, "Ac234Z");
    assert(!syntheticProofs.has(data.pow));
    syntheticProofs.add(data.pow);
    if (data.device_accepted === "pending") {
      read++;
      return json(200, { scopes });
    }
    approved = data.device_accepted;
    return res.writeHead(approved === "accept" ? 202 : 204).end();
  }
  if (suffix === "/providers/login" || suffix === "/providers/" + accountId + "/link") {
    assert.equal(data.provider_id, accountId);
    assert.equal(data.redirect_uri, current.redirect_uri);
    assert.equal(data.code_challenge, current.code_challenge);
    assert.equal(data.state, current.state);
    assert.equal(data.nonce, current.nonce);
    assert.equal(data.password, undefined);
    assert.notEqual(data.pkce_challenge, current.code_challenge);
    if (requireConsent && !data.consent) {
      const content = {
        source: "local", scopes: [{ name: "openid" }], default_scopes: ["openid"], content_hash: proof,
      };
      return json(400, { error: "ConsentRequired", message: JSON.stringify(content) });
    }
    if (requireConsent) assert.deepEqual(data.consent, { accepted_scopes: ["openid"], content_hash: proof });
    provider = { ...data, link: suffix.endsWith("/link") };
    const target = new URL("https://upstream.example.test/authorize");
    target.search = new URLSearchParams({
      client_id: "issuer-client", redirect_uri: malformed ? product : origin + callback,
      state, response_type: "code", code_challenge: data.pkce_challenge, code_challenge_method: "S256",
    });
    return res.writeHead(202, {
      location: target.href, "set-cookie": providerJar + "; Path=/; HttpOnly; Secure",
    }).end(xsrf);
  }
  if (suffix === "/providers/callback") {
    exchange++;
    assert(req.headers.cookie.includes(providerJar));
    assert.equal(data.xsrf_token, xsrf);
    assert.equal(data.code, upstreamCode);
    assert.equal(data.state, state);
    assert.equal(createHash("sha256").update(data.pkce_verifier).digest("base64url"), provider.pkce_challenge);
    if (provider.link) {
      linked = accountId;
      return res.writeHead(204).end();
    }
    return factors ? mfa() : res.writeHead(202, { location: login() }).end();
  }
  assert.fail("unknown upstream request " + suffix);
});
privateIssuer.listen(0, "127.0.0.1");
await once(privateIssuer, "listening");
const child = spawn(join(process.argv[2], process.platform === "win32" ? "identity.exe" : "identity"), [], {
  stdio: ["ignore", "pipe", "inherit"],
  windowsHide: true,
  env: {
    PATH: process.env.PATH, SystemRoot: process.env.SystemRoot,
    HOTEL_BIND: "127.0.0.1:0", IDENTITY_UI: "hotel", IDENTITY_ORIGIN: origin,
    IDENTITY_KEY_TRAVELER: privateKey, IDENTITY_WEB_CALLBACK_TRAVELER: product,
    IDENTITY_KEY_ADMIN: adminKey, IDENTITY_WEB_CALLBACK_ADMIN: operator,
    IDENTITY_UPSTREAM: "http://127.0.0.1:" + privateIssuer.address().port,
    HOTEL_VISIT_KEY: id(), PRIVACY_HOTEL_ENTRY: "http://127.0.0.1:" + privateIssuer.address().port,
  },
});
const timeout = setTimeout(() => {
  child.kill();
  throw Error("identity fixture timed out");
}, 30000);
try {
  const port = await new Promise((resolve, reject) => {
    child.on("error", reject);
    child.once("exit", () => reject(Error("identity exited")));
    child.stdout.on("data", (buf) => {
      const found = buf.toString().match(/listening on 127\.0\.0\.1:(\d+)/);
      if (found) resolve(found[1]);
    });
  });
  const call = (route, input, headers = {}) => new Promise((resolve, reject) => {
    const post = input !== undefined;
    const req = request({
      hostname: "127.0.0.1", port, path: route, method: post ? "POST" : "GET",
      headers: {
        host: new URL(origin).host, ...headers,
        ...(post && { origin, "content-type": "application/json" }),
      },
    }, async (res) => {
      let raw = "";
      for await (const chunk of res) raw += chunk;
      for (const blocked of [privateJar, providerJar, xsrf, csrf, proof, upstreamCode, "private-upstream", "never-return", "mfa-private"]) {
        assert(!raw.includes(blocked));
        assert(!JSON.stringify(res.headers).includes(blocked));
      }
      resolve({ status: res.statusCode, headers: res.headers, json: () => JSON.parse(raw) });
    });
    req.on("error", reject);
    req.end(post && input !== null ? JSON.stringify(input) : undefined);
  });

  async function enter(isAdmin = false) {
    const q = new URLSearchParams({
      state: id(), nonce: id(), code_challenge: id(), response_type: "code", scope: "openid",
      client_id: isAdmin ? "admin" : "traveler", code_challenge_method: "S256",
      redirect_uri: isAdmin ? operator : product,
    });
    const permit = { handle: id(), instance: randomUUID(), web: true, mode: "external", policyRevision: 1,
      authorize: origin + authorize + "?" + q };
    const internal = { "x-identity-key": isAdmin ? adminKey : privateKey };
    const first = await call("/private/grant", permit, internal);
    assert.equal(first.status, 200);
    const start = await call("/_ddh/start/" + first.json().ticket);
    assert.equal(start.status, 303);
    const cookie = start.headers["set-cookie"][0].split(";")[0];
    const headers = { cookie, "x-hotel-identity": "1" };
    const get = (route) => call(route, undefined, headers);
    const post = (route, data) => call(route, data, headers);
    const page = await get(authorize + "?" + q);
    assert.equal(page.status, 200);
    const ui = (route, data) => call(path + route, data, headers);
    const fed = (body) => ui("federation", body);
    const account = (action, detail = {}) => ui("account", { action, ...detail });
    const close = () => call("/private/finish", { handle: permit.handle }, internal);
    return { get, post, ui, fed, account, close, permit };
  }

  const entry = { action: "begin", provider: accountId, pow: "proof" };
  const credentials = { email: "test@example.test", password: "fixture", pow: "proof", manage: true };
  const reply = callback + "?state=" + state + "&code=" + upstreamCode;

  async function receive(page, intent) {
    const before = exchange;
    assert.equal((await page.get(reply + "&state=again")).status, 403);
    assert.equal((await page.get(reply.replace(state, "x".repeat(32)))).status, 403);
    const redirected = await page.get(reply);
    assert.equal(redirected.status, 303);
    assert.equal(redirected.headers.location, page.permit.authorize);
    assert.equal((await page.get(reply)).status, 403);
    const preview = (await page.ui("registration")).json();
    assert.equal(preview.id, intent.id);
    assert.equal(preview.ready, true);
    assert.deepEqual(preview.visit, { hotel: page.permit.instance, client: "traveler", tool: null });
    assert.equal(exchange, before);
    return preview;
  }
  async function verify(page, response) {
    assert.equal(response.json().result, "choices");
    const otp = await page.ui("factor", { action: "start", id: response.json().options[0].id });
    assert.equal(otp.json().result, "email");
    return page.ui("factor", { action: "finish", id: otp.json().id, otp: "123456" });
  }

  const mail = await enter();
  const link = issuer + "/users/" + person + "/revoke/" + code + "?ip=192.0.2.10";
  assert.equal((await mail.get(new URL(link).pathname)).status, 403);
  assert.equal((await mail.ui("confirm", { link: link + "&ip=192.0.2.11" })).status, 403);
  for (const confirm of [false, true]) {
    const review = (await mail.ui("confirm", { link })).json();
    assert.equal(review.result, "reviewMail");
    assert.equal(review.address, "192.0.2.10");
    assert(!JSON.stringify(review).includes(code));
    assert.equal(revoke, 0);
    const data = { id: review.id, confirm };
    const result = await mail.ui("revoke-mail", data);
    assert.equal(result.json().result, confirm ? "revocationSubmitted" : "cancelled");
    assert.equal((await mail.ui("revoke-mail", data)).status, 403);
  }
  assert.equal(revoke, 1);
  await mail.close();

  const account = await enter();
  assert.equal((await account.account("reviewDevice", { code: "AX3", proof: id() })).status, 403);
  assert.equal((await account.post(authorize, credentials)).json().result, "account");
  assert.equal((await account.post("/auth/v1/pow", null)).status, 200);
  const reviewDevice = () => account.account("reviewDevice", { code: "Ac234Z", proof: id() });
  const decide = (ticket, accept) => account.account("decideDevice", {
    id: ticket, accept, check: id(), proof: id(),
  });
  const review = (await reviewDevice()).json();
  assert.equal(review.scopes, scopes);
  assert.equal(read, 1);
  assert.equal(approved, undefined);
  scopes = "openid email";
  assert.equal((await decide(review.id, true)).status, 409);
  assert.equal((await decide(review.id, true)).status, 409);
  assert.equal(approved, undefined);
  for (const accept of [true, false]) {
    const grant = (await reviewDevice()).json();
    const result = await decide(grant.id, accept);
    assert.deepEqual(result.json(), { result: "deviceDecision", accepted: accept });
    assert.equal(approved, accept ? "accept" : "decline");
    assert.equal((await decide(grant.id, accept)).status, 409);
  }
  const tool = (page, key, target = {}) => page.account("tool", { form: { key, data: {}, target } });
  assert.deepEqual((await tool(account, "self.timezones")).json().data, ["UTC"]);
  assert.deepEqual((await tool(account, "self.deleteCheck")).json().data, { available: false });
  assert.equal((await tool(account, "system.loginTime")).status, 403);
  assert.equal((await account.fed({ ...entry, manage: true })).status, 403);
  const stale = (await account.fed(entry)).json();
  const before = await receive(account, stale);
  assert.equal(before.link, "test@example.test");
  changed = true;
  assert.equal((await account.fed({ action: "finish", id: stale.id })).status, 403);
  assert.equal(exchange, 0);
  changed = false;
  const linkIntent = (await account.fed(entry)).json();
  await receive(account, linkIntent);
  const bound = await account.fed({ action: "finish", id: linkIntent.id });
  assert.deepEqual(bound.json(), { result: "linked" });
  assert.equal(linked, accountId);
  assert.equal((await account.fed(entry)).status, 403);
  assert.equal((await account.close()).headers["x-hotel-cloud-receipt"], undefined);

  const page = await enter();
  for (const blocked of ["/auth/v1/providers/login", "/auth/v1/providers/minimal", callback, "/auth/v1/device"])
    assert.equal((await page.get(blocked)).status, 403);
  assert.equal((await page.post(callback, { code: "ignored" })).status, 403);
  const list = await page.fed();
  assert.deepEqual(list.json().choices, [{ id: accountId, name: "Example", handle: false }]);
  assert.equal((await page.fed({ ...entry, provider: "not-listed" })).status, 403);
  malformed = true;
  assert.equal((await page.fed(entry)).status, 403);
  malformed = false;
  const cancelled = (await page.fed(entry)).json();
  assert.equal((await page.fed({ action: "cancel", id: cancelled.id })).json().result, "cancelled");
  assert.equal((await page.get(reply)).status, 403);
  requireConsent = true;
  const proposal = (await page.fed(entry)).json();
  assert.equal(proposal.result, "consent");
  const started = (await page.fed({
    ...entry, consent: proposal.id, preset: "custom", cloudAllowed: ["payment"],
  })).json();
  assert.equal(started.result, "depart");
  assert.equal(new URL(started.target).origin, "https://upstream.example.test");
  assert.equal((await page.post(authorize, credentials)).status, 403);
  const confirmation = await receive(page, started);
  assert.equal(confirmation.link, null);
  assert.deepEqual(confirmation.cloudAllowed, ["payment"]);
  factors = true;
  const step = await page.fed({ action: "finish", id: started.id });
  const success = await verify(page, step);
  assert.equal(success.status, 202);
  assert.equal(success.json().result, "return");
  assert.equal(new URL(success.json().callback).origin, new URL(product).origin);
  assert.equal((await page.fed({ action: "finish", id: started.id })).status, 403);
  assert((await page.close()).headers["x-hotel-cloud-receipt"]);
  assert.equal(exchange, 2);

  admin = true;
  const management = await enter(true);
  const signedIn = await verify(management, await management.post(authorize, credentials));
  assert.equal(signedIn.json().result, "account");
  assert.deepEqual((await tool(management, "system.loginTime")).json().data, { login_time: 100 });
  const health = (await tool(management, "system.health")).json();
  assert.equal(health.status, 500);
  assert.deepEqual(health.data, { db_healthy: false, cache_healthy: true });
  const users = (await tool(management, "provider.linked", { id: accountId })).json();
  assert.equal(users.status, 406);
  assert.deepEqual(users.data, [{ id: "listed", email: "linked@example.test" }]);
  assert.equal((await tool(management, "provider.drop", { id: accountId })).status, 403);
  admin = false;
  assert.equal((await tool(management, "system.loginTime")).status, 403);
  await management.close();
  console.log("Identity gateway: issuer privacy, link binding, MFA, consent, mail, device review and administrator policy OK");
} finally {
  clearTimeout(timeout);
  child.kill();
  privateIssuer.close();
}
