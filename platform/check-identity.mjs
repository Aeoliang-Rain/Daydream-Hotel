// The gateway is the packaged Rust binary. This loopback-only provider has
// no credential database, external networking, SMTP or trust roots.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer, request } from "node:http";
import { join } from "node:path";

const id = () => randomBytes(32).toString("base64url");
const origin = "https://auth.example.test:16090";
const travelerCallback = "https://traveler.example.test/client/callback";
const adminCallback = "https://admin.example.test/client/callback";
let redirect = travelerCallback;
const key = id();
const operatorKey = id();
const firstPageToken = "1234567890continuation";
const sid = id();
let identityRole = false;
let ended = 0;
let lastSeen = 42;
const groups = [];
const antiForgery = id();
const formPassword = id();
const resetToken = id();
const user = "u".repeat(24);
const code = "a".repeat(64);
const base = "/auth/v1/";
const ui = `${base}hotel/`;
const state = id();
const auth = `${base}oidc/authorize`;
let open = false;
let requiredPhone = false;
let consumed = false;
let attempts = 0;
const mfa = id();
const transaction = id();
const address = id();
const hash = id();
let scenario = "";
let accountType = "password";
let keys = [];
let conversions = 0;
const assertion = (flags) => {
  const data = Buffer.alloc(37);
  data[32] = flags;
  return { type: "public-key", response: { authenticatorData: data.toString("base64url") } };
};
let subject = user;
const personal = { city: "London", tz: "Europe/London", phone: "+123456789" };
let edits = 0;
let identityTerms = 5;
let decisions = 0;
const termsToken = id();
let policyRevision = 12;
let policyUpdates = 0;
let extendedEdits = 0;
const testSecret = id();
const nextPassword = id();
let enrolled = false;
const grantClient = "hotel/code?x&y";
const resource = "https://auth.example.test/app?r=34&n=74";
const device = id();
let changed = 1;
let revocations = 0;
const fresh = id();
const mod = id();
const fixture = createServer(async (req, res) => {
  assert.equal(req.headers.host, new URL(origin).host);
  assert.equal(req.headers["x-identity-key"], undefined);
  const path = req.url.split("?")[0].slice(base.length);
  const body = [];
  for await (const chunk of req) body.push(chunk);
  const data = JSON.parse(Buffer.concat(body).toString() || "{}");
  res.setHeader("Content-Type", "application/json");
  if (path === "oidc/session") {
    assert.equal(req.method, "POST");
    assert.equal(req.headers["content-length"], "0");
    assert.equal(req.headers["transfer-encoding"], undefined);
    res.writeHead(201, { "Set-Cookie": "__Host-only=private; Path=/; HttpOnly; Secure" });
    return res.end(JSON.stringify({ csrf_token: antiForgery, id: id() }));
  }
  assert.match(req.headers.cookie ?? "", /__Host-only=private/);
  if (path === "oidc/authorize" && req.method === "GET") {
    assert.equal(new URL(origin + req.url).searchParams.get("state"), state);
    return res.end("provider");
  }
  if (path === "users/values_config") {
    assert(open);
    return res.end(
      JSON.stringify({
        given_name: "optional",
        family_name: "optional",
        phone: requiredPhone ? "required" : "optional",
        birthdate: "hidden",
        city: "optional",
        country: "hidden",
        street: "hidden",
        zip: "hidden",
        tz: "optional",
        preferred_username: { preferred_username: "optional", blacklist: ["private-role"] },
      }),
    );
  }
  if (path === "users/register" && req.method === "GET") {
    res.statusCode = open ? 200 : 404;
    return res.end();
  }
  if (path === `users/${user}/email_confirm/${code}`) {
    assert.equal(req.method, "GET");
    return res.writeHead(200, { "content-type": "text/html" }).end("<html>hidden-provider-only</html>");
  }
  if (path.startsWith(`users/${user}/webauthn/`) && req.headers["x-pwd-csrf-token"]) {
    assert.equal(req.headers["x-pwd-csrf-token"], resetToken);
    assert.equal(req.method, "POST");
    if (path.endsWith("register/start")) {
      assert.deepEqual(data, { passkey_name: "Phone", magic_link_id: code, allow_rk: true });
      return res.end(JSON.stringify({ publicKey: { challenge: id() } }));
    }
    if (path.endsWith("register/finish")) {
      assert.deepEqual(data, { passkey_name: "Phone", magic_link_id: code, allow_rk_hint: true, data: assertion(5) });
      return res.writeHead(201).end();
    }
    if (path.endsWith("auth/start")) {
      assert.deepEqual(data, { purpose: "PasswordReset" });
      return res.end(JSON.stringify({ code: transaction, rcr: { publicKey: { challenge: id() } } }));
    }
    assert(path.endsWith("auth/finish"));
    assert.deepEqual(data, { code: transaction, data: assertion(5) });
    return res.end(JSON.stringify({ code: hash }));
  }
  if (path === `users/${user}/reset/${code}`) {
    assert.equal(req.headers.accept, "application/json");
    res.statusCode = consumed ? 403 : 200;
    return res.end(
      JSON.stringify({
        csrf_token: resetToken,
        password_policy: { length_min: 12, length_max: 128 },
      }),
    );
  }
  if (path === `users/${user}/reset`) {
    assert.equal(req.method, "PUT");
    assert.equal(req.headers["x-pwd-csrf-token"], resetToken);
    assert.equal(data.magic_link_id, code);
    if (scenario === "recovery") assert.equal(data.mfa_code, hash);
    consumed = true;
    res.statusCode = 202;
    return res.end();
  }
  if (path === "oidc/logout") {
    assert.equal(req.method, "POST");
    assert.equal(req.headers["x-csrf-token"], fresh);
    assert.equal(req.headers["content-type"], "application/x-www-form-urlencoded");
    return res.writeHead(200).end();
  }
  if (path === "tos/latest") {
    assert.equal(req.headers.accept, "application/json");
    return res.end(JSON.stringify({ ts: identityTerms, is_html: false, content: "Review terms." }));
  }
  if (path === "tos/accept") {
    assert.equal(req.headers["x-csrf-token"], antiForgery);
    assert.deepEqual(data, { tos_ts: identityTerms, accept_code: termsToken });
    decisions++;
    return res.writeHead(202, { location: redirect + "?code=terms&state=" + state }).end();
  }
  if (path === "oidc/sessioninfo/xsrf") {
    assert.equal(req.method, "GET");
    return res.end(JSON.stringify({ user_id: subject, csrf_token: fresh }));
  }
  if (["password_policy", "clients", "clients/demo", "clients/demo/secret", "blacklist"].includes(path)) {
    assert.equal(req.headers["x-csrf-token"], fresh);
    assert(identityRole);
    if (path === "clients" || path === "clients/demo") {
      assert.equal(req.method, "GET");
      const row = { id: "demo", client_secret: testSecret, scim: { bearer_token: testSecret } };
      return res.end(JSON.stringify(path === "clients" ? [row] : row));
    }
    if (path === "clients/demo/secret") {
      assert.equal(req.method, "POST");
      return res.end(JSON.stringify({ secret: testSecret }));
    }
    if (path === "blacklist") return res.writeHead(404).end();
    if (req.method === "PUT") {
      assert.deepEqual(data, { length_min: 14, length_max: 128 });
      policyRevision = data.length_min;
      policyUpdates++;
    }
    return res.end(JSON.stringify({ length_min: policyRevision, length_max: 128 }));
  }
  if (path.startsWith(`users/${user}`)) {
    assert.equal(req.headers["x-csrf-token"], fresh);
    if (path === `users/${user}/consents`) {
      if (req.method === "GET")
        return res.end(
          JSON.stringify([
            {
              client_id: grantClient,
              client_name: "Demo",
              resource,
              scopes: ["openid"],
              updated: changed,
              user_agent: mod,
            },
          ]),
        );
      assert.equal(req.method, "DELETE");
      const q = new URL(req.url, origin).searchParams;
      assert.deepEqual(
        [...q],
        [
          ["client_id", grantClient],
          ["resource", resource],
        ],
      );
      revocations++;
      return res.end(JSON.stringify({ consent_deleted: true }));
    }
    if (path === `users/${user}/devices`) {
      if (req.method === "GET")
        return res.end(
          JSON.stringify([
            {
              client_id: "personal",
              user_id: user,
              id: device,
              peer_ip: "10.1.2.3",
              name: "Laptop",
            },
          ]),
        );
      assert.equal(req.method, "DELETE");
      assert.deepEqual(data, { device_id: device });
      revocations++;
      return res.end();
    }
    if (path === `users/${user}/self`) {
      assert.equal(req.method, "PUT");
      if (data.email) {
        assert.deepEqual(data, {
          email: "updated@example.test", language: "en", family_name: "Doe", given_name: "Jane",
          user_values: { ...personal, city: "Montréal" },
        });
        extendedEdits++;
        return res.writeHead(202).end(JSON.stringify({ id: user }));
      }
      const expected = {
        language: "en",
        given_name: edits === 0 ? "Sky" : "Jane",
        family_name: "Doe",
        user_values: personal,
      };
      if (edits === 1)
        Object.assign(expected, { password_current: formPassword, password_new: nextPassword });
      assert.deepEqual(data, expected);
      edits++;
      return res.end(
        JSON.stringify({ id: user, email: "test@example.test", roles: ["private-role"] }),
      );
    }
    if (path === `users/${user}`) {
      return res.end(
        JSON.stringify({
          id: user,
          enabled: true,
          email: "test@example.test",
          email_verified: true,
          given_name: "Jane",
          family_name: "Doe",
          account_type: accountType,
          language: "en",
          user_values: { ...personal, preferred_username: "my-name" },
          roles: identityRole ? ["private-role", "rauthy_admin"] : ["private-role"],
        }),
      );
    }
    if (path === `users/${user}/webauthn`) return res.end(JSON.stringify(keys));
    if (path === `users/${user}/self/convert_passkey`) {
      assert.equal(req.method, "POST");
      assert.deepEqual(data, {});
      assert(!identityRole && keys.some((k) => k.user_verified));
      accountType = "passkey";
      conversions++;
      return res.end();
    }
    if (path === `users/${user}/mfa_token`) {
      assert.equal(req.method, "POST");
      assert.deepEqual(data, keys.length ? { mfa_code: hash } : { password: formPassword });
      return res.end(JSON.stringify({ id: mod }));
    }
    assert.equal(path, `users/${user}/otp`);
    if (req.method === "GET") {
      return res.end(
        JSON.stringify(enrolled ? [{ kind: "email", is_active: true, id: address }] : []),
      );
    }
    assert.equal(data.mfa_mod_token_id, mod);
    if (req.method === "POST") return res.end(JSON.stringify({ id: address }));
    assert.equal(req.method, "PUT");
    assert.equal(data.otp_id, address);
    assert.equal(data.otp_code, "123456");
    enrolled = true;
    return res.end();
  }
  if (["roles", "sessions", "groups", "users", `sessions/id/${sid}`].includes(path)) {
    assert.equal(req.headers["x-csrf-token"], fresh);
    assert(identityRole);
    if (path === "sessions")
      return res.end(
        JSON.stringify([
          { id: sid, user_id: "remote", is_mfa: true, last_seen: lastSeen, remote_ip: "10.1.2.3" },
          { id: id(), user_id: user, is_mfa: true, last_seen: 15 },
        ]),
      );
    if (path === `sessions/id/${sid}`) {
      assert.equal(req.method, "DELETE");
      ended++;
      return res.end();
    }
    if (path === "users") {
      res.statusCode = 206;
      const cursor = new URL(origin + req.url).searchParams.get("continuation_token");
      if (cursor) assert.equal(cursor, firstPageToken);
      else res.setHeader("x-continuation-token", firstPageToken);
      return res.end(JSON.stringify([{ email: cursor ? "b@example.test" : "a@example.test" }]));
    }
    if (req.method === "GET") return res.end(JSON.stringify(groups));
    assert.equal(req.method, "POST");
    assert.deepEqual(data, { group: "Library" });
    groups.push({ id: id(), name: data.group });
    return res.end(JSON.stringify(groups[0]));
  }
  if (req.headers["x-csrf-token"] === fresh) {
    if (path === "users/webauthn_start") {
      assert.deepEqual(data, { purpose: "MfaModToken" });
      return res.end(
        JSON.stringify({ code: transaction, rcr: { publicKey: { challenge: id() } } }),
      );
    }
    if (path === "users/webauthn_finish") {
      assert.equal(data.code, transaction);
      assert.deepEqual(data.data, assertion(5));
      return res.end(JSON.stringify({ code: hash }));
    }
  }
  assert.equal(req.headers["x-csrf-token"], antiForgery);
  if (path === "pow") return res.end("test-proof");
  if (path === "users/request_reset" || path === "users/register") {
    assert.equal(data.redirect_uri, undefined);
    if (requiredPhone && path === "users/register")
      assert.deepEqual(data.user_values, { phone: "+123456789" });
    res.statusCode = open || path === "users/request_reset" ? 202 : 403;
    return res.end();
  }
  if (path === "users/otp_start") {
    assert.deepEqual(data, { purpose: { Login: mfa }, otp_id: address });
    return res.end(
      JSON.stringify({
        code: transaction,
        exp: Math.floor(Date.now() / 1000) + (scenario === "expired" ? -2 : 100),
      }),
    );
  }
  if (path === "users/otp_finish") {
    assert.deepEqual(data, { code: transaction, otp_code: "123456" });
    res.statusCode = 202;
    return res.end(
      JSON.stringify({
        loc: `${redirect}?code=ok&state=${scenario === "validMfa" ? state : "wrong"}`,
      }),
    );
  }
  if (path === "users/webauthn_start") {
    assert.deepEqual(data, { purpose: { Login: mfa } });
    return res.end(
      JSON.stringify({ code: transaction, rcr: { publicKey: { challenge: id() } }, exp: 90 }),
    );
  }
  if (path === "users/webauthn_finish") {
    assert.equal(data.code, transaction);
    assert.equal(data.data.type, "public-key");
    if (scenario === "pwdless") {
      assert.deepEqual(data.data, assertion(5));
      res.statusCode = 202;
      return res.end(JSON.stringify({ loc: `${redirect}?code=ok&state=${state}` }));
    }
    res.statusCode = 403;
    return res.end();
  }
  assert.equal(path, "oidc/authorize");
  assert.equal(data.state, state);
  assert.equal(data.redirect_uri, redirect);
  assert.equal(data.code_challenge_method, "S256");
  if (scenario.startsWith("pwdless")) assert(!Object.hasOwn(data, "password"));
  if (scenario === "terms") {
    return res.writeHead(206).end(JSON.stringify({ tos_await_code: termsToken, force_accept: true }));
  }
  if (scenario === "pwdless-direct") {
    res.writeHead(202, { location: `${redirect}?code=ok&state=${state}` });
    return res.end();
  }
  if (scenario === "pwdless-email")
    return res.end(
      JSON.stringify([{ code: mfa, active_otps: [{ otp_id: address, otp_kind: "email" }] }]),
    );
  if (scenario === "ask") {
    res.statusCode = 400;
    return res.end(
      JSON.stringify({
        error: "consent_required",
        message: JSON.stringify({
          content_hash: hash,
          source: "local",
          default_scopes: ["openid"],
          scopes: [{ name: "openid" }],
        }),
      }),
    );
  }
  if (scenario === "accepted") {
    assert.deepEqual(data.consent, { accepted_scopes: ["openid"], content_hash: hash });
    res.statusCode = 400;
    return res.end();
  }
  if (scenario) {
    return res.end(
      JSON.stringify([
        { code: mfa, active_otps: [{ otp_id: address, otp_kind: "email" }] },
        { code: mfa, exp: 90 },
      ]),
    );
  }
  attempts++;
  if (attempts === 1) res.statusCode = 400;
  if (attempts === 2) res.statusCode = 200;
  if (attempts >= 3)
    res.writeHead(202, {
      location: `${redirect}?code=test&state=${attempts === 3 ? "wrong" : state}`,
    });
  return res.end();
});
fixture.listen(0, "127.0.0.1");
await once(fixture, "listening");
const child = spawn(
  join(process.argv[2], process.platform === "win32" ? "identity.exe" : "identity"),
  {
    windowsHide: true,
    stdio: ["ignore", "pipe", "inherit"],
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      HOTEL_BIND: "127.0.0.1:0",
      IDENTITY_ORIGIN: origin,
      IDENTITY_KEY_TRAVELER: key,
      IDENTITY_WEB_CALLBACK_TRAVELER: travelerCallback,
      IDENTITY_WEB_CALLBACK_ADMIN: adminCallback,
      HOTEL_VISIT_KEY: id(),
      IDENTITY_KEY_ADMIN: operatorKey,
      IDENTITY_UPSTREAM: `http://127.0.0.1:${fixture.address().port}`,
    },
  },
);
const watchdog = setTimeout(() => {
  child.kill();
  throw Error("timeout in identity test");
}, 25000);
try {
  const port = await new Promise((resolve, reject) => {
    child.on("error", reject);
    child.once("exit", () => reject(Error("identity exited")));
    child.stdout.on("data", (buf) => {
      const s = buf.toString().match(/listening on 127\.0\.0\.1:(\d+)/);
      if (s) resolve(s[1]);
    });
  });
  const call = (path, method = "GET", value = undefined, headers = {}) =>
    new Promise((resolve, reject) => {
      const r = request(
        {
          hostname: "127.0.0.1",
          port,
          path,
          method,
          headers: {
            host: new URL(origin).host,
            origin,
            "content-type": "application/json",
            ...headers,
          },
        },
        async (res) => {
          const buf = [];
          for await (const chunk of res) buf.push(chunk);
          const text = Buffer.concat(buf).toString();
          for (const v of [
            antiForgery,
            resetToken,
            "__Host-only",
            key,
            fresh,
            mod,
            formPassword,
            "private-role",
          ])
            assert(!text.includes(v));
          resolve({
            status: res.statusCode,
            text,
            headers: res.headers,
            json: () => JSON.parse(text),
          });
        },
      );
      r.on("error", reject);
      r.end(value ? JSON.stringify(value) : undefined);
    });
  const q = new URLSearchParams({
    state,
    nonce: id(),
    response_type: "code",
    client_id: "test",
    scope: "openid",
    code_challenge_method: "S256",
    code_challenge: id(),
    redirect_uri: redirect,
  });
  const handle = id();
  const privateHeaders = { "x-identity-key": key };
  const ticket = (
    await call(
      "/private/grant",
      "POST",
      {
        handle,
        policyRevision: 1,
        instance: "72616469-6f00-4000-8000-000000000001",
        authorize: `${origin + auth}?${q}`,
      },
      privateHeaders,
    )
  ).json().ticket;
  const start = await call(`/_ddh/start/${ticket}`);
  assert.equal(start.status, 303);
  const cookie = start.headers["set-cookie"][0].split(";")[0];
  const h = { cookie, "x-hotel-identity": "1" };
  const get = (path) => call(path, "GET", undefined, h);
  const post = (path, v) => call(path, "POST", v, h);
  const doc = await get(`${auth}?${q}`);
  assert.equal(doc.status, 200);
  assert.match(doc.text, /欢迎回来/);
  assert.match(doc.headers["content-security-policy"], /frame-ancestors 'none'/);
  assert.equal(doc.headers["cache-control"], "no-store");
  assert(!doc.headers["set-cookie"]);
  assert.equal((await call(`${ui}access.js`)).status, 403);
  assert.equal((await get(`${base}users`)).status, 403);
  assert.equal((await get(`${base}oidc/token`)).status, 403);
  assert.equal((await get(`${ui}access.css`)).status, 200);
  assert.equal((await get(`${ui}catalog.js`)).status, 200);
  assert.equal((await call(`${ui}catalog.js`)).status, 403);
  assert.equal((await call(`${ui}registration`, "GET", undefined, { cookie })).status, 403);
  assert.equal((await get(`${ui}registration`)).json().result, "closed");
  const registration = { email: "test@example.test", pow: "test-proof" };
  assert.equal((await post(`${ui}registration`, registration)).json().result, "closed");
  open = true;
  assert.equal((await get(`${ui}registration`)).json().result, "open");
  assert.equal((await post(`${ui}registration`, registration)).json().result, "letter");
  assert.equal((await post(`${ui}reset`, registration)).json().result, "letter");
  requiredPhone = true;
  assert.equal((await post(`${ui}registration`, registration)).status, 400);
  assert.equal(
    (await post(`${ui}registration`, { ...registration, extra: { role: "test" } })).status,
    403,
  );
  assert.equal(
    (await post(`${ui}registration`, { ...registration, extra: { birthdate: "2020-01-01" } }))
      .status,
    403,
  );
  assert.equal(
    (await post(`${ui}registration`, { ...registration, extra: { phone: "+123456789" } })).status,
    202,
  );
  assert.equal(
    (await post(`${ui}reset`, { ...registration, extra: { phone: "+123456789" } })).status,
    403,
  );
  requiredPhone = false;
  const link = `${origin + base}users/${user}/reset/${code}?type=new_user`;
  assert.equal((await post(`${ui}confirm`, { link: `${link}#other` })).status, 403);
  assert.equal((await post(`${ui}confirm`, { link })).json().policy.length_min, 12);
  assert.equal((await post(`${ui}password`, { password: id() })).json().result, "changed");
  assert.equal((await post(`${ui}password`, { password: id() })).status, 403);
  assert.equal((await post(`${ui}confirm`, { link })).json().result, "invalid");
  const emailConfirmation = await post(ui + "confirm", {
    link: origin + base + "users/" + user + "/email_confirm/" + code,
  });
  assert.equal(emailConfirmation.json().result, "emailVerified");
  assert(!emailConfirmation.text.includes("hidden-provider-only"));
  consumed = false;
  const recover = (v) => post(ui + "recovery", v);
  const registerKey = { action: "register", name: "Phone" };
  assert.equal((await recover(registerKey)).status, 403);
  assert.equal((await post(ui + "confirm", { link })).json().canRegister, true);
  const promptKey = await recover(registerKey);
  assert.equal(promptKey.json().result, "registerKey");
  assert(!promptKey.text.includes(code));
  const registrationProof = { action: "finish", credential: assertion(5), ticket: promptKey.json().ticket };
  assert.equal((await recover(registrationProof)).json().result, "enrolled");
  assert.equal((await recover(registrationProof)).status, 403);
  const resetLink = link.replace("new_user", "password_reset");
  assert.equal((await post(ui + "confirm", { link: resetLink })).json().canRegister, false);
  assert.equal((await recover(registerKey)).status, 403);
  const recovery = await recover({ action: "verify" });
  assert.equal(recovery.json().result, "confirmKey");
  assert(!recovery.text.includes(transaction));
  const resetProof = await recover({ ...registrationProof, ticket: recovery.json().ticket });
  assert.equal(resetProof.json().result, "confirmed");
  assert(!resetProof.text.includes(hash));
  scenario = "recovery";
  assert.equal((await post(ui + "password", { password: id() })).json().result, "changed");
  scenario = "";
  const form = { ...registration, password: id() };
  assert.equal((await post(`${base}pow`)).text, "test-proof");
  assert.equal(
    (await call(auth, "POST", form, { ...h, origin: "https://else.example.test" })).status,
    403,
  );
  assert.equal((await post(auth, { ...form, redirect_uri: redirect })).status, 403);
  const factor = (action, id, extra) => post(`${ui}factor`, { action, id, ...extra });
  const noPassword = { ...registration, passwordless: true };
  assert.equal((await post(auth, registration)).status, 403);
  assert.equal((await post(auth, { ...form, passwordless: true })).status, 403);
  scenario = "pwdless-direct";
  assert.equal((await post(auth, noPassword)).status, 403);
  scenario = "pwdless-email";
  assert.equal((await post(auth, noPassword)).status, 409);
  scenario = "pwdless";
  for (const flag of [1, 4]) {
    const offered = (await post(auth, noPassword)).json();
    assert.deepEqual(
      offered.options.map((row) => row.kind),
      ["passkey"],
    );
    const attempt = (await factor("start", offered.options[0].id)).json().id;
    assert.equal((await factor("finish", attempt, { assertion: assertion(flag) })).status, 403);
    assert.equal((await factor("finish", attempt, { assertion: assertion(5) })).status, 409);
  }
  scenario = "ask";
  const consent = (await post(auth, form)).json();
  assert.equal(consent.result, "consent");
  assert(!JSON.stringify(consent).includes(hash));
  assert.equal(
    (await post(auth, { ...form, email: "other@example.test", consent: consent.id })).status,
    409,
  );
  const accepted = (await post(auth, form)).json().id;
  scenario = "accepted";
  assert.equal((await post(auth, { ...form, consent: accepted })).json().result, "rejected");
  assert.equal((await post(auth, { ...form, consent: accepted })).status, 409);
  for (const mode of ["expired", "cancel", "email", "passkey"]) {
    scenario = mode;
    const offered = await post(auth, form);
    assert(![address, transaction, mfa, user].some((s) => offered.text.includes(s)));
    const [email, passkey] = offered.json().options;
    assert.equal((await factor("start", address)).status, 409);
    if (mode === "cancel") {
      await factor("cancel", email.id);
      assert.equal((await factor("start", email.id)).status, 409);
      continue;
    }
    const start = await factor("start", mode === "passkey" ? passkey.id : email.id);
    if (mode === "expired") {
      assert.equal(start.status, 409);
      continue;
    }
    assert.equal((await factor("start", email.id)).status, 409);
    assert(!start.text.includes(transaction));
    const attempt = start.json().id;
    if (mode === "email") assert.equal((await factor("resend", attempt)).status, 429);
    const input =
      mode === "email" ? { otp: "123456" } : { assertion: { type: "public-key", response: {} } };
    assert.equal((await factor("finish", attempt, input)).status, 403);
    assert.equal((await factor("finish", attempt, input)).status, 409);
  }
  scenario = "";
  assert.equal((await post(auth, form)).json().result, "rejected");
  assert.equal((await post(auth, form)).json().result, "unsupported");
  assert.equal((await post(auth, form)).status, 403);
  const returned = await post(auth, { ...form, cloudPrivacy: true });
  assert.equal(returned.json().result, "return");
  assert.equal(returned.headers["x-hotel-cloud-receipt"], undefined);
  assert.equal((await post(auth, form)).status, 403);
  const retire = () => call("/private/finish", "POST", { handle }, privateHeaders);
  const completed = await retire();
  assert.equal(completed.status, 204);
  assert.match(completed.headers["x-hotel-cloud-receipt"], /^v2\.\d+\.personal\.[\w-]+\.[\w-]{43}$/);
  assert.equal(
    Buffer.from(completed.headers["x-hotel-cloud-receipt"].split(".")[3], "base64url").toString(),
    "cloudPrivacyRead",
  );
  assert.equal((await retire()).headers["x-hotel-cloud-receipt"], undefined);
  assert.equal((await get(`${ui}access.css`)).status, 403);
  // Only a native traveler login may bind a preselected tool. The business
  // page and the isolated sign-in page must never receive its proof.
  {
    const tool = { pair: randomUUID(), name: "Studio Test", commitment: id() };
    const grant = {
      handle: id(),
      policyRevision: 1,
      instance: "72616469-6f00-4000-8000-000000000001",
      tool,
      authorize: `${origin + auth}?${q}`,
    };
    assert.equal(
      (await call("/private/grant", "POST", { ...grant, web: true }, privateHeaders)).status,
      403,
    );
    redirect = "http://127.0.0.1:41001/client/callback";
    q.set("redirect_uri", redirect);
    const selected = { ...grant, web: false, authorize: `${origin + auth}?${q}` };
    const invalid = { ...selected, tool: { ...tool, name: "empty\nlabel" } };
    assert.equal((await call("/private/grant", "POST", invalid, privateHeaders)).status, 403);
    const ticket = (await call("/private/grant", "POST", selected, privateHeaders)).json().ticket;
    const entered = await call(`/_ddh/start/${ticket}`);
    const headers = { ...h, cookie: entered.headers["set-cookie"][0].split(";")[0] };
    assert.equal((await call(`${auth}?${q}`, "GET", undefined, headers)).status, 200);
    const cfg = (await call(`${ui}registration`, "GET", undefined, headers)).json();
    assert.deepEqual(cfg.visit.tool, { pair: tool.pair, name: tool.name });
    const login = await call(auth, "POST", { ...form, cloudPrivacy: true }, headers);
    assert.equal(login.json().result, "return");
    assert.equal(login.headers["x-hotel-cloud-receipt"], undefined);
    const finished = await call(
      "/private/finish",
      "POST",
      { handle: grant.handle },
      privateHeaders,
    );
    assert.equal(finished.status, 204);
    const expected = createHash("sha256")
      .update(JSON.stringify(["ddh-login-tool/1", tool.pair, tool.name, tool.commitment]))
      .digest("base64url");
    assert.equal(finished.headers["x-hotel-cloud-receipt"].split(".")[2], expected);
    console.log("Selected native login tool bound to the private receipt");
  }
  const openAccount = async (admin = false, mfa = false) => {
    redirect = admin ? adminCallback : travelerCallback;
    q.set("redirect_uri", redirect);
    const accountTicket = (
      await call(
        "/private/grant",
        "POST",
        { handle: id(), policyRevision: 1, authorize: `${origin + auth}?${q}` },
        admin ? { "x-identity-key": operatorKey } : privateHeaders,
      )
    ).json().ticket;
    const portal = await call(`/_ddh/start/${accountTicket}`);
    const headers = { ...h, cookie: portal.headers["set-cookie"][0].split(";")[0] };
    const manage = (v) => call(`${ui}account`, "POST", v, headers);
    assert.equal((await call(`${auth}?${q}`, "GET", undefined, headers)).status, 200);
    assert.equal((await manage({ action: "view" })).status, 403);
    if (mfa) scenario = "validMfa";
    let login = await call(auth, "POST", { ...form, manage: true }, headers);
    if (mfa) {
      const begin = await call(
        `${ui}factor`,
        "POST",
        { action: "start", id: login.json().options[0].id },
        headers,
      );
      login = await call(
        `${ui}factor`,
        "POST",
        { action: "finish", id: begin.json().id, otp: "123456" },
        headers,
      );
      scenario = "";
    }
    assert.deepEqual(login.json(), { result: "account" });
    assert.equal(login.headers.location, undefined);
    return { headers, manage };
  };
  {
    const owner = id();
    redirect = travelerCallback;
    q.set("redirect_uri", redirect);
    const start = await call("/private/grant", "POST",
      { handle: owner, policyRevision: 1, authorize: origin + auth + "?" + q }, privateHeaders);
    const portal = await call("/_ddh/start/" + start.json().ticket);
    const headers = { ...h, cookie: portal.headers["set-cookie"][0].split(";")[0] };
    assert.equal((await call(auth + "?" + q, "GET", undefined, headers)).status, 200);
    scenario = "terms";
    const prompt = async () => {
      const r = await call(auth, "POST", form, headers);
      assert(!r.text.includes(termsToken));
      assert.equal(r.json().result, "terms");
      assert.equal(r.json().optional, false);
      return r.json().id;
    };
    const decide = (id, accept) => call(ui + "terms", "POST", { id, accept }, headers);
    assert.equal((await decide(await prompt())).json().result, "cancelled");
    const stale = await prompt();
    identityTerms++;
    assert.equal((await decide(stale, true)).status, 409);
    assert.equal((await decide(await prompt(), false)).status, 409);
    assert.equal(decisions, 0);
    const valid = await prompt();
    assert.equal((await decide(valid, true)).json().result, "return");
    assert.equal((await decide(valid, true)).status, 403);
    assert.equal(decisions, 1);
    scenario = "";
  }
  const { headers, manage } = await openAccount();
  assert.equal((await call(auth, "POST", form, headers)).status, 403);
  assert.equal((await call(`${ui}provider`, "POST", {}, headers)).status, 403);
  assert.equal(
    (await call(`${ui}registration`, "GET", undefined, headers)).json().result,
    "account",
  );
  assert.equal((await manage({ action: "view", user_id: id() })).status, 403);
  assert.equal((await manage({ action: "deleteUser" })).status, 403);
  const me = await manage({ action: "view" });
  assert.equal(me.json().email, registration.email);
  assert(!me.text.includes(user));
  const tools = (scope) => ({ action: "tools", scope });
  const tool = (key, target = {}, data = {}, confirmation) => ({
    action: "tool", form: { key, target, data }, confirmation,
  });
  const personalTools = (await manage(tools("user"))).json();
  assert.equal(personalTools.version, "0.38.3");
  assert(personalTools.actions.length > 20);
  assert(personalTools.actions.every((op) => op.scope === "user"));
  assert.equal((await manage(tools("admin"))).status, 403);
  assert.equal((await manage(tool("policy.password"))).status, 403);
  assert.equal((await manage(tool("self.devices", { self: "another" }))).status, 403);
  assert.equal((await manage(tool("self.profile", {}, { roles: ["admin"] }))).status, 403);
  const extra = { city: "Montréal", email: "updated@example.test" };
  const editMore = (approval) => manage(tool("self.profile", {}, extra, approval));
  const preview = (await editMore()).json();
  assert.equal(preview.result, "reviewTool");
  assert.equal(extendedEdits, 0);
  assert.equal((await editMore(preview.id)).json().status, 202);
  assert.equal((await editMore(preview.id)).status, 409);
  assert.equal(extendedEdits, 1);
  subject = "other";
  assert.equal((await manage({ action: "view" })).status, 403);
  subject = user;
  assert.equal((await manage({ action: "begin", task: "email" })).status, 403);
  const step = await manage({ action: "begin", task: "email", password: formPassword });
  assert(!step.text.includes(address));
  assert.equal(step.json().result, "registerEmail");
  const proof = { action: "continue", id: step.json().id, otp: "123456" };
  const results = await Promise.all([manage(proof), manage(proof)]);
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 409]);
  assert.equal((await manage({ action: "view" })).json().otp, true);
  assert.equal(
    (await manage({ action: "begin", task: "removeEmail", password: formPassword })).status,
    409,
  );
  const grants = async () => {
    const r = await manage({ action: "access" });
    for (const hidden of [device, user, "10.1.2.3"]) assert(!r.text.includes(hidden));
    const rows = r.json().items;
    assert.deepEqual(
      rows.map((v) => v.kind),
      ["consent", "device"],
    );
    return rows;
  };
  const revoke = (id) => manage({ action: "revoke", id });
  const first = await grants();
  changed++;
  assert.equal((await revoke(first[0].id)).status, 409);
  assert.equal((await revoke(first[1].id)).status, 409);
  await grants();
  assert.equal((await revoke(device)).status, 409);
  assert.equal(revocations, 0);
  const item = (await grants())[0];
  const done = await revoke(item.id);
  assert.equal(done.json().result, "revoked");
  assert.match(done.headers["set-cookie"][0], /Max-Age=0/);
  assert.equal((await revoke(item.id)).status, 403);
  const devicePortal = await openAccount();
  const deviceItem = (await devicePortal.manage({ action: "access" })).json().items[1];
  assert.equal(
    (await devicePortal.manage({ action: "revoke", id: deviceItem.id })).json().result,
    "revoked",
  );
  assert.equal((await devicePortal.manage({ action: "view" })).status, 403);
  assert.equal(revocations, 2);
  const other = await openAccount();
  assert.equal((await other.manage({ action: "end" })).json().result, "closed");
  assert.equal((await other.manage({ action: "view" })).status, 403);
  const person = await openAccount();
  const edit = async (password = false) =>
    (await person.manage({ action: "edit", password })).json();
  const change = async (id, options) => person.manage({ action: "save", id, ...options });
  const update = { names: { given: "Sky", family: "Doe" } };
  const staleProfile = await edit();
  assert(!JSON.stringify(staleProfile).includes(personal.phone));
  personal.city = "Bath";
  assert.equal((await change(staleProfile.id, update)).status, 409);
  const modified = await edit();
  assert.equal((await change(modified.id, { ...update, enabled: true })).status, 403);
  assert.equal(edits, 0);
  assert.equal((await change(modified.id, update)).json().result, "saved");
  assert.equal((await change(modified.id, update)).status, 409);
  const setPassword = { password: { current: formPassword, new: nextPassword } };
  assert.equal((await change((await edit()).id, setPassword)).status, 409);
  assert.equal((await change((await edit(true)).id, setPassword)).json().result, "passwordChanged");
  assert.equal((await person.manage({ action: "view" })).status, 403);
  assert.equal(edits, 2);
  console.log(
    "Profile UI: unchanged fields, password scope, optimistic revision, replay and closure OK",
  );
  const users = { action: "directory", section: "users" };
  const conversion = (await openAccount()).manage;
  const convert = { action: "begin", task: "convert", name: "停用密码" };
  const attemptConversion = async (proof = assertion(5)) => {
    const begin = (await conversion(convert)).json();
    assert.equal(begin.result, "confirmKey");
    return { action: "continue", id: begin.id, assertion: proof };
  };
  const view = async () => (await conversion({ action: "view" })).json();
  assert.equal((await conversion(convert)).status, 409);
  keys = [{ name: "Cloud", user_verified: false }];
  assert.equal((await view()).canConvert, false);
  assert.equal((await conversion(convert)).status, 409);
  keys[0].user_verified = true;
  assert.equal((await view()).canConvert, true);
  assert.equal((await conversion({ ...convert, name: "" })).status, 409);
  assert.equal((await conversion(await attemptConversion(assertion(1)))).status, 409);
  const beforeRole = await attemptConversion();
  identityRole = true;
  assert.equal((await conversion(beforeRole)).status, 409);
  assert.equal((await conversion(convert)).status, 409);
  assert.equal((await view()).canConvert, false);
  identityRole = false;
  assert.equal(conversions, 0);
  assert.equal((await conversion(beforeRole)).status, 409);
  assert.equal((await conversion(await attemptConversion())).json().result, "converted");
  assert.equal(conversions, 1);
  assert.equal((await conversion({ action: "view" })).status, 403);
  redirect = adminCallback;
  q.set("redirect_uri", redirect);
  const aTicket = (
    await call(
      "/private/grant",
      "POST",
      { handle: id(), policyRevision: 1, authorize: `${origin + auth}?${q}` },
      { "x-identity-key": operatorKey },
    )
  ).json().ticket;
  const aPortal = await call(`/_ddh/start/${aTicket}`);
  const aHeaders = { ...h, cookie: aPortal.headers["set-cookie"][0].split(";")[0] };
  await call(`${auth}?${q}`, "GET", undefined, aHeaders);
  const viaKey = (path, v) => call(path, "POST", v, aHeaders);
  const accountKey = (v) => viaKey(`${ui}account`, v);
  scenario = "pwdless";
  const chosenKey = (await viaKey(auth, { ...noPassword, manage: true })).json().options[0];
  const startedKey = (await viaKey(`${ui}factor`, { action: "start", id: chosenKey.id })).json();
  assert.equal(
    (
      await viaKey(`${ui}factor`, { action: "finish", id: startedKey.id, assertion: assertion(5) })
    ).json().result,
    "account",
  );
  identityRole = true;
  keys.push({ name: "Backup", user_verified: false });
  const afterConversion = (await accountKey({ action: "view" })).json();
  assert(
    !afterConversion.canConvert &&
      !afterConversion.canChangePassword &&
      !afterConversion.verifiedFactor,
  );
  assert.deepEqual(afterConversion.protected, ["Cloud"]);
  assert.equal((await accountKey({ action: "directory", section: "users" })).status, 403);
  const remove = { action: "begin", task: "removeKey", name: "Cloud" };
  assert.equal((await accountKey(remove)).status, 409);
  keys[1].user_verified = true;
  const reviewed = (await accountKey(remove)).json();
  assert.equal(reviewed.result, "confirmKey");
  keys.pop();
  assert.equal(
    (await accountKey({ action: "continue", id: reviewed.id, assertion: assertion(5) })).status,
    409,
  );
  scenario = "";
  keys = [];
  accountType = "password";
  identityRole = false;
  console.log("Passkey UI: verified presence, conversion, operator isolation and final key OK");
  const admin = await openAccount(true, true);
  assert.equal((await admin.manage(users)).status, 403);
  identityRole = true;
  assert.equal((await (await openAccount(true)).manage(users)).status, 403);
  assert.equal((await (await openAccount(false, true)).manage(users)).status, 403);
  assert.equal((await (await openAccount(true)).manage(tools("admin"))).status, 403);
  assert.equal((await (await openAccount(false, true)).manage(tools("admin"))).status, 403);
  const directory = (await admin.manage(tools("admin"))).json();
  assert(directory.actions.length > 120);
  assert(directory.actions.every((op) => op.scope === "admin"));
  assert(!directory.actions.some((op) => op.watch));
  assert.equal((await admin.manage(tool("user.get", { id: "nested/path" }))).status, 403);
  assert.equal((await admin.manage(tool("user.get", { id: "one" }, { override: true }))).status, 403);
  assert.equal((await admin.manage(tool("block.list"))).status, 404);
  assert.equal((await admin.manage(tool("policy.set", {}, { length_min: "14", length_max: 128 }))).status, 403);
  const setPolicy = (token, min = 14) =>
    admin.manage(tool("policy.set", {}, { length_min: min, length_max: 128 }, token));
  const abandoned = (await setPolicy()).json();
  assert.equal((await admin.manage(tools("admin"))).status, 200);
  assert.equal((await setPolicy(abandoned.id)).status, 409);
  const changedPayload = (await setPolicy()).json();
  assert.equal((await setPolicy(changedPayload.id, 16)).status, 409);
  const changedSource = (await setPolicy()).json();
  policyRevision++;
  assert.equal((await setPolicy(changedSource.id)).status, 409);
  const missingRole = (await setPolicy()).json();
  identityRole = false;
  assert.equal((await setPolicy(missingRole.id)).status, 403);
  identityRole = true;
  assert.equal((await setPolicy(missingRole.id)).status, 409);
  assert.equal(policyUpdates, 0);
  const save = (await setPolicy()).json();
  const both = await Promise.all([setPolicy(save.id), setPolicy(save.id)]);
  assert.deepEqual(both.map((r) => r.status).sort(), [200, 409]);
  assert.equal(policyUpdates, 1);
  const clients = await admin.manage(tool("client.list"));
  assert.equal(clients.status, 200);
  assert(!clients.text.includes(testSecret));
  const reveal = (token) => admin.manage(tool("client.secret", { id: "demo" }, {}, token));
  const challenge = await reveal();
  assert(!challenge.text.includes(testSecret));
  assert.equal((await reveal(challenge.json().id)).json().data.secret, testSecret);
  assert.equal((await reveal(challenge.json().id)).status, 409);
  console.log("Identity management: pinned fields, role, consent, target drift, replay and redaction OK");
  const list = await admin.manage(users);
  assert(!list.text.includes(firstPageToken));
  const page = await admin.manage({ action: "page", id: list.json().next });
  assert.equal(page.json().items[0].label, "b@example.test");
  assert.equal((await admin.manage({ action: "page", id: list.json().next })).status, 409);
  const plan = { action: "plan", section: "groups", name: "Library" };
  const commit = (id) => admin.manage({ action: "apply", id });
  const pending = (await admin.manage(plan)).json();
  assert.equal((await admin.manage(users)).status, 200);
  assert.equal((await commit(pending.id)).status, 409);
  const stale = (await admin.manage(plan)).json();
  identityRole = false;
  assert.equal((await commit(stale.id)).status, 403);
  identityRole = true;
  assert.equal((await commit(stale.id)).status, 409);
  assert.equal(groups.length, 0);
  const create = (await admin.manage(plan)).json();
  assert.equal((await commit(create.id)).json().result, "applied");
  assert.equal((await commit(create.id)).status, 409);
  assert.equal(groups.length, 1);
  const review = async () => {
    const d = await admin.manage({ action: "directory", section: "sessions" });
    assert(!d.text.includes(sid) && !d.text.includes("10.1.2.3"));
    const [remote, self] = d.json().items;
    assert.equal(self.id, undefined);
    return (await admin.manage({ action: "plan", section: "sessions", id: remote.id })).json().id;
  };
  const old = await review();
  lastSeen++;
  assert.equal((await commit(old)).status, 409);
  assert.equal(ended, 0);
  const chosen = await review();
  assert.equal((await commit(chosen)).json().result, "applied");
  assert.equal((await commit(chosen)).status, 409);
  assert.equal(ended, 1);
  assert.equal((await admin.manage({ action: "end" })).json().result, "closed");
  console.log("Operator UI: client, factor, role, private cursor, recheck, session and receipt OK");
  console.log("Account UI: callback suppression, subject binding, proof and closure OK");
  console.log(
    "Identity UI: binding, consent, OTP, passkeys, replay, private session, mail and reset, cancellation OK",
  );
} finally {
  clearTimeout(watchdog);
  child.kill();
  fixture.closeAllConnections();
  fixture.close();
}
