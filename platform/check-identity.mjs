// The gateway is the packaged Rust binary. This loopback-only provider has
// no credential database, external networking, SMTP or trust roots.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { createServer, request } from "node:http";
import { join } from "node:path";

const id = () => randomBytes(32).toString("base64url");
const origin = "https://auth.example.test:16090";
const redirect = "https://traveler.example.test/client/callback";
const key = id();
const antiForgery = id();
const resetToken = id();
const user = "u".repeat(24);
const code = "a".repeat(64);
const base = "/auth/v1/";
const ui = `${base}hotel/`;
const state = id();
const auth = `${base}oidc/authorize`;
let open = false;
let consumed = false;
let attempts = 0;
const mfa = id();
const transaction = id();
const address = id();
const hash = id();
let scenario = "";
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
  if (path === "users/register" && req.method === "GET") {
    res.statusCode = open ? 200 : 404;
    return res.end();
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
    consumed = true;
    res.statusCode = 202;
    return res.end();
  }
  assert.equal(req.headers["x-csrf-token"], antiForgery);
  if (path === "pow") return res.end("test-proof");
  if (path === "users/request_reset" || path === "users/register") {
    assert.equal(data.redirect_uri, undefined);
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
    return res.end(JSON.stringify({ loc: `${redirect}?code=ok&state=wrong` }));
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
    res.statusCode = 403;
    return res.end();
  }
  assert.equal(path, "oidc/authorize");
  assert.equal(data.state, state);
  assert.equal(data.redirect_uri, redirect);
  assert.equal(data.code_challenge_method, "S256");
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
          for (const v of [antiForgery, resetToken, "__Host-only", key]) assert(!text.includes(v));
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
      { handle, authorize: `${origin + auth}?${q}` },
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
  assert.equal((await call(`${ui}registration`, "GET", undefined, { cookie })).status, 403);
  assert.equal((await get(`${ui}registration`)).json().result, "closed");
  const registration = { email: "test@example.test", pow: "test-proof" };
  assert.equal((await post(`${ui}registration`, registration)).json().result, "closed");
  open = true;
  assert.equal((await get(`${ui}registration`)).json().result, "open");
  assert.equal((await post(`${ui}registration`, registration)).json().result, "letter");
  assert.equal((await post(`${ui}reset`, registration)).json().result, "letter");
  const link = `${origin + base}users/${user}/reset/${code}?type=new_user`;
  assert.equal((await post(`${ui}confirm`, { link: `${link}#other` })).status, 403);
  assert.equal((await post(`${ui}confirm`, { link })).json().policy.length_min, 12);
  assert.equal((await post(`${ui}password`, { password: id() })).json().result, "changed");
  assert.equal((await post(`${ui}password`, { password: id() })).status, 403);
  assert.equal((await post(`${ui}confirm`, { link })).json().result, "invalid");
  const form = { ...registration, password: id() };
  assert.equal((await post(`${base}pow`)).text, "test-proof");
  assert.equal(
    (await call(auth, "POST", form, { ...h, origin: "https://else.example.test" })).status,
    403,
  );
  assert.equal((await post(auth, { ...form, redirect_uri: redirect })).status, 403);
  const factor = (action, id, extra) => post(`${ui}factor`, { action, id, ...extra });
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
  assert.equal((await post(auth, form)).json().result, "provider");
  assert.equal((await post(auth, form)).status, 403);
  assert.equal((await post(auth, form)).json().result, "return");
  assert.equal((await post(auth, form)).status, 403);
  assert.equal((await call("/private/finish", "POST", { handle }, privateHeaders)).status, 204);
  assert.equal((await get(`${ui}access.css`)).status, 403);
  console.log(
    "Identity UI: binding, consent, OTP, passkeys, replay, private session, mail and reset, cancellation OK",
  );
} finally {
  clearTimeout(watchdog);
  child.kill();
  fixture.closeAllConnections();
  fixture.close();
}
