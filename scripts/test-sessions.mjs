import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { request } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { listenProbe } from "./test-ports.mjs";

const random = () => randomBytes(32).toString("base64url");
const env = process.env;
const app = env.APP_ORIGIN;
const issuer = env.OIDC_ISSUER_URL;
const api = "/api/v1/auth/";
export function nativeRequest(path, body, token, extra = {}) {
  return new Promise((resolve, reject) => {
    const req = request(
      app + api + path,
      {
        method: "POST",
        headers: {
          "X-Daydream-Client": "native-rust/2",
          "Content-Type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
          ...extra,
        },
      },
      (res) => {
        const data = [];
        res.on("data", (chunk) => data.push(chunk));
        res.on("end", () => {
          try {
            resolve({ status: res.statusCode, ...JSON.parse(Buffer.concat(data)) });
          } catch {
            reject(Error("Missing native response"));
          }
        });
      },
    );
    req.on("error", reject);
    req.end(JSON.stringify(body));
  });
}
export async function sessions({ send, evaluate, poll }) {
  assert(env.TEST_LOGIN && env.TEST_LOGIN_EMAIL && issuer && env.INSTANCE_ID);
  assert.equal(new URL(issuer).origin, env.AUTH_ORIGIN);
  assert.equal(
    new Set([app, env.AUTH_ORIGIN, env.GIT_ORIGIN].map((u) => new URL(u).hostname)).size,
    3,
  );
  const dom = async (expr) => poll(() => evaluate(expr).catch(() => false));
  const diagnose = async () =>
    evaluate(`(() => ({
      origin: location.origin,
      pathname: location.pathname,
      readyState: document.readyState,
      hasEmail: !!document.querySelector("input[type=email][name=email]"),
      hasPassword: !!document.querySelector("input[type=password][name=password]"),
      loading: !!document.querySelector('[data-isloading="true"]'),
      alerts: document.querySelectorAll('[role="alert"], .error, .errMsg').length,
      hasSubmit: !!document.querySelector('form button[type=submit]'),
      submitEnabled: !!document.querySelector('form button[type=submit]:enabled'),
    }))()`).catch(() => ({ error: "diagnostic_unavailable" }));
  const waitHydrated = async (selector) => {
    try {
      await dom(`(() => {
        if (location.origin !== ${JSON.stringify(env.AUTH_ORIGIN)} || document.readyState !== "complete")
          return false;
        const input = document.querySelector(${JSON.stringify(`${selector}:enabled`)});
        if (!input?.offsetWidth || !input.form?.querySelector("button[type=submit]")?.offsetWidth)
          return false;
        if (document.querySelector('[data-isloading="true"]')) return false;
        const appScripts = performance.getEntriesByType("resource").filter((e) => e.name.includes("/_app/immutable/entry/"));
        const hasAppBundle = !!document.querySelector('link[href*="/_app/"], script[src*="/_app/"]');
        if (hasAppBundle && appScripts.length > 0 && appScripts.some((e) => e.responseEnd === 0))
          return false;
        return true;
      })()`);
    } catch (error) {
      const info = await diagnose();
      throw Error(`${error.message} (waitHydrated ${selector}) ${JSON.stringify(info)}`);
    }
    // Allow SvelteKit SSR hydration to settle and confirm the input node is not replaced.
    await evaluate(
      `new Promise((resolve) => {
        const first = document.querySelector(${JSON.stringify(`${selector}:enabled`)});
        requestAnimationFrame(() => requestAnimationFrame(() => {
          setTimeout(() => resolve(!!first && first.isConnected && document.querySelector(${JSON.stringify(`${selector}:enabled`)}) === first), 120);
        }));
      })`,
    ).catch(() => false);
  };
  async function login(url, email = env.TEST_LOGIN_EMAIL, password = env.TEST_LOGIN) {
    // Detach the previous form before switching between the web and native clients.
    await send("Page.navigate", { url: "about:blank" });
    await dom('location.href==="about:blank" && document.readyState==="complete"');
    await send("Network.clearBrowserCookies");
    await send("Page.bringToFront");
    const ready = (selector) =>
      evaluate(
        `location.origin===${JSON.stringify(env.AUTH_ORIGIN)} && document.readyState==="complete" && !!document.querySelector(${JSON.stringify(selector)})?.offsetWidth`,
      ).catch(() => false);
    // A hosted browser can still be replacing its initial tab. Only re-open the
    // initial GET before credentials have been entered. Never replay a submission.
    for (let attempt = 0; attempt < 2; attempt++) {
      await send("Page.navigate", { url });
      try {
        await poll(() => ready("input[type=email][name=email]:enabled"), 750);
        break;
      } catch (error) {
        if (attempt) {
          const info = await diagnose();
          throw Error(`${error.message} ${JSON.stringify(info)}`);
        }
        await send("Network.clearBrowserCookies");
      }
    }
    for (const [type, value] of [
      ["email", email],
      ["password", password],
    ]) {
      if (env.TEST_LOCAL_IDENTITY === "true") {
        await dom(
          `(() => {
            const root = document.querySelector("main.moon-gate");
            const card = root?.querySelector(".public-card.identity-card");
            return !!card?.offsetWidth && !!root.querySelector(".gate-brand")?.offsetWidth &&
              root.querySelector('.identity-steps [aria-current="step"]')?.textContent === "${type === "email" ? "邮箱" : "密码"}" &&
              getComputedStyle(root).getPropertyValue("--control").trim().length > 0;
          })()`,
        );
      }
      const selector = `input[type=${type}][name=${type}]`;
      await poll(() => ready(`${selector}:enabled`));
      await waitHydrated(selector);
      // A native authorization navigation may replace the first input during
      // hydration. Never type into another origin or repeat a form submission.
      const submitted = `document.querySelector('${selector}:enabled')?.form?.querySelector("button[type=submit]:enabled")`;
      const delivered = `location.origin === ${JSON.stringify(env.AUTH_ORIGIN)} &&
        document.querySelector('${selector}:enabled')?.value.length === ${value.length}`;
      for (let attempt = 0; attempt < 5; attempt++) {
        await send("Page.bringToFront");
        await dom(`(() => {
          if (location.origin !== ${JSON.stringify(env.AUTH_ORIGIN)}) return false;
          const input = document.querySelector('${selector}:enabled');
          if (!input?.offsetWidth || document.visibilityState !== "visible") return false;
          input.focus();
          if (input.value.length > 0) {
            const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
            setter?.call(input, "");
            input.dispatchEvent(new Event("input", { bubbles: true }));
          }
          input.select();
          return document.activeElement === input && document.hasFocus();
        })()`);
        await send("Input.insertText", { text: value });
        // Only check delivery, never return field contents in test logs.
        await sleep(300);
        if (await evaluate(delivered).catch(() => false)) {
          await sleep(150);
          if (await evaluate(delivered).catch(() => false)) break;
        }
      }
      try {
        await dom(`(${delivered}) && !!(${submitted})?.offsetWidth`);
      } catch (error) {
        const info = await diagnose();
        throw Error(`${error.message} (${type} step) ${JSON.stringify(info)}`);
      }
      await evaluate(`(${submitted}).click()`);
    }
  }
  const metaResponse = await fetch(`${app}/api/v1/meta/source`);
  assert.equal(metaResponse.status, 200);
  const source = await metaResponse.json();
  assert.equal(source.license, "AGPL-3.0-only");
  assert.match(source.rootTreeOid, /^[0-9a-f]{64}$/);
  assert(source.version);
  if (env.TEST_LOCAL_IDENTITY === "true") {
    assert.equal((await fetch(`${env.GIT_ORIGIN}/health`)).status, 200);
    const { readFileSync } = await import("node:fs");
    assert.deepEqual(source, JSON.parse(readFileSync("apps/api/dist/source.json")));
  }
  assert.equal(source.url, "/api/v1/meta/source/archive");
  const archive = await fetch(app + source.url);
  assert.equal(archive.status, 200);
  const bytes = Buffer.from(await archive.arrayBuffer());
  assert.equal(createHash("sha256").update(bytes).digest("hex"), source.sha256);
  for (const value of [
    env.TEST_LOGIN,
    env.INTERNAL_PROXY_SECRET,
    env.AUTH_SECRET,
    env.RAUTHY_ADMIN_KEY,
    env.OIDC_WEB_CLIENT_SECRET,
  ].filter(Boolean))
    assert(!bytes.includes(value));
  for (const route of [
    "/api/v1/meta/source/private",
    "/api/v1/members",
    "/api/v1/auth/login",
    "/api/docs",
    "/api/openapi.json",
  ])
    assert([401, 403, 404].includes((await fetch(app + route)).status), route);
  console.log("Anonymous source", source.version, source.rootTreeOid, source.sha256);
  await login(`${app + api}oidc/login`);
  await dom(
    `location.origin===${JSON.stringify(app)} && location.pathname==="/" && document.readyState==="complete"`,
  );
  const cookies = (await send("Network.getCookies", { urls: [app] })).cookies;
  const session = cookies.find((c) => c.name === "__Host-dh_session");
  assert(
    session?.secure &&
      session.httpOnly &&
      session.sameSite === "Strict" &&
      session.path === "/" &&
      session.domain === new URL(app).hostname,
  );
  assert(!cookies.some((c) => c.name === "__Host-dh_oidc_tx"));
  for (const origin of [env.AUTH_ORIGIN, env.GIT_ORIGIN])
    assert(
      !(await send("Network.getCookies", { urls: [origin] })).cookies.some((c) =>
        c.name.startsWith("__Host-dh_"),
      ),
    );
  let member;
  if (env.TEST_LOCAL_IDENTITY === "true") {
    const code = await evaluate(`(async()=>{
      const me=await fetch("/api/v1/auth/me");
      const r=await fetch("/api/v1/invites",{method:"POST",headers:{"Content-Type":"application/json","X-Daydream-CSRF":me.headers.get("X-Daydream-CSRF")},body:JSON.stringify({purpose:"temporary browser fixture"})});
      return (await r.json()).data?.code;
    })()`);
    assert(typeof code === "string");
    const username = `guest${randomBytes(5).toString("hex")}`;
    member = { username, email: `${username}@example.test`, password: `${random()}!a7A` };
    const registered = await nativeRequest("invite-registration", { invite: code, ...member });
    assert.equal(registered.status, 201, registered.error?.code);
    assert.equal(registered.data.registered, true);
    assert.equal(
      (await nativeRequest("invite-registration", { invite: code, ...member })).status,
      403,
    );
  }
  const statuses = await evaluate(`(async()=>{
 const me=await fetch("/api/v1/auth/me");
 const csrf=me.headers.get("X-Daydream-CSRF");
 const logout=async headers=>(await fetch("/api/v1/auth/logout",{method:"POST",headers})).status;
 return [me.status,!!csrf,await logout({}),await logout({"X-Daydream-CSRF":csrf}),(await fetch("/api/v1/auth/me")).status];
 })()`);
  assert.deepEqual(statuses, [200, true, 403, 200, 401]);
  console.log("OIDC Web TLS, host isolation, CSRF, logout OK");
  if (member) {
    await login(`${app + api}oidc/login`, member.email, member.password);
    await dom(
      `location.origin===${JSON.stringify(app)} && location.pathname==="/" && document.readyState==="complete"`,
    );
    const profile = await evaluate('fetch("/api/v1/auth/me").then(r=>r.json()).then(r=>r.data)');
    assert.equal(profile?.username, member.username);
    assert.equal(profile?.role, "member");
    console.log("Single-use registration and first real OIDC login OK");
  }
  const meta = await (
    await fetch(`${issuer.slice(0, -1)}/.well-known/openid-configuration`)
  ).json();
  assert.equal(meta.issuer, issuer);
  async function pair(offset) {
    const verifier = random();
    const state = random();
    const nonce = random();
    let accept;
    const callback = new Promise((res) => {
      accept = res;
    });
    const server = createServer((req, res) => {
      const u = new URL(req.url, redirect);
      if (
        req.headers.host !== new URL(redirect).host ||
        u.pathname !== "/oauth/callback" ||
        u.searchParams.get("state") !== state
      ) {
        res.writeHead(400).end();
        return;
      }
      res.end("Authorization received");
      accept(u.searchParams.get("code"));
    });
    const port = await listenProbe(server, offset);
    const redirect = `http://127.0.0.1:${port}/oauth/callback`;
    const url = new URL(meta.authorization_endpoint);
    url.search = new URLSearchParams({
      response_type: "code",
      client_id: "daydream-native",
      scope: "openid profile email",
      redirect_uri: redirect,
      state,
      nonce,
      code_challenge_method: "S256",
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    });
    try {
      await login(url.href);
      const code = await Promise.race([callback, sleep(45_000, undefined, { ref: false })]);
      if (!code) {
        const info = await diagnose();
        assert(code, `Missing loopback authorization code ${JSON.stringify(info)}`);
      }
      const response = await fetch(meta.token_endpoint, {
        method: "POST",
        body: new URLSearchParams({
          client_id: "daydream-native",
          grant_type: "authorization_code",
          code,
          code_verifier: verifier,
          redirect_uri: redirect,
        }),
      });
      assert.equal(response.status, 200);
      const { id_token: idToken, access_token: accessToken } = await response.json();
      const claims = JSON.parse(Buffer.from(idToken.split(".")[1], "base64url"));
      assert.equal(claims.iss, issuer);
      assert.equal(JSON.parse(Buffer.from(accessToken.split(".")[1], "base64url")).iss, issuer);
      assert.equal(claims.nonce, nonce);
      assert(!claims.jti);
      return { idToken, accessToken, instanceId: env.INSTANCE_ID };
    } finally {
      server.close();
      server.closeAllConnections();
    }
  }
  const a = await pair(100);
  const b = await pair(400);
  const exchange = (body) => nativeRequest("native/session", body);
  for (const h of ["Cookie", "Referer", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Test"]) {
    const r = await nativeRequest("native/session", a, null, { [h]: "test" });
    assert.equal(r.error?.code, "FORBIDDEN_BROWSER_CONTEXT");
  }
  assert.equal((await exchange({ ...a, idToken: `${a.idToken}xx` })).status, 401);
  assert.equal((await exchange({ ...a, accessToken: `${a.accessToken}xx` })).status, 401);
  assert.equal(
    (await exchange({ ...a, accessToken: b.accessToken })).error?.code,
    "TOKEN_PAIR_MISMATCH",
  );
  const exchanged = await exchange(a);
  assert.equal(exchanged.status, 200, exchanged.error?.code);
  assert.equal((await exchange(a)).error?.code, "NATIVE_PROOF_REPLAYED");
  assert.equal((await nativeRequest("logout", {}, exchanged.data.nativeSessionToken)).status, 200);
  assert.equal((await nativeRequest("logout", {}, exchanged.data.nativeSessionToken)).status, 401);
  console.log("OIDC native PKCE, paired signatures, introspection, sha256 replay, logout OK");
  if (env.TEST_REVOCATION === "true") {
    const { testRevocation } = await import("./test-revocation.mjs");
    await testRevocation(b, nativeRequest);
  }
  return b;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url)
  await import("./test-browser-sandbox.mjs");
