import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { createServer as freePort } from "node:net";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import pg from "../apps/api/node_modules/pg/esm/index.mjs";
import { testPort } from "./test-ports.mjs";
let sessionPort = 30;
const local = "127.0.0.1";
const secret = () => randomBytes(32).toString("hex");
const session = "__Host-dh_session";
const ceremony = "__Host-dh_passkey_challenge";
const credentials = { username: "admin", password: secret() };
export async function sessions({ send, evaluate, poll, profile }) {
  const url = new URL(process.env.STARTUP_TEST_URL);
  assert(url.hostname === local && url.pathname === "/startup" && !url.search);
  const db = new pg.Client({ connectionString: url.href });
  await db.connect();
  const name = `browser_${secret().slice(0, 16)}`;
  const version = await db.query("show server_version_num");
  assert.equal(Math.trunc(Number(version.rows[0].server_version_num) / 10000), 17);
  await db.query(`create database ${name}`);
  url.pathname = `/${name}`;
  const inspect = new pg.Client({ connectionString: url.href });
  let api;
  let site;
  let release;
  const log = [];
  const observed = [];
  const sensitive = new Set();
  try {
    await inspect.connect();
    const reserve = freePort();
    reserve.listen(testPort(sessionPort++), local);
    await once(reserve, "listening");
    const port = reserve.address().port;
    reserve.close();
    await once(reserve, "close");
    const internal = secret();
    const apiBase = `http://127.0.0.1:${port}`;
    let dir = process.env.TEST_WEB;
    let old = false;
    let held = false;
    let lateCookie;
    let problem;
    let firstParty = 0;
    let responses = 0;
    const checked = (r) => {
      for (const key of [
        "access-control-expose-headers",
        "x-session-token",
        "x-daydream-session-token",
        "x-daydream-passkey-challenge",
      ])
        assert(!r.headers.has(key), key);
      responses++;
      return r;
    };
    const forward = async (req, res) => {
      const path = req.url.split("?")[0];
      if (!path.startsWith("/api/")) {
        res.setHeader("cache-control", "no-store");
        if (path === "/old") {
          res.setHeader("content-type", "text/html");
          res.end("<title>upgrade</title>");
          return;
        }
        if (path === "/sw.js" && old) {
          res.setHeader("content-type", "application/javascript");
          res.end(
            "self.oninstall=()=>self.skipWaiting();self.onactivate=e=>e.waitUntil(self.clients.claim());self.onmessage=e=>e.source.postMessage('previous')",
          );
          return;
        }
        assert(/^\/(?:[\w.-]+\/)*[\w.-]*$/.test(path) && !path.includes(".."));
        const file = path === "/" ? "index.html" : path.slice(1);
        res.setHeader(
          "content-type",
          file.endsWith(".js")
            ? "application/javascript"
            : file.endsWith(".css")
              ? "text/css"
              : file.endsWith(".svg")
                ? "image/svg+xml"
                : file.endsWith(".webmanifest")
                  ? "application/manifest+json"
                  : "text/html; charset=utf-8",
        );
        try {
          res.end(readFileSync(join(dir, file)));
        } catch {
          res.writeHead(404);
          res.end();
        }
        return;
      }
      const headers = new Headers({
        "x-internal-proxy-secret": internal,
        "x-real-ip": dir === process.env.TEST_PWA ? "127.0.0.2" : local,
      });
      for (const key of [
        "origin",
        "cookie",
        "authorization",
        "content-type",
        "x-daydream-auth-mode",
        "x-daydream-passkey-challenge",
      ])
        if (req.headers[key]) headers.set(key, req.headers[key]);
      if (req.url.endsWith("?slow"))
        await new Promise((ok) => {
          release = ok;
          held = true;
        });
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const r = await fetch(apiBase + req.url, {
        method: req.method,
        headers,
        body: chunks.length ? Buffer.concat(chunks) : undefined,
      });
      const body = Buffer.from(await r.arrayBuffer());
      checked(r);
      const cookies = r.headers.getSetCookie();
      for (const line of cookies) {
        const pair = line.split(";")[0];
        assert(pair.startsWith(`${session}=`) || pair.startsWith(`${ceremony}=`));
        for (const re of [
          /;\s*Secure\b/i,
          /;\s*HttpOnly\b/i,
          /;\s*SameSite=Strict\b/i,
          /;\s*Path=\/(?:;|$)/i,
        ])
          assert(re.test(line), "Cookie attributes");
        assert(!/;\s*domain=/i.test(line));
        const value = pair.slice(pair.indexOf("=") + 1);
        if (value)
          for (const item of [
            value,
            decodeURIComponent(value),
            decodeURIComponent(value).split(".")[0],
          ])
            sensitive.add(item);
      }
      if (req.url.includes("logout") && r.ok)
        for (const key of [session, ceremony])
          assert(
            cookies.some((c) => c.startsWith(`${key}=`) && /max-age=0/i.test(c)),
            "logout expiry",
          );
      if (req.url.endsWith("?slow")) assert(!cookies.length);
      if (req.url.endsWith("?late")) {
        assert(r.ok && cookies.length === 1);
        lateCookie = cookies[0].split(";")[0].slice(session.length + 1);
        await new Promise((ok) => {
          release = ok;
          held = true;
        });
      }
      if (path.endsWith("/auth/me")) firstParty++;
      observed.push(
        body.toString(),
        JSON.stringify([...r.headers].filter(([k]) => k !== "set-cookie")),
      );
      res.writeHead(r.status, {
        "content-type": r.headers.get("content-type") ?? "application/octet-stream",
        ...Object.fromEntries(
          [...r.headers].filter(([k]) => ["x-daydream-file", "retry-after"].includes(k)),
        ),
        "cache-control": "no-store",
        "set-cookie": cookies,
      });
      res.end(body);
    };
    site = createServer(
      { cert: readFileSync(process.env.TEST_CERT), key: readFileSync(process.env.TEST_KEY) },
      (req, res) =>
        forward(req, res).catch((e) => {
          problem = e;
          res.destroy();
        }),
    );
    site.listen(testPort(sessionPort++), local);
    await once(site, "listening");
    const origin = `https://app.example.test:${site.address().port}`;
    api = spawn(process.execPath, ["apps/api/dist/index.js"], {
      windowsHide: true,
      env: {
        ...process.env,
        NODE_ENV: "production",
        AUTH_CHANNEL_POLICY: "cookie_only",
        DATABASE_URL: url.href,
        API_HOST: local,
        API_PORT: String(port),
        APP_ORIGIN: origin,
        APP_RP_ID: "app.example.test",
        BOOTSTRAP_ADMIN_USERNAME: credentials.username,
        BOOTSTRAP_ADMIN_INIT_PASSWORD: credentials.password,
        INTERNAL_PROXY_SECRET: internal,
        AUTH_SECRET: secret(),
        UPLOAD_DIR: profile,
      },
    });
    for (const stream of [api.stdout, api.stderr]) stream.on("data", (b) => log.push(b.toString()));
    for (let i = 0; i < 200; i++) {
      if (api.exitCode !== null) throw Error("Session API failed to start");
      if (
        await fetch(`${apiBase}/api/v1/health`)
          .catch(() => null)
          .then((r) => r && checked(r).ok)
      )
        break;
      await sleep(100);
    }
    const source = await fetch(`${apiBase}/api/v1/meta/source`, {
      headers: { "x-internal-proxy-secret": internal },
    });
    const meta = await checked(source).json();
    assert.deepEqual(meta, JSON.parse(readFileSync("apps/api/dist/source.json")));
    const archive = await fetch(apiBase + meta.url, {
      headers: { "x-internal-proxy-secret": internal },
    });
    assert(
      Buffer.from(await checked(archive).arrayBuffer()).equals(
        readFileSync(`corresponding-source/${meta.rootTreeOid}.tar`),
      ),
    );
    console.log("Retrieved", meta.license, meta.version, meta.rootTreeOid, meta.sha256);
    for (const originHeader of [undefined, "null", `${origin}/`, "https://other.invalid"]) {
      const reply = await fetch(`${apiBase}/api/v1/auth/login`, {
        method: "POST",
        headers: {
          "x-internal-proxy-secret": internal,
          ...(originHeader ? { origin: originHeader } : {}),
        },
      });
      assert.equal(checked(reply).status, 403);
      assert(!reply.headers.has("set-cookie"));
    }
    const init = await send("Page.addScriptToEvaluateOnNewDocument", {
      source:
        "window.bridgeReads=0;Object.defineProperty(window,'__DAYDREAM_BRIDGE__',{get(){bridgeReads++;return {supportsExpectedConnection:true}}})",
    });
    const go = async (path) => {
      await send("Page.navigate", { url: origin + path });
      await poll(() =>
        evaluate(
          `location.href===${JSON.stringify(origin + path)}&&document.readyState==='complete'`,
        ).catch(() => false),
      );
    };
    const req = (path, body, headers = {}) =>
      `fetch('/api/v1/${path}',${JSON.stringify({
        method: body ? "POST" : "GET",
        body: body ? JSON.stringify(body) : undefined,
        headers: { "content-type": "application/json", ...headers },
      })}).then(r=>r.status)`;
    const status = (...args) => evaluate(req(...args));
    const jar = async () => (await send("Network.getCookies", { urls: [origin] })).cookies;
    const check = async (key) => {
      const c = (await jar()).find((c) => c.name === key);
      assert(
        c?.httpOnly &&
          c.secure &&
          c.sameSite === "Strict" &&
          c.path === "/" &&
          c.domain === "app.example.test",
        key,
      );
      return c.value;
    };
    const count = async () =>
      Number((await inspect.query("select count(*) from sessions")).rows[0].count);
    for (const pwa of [false, true]) {
      const initial = firstParty;
      const before = responses;
      if (pwa) {
        dir = process.env.TEST_PWA;
        await go("/");
        await poll(() => evaluate("navigator.serviceWorker.controller?.state==='activated'"));
        assert(
          await evaluate(
            "navigator.serviceWorker.ready.then(r=>r.active.state==='activated' && r.unregister())",
          ),
        );
        console.log("PWA fresh install and controller verified");
        old = true;
        await go("/old");
        console.log("Install previous worker");
        await evaluate(
          "navigator.serviceWorker.register('/sw.js').then(()=>navigator.serviceWorker.ready).then(()=>true)",
        );
        await poll(() => evaluate("navigator.serviceWorker.controller?.state==='activated'"));
        assert.equal(
          await evaluate(
            "new Promise(ok=>{navigator.serviceWorker.onmessage=e=>ok(e.data);navigator.serviceWorker.controller.postMessage('version')})",
          ),
          "previous",
        );
        old = false;
        console.log("Upgrade active worker");
        await evaluate(
          "window.previous=navigator.serviceWorker.controller;navigator.serviceWorker.ready.then(r=>r.update()).then(()=>true)",
        );
        await poll(() =>
          evaluate(
            "!!navigator.serviceWorker.controller&&navigator.serviceWorker.controller!==previous&&navigator.serviceWorker.controller.state==='activated'",
          ),
        );
      }
      await go("/");
      await poll(() => evaluate("!!document.querySelector('#login-username')"));
      assert(firstParty > initial);
      assert.equal(await evaluate("bridgeReads"), 0);
      assert.equal(await evaluate("!!navigator.serviceWorker.controller"), pwa);
      assert.equal(
        await evaluate(`(async () => {
        const response = await fetch("/api/v1/meta/source");
        const info = await response.json();
        if (!response.ok || info.url !== "/api/v1/meta/source/archive" || info.rootTreeOid !== "${meta.rootTreeOid}") return false;
        const body = await fetch(info.url);
        const digest = await crypto.subtle.digest("SHA-256", await body.arrayBuffer());
        return body.ok && Array.from(new Uint8Array(digest), x=>x.toString(16).padStart(2,"0")).join("") === "${meta.sha256}";
      })()`),
        true,
      );
      if (pwa) assert(await evaluate("caches.keys().then(ks=>ks.some(k=>k.includes('precache')))"));
      assert.equal(
        await evaluate(`fetch("/api/v1/auth/login",{method:"OPTIONS"}).then(r=>r.status)`),
        204,
      );
      assert(
        await evaluate(`(async()=>{
        const attempt=()=>fetch("/api/v1/auth/register-with-invite",{method:"POST",headers:{"content-type":"application/json"},body:"{}"});
        for(let i=0;i<5;i++)if((await attempt()).status===429)return false;
        const limited=await attempt();
        const retry=Number(limited.headers.get("retry-after"));
        return limited.status===429 && Number.isInteger(retry) && retry>0 && (await attempt()).status===429;
      })()`),
      );
      for (const late of [false, true]) {
        assert.equal(await status("auth/login", credentials), 200);
        const value = await check(session);
        assert(
          await evaluate(`(async()=>{
          const form=new FormData();
          form.set("file",new Blob(["attachment"],{type:"text/plain"}),"read.txt");
          const upload=await fetch("/api/v1/files/upload",{method:"POST",body:form});
          if(upload.status!==201)return false;
          const {data}=await upload.json();
          const file=await fetch(data.url);
          return file.ok && file.headers.get("x-daydream-file")===data.id && await file.text()==="attachment";
        })()`),
        );
        assert.equal(await status("auth/me", null, { authorization: `Bearer ${value}` }), 401);
        assert.equal(await count(), 1);
        assert.equal(await status("auth/me"), 200);
        for (const h of [
          { "x-daydream-auth-mode": "bearer" },
          { authorization: "Bearer synthetic" },
          { "x-daydream-passkey-challenge": "synthetic" },
        ])
          assert.equal(await status("auth/me", null, h), 401);
        const challenge = await evaluate(
          "fetch('/api/v1/auth/passkey/generate-authenticate-options',{method:'POST',headers:{'content-type':'application/json'},body:'{}'}).then(r=>r.json()).then(x=>x.data?.challenge)",
        );
        assert(challenge && challenge !== (await check(ceremony)));
        await inspect.query("update sessions set expires_at=now()+interval '1 day'");
        held = false;
        await evaluate(`window.delayed=${req(`auth/me?${late ? "late" : "slow"}`)};true`);
        await poll(() => {
          if (problem) throw problem;
          return held;
        });
        assert.equal(await status("auth/logout", {}), 200);
        assert.equal(await count(), 0);
        assert.equal((await jar()).length, 0);
        release();
        assert.equal(await evaluate("delayed"), late ? 200 : 401);
        if (late) assert(value === lateCookie && value === (await check(session)));
        else assert.equal((await jar()).length, 0);
        assert.equal(await status("auth/me"), 401);
        assert.equal(await status("members"), 401);
        assert.equal(await evaluate("!!navigator.serviceWorker.controller"), pwa);
        observed.push(
          await evaluate("JSON.stringify([sessionStorage,localStorage,document.cookie])"),
        );
        assert(
          await evaluate(
            "(async()=>{for(const k of await caches.keys())for(const r of await(await caches.open(k)).keys())if(new URL(r.url).pathname.startsWith('/api/'))return false;return !(await indexedDB.databases()).some(d=>!d.name.startsWith('workbox'))})()",
          ),
        );
        console.log(
          pwa ? "PWA upgraded and controlled" : "Web SW off",
          late ? "late cookie restored" : "jar empty, no slow renewal",
          "sessions=0, me=401, members=401",
        );
        await send("Network.clearBrowserCookies");
      }
      console.log(
        pwa ? "PWA" : "Web",
        "API responses",
        responses - before,
        "expose=0 session=0 challenge=0 OPTIONS=204 file=ok retry=429",
      );
    }
    await send("Page.removeScriptToEvaluateOnNewDocument", { identifier: init.identifier });
    const captured = observed.concat(log).join("");
    for (const v of [...sensitive, internal, credentials.password])
      assert(v && !captured.includes(v), "Credential disclosure");
    if (problem) throw problem;
  } finally {
    release?.();
    site?.closeAllConnections();
    site?.close();
    if (api && api.exitCode === null) {
      api.kill();
      if (api.exitCode === null && api.signalCode === null) await once(api, "exit");
    }
    await inspect.end();
    try {
      await db.query(`drop database ${name} with (force)`);
    } finally {
      await db.end();
    }
  }
}
