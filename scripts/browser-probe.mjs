import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import {
  bundleMeta,
  defaultLimits,
  describePlugin,
  registryDigest,
} from "../packages/contracts/dist/index.js";
import { listenProbe, testPort } from "./test-ports.mjs";

import { sessions } from "./test-sessions.mjs";
const user = {
  id: crypto.randomUUID(),
  username: "tester",
  displayName: "Tester",
  role: "member",
  avatarUrl: null,
  passkeys: [],
  avatarFileId: null,
  createdAt: new Date().toISOString(),
};
const key = `sbx-${"a".repeat(32)}`;
const { imageId, code, css, responses } = JSON.parse(
  readFileSync(process.env.TEST_CATALOG, "utf8"),
);
const fixture = async (displayMode) => {
  const manifest = JSON.stringify({
    name: "Test Room",
    author: "Suite",
    roomCode: "ABC",
    category: "Test",
    description: "Test",
    slug: "probe",
    accentPreset: "amber",
    version: "1.0.0",
    displayMode,
    icon: "Box",
    sdk: ">=3.0.0 <4.0.0",
    wasiVersion: "none",
    permissions: {
      kv: true,
      files: { upload: true },
      net: {
        endpoints: [
          {
            id: "vendor",
            origin: "https://api.vendor.test",
            paths: ["/v1/"],
            methods: ["GET"],
            purpose: "Probe redirect",
            sends: ["none"],
            receives: ["json"],
          },
        ],
      },
    },
  });
  return { manifest, code, css, item: await describePlugin(manifest, code, css) };
};
const official = await fixture("standard");
const portable = await fixture("immersive");
const registry = { apiVersion: 1, generatedAt: new Date().toISOString(), plugins: [official.item] };
registry.registryContentSha256 = await registryDigest(registry);
let useNative = false;
const profile = mkdtempSync(join(tmpdir(), "browser-suite-"));
const requests = [];
const unauthorized = [];
const writes = [];
const sandboxReads = [];
const deletes = [];
let generation = 1;
let scenario;
let pendingDeletes = 0;
let partitionReads = 0;
let keep = 0;
function respondToClear(req, res) {
  const params = new URL(req.url, "http://localhost").searchParams;
  const expected = Number(params.get("expectedGeneration"));
  const opId = params.get("opId");
  assert.equal(req.headers["x-daydream-caller-scope"], key);
  assert.equal(req.headers["x-daydream-sandbox-gen"], String(expected));
  assert.match(opId, /^[a-f0-9-]{36}$/);
  deletes.push({ opId, expected });
  const send = (status, payload) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(payload));
  };
  if (expected === generation) {
    generation++;
    keep = 0;
    if (scenario === "lost" || scenario === "expired") {
      keep = 73;
      if (scenario === "expired") generation += 16;
      // Lose the body after headers so the browser cannot transparently replay the request.
      res.writeHead(200, { "content-type": "application/json", "content-length": "200" });
      res.write('{"ok":');
      setTimeout(() => res.destroy(), 20);
      return;
    }
    if (scenario === "pending") {
      pendingDeletes = 1;
      send(500, { ok: false, error: { code: "INTERNAL_ERROR", message: "附件清理未完成" } });
      return;
    }
  }
  if (scenario === "competing" || scenario === "expired") {
    send(409, { ok: false, error: { code: "SANDBOX_RESET", message: "分区已更新" } });
    return;
  }
  pendingDeletes = 0;
  send(200, {
    ok: true,
    data: { targetSlug: "probe", partitionKey: key, generation, cleared: true, deletedFileIds: [] },
  });
}
const trap = createServer((req, res) => {
  unauthorized.push(req.url);
  res.end();
});
const discussion = {
  appSlug: "probe",
  targetKey: "root",
  reactions: { counts: { flame: 1, sparkles: 2, thumb_up: 3, heart: 4 }, viewerReacted: [] },
  comments: Array.from({ length: 32 }, (_, i) => ({
    id: crypto.randomUUID(),
    author: user,
    content: `留言 ${i + 1}`,
    createdAt: user.createdAt,
    canDelete: false,
  })),
};
const site = createServer(async (req, res) => {
  const url = req.url;
  requests.push(url);
  if (Object.hasOwn(responses, url)) {
    res.writeHead(200, { "content-type": "application/octet-stream" });
    res.end(Buffer.from(responses[url], "base64"));
    return;
  }
  if (url.startsWith("/denied")) {
    unauthorized.push(url);
    res.end();
    return;
  }
  if (url.startsWith("/api/")) {
    if (req.method === "DELETE" && url.includes("/storage/sandbox/")) {
      respondToClear(req, res);
      return;
    }
    if (url.includes("partitions/")) partitionReads++;
    if (
      url.includes("/kv/") &&
      req.method === "GET" &&
      req.headers["x-daydream-caller-scope"] === key
    )
      sandboxReads.push(Number(req.headers["x-daydream-sandbox-gen"]));
    if (url.endsWith(`/files/${imageId}`)) {
      res.writeHead(200, { "content-type": "image/png", "x-daydream-file": imageId });
      res.end(
        Buffer.from(
          "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
          "base64",
        ),
      );
      return;
    }
    if (req.method === "PUT" && url.includes("/kv/")) writes.push(req.headers);
    const data = url.endsWith("/miniapps/limits")
      ? defaultLimits
      : url.endsWith("/auth/me")
        ? user
        : url.endsWith("/auth/instance")
          ? {
              services: {
                platformOrigin: "http://127.0.0.1",
                gitOrigin: "https://git.example.test",
                authOrigin: "https://auth.example.test",
              },
              oidcIssuerUrl: "https://auth.example.test/auth/v1/",
            }
          : url.endsWith("/registry")
            ? registry
            : url.endsWith("/bundle")
              ? { ...bundleMeta(official.item), code, css }
              : url.includes("partitions/")
                ? { partitionKey: key, targetSlug: "probe", generation, pendingDeletes }
                : url.includes("lobby-meta")
                  ? { apps: {}, favorites: [] }
                  : url.includes("/kv/")
                    ? { value: keep, version: 1 }
                    : url.includes("summary")
                      ? discussion
                      : [];
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, data, meta: { hasMore: false, nextCursor: null } }));
    return;
  }
  const asset = /^\/(?:assets|icons)\/[\w.-]+$/.test(url);
  const path = asset ? url : useNative ? "/native.html" : "/index.html";
  res.writeHead(200, {
    "content-type": path.endsWith("js")
      ? "application/javascript"
      : path.endsWith("css")
        ? "text/css"
        : path.endsWith("svg")
          ? "image/svg+xml"
          : "text/html; charset=utf-8",
    "content-security-policy": "frame-src 'none'; object-src 'none'; base-uri 'self'",
  });
  res.end(readFileSync(join(useNative ? process.env.TEST_NATIVE_DIR : process.env.TEST_WEB, path)));
});
for (const server of [site, trap]) {
  await listenProbe(server, server === site ? 50 : 52);
}
const base = `http://127.0.0.1:${site.address().port}`;
const browser =
  process.env.BROWSER_BIN ??
  [
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
  ].find(existsSync);
const debugPort = testPort(51);
const child = spawn(
  browser,
  [
    "--headless=new",
    "--no-proxy-server",
    "--host-resolver-rules=MAP app.example.test 127.0.0.1, MAP auth.example.test 127.0.0.1, MAP git.example.test 127.0.0.1, EXCLUDE localhost, EXCLUDE 127.0.0.1, MAP * ~NOTFOUND",
    `--ignore-certificate-errors-spki-list=${process.env.TEST_SPKI}`,
    "--disable-background-networking",
    "--disable-sync",
    "--no-first-run",
    "--password-store=basic",
    "--use-mock-keychain",
    "--no-default-browser-check",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--disable-breakpad",
    "--disable-crash-reporter",
    "--disable-extensions",
    "--disable-component-update",
    "--no-service-autorun",
    "--edge-skip-compat-layer-relaunch",
    "--disable-features=msForceBrowserSignIn,Translate,MediaRouter,OptimizationHints",
    `--remote-debugging-port=${debugPort}`,
    `--user-data-dir=${profile}`,
    "about:blank",
  ],
  { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] },
);
let spawnError = null;
child.on("error", (err) => {
  spawnError = err;
});
let launchPhase = true;
let launchStderr = "";
let stderrPort = null;
child.stderr?.setEncoding("utf8");
child.stderr?.on("data", (chunk) => {
  if (!launchPhase) return;
  launchStderr = (launchStderr + chunk).slice(-8192);
  if (!stderrPort) {
    const match = launchStderr.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
    if (match) {
      const parsed = Number(match[1]);
      if (parsed > 0 && parsed <= 65535) stderrPort = parsed;
    }
  }
});
let ws;
let step = "launch";
try {
  const poll = async (fn, limit = step === "production session" ? 750 : 150) => {
    for (let i = 0; i < limit; i++) {
      const result = await fn();
      if (result) return result;
      await sleep(60);
    }
    if (step === "launch" && launchStderr.trim()) console.error(launchStderr.trim());
    throw Error(`timeout ${step}`);
  };
  const port = await poll(async () => {
    if (spawnError) throw spawnError;
    if (child.exitCode !== null || child.signalCode !== null) {
      if (child.stderr && !child.stderr.readableEnded) {
        const ac = new AbortController();
        await Promise.race([
          new Promise((resolve) => child.stderr.once("end", resolve)),
          sleep(100, undefined, { signal: ac.signal }).catch(() => {}),
        ]);
        ac.abort();
      }
      const detail = launchStderr.trim();
      throw Error(
        `browser exited during launch (code=${child.exitCode}, signal=${child.signalCode})${detail ? `\n${detail}` : ""}`,
      );
    }
    let candidatePort = debugPort;
    if (!candidatePort) {
      try {
        const line = readFileSync(join(profile, "DevToolsActivePort"), "utf8")
          .split(/\r?\n/)[0]
          ?.trim();
        if (line && /^\d+$/.test(line)) {
          const parsed = Number(line);
          if (parsed > 0 && parsed <= 65535) candidatePort = parsed;
        }
      } catch {
        /* DevToolsActivePort may not exist yet */
      }
      if (!candidatePort && stderrPort) candidatePort = stderrPort;
    }
    if (!candidatePort) return null;
    try {
      const response = await fetch(`http://127.0.0.1:${candidatePort}/json/list`, {
        signal: AbortSignal.timeout(1000),
      });
      if (!response.ok) return null;
      const list = await response.json();
      return Array.isArray(list) && list.some((page) => page.type === "page")
        ? candidatePort
        : null;
    } catch {
      return null;
    }
  }, 750);
  const pages = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  ws = new WebSocket(pages.find((p) => p.type === "page").webSocketDebuggerUrl);
  await once(ws, "open");
  launchPhase = false;
  launchStderr = "";
  let id = 0;
  let frame;
  let session;
  const attached = new Set();
  let blocked = 0;
  let egressIntercept = false;
  let enableEgressFetch = () => Promise.resolve();
  const calls = new Map();
  const network = [];
  ws.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    const p = message.params;
    if (message.method === "Target.attachedToTarget" && p.targetInfo.type !== "iframe")
      void send("Runtime.runIfWaitingForDebugger", {}, p.sessionId).catch(() => {});
    if (message.method === "Target.attachedToTarget" && p.targetInfo.type === "iframe") {
      attached.add(p.sessionId);
      if (!session) session = p.sessionId;
      void send("Network.enable", {}, p.sessionId).catch(() => {});
      if (egressIntercept) {
        void enableEgressFetch(p.sessionId).then(() =>
          send("Runtime.runIfWaitingForDebugger", {}, p.sessionId).catch(() => {}),
        );
      } else {
        void send("Runtime.runIfWaitingForDebugger", {}, p.sessionId).catch(() => {});
      }
    }
    if (message.method === "Target.detachedFromTarget") {
      attached.delete(p.sessionId);
      if (session === p.sessionId) session = [...attached].at(-1);
    }
    if (message.method === "Fetch.requestPaused") {
      const requestUrl = String(p.request?.url ?? "");
      if (requestUrl.startsWith("https://api.vendor.test/")) {
        void send(
          "Fetch.fulfillRequest",
          {
            requestId: p.requestId,
            responseCode: 302,
            responsePhrase: "Found",
            responseHeaders: [
              { name: "Location", value: "https://api.vendor.test/v1/next" },
              { name: "Access-Control-Allow-Origin", value: "*" },
            ],
          },
          message.sessionId,
        ).catch(() => {});
      } else {
        void send("Fetch.continueRequest", { requestId: p.requestId }, message.sessionId).catch(
          () => {},
        );
      }
      return;
    }
    if (
      !message.sessionId &&
      message.method === "Runtime.executionContextCreated" &&
      p.context.auxData?.isDefault &&
      p.context.origin !== base
    )
      frame = p.context.id;
    if (message.method === "Runtime.executionContextDestroyed" && p.executionContextId === frame)
      frame = undefined;
    if (!message.sessionId && message.method === "Runtime.executionContextsCleared")
      frame = undefined;
    if (message.method === "Network.requestWillBeSent") network.push(p.request.url);
    if (message.method === "Network.loadingFailed" && p.blockedReason) blocked++;
    if (message.method === "Runtime.exceptionThrown")
      console.error("Unexpected browser runtime error");
    if (message.id) {
      calls.get(message.id)?.(message);
      calls.delete(message.id);
    }
  };
  const send = (method, params, sessionId) =>
    new Promise((resolve, reject) => {
      const n = ++id;
      const timer = setTimeout(() => {
        calls.delete(n);
        reject(Error(`CDP timeout ${step} ${method}`));
      }, 48000);
      calls.set(n, (r) => {
        clearTimeout(timer);
        return r.error ? reject(Error(r.error.message)) : resolve(r.result);
      });
      ws.send(JSON.stringify({ method, params, id: n, sessionId }));
    });
  enableEgressFetch = (sessionId) =>
    send(
      "Fetch.enable",
      { patterns: [{ urlPattern: "https://api.vendor.test/*", requestStage: "Request" }] },
      sessionId,
    ).catch(() => {});
  for (const domain of ["Page", "Runtime", "Network"]) await send(`${domain}.enable`);
  await send("Target.setAutoAttach", {
    autoAttach: true,
    waitForDebuggerOnStart: true,
    flatten: true,
  });
  const evaluate = async (expression, contextId, sessionId) => {
    const r = await send(
      "Runtime.evaluate",
      {
        expression,
        contextId,
        returnByValue: true,
        awaitPromise: true,
        allowUnsafeEvalBlockedByCSP: false,
      },
      sessionId,
    );
    if (r.exceptionDetails) throw Error(`${step} ${r.exceptionDetails.text}`);
    return r.result.value;
  };
  const guest = (expr) =>
    session
      ? evaluate(expr, undefined, session)
      : frame
        ? evaluate(expr, frame)
        : Promise.resolve(false);
  const click = (text) =>
    evaluate(
      `[...document.querySelectorAll("button")].find(b=>b.innerText.includes(${JSON.stringify(text)})).click()`,
    );
  await send("Page.addScriptToEvaluateOnNewDocument", {
    source: `
window.revoked=0
const revoke=URL.revokeObjectURL.bind(URL)
URL.revokeObjectURL=u=>{revoked++;revoke(u)}
if(self===top){
window.boots=[]
window.transfers=0
const Channel=MessageChannel
window.MessageChannel=class extends Channel{constructor(){super();this.port1.addEventListener("message",e=>{if(e.data?.type==="ready")transfers++})}}
addEventListener("message",e=>{if(e.data?.type==="boot"){boots.push(e.data);if(location.search==="?expire")e.stopImmediatePropagation()}})
}`,
  });
  const navigate = async (path) => {
    attached.clear();
    session = frame = undefined;
    await send("Page.navigate", { url: base + path });
    await poll(() =>
      evaluate(
        `location.href===${JSON.stringify(base + path)}&&document.readyState==='complete'`,
      ).catch(() => false),
    );
  };
  step = "production session";
  await sessions({ send, evaluate, poll, profile });
  step = "lobby";
  await navigate("/");
  await poll(() => evaluate('document.body.innerText.includes("Test Room")'));
  assert(!network.some((p) => /guest-runtime|password-|\/bundle|\/assets\/miniapps/.test(p)));
  const press = async (key, code) => {
    for (const type of ["keyDown", "keyUp"])
      await send("Input.dispatchKeyEvent", {
        type,
        key,
        code: key,
        windowsVirtualKeyCode: code,
        ...(type === "keyDown" && key === "Enter" ? { text: "\r", unmodifiedText: "\r" } : {}),
      });
  };
  const themeState = `(()=>{const e=document.querySelector(".dh-surface");const s=getComputedStyle(e);
    return [e.dataset.theme,...["colorBrandBackground","colorNeutralBackground1","colorNeutralForeground1","fontFamilyBase","borderRadiusMedium","shadow4"].map(k=>s.getPropertyValue("--"+k).trim())]})()`;
  async function settings(section) {
    const value = JSON.stringify(`settings-${section}`);
    await poll(() =>
      evaluate(`(() => {
        const id = ${value};
        const tab = document.getElementById("tab-" + id);
        if (tab) {
          tab.click();
          return true;
        }
        const select = document.querySelector('select[aria-label="设置分区"]');
        if (!select || !Array.from(select.options).some(option => option.value === id)) return false;
        select.value = id;
        select.dispatchEvent(new Event("change", { bubbles: true }));
        return true;
      })()`),
    );
    await poll(() =>
      evaluate(`(() => {
        const id = ${value};
        const tab = document.getElementById("tab-" + id);
        const select = document.querySelector('select[aria-label="设置分区"]');
        return (tab ? tab.getAttribute("aria-selected") === "true" : select?.value === id)
          && !!document.getElementById("panel-" + id)?.getClientRects().length;
      })()`),
    );
  }
  async function chooseTheme(mode) {
    await settings("appearance");
    await evaluate(`document.querySelector('input[type=radio][value="${mode}"]').click()`);
    await poll(() => evaluate(`document.documentElement.dataset.theme==="${mode}"`));
  }
  await navigate("/account");
  const colors = new Set();
  for (const mode of ["light", "dark", "highContrast", "light"]) {
    await chooseTheme(mode);
    colors.add((await evaluate(themeState)).slice(1, 4).join());
  }
  assert.equal(colors.size, 3);
  const report = (key) =>
    guest(`JSON.parse(document.body.dataset[${JSON.stringify(key)}] ?? "null")`);
  async function pressGuestButton(id) {
    const frame = await evaluate(
      'document.querySelector("iframe").getBoundingClientRect().toJSON()',
    );
    const button = await guest(
      `document.getElementById(${JSON.stringify(id)}).getBoundingClientRect().toJSON()`,
    );
    const x = frame.x + button.x + button.width / 2;
    const y = frame.y + button.y + button.height / 2;
    for (const type of ["mousePressed", "mouseReleased"])
      await send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 });
  }
  async function rendered() {
    await poll(() =>
      guest(
        '!!document.querySelector("#portal")&&document.querySelector("img")?.naturalWidth===1',
      ).catch(() => false),
    );
    assert.equal(
      await evaluate('document.querySelector("iframe").getAttribute("sandbox")'),
      "allow-scripts",
    );
    assert(
      await guest(
        `(()=>{const e=document.querySelector("#probe-style"),s=getComputedStyle(e);return s.display==="grid"&&s.gap==="12px"&&s.padding==="16px"&&s.fontSize==="14px"&&s.fontWeight==="600"&&s.alignItems==="center"&&!!e.querySelector("svg path")})()`,
      ),
    );
    const state = await evaluate(themeState);
    assert(state.slice(1).every(Boolean));
    assert.match(state[4], /Microsoft YaHei UI.*PingFang SC/);
    assert.deepEqual(await report("firstTheme"), state.slice(0, 2));
    assert.deepEqual(await guest(themeState), state);
    const sandbox = await evaluate("location.search.includes('sandbox')");
    if (sandbox) await guest('document.getElementById("share").click()');
    else await pressGuestButton("share");
    await poll(
      async () =>
        !!(await report("share")) || evaluate('document.body.innerText.includes("分享到加密公屏")'),
    );
    if (!sandbox) {
      assert.equal(await report("share"), null);
      await evaluate(
        'Array.from(document.querySelectorAll("button")).find(b=>b.innerText==="取消").click()',
      );
    }
    await poll(() => report("share"));
    assert.equal(
      await report("share"),
      sandbox ? "SHARE_FORBIDDEN_UNPUBLISHED" : "SHARE_CANCELLED",
    );
    assert.equal(await guest("typeof __DAYDREAM_BRIDGE__"), "undefined");
    assert(
      await guest(
        '(()=>{try{parent.document;return false}catch{return window.open("about:blank")===null}})()',
      ),
    );
  }
  step = "official";
  await navigate("/app/probe");
  await rendered();
  step = "protocol boundary";
  await poll(() =>
    guest(
      "!!document.body.dataset.boundary&&!!document.body.dataset.capabilityGate&&!!document.body.dataset.errorPropagation",
    ).catch(() => false),
  );
  const boundary = await report("boundary");
  assert.equal(boundary.protocol, 3);
  assert.equal(boundary.sdkVersion, "3.1.0");
  assert.equal(boundary.appSlug, "probe");
  assert.equal(boundary.launchType, "object");
  assert(Array.isArray(boundary.launchKeys));
  assert(["desktop", "tablet", "mobile"].includes(boundary.formFactor));
  assert.equal(boundary.hasSafeArea, true);
  assert.equal(boundary.visible, true);
  for (const capability of ["kv.storage", "files.upload", "net.egress"])
    assert(boundary.capabilities.includes(capability), capability);
  const capabilityGate = await report("capabilityGate");
  assert.equal(capabilityGate.ok, false);
  assert.equal(capabilityGate.isDaydream, true);
  assert.equal(capabilityGate.code, "PERMISSION_DENIED");
  const errorPropagation = await report("errorPropagation");
  assert.equal(errorPropagation.ok, false);
  assert.equal(errorPropagation.isDaydream, true);
  assert.equal(errorPropagation.code, "VALIDATION_FAILED");
  step = "live themes";
  await send("Emulation.setEmulatedMedia", {
    features: [{ name: "forced-colors", value: "active" }],
  });
  await poll(() =>
    evaluate(
      'matchMedia("(forced-colors: active)").matches&&document.documentElement.dataset.theme==="highContrast"',
    ),
  );
  await poll(() => guest('document.documentElement.dataset.theme==="highContrast"'));
  assert.deepEqual(await guest(themeState), await evaluate(themeState));
  assert.equal((await report("firstTheme"))[0], "light");
  assert.equal(await evaluate("transfers"), 1);
  await send("Emulation.setEmulatedMedia", { features: [] });
  await poll(() => guest('document.documentElement.dataset.theme==="light"'));
  for (const width of [360, 767, 768, 1280]) {
    step = `chat entry ${width}x800`;
    const mobile = width < 768;
    await send("Emulation.setDeviceMetricsOverride", {
      width,
      height: 800,
      deviceScaleFactor: 1,
      mobile,
    });
    await send("Emulation.setSafeAreaInsetsOverride", { insets: { bottom: 24 } });
    await poll(() =>
      evaluate(
        `innerWidth===${width}&&innerHeight===800&&document.documentElement.scrollWidth<=innerWidth`,
      ),
    );
    assert(
      await evaluate("!!document.querySelector('[aria-label=\"打开加密公屏\"]')?.offsetWidth"),
    );
    assert(!(await evaluate('!!document.querySelector(".fui-OverlayDrawer")')));
  }
  await send("Emulation.setSafeAreaInsetsOverride", { insets: {} });
  await send("Emulation.clearDeviceMetricsOverride");
  console.log(
    "Fluent appearance settings, fonts, 360px, forced colors, initial and live guest tokens verified",
  );
  const policy = await guest(
    'document.querySelector("meta[http-equiv=Content-Security-Policy]").content',
  );
  assert.equal(
    await guest(
      "(()=>{try{new WebAssembly.Module(new Uint8Array([0,97,115,109,1,0,0,0]));return true}catch{return false}})()",
    ),
    false,
  );
  for (const item of ["connect-src 'none'", "form-action 'none'", "worker-src 'none'"])
    assert(policy.includes(item));
  assert(!policy.includes("unsafe-eval"));
  assert.equal(
    await guest('(()=>{try{Function("return true")();return false}catch{return true}})()'),
    true,
  );
  const nonce = await evaluate("boots[0].bootNonce");
  assert.match(nonce, /^[a-f0-9]{32}$/);
  assert(!(await evaluate('document.querySelector("iframe").srcdoc.includes("probe-style")')));
  await guest(`parent.postMessage({type:"boot",bootNonce:${JSON.stringify(nonce)}},"*")`);
  await evaluate(
    `(()=>{const f=document.createElement("iframe");f.sandbox="allow-scripts";f.srcdoc='<script>parent.postMessage('+JSON.stringify(boots[0])+',"*")<\\/script>';document.body.append(f)})()`,
  );
  await sleep(180);
  assert.equal(await evaluate("transfers"), 1);
  await evaluate('document.querySelectorAll("iframe")[1].remove()');
  step = "theme and blob";
  await guest(
    "window.revoked=0;window.originalRevoke=URL.revokeObjectURL.bind(URL);URL.revokeObjectURL=u=>{revoked++;originalRevoke(u)};true",
  );
  const before = await guest("revoked");
  await guest('document.getElementById("hide").click();document.getElementById("submit").click()');
  await poll(() => writes.length && guest(`revoked>${before}`));
  assert.equal(writes[0]["x-daydream-caller-scope"], "probe");
  assert.equal(await guest('document.getElementById("submit").innerText'), "ok1");
  step = "egress broker";
  egressIntercept = true;
  await enableEgressFetch();
  for (const sessionId of attached) await enableEgressFetch(sessionId);
  await pressGuestButton("network");
  await poll(() =>
    evaluate('[...document.querySelectorAll("button")].some(b=>b.innerText.trim()==="仅本次允许")'),
  );
  await evaluate(
    '[...document.querySelectorAll("button")].find(b=>b.innerText.trim()==="仅本次允许").click()',
  );
  await poll(() => report("net"));
  const netResult = await report("net");
  assert.equal(netResult.ok, false);
  assert.equal(netResult.isDaydream, true);
  assert.equal(netResult.code, "NET_REDIRECT_BLOCKED");
  assert.equal(netResult.retryable, false);
  await poll(() =>
    evaluate(
      `(()=>{const f=[...document.querySelectorAll("iframe")].find(x=>x.title==="egress-broker");return !!f})()`,
    ),
  );
  const broker = await evaluate(
    `(()=>{const f=[...document.querySelectorAll("iframe")].find(x=>x.title==="egress-broker");const match=/Content-Security-Policy" content="([^"]*)"/.exec(f.srcdoc);return {sandbox:f.getAttribute("sandbox"),csp:match?match[1]:""}})()`,
  );
  assert.equal(broker.sandbox, "allow-scripts");
  assert.match(broker.csp, /^default-src 'none';/);
  assert.match(broker.csp, /connect-src https:\/\/api\.vendor\.test;/);
  assert.match(broker.csp, /form-action 'none'/);
  assert.match(broker.csp, /frame-src 'none'/);
  assert.match(broker.csp, /worker-src 'none'/);
  assert(!broker.csp.includes("*"));
  assert(!broker.csp.includes("unsafe-eval"));
  egressIntercept = false;
  step = "blocked requests";
  for (const origin of [base, `http://127.0.0.1:${trap.address().port}`]) {
    const path = `${origin}/denied`;
    await guest(
      `(()=>{const url=${JSON.stringify(path)};fetch(url).catch(()=>{});new Image().src=url;const a=document.createElement('a');a.href=url;a.click();const form=document.createElement('form');form.action=url;document.body.append(form);form.submit();location.href=url})()`,
    );
    await sleep(250);
    assert.deepEqual(unauthorized, []);
    if (!(await evaluate('!!document.querySelector("iframe")'))) {
      await click("重新加载");
      await rendered();
    }
  }
  step = "second load";
  await evaluate('document.querySelector("iframe").srcdoc="<p>closed</p>"');
  await poll(() =>
    evaluate('!document.querySelector("iframe")&&document.body.innerText.includes("重新加载")'),
  );
  await click("重新加载");
  await rendered();
  assert.notEqual(await evaluate("boots.at(-1).bootNonce"), nonce);
  assert.equal(await guest('document.getElementById("submit").innerText'), "ok0");
  step = "crash";
  await guest('window.dispatchEvent(new ErrorEvent("error"))');
  await poll(() => evaluate('!document.querySelector("iframe")'));
  await click("重新加载");
  await rendered();
  step = "timeout";
  await navigate("/app/probe?expire");
  await poll(() => evaluate('boots.length>0&&!document.querySelector("iframe")'));
  assert.equal(await evaluate("transfers"), 0);
  const importFiles = (invalid = false) =>
    evaluate(
      `(()=>{const list=new DataTransfer();for(const [s,n] of JSON.parse(window.inputs))list.items.add(new File([${invalid}&&n==="manifest.json"?s.replace("Test Room",String.fromCodePoint(0x1f375)):s],n));const el=document.querySelector("input[multiple]");el.files=list.files;el.dispatchEvent(new Event("change",{bubbles:true}))})()`,
    );
  const enabled = (text) =>
    evaluate(
      `[...document.querySelectorAll("button")].some(b=>b.innerText===${JSON.stringify(text)}&&!b.disabled)`,
    );
  const account = async () => {
    await evaluate('document.querySelector("[aria-label=关闭小程序返回大堂]").click()');
    await poll(() => evaluate('!!document.querySelector("[aria-label=打开成员设置]")'));
    await evaluate('document.querySelector("[aria-label=打开成员设置]").click()');
    await settings("developer");
    await poll(() => enabled("清空沙盒数据重测"));
  };
  for (const single of [true, false]) {
    step = `local ${single ? "single" : "triple"}`;
    await navigate("/account");
    await settings("developer");
    await poll(() => evaluate('document.body.innerText.includes("开发者模式")'));
    await evaluate(
      'if(!document.querySelector("input[type=file][multiple]"))[...document.querySelectorAll("label")].find(l=>l.innerText.includes("开发者模式")).click()',
    );
    const files = single
      ? [[JSON.stringify(portable), "probe.ddapp.json"]]
      : [
          [official.manifest, "manifest.json"],
          [code, "entry.js"],
          [css, "style.css"],
        ];
    const data = JSON.stringify(files);
    await evaluate('window.inputs=""');
    for (let i = 0; i < data.length; i += 8192)
      await evaluate(`window.inputs+=${JSON.stringify(data.slice(i, i + 8192))};true`);
    if (!single) {
      const before = partitionReads;
      await importFiles(true);
      await poll(() => evaluate('document.body.innerText.includes("导入失败")'));
      assert.equal(partitionReads, before);
    }
    await importFiles();
    await poll(() =>
      evaluate('[...document.querySelectorAll("button")].some(b=>b.innerText==="开发沙盒")'),
    );
    const bundles = requests.filter((s) => s.includes("/catalog/packages/")).length;
    await click("开发沙盒");
    await rendered();
    assert.equal(await evaluate('!!document.querySelector("header")'), !single);
    assert.equal(requests.filter((s) => s.includes("/catalog/packages/")).length, bundles);
    const count = writes.length;
    await guest('document.getElementById("submit").click()');
    await poll(() => writes.length > count);
    assert.equal(writes.at(-1)["x-daydream-caller-scope"], key);
    assert.equal(writes.at(-1)["x-daydream-sandbox-gen"], "1");
    await evaluate('document.querySelector("[aria-label=关闭小程序返回大堂]").click()');
    await poll(() => evaluate('!document.querySelector("iframe")'));
    await evaluate('document.querySelector("[aria-label=打开成员设置]").click()');
    await chooseTheme(single ? "dark" : "light");
    await settings("developer");
    await click("开发沙盒");
    await rendered();
    assert.equal(
      await guest('document.documentElement.classList.contains("dark")'),
      await evaluate('document.documentElement.classList.contains("dark")'),
    );
  }
  await account();
  step = "dialog focus";
  await evaluate(
    `window.openerButton=[...document.querySelectorAll("button")].find(b=>b.innerText==="清空沙盒数据重测");openerButton.focus()`,
  );
  assert(await evaluate("document.activeElement===openerButton"));
  await press("Enter", 13);
  await poll(() => enabled("确认清空"));
  await poll(() => evaluate('!!document.activeElement.closest("[role=alertdialog]")'));
  assert(
    await evaluate(`(()=>{const d=document.querySelector("[role=alertdialog]");const r=d.getBoundingClientRect();
    window.firstControl=document.activeElement;
    return d.classList.contains("fui-DialogSurface")&&!document.querySelector("#root").contains(d)&&d.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2))})()`),
  );
  step = "dialog Tab";
  await press("Tab", 9);
  await poll(() =>
    evaluate(
      `(()=>{const a=document.activeElement,s=getComputedStyle(a);return a!==firstControl&&!!a.closest("[role=alertdialog]")&&a.matches(":focus-visible")&&(s.outlineStyle!=="none"||getComputedStyle(a,"::after").borderTopStyle!=="none")})()`,
    ),
  );
  step = "dialog restore";
  await click("取消");
  await poll(() =>
    evaluate(
      '!document.querySelector("[role=alertdialog]")&&document.activeElement===openerButton',
    ),
  );
  console.log("Fluent dialog portal, top hit, keyboard focus and restoration verified");
  const samePage = await evaluate("performance.timeOrigin");
  for (const mode of ["competing", "expired", "lost", "pending"]) {
    step = `clear ${mode}`;
    scenario = mode;
    const previous = generation;
    if (mode === "competing") {
      generation++;
      keep = 73;
    }
    const start = deletes.length;
    const queries = partitionReads;
    await click("清空沙盒数据重测");
    await poll(() => enabled("确认清空"));
    assert.equal(deletes.length, start);
    await click("确认清空");
    await poll(() => deletes.length === start + 1);
    if (mode !== "competing") {
      await poll(() => enabled("重试清空"));
      await click("重试清空");
      await poll(() => deletes.length === start + 2);
      assert.deepEqual(deletes[start], deletes[start + 1]);
    }
    assert.equal(deletes[start].expected, previous);
    if (start) assert.notEqual(deletes[start].opId, deletes[start - 1].opId);
    if (mode === "competing" || mode === "expired") {
      await poll(() => enabled("同步最新分区状态"));
      assert(!(await enabled("开发沙盒")));
      assert.equal(partitionReads, queries);
      await click("同步最新分区状态");
    }
    await poll(() => enabled("开发沙盒"));
    assert.equal(partitionReads, queries + 1);
    assert.equal(deletes.length, start + (mode === "competing" ? 1 : 2));
    assert(await enabled("卸载本地测试包"));
    assert(await enabled("清空沙盒数据重测"));
    assert.equal(keep, mode === "pending" ? 0 : 73);
    const oldNonce = await evaluate("boots.at(-1).bootNonce");
    await click("开发沙盒");
    await rendered();
    await poll(() => sandboxReads.at(-1) === generation);
    assert.notEqual(await evaluate("boots.at(-1).bootNonce"), oldNonce);
    await account();
    await importFiles();
    await poll(() => partitionReads === queries + 2);
    assert.equal(await evaluate("performance.timeOrigin"), samePage);
  }
  await click("卸载本地测试包");
  await poll(async () => !(await enabled("开发沙盒")));
  assert.equal(deletes.length, 7);
  // The retired JS token bridge cannot initialize the packaged v2 host.
  step = "legacy bridge";
  useNative = true;
  await send("Page.addScriptToEvaluateOnNewDocument", {
    source:
      "window.calls=[];window.__DAYDREAM_BRIDGE__=new Proxy({},{get(_,key){calls.push(String(key));return ()=>{throw Error()}}})",
  });
  const beforeNative = requests.filter((s) => s.startsWith("/api/")).length;
  await navigate("/native.html");
  await poll(() => evaluate('document.body.innerText.includes("无法验证原生宿主")'));
  assert.deepEqual(await evaluate("window.calls"), []);
  assert.equal(requests.filter((s) => s.startsWith("/api/")).length, beforeNative);
  assert.deepEqual(unauthorized, []);
  console.log((await send("Browser.getVersion")).product, {
    legacyBlocked: true,
    clearRecovery: ["competing", "expired", "lost", "pending"],
    blocked,
    unauthorized: unauthorized.length,
    transfers: 1,
    timeout: true,
    reload: true,
    localFormats: 2,
    portal: true,
    blob: true,
    themes: true,
    styles: "11/11",
    svg: true,
  });
} catch (e) {
  console.error(step, requests.slice(-7));
  throw e;
} finally {
  ws?.close();
  try {
    child.kill();
  } catch {}
  if (!spawnError && child.exitCode === null && child.signalCode === null) {
    const exited = new Promise((resolve) => child.once("exit", () => resolve("exit")));
    const ac = new AbortController();
    const outcome = await Promise.race([
      exited,
      sleep(2000, "timeout", { signal: ac.signal }).catch(() => "aborted"),
    ]);
    ac.abort();
    if (outcome === "timeout" && child.exitCode === null && child.signalCode === null) {
      try {
        child.kill("SIGKILL");
      } catch {}
      if (child.exitCode === null && child.signalCode === null) {
        const killAc = new AbortController();
        await Promise.race([
          exited,
          sleep(2000, "timeout", { signal: killAc.signal }).catch(() => "aborted"),
        ]);
        killAc.abort();
      }
    }
  }
  for (const server of [site, trap]) {
    server.closeAllConnections();
    server.close();
  }
  await sleep(250);
  rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
}
