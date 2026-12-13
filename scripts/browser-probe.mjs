import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { bundleMeta, describePlugin, registryDigest } from "../packages/contracts/dist/index.js";

import { compileBox } from "./plugin-build.mjs";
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
const imageId = crypto.randomUUID();
const key = `sbx-${"a".repeat(32)}`;
const classes =
  "grid p-4 gap-3 text-sm font-semibold bg-card text-foreground rounded-xl dark:bg-primary md:grid-cols-2 items-center";
const source = `import * as R from "react"
import * as DOM from "react-dom"
import * as SDK from "@daydream/sdk"
import {Heart} from "lucide-react"
let counter=0
export default function Room(){
 const [count,set]=R.useState(0)
 const [show,toggle]=R.useState(true)
 const kv=SDK.useMiniAppKV("probe",{defaultValue:null})
 return R.createElement("form",{onSubmit:e=>{e.preventDefault();set(++counter);kv.setValue(counter)}},
 R.createElement("div",{id:"probe-style",className:"${classes}"},R.createElement(Heart,{strokeWidth:1.75})),
 R.createElement("button",{id:"submit"},"ok"+count),
 R.createElement("button",{type:"button",id:"hide",onClick:()=>toggle(false)},"hide"),
 show&&R.createElement(SDK.AuthenticatedImage,{src:"/api/v1/files/${imageId}",alt:"probe"}),
 DOM.createPortal(R.createElement("span",{id:"portal"},"portal"),document.body))
}`;
async function compileFixture() {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "ui-")));
  const entry = join(dir, "index.tsx");
  try {
    writeFileSync(entry, source);
    writeFileSync(
      join(dir, "style.css"),
      "body{color:rgb(12, 13, 14)} .dark body{color:rgb(200, 201, 202)}",
    );
    const result = await compileBox({ dir, sources: [entry], deps: [] });
    for (const token of classes.split(" "))
      assert(result.css.includes(`.${token.replaceAll(":", "\\:")}`), token);
    return result;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const { code, css } = await compileFixture();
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
  });
  return { manifest, code, css, item: await describePlugin(manifest, code, css) };
};
const official = await fixture("standard");
const portable = await fixture("immersive");
const registry = { apiVersion: 1, generatedAt: new Date().toISOString(), plugins: [official.item] };
registry.registryContentSha256 = await registryDigest(registry);
function installNativeBridge(member, rooms) {
  if (self !== top) return;
  const params = new URLSearchParams(location.search);
  const mode = params.get("native");
  if (!mode) return;
  const peer = params.has("peer");
  if (peer && (mode.startsWith("encoding") || mode.startsWith("notify")))
    member.avatarFileId = crypto.randomUUID();
  // Model a single native profile, independent of each tab's session storage.
  const store = sessionStorage;
  const key = "native-test-profile";
  const read = () => JSON.parse(localStorage.getItem(key));
  const write = (destination, connectionGeneration) =>
    localStorage.setItem(
      key,
      JSON.stringify({
        origin: `https://${destination}.invalid`,
        headerName: "X-App",
        connectionGeneration,
      }),
    );
  if (store.mode !== mode) {
    store.clear();
    store.mode = mode;
    store.leaks = "0";
    if (!peer) write("a", 1);
  }
  if (peer && !mode.startsWith("notify")) window.BroadcastChannel = undefined;
  if (peer && mode.startsWith("notify")) {
    const observer = new BroadcastChannel("dh_connection");
    observer.onmessage = ({ data }) => {
      window.lastPhase = data.phase;
    };
  }
  window.received = [];
  window.rejected = [];
  window.trace = [];
  const { removeItem, setItem, getItem } = Storage.prototype;
  Storage.prototype.getItem = function (key) {
    const value = getItem.call(this, key);
    if (key === "dh_session") window.trace.push(value === null ? "null" : "read");
    return value;
  };
  Storage.prototype.removeItem = function (key) {
    if (key === "dh_session") {
      window.trace.push("erase");
      if (mode === "retained") return;
    }
    if (key === "dh_connection_pending") window.trace.push("unlock");
    removeItem.call(this, key);
  };
  Storage.prototype.setItem = function (key, value) {
    if (key === "dh_session_binding") window.trace.push("bind");
    if (key === "dh_session") window.trace.push("issue");
    setItem.call(this, key, value);
  };
  const pause = (stage) =>
    new Promise((resolve) => {
      store.removeItem("pause");
      window.paused = stage;
      window.resume = resolve;
    });
  const encode = Response.prototype.arrayBuffer;
  Response.prototype.arrayBuffer = async function () {
    if (store.pause === "encoding") await pause("encoding");
    return encode.call(this);
  };
  window.__DAYDREAM_BRIDGE__ = {
    supportsExpectedConnection: mode !== "legacy",
    async getConnectionInfo() {
      const snapshot = read();
      window.trace.push("info");
      if (store.pause === "snapshot") await pause("snapshot");
      return snapshot;
    },
    isGateReady() {
      window.trace.push("ready");
      return true;
    },
    async openConnectionSettings() {
      store.fenced = String(!!store.getItem("dh_connection_pending"));
      if (mode.endsWith("cancelled")) return { status: "cancelled" };
      const next = read().connectionGeneration + 1;
      write("b", next);
      if (mode.endsWith("aba")) write("a", next + 1);
      if (mode.endsWith("exception")) throw Error("interrupted");
      if (mode === "undefined") return;
      if (mode.endsWith("interrupted")) return new Promise(() => {});
      if (mode === "falseCancel") return false;
      return { status: "updated" };
    },
    async request({ path, headers, expectedConnection }) {
      if (store.pause === "queued") await pause("queued");
      // Compare and pin in one synchronous step. Only accepted requests see a destination.
      const target = read();
      if (
        !this.isGateReady() ||
        expectedConnection?.connectionGeneration !== target.connectionGeneration ||
        expectedConnection.origin !== target.origin ||
        expectedConnection.headerName !== target.headerName.toLowerCase()
      ) {
        window.rejected.push({ path, generation: expectedConnection?.connectionGeneration });
        return { code: "CONNECTION_CHANGED" };
      }
      const old = headers.authorization === "Bearer sample-a";
      const a = target.connectionGeneration === 1;
      if (!a && old) store.leaks = String(Number(store.leaks) + 1);
      window.received.push({ path, old });
      const me = path.endsWith("/auth/me");
      if (me && store.pause === "reply") await pause("reply");
      const data =
        me || path.endsWith("/members/me")
          ? member
          : path.endsWith("/registry")
            ? rooms
            : path.includes("lobby-meta")
              ? { apps: {}, favorites: [] }
              : [];
      const payload = a
        ? { ok: true, data, meta: { hasMore: false, nextCursor: null } }
        : { ok: false, error: { code: "UNAUTHORIZED", message: "请登录" } };
      return {
        status: a ? 200 : 401,
        headers: {
          "content-type": "application/json",
          ...(a && me ? { "x-daydream-session-token": "sample-a" } : {}),
        },
        body: new TextEncoder().encode(JSON.stringify(payload)).buffer,
      };
    },
  };
}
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
    send(409, { ok: false, error: { code: "CONFLICT_VERSION", message: "分区已更新" } });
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
const site = createServer(async (req, res) => {
  const url = req.url;
  requests.push(url);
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
    if (req.method === "PUT") writes.push(req.headers);
    const data = url.endsWith("/auth/me")
      ? user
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
                  ? { comments: [], reactions: { counts: {}, viewerReacted: [] } }
                  : [];
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, data, meta: { hasMore: false, nextCursor: null } }));
    return;
  }
  const asset = /^\/(?:assets|icons)\/[\w.-]+$/.test(url);
  const path = asset ? url : "/index.html";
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
  res.end(readFileSync(join(useNative ? process.env.TEST_NATIVE_DIR : "apps/web/dist", path)));
});
for (const server of [site, trap]) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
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
const child = spawn(
  browser,
  [
    "--headless=new",
    "--no-proxy-server",
    "--host-resolver-rules=MAP app.example.test 127.0.0.1, EXCLUDE localhost, EXCLUDE 127.0.0.1, MAP * ~NOTFOUND",
    `--ignore-certificate-errors-spki-list=${process.env.TEST_SPKI}`,
    "--disable-background-networking",
    "--disable-sync",
    "--no-first-run",
    "--remote-debugging-port=0",
    `--user-data-dir=${profile}`,
    "about:blank",
  ],
  { windowsHide: true, stdio: "ignore" },
);
let ws;
let step = "launch";
try {
  const poll = async (fn) => {
    for (let i = 0; i < 150; i++) {
      const result = await fn();
      if (result) return result;
      await sleep(60);
    }
    throw Error(`timeout ${step}`);
  };
  const port = await poll(() => {
    try {
      return readFileSync(join(profile, "DevToolsActivePort"), "utf8").split("\n")[0];
    } catch {
      return null;
    }
  });
  const pages = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  ws = new WebSocket(pages.find((p) => p.type === "page").webSocketDebuggerUrl);
  await once(ws, "open");
  let id = 0;
  let frame;
  let session;
  const attached = new Set();
  let blocked = 0;
  const calls = new Map();
  const network = [];
  ws.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    const p = message.params;
    if (message.method === "Target.attachedToTarget" && p.targetInfo.type !== "iframe")
      void send("Runtime.runIfWaitingForDebugger", {}, p.sessionId).catch(() => {});
    if (message.method === "Target.attachedToTarget" && p.targetInfo.type === "iframe") {
      attached.add(p.sessionId);
      session = p.sessionId;
      void send("Network.enable", {}, p.sessionId).catch(() => {});
      void send("Runtime.runIfWaitingForDebugger", {}, p.sessionId).catch(() => {});
    }
    if (message.method === "Target.detachedFromTarget") {
      attached.delete(p.sessionId);
      session = [...attached].at(-1);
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
      }, 15000);
      calls.set(n, (r) => {
        clearTimeout(timer);
        return r.error ? reject(Error(r.error.message)) : resolve(r.result);
      });
      ws.send(JSON.stringify({ method, params, id: n, sessionId }));
    });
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
  async function rendered() {
    await poll(() =>
      guest(
        '!!document.querySelector("#portal")&&document.querySelector("img")?.naturalWidth===1',
      ).catch(() => false),
    );
    assert.equal(
      await evaluate('document.querySelector("iframe").getAttribute("sandbox")'),
      "allow-scripts allow-forms",
    );
    assert(
      await guest(
        `(()=>{const e=document.querySelector("#probe-style"),s=getComputedStyle(e);return s.display==="grid"&&s.gap==="12px"&&s.padding==="16px"&&s.fontSize==="14px"&&s.fontWeight==="600"&&s.alignItems==="center"&&e.querySelector("svg").getAttribute("stroke-width")==="1.75"})()`,
      ),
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
  const policy = await evaluate('document.querySelector("iframe").srcdoc');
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
    await poll(() => enabled("清空沙盒数据重测"));
  };
  for (const single of [true, false]) {
    step = `local ${single ? "single" : "triple"}`;
    await navigate("/account");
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
    const bundles = requests.filter((s) => s.endsWith("/bundle")).length;
    await click("开发沙盒");
    await rendered();
    assert.equal(await evaluate('!!document.querySelector("header")'), !single);
    assert.equal(requests.filter((s) => s.endsWith("/bundle")).length, bundles);
    const count = writes.length;
    await guest('document.getElementById("submit").click()');
    await poll(() => writes.length > count);
    assert.equal(writes.at(-1)["x-daydream-caller-scope"], key);
    assert.equal(writes.at(-1)["x-daydream-sandbox-gen"], "1");
    await evaluate('document.querySelector("[aria-label=关闭小程序返回大堂]").click()');
    await poll(() => evaluate('!document.querySelector("iframe")'));
    await evaluate('document.querySelector("[aria-label^=切换至]").click()');
    await click("开发沙盒");
    await rendered();
    assert.equal(
      await guest('document.documentElement.classList.contains("dark")'),
      await evaluate('document.documentElement.classList.contains("dark")'),
    );
  }
  await account();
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
  useNative = true;
  const bridgeScript = {
    source: `(${installNativeBridge.toString()})(${JSON.stringify(user)},${JSON.stringify(registry)})`,
  };
  await send("Page.addScriptToEvaluateOnNewDocument", bridgeScript);
  const openPanel = async (mode) => {
    await click("修改服务端连接设置");
    await poll(() => enabled("继续设置"));
    await click("继续设置");
    await poll(() => evaluate("sessionStorage.fenced"));
    assert.equal(await evaluate("sessionStorage.fenced"), "true");
    const cancelled = mode.endsWith("cancelled");
    const locked = ["exception", "interrupted", "undefined", "falseCancel", "retained"].some(
      (kind) => mode.endsWith(kind),
    );
    if (!locked) await poll(() => evaluate('!sessionStorage.getItem("dh_connection_pending")'));
    else if (!mode.endsWith("interrupted"))
      await poll(() => evaluate('document.body.innerText.includes("连接仍被锁定")'));
    const generation = cancelled ? 1 : mode.endsWith("aba") ? 3 : 2;
    assert.equal(
      await evaluate(
        'JSON.parse(localStorage.getItem("native-test-profile")).connectionGeneration',
      ),
      generation,
    );
    if (!locked && !cancelled) {
      const trace = await evaluate("window.trace.join(',')");
      assert.match(trace, /erase,null,.*?info,bind,ready,unlock/);
      assert.equal(await evaluate('sessionStorage.getItem("dh_session")'), null);
      assert.equal(
        await evaluate("sessionStorage.dh_session_binding"),
        `https://${generation === 3 ? "a" : "b"}.invalid\nx-app\n${generation}`,
      );
    }
    return { locked, cancelled };
  };
  const reloads = {};
  for (const mode of [
    "exception",
    "undefined",
    "interrupted",
    "retained",
    "falseCancel",
    "updated",
    "cancelled",
  ]) {
    step = `native ${mode}`;
    await navigate(`/account?native=${mode}`);
    await poll(() => enabled("修改服务端连接设置"));
    assert.equal(await evaluate("sessionStorage.dh_session"), "sample-a");
    const { locked, cancelled } = await openPanel(mode);
    if (["interrupted", "retained"].includes(mode))
      assert.equal(await evaluate("sessionStorage.dh_session"), "sample-a");
    const time = await evaluate("performance.timeOrigin");
    await evaluate("location.reload()");
    await poll(() =>
      evaluate(
        `performance.timeOrigin!==${time}&&document.readyState==="complete"&&document.body.innerText.includes("修改服务端连接设置")`,
      ).catch(() => false),
    );
    const received = await evaluate("window.received");
    if (locked) {
      assert.deepEqual(received, []);
      assert(await evaluate("!!sessionStorage.dh_connection_pending"));
      assert(!(await evaluate('window.trace.includes("read")')));
    } else {
      assert.deepEqual(received[0], { path: "/api/v1/auth/me", old: cancelled });
      assert.equal(
        await evaluate('sessionStorage.getItem("dh_session")'),
        cancelled ? "sample-a" : null,
      );
    }
    reloads[mode] = await evaluate("Number(sessionStorage.leaks)");
    assert.equal(reloads[mode], 0);
  }
  step = "legacy bridge";
  await navigate("/account?native=legacy");
  await poll(() => evaluate('document.body.innerText.includes("请升级原生客户端")'));
  assert.deepEqual(await evaluate("window.received"), []);
  assert(!(await evaluate('window.trace.includes("read")')));

  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  const peer = (expr) => evaluate(expr, undefined, sessionId);
  await send("Page.enable", {}, sessionId);
  await send("Page.addScriptToEvaluateOnNewDocument", bridgeScript, sessionId);
  const crossPage = {};
  let rejected = 0;
  for (const mode of [
    "after-updated",
    "snapshot-updated",
    "snapshot-exception",
    "snapshot-interrupted",
    "snapshot-cancelled",
    "snapshot-aba",
    "encoding-updated",
    "queued-updated",
    "reply-updated",
    "notify-updated",
    "notify-exception",
    "notify-interrupted",
    "notify-cancelled",
  ]) {
    step = `cross-page ${mode}`;
    const [stage] = mode.split("-");
    const path = `/account?native=${mode}`;
    await navigate(path);
    await poll(() => enabled("修改服务端连接设置"));
    assert.equal(await evaluate("sessionStorage.dh_session"), "sample-a");
    const url = `${base}${path}&peer`;
    await send("Page.navigate", { url }, sessionId);
    await poll(() =>
      peer(
        `location.href===${JSON.stringify(url)}&&document.body.innerText.includes("退出登录")`,
      ).catch(() => false),
    );
    assert.equal(await peer("sessionStorage.dh_session"), "sample-a");
    const start = await peer("performance.timeOrigin");
    if (stage === "encoding") {
      await peer(
        `sessionStorage.pause="encoding";[...document.querySelectorAll("button")].find(b=>b.innerText==="恢复首字头像").click()`,
      );
    } else if (stage !== "after" && stage !== "notify") {
      await peer(`sessionStorage.pause=${JSON.stringify(stage)};location.reload()`);
    }
    if (stage !== "after" && stage !== "notify")
      await poll(() => peer(`window.paused===${JSON.stringify(stage)}`).catch(() => false));
    const { cancelled } = await openPanel(mode);
    if (stage === "after") await peer("location.reload()");
    else if (stage !== "notify") await peer("window.resume()");
    else if (mode === "notify-interrupted" || cancelled) {
      const phase = cancelled ? "cancelled" : "opening";
      await poll(() => peer(`window.lastPhase===${JSON.stringify(phase)}`));
      await peer(
        `window.trace.length=0;[...document.querySelectorAll("button")].find(b=>b.innerText==="恢复首字头像").click()`,
      );
      if (cancelled) {
        await poll(() => peer('window.received.some(r=>r.path.endsWith("/members/me")&&r.old)'));
      } else {
        await poll(() => peer('document.body.innerText.includes("连接设置中")'));
        assert(!(await peer('window.trace.includes("read")')));
        assert(!(await peer('window.received.some(r=>r.path.endsWith("/members/me"))')));
        await peer("location.reload()");
      }
    }
    if (!["encoding", "notify"].includes(stage))
      await poll(() =>
        peer(`performance.timeOrigin!==${start}&&document.readyState==="complete"`).catch(
          () => false,
        ),
      );

    if (cancelled) {
      await poll(() => peer('document.body.innerText.includes("退出登录")'));
      assert.equal(await peer("sessionStorage.dh_session"), "sample-a");
      assert.deepEqual(await peer("window.received[0]"), {
        path: "/api/v1/auth/me",
        old: stage === "snapshot",
      });
    } else {
      await poll(() =>
        peer(
          '!!sessionStorage.dh_connection_pending && document.body.innerText.includes("成员登录")',
        ),
      );
      assert.equal(await peer('sessionStorage.getItem("dh_session")'), null);
      assert(
        !(await peer('window.trace.includes("issue")')) || ["encoding", "notify"].includes(stage),
      );
      if (stage === "after") assert(!(await peer('window.trace.includes("read")')));
      if (stage === "reply")
        assert.deepEqual(await peer("window.received"), [{ path: "/api/v1/auth/me", old: true }]);
      else if (stage === "encoding")
        assert(!(await peer('window.received.some(r=>r.path.endsWith("/members/me"))')));
      else if (stage !== "notify") assert.deepEqual(await peer("window.received"), []);
    }
    const refused = await peer("window.rejected");
    if (["snapshot", "encoding", "queued"].includes(stage) && !cancelled) {
      assert.deepEqual(refused, [
        { path: stage === "encoding" ? "/api/v1/members/me" : "/api/v1/auth/me", generation: 1 },
      ]);
      rejected++;
    } else assert.deepEqual(refused, []);
    crossPage[mode] =
      (await peer("Number(sessionStorage.leaks)")) +
      (await evaluate("Number(sessionStorage.leaks)"));
    assert.equal(crossPage[mode], 0);
  }
  await send("Target.closeTarget", { targetId });
  assert.deepEqual(unauthorized, []);
  console.log((await send("Browser.getVersion")).product, {
    oldCredentialsAtNewDestination: reloads,
    crossPage,
    rejected,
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
  child.kill();
  if (child.exitCode === null && child.signalCode === null) await once(child, "exit");
  for (const server of [site, trap]) {
    server.closeAllConnections();
    server.close();
  }
  await sleep(250);
  rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
}
