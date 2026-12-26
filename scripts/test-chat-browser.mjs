import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { HEADLESS_STABILITY_FLAGS, createCdpClient, readDevToolsPort } from "./cdp-client.mjs";
import { render } from "./render-nginx-conf.mjs";

const api = createRequire(new URL("../apps/api/package.json", import.meta.url));
const web = createRequire(new URL("../apps/web/package.json", import.meta.url));
const { Client } = api("pg");
const { serve } = api("@hono/node-server");
const { sql } = api("drizzle-orm");
const { buildSync } = web("esbuild");
const dbUrl = new URL(process.env.TEST_DATABASE_URL);
assert(
  ["127.0.0.1", "localhost"].includes(dbUrl.hostname) &&
    !dbUrl.search &&
    dbUrl.pathname === "/daydream_test",
  "isolated PostgreSQL required",
);
const base = Number(process.env.DAYDREAM_TEST_PORT_BASE ?? 47000);
const port = base + 62;
const origin = `http://127.0.0.1:${port}`;
const root = mkdtempSync(join(tmpdir(), "chat-"));
const disk = join(root, "uploads");
const site = join(root, "web");
for (const path of [disk, site, join(root, "logs")]) mkdirSync(path);
const serverLog = [];
const frames = [];
const requests = [];
const children = [];
const browsers = [];
const apiError = console.error;
const apiInfo = console.log;
const apiWarn = console.warn;
const marker = randomBytes(32).toString("hex");
const filename = randomBytes(24).toString("hex");
const sensor = randomBytes(48);
const markers = [
  Buffer.from(marker),
  Buffer.from(filename),
  sensor,
  Buffer.from(sensor.toString("base64")),
];
function watchPixels(sample) {
  const raw = Buffer.from(sample);
  assert.equal(raw.length, 48);
  markers.push(raw, Buffer.from(raw.toString("hex")), Buffer.from(raw.toString("base64")));
}
const scan = (data, label) => {
  const b = Buffer.isBuffer(data) ? data : Buffer.from(data);
  for (const tag of markers) assert.equal(b.includes(tag), false, `plaintext in ${label}`);
};
function inspect(path) {
  for (const entry of readdirSync(path)) {
    const file = join(path, entry);
    if (statSync(file).isDirectory()) inspect(file);
    else {
      scan(file, "path");
      scan(readFileSync(file), "disk");
    }
  }
}
const wait = async (fn, desc, attempts = 160) => {
  for (let step = 0; step < attempts; step++) {
    const answer = await fn();
    if (answer) return answer;
    await sleep(80);
  }
  throw new Error(`Timed out: ${desc}`);
};
async function browser(executable, name, entry = "/") {
  const profile = join(root, name);
  const proc = spawn(
    executable,
    [
      ...HEADLESS_STABILITY_FLAGS,
      "--remote-debugging-port=0",
      `--user-data-dir=${profile}`,
      "about:blank",
    ],
    { stdio: "ignore", windowsHide: true },
  );
  children.push(proc);
  // Concurrent browser startup can outlast the delivery timeout on hosted runners.
  const target = await wait(
    async () => {
      if (proc.exitCode !== null || proc.signalCode !== null)
        throw new Error(`Browser exited during startup: ${name}`);
      try {
        const devToolsPort = readDevToolsPort(profile);
        if (!devToolsPort) return null;
        const response = await fetch(`http://127.0.0.1:${devToolsPort}/json/list`, {
          signal: AbortSignal.timeout(1000),
        });
        if (!response.ok) return null;
        const targets = await response.json();
        return targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
      } catch {
        return null;
      }
    },
    `browser sandbox ${name}`,
    750,
  );
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await once(ws, "open");
  let httpActivity = 0;
  const cdp = createCdpClient(ws, {
    timeoutMs: 45_000,
    getContext: () => name,
    onEvent: ({ method, params }) => {
      if (method === "Network.webSocketFrameSent" || method === "Network.webSocketFrameReceived")
        frames.push(params.response.payloadData);
      if (method === "Network.requestWillBeSent") requests.push(params.request);
      if (
        [
          "Network.loadingFailed",
          "Network.loadingFinished",
          "Network.responseReceived",
          "Network.dataReceived",
        ].includes(method)
      )
        httpActivity++;
    },
  });
  const send = (method, params = {}) => cdp.send(method, params);
  const evaluate = async (expression) => {
    const value = await send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (value.exceptionDetails)
      throw new Error(value.exceptionDetails.exception?.description ?? value.exceptionDetails.text);
    return value.result.value;
  };
  const reload = async () => {
    await evaluate("window.ready=false").catch(() => {});
    await send("Page.navigate", { url: origin + entry });
    await wait(() => evaluate("window.ready===true").catch(() => false), "chat client loaded");
  };
  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    await evaluate("window.c?.close?.()").catch(() => {});
    await send("Browser.close").catch(() => {});
    cdp.close();
    if (proc.exitCode === null && proc.signalCode === null) {
      await Promise.race([once(proc, "exit"), sleep(1500)]);
    }
    if (proc.exitCode === null && proc.signalCode === null) {
      try {
        proc.kill("SIGTERM");
      } catch {}
      await Promise.race([once(proc, "exit"), sleep(2000)]);
    }
    if (proc.exitCode === null && proc.signalCode === null) {
      try {
        proc.kill("SIGKILL");
      } catch {}
      await Promise.race([once(proc, "exit"), sleep(1000)]);
    }
    const childIndex = children.indexOf(proc);
    if (childIndex >= 0) children.splice(childIndex, 1);
    const browserIndex = browsers.indexOf(handle);
    if (browserIndex >= 0) browsers.splice(browserIndex, 1);
  };
  const handle = { close, send };
  browsers.push(handle);
  await send("Network.enable", { maxPostDataSize: 12582912 });
  await reload();
  // Navigation may finish after the composer appears. Wait for HTTP completions
  // and a quiet gateway before taking the baseline, never after selecting a file.
  const idle = async (log) => {
    for (let i = 0; i < 20; i++) {
      const before = requests.length;
      const activity = httpActivity;
      const size = statSync(log).size;
      await sleep(1000);
      if (
        (await evaluate("document.readyState === 'complete'")) &&
        httpActivity === activity &&
        requests.length === before &&
        statSync(log).size === size
      )
        return;
    }
    throw Error("Chat gateway did not settle before file selection");
  };
  return { evaluate, reload, send, idle, close };
}

// Test double for the external quota service. Files, database, cryptography and sockets are real.
function storage() {
  const blobs = new Map();
  const leases = new Map();
  const ref = (r) => `${r.refKind}/${r.refId}`;
  let fenced = 0;
  return {
    registerChatReclaimProvider(provider) {
      this.provider = provider;
    },
    backgroundThumbBytes: 0,
    async reclaimChatMediaIfNeeded() {},
    async reserveBeforeWrite(_, r) {
      if (this.full) {
        this.rejections = (this.rejections ?? 0) + 1;
        throw Object.assign(Error("capacity"), { code: "INSUFFICIENT_STORAGE" });
      }
      assert.equal(r.worstCaseStagingBytes, r.worstCaseFinalBytes + r.worstCaseThumbnailBytes);
      assert(r.worstCaseThumbnailBytes <= 20480);
      const reserved = [...leases.values()].reduce((n, l) => n + l.worstCaseThumbnailBytes, 0);
      if (this.backgroundThumbBytes + reserved + r.worstCaseThumbnailBytes > 1073741824) {
        throw Object.assign(new Error("thumbnail limit"), { code: "THUMBNAIL_QUOTA_EXCEEDED" });
      }
      const receiptId = randomUUID();
      leases.set(receiptId, r);
      return { state: "ACTIVE", receiptId, fencingToken: "1" };
    },
    async finalizeWrite(_, id, token, actuals) {
      assert(leases.has(id) && token === "1");
      for (const b of Object.values(actuals))
        if (b) {
          const file = join(disk, "chat", b.blobId);
          assert.equal(statSync(file).size, b.actualDiskBytes);
          blobs.set(b.blobId, {
            storagePath: `chat/${b.blobId}`,
            file,
            refs: new Set([ref(b.initialRef)]),
            byteLength: b.actualDiskBytes,
          });
        }
      leases.delete(id);
    },
    async addReference(_, r) {
      blobs.get(r.blobId).refs.add(ref(r));
    },
    async unlinkReference(_, r) {
      const refs = blobs.get(r.blobId).refs;
      assert(refs.delete(ref(r)));
      return { tombstoned: !refs.size };
    },
    async acquireReadLease(_tx, _instance, _domain, id) {
      const b = blobs.get(id);
      return b?.refs.size
        ? {
            leaseId: randomUUID(),
            signal: new AbortController().signal,
            blobId: id,
            storagePath: b.storagePath,
            byteLength: b.byteLength,
            bucket: "chat_media",
          }
        : null;
    },
    async releaseReadLease() {},
    async confirmPhysicalUnlinkAndRelease(id) {
      const b = blobs.get(id);
      assert(!b.refs.size);
      unlinkSync(b.file);
      blobs.delete(id);
    },
    async fenceAndDrainWrite(_, id) {
      assert(leases.has(id));
      fenced++;
    },
    async confirmDrainedToPendingDelete(_, id) {
      leases.delete(id);
    },
    get fences() {
      return fenced;
    },
  };
}
const admin = new Client({ connectionString: dbUrl.href });
let db;
let pg;
let server;
let stopChat;
let hook;
let nginx;
const name = `chat_${randomBytes(8).toString("hex")}`;
const quota = storage();
const password = `${randomBytes(22).toString("hex")}A!`;
const instanceId = randomUUID();
const localAppUuid = randomUUID();
let listed = true;
try {
  const { Outbox } = await import("../apps/api/dist/modules/chat/ws.js");
  for (const [size, limit] of [
    [40, 256],
    [32768, 128],
  ]) {
    let sent = 0;
    let closed = 0;
    const blocked = new Outbox({
      readyState: 1,
      send() {
        sent++;
      },
      terminate() {
        closed++;
      },
    });
    const frame = { type: "pong", ts: 1, padding: "" };
    frame.padding = "x".repeat(size - JSON.stringify(frame).length);
    for (let n = 0; n < limit; n++) blocked.send(frame);
    assert.equal(closed, 0);
    blocked.send(frame);
    assert.equal(closed, 1);
    assert.equal(sent, limit);
  }
  await admin.connect();
  const result = await admin.query("show server_version_num");
  assert.match(result.rows[0].server_version_num, /^17\d{4}$/);
  await admin.query(`create database "${name}"`);
  dbUrl.pathname = `/${name}`;
  pg = new Client({ connectionString: dbUrl.href });
  await pg.connect();
  const [{ createDatabase, ensureBootstrapAdmin }, { loadConfig }, { createApp }, { attachChat }] =
    await Promise.all([
      import("../apps/api/dist/db/index.js"),
      import("../apps/api/dist/config.js"),
      import("../apps/api/dist/app.js"),
      import("../apps/api/dist/modules/chat/ws.js"),
    ]);
  db = createDatabase(dbUrl.href);
  await db.migrate();
  const proxy = randomBytes(32).toString("hex");
  const secret = randomBytes(32).toString("hex");
  const config = loadConfig({
    appOrigin: origin,
    apiPort: port + 1,
    instanceId,
    authOrigin: "https://auth.example.test",
    gitOrigin: "https://git.example.test",
    oidcIssuerUrl: "https://auth.example.test/auth/v1/",
    bootstrapAdminSubject: "admin-subject",
    databaseUrl: dbUrl.href,
    internalProxySecret: proxy,
    authSecret: secret,
    uploadDir: disk,
    isProduction: false,
  });
  await ensureBootstrapAdmin(db.db, config);
  await pg.query(
    "INSERT INTO users (instance_id,oidc_issuer,oidc_subject,username,display_name,email) VALUES($1,$2,'member-subject','member_alpha','Alpha','alpha@example.test')",
    [instanceId, config.oidcIssuerUrl],
  );
  config.chat = {
    instanceId,
    quota,
    registerChatRevocationHook: (h) => {
      hook = h;
    },
    canLaunch: async (_tx, _u, id) => (listed && id === localAppUuid ? "example" : null),
  };
  const app = createApp({ db: db.db, config });
  assert(hook && quota.provider);
  const capture = (...args) => serverLog.push(args.map(String).join(" "));
  console.error = capture;
  console.log = capture;
  console.warn = capture;
  server = serve({ fetch: app.fetch, hostname: "127.0.0.1", port: port + 1 });
  stopChat = attachChat(server, app, db.db, config, config.chat);
  const contents = [
    'import {ChatClient} from "./src/chat/client";',
    'import {History as ChatHistory} from "./src/chat/history";',
    "window.ChatHistory=ChatHistory;",
    'import {encrypt,messageAad,Ratchet} from "./src/chat/crypto";',
    "Object.assign(window,{encrypt,messageAad,Ratchet});",
    'import {cleanMarkdown} from "./src/chat/sanitize";',
    'import {openMedia,prepare,preflight} from "./src/chat/media";',
    'import {configureDaydreamSdk} from "@daydream/sdk/host";',
    'configureDaydreamSdk({authMode:"cookie",allowBridge:false,apiBaseUrl:""});',
    "Object.assign(window,{ChatClient,openMedia,cleanMarkdown,prepare,preflight,ready:true});",
    `window.hasOpk=n=>new Promise((resolve,reject)=>{
       const open=indexedDB.open("daydream-chat");
       open.onsuccess=()=>{const store=open.result.transaction("keys").objectStore("keys");
         const req=store.getKey(c.history.prefix+"opk:"+n);
         req.onsuccess=()=>resolve(req.result!==undefined);req.onerror=()=>reject(req.error);open.result.close()};
       open.onerror=()=>reject(open.error);
    });`,
    "window.start=async()=>{window.c=new ChatClient(()=>{},e=>{window.problem=e});await c.start();return c.device};",
  ].join("\n");
  const js = buildSync({
    stdin: { contents, resolveDir: resolve("apps/web"), loader: "ts" },
    bundle: true,
    write: false,
    platform: "browser",
    format: "iife",
    define: { "process.env.NODE_ENV": '"production"' },
  }).outputFiles[0].contents;
  writeFileSync(
    join(site, "index.html"),
    '<meta charset="utf-8"><script src="/client.js"></script>',
  );
  writeFileSync(join(site, "client.js"), js);
  cpSync(join(site, "index.html"), join(site, "protocol.html"));
  const env = {
    APP_ORIGIN: "https://app.example.test",
    AUTH_ORIGIN: config.authOrigin,
    GIT_ORIGIN: config.gitOrigin,
    OIDC_ISSUER_URL: config.oidcIssuerUrl,
    AUTH_SECRET: secret,
    INTERNAL_PROXY_SECRET: proxy,
    PLATFORM_ROOT: site,
    API_LISTEN_PORT: String(port + 1),
  };
  const gateway = render(env, { testPort: String(port) });
  writeFileSync(
    join(root, "nginx.conf"),
    `daemon off;\npid logs/nginx.pid;\nerror_log logs/error.log;\nevents {}\nhttp {default_type application/javascript;types { text/html html; application/javascript js; text/css css; } client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi;\n${gateway}\n}`,
  );
  nginx = spawn("nginx", ["-p", `${root}/`, "-c", "nginx.conf"], {
    stdio: ["ignore", "ignore", "inherit"],
  });
  children.push(nginx);
  await wait(
    () =>
      fetch(origin)
        .then((r) => r.ok)
        .catch(() => false),
    "gateway",
  );
  assert.equal((await fetch(`${origin}/_share-target`, { method: "POST", body: "x" })).status, 405);
  assert.equal((await fetch(`${origin}/api/v1/chat/session`)).status, 401);
  const chrome = process.env.CHROME_BIN ?? "google-chrome";
  const edge = process.env.EDGE_BIN ?? "microsoft-edge";
  assert.notEqual(chrome, edge);
  for (const bin of [chrome, edge])
    apiInfo(execFileSync(bin, ["--version"], { encoding: "utf8" }).trim());
  const [A, B, C] = await Promise.all([
    browser(chrome, "primary"),
    browser(edge, "recipient"),
    browser(chrome, "secondary"),
  ]);
  const login = async (b, user) => {
    // The identity suite covers the OIDC exchange. Issue distinct real web sessions
    // for the encrypted chat fixture, retaining cookie, CSRF and revocation checks.
    const token = randomBytes(32).toString("base64url");
    const inserted = await pg.query(
      "INSERT INTO sessions(user_id,token_digest,channel,session_epoch,expires_at,absolute_expires_at) SELECT id,$1,'web_cookie',authz_revocation_epoch,now()+interval '7 days',now()+interval '30 days' FROM users WHERE username=$2 AND instance_id=$3",
      [createHash("sha256").update(token).digest("hex"), user, instanceId],
    );
    assert.equal(inserted.rowCount, 1);
    const result = await b.send("Network.setCookie", {
      url: origin,
      name: "__Host-dh_session",
      value: token,
      secure: true,
      httpOnly: true,
      sameSite: "Strict",
      path: "/",
    });
    assert(result.success);
    return b.evaluate("start()");
  };
  // Migrate an earlier Web Crypto record on a native host. An unavailable or
  // different OS key must fail without overwriting the original encrypted state.
  assert.equal(
    await A.evaluate(`(async()=>{
    const open=(tag,derive)=>new ChatHistory("migration","fixture",tag,derive);
    const original=open("legacy");
    await original.load();
    original.state={cursor:"retained"};
    await original.save();
    const scoped=btoa("a".repeat(32));
    let nonce;
    const native=open("first",async(salt,create)=>{
      if (!create) throw Error("expected migration");
      nonce=salt;
      return scoped;
    });
    if((await native.load()).cursor!=="retained")return false;
    for(const invalid of [undefined,async()=>btoa("z".repeat(32)),async()=>{throw Error("locked")}]){
      try{await open("blocked",invalid).load();return false;}catch{}
    }
    const resumed=open("renewed",async(salt,create)=>{
      if(create||nonce!==salt)throw Error("unexpected replacement");
      return scoped;
    });
    const found=await resumed.load();
    found.cursor="rotated";
    await resumed.save();
    return (await resumed.load()).cursor==="rotated";
  })()`),
    true,
  );
  const a = await login(A, "admin");
  const bounded = await A.evaluate(`new Promise((resolve,reject)=>{
    const ws=new WebSocket("ws://"+location.host+"/api/v1/chat/ws");let replies=0;
    const ping=JSON.stringify({type:"ping"});
    const timer=setTimeout(()=>{ws.close();reject(Error("WS limit timeout"))},4000);
    ws.onopen=()=>ws.send(ping.padEnd(65536));
    ws.onmessage=e=>{if(JSON.parse(e.data).type==="pong"){replies++;if(replies===1)ws.send(ping.padEnd(65537))}};
    ws.onclose=e=>{clearTimeout(timer);resolve([replies,e.code])}
  })`);
  assert.equal(bounded[0], 1);
  assert([1009, 1006].includes(bounded[1]));
  const b = await login(B, "member_alpha");
  await B.evaluate("c.close()");
  const again = await login(B, "member_alpha");
  assert.deepEqual(again, b, "re-login must preserve both identity keys and device ID");
  async function joinDevice(browser) {
    const candidate = await login(browser, "admin");
    assert.equal(await browser.evaluate("c.status"), "waiting");
    assert.equal(await browser.evaluate('c.request("recalibrate").catch(e=>e.status)'), 403);
    const row = await A.evaluate(
      `c.request("trust").then(rs=>rs.find(r=>r.deviceId==="${candidate.deviceId}"))`,
    );
    assert.equal(row.status, "pending");
    await A.evaluate(`c.review(${JSON.stringify(row)},"approve")`);
    await browser.evaluate("c.close();start()");
    return candidate;
  }
  const other = await joinDevice(C);
  assert.equal(a.userId, other.userId);
  assert.notEqual(a.deviceId, other.deviceId);
  assert.notEqual(a.userId, b.userId);
  const query = async (text, params = []) => (await pg.query(text, params)).rows;
  const audit = async () => {
    const tables = await query(
      "select schemaname,tablename from pg_tables where schemaname not in ('information_schema','pg_catalog') and schemaname not like 'pg_%'",
    );
    for (const { schemaname, tablename } of tables) {
      assert(/^\w+$/.test(schemaname) && /^\w+$/.test(tablename));
      for (const row of await query(
        `select to_jsonb(t)::text as value from "${schemaname}"."${tablename}" t`,
      ))
        scan(row.value, tablename);
    }
    inspect(disk);
    inspect(join(root, "logs"));
    if (existsSync(join(root, "body"))) inspect(join(root, "body"));
    for (const value of [...frames, ...serverLog]) scan(value, "WS/API");
    for (const r of requests) {
      scan(JSON.stringify(r), "browser");
      for (const part of r.postDataEntries ?? [])
        if (part.bytes) scan(Buffer.from(part.bytes, "base64"), "request body");
    }
    assert(frames.some((f) => f.includes("message_committed")));
    apiInfo(
      `Scanned ${tables.length} tables, ${frames.length} frames, ${requests.length} requests, storage and logs. Plaintext hits = 0`,
    );
  };
  const waitFor = async (browser, expr) => wait(() => browser.evaluate(expr), "message delivery");
  await waitFor(A, "c.devices.length===3");
  const get = "c.views.find(v=>v.message.messageId===window.mid)";
  assert(
    await A.evaluate(
      `(()=>{const root=document.createElement("div");root.append(cleanMarkdown('<script>alert(1)</script>\\n\\n![track](https://example.invalid/p) <img src=x onerror=alert(1)> [x](javascript:alert(1))\\n\\n~~~js\\nconst a=1\\n~~~'));return !!root.querySelector("pre code span")&&!root.querySelector("script,style,iframe,svg,form,img,[onerror],[href^=javascript]")})()`,
    ),
  );
  const short =
    await A.evaluate(`(async()=>{const canvas=document.createElement("canvas");canvas.width=128;canvas.height=80;
 const context=canvas.getContext("2d"),pixels=context.createImageData(128,80);crypto.getRandomValues(pixels.data);pixels.data.set(${JSON.stringify([...sensor])});context.putImageData(pixels,0,0);
 const jpeg=new Uint8Array(await (await new Promise(resolve=>canvas.toBlob(resolve,"image/jpeg"))).arrayBuffer());
 const meta=new TextEncoder().encode("Exif\\0\\0GPS${marker}");
 window.file=new File([jpeg.slice(0,2),new Uint8Array([255,225,0,meta.length+2]),meta,jpeg.slice(2)],"${filename}.jpeg",{type:"image/jpeg"});
 window.small=new File(["${marker}"],"${filename}.txt",{type:"text/plain"});
 return small.size})()`);
  assert(short < 1024);
  watchPixels(
    await A.evaluate("file.arrayBuffer().then(b=>Array.from(new Uint8Array(b).slice(-96,-48)))"),
  );
  const log = join(root, "logs/daydream-access.log");
  await A.idle(log);
  const checkpoint = requests.length;
  const gatewayBytes = statSync(log).size;
  assert(
    await A.evaluate(
      `(async()=>{preflight([small,file]);try{preflight([new File([new Uint8Array(10485761)],"oversize")]);return false}catch{};await prepare([file,small]);return true})()`,
    ),
  );
  await sleep(150);
  assert.equal(requests.length, checkpoint, "pre-confirmation network request");
  assert.equal(statSync(log).size, gatewayBytes, "pre-confirmation gateway traffic");
  assert.equal(readdirSync(disk).length, 0);
  const first = await A.evaluate(`c.send({kind:"text",markdown:"${marker}"},[file,small])`);
  for (const browser of [A, B, C]) {
    await browser.evaluate(`window.mid="${first.messageId}"`);
    await waitFor(browser, `${get}?.clear?.markdown==="${marker}"`);
  }
  const image = await B.evaluate(`(async()=>{const v=${get};const [d,f]=v.clear.attachments;
 const read=async(d,t)=>new Uint8Array(await (await fetch(await openMedia(mid,d,t,new AbortController().signal))).arrayBuffer());
 const bytes=await read(d,false),thumb=await read(d,true);const str=b=>new TextDecoder().decode(b);
 const clean=b=>{const view=new DataView(b.buffer);let i=12;
 while(i+8<=b.length){const field=str(b.slice(i,i+4));if(["EXIF","XMP ","ICCP"].includes(field))return false;
 const n=view.getUint32(i+4,true);i+=8+n+(n%2)}return i===b.length&&!str(b).includes("${marker}")};
 const canvas=new OffscreenCanvas(128,80),ctx=canvas.getContext("2d"),bitmap=await createImageBitmap(new Blob([bytes],{type:"image/webp"}));ctx.drawImage(bitmap,0,0);bitmap.close();
 return [str(bytes.slice(8,12)),str(thumb.slice(8,12)),clean(bytes)&&clean(thumb),d.origKeyBase64!==d.thumbKeyBase64,d.thumbCipherSize<=20480,str(await read(f,false))==="${marker}",Array.from(bytes.slice(96,144)),Array.from(thumb.slice(96,144)),Array.from(ctx.getImageData(0,0,12,1).data)]})()`);
  for (const sample of image.splice(6)) watchPixels(sample);
  assert.deepEqual(image, ["WEBP", "WEBP", true, true, true, true]);
  assert.equal(readdirSync(join(disk, "chat")).length, 3);
  await audit();
  const old = await A.evaluate(
    `(async()=>{const m=${get}.message;return Object.fromEntries(["clientMsgId","channelEpochId","senderDeviceId","chainStep","envelopeKind","cardLocalAppUuid","ivBase64","paddedCiphertextBase64","ciphertextSha256","signatureBase64"].map(k=>[k,m[k]]).concat([["mediaIds",m.mediaItems.map(x=>x.mediaId)]]))})()`,
  );
  assert.equal(
    (await A.evaluate(`c.request("messages",${JSON.stringify(old)})`)).messageId,
    first.messageId,
  );
  assert.equal(
    await A.evaluate(
      `c.request("messages",${JSON.stringify({ ...old, mediaIds: [] })}).catch(e=>e.code)`,
    ),
    "CONFLICT_VERSION",
  );
  await B.evaluate(`c.action(mid,"star",true)`);
  assert.equal(
    (
      await db.db.transaction((tx) =>
        quota.provider.selectAndMarkEvictableOriginals(tx, instanceId, 50),
      )
    ).length,
    0,
  );
  await A.evaluate('c.action(mid,"pin",true)');
  await B.evaluate('c.action(mid,"star",false)');
  const evict = () =>
    db.db.transaction((tx) => quota.provider.selectAndMarkEvictableOriginals(tx, instanceId, 100));
  assert.equal((await evict()).length, 0);
  await A.evaluate('c.action(mid,"pin",false)');
  const evicted = await evict();
  assert.equal(evicted.length, 2);
  for (const candidate of evicted)
    await quota.confirmPhysicalUnlinkAndRelease(candidate.originalBlobId);
  assert.equal(readdirSync(join(disk, "chat")).length, 1);
  assert.equal(
    await B.evaluate(`fetch("/api/v1/chat/media/${old.mediaIds[0]}/original").then(r=>r.status)`),
    410,
  );
  assert.equal(
    await B.evaluate(`fetch("/api/v1/chat/media/${old.mediaIds[0]}/thumbnail").then(r=>r.status)`),
    200,
  );
  await A.evaluate('c.action(mid,"recall")');
  await waitFor(B, `${get}?.message.lifecycleState==="recalled"`);
  assert.equal(readdirSync(join(disk, "chat")).length, 0);
  for (const id of old.mediaIds)
    for (const type of ["original", "thumbnail"]) {
      assert.equal(
        await B.evaluate(`fetch("/api/v1/chat/media/${id}/${type}").then(r=>r.status)`),
        404,
      );
    }
  // Model 52,427 full thumbnails plus the last in-flight reservation in a 5 GiB pool.
  quota.backgroundThumbBytes = 52427 * 20480;
  const held = await quota.reserveBeforeWrite(null, {
    worstCaseStagingBytes: 20508,
    worstCaseFinalBytes: 28,
    worstCaseThumbnailBytes: 20480,
  });
  assert.equal(
    await A.evaluate(`(async()=>{
    const frame=crypto.getRandomValues(new Uint8Array(14+28+20480));
    frame.set([68,72,67,77,49,1]); new DataView(frame.buffer).setUint32(6,28); new DataView(frame.buffer).setUint32(10,20480);
    return c.request("media/upload",undefined,{method:"POST",body:new Blob([frame]),headers:{"Content-Type":"application/octet-stream","X-Daydream-Idempotency-Key":crypto.randomUUID(),"X-Daydream-Media-Declare":"orig=28;thumb=20480"}}).catch(e=>e.status+"/"+e.code);
  })()`),
    "507/THUMBNAIL_QUOTA_EXCEEDED",
  );
  assert.equal(readdirSync(join(disk, "chat")).length, 0);
  await quota.confirmDrainedToPendingDelete(null, held.receiptId);
  quota.backgroundThumbBytes = 0;
  const staged = await A.evaluate(
    '(async()=>{const [f]=await prepare([small]);return c.request("media/upload",undefined,f.request)})()',
  );
  assert.equal(
    await B.evaluate(`fetch("/api/v1/chat/media/${staged.mediaId}/original").then(r=>r.status)`),
    404,
  );
  assert.equal(
    await A.evaluate(`fetch("/api/v1/chat/media/${staged.mediaId}/original").then(r=>r.status)`),
    200,
  );
  await query(
    "update chat_media_uploads set expires_at=now()-interval '1 minute' where media_id=$1",
    [staged.mediaId],
  );
  const { maintain } = await import("../apps/api/dist/modules/chat/index.js");
  await maintain(db.db, config.chat);
  assert.equal(readdirSync(join(disk, "chat")).length, 0);
  const { upload } = await import("../apps/api/dist/modules/chat/media.js");
  const actor = { user: a.userId, instance: instanceId, admin: true };
  for (const delta of [-1, 1]) {
    const head = Buffer.alloc(14);
    head.write("DHCM1");
    head.writeUInt32BE(128, 6);
    const req = new Request(`${origin}/api/v1/chat/media/upload`, {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Daydream-Idempotency-Key": randomUUID(),
        "X-Daydream-Media-Declare": "orig=128;thumb=0",
      },
      body: new ReadableStream({
        start(c) {
          c.enqueue(head);
          c.enqueue(randomBytes(100));
          c.enqueue(randomBytes(28 + delta));
          c.close();
        },
      }),
      duplex: "half",
    });
    await assert.rejects(
      upload(db.db, actor, req, disk, quota),
      (e) => e.status === (delta > 0 ? 413 : 400),
    );
    assert.equal(readdirSync(join(disk, "chat")).length, 0);
  }
  assert.equal(quota.fences, 2);
  const second = await B.evaluate(`c.send({kind:"text",markdown:"${marker}"})`);
  await waitFor(
    A,
    `c.views.some(v=>v.message.messageId==="${second.messageId}"&&v.clear?.markdown==="${marker}")`,
  );
  await query(
    "update chat_messages set created_at=clock_timestamp()-interval '121 seconds' where message_id=$1",
    [second.messageId],
  );
  assert.equal(
    await B.evaluate(`c.action("${second.messageId}","recall").catch(e=>e.status)`),
    403,
  );
  await A.evaluate(`c.action("${second.messageId}","delete")`);
  const erased = await query(
    "select count(*)::int n from chat_messages where lifecycle_state<>'active' and num_nonnulls(iv_base64,signature_base64,ciphertext_sha256,padded_ciphertext_base64)=0",
  );
  assert.equal(erased[0].n, 2);
  const card = await A.evaluate(
    `c.send({kind:"share_card",localAppUuid:"${localAppUuid}",title:"${marker}",summary:"private",deepLinkState:{n:1}})`,
  );
  await waitFor(
    B,
    `c.views.some(v=>v.message.messageId==="${card.messageId}"&&v.clear?.title==="${marker}")`,
  );
  assert.equal(await B.evaluate("c.launch(c.views.at(-1))"), "example");
  listed = false;
  assert.equal(
    await B.evaluate("c.launch(c.views.at(-1)).catch(e=>e.code)"),
    "SHARE_FORBIDDEN_UNPUBLISHED",
  );
  assert.equal(
    await B.evaluate(
      "c.launch({...c.views.at(-1),message:{...c.views.at(-1).message,cardLocalAppUuid:crypto.randomUUID()}}).then(()=>true,()=>false)",
    ),
    false,
  );
  await B.reload();
  await B.evaluate("start()");
  assert(await B.evaluate(`c.views.at(-1).clear.title==="${marker}"`));
  const single = await B.evaluate(`c.backup("${password}")`);
  const anchor = await B.evaluate("c.history.anchor.digest");
  await B.evaluate("c.exclusive(()=>c.refresh(true)).then(()=>true)");
  assert.equal(await B.evaluate("c.history.anchor.digest"), anchor);
  assert.equal(await B.evaluate("c.history.key.extractable"), false);
  assert.equal(await B.evaluate("hasOpk(1)"), false);
  assert(await B.evaluate("!c.views.at(-1).clear"));
  const future = await A.evaluate(`c.send({kind:"text",markdown:"${marker}"})`);
  await waitFor(
    B,
    `c.views.some(v=>v.message.messageId==="${future.messageId}"&&v.clear?.markdown==="${marker}")`,
  );
  assert(await B.evaluate(`!c.views.find(v=>v.message.messageId==="${card.messageId}").clear`));
  await B.evaluate(`c.unlock("${password}")`);
  assert(
    await B.evaluate(
      `c.views.find(v=>v.message.messageId==="${card.messageId}").clear.title==="${marker}"`,
    ),
  );
  await C.evaluate("c.close()");
  const { claim } = await import("../apps/api/dist/modules/chat/keys.js");
  const { state } = await import("../apps/api/dist/modules/chat/state.js");
  const claimNext = () =>
    db.db.transaction(async (tx) => {
      const s = await state(tx, instanceId);
      const bundle = await claim(tx, actor, s, {
        senderDeviceId: a.deviceId,
        recipientDeviceId: other.deviceId,
        channelEpochId: s.epoch,
        rosterVersion: s.roster,
      });
      return bundle.claimedPreKey.preKeyId;
    });
  const [{ count }] = await query(
    "select count(*)::int as count from chat_device_prekeys where device_id=$1 and claimed_at is null",
    [other.deviceId],
  );
  const ids = new Set(await Promise.all(Array.from({ length: count - 1 }, claimNext)));
  assert.equal(ids.size, count - 1);
  await query("begin");
  await query("select device_id from chat_device_keys where device_id=$1 for update", [
    other.deviceId,
  ]);
  let finished = false;
  const waiting = claimNext().finally(() => {
    finished = true;
  });
  await sleep(100);
  const blocked = !finished;
  await query("rollback");
  assert(blocked);
  assert.equal(await waiting, 128);
  await assert.rejects(
    claimNext(),
    (e) => e.status === 409 && e.code === "PREKEY_EXHAUSTED_AWAIT_REPLENISH",
  );
  const resumed = await C.evaluate("start()");
  assert.equal(resumed.deviceId, other.deviceId);
  await waitFor(C, "c.ws.readyState===WebSocket.OPEN");
  const stock = async () =>
    (
      await query(
        "select count(*)::int as n from chat_device_prekeys where device_id=$1 and claimed_at is null and invalidated_at is null",
        [other.deviceId],
      )
    )[0].n;
  assert.equal(await stock(), 128);
  assert.equal(await claimNext(), 129);
  await Promise.all(Array.from({ length: 95 }, claimNext));
  assert.equal(await stock(), 32);
  await claimNext();
  await wait(async () => (await stock()) === 128, "low-water replenishment");
  await wait(
    () =>
      frames.some(
        (f) =>
          f.includes("prekey_low_watermark") &&
          f.includes(other.deviceId) &&
          JSON.parse(f).remainingOneTimePreKeys === 31,
      ),
    "committed low water event",
  );

  // Reach the real commit/rotation transaction without sending a thousand rate-limited requests.
  const epoch = async () =>
    (
      await query(
        "select active_channel_epoch_id as epoch,active_roster_version as roster from chat_instance_state",
      )
    )[0];
  const expire = async () => {
    await query(
      "update chat_channel_epochs set created_at=clock_timestamp()-interval '24 hours' where channel_epoch_id=$1",
      [(await epoch()).epoch],
    );
    await maintain(db.db, config.chat);
  };
  const setCount = async (n) =>
    query("update chat_channel_epochs set message_count=$1 where channel_epoch_id=$2", [
      n,
      (await epoch()).epoch,
    ]);
  const coolDown = () =>
    query("update chat_messages set created_at=clock_timestamp()-interval '20 seconds'");
  const post = async (browser, label) =>
    browser.evaluate(`c.send({kind:"text",markdown:"${marker}-${label}"})`);
  const readable = (browser, receipt, label) =>
    waitFor(
      browser,
      `c.views.filter(v=>v.message.messageId==="${receipt.messageId}" && v.clear?.markdown==="${marker}-${label}").length===1`,
    );
  const restart = async (browser) => {
    await browser.reload();
    return browser.evaluate("start()");
  };
  await coolDown();
  await setCount(998);
  const priorEpoch = (await epoch()).epoch;
  const near = await post(A, "999");
  const tail = await post(A, "1000");
  const next = await post(A, "1001");
  const bodies = await query(
    "select channel_epoch_id::text as epoch,chain_step from chat_messages where message_id=any($1) order by event_seq",
    [[near.messageId, tail.messageId, next.messageId]],
  );
  assert.deepEqual(
    bodies.map((x) => x.epoch),
    [priorEpoch, priorEpoch, String(BigInt(priorEpoch) + 1n)],
  );
  assert.equal(bodies[2].chain_step, 0);
  for (const browser of [B, C]) {
    await readable(browser, next, "1001");
    await readable(browser, near, "999");
    await readable(browser, tail, "1000");
    await restart(browser);
    await readable(browser, tail, "1000");
    await readable(browser, next, "1001");
  }
  const boundary =
    await A.evaluate(`(()=>{const m=c.views.find(v=>v.message.messageId==="${tail.messageId}").message;
    return Object.fromEntries(Object.keys(${JSON.stringify(old)}).map(k=>[k,k==="mediaIds"?[]:m[k]]))})()`);
  assert.equal(
    (await A.evaluate(`c.request("messages",${JSON.stringify(boundary)})`)).messageId,
    tail.messageId,
  );
  assert.equal(
    await A.evaluate(
      `c.request("messages",${JSON.stringify({ ...boundary, clientMsgId: randomUUID() })}).catch(e=>e.code)`,
    ),
    "EPOCH_STALE",
  );
  apiInfo("Boundary replay and online delivery passed");

  // Five readable records form two parts. Publishing a partial upload must leave the last batch intact.
  const passB = randomBytes(24).toString("hex");
  markers.push(Buffer.from(passB));
  const backup = (phrase) => B.evaluate(`c.backup("${phrase}")`);
  const unlock = (phrase, id) =>
    B.evaluate(`c.unlock("${phrase}",${JSON.stringify(id)}).then(()=>"ok",e=>e.message)`);
  const wipe = () => B.evaluate("c.exclusive(()=>c.refresh(true)).then(()=>true)");
  const countReadable = () => B.evaluate("c.views.filter(v=>v.clear).length");
  assert.equal(await countReadable(), 5);
  const batchA = await backup(password);
  const batchB = await backup(passB);
  const batchC = await backup(passB);
  assert.notEqual(batchB, batchC);
  assert.equal(
    await B.evaluate(`(async()=>{
    const request=c.request.bind(c);
    c.request=async(route,body)=>{if(route==="backups"&&body?.part===2)throw Error("interrupted");return request(route,body)};
    try{return await c.backup("${password}").catch(e=>e.message)}finally{c.request=request}
  })()`),
    "interrupted",
  );
  assert.equal(await B.evaluate("c.listBackups().then(v=>v.length)"), 4);
  const unchanged = () =>
    B.evaluate("JSON.stringify([c.device,c.history.state.chains[c.device.deviceId]])");
  const beforeUnlock = await unchanged();
  await wipe();
  assert.match(await unlock("wrong passphrase"), /口令/);
  assert.match(await unlock(password), /口令/);
  assert.equal(await countReadable(), 0);
  for (const [phrase, id] of [
    [passB, undefined],
    [passB, batchB],
    [password, batchA],
  ]) {
    assert.equal(await unlock(phrase, id), "ok");
    assert.equal(await countReadable(), 5);
    assert.equal(await unchanged(), beforeUnlock);
    await wipe();
  }
  await query(
    "update chat_encrypted_key_backups set encrypted_archive=reverse(encrypted_archive) where archive_id=$1 and part=1",
    [batchB],
  );
  assert.match(await unlock(passB, batchB), /校验/);
  await query("delete from chat_encrypted_key_backups where archive_id=$1 and part=2", [batchC]);
  assert.match(await unlock(passB), /分片/);
  assert.equal(await countReadable(), 0);
  assert.equal(await unlock(password, batchA), "ok");
  assert.equal(await countReadable(), 5);
  await wipe();
  assert.equal(await unlock(password, single), "ok");
  assert.equal(await countReadable(), 1);
  assert.equal(await unlock(password, batchA), "ok");
  assert.equal(await countReadable(), 5);
  apiInfo("Backup isolation, interruption and complete recovery passed");

  // First distribution from this sender coincides with the closing commit.
  await setCount(999);
  const fresh = await post(B, "first-distribution");
  for (const browser of [A, C]) {
    await readable(browser, fresh, "first-distribution");
    await restart(browser);
    await readable(browser, fresh, "first-distribution");
  }
  apiInfo("First sender envelope at the boundary passed");

  // Stop dispatch while injecting failures in the real IndexedDB transaction, then reload the page.
  for (const mode of ["before", "abort", "committed", "view"]) {
    await coolDown();
    await expire();
    const current = (await epoch()).epoch;
    await waitFor(B, `c.history.state.epoch==="${current}"`);
    await B.evaluate("c.ws.onmessage=null;c.exclusive(async()=>true)");
    const message = await post(A, mode);
    const [{ envelope }] = await query(
      "select envelope from chat_epoch_sender_keys where sender_device_id=$1 and recipient_device_id=$2 and channel_epoch_id=$3",
      [a.deviceId, b.deviceId, current],
    );
    const n = envelope.recipientPreKeyId;
    assert(await B.evaluate(`hasOpk(${n})`));
    const failed = await B.evaluate(`(async()=>{
      const mode="${mode}", proto=IDBObjectStore.prototype, remove=proto.delete,put=proto.put;
      const history=c.history,receive=history.receive.bind(history);
      let written,hit=false;
      proto.put=function(value,key){
        const req=put.call(this,value,key);
        if(String(key).endsWith(":state"))written=this.transaction;
        if(mode==="view" && String(key).endsWith(":view:${message.messageId}")){
          hit=written===this.transaction;this.transaction.abort();
        }
        return req;
      };
      proto.delete=function(key){
        const req=remove.call(this,key);
        if(mode==="abort" && String(key).endsWith(":opk:${n}")){
          hit=written===this.transaction;this.transaction.abort();
        }
        return req;
      };
      history.receive=async(...args)=>{
        if(mode==="before"){hit=true;throw Error("before")}
        await receive(...args);
        if(mode==="committed"){hit=true;throw Error("committed")}
      };
      try{await c.sync();return false}catch{return hit}
      finally{proto.put=put;proto.delete=remove;history.receive=receive}
    })()`);
    assert.equal(failed, true, mode);
    assert.equal(await B.evaluate(`hasOpk(${n})`), mode === "abort" || mode === "before");
    assert.equal((await restart(B)).deviceId, b.deviceId);
    await readable(B, message, mode);
    assert.equal(await B.evaluate(`hasOpk(${n})`), false);
    const after = await post(A, `${mode}-next`);
    await readable(B, after, `${mode}-next`);
    assert.equal(
      await B.evaluate(`c.sync().then(()=>c.history.state.chains["${a.deviceId}"].step)`),
      2,
    );
    await wipe();
    assert.equal(await countReadable(), 0);
    assert.equal(await B.evaluate(`hasOpk(${n})`), false);
  }
  apiInfo("OPK rollback, commit, view transaction and restart passed");

  // A delayed refresh can span a time rotation and a membership change.
  await B.evaluate("c.ws.onmessage=null;c.exclusive(async()=>true)");
  const delayed = await post(A, "delayed");
  await expire();
  const D = await browser(edge, "new-device");
  const entrant = await joinDevice(D);
  assert.equal(await D.evaluate("c.views.some(v=>!!v.clear)"), false);
  await B.evaluate("c.sync().then(()=>true)");
  await readable(B, delayed, "delayed");
  await restart(B);
  await readable(B, delayed, "delayed");
  await C.evaluate("c.ws.onmessage=null;c.exclusive(async()=>true)");
  await setCount(999);
  const retiring = await post(D, "retiring");
  await expire();
  await D.close();
  cpSync(resolve("apps/web/dist"), site, { recursive: true });
  const clickButton = async (browser, label) =>
    waitFor(
      browser,
      `(()=>{const btn=[...document.querySelectorAll("button")].find(b=>b.innerText.trim()==="${label}"&&!b.disabled);if(!btn)return false;btn.click();return true})()`,
    );
  const clickMoreMenu = async (browser, label) => {
    await waitFor(
      browser,
      `(()=>{const btn=document.querySelector('button[aria-label="更多操作"]');if(!btn||btn.disabled)return false;btn.click();return true})()`,
    );
    await waitFor(
      browser,
      `(()=>{const item=[...document.querySelectorAll('[role="menuitem"]')].find(el=>el.textContent.trim()==="${label}"&&el.getAttribute("aria-disabled")!=="true");if(!item)return false;item.click();return true})()`,
    );
  };
  await B.send("Page.navigate", { url: `${origin}/chat` });
  await clickMoreMenu(B, "安全与设备");
  await waitFor(
    B,
    `(()=>{const d=document.querySelector('details');if(!d)return false;d.open=true;const btn=[...d.querySelectorAll('button')].find(b=>b.textContent.includes('核对 ')&&!b.disabled);if(!btn)return false;btn.click();return true})()`,
  );
  // The connection status is also an output. Only read the peer verification code.
  const digits = `document.querySelector('output[aria-label="60 位安全码"]')?.textContent.replace(/ /g,"")`;
  await waitFor(B, `(${digits})?.length===60`);
  const previousCode = await B.evaluate(digits);
  await clickButton(B, "确认已核对");
  await waitFor(B, 'document.body.innerText.includes("已核验")');
  await A.evaluate(`c.revoke("${entrant.deviceId}")`);
  await C.evaluate("c.sync().then(()=>true)");
  await readable(C, retiring, "retiring");
  assert.equal(
    await A.evaluate(`c.request("devices/${entrant.deviceId}/mailbox/1").catch(e=>e.code)`),
    "RECIPIENT_REVOKED",
  );
  const notice = 'document.body.innerText.includes("设备有变化，请查看安全与设备")';
  await waitFor(B, notice);
  assert(await B.evaluate(`!(${digits})&&!document.body.innerText.includes("已核验")`));
  await waitFor(
    B,
    `(()=>{const d=document.querySelector('details');if(!d)return false;d.open=true;const btn=[...d.querySelectorAll('button')].find(b=>b.textContent.includes('核对 ')&&!b.disabled);if(!btn)return false;btn.click();return true})()`,
  );
  await waitFor(B, `(${digits})?.length===60`);
  assert.notEqual(await B.evaluate(digits), previousCode);
  await clickButton(B, "确认已核对");
  await waitFor(B, `!(${notice}) && document.body.innerText.includes("已核验")`);
  apiInfo("Roster changes, delayed time rotation, new device isolation and safety prompt passed");
  await B.close();
  await C.close();
  const envelopes = await query(
    "select envelope from chat_epoch_sender_keys where sender_device_id=$1 and recipient_device_id=$2",
    [a.deviceId, b.deviceId],
  );
  const revoke = async (tx) => {
    await tx.execute(
      sql`update users set status='disabled',last_deactivated_at=clock_timestamp(),authz_revocation_epoch=authz_revocation_epoch+1 where id=${b.userId}`,
    );
    return hook.onPrincipalRevoked(tx, {
      instanceId,
      userId: b.userId,
      deviceId: null,
      reason: "user_deactivated",
      targetUserEpoch: "1",
    });
  };
  const before = await epoch();
  await assert.rejects(
    db.db.transaction(async (tx) => {
      await revoke(tx);
      throw new Error("rollback");
    }),
    /rollback/,
  );
  assert.deepEqual(await epoch(), before);
  await db.db.transaction(revoke);
  await db.db.transaction(revoke);
  assert.deepEqual(await epoch(), {
    epoch: String(BigInt(before.epoch) + 1n),
    roster: String(BigInt(before.roster) + 1n),
  });
  const stale = { ...old, clientMsgId: randomUUID(), mediaIds: [] };
  assert.equal(
    await A.evaluate(
      `c.request("messages",${JSON.stringify(stale)}).catch(e=>[e.status,e.code].join("/"))`,
    ),
    "409/EPOCH_STALE",
  );
  assert.equal(
    (await query("select 1 from chat_messages where client_msg_id=$1", [stale.clientMsgId])).length,
    0,
  );
  const original = envelopes[0].envelope;
  assert.equal(
    await A.evaluate(`c.request("sender-keys",[${JSON.stringify(original)}]).catch(e=>e.code)`),
    "ROSTER_STALE",
  );
  const current = await epoch();
  const revoked = { ...original, channelEpochId: current.epoch, rosterVersion: current.roster };
  assert.equal(
    await A.evaluate(`c.request("sender-keys",[${JSON.stringify(revoked)}]).catch(e=>e.code)`),
    "RECIPIENT_REVOKED",
  );
  await A.evaluate(`c.revoke("${other.deviceId}")`);
  assert.equal(BigInt((await epoch()).epoch), BigInt(current.epoch) + 1n);
  assert.equal(
    (
      await query(
        "select count(*)::int as n from chat_epoch_sender_keys where recipient_device_id=$1 and channel_epoch_id>=$2",
        [b.deviceId, current.epoch],
      )
    )[0].n,
    0,
  );
  await audit();
  // Run the packaged UI as well as the protocol client. Exercise actual input, paste and drop handlers.
  const burst = async (payload, count) => {
    // Sign a burst first so rendering, storage and page catch-up cannot spread
    // the requests beyond the server's ten-second window on a busy machine.
    return A.evaluate(
      `c.exclusive(async()=>{
        const mail=await c.refresh(), h=c.history, d=c.device, clear=${JSON.stringify(payload)};
        if(c.devices.length!==1) throw Error("unexpected recipient");
        const r=h.chain(d.deviceId) ?? new Ratchet(crypto.getRandomValues(new Uint8Array(32)));
        const batch=[];
        for(let n=0;n<${count};n++){
          const aad=messageAad(d.instanceId,d.userId,{senderDeviceId:d.deviceId,
            channelEpochId:mail.epoch,chainStep:r.step,clientMsgId:crypto.randomUUID(),
            envelopeKind:clear.kind,cardLocalAppUuid:null,mediaIds:[]});
          batch.push(await encrypt(h.state.identity,r,aad,clear));
        }
        await h.advance(d.deviceId,r);
        const codes=[];
        for(const body of batch) codes.push(await c.request("messages",body).then(()=>200,e=>e.status));
        return codes;
      })`,
    );
  };
  const rateCheck = async (payload, limit) => {
    const counts = await burst(payload, limit + 1);
    const [{ recent }] = await query(
      "select count(*)::int as recent from chat_messages where sender_user_id=$1 and envelope_kind=$2 and created_at>clock_timestamp()-interval '10 seconds'",
      [a.userId, payload.kind],
    );
    assert.equal(recent, limit);
    assert.deepEqual(counts, [...Array(limit).fill(200), 429]);
  };
  await query(
    "update chat_messages set created_at=clock_timestamp()-interval '20 seconds' where sender_user_id=$1",
    [a.userId],
  );
  await rateCheck({ kind: "text", markdown: marker }, 8);
  await rateCheck(
    { kind: "reaction", reactionKey: "heart", active: true, targetMessageId: card.messageId },
    20,
  );
  await query(
    "update chat_messages set created_at=clock_timestamp()-interval '20 seconds' where sender_user_id=$1",
    [a.userId],
  );
  const lastEpoch = await epoch();
  await query("update chat_channel_epochs set message_count=1000 where channel_epoch_id=$1", [
    lastEpoch.epoch,
  ]);
  await maintain(db.db, config.chat);
  assert.equal(BigInt((await epoch()).epoch), BigInt(lastEpoch.epoch) + 1n);
  await query(
    "update chat_channel_epochs set created_at=clock_timestamp()-interval '24 hours' where channel_epoch_id=$1",
    [(await epoch()).epoch],
  );
  await maintain(db.db, config.chat);
  assert.equal(BigInt((await epoch()).epoch), BigInt(lastEpoch.epoch) + 2n);
  // Back up one message, then five. Use real signed requests to move the five
  // across the page boundary, without altering the server's page size or limits.
  const passA = randomBytes(24).toString("hex");
  markers.push(Buffer.from(passA));
  const clearViews = () => A.evaluate("c.exclusive(()=>c.refresh(true)).then(()=>true)");
  await A.evaluate("c.ws.onmessage=null");
  await clearViews();
  await coolDown();
  const originals = [await post(A, "history-0")];
  const one = await A.evaluate(`c.backup("${passA}")`);
  for (let n = 1; n < 5; n++) originals.push(await post(A, `history-${n}`));
  assert.equal(await A.evaluate("c.views.filter(v=>v.clear).length"), 5);
  const alternative = await A.evaluate(`c.backup("${passB}")`);
  const latest = await A.evaluate(`c.backup("${passA}")`);
  const historyIds = originals.map((v) => v.messageId);
  const advanceHistory = async (count) => {
    await coolDown();
    assert.deepEqual(
      await burst({ kind: "text", markdown: marker }, count),
      Array(count).fill(200),
    );
  };
  for (let n = 0; n < 12; n++) await advanceHistory(8);
  await clearViews();
  const visible = `c.views.filter(v=>${JSON.stringify(historyIds)}.includes(v.message.messageId)).length`;
  assert.equal(await A.evaluate(visible), 4);
  const stateBefore = () =>
    A.evaluate("JSON.stringify([c.device,c.history.state.chains[c.device.deviceId]])");
  const chainBefore = await stateBefore();
  const cached = `Promise.all(${JSON.stringify(historyIds)}.map(id=>c.history.read(id))).then(rows=>rows.filter(Boolean).length)`;
  // Truncated reconciliation and an aborted local transaction must leave no partial index.
  for (const failure of ["short", "abort"]) {
    assert(
      await A.evaluate(`(async()=>{
      const request=c.request.bind(c), proto=IDBObjectStore.prototype, put=proto.put;
      let hit=false;
      c.request=async(...args)=>{const result=await request(...args);
        if("${failure}"==="short"&&args[0]==="history"){hit=true;return result.slice(1)}
        return result};
      proto.put=function(value,key){
        const req=put.call(this,value,key);
        if("${failure}"==="abort"&&String(key).endsWith(":view:${historyIds[3]}")){hit=true;this.transaction.abort()}
        return req;
      };
      try{await c.unlock("${passA}","${latest}");return false}catch{return hit}
      finally{c.request=request;proto.put=put}
    })()`),
    );
    assert.equal(await A.evaluate(cached), 0);
  }
  const complete = await A.evaluate(`c.unlock("${passA}","${latest}")`);
  assert.equal(complete.restored, 5);
  assert.equal(await A.evaluate(cached), 5);
  await A.evaluate("c.loadEarlier()");
  assert(await A.evaluate(`c.earlier.views.at(-1).clear.markdown==="${marker}-history-0"`));
  assert.equal(await stateBefore(), chainBefore);
  await A.evaluate("c.showLatest()");
  await advanceHistory(4);
  await clearViews();
  assert.equal(await A.evaluate(visible), 0);
  assert.equal(await A.evaluate(cached), 0);
  apiInfo("101 messages: 5/5 restored across pages, rollback and sending state verified");

  const E = await browser(edge, "history-device", "/protocol.html");
  const recoveryDevice = await joinDevice(E);
  assert.equal(recoveryDevice.userId, a.userId);
  assert.notEqual(recoveryDevice.deviceId, a.deviceId);
  assert.equal(await E.evaluate(cached), 0);
  assert.equal(await E.evaluate(visible), 0);
  await query(
    "update chat_encrypted_key_backups set encrypted_archive=reverse(encrypted_archive) where archive_id=$1 and part=0",
    [latest],
  );
  await E.send("Page.navigate", { url: `${origin}/chat` });
  await E.send("Page.navigate", { url: `${origin}/account?tab=backup` });
  await waitFor(E, 'document.querySelector("#panel-settings-chat")!==null');
  const choose = async (id, phrase) => {
    await waitFor(
      E,
      `document.querySelector('select[aria-label="选择备份批次"] option[value="${id}"]')!==null`,
    );
    await E.evaluate(`(()=>{
      const sel=document.querySelector('select[aria-label="选择备份批次"]');
      sel.value="${id}";sel.dispatchEvent(new Event("change",{bubbles:true}));
      const input=document.querySelector('input[aria-label="恢复口令"]');
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value").set.call(input,"${phrase}");
      input.dispatchEvent(new Event("input",{bubbles:true}));
    })()`);
    await clickButton(E, "解锁历史");
  };
  const dialogText = "document.querySelector('#panel-settings-chat')?.innerText";
  const indexCount = `new Promise((resolve,reject)=>{
    const open=indexedDB.open("daydream-chat");
    open.onerror=()=>reject(open.error);
    open.onsuccess=()=>{
      const keys=open.result.transaction("keys").objectStore("keys").getAllKeys();
      keys.onsuccess=()=>resolve(keys.result.filter(key=>${JSON.stringify(historyIds)}.some(id=>key.endsWith(":view:"+id))).length);
      keys.onerror=()=>reject(keys.error);open.result.close()
    };
  })`;
  for (const id of ["", latest]) {
    await choose(id, passA);
    await waitFor(
      E,
      `${dialogText}?.includes("清单损坏") && !document.querySelector('input[aria-label="恢复口令"]').disabled`,
    );
    assert(
      await E.evaluate(
        `!!document.querySelector('#panel-settings-chat [role="alert"]') && !!document.querySelector('input[aria-label="恢复口令"]').value`,
      ),
    );
    assert.equal(await E.evaluate(indexCount), 0);
  }
  apiInfo("Settings: corrupt latest manifest blocked with zero writes");
  await query(
    "update chat_encrypted_key_backups set encrypted_archive=reverse(encrypted_archive) where archive_id=$1 and part=0",
    [latest],
  );
  await choose(latest, passA);
  await waitFor(E, `${dialogText}?.includes("已恢复 5/5")`);
  assert.equal(await E.evaluate(indexCount), 5);
  await E.send("Page.navigate", { url: `${origin}/chat` });
  await waitFor(E, 'document.querySelector("textarea")!==null');
  const pageCount = `[...document.querySelectorAll('[role="log"] article')].filter(el=>el.innerText.includes("${marker}-history-")).length`;
  for (let n = 0; n < 2; n++) {
    await waitFor(E, `document.querySelectorAll('[role="log"] article').length===100`);
    assert.equal(await E.evaluate(pageCount), 0);
    await clickButton(E, "加载更早消息");
    await waitFor(E, `${pageCount}===5`);
    for (let k = 0; k < 5; k++)
      assert(await E.evaluate(`document.body.innerText.includes("${marker}-history-${k}")`));
    if (!n) {
      await clickButton(E, "返回最新消息");
      await waitFor(E, `${pageCount}===0`);
      await E.evaluate("window.reloading=true");
      await E.send("Page.reload");
      await wait(
        () =>
          E.evaluate("!window.reloading && document.querySelector('textarea')!==null").catch(
            () => false,
          ),
        "history reload",
      );
    }
  }
  await E.send("Page.navigate", { url: `${origin}/account?tab=backup` });
  await waitFor(E, 'document.querySelector("#panel-settings-chat")!==null');
  await choose(one, passA);
  await waitFor(E, `${dialogText}?.includes("已恢复 1/1")`);
  await choose(alternative, passB);
  await waitFor(E, `${dialogText}?.includes("已恢复 5/5")`);
  await E.send("Page.navigate", { url: `${origin}/chat` });
  await waitFor(E, 'document.querySelector("textarea")!==null');
  await waitFor(E, `document.querySelectorAll('[role="log"] article').length===100`);
  await clickButton(E, "加载更早消息");
  await waitFor(E, `${pageCount}===5`);
  await A.evaluate(`c.action("${historyIds[0]}","recall")`);
  await A.evaluate(`c.action("${historyIds[1]}","delete")`);
  await waitFor(E, `${pageCount}===3`);
  await E.send("Page.navigate", { url: `${origin}/account?tab=backup` });
  await waitFor(E, 'document.querySelector("#panel-settings-chat")!==null');
  await choose(latest, passA);
  await waitFor(
    E,
    `${dialogText}?.includes("已恢复 3/5") && ${dialogText}?.includes("已撤回 1 条，管理员删除 1 条")`,
  );
  assert.equal(await E.evaluate(indexCount), 3);
  await E.send("Page.navigate", { url: "about:blank" });
  await E.close();
  await A.evaluate(`c.revoke("${recoveryDevice.deviceId}")`);
  assert.equal(
    await A.evaluate(
      `c.request("history",{deviceId:"${recoveryDevice.deviceId}",messageIds:${JSON.stringify(historyIds)}}).catch(e=>e.status)`,
    ),
    403,
  );
  apiInfo(
    "Settings: 105 messages, 5/5 restored, earlier page and reload readable, recall and deletion excluded",
  );
  await A.evaluate(`(()=>{
 const request=c.request.bind(c);
 window.barrier=new Promise(resolve=>{window.resumeSend=resolve});
 c.request=async(...args)=>{if(args[0]==="messages"){window.inFlight=true;await barrier}return request(...args)};
 for(let i=1;i<=3;i++)c.enqueue({kind:"text",markdown:"${marker}-queued-"+i},[]);
 })()`);
  await waitFor(A, "window.inFlight&&c.outbox.length===3&&c.outbox.every(row=>row.saved)");
  assert.equal(await A.evaluate("new Set(c.outbox.map(row=>row.id)).size"), 3);
  await A.evaluate("window.resumeSend()");
  await waitFor(A, "!c.outbox.length");
  assert.deepEqual(
    await A.evaluate(
      `c.views.map(v=>v.clear?.markdown).filter(x=>x?.startsWith("${marker}-queued-"))`,
    ),
    [1, 2, 3].map((i) => `${marker}-queued-${i}`),
  );
  apiInfo("Three queued messages accepted before first ACK and delivered once in order");
  quota.full = true;
  await A.evaluate(`(()=>{
    c.enqueue({kind:"text",markdown:"${marker}-photo"},[new File(["quota"],"fixture.txt",{type:"text/plain"})]);
    c.enqueue({kind:"text",markdown:"${marker}-after-507"},[]);
  })()`);
  await waitFor(
    A,
    `c.outbox.length===1&&c.outbox[0].storageHold&&c.views.some(v=>v.clear?.markdown==="${marker}-after-507")`,
  );
  const heldId = await A.evaluate("c.outbox[0].id");
  await A.evaluate("c.close();start()");
  await waitFor(A, "c.outbox.length===1&&c.outbox[0].storageHold");
  assert.equal(await A.evaluate("c.outbox[0].id"), heldId);
  assert.equal(quota.rejections, 1);
  quota.full = false;
  await A.evaluate("c.retryItem(c.outbox[0])");
  await waitFor(
    A,
    `!c.outbox.length&&c.views.filter(v=>v.clear?.markdown==="${marker}-photo").length===1`,
  );
  apiInfo(
    "507 pauses only rejected upload across restart, later text delivered, manual retry successful",
  );
  await pg.query(
    "INSERT INTO users(instance_id,oidc_issuer,oidc_subject,username,display_name,email) VALUES($1,$2,'restore-subject','member_restore','Restore','restore@example.test')",
    [instanceId, config.oidcIssuerUrl],
  );
  const oldInstall = await browser(chrome, "old-install", "/protocol.html");
  const replacement = await browser(edge, "replacement", "/protocol.html");
  const previous = await login(oldInstall, "member_restore");
  const incoming = await login(replacement, "member_restore");
  assert.equal(await oldInstall.evaluate('c.request("trust/recovery").catch(e=>e.status)'), 403);
  await oldInstall.close();
  await replacement.evaluate("c.requestRecovery()");
  const restore = await A.evaluate(
    `c.request("trust/recovery").then(rs=>rs.find(r=>r.deviceId==="${incoming.deviceId}"))`,
  );
  assert.equal(restore.status, "recovery");
  await A.evaluate(`c.review(${JSON.stringify(restore)},"reset")`);
  const activeIds = async () =>
    (
      await query(
        "select device_id from chat_device_keys where user_id=$1 and revoked_at is null",
        [previous.userId],
      )
    ).map((r) => r.device_id);
  assert.deepEqual(await activeIds(), [previous.deviceId]);
  await replacement.evaluate("c.close();start()");
  assert.deepEqual(await activeIds(), [incoming.deviceId]);
  apiInfo("Replacement consumed administrator approval and revoked the old device atomically");
  assert.equal(
    await replacement.evaluate(`c.revoke("${incoming.deviceId}").catch(e=>e.status)`),
    409,
  );
  await replacement.close();
  {
    const freshInstall = await browser(chrome, "local-rescue", "/protocol.html");
    const fresh = await login(freshInstall, "member_restore");
    const ticket = await freshInstall.evaluate("c.waiting.id");
    const rescue = (user) =>
      execFileSync(
        process.execPath,
        [
          "apps/api/dist/recover-device.js",
          user,
          ticket,
          fresh.deviceId,
          "isolated rescue exercise",
        ],
        {
          env: { ...process.env, INSTANCE_ID: instanceId, DATABASE_URL: dbUrl.href },
          stdio: "pipe",
        },
      );
    assert.throws(() => rescue("admin"));
    rescue("member_restore");
    assert.throws(() => rescue("member_restore"));
    assert.deepEqual(await activeIds(), [incoming.deviceId]);
    await freshInstall.evaluate("c.close();start()");
    assert.deepEqual(await activeIds(), [fresh.deviceId]);
    assert.equal(
      (
        await query(
          "select 1 from chat_local_recoveries where request_id=$1 and consumed_at is not null",
          [ticket],
        )
      ).length,
      1,
    );
    apiInfo("Last device protected and local rescue bound to one pending device");
    const peer = await browser(edge, "parallel-revoke", "/protocol.html");
    const peerId = (await login(peer, "member_restore")).deviceId;
    const pending = await freshInstall.evaluate(
      `c.request("trust").then(rs=>rs.find(r=>r.deviceId==="${peerId}"))`,
    );
    await freshInstall.evaluate(`c.review(${JSON.stringify(pending)},"approve")`);
    await peer.evaluate("c.close();start()");
    assert.equal((await activeIds()).length, 2);
    const results = await Promise.all([
      freshInstall.evaluate(`c.revoke("${fresh.deviceId}").then(()=>200,e=>e.status)`),
      peer.evaluate(`c.revoke("${peerId}").then(()=>200,e=>e.status)`),
    ]);
    assert.deepEqual(results.sort(), [200, 409]);
    assert.equal((await activeIds()).length, 1);
    await Promise.all([freshInstall.close(), peer.close()]);
    apiInfo("Concurrent self-revocations leave exactly one trusted device");
    const own = await browser(chrome, "self-recovery", "/protocol.html");
    await login(own, "admin");
    const selfRequest = await own.evaluate("c.requestRecovery().then(()=>c.waiting)");
    assert.equal(selfRequest.status, "recovery");
    assert.equal(
      await A.evaluate(`c.review(${JSON.stringify(selfRequest)},"reset").catch(e=>e.status)`),
      403,
    );
    await own.evaluate("c.requestRecovery(true)");
    await own.close();
    apiInfo("Administrator cannot approve own recovery");
  }
  await audit();
  cpSync(resolve("apps/web/dist"), site, { recursive: true });
  const manifest = join(site, "manifest.webmanifest");
  if (existsSync(manifest)) assert(!("share_target" in JSON.parse(readFileSync(manifest, "utf8"))));
  await A.send("Emulation.setDeviceMetricsOverride", {
    width: 360,
    height: 780,
    mobile: true,
    deviceScaleFactor: 1,
  });
  await A.send("Page.navigate", { url: `${origin}/chat` });
  await waitFor(
    A,
    'document.querySelector("textarea") && document.body.innerText.includes("加密公屏")',
  );
  await A.idle(log);
  const [linkedBefore] = await query(
    "select count(*)::int as n from chat_media_uploads where status='LINKED'",
  );
  const selected = requests.length;
  const countBefore = statSync(log).size;
  for (const mode of ["input", "paste", "drop"]) {
    await A.evaluate(`(()=>{
     const data=new DataTransfer();data.items.add(new File(["${marker}"],"${filename}-${mode}.txt",{type:"text/plain"}));
     const section=document.querySelector("textarea").closest("section");
     if("${mode}"==="input"){const el=section.querySelector('input[type="file"]');el.files=data.files;el.dispatchEvent(new Event("change",{bubbles:true}))}
     if("${mode}"==="paste")section.dispatchEvent(new ClipboardEvent("paste",{clipboardData:data,bubbles:true,cancelable:true}));
     if("${mode}"==="drop")section.dispatchEvent(new DragEvent("drop",{dataTransfer:data,bubbles:true,cancelable:true}));
    })()`);
    await waitFor(A, `document.body.innerText.includes("${filename}-${mode}.txt")`);
  }
  assert.equal(requests.length, selected);
  assert.equal(statSync(log).size, countBefore);
  await A.evaluate("document.querySelector('button[aria-label=\"确认加密并发送\"]').click()");
  await wait(
    () =>
      query("select count(*)::int as n from chat_media_uploads where status='LINKED'").then(
        (rows) => rows[0].n === linkedBefore.n + 3,
      ),
    "confirmed upload",
  );
  await audit();
  apiInfo("Chat browser checks passed");
} finally {
  console.log = apiInfo;
  console.warn = apiWarn;
  console.error = apiError;
  await Promise.allSettled([...browsers].map((b) => b.close()));
  for (const child of children)
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
  for (const child of children)
    if (child.exitCode === null && child.signalCode === null)
      await Promise.race([once(child, "exit"), sleep(2000)]);
  stopChat?.();
  server?.closeAllConnections();
  server?.close();
  await db?.close();
  await pg?.end();
  await admin.query(`drop database if exists "${name}"`);
  await admin.end();
  rmSync(root, { recursive: true, force: true, maxRetries: 3 });
}
