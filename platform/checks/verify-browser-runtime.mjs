// Browser-only integration check. Compile the real hotel worker and its SDK
// transport with Vite. Only the identity authority and cloud RPC are fixtures.
// Pass a directory of current built examples, then optional Playwright engines.
import assert from "node:assert/strict";
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign,
  verify,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const web = createRequire(new URL("../../apps/web/package.json", import.meta.url));
const playwright = web("playwright");
const { build } = await import(pathToFileURL(web.resolve("vite")));
const root = fileURLToPath(new URL("../../apps/web/v2/", import.meta.url));
const [samples, ...engines] = process.argv.slice(2);
assert(samples, "Pass the directory containing the built example projects");
if (!engines.length) engines.push("chromium");
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const secret = () => randomBytes(32).toString("base64url");
const instance = randomUUID();
const issue = sha("accepted-test-policy");
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const prefix = "/traveler/";

function sample(slug) {
  const result = JSON.parse(readFileSync(join(samples, slug, "dream.json"), "utf8"));
  const descriptor = structuredClone(result);
  for (const layer of Object.values(descriptor.layers)) layer.body = undefined;
  for (const layer of Object.values(result.layers))
    if (layer.role === "cloud") layer.body = undefined;
  const dream = randomUUID();
  const digest = sha(JSON.stringify(descriptor));
  const request = {
    dream,
    digest,
    version: result.version,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
    hostSdkVersion: result.sdkVersion,
  };
  return { slug, result, request };
}
const fixtures = Object.fromEntries(
  ["radio", "points", "keepsake", "report", "location"].map((key) => [key, sample(key)]),
);
const requests = Object.fromEntries(Object.entries(fixtures).map(([key, v]) => [key, v.request]));
const byId = new Map(Object.values(fixtures).map((v) => [v.request.dream, v]));
function lease(item, account) {
  const { dream, digest } = item.request;
  const revision = "1".repeat(40);
  const source = `https://example.test/${item.slug}`;
  const message = ["ddh-program-v1", instance, dream, revision, source, digest].join("\n");
  const signature = sign(null, Buffer.from(message), privateKey).toString("base64url");
  const key = publicKey.export({ format: "jwk" }).x;
  const verifiedAt = Math.floor(Date.now() / 1000);
  return {
    verifiedAt,
    validUntil: verifiedAt + 7 * 86400,
    revision: 1,
    issue,
    proof: {
      revision,
      source,
      signature,
      key,
      title: item.slug,
      slug: item.slug,
      summary: "",
      category: "test",
    },
    agreement: {
      account,
      snapshot: { instance, scope: `${dream}@${digest}`, digest: issue },
      state: { accepted: true },
    },
  };
}

// The fixture replaces only the top-level page. It uses the normal frontend
// transport, local business session, cloud helper and device grant broker.
async function assets() {
  const entry = resolve(root, "browser-check.ts");
  const main = `
    import {webInfo,post,rpc} from "./connection";
    import {browserBackend,setBrowserRoute} from "./browser/connection";
    import {encodeInvite,decodeInvite,inviteFields} from "./connectionInvite";
    import {loginTarget} from "./web-login";
    import {renderConfirmation} from "./browser/confirmation";
    import {businessSession,context} from "../../../platform/sdk/src/client";
    import {cloudFunctions} from "../../../platform/sdk/src/functions";
    import {bytes} from "../../../platform/sdk/src/program";
    import {resolveLocalProxyCall} from "./LocalProxy";
    import {deviceGrant} from "./DeviceGrant";
    const prompt = new URLSearchParams(location.search).get("ddh-confirm");
    if (prompt) renderConfirmation(document.body,prompt);
    else {
      const runs={};
      async function open(key){
        const d = window.ids[key];
        const {result:program,epoch,local} = await rpc("open",d);
        const source=key==="report"?"ledger":program.defaultFrontend;
        const identity={...d,epoch};
        const {channel}=await rpc("local",{...identity,...local,frontend:source,method:"attach"});
        const fixed={...identity,session:local.session,channel};
        const turn=businessSession(rpc,identity,fixed);
        const dispatch=async (name,input={})=>{
          const result=await resolveLocalProxyCall(program,source,{name,input,version:1},
            program.actions.filter(a=>a.cloud),turn.dispatch);
          if(!result.allowed)throw Error(result.error);
          return result;
        };
        const localCall=(method,data)=>rpc("local",{...fixed,method,...data,request:crypto.randomUUID()});
        const invoke=(name,input={})=>localCall("invoke",{name,input,version:1});
        const read=async (name,input={})=>{
          const {ticket,call}=await dispatch(name,input);
          try {
            const row=await localCall("resource",{...call.input,dreamCall:ticket});
            return await turn.present(ticket,row);
          } catch(e) {await turn.cancel(ticket).catch(()=>{});throw e}
        };
        // Run the actual example in the hotel's QuickJS worker. Only the
        // local module chooses which object to read and what to display.
        let state={};
        const journal=async (id,text="")=>{
          const guest=new Worker(new URL("./program.worker.ts",import.meta.url),{type:"module"});
          let sequence=0;
          const run=(method,args)=>new Promise((resolve,reject)=>{
            const id=++sequence;
            const timer=setTimeout(()=>reject(Error("SCRIPT_TIMEOUT")),12000);
            guest.onmessage=({data})=>{
              if(data.id!==id)return;
              clearTimeout(timer);
              if(data.error)reject(Error(data.error));
              else resolve(data.result);
            };
            guest.onerror=()=>{clearTimeout(timer);reject(Error("SCRIPT_ERROR"))};
            guest.postMessage({id,method,args});
          });
          try {
            await run("init",[new TextDecoder("utf-8",{fatal:true}).decode(bytes(program.layers[source]))]);
            const out=await run("interact",[id,state,{},text]);
            if(!["open.journal","store.journal"].includes(out.call.name))throw Error("BAD_INTENT");
            const value=await read(out.call.name,out.call.input).catch(e=>{
              if(e.message!=="LOCAL_PRIVACY_CANCELLED")throw e;
              return {error:e.message};
            });
            const reply=await run("receive",[{name:out.call.name,value},out.state,{}]);
            state=reply.state;
            if(!value.error&&(!value.revision||state.versions.journal!==value.revision))
              throw Error("MISSING_REVISION");
            return (await run("view",[state,{}])).text;
          } finally {guest.terminate()}
        };
        const close=()=>rpc("close",{dream:d.dream,session:local.session});
        runs[key]={identity,source,turn,dispatch,localCall,invoke,read,journal,close};
      }
      window.app={webInfo,post,rpc,browserBackend,context,open,runs,cloudFunctions,deviceGrant,
        setBrowserRoute,encodeInvite,decodeInvite,inviteFields,loginTarget};
    }
  `;
  const result = await build({
    root,
    configFile: false,
    publicDir: false,
    envFile: false,
    base: "./",
    logLevel: "error",
    define: { "import.meta.env.VITE_PRODUCT": JSON.stringify("traveler") },
    plugins: [
      {
        name: "check-entry",
        resolveId: (id) => (id === entry ? id : null),
        load: (id) => (id === entry ? main : null),
      },
    ],
    worker: { format: "es", rollupOptions: { output: { entryFileNames: "device/[name].js" } } },
    build: {
      write: false,
      rollupOptions: { input: entry, output: { entryFileNames: "assets/entry.js" } },
    },
  });
  const files = new Map(
    result.output.map((o) => [o.fileName, o.type === "asset" ? o.source : o.code]),
  );
  assert(files.has("device/browser.worker.js"));
  files.set(
    "index.html",
    '<!doctype html><meta charset="utf-8"><body><script type="module" src="./assets/entry.js"></script>',
  );
  const hashes = Object.fromEntries([...files].map(([key, bytes]) => [key, sha(bytes)]));
  const shell = { files: hashes, revision: sha(JSON.stringify(hashes)) };
  files.set(
    "browser-shell.js",
    `globalThis.ddhShell=${JSON.stringify(shell)};\n${readFileSync(join(root, "browser/shell.js"), "utf8")}`,
  );
  return files;
}

const scopes = [
  "dreams",
  "localCompute",
  "localState",
  "mediaPlayback",
  "privacy",
  "functions",
  "location",
  "records",
];
const retain = {
  rememberAccount: true,
  keepLoggedIn: true,
  autoLogin: true,
  backgroundOnline: true,
  retainLocalData: true,
  retainDeviceKeys: true,
};
const draft = {
  entry: "https://hotel.example.test",
  proxy: "https://proxy.example.test:8443",
  headers: { "X-Hotel-Product": "traveler", "X-Route-Group": "blue", Cookie: "ddh_route=hotel" },
};
const policy = {
  entry: draft.entry,
  proxies: [draft.proxy],
  headers: ["x-hotel-product", "x-route-group"],
  cookies: ["ddh_route"],
};
function profile(options = {}) {
  return {
    id: randomUUID(),
    context: randomUUID(),
    instance,
    name: "测试旅者",
    product: "traveler",
    route: secret(),
    revision: 1,
    version: "0.3.3",
    channel: "stable",
    webCapabilities: scopes,
    favorites: [],
    loginChoices: {
      cloudAllowed: [],
      localAllowed: ["singleLocation"],
      localDenied: [],
      pending: false,
      retention: retain,
    },
    ...options,
  };
}
function checkProof(req, body, tokens, user) {
  const [challenge, key, seq, signature] = req.headers["x-daydream-worker"].split(".");
  const proof = tokens.get(challenge);
  assert(proof && !proof.used.has(seq));
  proof.used.add(seq);
  const raw = Buffer.from(key, "base64url");
  const context = req.headers["x-daydream-context"] ?? "";
  const route = req.headers["x-daydream-route"] ?? "";
  const signed = [
    "ddh.browser.v1",
    "traveler",
    challenge,
    key,
    seq,
    context,
    route,
    sha(body),
  ].join("\n");
  const publicKey = createPublicKey({
    format: "jwk",
    key: {
      kty: "EC",
      crv: "P-256",
      x: raw.subarray(1, 33).toString("base64url"),
      y: raw.subarray(33).toString("base64url"),
    },
  });
  assert(
    verify(
      "sha256",
      Buffer.from(signed),
      { key: publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(signature, "base64url"),
    ),
  );
  const { command } = JSON.parse(body);
  if (command !== "me" || context) assert.equal(context, user.context);
  if (command !== "me") assert.equal(route, user.route);
  if (proof.key) assert.equal(proof.key, key);
  else {
    assert.equal(command, "me");
    proof.key = key;
  }
}

async function serve(files) {
  const tokens = new Map();
  const fixture = {
    user: profile(),
    calls: [],
    errors: [],
    offline: false,
    signedOut: true,
    loginRequests: 0,
  };
  const app = createServer((req, res) => {
    async function handle() {
      const { url } = req;
      if (fixture.offline) return req.socket.destroy();
      const json = (v) => res.setHeader("Content-Type", "application/json").end(JSON.stringify(v));
      if (!url.startsWith(prefix)) return res.writeHead(404).end();
      const path = url.slice(prefix.length);
      if (!path) return res.setHeader("Content-Type", "text/html").end(files.get("index.html"));
      if (files.has(path))
        return res
          .setHeader(
            "Content-Type",
            path === "index.html"
              ? "text/html"
              : path.endsWith(".wasm")
                ? "application/wasm"
                : "text/javascript",
          )
          .end(files.get(path));
      if (path === "index.html-runtime/browser-worker.js") {
        assert.equal(req.headers["sec-fetch-dest"], "worker");
        assert.equal(req.headers["sec-fetch-site"], "same-origin");
        const token = secret();
        tokens.set(token, { used: new Set() });
        res.setHeader(
          "Content-Security-Policy",
          "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self'; base-uri 'none'",
        );
        return res
          .setHeader("Content-Type", "text/javascript")
          .setHeader("Cache-Control", "no-store")
          .end(
            `import '../device/browser.worker.js';\nglobalThis.startHotelBackend('${token}');\n`,
          );
      }
      const { user } = fixture;
      if (path === "client/info")
        return json({
          architecture: "browser",
          instance,
          product: "traveler",
          site: "hotel",
          webCapabilities: scopes,
          publicOrigin: fixture.origin,
          publicPath: prefix,
          authenticated: !fixture.signedOut,
          hasAccounts: true,
          modes: ["external"],
          connection: policy,
          approvalOrigin: "https://identity.example.test",
          webIsolation: "separate-origin",
          version: user.version,
          channel: user.channel,
        });
      if (req.method !== "POST") return res.writeHead(404).end();
      let body = "";
      for await (const chunk of req) body += chunk;
      if (path === "client/connection") {
        assert.deepEqual(JSON.parse(body), draft);
        fixture.candidate = secret();
        return json({
          instance,
          product: "traveler",
          route: fixture.candidate,
          modes: ["internal"],
          expires: Math.floor(Date.now() / 1000) + 600,
        });
      }
      if (path === "client/login?mode=internal") {
        fixture.loginRequests++;
        const route = fixture.candidate;
        if (!route || JSON.parse(body).route !== route) {
          res.statusCode = 409;
          return json({ error: "CONNECTION_EXPIRED" });
        }
        assert.deepEqual(JSON.parse(body), { mode: "internal", route });
        assert.equal(req.headers["x-daydream-route"], route);
        fixture.candidate = undefined;
        user.route = route;
        fixture.attempt = sha(secret());
        return json({
          mode: "internal",
          loginAttempt: fixture.attempt,
          webIsolation: "separate-origin",
          authorize: `https://identity.example.test/_ddh/start/${secret()}`,
        });
      }
      if (path === "client/cancel") {
        assert.deepEqual(JSON.parse(body), { loginAttempt: fixture.attempt });
        fixture.attempt = undefined;
        return json({ cancelled: true });
      }
      if (path === "client/accounts") {
        const { action, target } = JSON.parse(body);
        assert.equal(req.headers["x-daydream-context"], user.context);
        assert.equal(action, "switch");
        assert.equal(target, fixture.next.id);
        fixture.user = fixture.next;
        return json({ current: target, context: fixture.user.context });
      }
      assert.equal(path, "client/rpc");
      const { command, data } = JSON.parse(body);
      checkProof(req, body, tokens, user);
      fixture.calls.push(command);
      assert(!("dreamCall" in data || "localSession" in data || "localChannel" in data));
      if (command === "me") {
        if (fixture.signedOut) {
          assert(fixture.attempt);
          assert.equal(data.loginAttempt, fixture.attempt);
          if (fixture.awaitingLogin) {
            res.statusCode = 401;
            return json({ error: "SIGNED_OUT" });
          }
          if (fixture.wrongRoute) return json({ ...user, route: secret() });
          fixture.signedOut = false;
        }
        return json(user);
      }
      if (command === "catalog") return json([]);
      if (command === "close") return json({ closed: true });
      const item = byId.get(data.dream);
      assert.equal(item?.request.digest, data.digest);
      if (command === "open" || command === "check") {
        if (command === "check" && fixture.declineCheck) {
          res.statusCode = 403;
          return json({ error: fixture.declineCheck });
        }
        const result =
          command === "open"
            ? item.result
            : data.locationProbe
              ? { allowed: true, automaticDevice: true, revision: "1", locationIntervalMs: 1000 }
              : null;
        const offline = item.slug === "keepsake" ? lease(item, user.id) : undefined;
        return json({
          state: "CURRENT",
          target: data.digest,
          epoch: 1,
          deadline: null,
          result,
          offline,
        });
      }
      if (command === "functionAccess") return json({ enabled: true, allowed: true });
      if (command === "callFunction") {
        assert.equal(item.slug, "points");
        assert.equal(data.name, "points.claim");
        assert.deepEqual(data.input, {});
        return json({
          name: data.name,
          version: 1,
          value: { amount: 10, balance: 10, day: "2026-01-01", awarded: true },
        });
      }
      assert.fail(`Unexpected remote command ${command}`);
    }
    handle().catch((error) => {
      fixture.errors.push(error);
      res.writeHead(500).end();
    });
  });
  await new Promise((resolve) => app.listen(0, "127.0.0.1", resolve));
  fixture.origin = `http://127.0.0.1:${app.address().port}`;
  fixture.close = () => {
    app.close();
    app.closeAllConnections();
  };
  return fixture;
}

async function run(engine, files) {
  assert(["chromium", "firefox", "webkit"].includes(engine));
  const browser = await playwright[engine].launch({ headless: true });
  const fixture = await serve(files);
  const address = `${fixture.origin + prefix}index.html`;
  const context = await browser.newContext({ serviceWorkers: "allow" });
  context.setDefaultTimeout(12000);
  async function page(url = address) {
    const tab = await context.newPage();
    tab.on("pageerror", (error) => fixture.errors.push(error));
    await tab.goto(url);
    await tab.waitForFunction(() => !!window.app);
    await tab.evaluate((ids) => {
      window.ids = ids;
    }, requests);
    return tab;
  }
  async function boot(tab, offline = false) {
    const account = await tab.evaluate(async () => {
      const site = await app.webInfo();
      if (!app.browserBackend()) throw Error("worker not active");
      const me = await app.rpc("me");
      return {
        id: me.id,
        offline: site.offline === true,
        disconnected: me.disconnected === true,
        hasRoute: "route" in me,
      };
    });
    assert.deepEqual(account, {
      id: fixture.user.id,
      offline,
      disconnected: offline,
      hasRoute: false,
    });
  }
  try {
    const first = await page(fixture.origin + prefix);
    const standby = await page();
    await standby.evaluate(() => app.webInfo());
    const route = await first.evaluate(async (input) => {
      const site = await app.webInfo();
      if (site.authenticated || !app.browserBackend()) throw Error("unexpected entry");
      const encoded = app.encodeInvite(app.inviteFields(input, site.product), site.product);
      const imported = app.decodeInvite(encoded, site.product, site.connection);
      const bad = await app
        .post("connection", { ...imported, proxy: "https://unknown.example.test" })
        .then(
          () => "ALLOWED",
          (e) => e.message,
        );
      if (bad !== "CONNECTION_PROXY") throw Error(`wrong route policy ${bad}`);
      let route;
      app.probe = async () => {
        const answer = await app.post("connection", imported);
        route = answer.route;
        await app.setBrowserRoute(route);
        return route;
      };
      app.login = async () => {
        const answer = await app.post("login?mode=internal", { mode: "internal", route });
        app.loginTarget(site, "internal", answer);
        return answer.loginAttempt;
      };
      return app.probe();
    }, draft);
    assert.equal(route, fixture.candidate);
    await assert.rejects(
      standby.evaluate(async (route) => {
        await app.setBrowserRoute(route);
        return app.post("login?mode=internal", { mode: "internal", route });
      }, route),
      /CONNECTION_EXPIRED/,
    );
    await assert.rejects(
      first.evaluate(
        (route) => app.post("login?mode=external", { mode: "external", route }),
        route,
      ),
      /AUTH_METHOD_DISABLED/,
    );
    const initial = await first.evaluate(() => app.login());
    assert.equal(initial, fixture.attempt);
    fixture.awaitingLogin = true;
    await assert.rejects(
      first.evaluate((loginAttempt) => app.rpc("me", { loginAttempt }), initial),
      /SIGNED_OUT/,
    );
    fixture.awaitingLogin = false;
    await assert.rejects(
      first.evaluate(() => app.rpc("me", { loginAttempt: "0".repeat(64) })),
      /LOGIN_SUPERSEDED/,
    );
    await first.evaluate((loginAttempt) => app.post("cancel", { loginAttempt }), initial);
    await assert.rejects(
      first.evaluate((loginAttempt) => app.rpc("me", { loginAttempt }), initial),
      /LOGIN_SUPERSEDED/,
    );
    await assert.rejects(
      first.evaluate(() => app.login()),
      /CONNECTION_EXPIRED/,
    );
    assert.equal(fixture.loginRequests, 1);
    const secondRoute = await first.evaluate(() => app.probe());
    assert.notEqual(secondRoute, route);
    assert.equal(secondRoute, fixture.candidate);
    const mismatched = await first.evaluate(() => app.login());
    fixture.wrongRoute = true;
    await assert.rejects(
      first.evaluate((loginAttempt) => app.rpc("me", { loginAttempt }), mismatched),
      /ACCOUNT_CHANGED/,
    );
    assert.equal(await first.evaluate(() => app.context()), undefined);
    fixture.wrongRoute = false;
    await assert.rejects(
      first.evaluate(() => app.login()),
      /CONNECTION_EXPIRED/,
    );
    assert.equal(fixture.loginRequests, 2);
    const thirdRoute = await first.evaluate(() => app.probe());
    assert.notEqual(thirdRoute, secondRoute);
    assert.equal(thirdRoute, fixture.candidate);
    const again = await first.evaluate(() => app.login());
    assert.equal(fixture.loginRequests, 3);
    assert.notEqual(again, initial);
    const logged = await first.evaluate(async (loginAttempt) => {
      const me = await app.rpc("me", { loginAttempt });
      return { id: me.id, hasRoute: "route" in me };
    }, again);
    assert.deepEqual(logged, { id: fixture.user.id, hasRoute: false });
    await standby.close();
    console.log(engine, "invite, route policy, tab, login attempt and cancellation isolated");
    const next = await page();
    await boot(next);
    await first.evaluate(() => app.open("radio"));
    const radio = await first.evaluate(() => app.runs.radio.invoke("music.status"));
    assert.deepEqual(radio.value, { playing: false, plays: 0 });
    assert(radio.fuel > 0);
    const visits = fixture.calls.filter((x) => x === "open").length;
    await assert.rejects(
      next.evaluate(() => app.open("radio")),
      /ALREADY_RUNNING/,
    );
    assert.equal(fixture.calls.filter((x) => x === "open").length, visits);
    await first.evaluate(() => app.runs.radio.close());
    console.log(engine, "radio executed in browser, duplicate tab blocked");
    await first.evaluate(() => app.open("points"));
    await assert.rejects(
      first.evaluate(() => {
        const p = app.runs.points;
        return app.cloudFunctions(app.rpc, p.identity, p.source).invoke("points.claim", 1, {});
      }),
      /INVALID_INPUT|OPERATION_DENIED|LOCAL_BACKEND_REQUIRED/,
    );
    const value = await first.evaluate(async () => {
      const p = app.runs.points;
      const issued = await p.dispatch("visit.checkIn");
      const { ticket, call, module } = issued;
      const remote = app.cloudFunctions(app.rpc, { ...p.identity, dreamCall: ticket }, p.source);
      const access = await remote.access(call.name, call.version);
      if (!access.allowed) throw Error("missing access");
      const answer = await remote.invoke(call.name, call.version, call.input);
      const repeat = await remote.invoke(call.name, call.version, call.input).then(
        () => "ALLOWED",
        (e) => e.message,
      );
      const projected = await p.turn.present(ticket, { ...answer.value, extra: "private" });
      return { module, repeat, projected };
    });
    assert.equal(value.module, "bridge");
    assert.equal(value.repeat, "OPERATION_DENIED");
    assert.deepEqual(value.projected, {
      amount: 10,
      balance: 10,
      day: "2026-01-01",
      awarded: true,
    });
    assert.equal(fixture.calls.filter((x) => x === "callFunction").length, 1);
    console.log(engine, "points issued by local module, projected and consumed once");
    await first.evaluate(() => app.open("location"));
    const device = await first.evaluate(async () => {
      const p = app.runs.location;
      async function probe(intent) {
        const issued = await p.dispatch(intent);
        const { mode, precision } = issued.call.input;
        const auth = app.deviceGrant(issued.ticket);
        const spec = {
          ...p.identity,
          locationProbe: { source: p.source, mode, precision },
          validationOnly: true,
        };
        const grant = await app.rpc("check", { ...spec, ...auth.next() });
        const finish = auth.finish();
        await app.rpc("check", { ...spec, ...finish });
        const repeat = await app.rpc("check", { ...spec, ...finish }).then(
          () => true,
          () => false,
        );
        await p.turn.present(issued.ticket, {});
        return [grant.result.automaticDevice, repeat];
      }
      return [await probe("journey.once"), await probe("journey.precise")];
    });
    assert.deepEqual(device, [
      [true, false],
      [false, false],
    ]);
    console.log(engine, "device decisions checked, precise location not preapproved");
    await first.evaluate(async () => {
      await app.rpc("open", { ...ids.keepsake, download: true });
      await app.open("keepsake");
      await app.runs.keepsake.journal("put.journal", "日记全文");
    });
    async function confirm(tab, button) {
      const launch = tab.getByText("打开本机确认窗口");
      await launch.waitFor();
      const [popup] = await Promise.all([context.waitForEvent("page"), launch.click()]);
      await popup.bringToFront();
      await popup.getByText("本地对象", { exact: false }).waitFor();
      // Firefox can close the window as part of the trusted click, before
      // Playwright acknowledges the action. The original read still has to
      // return the exact expected decision and data.
      try {
        await popup.getByRole("button", { name: button, exact: true }).click();
      } catch (error) {
        if (button === "取消" || !popup.isClosed() || !error.message.includes("closed"))
          throw error;
      }
      if (!popup.isClosed()) await popup.close();
      await tab.bringToFront();
    }
    const read = async (tab, choice) => {
      const [result] = await Promise.all([
        tab.evaluate(() => app.runs.keepsake.journal("get.journal")),
        confirm(tab, choice),
      ]);
      return result;
    };
    assert.equal(await read(first, "取消"), "已取消读取。");
    assert.equal(await read(first, "仅这一次"), "日记全文");
    console.log(engine, "QuickJS journal displayed cancellation, then original text on consent");
    await first.close();
    await next.close();
    fixture.offline = true;
    const disconnected = await page();
    await boot(disconnected, true);
    await disconnected.evaluate(() => app.open("keepsake"));
    assert.equal(await read(disconnected, "本次运行"), "日记全文");
    assert.equal(
      await disconnected.evaluate(async () => (await app.runs.keepsake.read("open.journal")).value),
      "日记全文",
    );
    fixture.offline = false;
    await disconnected.evaluate(() => app.rpc("me", { reconnect: true }));
    assert.deepEqual(await disconnected.evaluate(() => app.rpc("catalog")), []);
    assert.equal(
      await disconnected.evaluate(async () => (await app.runs.keepsake.read("open.journal")).value),
      "日记全文",
    );
    console.log(engine, "offline cold start, signed download, privacy scope and reconnect");
    fixture.declineCheck = "CONSENT_REQUIRED";
    await assert.rejects(
      disconnected.evaluate(() => app.runs.keepsake.read("open.journal")),
      /CONSENT_REQUIRED/,
    );
    assert.equal(
      await disconnected.evaluate(
        async () => (await app.rpc("offlineStatus", ids.keepsake)).installed,
      ),
      false,
    );
    fixture.declineCheck = undefined;
    await disconnected.evaluate(async () => {
      await app.rpc("open", { ...ids.keepsake, download: true });
      await app.open("keepsake");
    });
    assert.equal(await read(disconnected, "仅这一次"), "日记全文");
    console.log(
      engine,
      "denied revalidation discarded stale authorization and preserved the original journal",
    );
    const second = await page();
    await boot(second);
    fixture.next = profile();
    await second.evaluate(
      (id) => app.post("accounts", { action: "switch", target: id }),
      fixture.next.id,
    );
    await disconnected.waitForFunction(() => !app.context());
    await second.close();
    await disconnected.close();
    const switched = await page();
    await boot(switched);
    assert.equal(
      await switched.evaluate(async () => (await app.rpc("offlineStatus", ids.keepsake)).installed),
      false,
    );
    await switched.close();
    console.log(engine, "account switch invalidated peer workers and isolated the new account");
    const saved = fixture.user;
    const restricted = profile({ webCapabilities: ["dreams", "localCompute"] });
    fixture.user = restricted;
    const denied = await page();
    await boot(denied);
    await denied.evaluate(() => app.open("points"));
    const before = fixture.calls.length;
    await assert.rejects(
      denied.evaluate(async () => {
        const p = app.runs.points;
        const { ticket, call } = await p.dispatch("visit.checkIn");
        return app
          .cloudFunctions(app.rpc, { ...p.identity, dreamCall: ticket }, p.source)
          .invoke(call.name, call.version, call.input);
      }),
      /WEB_CAPABILITY_DISABLED/,
    );
    await assert.rejects(
      denied.evaluate(() => app.rpc("grant", { cap: "localState" })),
      /WEB_CAPABILITY_DISABLED/,
    );
    await assert.rejects(
      denied.evaluate(() =>
        app.rpc("check", {
          ...ids.location,
          locationProbe: { mode: "once", precision: "coarse", source: "main" },
        }),
      ),
      /WEB_CAPABILITY_DISABLED/,
    );
    assert.deepEqual(fixture.calls.slice(before), ["check"]);
    await denied.evaluate(() => app.runs.points.close());
    await denied.close();
    console.log(engine, "disabled scopes rejected before signing");
    const manual = profile({
      loginChoices: { ...saved.loginChoices, retention: { ...retain, autoLogin: false } },
    });
    fixture.user = manual;
    const loggedIn = await page();
    await boot(loggedIn);
    await loggedIn.evaluate(() => app.rpc("open", { ...ids.keepsake, download: true }));
    fixture.offline = true;
    await loggedIn.evaluate(() => app.open("keepsake"));
    await loggedIn.close();
    const restart = await page();
    await assert.rejects(
      restart.evaluate(() => app.webInfo()),
      /OFFLINE_UNAVAILABLE/,
    );
    await restart.close();
    fixture.offline = false;
    console.log(engine, "keeping a login allows download but does not imply automatic reentry");
    fixture.user = saved;
    const seed = await page();
    await boot(seed);
    await seed.evaluate(async () => {
      await app.open("report");
      await app.runs.report.invoke("report.sample");
      await app.runs.report.close();
    });
    await seed.close();
    for (const rememberAccount of [true, false]) {
      const retention = {
        rememberAccount,
        retainDeviceKeys: rememberAccount,
        retainLocalData: false,
        keepLoggedIn: false,
        autoLogin: false,
        backgroundOnline: false,
      };
      fixture.user = profile({ id: saved.id, loginChoices: { ...saved.loginChoices, retention } });
      const temporary = await page();
      await boot(temporary);
      await assert.rejects(
        temporary.evaluate(() => app.open("keepsake")),
        /LOCAL_STORAGE_UNAVAILABLE/,
      );
      const totals = await temporary.evaluate(async () => {
        await app.open("report");
        const p = app.runs.report;
        const before = await p.invoke("report.month", { month: 12 });
        await p.invoke("report.sample");
        const after = await p.invoke("report.month", { month: 12 });
        await p.close();
        return [before.value, after.value];
      });
      assert.deepEqual(totals, [
        { count: 0, total: 0 },
        { count: 2, total: 25 },
      ]);
      await temporary.close();
    }
    fixture.user = { ...saved, context: randomUUID(), route: secret() };
    const original = await page();
    await boot(original);
    await original.evaluate(() => app.open("report"));
    const total = await original.evaluate(() =>
      app.runs.report.invoke("report.month", { month: 12 }),
    );
    assert.deepEqual(total.value, { count: 2, total: 25 });
    assert.equal(total.revision, 1);
    await original.close();
    console.log(engine, "temporary and incognito ledgers isolated, permanent revision unchanged");
    assert.deepEqual(fixture.errors, []);
  } catch (error) {
    throw fixture.errors[0] ?? error;
  } finally {
    await context.close();
    await browser.close();
    fixture.close();
  }
}

const compiled = await assets();
for (const engine of engines) await run(engine, compiled);
