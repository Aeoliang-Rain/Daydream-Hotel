import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import ts from "typescript";
import { Coordinator, SigningService } from "../apps/api/dist/modules/catalog/coordinator.js";
import {
  allPages,
  bindProducer,
  jobSchema,
  outcome,
  taskSchema,
} from "../apps/api/dist/modules/catalog/producer.js";
import { credentialSchema } from "../apps/api/dist/modules/forgejo/access.js";
import { parseReceiveCommands } from "../apps/api/dist/modules/forgejo/smart-http.js";
import { signer } from "../deploy/forgejo/sign.mjs";
import {
  CatalogTier1ItemSchema,
  PackageTier2Schema,
  bytesDigest,
  canonicalJcs,
  evaluateLaunch,
  inspectWasm,
  parseEnvelope,
  parseWireJson,
  signatureDomains,
  utf8,
  verifyCatalog,
  verifyPackage,
} from "../packages/contracts/dist/index.js";
import { DaydreamError, compute, isDaydreamError } from "../packages/sdk/dist/index.js";
import { testPort } from "./test-ports.mjs";

async function browserCatalog(send, product) {
  const require = createRequire(new URL("../apps/web/package.json", import.meta.url));
  const { build } = require("esbuild");
  // A minimal guest speaks the actual channel protocol without depending on a
  // particular SDK version. The host, schemas, grants and package loader are real.
  const guest = `
    const nonce=document.currentScript.dataset.boot;
    addEventListener("message", e=>{
      if(e.data!==nonce)return;
      const port=e.ports[0];
      port.onmessage=({data})=>{
        if(data.type==="init"){
          parent.postMessage({handshake:{
            protocol:data.protocol,
            sdkVersion:data.sdkVersion,
            hasApp:!!data.app&&typeof data.app.slug==="string",
            hasEnv:!!data.env&&typeof data.env.formFactor==="string",
            hasUser:!!data.user&&typeof data.user.id==="string",
            hasLaunch:data.launch!==undefined,
            hasLimits:!!data.limits,
            collectionLimit:data.limits?.maxCollectionRecords,
            hasTheme:!!data.theme,
            capabilities:Array.isArray(data.capabilities)?data.capabilities:[],
          }},"*");
          port.postMessage({type:"mounted"});
          port.postMessage({type:"request",id:1,op:"kv.get",args:{key:"probe",scope:"user"}});
          port.postMessage({type:"request",id:2,op:"social.requestShareCard",args:{title:"Demo",summary:""}});
      port.postMessage({type:"request",id:3,op:"members.list",args:{}});
        }else if(data.type==="result"||data.type==="error")parent.postMessage({reply:data},"*");
      };
      port.postMessage({type:"ready"});
    });
    parent.postMessage({type:"boot",bootNonce:nonce},"*");`;
  const { outputFiles } = await build({
    bundle: true,
    write: false,
    jsx: "automatic",
    logLevel: "silent",
    minify: true,
    define: { "import.meta.env": "{}", "process.env.NODE_ENV": '"production"' },
    plugins: [
      {
        name: "guest",
        setup(b) {
          b.onResolve({ filter: /guest-runtime\.txt\?raw$/ }, () => ({
            path: "fixture",
            namespace: "guest",
          }));
          b.onLoad({ filter: /.*/, namespace: "guest" }, () => ({
            contents: guest,
            loader: "text",
          }));
        },
      },
    ],
    stdin: {
      resolveDir: join(process.cwd(), "apps/web"),
      loader: "tsx",
      contents: `
      import {createRoot} from "react-dom/client";
      import {QueryClientProvider,QueryClient} from "@tanstack/react-query";
      import {DaydreamHostProvider} from "@daydream/sdk/host";
      import {defaultLimits} from "@daydream/contracts";
      import {PluginFrame} from "./src/shell/PluginFrame.tsx";
      import {loadCatalog,configureCatalog,loadSignedBundle} from "./src/shell/catalog.ts";
      window.fetch=async url=>{
        const path=String(url);
        if(path.endsWith("/api/v1/miniapps/limits"))return Response.json({ok:true,data:{...defaultLimits,maxCollectionRecords:407}});
        if(path.endsWith("/catalog"))return new Response(fixtures.catalogs[window.scenario]);
        if(path.includes("/api/v1/storage/")&&path.includes("/kv/"))
          return Response.json({ok:true,data:{value:42,version:1}});
        if(path.endsWith("/api/v1/auth/instance"))
          return Response.json({ok:true,data:{services:{}}});
        if(!path.includes("/assets/"))return new Response(fixtures.manifests[path.split("/").at(-1)]);
        if(window.scenario==="interrupted")return new Response(new ReadableStream({start(c){
          c.enqueue(new Uint8Array([1]));
          setTimeout(()=>c.error(Error("interrupted stream")),5);
        }}));
        return new Response(window.scenario==="broken"?"x".repeat(fixtures.code.length):fixtures.code);
      };
      window.openCatalog=async (trust,scenario)=>{
        window.scenario=scenario;
        const caps=new Set(["kv.storage"]);
        configureCatalog({trust,versions:[],policy:()=>()=>[caps,caps,caps,caps]});
        window.entries=(await loadCatalog()).plugins;
        return window.entries.length;
      };
      window.activate=(n,fail=false)=>loadSignedBundle(window.entries[n],new AbortController().signal,async()=>{if(fail)throw Error("INITIALIZATION_ABORTED")}).then(()=>true);
      window.mount=(n)=>new Promise((resolve,reject)=>{
        const replies=[];
        let handshake=null;
        const host=document.body.appendChild(document.createElement("section"));
        const app=createRoot(host);
        const timeout=setTimeout(()=>reject(Error("RPC timeout")),6000);
        function reply(e){
          if(e.source!==host.querySelector("iframe")?.contentWindow)return;
          if(e.data.handshake)handshake=e.data.handshake;
          if(e.data.reply)replies.push(e.data.reply);
          if(handshake&&replies.some(r=>r.id===1)&&replies.some(r=>r.id===2)&&replies.some(r=>r.id===3)){
            clearTimeout(timeout);
            removeEventListener("message",reply);
            app.unmount();host.remove();
            resolve({handshake,replies:[...replies].sort((x,y)=>x.id-y.id)});
          }
        }
        addEventListener("message",reply);
        app.render(<QueryClientProvider client={new QueryClient()}><DaydreamHostProvider value={{user:{}}}>
          <PluginFrame item={window.entries[n]} retry={{used:false}} reload={()=>{}}/>
        </DaydreamHostProvider></QueryClientProvider>);
      });`,
    },
  });
  const code = Buffer.from("export default ()=>null");
  const sample = await fixture();
  const { trust, privateKey, catalog, item, manifest } = sample;
  sample.close();
  const other = generateKeyPairSync("ed25519");
  const pub = other.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const pin = {
    kid: "next",
    publicKeyBase64: pub.toString("base64"),
    sha256Fingerprint: digest(pub),
  };
  const next = { ...trust, roots: [pin] };
  const swapped = { ...trust, roots: [{ ...pin, kid: catalog.kid }] };
  const wire = (key, kind, payload) =>
    Buffer.from(
      JSON.stringify({
        payload,
        signatureBase64: sign(
          null,
          Buffer.from(signatureDomains[kind] + canonicalJcs(payload)),
          key,
        ).toString("base64"),
      }),
    );
  const certificate = JSON.parse(
    wire(privateKey, "rotation", {
      instanceId: catalog.instanceId,
      oldKid: catalog.kid,
      oldPubKeySha256: trust.roots[0].sha256Fingerprint,
      newKid: pin.kid,
      newPubKeyBytes: pin.publicKeyBase64,
      issuedAt: catalog.issuedAt,
      notBefore: catalog.issuedAt,
      expiresAt: catalog.expiresAt,
    }),
  );
  const approved = { ...next, endorsements: [certificate] };
  const manifests = new Map();
  function pack(key, kid, fields, slug, id) {
    const bytes = wire(key, "tier2", {
      ...manifest,
      ...fields,
      kid,
      assets: [{ kind: "js", path: "entry.js", size: code.length, sha256: digest(code) }],
    });
    manifests.set(digest(bytes), bytes);
    return {
      ...item,
      ...fields,
      slug,
      immutableUpstreamAppId: id,
      packageManifestSize: bytes.length,
      packageManifestDigest: digest(bytes),
    };
  }
  const old = pack(privateKey, catalog.kid, {}, "old-demo", "1");
  const fresh = pack(
    other.privateKey,
    pin.kid,
    {
      localAppUuid: randomUUID(),
      capabilities: { required: ["kv.storage"], optional: ["files.upload"] },
    },
    "new-demo",
    "2",
  );
  const original = wire(privateKey, "tier1", { ...catalog, items: [old] });
  const rotated = { ...catalog, items: [old, fresh], kid: pin.kid, catalogSequence: 2 };
  const catalogs = {
    original,
    broken: original,
    interrupted: original,
    swap: wire(other.privateKey, "tier1", { ...catalog, items: [old], catalogSequence: 2 }),
    rotated: wire(other.privateKey, "tier1", rotated),
    revoked: wire(other.privateKey, "tier1", {
      ...rotated,
      catalogSequence: 3,
      revokedKids: [catalog.kid],
    }),
    rollback: wire(other.privateKey, "tier1", { ...rotated, catalogSequence: 4 }),
  };
  // Use the same local document in two separate tabs. Only transport is
  // simulated. Web Locks, storage, Ed25519, reloads and the frame are native.
  const dir = mkdtempSync(join(tmpdir(), "catalog-browser-"));
  const file = join(dir, "index.html");
  const url = pathToFileURL(file).href;
  const asText = (entries) => Object.fromEntries(entries.map(([k, v]) => [k, v.toString()]));
  const fixtures = {
    catalogs: asText(Object.entries(catalogs)),
    manifests: asText([...manifests]),
    code: code.toString(),
  };
  writeFileSync(file, '<!doctype html><body><script src="host.js"></script>');
  writeFileSync(
    join(dir, "host.js"),
    `const fixtures=${JSON.stringify(fixtures)};
${outputFiles[0].text}`,
  );
  const targets = [];
  const key = JSON.stringify(`daydream.catalog.v2.${catalog.instanceId}`);
  const pinKey = JSON.stringify(`daydream.catalog.v2.${catalog.instanceId}.trust`);
  const read = `JSON.parse(localStorage.getItem(${key}))`;
  const ring = `JSON.parse(localStorage.getItem(${pinKey}))`;
  const discover = (t, c) => `openCatalog(${JSON.stringify(t)},${JSON.stringify(c)})`;
  async function page() {
    const { targetId } = await send("Target.createTarget", { url });
    targets.push(targetId);
    const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
    const run = async (expression) => {
      const r = await send(
        "Runtime.evaluate",
        { expression, awaitPromise: true, returnByValue: true },
        sessionId,
      );
      if (r.exceptionDetails)
        throw Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
      return r.result.value;
    };
    async function ready(before) {
      for (let n = 0; n < 250; n++) {
        if (
          await run(`typeof openCatalog==="function" && performance.timeOrigin!==${before}`).catch(
            () => false,
          )
        )
          return;
        await delay(20);
      }
      throw Error(`Catalog page did not initialize: ${await run("location.protocol")}`);
    }
    await ready(0);
    run.reload = async () => {
      const before = await run("performance.timeOrigin");
      await send("Page.reload", { ignoreCache: true }, sessionId);
      await ready(before);
    };
    return run;
  }
  try {
    const a = await page();
    const b = await page();
    for (const scenario of ["original", "broken", "interrupted"]) {
      await a("localStorage.clear()");
      await a(discover(trust, scenario));
      if (scenario !== "original")
        await assert.rejects(
          a("activate(0)"),
          scenario === "broken" ? /ASSET_INTEGRITY/ : /network|fetch|terminated|aborted|stream/i,
        );
      assert.equal(await a(read), null);
      await a.reload();
      assert.deepEqual(await a(`${ring}.anchor`), trust.roots[0]);
      await assert.rejects(a(discover(swapped, "swap")), /KEY_PIN_MISMATCH/);
      await assert.rejects(a(discover(next, "rotated")), /UNTRUSTED_KEY/);
    }
    await a("localStorage.clear()");
    const race = await Promise.allSettled([
      a(discover(trust, "original")),
      b(discover(swapped, "swap")),
    ]);
    assert.equal(race.filter((r) => r.status === "fulfilled").length, 1);
    assert.match(race.find((r) => r.status === "rejected").reason.message, /KEY_PIN_MISMATCH/);
    for (const order of [
      [1, 0],
      [0, 1],
    ]) {
      await a("localStorage.clear()");
      await a(discover(trust, "original"));
      await a("activate(0)");
      await b(discover(approved, "rotated"));
      await assert.rejects(b("activate(1,true)"), /INITIALIZATION_ABORTED/);
      await a("activate(0)");
      assert.equal(await a(`${read}.highestCatalogSequence`), 1);
      assert.equal(await a(`${ring}.anchor.kid`), pin.kid);
      await b(`activate(${order[0]})`);
      await a.reload();
      await a(discover(next, "rotated"));
      await a(`activate(${order[1]})`);
      assert.equal(await a(`${read}.highestCatalogSequence`), 2);
      assert.deepEqual(await a(`${ring}.verificationKeys.map(p=>p.kid)`), [catalog.kid, pin.kid]);
    }
    for (const i of [0, 1]) {
      const { handshake, replies } = await a(`mount(${i})`);
      assert.equal(handshake.protocol, 3);
      assert.equal(handshake.sdkVersion, "3.1.0");
      assert.equal(handshake.collectionLimit, 407);
      assert.equal(handshake.hasApp, true);
      assert.equal(handshake.hasEnv, true);
      assert.equal(handshake.hasUser, true);
      assert.equal(handshake.hasLaunch, true);
      assert.equal(handshake.hasLimits, true);
      assert.equal(handshake.hasTheme, true);
      assert.deepEqual(handshake.capabilities, ["kv.storage"]);
      assert.deepEqual(replies[0], {
        type: "result",
        id: 1,
        data: { value: 42, version: 1 },
      });
      assert.equal(replies[1].type, "error");
      assert.equal(replies[1].id, 2);
      assert.equal(replies[1].error.code, "USER_GESTURE_REQUIRED");
      assert.equal(replies[2].type, "error");
      assert.equal(replies[2].id, 3);
      assert.equal(replies[2].error.code, "PERMISSION_DENIED");
    }
    await b(discover(next, "revoked"));
    await assert.rejects(b("activate(0)"), /UNTRUSTED_KEY/);
    await assert.rejects(a("activate(0)"), /KEY_REVOCATION_ROLLBACK/);
    await assert.rejects(a(discover(next, "rollback")), /KEY_REVOCATION_ROLLBACK/);
    assert.equal(await b(`${read}.highestCatalogSequence`), 2);
    console.log(
      product,
      "first visit, stream loss, reload, tab race, failed upgrade recovery, both rotation orders, revocation and signed RPC passed",
      { protocol: 3 },
    );
  } finally {
    for (const targetId of targets) await send("Target.closeTarget", { targetId }).catch(() => {});
    rmSync(dir, { recursive: true, force: true });
  }
}

async function catalogActivation() {
  const sample = await fixture();
  const { item, service, proof, manifest, trust, catalog, privateKey } = sample;
  const data = new Map();
  const calls = [];
  const memory = {
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => data.set(key, value),
  };
  const source = readFileSync("apps/web/src/shell/catalog.ts", "utf8").replaceAll(
    "import.meta.env",
    "({})",
  );
  const js = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const contracts = await import("../packages/contracts/dist/index.js");
  const api = {};
  const caps = new Set(["kv.storage"]);
  const setup = (t) =>
    api.configureCatalog({ trust: t, versions: [], policy: () => () => [caps, caps, caps, caps] });
  let raw;
  let tier2;
  let fail;
  const fetcher = async (path) => {
    calls.push(path);
    const what = path.endsWith("catalog")
      ? "catalog"
      : path.includes("assets")
        ? "asset"
        : "manifest";
    if (what === fail) throw Error("interrupted");
    return new Response(
      what === "catalog" ? raw : what === "manifest" ? tier2 : "export default ()=>null",
    );
  };
  const locks = {
    request: async (key, options, action) => {
      assert(options.signal);
      return action();
    },
  };
  const controller = new AbortController();
  const load = async () => (await api.loadCatalog()).plugins[0];
  const bundle = (entry, initialize) => api.loadSignedBundle(entry, controller.signal, initialize);
  const signWire = (key, kind, payload) =>
    Buffer.from(
      JSON.stringify({
        payload,
        signatureBase64: sign(
          null,
          Buffer.from(signatureDomains[kind] + canonicalJcs(payload)),
          key,
        ).toString("base64"),
      }),
    );
  try {
    new Function(
      "exports",
      "require",
      "fetch",
      "localStorage",
      "navigator",
      "matchMedia",
      "innerWidth",
      js,
    )(
      api,
      (name) => (name === "@daydream/contracts" ? contracts : { onSessionReset() {} }),
      fetcher,
      memory,
      { locks },
      () => ({ matches: false }),
      1000,
    );
    setup(trust);
    tier2 = await service.sign("tier2", proof, manifest);
    item.packageManifestSize = tier2.length;
    item.packageManifestDigest = digest(tier2);
    const signed = (seq) =>
      signWire(privateKey, "tier1", { ...catalog, items: [item], catalogSequence: seq });
    raw = signed(4);
    const active = await load();
    const key = `daydream.catalog.v2.${catalog.instanceId}`;
    const pinned = () => JSON.parse(memory.getItem(`${key}.trust`));
    assert.deepEqual(pinned().anchor, trust.roots[0]);
    assert.equal(memory.getItem(key), null);
    for (fail of ["manifest", "asset", "initialization"]) {
      await assert.rejects(
        bundle(active, async () => {
          throw Error("interrupted");
        }),
        /interrupted/,
      );
      assert.equal(memory.getItem(key), null);
      assert.deepEqual(pinned().anchor, trust.roots[0]);
    }
    fail = undefined;
    await bundle(active);
    const prior = memory.getItem(key);
    const anchor = JSON.parse(prior);
    assert.deepEqual(anchor.anchor, trust.roots[0]);
    assert.equal(anchor.highestCatalogSequence, 4);
    raw = signed(5);
    const next = await load();
    for (fail of ["manifest", "asset", "initialization"]) {
      await assert.rejects(
        bundle(next, async () => {
          throw Error("interrupted");
        }),
        /interrupted/,
      );
      assert.equal(memory.getItem(key), prior);
    }
    fail = undefined;
    await bundle(active);
    const other = generateKeyPairSync("ed25519");
    const pub = other.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
    const pin = {
      kid: "rotated",
      publicKeyBase64: pub.toString("base64"),
      sha256Fingerprint: digest(pub),
    };
    const replacement = { ...trust, roots: [{ ...pin, kid: catalog.kid }] };
    const payload = { ...catalog, items: [item], catalogSequence: 6 };
    await assert.rejects(
      verifyCatalog(signWire(other.privateKey, "tier1", payload), replacement, anchor),
      /KEY_PIN_MISMATCH/,
    );
    payload.kid = pin.kid;
    const rotated = signWire(other.privateKey, "tier1", payload);
    const updated = { ...trust, roots: [pin] };
    await assert.rejects(verifyCatalog(rotated, updated, anchor), /UNTRUSTED_KEY/);
    const certificate = {
      instanceId: catalog.instanceId,
      oldKid: catalog.kid,
      oldPubKeySha256: anchor.anchor.sha256Fingerprint,
      newKid: pin.kid,
      newPubKeyBytes: pin.publicKeyBase64,
      issuedAt: catalog.issuedAt,
      notBefore: catalog.issuedAt,
      expiresAt: catalog.expiresAt,
    };
    const endorse = (p) => ({
      ...updated,
      endorsements: [JSON.parse(signWire(privateKey, "rotation", p))],
    });
    for (const invalid of [
      { extra: true },
      { oldPubKeySha256: "0".repeat(64) },
      { expiresAt: catalog.issuedAt },
      { instanceId: "other" },
    ]) {
      await assert.rejects(verifyCatalog(rotated, endorse({ ...certificate, ...invalid }), anchor));
    }
    const approved = endorse(certificate);
    await assert.rejects(
      verifyCatalog(
        signWire(other.privateKey, "tier1", { ...payload, revokedKids: [catalog.kid] }),
        approved,
        anchor,
      ),
    );
    assert.deepEqual((await verifyCatalog(rotated, approved, anchor)).watermark.anchor, pin);
    await bundle(next);
    await assert.rejects(bundle(active), /CATALOG_ROLLBACK/);
    for (const required of [true, false]) {
      const capabilities = {
        required: required ? ["kv.storage", "wasi.compute"] : ["kv.storage"],
        optional: required ? [] : ["wasi.compute"],
      };
      const attrs = { capabilities, wasiVersion: "preview1" };
      tier2 = signWire(privateKey, "tier2", {
        ...manifest,
        ...attrs,
        assets: [
          ...manifest.assets,
          { kind: "wasm", path: "main.wasm", size: 8, sha256: digest("wasm"), wasmMaxPages: 1 },
        ],
      });
      raw = signWire(privateKey, "tier1", {
        ...catalog,
        catalogSequence: required ? 7 : 8,
        items: [
          {
            ...item,
            ...attrs,
            packageManifestSize: tier2.length,
            packageManifestDigest: digest(tier2),
          },
        ],
      });
      calls.length = 0;
      const entry = await load();
      if (required) {
        assert(entry.disabledReason);
        await assert.rejects(bundle(entry));
        assert.equal(calls.length, 1);
      } else {
        assert.equal((await bundle(entry)).frame, undefined);
        assert.equal(calls.length, 3);
      }
    }
    data.clear();
    const write = memory.setItem;
    memory.setItem = () => {};
    await assert.rejects(load(), /KEY_PIN_MISMATCH/);
    memory.setItem = write;
    raw = signed(1);
    await load();
    setup(replacement);
    raw = signWire(other.privateKey, "tier1", { ...catalog, catalogSequence: 2 });
    await assert.rejects(load(), /KEY_PIN_MISMATCH/);
    setup(updated);
    raw = rotated;
    await assert.rejects(load(), /UNTRUSTED_KEY/);
    assert.equal(memory.getItem(key), null);
    setup(approved);
    await load();
    setup(updated);
    tier2 = await service.sign("tier2", proof, manifest);
    await bundle(await load());
    assert.deepEqual(
      pinned().verificationKeys.map((k) => k.kid),
      [catalog.kid, pin.kid],
    );
    raw = signWire(privateKey, "tier1", { ...catalog, catalogSequence: 7 });
    await assert.rejects(load(), /UNTRUSTED_KEY/);
    raw = signWire(other.privateKey, "tier1", {
      ...payload,
      catalogSequence: 7,
      revokedKids: [catalog.kid],
    });
    await assert.rejects(bundle(await load()), /UNTRUSTED_KEY/);
    assert.deepEqual(pinned().verificationKeys, [pin]);
    assert.equal(JSON.parse(memory.getItem(key)).highestCatalogSequence, 6);
    raw = signWire(other.privateKey, "tier1", { ...payload, catalogSequence: 8 });
    await assert.rejects(load(), /KEY_REVOCATION_ROLLBACK/);
    console.log(
      "Catalog activation, interruptions, key substitution and endorsements, revocation, zero-request policy passed",
    );
  } finally {
    sample.close();
  }
}
export async function sourceTests(db, query, work, user, client, service, sample, live) {
  const { checkDestination, Downloader } = await import(
    "../apps/api/dist/modules/catalog/download.js"
  );
  const { Subscriptions } = await import("../apps/api/dist/modules/catalog/sources.js");
  const { PackageStorage } = await import("../apps/api/dist/modules/catalog/pack.js");
  const { mirror, promote } = await import("../apps/api/dist/modules/catalog/mirror.js");
  const source = { id: "remote", origin: "https://packages.example.test" };
  for (const ip of [
    "127.0.0.1",
    "169.254.169.254",
    "192.168.5.4",
    "100.100.100.200",
    "::1",
    "::ffff:7f00:1",
    "fe80::1",
    "fd00:ec2::254",
    "10.1.2.3",
  ])
    assert.throws(() => checkDestination(new URL(source.origin), ip, source), ip);
  assert.throws(() => checkDestination(new URL("http://packages.example.test"), "8.8.8.8", source));
  if (!process.env.SOURCE_TEST_IP) return;
  const ip = process.env.SOURCE_TEST_IP;
  const { createServer } = await import("node:https");
  const tls = {
    cert: readFileSync(process.env.NODE_EXTRA_CA_CERTS),
    key: readFileSync(process.env.SOURCE_TEST_KEY),
  };
  const port = Number(process.env.DAYDREAM_TEST_PORT_BASE) + 64;
  const origin = `https://${ip}:${port}`;
  const cdn = `https://${ip}:${port + 1}`;
  const upstream = generateKeyPairSync("ed25519");
  const instanceId = randomUUID();
  const uuid = randomUUID();
  const pub = upstream.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const trust = {
    instanceId,
    roots: [
      { kid: "remote", publicKeyBase64: pub.toString("base64"), sha256Fingerprint: digest(pub) },
    ],
    endorsements: [],
  };
  const policy = {
    id: source.id,
    origin,
    token: randomBytes(32).toString("hex"),
    privateAddresses: { [origin]: [ip], [cdn]: [ip] },
    redirects: [cdn],
    repository: "/member/demo.git",
    trust,
  };
  const signWire = (kind, payload) =>
    Buffer.from(
      JSON.stringify({
        payload,
        signatureBase64: sign(
          null,
          Buffer.from(signatureDomains[kind] + canonicalJcs(payload)),
          upstream.privateKey,
        ).toString("base64"),
      }),
    );
  let tier1;
  let tier2;
  const manifests = new Map();
  let broken = false;
  let seen = 0;
  const wasmHeader = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]);
  const wasmDigest = digest(wasmHeader);
  const prepare = (n, expanded = false) => {
    const fields = {
      localAppUuid: uuid,
      version: `${n}.0.0`,
      capabilities: { required: ["kv.storage"], optional: expanded ? ["files.upload"] : [] },
    };
    tier2 = signWire("tier2", { ...sample.manifest, ...fields, instanceId, kid: "remote" });
    tier1 = signWire("tier1", {
      ...sample.catalog,
      instanceId,
      kid: "remote",
      catalogSequence: n,
      items: [
        {
          ...sample.item,
          ...fields,
          packageManifestSize: tier2.length,
          packageManifestDigest: digest(tier2),
        },
      ],
    });
  };
  const server = createServer(tls, (req, res) => {
    if (req.url === "/forbidden")
      return res.writeHead(302, { Location: "https://127.0.0.1/" }).end();
    if (req.url.startsWith("/member/demo.git/")) {
      const adv = req.method === "GET";
      const chunks = [];
      req
        .on("data", (b) => chunks.push(b))
        .on("end", () => {
          if (adv) res.write("001e# service=git-upload-pack\n0000");
          res.end(
            execFileSync(
              "git",
              ["upload-pack", "--stateless-rpc", ...(adv ? ["--advertise-refs"] : []), "demo.git"],
              { cwd: work, input: Buffer.concat(chunks) },
            ),
          );
        });
      return;
    }
    if (req.url.includes("/raw/")) return res.end(readFileSync("deploy/forgejo/release.yml"));
    if (req.url.endsWith("/catalog")) return res.end(tier1);
    if (req.url.includes("/assets/"))
      return res.writeHead(302, { Location: `${cdn}/asset/${req.url.split("/").at(-1)}` }).end();
    res.end(manifests.get(req.url.split("/").at(-1)) ?? tier2);
  });
  const second = createServer(tls, (req, res) => {
    assert.equal(req.headers.authorization, undefined);
    seen++;
    if (broken) return res.destroy();
    const requested = req.url.split("/").at(-1);
    res.end(requested === wasmDigest ? wasmHeader : "export default ()=>null");
  });
  await Promise.all([
    new Promise((r) => server.listen(port, ip, r)),
    new Promise((r) => second.listen(port + 1, ip, r)),
  ]);
  const sizes = new Map();
  const quota = {
    reserveBeforeWrite: async () => ({ receiptId: randomUUID(), fencingToken: "1" }),
    finalizeWrite: async (_tx, _receipt, _token, { primaryBlob: b }) =>
      sizes.set(b.blobId, b.actualDiskBytes),
    acquireReadLease: async (_tx, _i, _a, id) => ({
      storagePath: id,
      blobId: id,
      byteLength: sizes.get(id),
    }),
    releaseReadLease: async () => {},
    fenceAndDrainWrite: async () => {},
    confirmDrainedToPendingDelete: async () => {},
  };
  const store = new PackageStorage(db, quota, work);
  const co = live ?? new Coordinator(db, client, store, service, async () => {});
  const sub = new Subscriptions(co, [policy]);
  const high = async () =>
    Number(
      (await query("select highest_catalog_sequence n from trusted_source_watermarks"))[0]?.n ?? 0,
    );
  const sync = () => sub.sync("remote", "1", user);
  try {
    await query("update users set role='admin'");
    await assert.rejects(new Downloader(policy).read("/forbidden", 16));
    await assert.rejects(new Downloader({ ...policy, privateAddresses: {} }).read("/", 16));
    const before = await query("select count(*) n from provenance_drafts");
    execFileSync("git", ["-C", "demo.git", "tag", "v1.0.0"], { cwd: work });
    const snap = await mirror(sub, "remote", "v1.0.0");
    assert.deepEqual(await query("select count(*) n from provenance_drafts"), before);
    const temp = client.can;
    client.config.workflowDigest = digest(readFileSync("deploy/forgejo/release.yml"));
    client.can = async () => false;
    await assert.rejects(promote(sub, "remote", snap.tag, snap.sha, "1", user));
    client.can = temp;
    prepare(1);
    const pending = await sync();
    assert.equal(pending.state, "PENDING");
    assert.equal(await high(), 0);
    await assert.rejects(sub.publish(pending.id));
    await assert.rejects(sub.publish(pending.id, user));
    const { item } = await sub.publish(pending.id, user, "remote-demo");
    assert.notEqual(item.localAppUuid, sample.item.localAppUuid);
    assert.notEqual(item.localAppUuid, uuid);
    const [local] = await query("select tier1_envelope_utf8 raw from catalog_instance_state");
    const verified = await verifyCatalog(local.raw, sample.trust);
    await verifyPackage(
      (
        await query("select tier2_envelope_utf8 raw from catalog_packages where import_id=$1", [
          pending.id,
        ])
      )[0].raw,
      sample.trust,
      verified.catalog,
      item,
    );
    assert.equal(await high(), 1);
    prepare(2, true);
    broken = true;
    await assert.rejects(sync());
    broken = false;
    assert.equal(await high(), 1);
    const denied = await sync();
    assert.equal(denied.state, "PENDING");
    await sub.reject(denied.id, user);
    await assert.rejects(sub.publish(denied.id, user));
    assert.equal(await high(), 1);
    const next = await sync();
    const real = co.signer.sign;
    co.signer.sign = async () => {
      throw Error("unavailable");
    };
    await assert.rejects(sub.publish(next.id, user), /unavailable/);
    assert.equal(await high(), 1);
    co.signer.sign = real;
    await sub.publish(next.id, user);
    assert.equal(await high(), 2);
    prepare(1);
    await assert.rejects(sync(), /CATALOG_ROLLBACK/);
    assert(seen >= 3);
    const delegate = { sourceId: "archive", localAppUuid: randomUUID(), slug: "archive-demo" };
    const entry = (fields, expanded = false, version = "3.0.0", options = {}) => {
      const { slug, ...common } = fields;
      const capabilities = options.capabilities ?? {
        required: ["kv.storage"],
        optional: expanded ? ["files.upload"] : [],
      };
      const signed = signWire("tier2", {
        ...sample.manifest,
        ...common,
        instanceId,
        kid: "remote",
        capabilities,
        permissions: options.permissions ?? sample.manifest.permissions,
        assets: options.assets ?? sample.manifest.assets,
        version,
      });
      manifests.set(digest(signed), signed);
      return {
        ...sample.item,
        ...fields,
        slug,
        capabilities,
        version,
        packageManifestDigest: digest(signed),
        packageManifestSize: signed.length,
      };
    };
    const direct = entry({ sourceId: "self", localAppUuid: uuid, slug: sample.item.slug }, true);
    const other = entry(delegate);
    const merged = (items, catalogSequence = 3) =>
      signWire("tier1", { ...sample.catalog, instanceId, kid: "remote", catalogSequence, items });
    const qualified = (name) => sub.sync("remote", "1", user, name);
    const count = async () => (await query("select count(*) n from source_imports"))[0].n;
    const initial = await count();
    const reads = seen;
    const sources = [policy, { ...policy, origin: cdn }];
    await assert.rejects(new Subscriptions(co, sources).sync("remote", "1", user));
    await assert.rejects(new Subscriptions(co, sources.reverse()).sync("remote", "1", user));
    for (const items of [
      [direct, other],
      [other, direct],
      [direct, { ...other, sourceId: "self" }],
    ]) {
      tier1 = merged(items);
      await assert.rejects(sync());
      await assert.rejects(qualified("missing"));
      assert.equal(await count(), initial);
      assert.equal(seen, reads);
      assert.equal(await high(), 2);
    }
    tier1 = merged([{ ...direct, localAppUuid: randomUUID() }]);
    await assert.rejects(sync());
    assert.equal(await count(), initial);
    const pendingImports = [];
    for (const items of [
      [direct, other],
      [other, direct],
    ]) {
      tier1 = merged(items);
      const target = await qualified("archive");
      assert.equal(target.state, "PENDING");
      assert.deepEqual(target.item, other);
      pendingImports.push(target.id);
    }
    await sub.reject(pendingImports[0], user);
    const selected = pendingImports[1];
    const evidence = (await query("select * from source_imports where id=$1", [selected]))[0];
    assert.equal(evidence.upstream_uuid, delegate.localAppUuid);
    assert.equal(evidence.upstream_source_id, "archive");
    assert.deepEqual(evidence.tier1, tier1);
    assert.deepEqual(evidence.tier2, manifests.get(other.packageManifestDigest));
    await assert.rejects(
      new Subscriptions(co, [{ ...policy, origin: cdn }]).publish(selected, user),
    );
    await query("update source_imports set upstream_source_id='self' where id=$1", [selected]);
    await assert.rejects(sub.publish(selected, user));
    await query("update source_imports set upstream_source_id='archive' where id=$1", [selected]);
    await assert.rejects(sub.publish(selected, user, item.slug));
    assert.equal(await high(), 2);
    const { item: imported } = await sub.publish(selected, user, "second-demo");
    assert.notEqual(imported.localAppUuid, item.localAppUuid);
    assert.notEqual(imported.sourceId, item.sourceId);
    assert.equal(await high(), 3);
    const same = await qualified("self");
    const revised = same.state === "PENDING" ? await sub.publish(same.id, user) : same;
    assert.equal(revised.item.localAppUuid, item.localAppUuid);
    assert.deepEqual(revised.item.capabilities.optional, ["files.upload"]);
    assert.deepEqual(imported.capabilities.optional, []);
    for (const app of [item, imported]) {
      const [partition] = await query(
        "insert into miniapp_kv(app_slug,scope,key,value) values($1,'app','same-key',$2) returning local_app_uuid",
        [app.slug, JSON.stringify(app.slug)],
      );
      assert.equal(partition.local_app_uuid, app.localAppUuid);
    }
    const fourth = entry(delegate, true, "4.0.0");
    tier1 = merged([direct, fourth], 4);
    const approval = await qualified("archive");
    assert.equal(approval.state, "PENDING");
    await assert.rejects(sub.publish(approval.id));
    assert.equal(await high(), 3);
    const promoted = await sub.publish(approval.id, user);
    assert.equal(promoted.item.localAppUuid, imported.localAppUuid);
    assert.equal(promoted.item.slug, "second-demo");
    assert.equal(await high(), 4);
    const values = await query("select value from miniapp_kv where local_app_uuid=$1", [
      item.localAppUuid,
    ]);
    assert.deepEqual(values, [{ value: item.slug }]);
    const sameScopeBase = entry(
      { sourceId: "self", localAppUuid: uuid, slug: "remote-demo" },
      true,
      "5.0.0",
    );
    tier1 = merged([sameScopeBase], 5);
    const autoPublished = await qualified("self");
    assert.equal(autoPublished.state, "PUBLISHED");
    assert.equal(autoPublished.item.version, "5.0.0");
    assert.equal(autoPublished.item.localAppUuid, item.localAppUuid);
    assert.deepEqual(autoPublished.item.capabilities.optional, ["files.upload"]);
    assert.equal(await high(), 5);
    const sdkRangeChanged = entry(
      { sourceId: "self", localAppUuid: uuid, slug: "remote-demo", sdkRange: "^3.1.0" },
      true,
      "5.0.1",
    );
    tier1 = merged([sdkRangeChanged], 6);
    const sdkRangePending = await qualified("self");
    assert.equal(sdkRangePending.state, "PENDING");
    assert.equal(sdkRangePending.item.version, "5.0.1");
    assert.equal(await high(), 5);
    const endpointA = {
      id: "vendor",
      origin: "https://api.vendor.test",
      paths: ["/v1/"],
      methods: ["GET"],
      purpose: "Fetch vendor data",
      sends: ["none"],
      receives: ["json"],
    };
    const endpointB = { ...endpointA, origin: "https://api2.vendor.test" };
    const netCapabilities = {
      required: ["kv.storage", "net.egress"],
      optional: ["files.upload"],
    };
    const netBase = entry(
      { sourceId: "self", localAppUuid: uuid, slug: "remote-demo", sdkRange: "^3.1.0" },
      true,
      "5.2.0",
      {
        permissions: { kv: true, net: { endpoints: [endpointA] } },
        capabilities: netCapabilities,
      },
    );
    tier1 = merged([netBase], 7);
    const netBasePending = await qualified("self");
    assert.equal(netBasePending.state, "PENDING");
    assert.equal(await high(), 5);
    const netPublished = await sub.publish(netBasePending.id, user);
    assert.equal(netPublished.item.version, "5.2.0");
    assert.equal(await high(), 7);
    const netChanged = entry(
      { sourceId: "self", localAppUuid: uuid, slug: "remote-demo", sdkRange: "^3.1.0" },
      true,
      "5.2.1",
      {
        permissions: { kv: true, net: { endpoints: [endpointB] } },
        capabilities: netCapabilities,
      },
    );
    tier1 = merged([netChanged], 8);
    const netPending = await qualified("self");
    assert.equal(netPending.state, "PENDING");
    assert.equal(netPending.item.version, "5.2.1");
    assert.equal(await high(), 7);
    await sub.reject(netPending.id, user);
    assert.equal(await high(), 7);
    const wasmAsset = {
      path: "worker.wasm",
      kind: "wasm",
      size: wasmHeader.length,
      sha256: wasmDigest,
      wasmMaxPages: 0,
    };
    const commandDecl = {
      id: "run",
      module: "worker.wasm",
      purpose: "Run a command",
      args: [],
      stdin: "none",
      stdout: "text",
      limits: { timeoutMs: 1000, memoryPages: 4 },
    };
    const commandAssets = [...sample.manifest.assets, wasmAsset];
    const commandsPermissions = { kv: true, commands: [commandDecl] };
    const commandsCapabilities = {
      required: ["kv.storage", "compute.commands", "wasi.compute"],
      optional: [],
    };
    const commandsBaseFields = {
      sourceId: "self",
      localAppUuid: uuid,
      slug: "remote-demo",
      sdkRange: "^3.1.0",
      wasiVersion: "preview1",
    };
    const commandsBase = entry(commandsBaseFields, false, "5.3.0", {
      permissions: commandsPermissions,
      capabilities: commandsCapabilities,
      assets: commandAssets,
    });
    tier1 = merged([commandsBase], 9);
    const commandsBasePending = await qualified("self");
    assert.equal(commandsBasePending.state, "PENDING");
    assert.equal(await high(), 7);
    const commandsPublished = await sub.publish(commandsBasePending.id, user);
    assert.equal(commandsPublished.item.version, "5.3.0");
    assert.equal(await high(), 9);
    const commandsChanged = entry(commandsBaseFields, false, "5.3.1", {
      permissions: { kv: true, commands: [{ ...commandDecl, purpose: "Run a command v2" }] },
      capabilities: commandsCapabilities,
      assets: commandAssets,
    });
    tier1 = merged([commandsChanged], 10);
    const commandsPending = await qualified("self");
    assert.equal(commandsPending.state, "PENDING");
    assert.equal(commandsPending.item.version, "5.3.1");
    assert.equal(await high(), 9);
    await sub.reject(commandsPending.id, user);
    assert.equal(await high(), 9);
    console.log(
      "Programmatic same-scope checks passed for sdkRange, netPolicyHash and commandsPolicyHash",
    );
    console.log(
      "Both source orders, ambiguity before ingest, evidence, approval, alias, separate grants and KV partitions passed",
    );
    console.log(
      "HTTPS mirror and isolation, redirect, no credential forwarding, import approval, re-sign, interruption, rejection and rollback passed",
    );
  } finally {
    for (const s of [server, second]) {
      s.close();
      s.closeAllConnections();
    }
  }
}
async function databaseTests() {
  const require = createRequire(new URL("../apps/api/package.json", import.meta.url));
  const { serve } = require("@hono/node-server");
  const { Pool } = require("pg");
  const { drizzle } = require("drizzle-orm/node-postgres");
  const { Hono } = require("hono");
  const { forgeRoutes } = await import("../apps/api/dist/modules/forgejo/access.js");
  const { SmartHttp } = await import("../apps/api/dist/modules/forgejo/smart-http.js");
  const url = new URL(process.env.TEST_DATABASE_URL);
  assert.equal(url.hostname, "127.0.0.1");
  assert.equal(url.pathname, "/daydream_test");
  assert.equal(url.search, "");
  const schema = `catalog_${randomBytes(10).toString("hex")}`;
  const pool = new Pool({ connectionString: url.href, options: `-c search_path=${schema}` });
  pool.on("error", () => {});
  const db = drizzle(pool);
  const query = async (text, params) => (await pool.query(text, params)).rows;
  const work = mkdtempSync(join(tmpdir(), "smart-http-"));
  const sample = await fixture();
  const { item, manifest, proof, service } = sample;
  const instanceId = manifest.instanceId;
  let server;
  try {
    assert.match((await query("show server_version_num"))[0].server_version_num, /^17\d{4}$/);
    await query(`create schema ${schema}`);
    const dir = "apps/api/src/db/migrations/";
    for (const { tag } of JSON.parse(readFileSync(`${dir}meta/_journal.json`)).entries)
      await query(readFileSync(`${dir + tag}.sql`, "utf8"));
    await query(
      "insert into instances values($1,'https://auth.example.test/','https://app.example.test','https://git.example.test','https://auth.example.test','UTC')",
      [instanceId],
    );
    await query("insert into catalog_instance_state(instance_id) values($1)", [instanceId]);
    const [{ id: user }] = await query(
      "insert into users(username,display_name,email,instance_id,oidc_issuer,oidc_subject) values('member','Member','member@example.test',$1,'https://auth.example.test/','member') returning id",
      [instanceId],
    );
    const [{ id: sid }] = await query(
      "insert into sessions(user_id,token_digest,channel,session_epoch,expires_at,absolute_expires_at) values($1,$2,'native_rust',0,now()+interval '1 hour',now()+interval '1 hour') returning id",
      [user, digest(randomBytes(32))],
    );
    await query("insert into forge_principals values($1,$2,'member',1)", [instanceId, user]);
    await query(
      "insert into app_identities(instance_id,local_app_uuid,app_slug,trusted_source_id,immutable_upstream_app_id,immutable_repo_id) values($1,$2,'demo','self','1','1')",
      [instanceId, item.localAppUuid],
    );
    await query("insert into forge_repositories values($1,1,$2,'demo')", [
      instanceId,
      item.localAppUuid,
    ]);
    let grant = true;
    const client = {
      config: {
        instanceId,
        gitOrigin: "https://git.example.test",
        workflowDigest: proof.trusted_workflow_digest,
        builderDigest: proof.base_image_digest,
      },
      repository: async () => ({ name: "demo", owner: "member", id: "1", ownerId: "1" }),
      can: async () => grant,
      source: async () => {},
    };
    const git = (args, env = {}) =>
      promisify(execFile)("git", args, {
        cwd: work,
        env: {
          ...process.env,
          GIT_TERMINAL_PROMPT: "0",
          GIT_CONFIG_GLOBAL: "/dev/null",
          GIT_CONFIG_NOSYSTEM: "1",
          ...env,
        },
      });
    await git(["init", "-b", "main", "seed"]);
    await git([
      "-C",
      "seed",
      "-c",
      "user.name=Member",
      "-c",
      "user.email=member@example.test",
      "commit",
      "--allow-empty",
      "-m",
      "initial",
    ]);
    await git(["clone", "--bare", "seed", "demo.git"]);
    const gateway = new SmartHttp(
      db,
      client,
      async ({ service, advertise, preReceiveTicket, body }) => {
        if (preReceiveTicket)
          await gateway.preReceive(
            preReceiveTicket,
            "1",
            parseReceiveCommands(Buffer.from(body), "refs/heads/feat/"),
          );
        const data = execFileSync(
          "git",
          [
            service.slice(4),
            "--stateless-rpc",
            ...(advertise ? ["--advertise-refs"] : []),
            "demo.git",
          ],
          { cwd: work, input: body },
        );
        const line = `# service=${service}\n`;
        return new Response(
          advertise
            ? Buffer.concat([
                Buffer.from(`${(line.length + 4).toString(16).padStart(4, "0") + line}0000`),
                data,
              ])
            : data,
        );
      },
    );
    const app = new Hono();
    app.use("*", async (c, next) => {
      c.set("user", { id: user, isActive: true, status: "active" });
      c.set("session", { id: sid });
      await next();
    });
    app.route("/api/v1", forgeRoutes(db, client));
    app.all("/member/*", (c) => gateway.handle(c.req.raw).catch(() => c.body(null, 403)));
    server = serve({
      fetch: app.fetch,
      hostname: "127.0.0.1",
      port: process.env.DAYDREAM_TEST_PORT_BASE
        ? Number(process.env.DAYDREAM_TEST_PORT_BASE) + 61
        : 0,
    });
    await once(server, "listening");
    const origin = `http://127.0.0.1:${server.address().port}`;
    const headers = { "x-daydream-client": "native-rust/2", "Content-Type": "application/json" };
    const nativeRequest = (url, { method, headers, body }) =>
      new Promise((resolve, reject) => {
        const req = require("node:http").request(url, { method, headers }, (res) => {
          const chunks = [];
          res
            .on("data", (b) => chunks.push(b))
            .on("end", () =>
              resolve(
                new Response(chunks.length ? Buffer.concat(chunks) : null, {
                  status: res.statusCode,
                }),
              ),
            )
            .on("error", reject);
        });
        req.on("error", reject);
        req.end(body);
      });
    const issue = async (mode, ttlSeconds) => {
      const allowedRefPrefix = mode === "write" ? "refs/heads/feat/" : undefined;
      const r = await nativeRequest(`${origin}/api/v1/forgejo/repos/1/git-credentials`, {
        method: "POST",
        headers,
        body: JSON.stringify({ mode, ttlSeconds, allowedRefPrefix }),
      });
      assert.equal(r.status, 201);
      const { data } = await r.json();
      assert.equal(data.immutableRepoId, "1");
      assert.equal(data.boundUserEpoch, "0");
      assert.equal(data.allowedRefPrefix, allowedRefPrefix ?? null);
      const [row] = await query("select * from short_git_credentials where credential_id=$1", [
        data.credentialId,
      ]);
      assert.equal(row.expires_at.toISOString(), data.expiresAt);
      assert.equal(row.expires_at - row.issued_at, ttlSeconds * 1000);
      assert.equal(row.secret_digest.toString("hex"), digest(data.ephemeralSecret));
      assert(!JSON.stringify(row).includes(data.ephemeralSecret));
      console.log("Git credential", r.status, mode, ttlSeconds);
      return data;
    };
    const access = (c, args) =>
      git(args, {
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "http.extraHeader",
        GIT_CONFIG_VALUE_0: `Authorization: Basic ${Buffer.from(`${c.httpBasicUsername}:${c.ephemeralSecret}`).toString("base64")}`,
      });
    const read = await issue("read", 1800);
    const write = await issue("write", 75);
    const clone = `${origin}/member/demo.git`;
    await access(read, ["clone", clone, "checkout"]);
    const push = (c, ref) =>
      access(c, ["-C", "checkout", "push", "origin", `HEAD:refs/heads/${ref}`]);
    await push(write, "feat/first");
    await assert.rejects(push(write, "other"));
    await assert.rejects(push(read, "feat/second"));
    await assert.rejects(access(read, ["ls-remote", `${origin}/member/other.git`]));
    const probe = () => access(read, ["ls-remote", clone]);
    for (const [deny, reset] of [
      ["update users set status='disabled'", "update users set status='active'"],
      ["update users set authz_revocation_epoch=1", "update users set authz_revocation_epoch=0"],
      [
        "update sessions set expires_at=now()",
        "update sessions set expires_at=now()+interval '1 hour'",
      ],
    ]) {
      await query(deny);
      await assert.rejects(probe());
      await query(reset);
      await probe();
    }
    assert.equal(
      (
        await nativeRequest(`${origin}/api/v1/forgejo/git-credentials/${read.credentialId}`, {
          method: "DELETE",
          headers,
        })
      ).status,
      204,
    );
    await assert.rejects(probe());
    await query(
      "update short_git_credentials set issued_at=now()-interval '80 seconds',expires_at=now()-interval '5 seconds' where credential_id=$1",
      [write.credentialId],
    );
    await assert.rejects(push(write, "feat/expired"));
    console.log(
      "Git clone, scoped push, wrong repository, logout, disable, epoch, DELETE and expiry passed",
    );
    const store = {
      read: async () => ({ total: proof.total_bytes, map: proof.artifact_sha256_map, manifest }),
    };
    const coordinator = new Coordinator(db, client, store, service, async () => {});
    client.run = async () => ({
      status: "success",
      trigger_user: { id: "1" },
      commit_sha: proof.resolved_commit_sha,
      index_in_repo: "1",
    });
    let task = 0;
    client.tasks = async () => [{ id: String(task), status: "success", run_number: "1" }];
    const draft = async () =>
      (
        await query(
          "insert into provenance_drafts(id,instance_id,immutable_repo_id,immutable_actor_id,user_id,actor_epoch,event,full_ref,resolved_commit_sha,trusted_workflow_digest,base_image_digest,bound_run_id,bound_index_in_repo,bound_job_id,bound_task_id,bound_attempt,artifact_sha256_map,total_bytes,item,manifest,blob_id,state) values(gen_random_uuid(),$1,1,1,$2,0,'protected_tag',$3,$4,$5,$6,1,1,1,$7,$7,$8,$9,$10,$11,gen_random_uuid(),'STAGED_AWAITING_RUN_SUCCESS') returning *",
          [
            instanceId,
            user,
            proof.full_ref,
            proof.resolved_commit_sha,
            proof.trusted_workflow_digest,
            proof.base_image_digest,
            ++task,
            proof.artifact_sha256_map,
            proof.total_bytes,
            item,
            manifest,
          ],
        )
      )[0];
    const check = async (d) =>
      (await query("select * from provenance_drafts where id=$1", [d.id]))[0];
    const sign = service.sign.bind(service);
    const { AuthorizationInvalidated } = await import("../apps/api/dist/modules/forgejo/common.js");
    const originalSource = client.source;
    for (const phase of [
      "waiting",
      "frozen",
      "signing",
      "staged",
      "disabled",
      "epoch",
      "tagMoved",
      "signingEpoch",
    ]) {
      const d = await draft();
      if (phase !== "waiting") await coordinator.consume(d);
      if (phase === "frozen") await coordinator.freeze(d.id);
      if (phase === "disabled") await query("update users set status='disabled'");
      else if (phase === "epoch") await query("update users set authz_revocation_epoch=1");
      else if (phase === "signing")
        service.sign = async (...args) => {
          if (args[0] === "tier1") grant = false;
          return sign(...args);
        };
      else if (phase === "signingEpoch")
        service.sign = async (...args) => {
          if (args[0] === "tier1") await query("update users set authz_revocation_epoch=1");
          return sign(...args);
        };
      else if (phase === "tagMoved")
        client.source = async () => {
          throw new AuthorizationInvalidated();
        };
      else if (phase === "staged")
        coordinator.publishObject = async () => {
          grant = false;
        };
      else grant = false;
      await coordinator.tick();
      assert.equal((await check(d)).state, "REJECTED_AUTHZ_INVALIDATED", phase);
      grant = true;
      service.sign = sign;
      client.source = originalSource;
      coordinator.publishObject = async () => {};
      await query("update users set status='active',authz_revocation_epoch=0");
      await coordinator.tick();
      assert.equal((await check(d)).state, "REJECTED_AUTHZ_INVALIDATED");
      assert.equal((await query("select * from catalog_packages")).length, 0);
    }
    const d = await draft();
    await coordinator.consume(d);
    await coordinator.freeze(d.id);
    const frozen = (await check(d)).frozen_tier2_envelope_utf8;
    client.can = async () => {
      throw Error("temporary outage");
    };
    await assert.rejects(coordinator.publish(d.id));
    client.can = async () => true;
    await coordinator.tick();
    assert.equal((await check(d)).state, "PUBLISHED");
    assert.deepEqual((await check(d)).frozen_tier2_envelope_utf8, frozen);
    console.log("Publication invalidation at eight checkpoints, retry with frozen bytes passed");
    await sourceTests(db, query, work, user, client, service, sample);
  } finally {
    sample.close();
    server?.close();
    server?.closeAllConnections();
    await query(`drop schema if exists ${schema} cascade`).finally(() => pool.end());
    rmSync(work, { recursive: true, force: true });
  }
}
async function main() {
  const run = { id: "9007199254740993", index_in_repo: "7", status: "success" };
  const jwt = { repository_id: "9007199254740995", run_id: run.id, run_attempt: "2" };
  const job = jobSchema.parse(
    parseWireJson(
      '{"id":9007199254740997,"repo_id":9007199254740995,"attempt":2,"task_id":9007199254740993,"status":"running"}',
      true,
    ),
  );
  const task = taskSchema.parse(
    parseWireJson('{"id":9007199254740993,"run_number":7,"status":"success"}', true),
  );
  assert.throws(() => parseWireJson('{"a":1,"\\u0061":2}'));
  assert.throws(() => parseWireJson('{"id":3.1}', true));
  const first = { ...task, id: "9007199254740992", status: "failure" };
  const pages = await allPages(async (n) => ({ entries: [n === 1 ? first : task], total: "2" }));
  assert.equal(
    bindProducer(jwt, run, [job, { ...job, status: "waiting" }], pages).bound_task_id,
    task.id,
  );
  for (const candidates of [[], [job, job], [{ ...job, repo_id: "9007199254740994" }]])
    assert.throws(
      () => bindProducer(jwt, run, candidates, pages),
      /AMBIGUOUS_OR_MISSING_PRODUCER_JOB/,
    );
  for (const attempt of ["0", "9007199254740992", "1e0"])
    assert.throws(() =>
      bindProducer({ ...jwt, run_attempt: attempt }, run, [{ ...job, attempt }], pages),
    );
  await assert.rejects(allPages(async () => ({ entries: [task], total: "2" })));
  assert.equal(outcome(first, run), "REJECTED_TASK_NOT_SUCCESS");
  assert.equal(outcome(task, run), "CONSUMED_SIGNING");
  assert.equal(outcome(task, { ...run, status: "running" }), "WAIT");
  for (const ttlSeconds of [0, -1, 1801, 1.5])
    assert(!credentialSchema.safeParse({ mode: "read", ttlSeconds }).success);
  assert(!credentialSchema.safeParse({ mode: "write", ttlSeconds: 1800 }).success);
  const command = (ref) => {
    const cmd = `${"0".repeat(40)} ${"a".repeat(40)} ${ref}\0report-status\n`;
    return (cmd.length + 4).toString(16).padStart(4, "0") + cmd;
  };
  const prefix = "refs/heads/feat/";
  assert.deepEqual(parseReceiveCommands(Buffer.from(`${command(`${prefix}x`)}0000`), prefix), [
    `${prefix}x`,
  ]);
  assert.throws(() =>
    parseReceiveCommands(
      Buffer.from(`${command(`${prefix}x`) + command("refs/heads/main")}0000`),
      prefix,
    ),
  );
  const unavailable = {
    ok: false,
    degraded: true,
    code: "CAPABILITY_UNAVAILABLE",
    capability: "wasi.compute",
  };
  const unavailableError = new DaydreamError("COMPUTE_UNAVAILABLE", "WASI compute is unavailable", {
    details: { capability: "wasi.compute" },
  });
  assert.equal(isDaydreamError(unavailableError), true);
  assert.equal(unavailableError.name, "DaydreamError");
  assert.equal(unavailableError.code, "COMPUTE_UNAVAILABLE");
  assert.equal(unavailableError.retryable, false);
  assert.equal(unavailableError.details?.capability, "wasi.compute");
  assert.deepEqual(
    ["getAccessStatus", "requestAccess", "run"].map((method) => typeof compute[method]),
    ["function", "function", "function"],
  );
  for (const required of [false, true])
    for (const grant of [false, true]) {
      const result = evaluateLaunch(
        {
          capabilities: {
            required: required ? ["wasi.compute"] : [],
            optional: required ? [] : ["wasi.compute"],
          },
          wasiVersion: "0.2",
        },
        {
          platformMatched: true,
          formFactorMatched: true,
          supportedCapabilities: ["wasi.compute"],
          verifiedWasiVersions: grant ? ["0.2"] : [],
        },
      );
      assert.equal(result.runnable, grant || !required);
      if (result.runnable) assert.equal(result.wasiEnabled, grant);
    }
  if (process.env.DAYDREAM_CATALOG_VECTORS) {
    const v = JSON.parse(readFileSync(process.env.DAYDREAM_CATALOG_VECTORS));
    const envelope = ({ payload, signatureBase64 }) => ({ payload, signatureBase64 });
    const root = v.keys.oldRootKey;
    const trust = {
      instanceId: v.tier1Catalog.payload.instanceId,
      roots: [{ ...root, publicKeyBase64: root.rawPublicKeyBase64 }],
      endorsements: [envelope(v.keyRotationEndorsement)],
    };
    const now = Date.parse(v.tier1Catalog.payload.issuedAt);
    const raw = utf8(JSON.stringify(envelope(v.tier1Catalog)));
    const verified = await verifyCatalog(raw, trust, undefined, now);
    for (const [kind, record] of [
      ["rotation", v.keyRotationEndorsement],
      ["tier1", v.tier1Catalog],
      ["tier2", v.tier2PackageManifest],
    ]) {
      assert.equal(canonicalJcs(record.payload), record.canonicalJcsUtf8);
      assert.equal(
        await bytesDigest(utf8(signatureDomains[kind] + record.canonicalJcsUtf8)),
        record.signingInputSha256,
      );
    }
    const tier2 = utf8(v.tier2PackageManifest.wireEnvelopeUtf8);
    const load = (data) =>
      verifyPackage(data, trust, verified.catalog, verified.catalog.items[0], now);
    await load(tier2);
    await assert.rejects(load(tier2.slice(1)));
    await assert.rejects(
      verifyCatalog(Buffer.concat([raw, Buffer.from(" ")]), trust, verified.watermark, now),
      /CATALOG_EQUIVOCATION/,
    );
    for (const s of v.clientEvaluationMatrix.scenarios) {
      const result = evaluateLaunch(
        { capabilities: s.itemCapabilities, wasiVersion: s.itemWasiVersion },
        s.deviceSupport,
      );
      assert.equal(result.runnable, s.expected.runnable);
      assert.equal(Number(result.runnable && result.wasiEnabled), s.expected.wasiSupervisorSpawns);
      if (s.expected.sdkWasiCallResult) assert.deepEqual(unavailable, s.expected.sdkWasiCallResult);
    }
    console.log("Signed catalog vectors", v.specVersion, "verified");
  }

  const header = [0, 97, 115, 109, 1, 0, 0, 0];
  for (const invalid of [
    [5, 3, 1, 0, 1],
    [5, 4, 1, 3, 1, 1],
    [5, 5, 1, 1, 1, 129, 8],
    [5, 8, 2, 1, 1, 128, 8, 1, 1, 1],
  ])
    assert.throws(() => inspectWasm(Uint8Array.from([...header, ...invalid])));
  function benchmark(core) {
    const module = core
      ? Array.from(core)
      : [
          ...header,
          1,
          8,
          2,
          96,
          0,
          1,
          127,
          96,
          0,
          0,
          3,
          3,
          2,
          0,
          1,
          5,
          5,
          1,
          1,
          1,
          128,
          8,
          7,
          14,
          2,
          3,
          115,
          117,
          109,
          0,
          0,
          4,
          108,
          111,
          111,
          112,
          0,
          1,
          10,
          14,
          2,
          4,
          0,
          65,
          42,
          11,
          7,
          0,
          3,
          64,
          12,
          0,
          11,
          11,
        ];
    const size = 4194304;
    let padding = size - module.length - 5;
    module.push(0);
    while (padding > 127) {
      module.push((padding & 127) | 128);
      padding >>>= 7;
    }
    module.push(padding, 0);
    const bytes = new Uint8Array(size);
    bytes.set(module);
    return bytes;
  }
  const sample = benchmark();
  assert(WebAssembly.validate(sample));
  assert.equal(inspectWasm(sample), 1024);
  console.log("Binding, scope, degradation and memory checks passed");
  async function cores() {
    const { parse } = await import("@bytecodealliance/jco");
    const { lowerComponent } = await import("../deploy/forgejo/build.mjs");
    const loop = '(func (export "loop") (loop br 0))';
    const memory = '(memory (export "memory") 1 1024)';
    const preview = await parse(
      `(module (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32))) ${memory} (func (export "sum") (result i32) i32.const 0 i32.const 4 call $sizes drop i32.const 42) ${loop})`,
    );
    const component = await parse(`(component
 (core module $m ${memory} (func (export "sum") (result i32) i32.const 42) ${loop})
 (core instance $i (instantiate $m))
 (func $sum (result s32) (canon lift (core func $i "sum")))
 (func $loop (canon lift (core func $i "loop")))
 (export "sum" (func $sum)) (export "loop" (func $loop)))`);
    const lowered = await lowerComponent(component);
    for (const core of [preview, lowered]) {
      const padded = benchmark(core);
      assert(WebAssembly.validate(padded));
      assert.equal(inspectWasm(padded), 1024);
    }
    return { preview1: [...preview], 0.2: [...lowered] };
  }
  async function browser(binary) {
    const input = await cores();
    const origin = "data:text/html,%3C!doctype%20html%3E%3Cbody%20id%3Dready%3E";
    const profile = mkdtempSync(join(tmpdir(), "wasi-browser-"));
    const proc = spawn(
      binary,
      [
        "--headless=new",
        "--no-proxy-server",
        "--disable-sync",
        "--disable-background-networking",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-dev-shm-usage",
        "--remote-debugging-pipe",
        `--user-data-dir=${profile}`,
        "about:blank",
      ],
      { stdio: ["ignore", "ignore", "inherit", "pipe", "pipe"] },
    );
    for (const pipe of proc.stdio.slice(3)) pipe.on("error", () => {});
    let serial = 0;
    let received = "";
    const pending = new Map();
    const workers = new Set();
    let pulse = 0;
    const sessions = new Map();
    proc.stdio[4].setEncoding("utf8").on("data", (chunk) => {
      received += chunk;
      for (let i = received.indexOf("\0"); i >= 0; i = received.indexOf("\0")) {
        const msg = JSON.parse(received.slice(0, i));
        received = received.slice(i + 1);
        if (msg.method === "Target.targetCreated" && msg.params.targetInfo.type === "worker")
          workers.add(msg.params.targetInfo.targetId);
        if (msg.method === "Target.attachedToTarget") {
          sessions.set(msg.params.targetInfo.targetId, msg.params.sessionId);
          if (msg.params.targetInfo.type === "iframe")
            void send(
              "Target.setAutoAttach",
              { autoAttach: true, waitForDebuggerOnStart: false, flatten: true },
              msg.params.sessionId,
            ).catch(() => {});
        }
        if (msg.method === "Target.targetDestroyed") workers.delete(msg.params.targetId);
        if (
          msg.method === "Runtime.consoleAPICalled" &&
          msg.params.args[0]?.value === "worker-pulse"
        )
          pulse++;
        pending.get(msg.id)?.(msg);
      }
    });
    const send = (method, params, sessionId) =>
      new Promise((resolve, reject) => {
        const id = ++serial;
        const timeout = setTimeout(() => reject(Error(`CDP timeout ${method}`)), 12000);
        pending.set(id, (msg) => {
          clearTimeout(timeout);
          pending.delete(id);
          if (msg.error) reject(Error(msg.error.message));
          else resolve(msg.result);
        });
        proc.stdio[3].write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
      });
    try {
      const version = await send("Browser.getVersion");
      await send("Target.setDiscoverTargets", { discover: true });
      const { targetId } = await send("Target.createTarget", { url: "about:blank" });
      const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
      await send("Page.enable", {}, sessionId);
      await send("Page.navigate", { url: origin }, sessionId);
      await send(
        "Target.setAutoAttach",
        { autoAttach: true, waitForDebuggerOnStart: false, flatten: true },
        sessionId,
      );
      const evaluate = async (expression) => {
        const result = await send(
          "Runtime.evaluate",
          { expression, awaitPromise: true, returnByValue: true },
          sessionId,
        );
        if (result.exceptionDetails)
          throw Error(result.exceptionDetails.exception?.description ?? "evaluation failed");
        return result.result.value;
      };

      for (let n = 0; n < 500; n++) {
        try {
          if (await evaluate('document.body?.id==="ready"')) break;
        } catch {}
        await delay(20);
      }
      assert.equal(await evaluate("location.href"), origin);
      // Bundle the same schema, command builder and limits as the deployed host.
      const webRequire = createRequire(new URL("../apps/web/package.json", import.meta.url));
      const { build } = webRequire("esbuild");
      const runtime = await build({
        entryPoints: ["apps/web/src/shell/WasiSupervisorFrame.ts"],
        bundle: true,
        platform: "browser",
        format: "iife",
        globalName: "runtime",
        write: false,
        target: "es2022",
      });
      await evaluate(`(function(){
 ${runtime.outputFiles[0].text}
 window.Supervisor=runtime.WasiSupervisorFrame;
 window.bench=${benchmark.toString().replace("...header", header.join(","))};
 window.caps=new Set(["wasi.compute"]);window.policy=()=>[caps,caps,caps,caps];
 })()`);
      const { parse } = await import("@bytecodealliance/jco");
      const vfsModule =
        await parse(`(module (import "wasi_snapshot_preview1" "fd_prestat_get" (func $pre (param i32 i32)(result i32)))
      (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32)(result i32)))
      (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32)(result i32)))
      (memory (export "memory") 1 2)
      (func (export "probe")(result i32) i32.const 1 i64.const 0 i32.const 32 call $clock drop i32.const 16 i32.const 8 call $random drop i32.const 3 i32.const 0 call $pre)
      (func (export "loop") (loop br 0)))`);
      const basic =
        await parse(`(module (import "wasi:clocks/monotonic-clock@0.2.0" "now" (func $now(result i64)))
      (import "wasi:random/random@0.2.0" "get-random-u64" (func $rand(result i64)))
      (func (export "probe")(result i32) call $now drop call $rand drop i32.const 1))`);
      const denied = await parse('(module (import "wasi:sockets/tcp@0.2.0" "connect" (func)))');
      assert.throws(() => inspectWasm(denied, "0.2"), /UNSUPPORTED_WASI_IMPORT/);
      for (const scenario of ["vfs", "both", "during"]) {
        const result = await evaluate(`(async()=>{
       caps.add("wasi.compute");caps.add("wasi.vfs");
       const bytes=()=>new Uint8Array(${JSON.stringify([...vfsModule])});
       const files=new Map([["test",new Uint8Array([2])]]);
       const f=new Supervisor("550e8400-e29b-41d4-a716-446655440000","preview1",bytes(),policy,files);
       await f.ready;
       const before=await f.invoke("probe",[]);
       const pending="${scenario}"==="during"?f.invoke("loop",[],5000).catch(e=>e.message):null;
       await new Promise(r=>setTimeout(r,25));
       const receive=f.channel.port1.onmessage;
       caps.delete("wasi.vfs");if("${scenario}"==="both")caps.clear();
       const after=await f.invoke("probe",[]).catch(e=>e.message);
       receive({data:{type:"WASI_RESULT",execGeneration:1,ok:true,resultJson:"0",vfsDirtyEntries:[{path:"test",bytes:new Uint8Array([9])}]}});
       const late=await pending;
       caps.add("wasi.compute");
       const fresh=new Supervisor(f.localAppUuid,"preview1",bytes(),policy,files);
       const restricted=await fresh.invoke("probe",[]);fresh.terminate("room_closed");
       const scalar=new Supervisor(f.localAppUuid,"0.2",new Uint8Array(${JSON.stringify([...basic])}),policy);
       const supported=await scalar.invoke("probe",[]);scalar.terminate("room_closed");
       return [before,after,late,f.execGeneration,files.get("test")[0],restricted,supported]
     })()`);
        assert.deepEqual(result, [
          0,
          "PERMISSION_DENIED",
          scenario === "during" ? "EXEC_GENERATION_STALE" : null,
          2,
          2,
          8,
          1,
        ]);
        console.log(version.product, scenario, "stale writes 0, preopen denied");
        for (let n = 0; workers.size && n < 100; n++) await delay(5);
        assert.equal(workers.size, 0);
      }
      for (const v of ["preview1", "0.2"]) {
        for (const reason of ["timeout", "permission_revoked", "room_closed"]) {
          // Measure compilation from the real WASI_INIT transfer. Exclude
          // the independent renderer startup and allocation of the signed input.
          await evaluate(`new Promise((resolve,reject)=>{
          caps.add("wasi.compute");
          window.s=new Supervisor("550e8400-e29b-41d4-a716-446655440000","${v}",bench(${JSON.stringify(input[v])}),policy);
          s.ready.catch(reject);
          const port=s.channel.port1;
          const post=port.postMessage.bind(port);
          port.postMessage=(message,transfer)=>{
            if(message.type!=="WASI_INIT")return post(message,transfer);
            delete port.postMessage;
            window.startCompile=()=>{delete window.startCompile;post(message,transfer)};
            resolve(true);
          };
        })`);
          assert.equal(workers.size, 0);
          const pids = (await send("SystemInfo.getProcessInfo")).processInfo
            .filter((x) => x.type === "renderer")
            .map((x) => x.id);
          // A dedicated cgroup also covers renderer processes created mid-compile.
          const current = process.env.DAYDREAM_BROWSER_MEMORY_CURRENT;
          const rss = current
            ? () => Number(readFileSync(current, "utf8").trim())
            : () =>
                pids.reduce((sum, pid) => {
                  try {
                    return (
                      sum +
                      Number(
                        /VmRSS:\s+(\d+)/.exec(readFileSync(`/proc/${pid}/status`, "utf8"))[1],
                      ) *
                        1024
                    );
                  } catch {
                    return sum;
                  }
                }, 0);
          const base = rss();
          assert(base > 0);
          let peak = base;
          const watcher = setInterval(() => {
            peak = Math.max(peak, rss());
          }, 3);
          let answer;
          try {
            answer = await evaluate(
              `(async()=>{startCompile();await s.ready;return s.invoke("sum",[])})()`,
            );
          } finally {
            peak = Math.max(peak, rss());
            clearInterval(watcher);
          }
          assert.equal(answer, 42);
          assert.equal(workers.size, 1);
          assert(peak - base <= 64 * 1048576, `compile RSS increment ${peak - base}`);
          const startPulse = pulse;
          for (let n = 0; n < 100 && !sessions.has([...workers][0]); n++) await delay(5);
          const worker = { sessionId: sessions.get([...workers][0]) };
          if (!worker.sessionId)
            console.log(
              (await send("Target.getTargets")).targetInfos.map((t) => [
                t.type,
                t.attached,
                sessions.has(t.targetId),
              ]),
            );
          assert(worker.sessionId);
          await send("Runtime.enable", {}, worker.sessionId);
          await send(
            "Runtime.evaluate",
            { expression: 'setInterval(()=>console.debug("worker-pulse"),10)' },
            worker.sessionId,
          );
          for (let n = 0; n < 100 && pulse - startPulse < 2; n++) await delay(5);
          assert(pulse - startPulse >= 2);
          await evaluate(
            `window.beats=0;window.h=s.channel.port1.onmessage;s.channel.port1.onmessage=e=>{if(e.data.type==="WASI_RESULT")window.beats++;window.h(e)};
             window.result=s.invoke("loop",[],${reason === "timeout" ? 60 : 5000}).catch(e=>e.message);true`,
          );
          await delay(20);
          const t = performance.now();
          if (reason !== "timeout")
            await evaluate(
              `${reason === "permission_revoked" ? "caps.clear();" : "s.channel.port1.postMessage=()=>{};"}s.terminate("${reason}");true`,
            );
          while (workers.size && performance.now() - t < 250) await delay(2);
          const ms = performance.now() - t;
          assert.equal(workers.size, 0);
          assert(ms <= 250);
          if (reason === "room_closed") assert(ms >= 45);
          const stopped = pulse;
          await delay(80);
          assert.equal(pulse, stopped);
          const state = await evaluate(
            "(async()=>[s.execGeneration,s.frame.isConnected,beats,s.files.size,await result])()",
          );
          assert.deepEqual(state, [
            2,
            false,
            0,
            0,
            reason === "timeout" ? "EXEC_TIMEOUT" : "EXEC_GENERATION_STALE",
          ]);
          console.log(version.product, v, reason, {
            bytes: sample.length,
            compileRssIncrease: peak - base,
            linearLimit: 67108864,
            targetGoneMs: ms,
            heartbeatCount: stopped - startPulse,
            lateReplies: state[2],
          });
        }
      }
      const watBytes = (value) =>
        [...Buffer.from(value, "utf8")]
          .map((byte) => `\\${byte.toString(16).padStart(2, "0")}`)
          .join("");
      const progressLine = '::daydream-progress::{"percent":40,"message":"working"}\n';
      const warnLine = "warn line\n";
      const traversalPath = "/../secret";
      const inputPath = "/in/data";
      const outputPath = "/out/result";
      const cliWat = {
        exit: `(module
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1 2)
          (func (export "_start") i32.const 7 call $exit))`,
        trap: `(module
          (memory (export "memory") 1 2)
          (func (export "_start") unreachable))`,
        loop: `(module
          (memory (export "memory") 1 2)
          (func (export "_start") (loop br 0)))`,
        argv: `(module
          (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "args_get" (func $args (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1 4)
          (func (export "_start")
            (if (call $sizes (i32.const 0) (i32.const 4)) (then (call $exit (i32.const 10))))
            (if (call $args (i32.const 64) (i32.const 512)) (then (call $exit (i32.const 11))))
            (i32.store (i32.const 16) (i32.const 512))
            (i32.store (i32.const 20) (i32.load (i32.const 4)))
            (if (call $write (i32.const 1) (i32.const 16) (i32.const 1) (i32.const 24)) (then (call $exit (i32.const 12))))
            (call $exit (i32.const 0))))`,
        io: `(module
          (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1 4)
          (data (i32.const 1024) "${watBytes(progressLine)}")
          (data (i32.const 2048) "${watBytes(warnLine)}")
          (func (export "_start")
            (i32.store (i32.const 16) (i32.const 1024))
            (i32.store (i32.const 20) (i32.const ${progressLine.length}))
            (if (call $write (i32.const 2) (i32.const 16) (i32.const 1) (i32.const 64)) (then (call $exit (i32.const 10))))
            (i32.store (i32.const 32) (i32.const 2048))
            (i32.store (i32.const 36) (i32.const ${warnLine.length}))
            (if (call $write (i32.const 2) (i32.const 32) (i32.const 1) (i32.const 64)) (then (call $exit (i32.const 11))))
            (i32.store (i32.const 48) (i32.const 4096))
            (i32.store (i32.const 52) (i32.const 512))
            (if (call $read (i32.const 0) (i32.const 48) (i32.const 1) (i32.const 68)) (then (call $exit (i32.const 12))))
            (i32.store (i32.const 52) (i32.load (i32.const 68)))
            (if (call $write (i32.const 1) (i32.const 48) (i32.const 1) (i32.const 64)) (then (call $exit (i32.const 13))))
            (call $exit (i32.const 0))))`,
        files: `(module
          (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1 4)
          (data (i32.const 1024) "${traversalPath}")
          (data (i32.const 1040) "${inputPath}")
          (data (i32.const 1056) "${outputPath}")
          (data (i32.const 2112) "x")
          (func (export "_start")
            (if (i32.eqz (call $open (i32.const 3) (i32.const 0) (i32.const 1024) (i32.const ${traversalPath.length}) (i32.const 0) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 16))) (then (call $exit (i32.const 11))))
            (if (call $open (i32.const 3) (i32.const 0) (i32.const 1040) (i32.const ${inputPath.length}) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 16)) (then (call $exit (i32.const 12))))
            (i32.store (i32.const 32) (i32.const 2112))
            (i32.store (i32.const 36) (i32.const 1))
            (if (i32.eqz (call $write (i32.load (i32.const 16)) (i32.const 32) (i32.const 1) (i32.const 48))) (then (call $exit (i32.const 13))))
            (i32.store (i32.const 64) (i32.const 2048))
            (i32.store (i32.const 68) (i32.const 64))
            (if (call $read (i32.load (i32.const 16)) (i32.const 64) (i32.const 1) (i32.const 72)) (then (call $exit (i32.const 14))))
            (if (call $open (i32.const 3) (i32.const 0) (i32.const 1056) (i32.const ${outputPath.length}) (i32.const 1) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 20)) (then (call $exit (i32.const 15))))
            (i32.store (i32.const 80) (i32.const 2048))
            (i32.store (i32.const 84) (i32.load (i32.const 72)))
            (if (call $write (i32.load (i32.const 20)) (i32.const 80) (i32.const 1) (i32.const 88)) (then (call $exit (i32.const 16))))
            (call $exit (i32.const 0))))`,
      };
      const cliModules = {};
      for (const [name, source] of Object.entries(cliWat))
        cliModules[name] = [...(await parse(source))];
      const cliSummary = await evaluate(`(async()=>{
        const cli=${JSON.stringify(cliModules)};
        const bytes=(name)=>Uint8Array.from(cli[name]);
        const modules=new Map([
          ["cli/argv.wasm",bytes("argv")],
          ["cli/io.wasm",bytes("io")],
          ["cli/exit.wasm",bytes("exit")],
          ["cli/trap.wasm",bytes("trap")],
          ["cli/loop.wasm",bytes("loop")],
          ["cli/files.wasm",bytes("files")],
        ]);
        const commands=[
          {id:"argv",module:"cli/argv.wasm",purpose:"Echo argv values",args:[
            {name:"text",type:"string",flag:"--text",required:true},
            {name:"count",type:"integer",flag:"--count",min:0,max:10},
            {name:"verbose",type:"boolean",flag:"--verbose"},
            {name:"mode",type:"enum",values:["fast","slow"]},
          ],limits:{timeoutMs:2000,memoryPages:8}},
          {id:"io",module:"cli/io.wasm",purpose:"Echo stdin bytes",args:[],stdin:"text",stdout:"text",limits:{timeoutMs:2000,memoryPages:8}},
          {id:"exit",module:"cli/exit.wasm",purpose:"Return exit code",args:[],limits:{timeoutMs:2000,memoryPages:8}},
          {id:"trap",module:"cli/trap.wasm",purpose:"Trap isolation probe",args:[],limits:{timeoutMs:2000,memoryPages:8}},
          {id:"loop",module:"cli/loop.wasm",purpose:"Timeout isolation probe",args:[],limits:{timeoutMs:2000,memoryPages:8}},
          {id:"transform",module:"cli/files.wasm",purpose:"Transform input file",args:[
            {name:"data",type:"file",access:"read",required:true,maxBytes:1024},
            {name:"result",type:"file",access:"write",maxBytes:1024},
          ],limits:{timeoutMs:2000,memoryPages:8}},
        ];
        const caps=new Set(["wasi.compute","wasi.vfs"]);
        const policy=()=>[caps,caps,caps,caps];
        const handleId="01234567-89ab-4cde-8fab-0123456789ab";
        const results={};
        let badModule="";
        try{
          new Supervisor("550e8400-e29b-41d4-a716-446655440000","preview1",{modules:new Map([["../evil.wasm",bytes("exit")]])},policy);
        }catch(error){badModule=String(error.message||error);}
        results.badModule=badModule;
        const frame=new Supervisor("550e8400-e29b-41d4-a716-446655440000","preview1",{modules,commands},policy);
        await frame.ready;
        try{
          let traversalArgs="";
          try{
            await frame.runCommand("transform",{data:handleId},{readFiles:[{name:"../secret",bytes:new Uint8Array([1])}]});
          }catch(error){traversalArgs=error.code||error.message;}
          results.traversalArgs=traversalArgs;
          const argvResult=await frame.runCommand("argv",{text:"hello; $(id)",count:3,verbose:true,mode:"fast"});
          results.argv={exitCode:argvResult.exitCode,argv:argvResult.stdoutText.split("\\0").filter(Boolean)};
          const progress=[];
          const ioResult=await frame.runCommand("io",{stdinText:"hello stdin",onProgress:(event)=>progress.push({percent:event.percent,message:event.message})});
          results.io={exitCode:ioResult.exitCode,stdout:ioResult.stdoutText,stderr:ioResult.stderrText,progress};
          const exitResult=await frame.runCommand("exit");
          results.exit={exitCode:exitResult.exitCode};
          const transformResult=await frame.runCommand("transform",{data:handleId},{
            readFiles:[{name:"data",bytes:new TextEncoder().encode("payload bytes"),maxBytes:1024}],
            writeFiles:[{name:"result",maxBytes:1024}],
          });
          const output=transformResult.outputData instanceof Map?transformResult.outputData.get("result"):transformResult.outputs[0]&&transformResult.outputs[0].data;
          results.files={
            exitCode:transformResult.exitCode,
            outputText:output?new TextDecoder().decode(output):"",
            outputs:transformResult.outputs.map((item)=>({name:item.name,virtualPath:item.virtualPath,bytes:item.bytes})),
          };
          const loopRun=frame.runCommand("loop",{timeoutMs:5000});
          await new Promise((resolve)=>setTimeout(resolve,20));
          let trapCode="";
          try{
            await frame.runCommand("trap",{timeoutMs:1000});
          }catch(error){trapCode=error.code||error.message;}
          const exitDuringLoop=await frame.runCommand("exit");
          const loopCancelled=frame.cancel();
          let loopCode="";
          try{await loopRun;}catch(error){loopCode=error.code||error.message;}
          const exitAfterCancel=await frame.runCommand("exit");
          results.trap={trapCode,exitDuringLoop:exitDuringLoop.exitCode,loopCancelled,loopCode,exitAfterCancel:exitAfterCancel.exitCode};
          let timeoutCode="";
          try{
            await frame.runCommand("loop",{timeoutMs:60});
          }catch(error){timeoutCode=error.code||error.message;}
          const exitAfterTimeout=await frame.runCommand("exit");
          results.timeout={timeoutCode,exitAfterTimeout:exitAfterTimeout.exitCode};
          const firstLoop=frame.runCommand("loop",{timeoutMs:500});
          const secondLoop=frame.runCommand("loop",{timeoutMs:500});
          const third=frame.runCommand("exit",{timeoutMs:500});
          let concurrencyCode="";
          try{
            await third;
          }catch(error){concurrencyCode=error.code||error.message;}
          const bothCancelled=frame.cancel();
          const pair=await Promise.allSettled([firstLoop,secondLoop]);
          const pairCodes=pair.map((item)=>item.status==="rejected"?(item.reason&&(item.reason.code||item.reason.message)):"fulfilled");
          const exitAfterConcurrency=await frame.runCommand("exit");
          results.concurrency={concurrencyCode,bothCancelled,pairCodes,exitAfterConcurrency:exitAfterConcurrency.exitCode};
          return results;
        }finally{
          frame.terminate("room_closed");
          await new Promise((resolve)=>setTimeout(resolve,30));
        }
      })()`);
      assert.deepEqual(cliSummary, {
        badModule: "INVALID_WASM_MODULE",
        traversalArgs: "INVALID_COMMAND_ARGS",
        argv: {
          exitCode: 0,
          argv: ["argv", "--text", "hello; $(id)", "--count", "3", "--verbose", "fast"],
        },
        io: {
          exitCode: 0,
          stdout: "hello stdin",
          stderr: "warn line\n",
          progress: [{ percent: 40, message: "working" }],
        },
        exit: { exitCode: 7 },
        files: {
          exitCode: 0,
          outputText: "payload bytes",
          outputs: [{ name: "result", virtualPath: "/out/result", bytes: 13 }],
        },
        trap: {
          trapCode: "COMPUTE_TRAP",
          exitDuringLoop: 7,
          loopCancelled: true,
          loopCode: "COMPUTE_CANCELLED",
          exitAfterCancel: 7,
        },
        timeout: { timeoutCode: "COMPUTE_TIMEOUT", exitAfterTimeout: 7 },
        concurrency: {
          concurrencyCode: "COMPUTE_CONCURRENCY_LIMIT",
          bothCancelled: true,
          pairCodes: ["COMPUTE_CANCELLED", "COMPUTE_CANCELLED"],
          exitAfterConcurrency: 7,
        },
      });
      const componentEofWat = `(module
        (import "wasi:cli/stdin@0.2.0" "get-stdin" (func $get-stdin (result i32)))
        (import "wasi:cli/stdout@0.2.0" "get-stdout" (func $get-stdout (result i32)))
        (import "wasi:io/streams@0.2.0" "[method]input-stream.blocking-read" (func $blocking-read (param i32 i32 i32)))
        (import "wasi:io/streams@0.2.0" "[method]output-stream.blocking-write-and-flush" (func $write-stdout (param i32 i32 i32 i32)))
        (import "wasi:filesystem/types@0.2.0" "[method]descriptor.open-at" (func $open-at (param i32 i32 i32 i32 i32 i32 i32)))
        (import "wasi:filesystem/types@0.2.0" "[method]descriptor.read-via-stream" (func $read-via-stream (param i32 i64 i32)))
        (memory (export "memory") 1 4)
        (global $accLen (mut i32) (i32.const 0))
        (global $heap (mut i32) (i32.const 32768))
        (data (i32.const 128) "/in/src")
        (func (export "cabi_realloc") (param $old i32) (param $oldSize i32) (param $align i32) (param $newSize i32) (result i32)
          (local $ptr i32)
          (local.set $ptr
            (i32.and
              (i32.add (global.get $heap) (i32.sub (local.get $align) (i32.const 1)))
              (i32.sub (i32.const 0) (local.get $align))))
          (global.set $heap (i32.add (local.get $ptr) (local.get $newSize)))
          (local.get $ptr))
        (func $append (param $src i32) (param $len i32)
          (local $i i32)
          (block $done
            (loop $copy
              (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
              (i32.store8
                (i32.add (i32.const 4096) (i32.add (global.get $accLen) (local.get $i)))
                (i32.load8_u (i32.add (local.get $src) (local.get $i))))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $copy)))
          (global.set $accLen (i32.add (global.get $accLen) (local.get $len))))
        (func $drain (param $fd i32)
          (loop $read
            (call $blocking-read (local.get $fd) (i32.const 512) (i32.const 0))
            (if (i32.eqz (i32.load8_u (i32.const 0)))
              (then
                (call $append (i32.load (i32.const 4)) (i32.load (i32.const 8)))
                (br $read)))
            (if (i32.ne (i32.load (i32.const 4)) (i32.const 1))
              (then (unreachable)))))
        (func (export "_start")
          (local $stdinFd i32)
          (local $stdoutFd i32)
          (local $fileFd i32)
          (local $streamFd i32)
          (local.set $stdinFd (call $get-stdin))
          (local.set $stdoutFd (call $get-stdout))
          (call $drain (local.get $stdinFd))
          (call $open-at (i32.const 3) (i32.const 0) (i32.const 128) (i32.const 7) (i32.const 0) (i32.const 0) (i32.const 16))
          (if (i32.ne (i32.load8_u (i32.const 16)) (i32.const 0)) (then (unreachable)))
          (local.set $fileFd (i32.load (i32.const 20)))
          (call $read-via-stream (local.get $fileFd) (i64.const 0) (i32.const 32))
          (if (i32.ne (i32.load8_u (i32.const 32)) (i32.const 0)) (then (unreachable)))
          (local.set $streamFd (i32.load (i32.const 36)))
          (call $drain (local.get $streamFd))
          (call $write-stdout (local.get $stdoutFd) (i32.const 4096) (global.get $accLen) (i32.const 48))
          (if (i32.ne (i32.load8_u (i32.const 48)) (i32.const 0)) (then (unreachable)))))`;
      const previewTruncWat = `(module
        (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
        (memory (export "memory") 2 4)
        (data (i32.const 1024) "/out/result")
        (data (i32.const 2048) "LONG_PAYLOAD_12345")
        (data (i32.const 2080) "SHORT")
        (func $writeData (param $fd i32) (param $ptr i32) (param $len i32)
          (i32.store (i32.const 32) (local.get $ptr))
          (i32.store (i32.const 36) (local.get $len))
          (if (call $write (local.get $fd) (i32.const 32) (i32.const 1) (i32.const 48))
            (then (unreachable)))
          (if (i32.ne (i32.load (i32.const 48)) (local.get $len)) (then (unreachable))))
        (func $openResult (param $oflags i32) (result i32)
          (if (call $open (i32.const 3) (i32.const 0) (i32.const 1024) (i32.const 11) (local.get $oflags) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 16))
            (then (unreachable)))
          (i32.load (i32.const 16)))
        (func (export "_start")
          (local $fd i32)
          (local $cycle i32)
          (local $chunk i32)
          (local.set $fd (call $openResult (i32.const 1)))
          (call $writeData (local.get $fd) (i32.const 2048) (i32.const 18))
          (if (call $close (local.get $fd)) (then (unreachable)))
          (local.set $fd (call $openResult (i32.const 8)))
          (call $writeData (local.get $fd) (i32.const 2080) (i32.const 5))
          (if (call $close (local.get $fd)) (then (unreachable)))
          (local.set $cycle (i32.const 0))
          (block $cyclesDone
            (loop $cycles
              (br_if $cyclesDone (i32.ge_u (local.get $cycle) (i32.const 18)))
              (local.set $fd (call $openResult (i32.const 1)))
              (local.set $chunk (i32.const 0))
              (block $chunksDone
                (loop $chunks
                  (br_if $chunksDone (i32.ge_u (local.get $chunk) (i32.const 16)))
                  (call $writeData (local.get $fd) (i32.const 65536) (i32.const 65536))
                  (local.set $chunk (i32.add (local.get $chunk) (i32.const 1)))
                  (br $chunks)))
              (if (call $close (local.get $fd)) (then (unreachable)))
              (local.set $fd (call $openResult (i32.const 8)))
              (call $writeData (local.get $fd) (i32.const 2080) (i32.const 5))
              (if (call $close (local.get $fd)) (then (unreachable)))
              (local.set $cycle (i32.add (local.get $cycle) (i32.const 1)))
              (br $cycles)))))`;
      const componentTruncWat = `(module
        (import "wasi:filesystem/types@0.2.0" "[method]descriptor.open-at" (func $open-at (param i32 i32 i32 i32 i32 i32 i32)))
        (import "wasi:filesystem/types@0.2.0" "[method]descriptor.write-via-stream" (func $write-via-stream (param i32 i64 i32)))
        (import "wasi:io/streams@0.2.0" "[method]output-stream.blocking-write-and-flush" (func $write-stream (param i32 i32 i32 i32)))
        (memory (export "memory") 2 4)
        (data (i32.const 1024) "/out/result")
        (data (i32.const 2048) "LONG_PAYLOAD_12345")
        (data (i32.const 2080) "SHORT")
        (func $openResult (param $oflags i32) (result i32)
          (call $open-at (i32.const 3) (i32.const 0) (i32.const 1024) (i32.const 11) (local.get $oflags) (i32.const 0) (i32.const 16))
          (if (i32.ne (i32.load8_u (i32.const 16)) (i32.const 0)) (then (unreachable)))
          (i32.load (i32.const 20)))
        (func $openStream (param $oflags i32) (result i32)
          (local $fd i32)
          (local.set $fd (call $openResult (local.get $oflags)))
          (call $write-via-stream (local.get $fd) (i64.const 0) (i32.const 32))
          (if (i32.ne (i32.load8_u (i32.const 32)) (i32.const 0)) (then (unreachable)))
          (i32.load (i32.const 36)))
        (func $writeData (param $stream i32) (param $ptr i32) (param $len i32)
          (call $write-stream (local.get $stream) (local.get $ptr) (local.get $len) (i32.const 48))
          (if (i32.ne (i32.load8_u (i32.const 48)) (i32.const 0)) (then (unreachable))))
        (func (export "_start")
          (local $stream i32)
          (local $cycle i32)
          (local $chunk i32)
          (local.set $stream (call $openStream (i32.const 1)))
          (call $writeData (local.get $stream) (i32.const 2048) (i32.const 18))
          (local.set $stream (call $openStream (i32.const 8)))
          (call $writeData (local.get $stream) (i32.const 2080) (i32.const 5))
          (local.set $cycle (i32.const 0))
          (block $cyclesDone
            (loop $cycles
              (br_if $cyclesDone (i32.ge_u (local.get $cycle) (i32.const 18)))
              (local.set $stream (call $openStream (i32.const 1)))
              (local.set $chunk (i32.const 0))
              (block $chunksDone
                (loop $chunks
                  (br_if $chunksDone (i32.ge_u (local.get $chunk) (i32.const 16)))
                  (call $writeData (local.get $stream) (i32.const 65536) (i32.const 65536))
                  (local.set $chunk (i32.add (local.get $chunk) (i32.const 1)))
                  (br $chunks)))
              (local.set $stream (call $openStream (i32.const 8)))
              (call $writeData (local.get $stream) (i32.const 2080) (i32.const 5))
              (local.set $cycle (i32.add (local.get $cycle) (i32.const 1)))
              (br $cycles)))))`;
      const wasiRegressions = {};
      for (const [name, source] of Object.entries({
        componentEof: componentEofWat,
        previewTrunc: previewTruncWat,
        componentTrunc: componentTruncWat,
      }))
        wasiRegressions[name] = [...(await parse(source))];
      const regressionSummary = await evaluate(`(async()=>{
        const fixtures=${JSON.stringify(wasiRegressions)};
        const bytes=(name)=>Uint8Array.from(fixtures[name]);
        const caps=new Set(["wasi.compute","wasi.vfs"]);
        const policy=()=>[caps,caps,caps,caps];
        const stdin="stdin-part";
        const file="file-part";
        const expected=stdin+file;
        const eofFrame=new Supervisor("550e8400-e29b-41d4-a716-446655440000","0.2",{
          modules:new Map([["eof.wasm",bytes("componentEof")]])
        },policy);
        let eof;
        try {
          await eofFrame.ready;
          const started=performance.now();
          const result=await eofFrame.runCommand({
            commandId:"eof",
            modulePath:"eof.wasm",
            argv:[],
            stdinText:stdin,
            readFiles:[{name:"src",bytes:new TextEncoder().encode(file),maxBytes:128}],
            timeoutMs:2000
          });
          eof={exitCode:result.exitCode,stdoutText:result.stdoutText,stdoutBytes:result.stdoutBytes,elapsed:performance.now()-started};
        } finally {
          eofFrame.terminate("room_closed");
          await new Promise((resolve)=>setTimeout(resolve,30));
        }
        const preview=new Supervisor("550e8400-e29b-41d4-a716-446655440000","preview1",{
          modules:new Map([["trunc.wasm",bytes("previewTrunc")]])
        },policy);
        let previewTrunc;
        try {
          await preview.ready;
          const result=await preview.runCommand({
            commandId:"trunc",
            modulePath:"trunc.wasm",
            argv:[],
            writeFiles:[{name:"result",maxBytes:1048576}],
            timeoutMs:5000
          });
          const output=result.outputData.get("result");
          previewTrunc={exitCode:result.exitCode,bytes:result.outputs[0].bytes,text:new TextDecoder().decode(output)};
        } finally {
          preview.terminate("room_closed");
          await new Promise((resolve)=>setTimeout(resolve,30));
        }
        const component=new Supervisor("550e8400-e29b-41d4-a716-446655440000","0.2",{
          modules:new Map([["trunc02.wasm",bytes("componentTrunc")]])
        },policy);
        let componentTrunc;
        try {
          await component.ready;
          const result=await component.runCommand({
            commandId:"trunc",
            modulePath:"trunc02.wasm",
            argv:[],
            writeFiles:[{name:"result",maxBytes:1048576}],
            timeoutMs:5000
          });
          const output=result.outputData.get("result");
          componentTrunc={exitCode:result.exitCode,bytes:result.outputs[0].bytes,text:new TextDecoder().decode(output)};
        } finally {
          component.terminate("room_closed");
          await new Promise((resolve)=>setTimeout(resolve,30));
        }
        return {eof,expected,previewTrunc,componentTrunc};
      })()`);
      assert.equal(regressionSummary.eof.exitCode, 0);
      assert.equal(regressionSummary.eof.stdoutText, regressionSummary.expected);
      assert.equal(regressionSummary.eof.stdoutBytes, regressionSummary.expected.length);
      assert(regressionSummary.eof.elapsed < 2000);
      for (const trunc of [regressionSummary.previewTrunc, regressionSummary.componentTrunc]) {
        assert.equal(trunc.exitCode, 0);
        assert.equal(trunc.bytes, 5);
        assert.equal(trunc.text, "SHORT");
      }
      for (let n = 0; workers.size && n < 100; n++) await delay(5);
      assert.equal(workers.size, 0);
      console.log(
        version.product,
        "WASI 0.2 EOF and Preview1/0.2 O_TRUNC quota regressions passed",
      );
      for (let n = 0; workers.size && n < 100; n++) await delay(5);
      assert.equal(workers.size, 0);
      console.log(
        version.product,
        "dual-slot WASI CLI argv, stdio, progress, exit code, VFS isolation, traversal, trap/timeout recovery and concurrency passed",
      );
      await browserCatalog(send, version.product);
    } finally {
      try {
        if (proc.exitCode === null && !proc.signalCode) await send("Browser.close");
      } catch {
        proc.kill();
      }
      if (proc.exitCode === null) await Promise.race([once(proc, "exit"), delay(2500)]);
      if (proc.exitCode === null) proc.kill("SIGKILL");

      rmSync(profile, { recursive: true, force: true });
    }
  }
  for (const bin of process.env.DAYDREAM_WASI_BROWSERS?.split(",").filter(Boolean) ?? [])
    await browser(bin);

  await fullCatalog();
  await catalogActivation();

  if (process.env.TEST_DATABASE_URL) await databaseTests();
}
export const digest = (b) => createHash("sha256").update(b).digest("hex");
const sized = (obj, key, n) => {
  const padding = n - Buffer.byteLength(canonicalJcs(obj));
  assert(padding >= 0);
  obj[key] += "x".repeat(padding);
  return obj;
};
// Session fixtures use offsets through 655. Desktop probes start at 934.
let offset = 700;
export async function fixture() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const kid = "primary";
  const instanceId = "10000000-0000-4000-9000-000000000001";
  const token = randomBytes(32).toString("hex");
  const pin = { kid, publicKeyBase64: raw.toString("base64"), sha256Fingerprint: digest(raw) };
  const trust = { roots: [pin], instanceId, endorsements: [] };
  const server = signer({ key: privateKey, token, kid, instanceId });
  for (;;) {
    assert(offset < 934);
    const port = testPort(offset++);
    server.listen(port, "127.0.0.1");
    try {
      await once(server, "listening");
      break;
    } catch (error) {
      if (error.code !== "EADDRINUSE" || !port || offset >= 934) throw error;
    }
  }
  const service = new SigningService(`http://127.0.0.1:${server.address().port}`, token, pin);
  const close = () => {
    server.close();
    server.closeAllConnections();
  };
  const proof = {
    instance_id: instanceId,
    immutable_repo_id: "1",
    immutable_actor_id: "1",
    event: "protected_tag",
    full_ref: "refs/tags/v1.0.0",
    resolved_commit_sha: "a".repeat(40),
    trusted_workflow_digest: "b".repeat(64),
    base_image_digest: `sha256:${"c".repeat(64)}`,
    run_id: "1",
    run_attempt: 1,
    artifact_sha256_map: { "entry.js": digest("export default ()=>null") },
    total_bytes: 23,
  };
  const common = {
    sourceId: "self",
    localAppUuid: randomUUID(),
    version: "1.0.0",
    platforms: ["web", "pwa", "windows", "android"],
    formFactors: ["desktop", "tablet", "mobile"],
    capabilities: { required: ["kv.storage"], optional: [] },
    wasiVersion: "none",
    sdkRange: ">=3.0.0 <4.0.0",
  };
  const manifest = {
    ...common,
    instanceId,
    kid,
    description: "",
    permissions: { kv: true },
    sourceCommitSha: proof.resolved_commit_sha,
    assets: [
      {
        kind: "js",
        path: "entry.js",
        size: proof.total_bytes,
        sha256: proof.artifact_sha256_map["entry.js"],
      },
    ],
  };
  const item = {
    ...common,
    name: "Demo",
    immutableUpstreamAppId: "1",
    slug: "demo",
    summary: "",
    iconPaths: [],
    displayMode: "standard",
    accentPreset: "amber",
    category: "tools",
    packageManifestDigest: "a".repeat(64),
    packageManifestSize: 1,
  };
  const catalog = {
    instanceId,
    kid,
    catalogSequence: 1,
    revokedKids: [],
    issuedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 60000).toISOString(),
    items: [],
  };
  return { trust, service, close, manifest, item, proof, catalog, privateKey };
}
export async function fullCatalog() {
  const { service, close, manifest, proof, item, trust, catalog } = await fixture();
  try {
    const { sourceCommitSha: _sourceCommitSha, ...withoutCommitSha } = manifest;
    await assert.rejects(service.sign("tier2", proof, withoutCommitSha));
    await assert.rejects(
      service.sign("tier2", proof, { ...withoutCommitSha, sourceCommitSha: "b".repeat(40) }),
    );
    const importProof = {
      event: "catalog_import",
      instance_id: catalog.instanceId,
      source_id: "remote",
      upstream_id: "1",
      envelope_sha256: "d".repeat(64),
      import_id: randomUUID(),
      local_app_uuid: manifest.localAppUuid,
      version: manifest.version,
      artifact_sha256_map: proof.artifact_sha256_map,
      total_bytes: proof.total_bytes,
    };
    const importManifest = {
      ...withoutCommitSha,
      localAppUuid: importProof.local_app_uuid,
      sourceId: importProof.source_id,
      version: importProof.version,
    };
    const importTier2 = await service.sign("tier2", importProof, importManifest);
    await service.sign("tier2", importProof, {
      ...importManifest,
      sourceCommitSha: "a".repeat(40),
    });
    const importItem = {
      ...item,
      sourceId: importProof.source_id,
      localAppUuid: importProof.local_app_uuid,
      immutableUpstreamAppId: importProof.upstream_id,
      version: importProof.version,
      packageManifestDigest: await bytesDigest(importTier2),
      packageManifestSize: importTier2.length,
    };
    const importTier1 = await service.sign("tier1", importProof, {
      ...catalog,
      catalogSequence: 2,
      items: [importItem],
    });
    assert.equal((await verifyCatalog(importTier1, trust)).catalog.items[0].version, "1.0.0");
    const tier2 = await service.sign("tier2", proof, manifest);
    item.packageManifestDigest = await bytesDigest(tier2);
    item.packageManifestSize = tier2.length;
    const raw = await service.sign("tier1", proof, { ...catalog, items: [item] });
    const verified = await verifyCatalog(raw, trust);
    await verifyPackage(tier2, trust, verified.catalog, item);
    await assert.rejects(
      verifyCatalog(raw, trust, { ...verified.watermark, highestCatalogSequence: 2 }),
      /CATALOG_ROLLBACK/,
    );
    await assert.rejects(
      verifyCatalog(raw, trust, { ...verified.watermark, revokedKids: ["old"] }),
      /KEY_REVOCATION_ROLLBACK/,
    );
    await assert.rejects(
      verifyCatalog(raw, trust, undefined, Date.parse(catalog.expiresAt)),
      /CATALOG_TIME_OR_INSTANCE/,
    );
    const mutation = Buffer.from(tier2);
    mutation[1] ^= 1;
    await assert.rejects(
      verifyPackage(mutation, trust, verified.catalog, item),
      /PACKAGE_WIRE_DIGEST/,
    );
    await assert.rejects(service.sign("tier2", { ...proof, run_attempt: 0 }, manifest));
    const oversized = await fetch(`${service.base}/sign/tier1`, {
      method: "POST",
      headers: { Authorization: `Bearer ${service.token}` },
      body: Buffer.alloc(524289),
    });
    assert.equal(oversized.status, 413);
    const { freeze } = await import("../deploy/forgejo/build.mjs");
    const encode = (code) =>
      Buffer.from(
        JSON.stringify({
          manifest,
          item,
          files: [{ kind: "js", path: "entry.js", base64: Buffer.from(code).toString("base64") }],
        }),
      );
    const bundle = await freeze(encode("export default ()=>null"));
    assert.deepEqual(bundle.artifact_sha256_map, proof.artifact_sha256_map);
    assert.equal(bundle.total_bytes, proof.total_bytes);
    const { unpack } = await import("../apps/api/dist/modules/catalog/pack.js");
    assert.equal(canonicalJcs(unpack(bundle.data).map), canonicalJcs(proof.artifact_sha256_map));
    await assert.rejects(freeze(encode('export default "#336699"')));
    await assert.rejects(freeze(encode('export default "\\uD83D\\uDE00"')));
    for (const n of [65536, 262144]) {
      for (const delta of [-1, 0, 1]) {
        const b = Buffer.alloc(n + delta, 32);
        (n === 65536 ? tier2 : raw).copy(b);
        if (delta === 1) assert.throws(() => parseEnvelope(b, n), /ENVELOPE_SIZE/);
        else parseEnvelope(b, n);
      }
    }
    for (const [kind, size] of [
      ["js", 786432],
      ["css", 262144],
      ["wasm", 4194304],
    ]) {
      const asset = { ...manifest.assets[0], path: `file.${kind}`, kind, size };
      const m = { ...manifest, assets: [asset] };
      if (kind === "wasm") {
        asset.wasmMaxPages = 1024;
        m.wasiVersion = "preview1";
        m.capabilities = { required: ["kv.storage", "wasi.compute"], optional: [] };
      }
      PackageTier2Schema.parse(m);
      asset.size++;
      assert(!PackageTier2Schema.safeParse(m).success);
    }
    const big = (i, n) => {
      const v = {
        ...item,
        slug: `demo-${i}`,
        localAppUuid: randomUUID(),
        immutableUpstreamAppId: String(i + 1),
        iconPaths: [
          `M0 0${" L1 1".repeat(100)}`,
          `M0 1${" L1 1".repeat(100)}`,
          `M1 0${" L1 1".repeat(100)}`,
        ],
        summary: "界".repeat(79),
        capabilities: { required: [], optional: [] },
      };
      let need = n - Buffer.byteLength(canonicalJcs(v));
      for (const index of [2, 1, 0]) {
        while (need < 0 && v.iconPaths[index].length > 2) {
          const remove = Math.min(-need, v.iconPaths[index].length - 2);
          v.iconPaths[index] = v.iconPaths[index].slice(0, v.iconPaths[index].length - remove);
          need += remove;
        }
      }
      let capabilityIndex = 0;
      while (need > 60) {
        const length = Math.min(128, need - 60);
        const suffix = String(capabilityIndex++);
        const body = "a".repeat(Math.max(0, length - 1 - suffix.length));
        v.capabilities.required.push(`c${body}${suffix}`);
        need -= length + 3;
      }
      return sized(v, "name", n);
    };
    for (const n of [2799, 2800, 2801])
      assert.equal(CatalogTier1ItemSchema.safeParse(big(0, n)).success, n <= 2800);
    catalog.revokedKids = ["r".repeat(120), "s".repeat(120), ""];
    const fill = 512 - Buffer.byteLength(canonicalJcs(catalog));
    catalog.revokedKids[2] = "t".repeat(fill);
    catalog.items = Array.from({ length: 64 }, (_, i) => big(i, 2800));
    assert.equal(Buffer.byteLength(canonicalJcs(catalog)), 179775);
    const full = await service.sign("tier1", proof, catalog);
    assert.equal((await verifyCatalog(full, trust)).catalog.items.length, 64);
    console.log("Validated 64 items, 179775 payload bytes and signed envelopes");
    return full;
  } finally {
    close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
