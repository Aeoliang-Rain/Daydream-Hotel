import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { X509Certificate, createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { build } from "../apps/web/node_modules/vite/dist/node/index.js";
import { deriveCapabilities } from "../packages/contracts/dist/index.js";
import { compileBox } from "./plugin-build.mjs";
import { withIdentity } from "./test-identity.mjs";
import { digest, fixture } from "./test-wasi-supervisor.mjs";

const imageId = crypto.randomUUID();
const classes =
  "grid p-4 gap-3 text-sm font-semibold bg-card text-foreground rounded-xl dark:bg-primary md:grid-cols-2 items-center";
const source = `import * as R from "react"
import * as DOM from "react-dom"
import * as SDK from "@daydream/sdk"
import * as SDKReact from "@daydream/sdk/react"
import {HeartRegular as Heart} from "@fluentui/react-icons"
let counter=0
const report=(key,value)=>{document.body.dataset[key]=JSON.stringify(value)}
export default function Room(){
 const [count,set]=R.useState(0)
 const [show,toggle]=R.useState(true)
 const social=SDKReact.useSocial()
 const kv=SDKReact.useKV("probe",{defaultValue:null})
 R.useLayoutEffect(()=>{
 if(!document.body.dataset.firstTheme){
 const el=document.querySelector(".dh-surface")
 report("firstTheme",[el.dataset.theme,getComputedStyle(el).getPropertyValue("--colorBrandBackground").trim()])
 }
 },[])
 R.useEffect(()=>{
 const snapshot=SDK.env.getSnapshot()
 const launch=SDK.env.getLaunch()
 report("boundary",{
  protocol:SDK.PROTOCOL_VERSION,
  sdkVersion:SDK.SDK_VERSION,
  appSlug:SDK.env.getApp().slug,
  launchType:typeof launch,
  launchKeys:launch&&typeof launch==="object"?Object.keys(launch).sort():[],
  formFactor:snapshot.formFactor,
  hasSafeArea:!!snapshot.safeArea&&typeof snapshot.safeArea.top==="string",
  visible:snapshot.visible,
  capabilities:[...SDK.env.getCapabilities()],
  permissions:SDK.env.getApp().permissions??{},
 })
 SDK.members.list().then(
  ()=>report("capabilityGate",{ok:true}),
  (error)=>report("capabilityGate",{ok:false,isDaydream:SDK.isDaydreamError(error),code:error.code,message:error.message})
 )
 SDK.host.openExternal("not-a-url").then(
  ()=>report("errorPropagation",{ok:true}),
  (error)=>report("errorPropagation",{ok:false,isDaydream:SDK.isDaydreamError(error),code:error.code})
 )
 },[])
 const probeNet=async (url)=>{
  try{const response=await SDK.net.request(url);return {ok:true,status:response.status}}
  catch(error){return {ok:false,isDaydream:SDK.isDaydreamError(error),code:error.code,retryable:error.retryable,originalCode:error.details&&error.details.originalCode,message:error.message}}
 }
 return R.createElement("form",{onSubmit:e=>{e.preventDefault();set(++counter);kv.setValue(counter)}},
 R.createElement("div",{id:"probe-style",className:"${classes}"},R.createElement(Heart,{})),
 R.createElement("button",{type:"button",id:"share",onClick:()=>social.requestShareCard({title:"Room",summary:"Test"}).then(result=>report("share",result.code), error=>report("share",error.code??"FAILED"))},"share"),
 R.createElement("button",{type:"button",id:"network",onClick:()=>probeNet("https://api.vendor.test/v1/redirect").then(result=>report("net",result))},"network"),
 R.createElement("button",{id:"submit"},"ok"+count),
 R.createElement("button",{type:"button",id:"hide",onClick:()=>toggle(false)},"hide"),
 show&&R.createElement(SDKReact.AuthenticatedImage,{src:"/api/v1/files/${imageId}",alt:"probe"}),
 DOM.createPortal(R.createElement("span",{id:"portal"},"portal"),document.body))
}`;
async function compileFixture() {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "ui-")));
  const entry = join(dir, "index.tsx");
  try {
    writeFileSync(entry, source);
    writeFileSync(join(dir, "style.css"), "#probe-style{color:var(--colorNeutralForeground1)}");
    const result = await compileBox({ dir, sources: [entry], deps: [] });
    for (const token of classes.split(" "))
      assert(result.css.includes(`.${token.replaceAll(":", "\\:")}`), token);
    return result;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const { code, css } = await compileFixture();

// Use the actual two-level catalog and package verification path in every browser.
async function signedFixture(dir) {
  const { service, close, manifest, proof, item, trust, catalog } = await fixture();
  try {
    const permissions = {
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
    };
    manifest.permissions = permissions;
    const capabilities = { required: deriveCapabilities(permissions).required, optional: [] };
    manifest.capabilities = capabilities;
    manifest.assets = [code, css].map((content, i) => ({
      kind: i ? "css" : "js",
      path: i ? "style.css" : "entry.js",
      size: Buffer.byteLength(content),
      sha256: digest(content),
    }));
    proof.artifact_sha256_map = Object.fromEntries(manifest.assets.map((a) => [a.path, a.sha256]));
    proof.total_bytes = manifest.assets.reduce((n, a) => n + a.size, 0);
    const tier2 = await service.sign("tier2", proof, manifest);
    Object.assign(item, {
      name: "Test Room",
      slug: "probe",
      capabilities,
      packageManifestDigest: digest(tier2),
      packageManifestSize: tier2.length,
    });
    catalog.expiresAt = new Date(Date.now() + 1800000).toISOString();
    const tier1 = await service.sign("tier1", proof, { ...catalog, items: [item] });
    const path = `/api/v1/catalog/packages/${item.localAppUuid}/${item.packageManifestDigest}`;
    const responses = Object.fromEntries(
      [
        ["/api/v1/catalog", tier1],
        [path, tier2],
        ...[code, css].map((content) => [`${path}/assets/${digest(content)}`, content]),
      ].map(([url, value]) => [url, Buffer.from(value).toString("base64")]),
    );
    process.env.VITE_CATALOG_TRUST = JSON.stringify(trust);
    process.env.TEST_CATALOG = join(dir, "probe.json");
    writeFileSync(process.env.TEST_CATALOG, JSON.stringify({ imageId, code, css, responses }));
  } finally {
    close();
  }
}
const browsers = [
  process.env.CHROME_BIN ??
    [
      "C:/Program Files/Google/Chrome/Application/chrome.exe",
      "/usr/local/bin/google-chrome",
      "/usr/bin/google-chrome",
    ].find(existsSync),
  process.env.EDGE_BIN ??
    [
      "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
      "/usr/bin/microsoft-edge",
    ].find(existsSync),
];
assert(browsers.every(Boolean) && new Set(browsers).size === 2, "Chrome and Edge required");
assert(process.env.STARTUP_TEST_URL, "Isolated PostgreSQL required");
const dir = mkdtempSync(join(tmpdir(), "session-suite-"));
try {
  await signedFixture(dir);
  const root = resolve("apps/web");
  const buildTest = async (name, pwa, plugins = []) => {
    process.env.VITE_ENABLE_PWA = String(pwa);
    const outDir = join(dir, name);
    await build({
      root,
      mode: "production",
      logLevel: "error",
      plugins,
      build: { outDir, emptyOutDir: true },
    });
    assert.equal(existsSync(join(outDir, "sw.js")), pwa);
    return outDir;
  };
  process.env.NODE_ENV = "production";
  const web = await buildTest("web", false);
  const pwa = await buildTest("pwa", true);
  // Exercise the actual packaged host, including dropped events and stale generations.
  const native = resolve("apps/desktop/dist");
  const options = {
    stdio: "inherit",
    windowsHide: true,
    env: { ...process.env, CHROME_BIN: browsers[0], EDGE_BIN: browsers[1] },
  };
  execFileSync(process.execPath, ["apps/desktop/build-web.mjs"], options);
  execFileSync(process.execPath, ["apps/desktop/test-browser.mjs"], options);
  await withIdentity(dir, web, async (env) => {
    const spki = new X509Certificate(readFileSync(env.TLS_CERT)).publicKey.export({
      type: "spki",
      format: "der",
    });
    for (const bin of browsers) {
      execFileSync(process.execPath, ["scripts/browser-probe.mjs"], {
        stdio: "inherit",
        windowsHide: true,
        env: {
          ...env,
          BROWSER_BIN: bin,
          TEST_NATIVE_DIR: native,
          TEST_WEB: web,
          TEST_PWA: pwa,
          TEST_REVOCATION:
            env.TEST_LOCAL_IDENTITY === "true" && bin === browsers.at(-1) ? "true" : "false",
          TEST_SPKI: createHash("sha256").update(spki).digest("base64"),
        },
      });
    }
  });
} finally {
  rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
}
