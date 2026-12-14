import {
  type CatalogKeyring,
  type CatalogTier1Item,
  type CatalogTier1Payload,
  type CatalogTrust,
  type CatalogWatermark,
  type InstanceProfile,
  type PluginBundleDto,
  type PluginRegistryItem,
  bytesDigest,
  checkWatermark,
  evaluateLaunch,
  inspectWasm,
  verifyCatalog,
  verifyPackage,
} from "@daydream/contracts";
import { apiFetchBytes, nativeHost, onSessionReset } from "@daydream/sdk/host";
import { WasiSupervisorFrame } from "./WasiSupervisorFrame.js";
type Policy = () => readonly [
  ReadonlySet<string>,
  ReadonlySet<string>,
  ReadonlySet<string>,
  ReadonlySet<string>,
];
type Runtime = { trust: CatalogTrust; policy: (id: string) => Policy; versions: string[] };
export type CatalogErrorCode =
  | "CATALOG_TRUST_UNAVAILABLE"
  | "CATALOG_DISABLED_ON_SERVER"
  | "CATALOG_SIGNATURE_INVALID"
  | "CATALOG_NETWORK_UNAVAILABLE";
export class CatalogError extends Error {
  readonly code: CatalogErrorCode;
  constructor(code: CatalogErrorCode, message: string = code) {
    super(message);
    this.name = "CatalogError";
    this.code = code;
  }
}
export function catalogErrorCode(error: unknown) {
  if (error instanceof CatalogError) return error.code;
  if (
    error &&
    typeof error === "object" &&
    "code" in error &&
    typeof (error as { code?: unknown }).code === "string"
  )
    return (error as { code: string }).code;
  if (error instanceof Error && /^CATALOG_[A-Z0-9_]+$/.test(error.message)) return error.message;
  return undefined;
}
function isAbortError(error: unknown) {
  return (
    !!error &&
    typeof error === "object" &&
    (("name" in error && (error as { name?: unknown }).name === "AbortError") ||
      ("code" in error && (error as { code?: unknown }).code === "ABORT_ERR"))
  );
}
function normalizeSignatureError(error: unknown): unknown {
  if (error instanceof CatalogError || isAbortError(error)) return error;
  const code = catalogErrorCode(error);
  const message = error instanceof Error ? error.message : undefined;
  if (
    code === "CONNECTION_CHANGED" ||
    message === "ANCHOR_RESET_REQUIRED" ||
    message === "KEY_PIN_MISMATCH" ||
    message === "CONNECTION_CHANGED" ||
    message === "CATALOG_EXPIRED" ||
    message === "CATALOG_CHANGED" ||
    message === "CAPABILITY_UNAVAILABLE"
  )
    return error;
  return new CatalogError("CATALOG_SIGNATURE_INVALID", message || "CATALOG_SIGNATURE_INVALID");
}
type Entry = PluginRegistryItem & {
  disabled: boolean;
  summaryItem: CatalogTier1Item;
  catalog: CatalogTier1Payload;
  mark: CatalogWatermark;
  envelope: string;
  disabledReason?: string;
};
const defaults = new Set(["kv.storage", "collections", "members", "files", "social"]);
const pinned = import.meta.env.VITE_CATALOG_TRUST;
const grants = new Map<string, Set<string>>();
const instanceCaps = new Set<string>(
  JSON.parse(import.meta.env.VITE_INSTANCE_CAPABILITIES ?? "[]"),
);
const device = () => {
  const caps = new Set(defaults);
  const chromium = /(?:Chrome|Edg)\/(\d+)\./.exec(navigator.userAgent);
  if (
    chromium &&
    Number.parseInt(chromium[1] ?? "0", 10) >= 130 &&
    !/(?:Android|OPR|SamsungBrowser|Brave|wv)/.test(navigator.userAgent) &&
    window.isSecureContext &&
    typeof WebAssembly === "object" &&
    typeof Worker === "function" &&
    navigator.locks
  ) {
    caps.add("wasi.compute");
    caps.add("wasi.vfs");
  }
  return caps;
};
const platformPolicy = (id: string) => () =>
  [
    new Set([...defaults, "wasi.compute", "wasi.vfs"]),
    new Set([...defaults, ...instanceCaps]),
    device(),
    grants.get(id) ?? defaults,
  ] as const;
let runtime: Runtime | undefined = pinned
  ? { trust: JSON.parse(pinned), policy: platformPolicy, versions: ["preview1", "0.2"] }
  : undefined;
export function grantCapabilities(id: string, caps: string[]) {
  grants.set(id, new Set([...defaults, ...caps]));
  for (const frame of frames) if (frame.localAppUuid === id) frame.isRevoked();
}
export function currentGrants(id: string) {
  return grants.get(id) ?? defaults;
}
const frames = new Set<WasiSupervisorFrame>();
const vfs = new Map<string, Map<string, Uint8Array>>();
export function configureCatalog(next?: Runtime) {
  for (const frame of frames) frame.terminate("instance_switched");
  frames.clear();
  grants.clear();
  vfs.clear();
  runtime = next;
}
const nativeMode = () => typeof nativeHost === "function" && !!nativeHost();
onSessionReset(() => {
  if (nativeMode()) configureCatalog(undefined);
  else configureCatalog(runtime);
});
export function configureCatalogFromProfile(profile?: InstanceProfile) {
  if (
    profile?.instanceId &&
    Array.isArray(profile.catalogRootPublicKeys) &&
    profile.catalogRootPublicKeys.length > 0
  ) {
    configureCatalog({
      trust: {
        instanceId: profile.instanceId,
        roots: profile.catalogRootPublicKeys,
        endorsements: [],
      },
      policy: platformPolicy,
      versions: ["preview1", "0.2"],
    });
  } else {
    configureCatalog(undefined);
  }
}
export async function resetCatalogTrustAnchor(instanceId: string) {
  if (!instanceId) throw new CatalogError("CATALOG_TRUST_UNAVAILABLE");
  const base = `daydream.catalog.v2.${instanceId}`;
  await navigator.locks.request(base, async () => {
    localStorage.removeItem(`${base}.trust`);
    localStorage.removeItem(base);
    configureCatalog(undefined);
  });
}
export function revokeCompute(id: string) {
  grants.delete(id);
  for (const frame of frames) if (frame.localAppUuid === id) frame.terminate("permission_revoked");
}
function platformMatched(item: CatalogTier1Item) {
  const platforms: readonly string[] = item.platforms;
  if (nativeMode()) {
    return ["windows", "android", "web", "pwa"].some((platform) => platforms.includes(platform));
  }
  return platforms.includes(matchMedia("(display-mode: standalone)").matches ? "pwa" : "web");
}
function decisions(env: Runtime, item: CatalogTier1Item) {
  const declared = new Set([...item.capabilities.required, ...item.capabilities.optional]);
  const policy = env.policy(item.localAppUuid);
  const allowed = () => {
    const sets = policy();
    return [
      new Set([...sets[0]].filter((s) => declared.has(s))),
      sets[1],
      sets[2],
      sets[3],
    ] as const;
  };
  const device = {
    platformMatched: platformMatched(item),
    formFactorMatched: item.formFactors.includes(innerWidth < 768 ? "mobile" : "desktop"),
    supportedCapabilities: [...declared].filter((cap) => allowed().every((s) => s.has(cap))),
    verifiedWasiVersions: env.versions,
  };
  return { launch: evaluateLaunch(item, device), allowed };
}
async function bytes(path: string, max: number, signal?: AbortSignal) {
  if (typeof apiFetchBytes === "function") {
    try {
      return await apiFetchBytes(`/api/v1/catalog${path}`, max, signal);
    } catch (error) {
      if (isAbortError(error)) throw error;
      const code = catalogErrorCode(error);
      if (
        code === "CATALOG_DISABLED_ON_SERVER" ||
        code === "CATALOG_TRUST_UNAVAILABLE" ||
        code === "CATALOG_NETWORK_UNAVAILABLE"
      )
        throw new CatalogError(code);
      if (
        error instanceof Error &&
        (error.message === "CATALOG_UNAVAILABLE" || error.message === "CATALOG_DISABLED_ON_SERVER")
      )
        throw new CatalogError("CATALOG_DISABLED_ON_SERVER", error.message);
      throw new CatalogError(
        "CATALOG_NETWORK_UNAVAILABLE",
        error instanceof Error && error.message ? error.message : "CATALOG_NETWORK_UNAVAILABLE",
      );
    }
  }
  let r: Response;
  try {
    r = await fetch(`/api/v1/catalog${path}`, {
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal,
    });
  } catch (error) {
    if (isAbortError(error)) throw error;
    throw new CatalogError(
      "CATALOG_NETWORK_UNAVAILABLE",
      error instanceof Error && error.message ? error.message : "CATALOG_NETWORK_UNAVAILABLE",
    );
  }
  if (!path && r.status === 204) return new Uint8Array();
  if (r.status === 404 || r.status === 410) throw new CatalogError("CATALOG_DISABLED_ON_SERVER");
  if (!r.ok || !r.body || Number(r.headers.get("content-length")) > max)
    throw new CatalogError("CATALOG_NETWORK_UNAVAILABLE");
  const reader = r.body.getReader();
  const out = new Uint8Array(max);
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      out.set(value, size);
      size += value.length;
    }
  } catch (error) {
    if (isAbortError(error)) throw error;
    throw new CatalogError(
      "CATALOG_NETWORK_UNAVAILABLE",
      error instanceof Error && error.message ? error.message : "CATALOG_NETWORK_UNAVAILABLE",
    );
  } finally {
    await reader.cancel();
  }
  return out.subarray(0, size);
}
const key = (env: Runtime) => `daydream.catalog.v2.${env.trust.instanceId}`;
function last(env: Runtime): CatalogWatermark | undefined {
  const raw = localStorage.getItem(key(env));
  return raw ? JSON.parse(raw) : undefined;
}
// Discovery and activation share a per-instance Web Lock. A verified signer
// and its revocations survive a failed download without committing a sequence.
async function authenticate(env: Runtime, raw: Uint8Array) {
  const name = `${key(env)}.trust`;
  const saved = localStorage.getItem(name);
  const active = last(env);
  const prior: CatalogKeyring | undefined = saved === null ? active : JSON.parse(saved);
  if (saved !== null && !prior?.anchor) throw Error("ANCHOR_RESET_REQUIRED");
  // A failed upgrade may leave the last activated envelope under a retired signer.
  // It can be reopened byte-for-byte, without authorizing another catalog or rotation.
  if (
    prior &&
    active?.anchor &&
    prior.anchor.kid !== active.anchor.kid &&
    prior.verificationKeys?.some(
      (pin) =>
        pin.kid === active.anchor.kid &&
        pin.publicKeyBase64 === active.anchor.publicKeyBase64 &&
        pin.sha256Fingerprint === active.anchor.sha256Fingerprint,
    ) &&
    active.tier1RawEnvelopeSha256 === (await bytesDigest(raw))
  ) {
    let verified: Awaited<ReturnType<typeof verifyCatalog>>;
    try {
      verified = await verifyCatalog(raw, { ...env.trust, endorsements: [] }, active, Date.now(), {
        ...prior,
        anchor: active.anchor,
      });
    } catch (error) {
      throw normalizeSignatureError(error);
    }
    if (runtime !== env) throw Error("CONNECTION_CHANGED");
    return verified;
  }
  let result: Awaited<ReturnType<typeof verifyCatalog>>;
  try {
    result = await verifyCatalog(raw, env.trust, active, Date.now(), prior);
  } catch (error) {
    throw normalizeSignatureError(error);
  }
  if (runtime !== env) throw Error("CONNECTION_CHANGED");
  const { anchor, verificationKeys, revokedKids } = result.watermark;
  const record = JSON.stringify({ anchor, verificationKeys, revokedKids });
  if (record !== saved) localStorage.setItem(name, record);
  if (localStorage.getItem(name) !== record) throw Error("KEY_PIN_MISMATCH");
  return result;
}
export async function loadCatalog(signal = new AbortController().signal) {
  const env = runtime;
  if (!env) throw new CatalogError("CATALOG_TRUST_UNAVAILABLE");
  const raw = await bytes("", 262144, signal);
  const verified = await navigator.locks.request(key(env), { signal }, async () => {
    if (!raw.length && !last(env)) return;
    return authenticate(env, raw);
  });
  if (!verified) return { plugins: [] as Entry[] };
  const { catalog, watermark } = verified;
  const envelope = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  const plugins = catalog.items.map((item) => {
    const { launch } = decisions(env, item);
    return {
      catalog,
      summaryItem: item,
      disabled: !launch.runnable,
      mark: watermark,
      envelope,
      disabledReason: launch.runnable
        ? undefined
        : {
            UNSUPPORTED_PLATFORM: "当前平台不受支持",
            UNSUPPORTED_FORM_FACTOR: "当前屏幕类型不受支持",
            MISSING_REQUIRED_CAPABILITY: "缺少必需权限或设备能力",
            MISSING_REQUIRED_WASI: "当前设备未获准运行所需的 WASI 版本",
          }[launch.reasonCode],
      slug: item.slug,
      name: item.name,
      description: item.summary,
      version: item.version,
      author: item.sourceId,
      roomCode: item.localAppUuid.slice(0, 8).toUpperCase(),
      category: "应用",
      accentPreset: "slate",
      displayMode: "standard",
      icon: "Box",
      iconPaths: item.iconPaths,
      manifestSha256: item.packageManifestDigest,
      bundleSha256: item.packageManifestDigest,
      releaseDir: item.localAppUuid,
      entrySha256: "",
      entryBytes: 0,
      cssSha256: "",
      cssBytes: 0,
    } satisfies Entry;
  });
  return { plugins };
}
type Prepared = Awaited<ReturnType<typeof prepareBundle>>;
export async function loadSignedBundle(
  display: PluginRegistryItem,
  signal: AbortSignal,
  initialize?: (prepared: Prepared) => Promise<void>,
) {
  const env = runtime;
  const entry = display as Entry;
  if (!env || entry.disabled || !entry.summaryItem) throw Error("CAPABILITY_UNAVAILABLE");
  return navigator.locks.request(key(env), { signal }, async () => {
    const raw = new TextEncoder().encode(entry.envelope);
    const verified = await authenticate(env, raw);
    checkWatermark(verified.watermark, entry.mark);
    const item = verified.catalog.items.find(
      (i) => i.localAppUuid === entry.summaryItem.localAppUuid,
    );
    if (
      !item ||
      item.slug !== display.slug ||
      verified.watermark.tier1RawEnvelopeSha256 !== entry.mark.tier1RawEnvelopeSha256
    )
      throw Error("CATALOG_CHANGED");
    const prepared = await prepareBundle(
      { ...entry, catalog: verified.catalog, summaryItem: item, mark: verified.watermark },
      signal,
      env,
      verified.packageTrust,
    );
    try {
      await initialize?.(prepared);
      const { watermark } = await authenticate(env, raw);
      signal.throwIfAborted();
      if (runtime !== env || !decisions(env, item).launch.runnable || prepared.frame?.isRevoked())
        throw Error("CONNECTION_CHANGED");
      localStorage.setItem(key(env), JSON.stringify(watermark));
      return prepared;
    } catch (error) {
      if (prepared.frame) {
        prepared.frame.terminate("room_closed");
        frames.delete(prepared.frame);
      }
      throw error;
    }
  });
}
async function prepareBundle(
  entry: Entry,
  signal: AbortSignal,
  env: Runtime,
  packageTrust: CatalogTrust,
) {
  const item = entry.summaryItem;
  const { launch, allowed } = decisions(env, item);
  if (!launch.runnable) throw Error(launch.reasonCode);
  const guard = () => {
    signal.throwIfAborted();
    if (env !== runtime || Date.parse(entry.catalog.expiresAt) <= Date.now())
      throw Error("CATALOG_EXPIRED");
    checkWatermark(entry.mark, last(env));
  };
  guard();
  const path = `/packages/${item.localAppUuid}/${item.packageManifestDigest}`;
  const manifest = await verifyPackage(
    await bytes(path, item.packageManifestSize, signal),
    packageTrust,
    entry.catalog,
    item,
  );
  const decode = new TextDecoder("utf-8", { fatal: true });
  const js: string[] = [];
  const css: string[] = [];
  let wasm: Uint8Array | undefined;
  for (const a of manifest.assets) {
    guard();
    if (a.kind === "wasm" && !launch.wasiEnabled) continue;
    const b = await bytes(`${path}/assets/${a.sha256}`, a.size, signal);
    if (b.length !== a.size || (await bytesDigest(b)) !== a.sha256) throw Error("ASSET_INTEGRITY");
    if (a.kind === "wasm") {
      if (wasm || inspectWasm(b, manifest.wasiVersion) !== a.wasmMaxPages)
        throw Error("INVALID_WASM_MODULE");
      wasm = b;
    }
    if (a.kind === "js") js.push(decode.decode(b));
    if (a.kind === "css") css.push(decode.decode(b));
  }
  guard();
  let frame: WasiSupervisorFrame | undefined;
  if (wasm && manifest.wasiVersion !== "none") {
    const id = item.localAppUuid;
    if (!vfs.has(id)) vfs.set(id, new Map());
    frame = new WasiSupervisorFrame(id, manifest.wasiVersion, wasm, allowed, vfs.get(id));
    frames.add(frame);
    const active = frame;
    signal.addEventListener(
      "abort",
      () => {
        active.terminate("room_closed");
        frames.delete(active);
      },
      { once: true },
    );
    try {
      await frame.ready;
      guard();
    } catch (error) {
      frame.terminate("room_closed");
      frames.delete(frame);
      throw error;
    }
  }
  const payload: Pick<PluginBundleDto, "code" | "css"> = {
    code: js.join("\n") || "export default function Compute(){return null}",
    css: css.join("\n"),
  };
  return { payload, frame, allowed };
}
