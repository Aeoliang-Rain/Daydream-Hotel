import {
  type CatalogKeyring,
  type CatalogLaunchEvaluation,
  type CatalogTier1Item,
  type CatalogTier1Payload,
  type CatalogTrust,
  type CatalogWatermark,
  type InstanceProfile,
  type MiniAppPermissions,
  type PluginBundleDto,
  type PluginRegistryItem,
  bytesDigest,
  checkWatermark,
  evaluateLaunch,
  inspectWasm,
  isSdkVersionCompatible,
  verifyCatalog,
  verifyPackage,
} from "@daydream/contracts";
import { apiFetchBytes, nativeHost, onSessionReset } from "@daydream/sdk/host";

type Policy = () => readonly [
  ReadonlySet<string>,
  ReadonlySet<string>,
  ReadonlySet<string>,
  ReadonlySet<string>,
];
type Runtime = { trust: CatalogTrust; policy: (id: string) => Policy; versions: string[] };

export interface CatalogWasmModule {
  bytes: Uint8Array;
  sha256: string;
  wasmMaxPages: number;
}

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
export function normalizeSignatureError(error: unknown): unknown {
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
  sdkRange: string;
  sourceCommitSha?: string;
};

export const V3_CAPABILITIES = [
  "members",
  "kv.storage",
  "collections",
  "files.upload",
  "social.announce",
  "display.wakeLock",
  "device.haptics",
  "audio.playback",
  "audio.background",
  "clipboard.write",
  "clipboard.read",
  "media.microphone",
  "media.camera",
  "storage.vault",
  "notifications",
  "location",
  "net.egress",
  "compute.commands",
  "wasi.compute",
  "wasi.vfs",
] as const;
export const SUPPORTED_CAPABILITIES: ReadonlySet<string> = new Set(V3_CAPABILITIES);

const defaults = new Set<string>(
  V3_CAPABILITIES.filter(
    (capability) => capability !== "wasi.compute" && capability !== "wasi.vfs",
  ),
);
const pinned = import.meta.env.VITE_CATALOG_TRUST;
const grants = new Map<string, Set<string>>();
const instanceCaps = new Set<string>(
  JSON.parse(import.meta.env.VITE_INSTANCE_CAPABILITIES ?? "[]"),
);

function currentPlatforms(): Set<string> {
  const platforms = new Set<string>();
  if (nativeMode()) {
    platforms.add("windows");
    platforms.add("android");
    platforms.add("web");
    platforms.add("pwa");
  }
  const standalone =
    typeof matchMedia === "function" && matchMedia("(display-mode: standalone)").matches;
  platforms.add(standalone ? "pwa" : "web");
  const ua =
    typeof navigator !== "undefined" && typeof navigator.userAgent === "string"
      ? navigator.userAgent
      : "";
  if (/Android/i.test(ua)) platforms.add("android");
  if (/Windows/i.test(ua)) platforms.add("windows");
  if (standalone && /(?:iPhone|iPad|iPod)/i.test(ua)) platforms.add("ios-pwa");
  return platforms;
}

function currentFormFactor(): "mobile" | "tablet" | "desktop" {
  const width = typeof innerWidth === "number" ? innerWidth : 1024;
  if (width < 768) return "mobile";
  if (width < 900) return "tablet";
  return "desktop";
}

const device = () => {
  const caps = new Set<string>(defaults);
  if (typeof WebAssembly === "object" && globalThis.isSecureContext) {
    caps.add("wasi.compute");
    caps.add("wasi.vfs");
  }
  return caps;
};

const platformPolicy = (id: string) => () =>
  [
    new Set(V3_CAPABILITIES),
    new Set([...V3_CAPABILITIES, ...instanceCaps]),
    device(),
    grants.get(id) ?? defaults,
  ] as const;

let runtime: Runtime | undefined = pinned
  ? { trust: JSON.parse(pinned), policy: platformPolicy, versions: ["preview1", "0.2"] }
  : undefined;

export function grantCapabilities(id: string, caps: string[]) {
  grants.set(id, new Set([...defaults, ...caps]));
}

export function currentGrants(id: string) {
  return grants.get(id) ?? defaults;
}

const vfs = new Map<string, Map<string, Uint8Array>>();

export function configureCatalog(next?: Runtime) {
  grants.clear();
  vfs.clear();
  runtime = next;
}
export const nativeMode = () => typeof nativeHost === "function" && !!nativeHost();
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
}
type LaunchDecision =
  | CatalogLaunchEvaluation
  | { runnable: false; reasonCode: "UNSUPPORTED_SDK_VERSION" };

function platformMatched(item: CatalogTier1Item) {
  const platforms = currentPlatforms();
  return item.platforms.some((platform) => platforms.has(platform));
}
function decisions(env: Runtime, item: CatalogTier1Item) {
  const sdkRange = typeof item.sdkRange === "string" ? item.sdkRange : ">=3.0.0 <4.0.0";
  const declared = new Set([...item.capabilities.required, ...item.capabilities.optional]);
  const policy = env.policy(item.localAppUuid);
  const allowed = () => {
    const sets = policy();
    return [
      new Set([...sets[0]].filter((capability) => declared.has(capability))),
      sets[1],
      sets[2],
      sets[3],
    ] as const;
  };
  const formFactor = currentFormFactor();
  const sets = allowed();
  const launchSets = [sets[0], sets[1], sets[2]] as const;
  const supportsCapability = (capability: string) => launchSets.every((set) => set.has(capability));
  const deviceSupport = {
    platformMatched: platformMatched(item),
    formFactorMatched: item.formFactors.includes(formFactor),
    supportedCapabilities: [...declared].filter((capability) => supportsCapability(capability)),
    verifiedWasiVersions: env.versions,
  };
  const sdkCompatible = isSdkVersionCompatible("3.1.0", sdkRange);
  const launch: LaunchDecision = sdkCompatible
    ? evaluateLaunch(item, deviceSupport)
    : { runnable: false, reasonCode: "UNSUPPORTED_SDK_VERSION" };
  return { launch, allowed };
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
      if (size + value.length > max) throw Error("CATALOG_UNAVAILABLE");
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
    await reader.cancel().catch(() => {});
  }
  return out.subarray(0, size);
}

const key = (env: Runtime) => `daydream.catalog.v2.${env.trust.instanceId}`;

async function withCatalogLock<T>(
  env: Runtime,
  signal: AbortSignal,
  task: () => Promise<T>,
): Promise<T> {
  const locks = typeof navigator !== "undefined" ? navigator.locks : undefined;
  if (locks && typeof locks.request === "function") {
    return locks.request(key(env), { signal }, task);
  }
  signal.throwIfAborted();
  return task();
}

function last(env: Runtime): CatalogWatermark | undefined {
  const raw = localStorage.getItem(key(env));
  return raw ? (JSON.parse(raw) as CatalogWatermark) : undefined;
}

// Discovery and activation share a per-instance Web Lock. A verified signer
// and its revocations survive a failed download without committing a sequence.
async function authenticate(env: Runtime, raw: Uint8Array) {
  const name = `${key(env)}.trust`;
  const saved = localStorage.getItem(name);
  const active = last(env);
  const prior: CatalogKeyring | undefined =
    saved === null ? active : (JSON.parse(saved) as CatalogKeyring);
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
  const verified = await withCatalogLock(env, signal, async () => {
    if (!raw.length && !last(env)) return;
    return authenticate(env, raw);
  });
  if (!verified) return { plugins: [] as Entry[] };
  const { catalog, watermark } = verified;
  const envelope = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  const plugins: Entry[] = catalog.items.map((item) => {
    const { launch } = decisions(env, item);
    const sdkRange = typeof item.sdkRange === "string" ? item.sdkRange : ">=3.0.0 <4.0.0";
    const entry: Entry = {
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
            UNSUPPORTED_SDK_VERSION: "当前宿主 SDK 版本不兼容",
          }[launch.reasonCode],
      slug: item.slug,
      name: item.name,
      description: item.summary,
      version: item.version,
      author: item.sourceId,
      roomCode: item.localAppUuid.slice(0, 8).toUpperCase(),
      category: item.category,
      accentPreset: item.accentPreset,
      displayMode: item.displayMode,
      sdk: sdkRange,
      permissions: {},
      wasiVersion: item.wasiVersion,
      icon: "Box",
      iconPaths: item.iconPaths,
      manifestSha256: item.packageManifestDigest,
      bundleSha256: item.packageManifestDigest,
      releaseDir: item.localAppUuid,
      entrySha256: "",
      entryBytes: 0,
      cssSha256: "",
      cssBytes: 0,
      sdkRange,
      sourceCommitSha: undefined,
    };
    return entry;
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
  return withCatalogLock(env, signal, async () => {
    const raw = new TextEncoder().encode(entry.envelope);
    const verified = await authenticate(env, raw);
    checkWatermark(verified.watermark, entry.mark);
    const item = verified.catalog.items.find(
      (candidate) => candidate.localAppUuid === entry.summaryItem.localAppUuid,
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
    entry.permissions = prepared.permissions;
    if (prepared.sourceCommitSha !== undefined) entry.sourceCommitSha = prepared.sourceCommitSha;
    await initialize?.(prepared);
    const { watermark } = await authenticate(env, raw);
    signal.throwIfAborted();
    if (runtime !== env || !decisions(env, item).launch.runnable) throw Error("CONNECTION_CHANGED");
    localStorage.setItem(key(env), JSON.stringify(watermark));
    return prepared;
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
  const wasmModules = new Map<string, CatalogWasmModule>();
  let wasmTotal = 0;
  for (const asset of manifest.assets) {
    guard();
    if (asset.kind === "wasm") {
      if (!launch.wasiEnabled) continue;
      const wasmMaxPages = asset.wasmMaxPages;
      if (
        manifest.wasiVersion === "none" ||
        wasmModules.has(asset.path) ||
        wasmModules.size >= 8 ||
        asset.size > 4194304 ||
        asset.size <= 0 ||
        typeof wasmMaxPages !== "number" ||
        !Number.isInteger(wasmMaxPages) ||
        wasmMaxPages < 0 ||
        wasmMaxPages > 1024
      ) {
        throw Error("INVALID_WASM_MODULE");
      }
      wasmTotal += asset.size;
      if (wasmTotal > 4194304) throw Error("INVALID_WASM_MODULE");
      const wasmBytes = await bytes(`${path}/assets/${asset.sha256}`, asset.size, signal);
      if (wasmBytes.length !== asset.size || (await bytesDigest(wasmBytes)) !== asset.sha256) {
        throw Error("ASSET_INTEGRITY");
      }
      if (inspectWasm(wasmBytes, manifest.wasiVersion) !== wasmMaxPages) {
        throw Error("INVALID_WASM_MODULE");
      }
      if (
        typeof WebAssembly !== "undefined" &&
        typeof WebAssembly.validate === "function" &&
        !WebAssembly.validate(new Uint8Array(wasmBytes))
      ) {
        throw Error("INVALID_WASM_MODULE");
      }
      wasmModules.set(asset.path, {
        bytes: wasmBytes,
        sha256: asset.sha256,
        wasmMaxPages,
      });
      continue;
    }
    const assetBytes = await bytes(`${path}/assets/${asset.sha256}`, asset.size, signal);
    if (assetBytes.length !== asset.size || (await bytesDigest(assetBytes)) !== asset.sha256) {
      throw Error("ASSET_INTEGRITY");
    }
    if (asset.kind === "js") js.push(decode.decode(assetBytes));
    if (asset.kind === "css") css.push(decode.decode(assetBytes));
  }
  guard();
  const permissions: MiniAppPermissions = manifest.permissions;
  entry.permissions = permissions;
  if (manifest.sourceCommitSha !== undefined) entry.sourceCommitSha = manifest.sourceCommitSha;
  const payload: Pick<PluginBundleDto, "code" | "css"> = {
    code: js.join("\n") || "export default function Compute(){return null}",
    css: css.join("\n"),
  };
  return {
    payload,
    frame: undefined,
    wasmModules,
    wasiVersion: manifest.wasiVersion,
    permissions,
    ...(manifest.requirements ? { requirements: manifest.requirements } : {}),
    sourceCommitSha: manifest.sourceCommitSha,
    allowed,
    sdkRange: typeof item.sdkRange === "string" ? item.sdkRange : ">=3.0.0 <4.0.0",
    displayMode: item.displayMode,
    accentPreset: item.accentPreset,
    category: item.category,
  };
}
