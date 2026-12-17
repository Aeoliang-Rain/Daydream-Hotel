import { MiniAppManifestFields } from "./miniapp.js";
import {
  MiniAppPluginManifestSchema,
  PluginBundleDtoSchema,
  type PluginRegistryDto,
  PluginRegistryDtoSchema,
  type PluginRegistryItem,
  PluginWasmAssetMetaSchema,
} from "./miniapp.js";

export const utf8 = (s: string) => new TextEncoder().encode(s);
export async function sha256(s: string) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(s)));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
export const computePluginBundleSha256 = (
  manifest: string,
  js: string,
  css: string,
  wasmAssets: readonly (string | { path: string; sha256: string })[] = [],
) =>
  sha256(
    [
      "daydream-plugin-v1",
      manifest,
      js,
      css,
      ...wasmAssets
        .map((asset) => (typeof asset === "string" ? asset : `${asset.path}:${asset.sha256}`))
        .sort(),
    ].join("\n"),
  );
export function registryDigest({
  apiVersion,
  generatedAt,
  plugins,
}: Omit<PluginRegistryDto, "registryContentSha256">) {
  return sha256(JSON.stringify({ apiVersion, generatedAt, plugins }));
}
export function manifestOf(item: PluginRegistryItem) {
  return MiniAppPluginManifestSchema.parse(MiniAppManifestFields.strip().parse(item));
}
export function bundleMeta({
  slug,
  version,
  bundleSha256,
  manifestSha256,
  entrySha256,
  cssSha256,
  entryBytes,
  cssBytes,
}: PluginRegistryItem) {
  return {
    apiVersion: 1 as const,
    slug,
    version,
    bundleSha256,
    manifestSha256,
    entrySha256,
    entryBytes,
    cssSha256,
    cssBytes,
  };
}
export interface PluginWasmAssetInput {
  path: string;
  bytes?: Uint8Array | ArrayBuffer;
  base64?: string;
}

function wasmAssetBytes(input: PluginWasmAssetInput): Uint8Array {
  if (input.bytes instanceof Uint8Array) return input.bytes;
  if (input.bytes instanceof ArrayBuffer) return new Uint8Array(input.bytes);
  if (typeof input.base64 === "string") {
    const binary = atob(input.base64);
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    if (btoa(binary) !== input.base64) throw Error("插件 WASM 资源编码无效");
    return bytes;
  }
  throw Error("插件 WASM 资源无效");
}

function assertWasmAssetLimit(assets: readonly { path: string; bytes: number }[]) {
  if (assets.length > 8) throw Error("插件 WASM 资源超限");
  let total = 0;
  const paths = new Set<string>();
  for (const asset of assets) {
    if (paths.has(asset.path)) throw Error("插件 WASM 路径重复");
    paths.add(asset.path);
    total += asset.bytes;
  }
  if (total > 4194304) throw Error("插件 WASM 资源超限");
}

export async function describePlugin(
  manifest: string,
  code: string,
  css: string,
  wasmAssets?: readonly PluginWasmAssetInput[],
): Promise<PluginRegistryItem> {
  if (
    utf8(manifest).length > 16384 ||
    !code ||
    utf8(code).length > 524288 ||
    utf8(css).length > 262144
  )
    throw Error("插件超限");
  const def = MiniAppPluginManifestSchema.parse(JSON.parse(manifest));
  const [manifestSha256, entrySha256, cssSha256] = (await Promise.all(
    [manifest, code, css].map(sha256),
  )) as [string, string, string];
  const meta: Array<{ path: string; sha256: string; bytes: number; wasmMaxPages: number }> = [];
  if (wasmAssets) {
    assertWasmAssetLimit(
      wasmAssets.map((asset) => ({ path: asset.path, bytes: wasmAssetBytes(asset).length })),
    );
    for (const input of wasmAssets) {
      const bytes = wasmAssetBytes(input);
      const wasmMaxPages = inspectWasm(
        bytes,
        def.wasiVersion === "none" ? undefined : def.wasiVersion,
      );
      meta.push(
        PluginWasmAssetMetaSchema.parse({
          path: input.path,
          sha256: await bytesDigest(bytes),
          bytes: bytes.length,
          wasmMaxPages,
        }),
      );
    }
  }
  const bundleSha256 = await computePluginBundleSha256(
    manifestSha256,
    entrySha256,
    cssSha256,
    meta,
  );
  return {
    ...def,
    ...(meta.length ? { wasmAssets: meta } : {}),
    bundleSha256,
    manifestSha256,
    entrySha256,
    entryBytes: utf8(code).length,
    cssSha256,
    cssBytes: utf8(css).length,
    releaseDir: `${def.slug}--${bundleSha256.slice(0, 24)}`,
  };
}
export async function verifyRegistry(data: unknown) {
  const r = PluginRegistryDtoSchema.parse(data);
  if (
    utf8(JSON.stringify(r)).length > 262144 ||
    (await registryDigest(r)) !== r.registryContentSha256
  )
    throw Error("清单校验失败");
  const rooms = new Set<string>();
  const slugs = new Set<string>();
  for (const p of r.plugins) {
    if (
      rooms.has(p.roomCode) ||
      slugs.has(p.slug) ||
      p.releaseDir !== `${p.slug}--${p.bundleSha256.slice(0, 24)}` ||
      p.bundleSha256 !==
        (await computePluginBundleSha256(
          p.manifestSha256,
          p.entrySha256,
          p.cssSha256,
          p.wasmAssets ?? [],
        ))
    )
      throw Error("清单冲突");
    rooms.add(p.roomCode);
    slugs.add(p.slug);
  }
  return r;
}
export async function verifyBundle(item: PluginRegistryItem, data: unknown) {
  const b = PluginBundleDtoSchema.parse(data);
  const meta = bundleMeta(item);
  if (
    Object.keys(meta).some((k) => b[k as keyof typeof meta] !== meta[k as keyof typeof meta]) ||
    utf8(b.code).length !== item.entryBytes ||
    utf8(b.css).length !== item.cssBytes ||
    (await sha256(b.code)) !== item.entrySha256 ||
    (await sha256(b.css)) !== item.cssSha256
  )
    throw Error("插件完整性校验失败");
  const left = [...(item.wasmAssets ?? [])].sort((a, x) =>
    a.path < x.path ? -1 : a.path > x.path ? 1 : 0,
  );
  const right = [...(b.wasmAssets ?? [])].sort((a, x) =>
    a.path < x.path ? -1 : a.path > x.path ? 1 : 0,
  );
  if (left.length !== right.length) throw Error("插件完整性校验失败");
  assertWasmAssetLimit(left);
  for (let i = 0; i < left.length; i++) {
    const expected = left[i]!;
    const actual = right[i]!;
    if (
      expected.path !== actual.path ||
      expected.sha256 !== actual.sha256 ||
      expected.bytes !== actual.bytes ||
      expected.wasmMaxPages !== actual.wasmMaxPages
    )
      throw Error("插件完整性校验失败");
    const bytes = decodeBase64(actual.base64, actual.bytes);
    if ((await bytesDigest(bytes)) !== actual.sha256) throw Error("插件完整性校验失败");
    if (
      inspectWasm(bytes, item.wasiVersion === "none" ? undefined : item.wasiVersion) !==
      actual.wasmMaxPages
    )
      throw Error("插件完整性校验失败");
  }
  return b;
}

import type {
  CatalogLaunchEvaluation,
  CatalogTier1Item,
  CatalogTier1Payload,
  KeyRotationEndorsementPayload,
  PackageTier2Payload,
  SignedWireEnvelope,
} from "./catalog.js";
import type { CatalogRootKeyPin } from "./instance.js";
import { CatalogTier1Schema, KeyRotationSchema, PackageTier2Schema } from "./miniapp.js";
export const signatureDomains = {
  tier1: "daydream-catalog-v2\0",
  tier2: "daydream-pkg-manifest-v2\0",
  rotation: "daydream-key-endorsement-v1\0",
} as const;
function check(condition: unknown, code = "INVALID_CATALOG"): asserts condition {
  if (!condition) throw Error(code);
}
export function canonicalJcs(value: unknown): string {
  if (typeof value === "string") check(!/[\ud800-\udfff]/u.test(value));
  if (typeof value === "number") check(Number.isFinite(value) && !Object.is(value, -0));
  if (value === null || ["boolean", "string", "number"].includes(typeof value))
    return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJcs).join(",")}]`;
  check(
    typeof value === "object" &&
      (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null),
  );
  return `{${Object.keys(value)
    .sort()
    .map((k) => `${canonicalJcs(k)}:${canonicalJcs((value as Record<string, unknown>)[k])}`)
    .join(",")}}`;
}
// Preserve integer tokens before decoding external APIs. Check member names
// after escape decoding so duplicate keys cannot disappear during parsing.
export function parseWireJson(raw: string, integersAsText = false): unknown {
  const members: Set<string>[] = [];
  const text = raw.replace(
    /"(?:[^"\\]|\\.)*"|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|[{}\[\]]/g,
    (token: string, at: number) => {
      if (token === "{" || token === "[") {
        check(members.length < 32);
        members.push(new Set());
      } else if (token === "}" || token === "]") members.pop();
      else if (token.startsWith('"')) {
        if (/^\s*:/.test(raw.slice(at + token.length))) {
          const key = JSON.parse(token);
          const set = members.at(-1);
          check(set && !set.has(key) && key !== "__proto__");
          set.add(key);
        }
      } else if (integersAsText) {
        check(/^-?(?:0|[1-9][0-9]*)$/.test(token));
        return `"${token}"`;
      } else
        check(
          /^-?(?:0|[1-9][0-9]*)$/.test(token) &&
            token !== "-0" &&
            Number.isSafeInteger(Number(token)),
        );
      return token;
    },
  );
  return JSON.parse(text);
}
export async function bytesDigest(bytes: Uint8Array) {
  const hash = await crypto.subtle.digest("SHA-256", new Uint8Array(bytes));
  return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0")).join("");
}
function decodeBase64(s: string, n: number) {
  check(typeof s === "string");
  const bin = atob(s);
  check(bin.length === n && btoa(bin) === s);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
export function parseEnvelope<T>(bytes: Uint8Array, limit: number) {
  check(bytes.length > 0 && bytes.length <= limit, "ENVELOPE_SIZE");
  const obj = parseWireJson(
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes),
  ) as SignedWireEnvelope<T>;
  check(obj?.payload && Object.keys(obj).length === 2 && typeof obj.signatureBase64 === "string");
  return obj;
}
export async function verifySignature(
  kind: keyof typeof signatureDomains,
  wire: SignedWireEnvelope<unknown>,
  pin: CatalogRootKeyPin,
) {
  const pub = decodeBase64(pin.publicKeyBase64, 32);
  check((await bytesDigest(pub)) === pin.sha256Fingerprint, "KEY_PIN_MISMATCH");
  const key = await crypto.subtle.importKey("raw", pub, "Ed25519", false, ["verify"]);
  check(
    await crypto.subtle.verify(
      "Ed25519",
      key,
      decodeBase64(wire.signatureBase64, 64),
      utf8(signatureDomains[kind] + canonicalJcs(wire.payload)),
    ),
    "INVALID_SIGNATURE",
  );
}
export interface CatalogTrust {
  instanceId: string;
  roots: CatalogRootKeyPin[];
  endorsements: SignedWireEnvelope<KeyRotationEndorsementPayload>[];
}
export interface CatalogKeyring {
  anchor: CatalogRootKeyPin;
  // Earlier signers may verify packages, never authorize a new catalog or rotation.
  verificationKeys?: CatalogRootKeyPin[];
  revokedKids: string[];
}
export interface CatalogWatermark extends CatalogKeyring {
  highestCatalogSequence: number;
  tier1RawEnvelopeSha256: string;
  payloadSha256: string;
}
async function resolveKey(
  trust: CatalogTrust,
  kid: string,
  revoked: string[],
  now: number,
  previous?: CatalogKeyring,
) {
  check(!revoked.includes(kid) && trust.endorsements.length <= 16, "UNTRUSTED_KEY");
  const supplied = new Map<string, CatalogRootKeyPin>();
  for (const pin of trust.roots) {
    check(
      !supplied.has(pin.kid) &&
        (await bytesDigest(decodeBase64(pin.publicKeyBase64, 32))) === pin.sha256Fingerprint,
      "KEY_PIN_MISMATCH",
    );
    supplied.set(pin.kid, pin);
  }
  const anchor = previous?.anchor;
  const history = new Map<string, CatalogRootKeyPin>();
  if (previous) {
    check(anchor && !previous.revokedKids.includes(anchor.kid), "ANCHOR_RESET_REQUIRED");
    check(
      previous.revokedKids.every((k) => revoked.includes(k)),
      "KEY_REVOCATION_ROLLBACK",
    );
    for (const pin of [...(previous.verificationKeys ?? []), anchor]) {
      if (revoked.includes(pin.kid)) continue;
      check(
        !previous.revokedKids.includes(pin.kid) &&
          (await bytesDigest(decodeBase64(pin.publicKeyBase64, 32))) === pin.sha256Fingerprint &&
          (!supplied.has(pin.kid) ||
            supplied.get(pin.kid)?.publicKeyBase64 === pin.publicKeyBase64) &&
          (!history.has(pin.kid) || history.get(pin.kid)?.publicKeyBase64 === pin.publicKeyBase64),
        "KEY_PIN_MISMATCH",
      );
      history.set(pin.kid, pin);
    }
  }
  const keys = anchor ? new Map([[anchor.kid, anchor]]) : new Map(supplied);
  const parent = new Map<string, CatalogRootKeyPin>();
  // Only a chain descending from a previously accepted key may extend trust.
  for (const wire of trust.endorsements) {
    const p = KeyRotationSchema.parse(wire.payload);
    const old = keys.get(p.oldKid);
    if (!old) continue;
    check(
      Object.keys(wire).length === 2 &&
        p.instanceId === trust.instanceId &&
        p.oldPubKeySha256 === old.sha256Fingerprint &&
        p.oldKid !== p.newKid &&
        !revoked.includes(p.oldKid) &&
        !revoked.includes(p.newKid) &&
        Date.parse(p.issuedAt) <= now &&
        Date.parse(p.notBefore) <= now &&
        now < Date.parse(p.expiresAt),
      "INVALID_ENDORSEMENT",
    );
    await verifySignature("rotation", wire, old);
    const sha256Fingerprint = await bytesDigest(decodeBase64(p.newPubKeyBytes, 32));
    check(
      sha256Fingerprint !== old.sha256Fingerprint &&
        (!supplied.has(p.newKid) || supplied.get(p.newKid)?.publicKeyBase64 === p.newPubKeyBytes) &&
        !history.has(p.newKid) &&
        (!keys.has(p.newKid) || keys.get(p.newKid)?.publicKeyBase64 === p.newPubKeyBytes),
      "KEY_PIN_MISMATCH",
    );
    if (!keys.has(p.newKid) || !anchor) parent.set(p.newKid, old);
    keys.set(p.newKid, { kid: p.newKid, publicKeyBase64: p.newPubKeyBytes, sha256Fingerprint });
  }
  const pin = keys.get(kid);
  check(pin, "UNTRUSTED_KEY");
  // Persist only the verified path to this signer, not unrelated configured roots.
  const visited = new Set<string>();
  for (
    let current: CatalogRootKeyPin | undefined = pin;
    current;
    current = parent.get(current.kid)
  ) {
    check(!revoked.includes(current.kid), "UNTRUSTED_KEY");
    history.set(current.kid, current);
    if (current.kid === anchor?.kid) break;
    check(!visited.has(current.kid), "INVALID_ENDORSEMENT");
    visited.add(current.kid);
  }
  return { pin, keys: [...history.values()] };
}
export function checkWatermark(next: CatalogWatermark, last?: CatalogWatermark) {
  if (!last) return;
  check(next.highestCatalogSequence >= last.highestCatalogSequence, "CATALOG_ROLLBACK");
  if (next.highestCatalogSequence === last.highestCatalogSequence)
    check(
      next.tier1RawEnvelopeSha256 === last.tier1RawEnvelopeSha256 &&
        next.payloadSha256 === last.payloadSha256,
      "CATALOG_EQUIVOCATION",
    );
  check(
    last.revokedKids.every((k) => next.revokedKids.includes(k)),
    "KEY_REVOCATION_ROLLBACK",
  );
}
export async function verifyCatalog(
  raw: Uint8Array,
  trust: CatalogTrust,
  last?: CatalogWatermark,
  now = Date.now(),
  keyring: CatalogKeyring | undefined = last,
) {
  check(raw.length <= 262144, "ENVELOPE_SIZE");
  const tier1RawEnvelopeSha256 = await bytesDigest(raw);
  const wire = parseEnvelope<CatalogTier1Payload>(raw, 262144);
  const p = CatalogTier1Schema.parse(wire.payload);
  check(
    p.instanceId === trust.instanceId &&
      Date.parse(p.issuedAt) <= now &&
      now < Date.parse(p.expiresAt),
    "CATALOG_TIME_OR_INSTANCE",
  );
  check(!last || last.anchor, "ANCHOR_RESET_REQUIRED");
  const { pin, keys } = await resolveKey(trust, p.kid, p.revokedKids, now, keyring);
  const watermark = {
    anchor: pin,
    verificationKeys: keys,
    highestCatalogSequence: p.catalogSequence,
    tier1RawEnvelopeSha256,
    payloadSha256: await sha256(canonicalJcs(p)),
    revokedKids: p.revokedKids,
  };
  checkWatermark(watermark, last);
  await verifySignature("tier1", wire, pin);
  return {
    catalog: p as CatalogTier1Payload,
    watermark,
    packageTrust: { instanceId: p.instanceId, roots: keys, endorsements: [] },
  };
}
export async function verifyPackage(
  raw: Uint8Array,
  trust: CatalogTrust,
  catalog: CatalogTier1Payload,
  item: CatalogTier1Item,
  now = Date.now(),
) {
  check(
    raw.length <= 65536 &&
      raw.length === item.packageManifestSize &&
      (await bytesDigest(raw)) === item.packageManifestDigest,
    "PACKAGE_WIRE_DIGEST",
  );
  check(
    catalog.instanceId === trust.instanceId &&
      Date.parse(catalog.expiresAt) > now &&
      catalog.items.some((i) => canonicalJcs(i) === canonicalJcs(item)),
  );
  const wire = parseEnvelope<PackageTier2Payload>(raw, 65536);
  const p = PackageTier2Schema.parse(wire.payload);
  await verifySignature(
    "tier2",
    wire,
    (await resolveKey(trust, p.kid, catalog.revokedKids, now)).pin,
  );
  check(p.instanceId === catalog.instanceId);
  for (const k of [
    "sourceId",
    "localAppUuid",
    "version",
    "platforms",
    "formFactors",
    "capabilities",
    "wasiVersion",
    "sdkRange",
  ] as const)
    check(canonicalJcs(p[k]) === canonicalJcs(item[k]), "PACKAGE_METADATA_MISMATCH");
  return p;
}
export function evaluateLaunch(
  item: Pick<CatalogTier1Item, "capabilities" | "wasiVersion">,
  device: {
    platformMatched: boolean;
    formFactorMatched: boolean;
    supportedCapabilities: string[];
    verifiedWasiVersions: string[];
  },
): CatalogLaunchEvaluation {
  if (!device.platformMatched) return { runnable: false, reasonCode: "UNSUPPORTED_PLATFORM" };
  if (!device.formFactorMatched) return { runnable: false, reasonCode: "UNSUPPORTED_FORM_FACTOR" };
  const wasi = "wasi.compute";
  const available = (cap: string) =>
    device.supportedCapabilities.includes(cap) &&
    (cap !== wasi || device.verifiedWasiVersions.includes(item.wasiVersion));
  if (item.capabilities.required.some((c) => c !== wasi && !available(c)))
    return { runnable: false, reasonCode: "MISSING_REQUIRED_CAPABILITY" };
  if (item.capabilities.required.includes(wasi) && !available(wasi))
    return { runnable: false, reasonCode: "MISSING_REQUIRED_WASI" };
  return {
    runnable: true,
    wasiEnabled: item.wasiVersion !== "none" && available(wasi),
    degradedOptionalCapabilities: item.capabilities.optional.filter((c) => !available(c)),
  };
}

// Decode memory types before compilation. Feature flags other than the
// mandatory maximum (shared, memory64, custom pages) are outside the profile.
export function inspectWasm(bytes: Uint8Array, version?: string) {
  const preview = [
    "args_sizes_get",
    "args_get",
    "environ_sizes_get",
    "environ_get",
    "proc_exit",
    "clock_time_get",
    "clock_res_get",
    "random_get",
    "fd_close",
    "fd_read",
    "fd_write",
    "fd_prestat_get",
    "fd_prestat_dir_name",
    "path_open",
  ];
  const interfaces: Record<string, string[]> = {
    "wasi:random/random": ["get-random-u64", "get-random-bytes"],
    "wasi:clocks/monotonic-clock": ["now", "resolution"],
    "wasi:clocks/wall-clock": ["now", "resolution"],
    "wasi:cli/environment": ["get-arguments", "get-environment"],
    "wasi:cli/stdin": ["get-stdin"],
    "wasi:cli/stdout": ["get-stdout"],
    "wasi:cli/stderr": ["get-stderr"],
    "wasi:cli/exit": ["exit"],
    "wasi:filesystem/preopens": ["get-directories"],
    "wasi:filesystem/types": [
      "[method]descriptor.open-at",
      "[method]descriptor.read-via-stream",
      "[method]descriptor.write-via-stream",
      "[resource-drop]descriptor",
    ],
    "wasi:io/streams": [
      "[method]input-stream.read",
      "[method]output-stream.write",
      "[method]input-stream.blocking-read",
      "[method]output-stream.blocking-write-and-flush",
      "[method]output-stream.check-write",
      "[method]output-stream.flush",
      "[resource-drop]input-stream",
      "[resource-drop]output-stream",
    ],
    "wasi:io/error": ["[resource-drop]error"],
  };
  check(bytes.length <= 4194304 && bytes.length >= 8, "INVALID_WASM_MODULE");
  let i = 0;
  let end = bytes.length;
  let pages = 0;
  const byte = () => {
    check(i < end);
    return bytes[i++]!;
  };
  function u32() {
    let result = 0;
    for (let shift = 0; shift <= 28; shift += 7) {
      const b = byte();
      check(shift < 28 || b < 16);
      result += (b & 127) * 2 ** shift;
      if (b < 128) return result;
    }
    throw Error("INVALID_WASM_MODULE");
  }
  const name = () => {
    const n = u32();
    i += n;
    check(i <= end);
    return new TextDecoder("utf8", { fatal: true }).decode(bytes.subarray(i - n, i));
  };
  function memory() {
    check(byte() === 1, "MEMORY_LIMIT_EXCEEDED");
    const min = u32();
    const max = u32();
    pages += max;
    check(max >= min && pages <= 1024, "MEMORY_LIMIT_EXCEEDED");
  }
  for (const b of [0, 97, 115, 109, 1, 0, 0, 0]) check(byte() === b);
  while (i < bytes.length) {
    end = bytes.length;
    const id = byte();
    const length = u32();
    end = i + length;
    check(end <= bytes.length);
    if (id === 2) {
      for (let n = u32(); n > 0; n--) {
        const module = name();
        const field = name();
        const kind = byte();
        if (version) {
          const base = module.replace(/@0\.2\.\d+$/, "");
          const allowed =
            version === "preview1"
              ? module === "wasi_snapshot_preview1" && preview.includes(field)
              : version === "0.2" &&
                Object.hasOwn(interfaces, base) &&
                interfaces[base]!.includes(field);
          check(kind === 0 && allowed, "UNSUPPORTED_WASI_IMPORT");
        }
        switch (kind) {
          case 0:
            u32();
            break;
          case 1: {
            byte();
            const flag = byte();
            check(flag <= 1);
            u32();
            if (flag) u32();
            break;
          }
          case 2:
            memory();
            break;
          case 3:
            byte();
            byte();
            break;
          case 4:
            byte();
            u32();
            break;
          default:
            throw Error("INVALID_WASM_MODULE");
        }
      }
    } else if (id === 5) {
      for (let n = u32(); n > 0; n--) memory();
    } else i = end;
    check(i === end);
  }
  return pages;
}
