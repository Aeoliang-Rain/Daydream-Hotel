import {
  MiniAppPluginManifestSchema,
  PluginBundleDtoSchema,
  type PluginRegistryDto,
  PluginRegistryDtoSchema,
  type PluginRegistryItem,
} from "./miniapp.js";

export const utf8 = (s: string) => new TextEncoder().encode(s);
export async function sha256(s: string) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(s)));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
export const computePluginBundleSha256 = (manifest: string, js: string, css: string) =>
  sha256(["daydream-plugin-v1", manifest, js, css].join("\n"));
export function registryDigest({
  apiVersion,
  generatedAt,
  plugins,
}: Omit<PluginRegistryDto, "registryContentSha256">) {
  return sha256(JSON.stringify({ apiVersion, generatedAt, plugins }));
}
export function manifestOf(item: PluginRegistryItem) {
  return MiniAppPluginManifestSchema.strip().parse(item);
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
export async function describePlugin(
  manifest: string,
  code: string,
  css: string,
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
  const bundleSha256 = await computePluginBundleSha256(manifestSha256, entrySha256, cssSha256);
  return {
    ...def,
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
        (await computePluginBundleSha256(p.manifestSha256, p.entrySha256, p.cssSha256))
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
  return b;
}
