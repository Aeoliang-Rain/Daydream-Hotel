import { isUtf8 } from "node:buffer";
import { createHash, createPublicKey, verify } from "node:crypto";
import { lstat, readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import {
  MiniAppPluginManifestSchema,
  PluginAppSlugSchema,
  PluginBundleDtoSchema,
  type PluginRegistryDto,
  PluginRegistryDtoSchema,
  apiSuccessSchema,
  bundleMeta,
  manifestOf,
  registryDigest,
  verifyRegistry,
} from "@daydream/contracts";
import { createRoute, z } from "@hono/zod-openapi";
import type { AppConfig } from "../config.js";
import { AppException, ok } from "../lib/http.js";
import { createOpenApiRouter, openApiErrorResponses } from "../lib/openapi.js";
import { requireAuthUser } from "../middlewares/auth-guard.js";
import { UploadAdmissionGate } from "./files/index.js";

const invalid = () => new AppException("INTERNAL_ERROR", "插件发布内容不完整");
async function info(path: string, dir = false, optional = false) {
  const st = await lstat(path).catch((e: NodeJS.ErrnoException) => {
    if (e.code !== "ENOENT" || !optional) throw invalid();
  });
  if (st && (st.isSymbolicLink() || !(dir ? st.isDirectory() : st.isFile()))) throw invalid();
  return st;
}
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");
async function bytes(path: string, limit: number, hash?: string) {
  const st = await info(path);
  if (!st || st.size > limit) throw invalid();
  const raw = await readFile(path);
  if (raw.length > limit || !isUtf8(raw) || (hash && sha(raw) !== hash)) throw invalid();
  return raw;
}
// Encode directly into an external buffer. Escaped payloads must never create
// a second, expanded JavaScript string on the process heap.
function quoted(src: Buffer) {
  let n = 0;
  for (let i = 0; i < src.length; i++) {
    const b = src[i]!;
    n += b < 32 ? 6 : b === 34 || b === 92 ? 2 : 1;
  }
  const buf = Buffer.allocUnsafe(n);
  let at = 0;
  const hex = "0123456789abcdef";
  for (let i = 0; i < src.length; i++) {
    const b = src[i]!;
    if (b < 32) {
      buf.write("\\u00", at);
      at += 4;
      buf[at++] = hex.charCodeAt(b >> 4);
      buf[at++] = hex.charCodeAt(b & 15);
    } else {
      if (b === 34 || b === 92) buf[at++] = 92;
      buf[at++] = b;
    }
  }
  return buf;
}
async function registryKey(path: string, pub: string | undefined, optional: boolean) {
  const st = await info(path, false, optional);
  if (!st) return null;
  const sig = pub ? await info(`${path}.sig`) : undefined;
  const stamp = (file: typeof st) => file && [file.ino, file.mtimeMs, file.size, file.ctimeMs];
  return JSON.stringify([path, stamp(st), pub && sha(Buffer.from(pub)), sig && stamp(sig)]);
}
async function loadRegistry(path: string, pub: string | undefined) {
  const raw = await bytes(path, 262144);
  if (pub) {
    const pk = createPublicKey(
      pub.includes("BEGIN")
        ? pub.replaceAll("\\n", "\n")
        : { key: Buffer.from(pub, "base64"), format: "der", type: "spki" },
    );
    const sig = await bytes(`${path}.sig`, 8192);
    if (
      pk.asymmetricKeyType !== "ed25519" ||
      !sig
        .toString()
        .trim()
        .split(/\s+/)
        .some(
          (s) => /^[A-Za-z0-9+/]{86}==$/.test(s) && verify(null, raw, pk, Buffer.from(s, "base64")),
        )
    )
      throw invalid();
  }
  return verifyRegistry(JSON.parse(raw.toString()));
}
export class PluginReadGate extends UploadAdmissionGate {}
export class PluginStore {
  private cache?: { key: string; registry: Promise<PluginRegistryDto> };
  private gate = new PluginReadGate(2, 8);
  constructor(
    private readonly config: Pick<
      AppConfig,
      "pluginDir" | "builtinPluginDir" | "pluginSigningPublicKey"
    >,
  ) {}
  async current() {
    const { pluginDir, builtinPluginDir, pluginSigningPublicKey: pub } = this.config;
    for (const root of [pluginDir, builtinPluginDir]) {
      if (!(await info(root, true, true))) continue;
      const path = join(root, "registry.json");
      const key = await registryKey(path, pub, true);
      if (!key) {
        if (root === builtinPluginDir && (await readdir(root)).length > 0) throw invalid();
        continue;
      }
      // Publish the promise before reading either file so concurrent requests share validation.
      if (this.cache?.key !== key) {
        const registry = loadRegistry(path, pub).then(async (verified) => {
          if (
            pub !== this.config.pluginSigningPublicKey ||
            (await registryKey(path, pub, false)) !== key
          )
            throw invalid();
          return verified;
        });
        this.cache = { key, registry };
      }
      const entry = this.cache;
      try {
        const registry = await entry.registry;
        if (pub !== this.config.pluginSigningPublicKey) throw invalid();
        return { root, registry };
      } catch (error) {
        if (entry === this.cache) this.cache = undefined;
        throw error;
      }
    }
    const empty = { apiVersion: 1 as const, generatedAt: new Date(0).toISOString(), plugins: [] };
    return { root: "", registry: { ...empty, registryContentSha256: await registryDigest(empty) } };
  }
  bundle(slug: string, signal: AbortSignal, sample?: () => void) {
    return this.gate.run(signal, async () => {
      const { root, registry } = await this.current();
      const item = registry.plugins.find((p) => p.slug === slug);
      if (!item) throw new AppException("RESOURCE_NOT_FOUND", "房间已下架");
      const dir = join(root, "releases", item.releaseDir);
      await info(join(root, "releases"), true);
      await info(dir, true);
      const raw = await bytes(join(dir, "manifest.json"), 16384, item.manifestSha256);
      if (
        JSON.stringify(MiniAppPluginManifestSchema.parse(JSON.parse(raw.toString()))) !==
        JSON.stringify(manifestOf(item))
      )
        throw invalid();
      sample?.();
      signal.throwIfAborted();
      const [js, css] = await Promise.all([
        bytes(join(dir, "entry.js"), 524288, item.entrySha256),
        bytes(join(dir, "style.css"), 262144, item.cssSha256),
      ]);
      if (js.length !== item.entryBytes || css.length !== item.cssBytes) throw invalid();
      signal.throwIfAborted();
      sample?.();
      const body = Buffer.concat([
        Buffer.from(`{"ok":true,"data":${JSON.stringify(bundleMeta(item)).slice(0, -1)},"code":"`),
        quoted(js),
        Buffer.from('","css":"'),
        quoted(css),
        Buffer.from('"}}'),
      ]);
      sample?.();
      const response = new Response(body, {
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "private, no-store",
        },
      });
      sample?.();
      return response;
    });
  }
}
export function createPluginsModule(config: AppConfig) {
  const router = createOpenApiRouter();
  const store = new PluginStore(config);
  router.openapi(
    createRoute({
      method: "get",
      path: "/plugins/registry",
      responses: {
        200: {
          description: "可用房间",
          content: { "application/json": { schema: apiSuccessSchema(PluginRegistryDtoSchema) } },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      requireAuthUser(c);
      return ok(c, (await store.current()).registry);
    },
  );
  router.openapi(
    createRoute({
      method: "get",
      path: "/plugins/{slug}/bundle",
      request: { params: z.object({ slug: PluginAppSlugSchema }) },
      responses: {
        200: {
          description: "校验后的前端包",
          content: { "application/json": { schema: apiSuccessSchema(PluginBundleDtoSchema) } },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      requireAuthUser(c);
      return (await store.bundle(c.req.valid("param").slug, c.req.raw.signal)) as Response &
        import("hono").TypedResponse<
          { ok: true; data: import("@daydream/contracts").PluginBundleDto },
          200,
          "json"
        >;
    },
  );
  return router;
}
