import { randomUUID } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { readFile, unlink } from "node:fs/promises";
import { join } from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { promisify } from "node:util";
import { gunzip, gunzipSync } from "node:zlib";
import {
  CatalogTier1ItemSchema,
  PackageTier2Schema,
  type StorageQuotaService,
  canonicalJcs,
  inspectWasm,
  parseWireJson,
} from "@daydream/contracts";
import type { AppDatabase } from "../../db/index.js";
import { AppException } from "../../lib/http.js";
import { resolveStoredPath } from "../files/paths.js";
import { type Tx, ensure } from "../forgejo/common.js";
import { hash } from "./producer.js";

const gunzipAsync = promisify(gunzip);
const MAX_UNPACKED_BYTES = 8388608;
const MAX_ASSET_CACHE_ENTRIES = 16;
const MAX_ASSET_CACHE_BYTES = 32 * 1024 * 1024;

export const uploadMax = 16777216;

export async function spool(req: Request, dir: string, id: string) {
  if (Number(req.headers.get("content-length")) > uploadMax)
    throw new AppException("PAYLOAD_TOO_LARGE", "文件过大");
  ensure(req.body && /^[0-9a-f-]{36}$/.test(id));
  const path = join(dir, id);
  let size = 0;
  const meter = new Transform({
    transform(chunk, _, cb) {
      size += chunk.length;
      if (size > uploadMax) cb(new AppException("PAYLOAD_TOO_LARGE", "文件过大"));
      else cb(null, chunk);
    },
  });
  await pipeline(
    Readable.fromWeb(req.body as import("node:stream/web").ReadableStream),
    meter,
    createWriteStream(path, { mode: 0o600, flags: "wx" }),
    { signal: req.signal },
  );
  ensure(size > 0);
  return { path, size };
}

function parseUnpackedPackage(bytes: Buffer) {
  const boundary = bytes.indexOf(10);
  ensure(boundary > 0 && boundary < 131072);
  const text = new TextDecoder("utf-8", { fatal: true });
  const meta = parseWireJson(text.decode(bytes.subarray(0, boundary))) as Record<string, unknown>;
  const manifest = PackageTier2Schema.parse(meta.manifest);
  const files = new Map<string, Buffer>();
  const map: Record<string, string> = Object.create(null);
  let start = boundary + 1;
  let total = 0;
  for (const a of manifest.assets) {
    const raw = bytes.subarray(start, start + a.size);
    start += a.size;
    total += a.size;
    const digest = hash(raw);
    ensure(raw.length === a.size && a.sha256 === digest);
    if (a.kind === "wasm")
      ensure(
        inspectWasm(raw, manifest.wasiVersion) === a.wasmMaxPages &&
          (
            globalThis as unknown as { WebAssembly: { validate(b: Uint8Array): boolean } }
          ).WebAssembly.validate(new Uint8Array(raw)),
      );
    if (a.kind === "css" || a.kind === "js") {
      const value = text.decode(raw);
      ensure(
        !/[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u.test(
          value,
        ),
      );
    }
    map[a.path] = digest;
    files.set(a.path, raw);
  }
  ensure(start === bytes.length);
  const item = CatalogTier1ItemSchema.parse(meta.item);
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
    ensure(canonicalJcs(item[k]) === canonicalJcs(manifest[k]));
  return { manifest, item, files, map, total };
}

export function unpack(compressed: Buffer) {
  ensure(compressed.length <= 4194304);
  const bytes = gunzipSync(compressed, { maxOutputLength: MAX_UNPACKED_BYTES });
  return parseUnpackedPackage(bytes);
}

export async function unpackAsync(compressed: Buffer) {
  ensure(compressed.length <= 4194304);
  const bytes = (await gunzipAsync(compressed, { maxOutputLength: MAX_UNPACKED_BYTES })) as Buffer;
  return parseUnpackedPackage(bytes);
}

interface VerifiedAssetBundle {
  userId: string;
  assetsBySha: Map<string, Buffer>;
  totalBytes: number;
}

export class PackageStorage {
  private readonly assetCache = new Map<string, VerifiedAssetBundle>();
  private readonly inflightLoads = new Map<string, Promise<VerifiedAssetBundle>>();
  private cachedBytes = 0;

  constructor(
    readonly db: AppDatabase,
    readonly quota: StorageQuotaService<Tx>,
    readonly directory: string,
  ) {}

  async ingest<T>(
    req: Request,
    instanceId: string,
    userId: string,
    store: (tx: Tx, id: string, digest: string, path: string, size: number) => Promise<T>,
  ) {
    const id = randomUUID();
    const authDomain = `package:${instanceId}:${userId}`;
    const receipt = await this.db.transaction((tx) =>
      this.quota.reserveBeforeWrite(tx, {
        instanceId,
        userId,
        authDomain,
        bucket: "app_packages",
        idempotencyKey: id,
        storagePath: id,
        worstCaseFinalBytes: uploadMax,
        worstCaseStagingBytes: uploadMax,
      }),
    );
    const { receiptId, fencingToken } = receipt;
    try {
      const { size, path } = await spool(req, this.directory, id);
      const digest = await import("node:crypto").then(async ({ createHash }) => {
        const h = createHash("sha256");
        for await (const b of createReadStream(path)) h.update(b);
        return h.digest("hex");
      });
      return await this.db.transaction(async (tx) => {
        const data = await store(tx, id, digest, path, size);
        await this.quota.finalizeWrite(tx, receiptId, fencingToken, {
          primaryBlob: {
            blobId: id,
            contentSha256: digest,
            actualDiskBytes: size,
            deduplicatedExistingBlob: false,
            storagePath: id,
            initialRef: { instanceId, authDomain, refKind: "app_package", refId: id },
          },
        });
        return data;
      });
    } catch (error) {
      await this.db.transaction((tx) => this.quota.fenceAndDrainWrite(tx, receiptId, "aborted"));
      await unlink(join(this.directory, id)).catch((e: NodeJS.ErrnoException) => {
        if (e.code !== "ENOENT") throw e;
      });
      await this.db.transaction((tx) =>
        this.quota.confirmDrainedToPendingDelete(tx, receiptId, fencingToken),
      );
      throw error;
    }
  }

  async read(instanceId: string, userId: string, blobId: string) {
    const lease = await this.db.transaction((tx) =>
      this.quota.acquireReadLease(tx, instanceId, `package:${instanceId}:${userId}`, blobId),
    );
    ensure(lease);
    try {
      ensure(
        lease.blobId === blobId && lease.storagePath === blobId && lease.byteLength <= 4194304,
      );
      const path = await resolveStoredPath({
        uploadDir: this.directory,
        bucket: "app_packages",
        blobId,
        storagePath: lease.storagePath,
      });
      return await unpackAsync(await readFile(path));
    } finally {
      await this.quota.releaseReadLease(lease.leaseId);
    }
  }

  private putAssetBundle(key: string, bundle: VerifiedAssetBundle): void {
    const existing = this.assetCache.get(key);
    if (existing) {
      this.cachedBytes -= existing.totalBytes;
      this.assetCache.delete(key);
    }
    if (bundle.totalBytes > MAX_ASSET_CACHE_BYTES) return;
    while (
      this.assetCache.size >= MAX_ASSET_CACHE_ENTRIES ||
      this.cachedBytes + bundle.totalBytes > MAX_ASSET_CACHE_BYTES
    ) {
      const oldest = this.assetCache.entries().next().value;
      if (!oldest) break;
      this.assetCache.delete(oldest[0]);
      this.cachedBytes -= oldest[1].totalBytes;
    }
    this.assetCache.set(key, bundle);
    this.cachedBytes += bundle.totalBytes;
  }

  /**
   * Reads a single verified asset from an immutable published package blob,
   * using async gunzip, in-flight coalescing, and bounded LRU caching so
   * repeated asset downloads do not synchronously decompress and re-verify
   * the entire package on every request.
   */
  async readAsset(
    instanceId: string,
    userId: string,
    blobId: string,
    assetSha256: string,
  ): Promise<Buffer> {
    const key = `${instanceId}:${blobId}`;
    const cached = this.assetCache.get(key);
    if (cached && cached.userId === userId) {
      this.assetCache.delete(key);
      this.assetCache.set(key, cached);
      const hit = cached.assetsBySha.get(assetSha256);
      ensure(hit);
      return hit;
    }

    let pending = this.inflightLoads.get(key);
    if (!pending) {
      pending = this.read(instanceId, userId, blobId)
        .then((unpacked) => {
          const assetsBySha = new Map<string, Buffer>();
          for (const asset of unpacked.manifest.assets) {
            const raw = unpacked.files.get(asset.path);
            if (raw) {
              // Copy each asset into an independent Buffer so we don't retain
              // the full decompressed slab if only subsets are used.
              assetsBySha.set(asset.sha256, Buffer.from(raw));
            }
          }
          const bundle: VerifiedAssetBundle = {
            userId,
            assetsBySha,
            totalBytes: unpacked.total,
          };
          this.putAssetBundle(key, bundle);
          return bundle;
        })
        .finally(() => {
          if (this.inflightLoads.get(key) === pending) this.inflightLoads.delete(key);
        });
      this.inflightLoads.set(key, pending);
    }

    const bundle = await pending;
    ensure(bundle.userId === userId);
    const asset = bundle.assetsBySha.get(assetSha256);
    ensure(asset);
    return asset;
  }

  clearAssetCache(): void {
    this.assetCache.clear();
    this.inflightLoads.clear();
    this.cachedBytes = 0;
  }
}
