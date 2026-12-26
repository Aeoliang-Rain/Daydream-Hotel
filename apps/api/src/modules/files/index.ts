import { createHash, randomUUID } from "node:crypto";
import { createReadStream } from "node:fs";
import { lstat, mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { Readable } from "node:stream";
import {
  AppSlugSchema,
  UploadedFileDtoSchema,
  apiSuccessSchema,
  isSandboxStorageSlug,
} from "@daydream/contracts";
import { createRoute, z } from "@hono/zod-openapi";
import { and, count, eq, sql } from "drizzle-orm";
import sharp from "sharp";
import { deploymentLimits } from "../../config.js";
import * as schema from "../../db/schema/index.js";
import { AppException, ok } from "../../lib/http.js";
import { detectAndValidateMime } from "../../lib/magic-bytes.js";
import { createOpenApiRouter, openApiErrorResponses } from "../../lib/openapi.js";
import { createRawResponse } from "../../lib/response.js";
import { assertRegisteredAppSlug, assertScope, denyScope, lockScope } from "../../lib/scope.js";
import { requireAuthUser } from "../../middlewares/auth-guard.js";
import { readBounded } from "../../middlewares/boundary.js";
import { resolveStoredPath } from "./paths.js";

function sanitizeFilename(name: string): string {
  const cleaned = name.replace(/[^\w.\-\u4e00-\u9fa5]/g, "_").slice(0, 180);
  return cleaned || "file";
}

function extensionForMime(mime: string): string {
  switch (mime) {
    case "image/webp":
      return ".webp";
    case "image/gif":
      return ".gif";
    case "application/pdf":
      return ".pdf";
    case "application/json":
      return ".json";
    case "text/plain":
      return ".txt";
    default:
      return ".bin";
  }
}

function ignoreMissing(error: NodeJS.ErrnoException) {
  if (error.code !== "ENOENT") throw error;
}

// Uploads always live exactly one directory below the configured root. Do not
// follow a redirected month directory or let a row name another file.
export async function storedFilePath(
  uploadDir: string,
  {
    id,
    storagePath,
    mimeType,
  }: Pick<typeof schema.files.$inferSelect, "id" | "storagePath" | "mimeType">,
) {
  const bucket = storagePath.slice(0, 7);
  if (storagePath !== `${bucket}/${id}${extensionForMime(mimeType)}`) {
    throw new AppException("FORBIDDEN_ROLE", "文件存储路径无效");
  }
  return resolveStoredPath({ uploadDir, bucket: "user_files", blobId: id, storagePath });
}

sharp.cache(false);
sharp.concurrency(1);

export class UploadAdmissionGate {
  private active = 0;
  private waiting = new Set<() => void>();
  constructor(
    private maxActive = 1,
    private maxQueued = 2,
  ) {}
  async run<T>(signal: AbortSignal, task: () => Promise<T>) {
    const busy = () =>
      new AppException("RATE_LIMITED", "上传繁忙，请稍后重试", { retryAfterSeconds: 3 });
    signal.throwIfAborted();
    if (this.active < this.maxActive) this.active++;
    else {
      if (this.waiting.size >= this.maxQueued) throw busy();
      await new Promise<void>((resolve, reject) => {
        const cleanup = () => {
          signal.removeEventListener("abort", cancel);
          this.waiting.delete(admit);
        };
        const admit = () => {
          cleanup();
          resolve();
        };
        const cancel = () => {
          cleanup();
          reject(busy());
        };
        this.waiting.add(admit);
        signal.addEventListener("abort", cancel, { once: true });
      });
    }
    try {
      signal.throwIfAborted();
      return await task();
    } finally {
      const next = this.waiting.values().next().value;
      if (next) next();
      else this.active--;
    }
  }
  get inFlight() {
    return this.active + this.waiting.size;
  }
}

export class PerUserUploadGate {
  private readonly users = new Map<string, UploadAdmissionGate>();
  constructor(
    private readonly maxActivePerUser = 1,
    private readonly maxQueuedPerUser = 0,
  ) {}
  async run<T>(userId: string, signal: AbortSignal, task: () => Promise<T>): Promise<T> {
    let gate = this.users.get(userId);
    if (!gate) {
      gate = new UploadAdmissionGate(this.maxActivePerUser, this.maxQueuedPerUser);
      this.users.set(userId, gate);
    }
    try {
      return await gate.run(signal, task);
    } finally {
      if (gate.inFlight === 0 && this.users.get(userId) === gate) {
        this.users.delete(userId);
      }
    }
  }
}

export async function transcode(raw: Buffer) {
  try {
    const m = await sharp(raw, { limitInputPixels: 36000000 }).metadata();
    const pages = m.pages ?? 1;
    const height = m.pageHeight ?? m.height;
    if (!m.width || !height || pages < 1 || pages > 60 || m.width * height * pages > 36000000)
      throw new Error();
    const image = sharp(raw, {
      animated: pages > 1,
      limitInputPixels: 36000000,
      sequentialRead: true,
    });
    if (pages === 1) image.rotate();
    const { data, info } = await image
      .resize({ width: 2560, height: 2560, fit: "inside", withoutEnlargement: true })
      .webp({ quality: 86 })
      .toBuffer({ resolveWithObject: true });
    return { data, width: info.width, height: info.height / pages };
  } catch {
    throw new AppException("VALIDATION_FAILED", "图像损坏或超过 60 帧、3600 万总像素限制");
  }
}

export function downloadStream(nodeStream: Readable, signal: AbortSignal) {
  const destroy = () => {
    nodeStream.destroy();
  };
  nodeStream.once("error", destroy);
  nodeStream.once("close", () => signal.removeEventListener("abort", destroy));
  signal.addEventListener("abort", destroy, { once: true });
  if (signal.aborted) destroy();
  return Readable.toWeb(nodeStream) as ReadableStream;
}
export function createFilesModule() {
  // Isolate slow-body readers per user so one trickling uploader can never
  // starve other users, while keeping the global transcodeGate strictly around
  // CPU/memory-intensive sharp image transcoding.
  const userUploadGate = new PerUserUploadGate(1, 0);
  const globalReadGate = new UploadAdmissionGate(16, 16);
  const transcodeGate = new UploadAdmissionGate(1, 2);
  const router = createOpenApiRouter();

  // 1. 上传文件（multipart/form-data，魔数白名单校验 + sharp 自动剥离 EXIF 并压缩转 WebP）
  router.openapi(
    createRoute({
      method: "post",
      path: "/files/upload",
      tags: ["Controlled Files"],
      summary: "上传图片或允许的文档附件（自动剥离 EXIF 并转高画质 WebP）",
      responses: {
        201: {
          description: "上传成功并返回受鉴权保护的文件访问元数据",
          content: {
            "application/json": { schema: apiSuccessSchema(UploadedFileDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const db = c.get("db");
      const config = c.get("config");
      const maxBytes = deploymentLimits(config).maxUploadBytes;

      c.get("limits").fileUploadLimiter.consume(`upload:${user.id}`);
      const signal = AbortSignal.any([c.req.raw.signal, AbortSignal.timeout(60000)]);
      return userUploadGate.run(user.id, signal, () =>
        globalReadGate.run(signal, async () => {
          const bytes = await readBounded(c.req.raw, maxBytes + 65536, signal);
          const formData = await new Response(bytes, { headers: c.req.raw.headers })
            .formData()
            .catch((e) => {
              if (e instanceof AppException) throw e;
              throw new AppException(
                "VALIDATION_FAILED",
                "请使用 multipart/form-data 格式上传文件",
              );
            });

          const fileField = formData.get("file");
          if (!fileField || typeof fileField === "string") {
            throw new AppException("VALIDATION_FAILED", "缺少有效的 file 文件字段");
          }

          const rawAppSlug = formData.get("appSlug");
          const appSlugStr =
            typeof rawAppSlug === "string" && rawAppSlug.trim() ? rawAppSlug.trim() : "shell";
          const parsedSlug = AppSlugSchema.safeParse(appSlugStr);
          if (!parsedSlug.success) {
            throw new AppException("VALIDATION_FAILED", "appSlug 格式不合法");
          }
          assertScope(c, parsedSlug.data);
          await assertRegisteredAppSlug(c, db, parsedSlug.data, { allowShell: true });

          if (fileField.size > maxBytes) {
            throw new AppException("PAYLOAD_TOO_LARGE", `上传文件大小超出 ${maxBytes} 字节 上限`, {
              sizeBytes: fileField.size,
              maxBytes,
            });
          }

          const rawBuffer = Buffer.from(await fileField.arrayBuffer());
          if (rawBuffer.length > maxBytes) {
            throw new AppException("PAYLOAD_TOO_LARGE", `上传文件大小超出 ${maxBytes} 字节 上限`);
          }

          const detectedMime = detectAndValidateMime(
            rawBuffer,
            fileField.type || "",
            fileField.name || "upload",
          );

          let finalBuffer: Buffer = rawBuffer;
          let finalMime: string = detectedMime;
          let width: number | null = null;
          let height: number | null = null;

          if (detectedMime.startsWith("image/")) {
            const result = await transcodeGate.run(signal, () => transcode(rawBuffer));
            finalBuffer = result.data;
            finalMime = "image/webp";
            width = result.width;
            height = result.height;
          }
          signal.throwIfAborted();
          const fileId = randomUUID();
          const dateBucket = new Date().toISOString().slice(0, 7); // YYYY-MM
          const ext = extensionForMime(finalMime);
          const relativeStoragePath = `${dateBucket}/${fileId}${ext}`;
          const fullDir = resolve(config.uploadDir, dateBucket);
          await mkdir(fullDir, { recursive: true });
          const fullPath = await storedFilePath(config.uploadDir, {
            id: fileId,
            storagePath: relativeStoragePath,
            mimeType: finalMime,
          });
          const quota = c.get("quota");
          const authDomain = `app:${parsedSlug.data}:user:${user.id}`;
          const receipt = await db.transaction(async (tx) => {
            const lease = await quota.reserveBeforeWrite(tx, {
              instanceId: config.instanceId,
              userId: user.id,
              authDomain,
              bucket: "user_files",
              idempotencyKey: fileId,
              worstCaseFinalBytes: finalBuffer.length,
              worstCaseStagingBytes: 0,
              storagePath: relativeStoragePath,
            });
            return lease;
          });
          try {
            await quota.writeReservedFile(receipt, () =>
              writeFile(fullPath, finalBuffer, { signal, flag: "wx" }),
            );

            const safeOriginalName = sanitizeFilename(fileField.name || `upload${ext}`);

            const [created] = await db.transaction(async (tx) => {
              await lockScope(c, tx, parsedSlug.data);
              if (parsedSlug.data.startsWith("sbx-")) {
                // Serialise the quota check after the shared generation lock.
                await tx.execute(sql`select pg_advisory_xact_lock(hashtext(${parsedSlug.data}))`);
                const [files] = await tx
                  .select({ n: count() })
                  .from(schema.files)
                  .where(eq(schema.files.appSlug, parsedSlug.data));
                if ((files?.n ?? 0) >= 2048)
                  throw new AppException("PAYLOAD_TOO_LARGE", "沙盒附件已满");
              }
              signal.throwIfAborted();
              await quota.finalizeWrite(tx, receipt.receiptId, receipt.fencingToken, {
                primaryBlob: {
                  blobId: fileId,
                  contentSha256: createHash("sha256").update(finalBuffer).digest("hex"),
                  actualDiskBytes: finalBuffer.length,
                  deduplicatedExistingBlob: false,
                  storagePath: relativeStoragePath,
                  initialRef: {
                    instanceId: config.instanceId,
                    authDomain,
                    refKind: "user_file",
                    refId: fileId,
                  },
                },
              });
              return tx
                .insert(schema.files)
                .values({
                  id: fileId,
                  uploaderId: user.id,
                  appSlug: parsedSlug.data,
                  originalName: safeOriginalName,
                  mimeType: finalMime,
                  sizeBytes: finalBuffer.length,
                  width,
                  height,
                  storagePath: relativeStoragePath,
                })
                .returning();
            });

            if (!created) {
              throw new AppException("INTERNAL_ERROR", "写入文件记录失败");
            }

            return ok(
              c,
              {
                id: created.id,
                url: `/api/v1/files/${created.id}`,
                originalName: created.originalName,
                mimeType: created.mimeType,
                sizeBytes: created.sizeBytes,
                width: created.width,
                height: created.height,
                createdAt: created.createdAt.toISOString(),
              },
              201,
            );
          } catch (e) {
            const state = await db.transaction((tx) =>
              quota.fenceAndDrainWrite(tx, receipt.receiptId, "aborted"),
            );
            if (state === "FENCED_DRAINING") {
              await db.transaction((tx) =>
                quota.confirmDrainedToPendingDelete(tx, receipt.receiptId, receipt.fencingToken),
              );
              await quota.confirmPhysicalUnlinkAndRelease(receipt.receiptId);
            }
            throw e;
          }
        }),
      );
    },
  );

  // 2. 受控鉴权流式读取文件
  router.openapi(
    createRoute({
      method: "get",
      path: "/files/{fileId}",
      tags: ["Controlled Files"],
      summary: "受会话保护的文件流式读取接口",
      request: {
        params: z.object({ fileId: z.string().uuid() }),
      },
      responses: {
        200: {
          description: "二进制文件流",
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      requireAuthUser(c);
      const db = c.get("db");
      const config = c.get("config");
      const { fileId } = c.req.valid("param");

      const [record] = await db
        .select()
        .from(schema.files)
        .where(eq(schema.files.id, fileId))
        .limit(1);

      if (!record) {
        throw new AppException("RESOURCE_NOT_FOUND", "请求的文件不存在或已被删除");
      }

      const caller = c.req.header("X-Daydream-Caller-Scope");
      const avatar =
        record.appSlug === "shell" &&
        caller !== undefined &&
        caller !== "shell" &&
        record.mimeType.startsWith("image/") &&
        (
          await db
            .select({ id: schema.users.id })
            .from(schema.users)
            .where(
              and(
                eq(schema.users.id, record.uploaderId),
                eq(schema.users.avatarFileId, fileId),
                eq(schema.users.status, "active"),
              ),
            )
            .limit(1)
        ).length > 0;
      const scopeSlug = avatar ? caller : record.appSlug;
      const isSandbox = isSandboxStorageSlug(scopeSlug);
      if (!isSandbox) assertScope(c, scopeSlug);

      const fullPath = await storedFilePath(config.uploadDir, record);
      const st = await lstat(fullPath).catch(ignoreMissing);
      if (!st || !st.isFile()) {
        throw new AppException("RESOURCE_NOT_FOUND", "底层文件实体不存在");
      }

      const isInlineSafe =
        record.mimeType.startsWith("image/") || record.mimeType === "application/pdf";
      const dispositionType = isInlineSafe ? "inline" : "attachment";
      const encodedName = encodeURIComponent(record.originalName);

      const quota = c.get("quota");
      const lease = await db.transaction(async (tx) => {
        if (isSandbox) await lockScope(c, tx, scopeSlug);
        return quota.acquireReadLease(
          tx,
          config.instanceId,
          `app:${record.appSlug}:user:${record.uploaderId}`,
          record.id,
        );
      });
      if (!lease) throw new AppException("RESOURCE_NOT_FOUND", "附件已失效");
      const nodeStream = createReadStream(fullPath, { signal: lease.signal });
      nodeStream.once(
        "close",
        () =>
          void quota
            .releaseReadLease(lease.leaseId)
            .catch(() => console.error("Read lease release failed")),
      );
      const webStream = downloadStream(nodeStream, c.req.raw.signal);

      return createRawResponse(c, webStream, {
        status: 200,
        headers: {
          "Content-Type": record.mimeType,
          "Content-Length": String(st.size),
          "X-Daydream-File": record.id,
          "Content-Disposition": `${dispositionType}; filename*=UTF-8''${encodedName}`,
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "private, no-store",
          "Content-Security-Policy":
            "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox",
        },
      });
    },
  );

  // 3. 删除文件（仅上传者本人或 admin 可删；若正被用作头像则自动回落清空 avatar_file_id）
  router.openapi(
    createRoute({
      method: "delete",
      path: "/files/{fileId}",
      tags: ["Controlled Files"],
      summary: "删除指定上传文件（自动回落引用该文件的成员头像）",
      request: {
        params: z.object({ fileId: z.string().uuid() }),
      },
      responses: {
        200: {
          description: "删除成功",
          content: {
            "application/json": {
              schema: apiSuccessSchema(z.object({ deleted: z.literal(true) })),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const db = c.get("db");
      const config = c.get("config");
      const { fileId } = c.req.valid("param");

      const [hint] = await db
        .select({ slug: schema.files.appSlug })
        .from(schema.files)
        .where(eq(schema.files.id, fileId));
      if (!hint) throw new AppException("RESOURCE_NOT_FOUND", "目标文件不存在");
      assertScope(c, hint.slug);
      await db.transaction(async (tx) => {
        await lockScope(c, tx, hint.slug);
        const [record] = await tx
          .select()
          .from(schema.files)
          .where(eq(schema.files.id, fileId))
          .for("update");
        if (!record) {
          throw new AppException("RESOURCE_NOT_FOUND", "目标文件不存在");
        }
        if (record.appSlug !== hint.slug) denyScope();
        if (record.uploaderId !== user.id && user.role !== "admin") {
          throw new AppException("FORBIDDEN_ROLE", "仅文件上传者本人或管理员可删除该文件");
        }
        const path = await storedFilePath(config.uploadDir, record);
        const st = await lstat(path).catch(ignoreMissing);
        if (st && !st.isFile()) throw new AppException("INTERNAL_ERROR", "附件存储类型异常");
        await tx
          .update(schema.users)
          .set({ avatarFileId: null, updatedAt: new Date() })
          .where(eq(schema.users.avatarFileId, fileId));

        await tx.delete(schema.files).where(eq(schema.files.id, fileId));
        await c.get("quota").unlinkReference(tx, {
          instanceId: config.instanceId,
          authDomain: `app:${record.appSlug}:user:${record.uploaderId}`,
          refKind: "user_file",
          refId: fileId,
          blobId: fileId,
        });
      });
      await c.get("quota").confirmPhysicalUnlinkAndRelease(fileId);

      return ok(c, { deleted: true as const });
    },
  );

  return router;
}
