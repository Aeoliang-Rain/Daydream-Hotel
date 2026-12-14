import { randomBytes } from "node:crypto";
import { unlink } from "node:fs/promises";
import {
  PluginAppSlugSchema,
  SandboxClearRequestQuerySchema,
  SandboxClearResultDtoSchema,
  SandboxPartitionDtoSchema,
  apiSuccessSchema,
} from "@daydream/contracts";
import { createRoute, z } from "@hono/zod-openapi";
import { and, count, desc, eq, inArray, isNotNull, isNull, sql } from "drizzle-orm";
import type { AppDatabase } from "../db/index.js";
import { first } from "../db/index.js";
import {
  activityEvents,
  files,
  miniappComments,
  miniappFavorites,
  miniappKv,
  miniappReactions,
  miniappRecords,
  miniappSandboxPartitions as partitions,
  sandboxPendingFileDeletes as pending,
  sandboxClearOperations as receipts,
  users,
} from "../db/schema/index.js";
import { AppException, ok } from "../lib/http.js";
import { createOpenApiRouter, openApiErrorResponses } from "../lib/openapi.js";
import { assertScope, conflict, denyScope } from "../lib/scope.js";
import { requireAuthUser } from "../middlewares/auth-guard.js";
import { storedFilePath } from "./files/index.js";
import { StorageQuota } from "./quota/index.js";

async function finish(db: AppDatabase, dir: string, op: typeof receipts.$inferSelect, limit = 100) {
  const match = and(
    eq(pending.opId, op.opId),
    eq(pending.partitionKey, op.partitionKey),
    eq(pending.ownerUserId, op.ownerUserId),
  );
  for (;;) {
    const batch = await db.select().from(pending).where(match).orderBy(pending.fileId).limit(limit);
    if (!batch.length) break;
    let failed = false;
    for (const f of batch) {
      try {
        const path = await storedFilePath(dir, { ...f, id: f.fileId });
        const blob = await first(db, sql`SELECT 1 FROM physical_blobs WHERE blob_id=${f.fileId}`);
        if (blob) await new StorageQuota(db, dir).confirmPhysicalUnlinkAndRelease(f.fileId);
        else
          await unlink(path).catch((e: NodeJS.ErrnoException) => {
            if (e.code !== "ENOENT") throw e;
          });
        await db.delete(pending).where(and(match, eq(pending.fileId, f.fileId)));
      } catch {
        failed = true;
      }
    }
    if (failed) throw new AppException("INTERNAL_ERROR", "附件清理未完成，请重试");
  }
  await db.transaction(async (tx) => {
    await tx
      .select()
      .from(partitions)
      .where(eq(partitions.partitionKey, op.partitionKey))
      .for("update");
    await tx
      .update(receipts)
      .set({ completedAt: new Date() })
      .where(and(eq(receipts.opId, op.opId), isNull(receipts.completedAt)));
    const old = await tx
      .select({ id: receipts.opId })
      .from(receipts)
      .where(and(eq(receipts.partitionKey, op.partitionKey), isNotNull(receipts.completedAt)))
      .orderBy(desc(receipts.newGeneration))
      .offset(16);
    if (old.length)
      await tx.delete(receipts).where(
        inArray(
          receipts.opId,
          old.map((o) => o.id),
        ),
      );
  });
}
export async function sweepIncompleteSandboxClears(
  db: AppDatabase,
  dir: string,
  { batchLimit = 100 }: { batchLimit?: number } = {},
) {
  const limit = Math.min(100, Math.max(1, batchLimit));
  let cursor = "";
  let failed = false;
  for (;;) {
    const ops = await db
      .select()
      .from(receipts)
      .where(and(isNull(receipts.completedAt), sql`${receipts.opId} > ${cursor}`))
      .orderBy(receipts.opId)
      .limit(limit);
    if (!ops.length) break;
    for (const op of ops) {
      cursor = op.opId;
      try {
        await finish(db, dir, op, limit);
      } catch {
        failed = true;
      }
    }
  }
  if (failed) throw new Error("附件清理未完成");
}
export function createSandboxModule() {
  const router = createOpenApiRouter();
  const params = z.object({ targetSlug: PluginAppSlugSchema });
  router.openapi(
    createRoute({
      method: "post",
      path: "/sandbox/partitions/{targetSlug}",
      request: { params },
      responses: {
        200: {
          description: "申请或恢复沙盒",
          content: { "application/json": { schema: apiSuccessSchema(SandboxPartitionDtoSchema) } },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const ownerUserId = requireAuthUser(c).id;
      const db = c.get("db");
      const { targetSlug } = c.req.valid("param");
      await db
        .insert(partitions)
        .values({ ownerUserId, targetSlug, partitionKey: `sbx-${randomBytes(16).toString("hex")}` })
        .onConflictDoNothing({ target: [partitions.ownerUserId, partitions.targetSlug] });
      const [row] = await db
        .select()
        .from(partitions)
        .where(and(eq(partitions.ownerUserId, ownerUserId), eq(partitions.targetSlug, targetSlug)));
      if (!row) denyScope();
      const ops = await db
        .select()
        .from(receipts)
        .where(and(eq(receipts.partitionKey, row.partitionKey), isNull(receipts.completedAt)))
        .limit(16);
      for (const op of ops) await finish(db, c.get("config").uploadDir, op).catch(() => undefined);
      const [n] = await db
        .select({ n: count() })
        .from(pending)
        .where(eq(pending.partitionKey, row.partitionKey));
      return ok(c, {
        targetSlug,
        partitionKey: row.partitionKey,
        generation: row.generation,
        pendingDeletes: n?.n ?? 0,
      });
    },
  );
  router.openapi(
    createRoute({
      method: "delete",
      path: "/storage/sandbox/{targetSlug}",
      request: { params, query: SandboxClearRequestQuerySchema },
      responses: {
        200: {
          description: "清空数据并重放完整回执",
          content: {
            "application/json": { schema: apiSuccessSchema(SandboxClearResultDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const ownerUserId = requireAuthUser(c).id;
      const db = c.get("db");
      const { targetSlug } = c.req.valid("param");
      const { opId, expectedGeneration } = c.req.valid("query");
      if (new URL(c.req.url).searchParams.size !== 2) denyScope();
      const receipt = await db.transaction(async (tx) => {
        const [row] = await tx
          .select()
          .from(partitions)
          .where(
            and(eq(partitions.ownerUserId, ownerUserId), eq(partitions.targetSlug, targetSlug)),
          )
          .for("update");
        const [prior] = await tx.select().from(receipts).where(eq(receipts.opId, opId));
        if (!row) {
          if (
            prior ||
            expectedGeneration !== 1 ||
            c.req.header("X-Daydream-Caller-Scope") !== targetSlug ||
            c.req.header("X-Daydream-Sandbox-Gen") !== "1"
          )
            denyScope();
          return null;
        }
        const { partitionKey, generation } = row;
        if (assertScope(c, partitionKey) !== expectedGeneration) conflict();
        if (prior) {
          if (prior.partitionKey !== partitionKey || prior.ownerUserId !== ownerUserId) denyScope();
          if (prior.clearedGeneration !== expectedGeneration) conflict();
          return prior;
        }
        if (generation !== expectedGeneration) conflict();
        const list = await tx
          .select({ fileId: files.id, storagePath: files.storagePath, mimeType: files.mimeType })
          .from(files)
          .where(eq(files.appSlug, partitionKey))
          .orderBy(files.id)
          .limit(2049);
        if (list.length > 2048) throw new AppException("PAYLOAD_TOO_LARGE", "附件超限");
        const deletedFileIds = list.map((f) => f.fileId);
        const [op] = await tx
          .insert(receipts)
          .values({
            opId,
            partitionKey,
            ownerUserId,
            clearedGeneration: generation,
            newGeneration: generation + 1,
            deletedFileIds,
          })
          .onConflictDoNothing()
          .returning();
        if (!op) conflict();
        await tx
          .update(partitions)
          .set({ generation: generation + 1, updatedAt: new Date() })
          .where(eq(partitions.partitionKey, partitionKey));
        if (list.length) {
          await tx
            .update(users)
            .set({ avatarFileId: null })
            .where(inArray(users.avatarFileId, deletedFileIds));
          for (const id of deletedFileIds)
            await c.get("quota").unlinkReference(tx, {
              instanceId: c.get("config").instanceId,
              authDomain: `app:${partitionKey}:user:${ownerUserId}`,
              refKind: "user_file",
              refId: id,
              blobId: id,
            });
          await tx
            .insert(pending)
            .values(list.map((f) => ({ ...f, ownerUserId, opId, partitionKey })));
        }
        for (const table of [
          activityEvents,
          miniappFavorites,
          miniappReactions,
          miniappComments,
          miniappKv,
          miniappRecords,
          files,
        ])
          await tx.delete(table).where(eq(table.appSlug, partitionKey));
        return op;
      });
      if (receipt && !receipt.completedAt) await finish(db, c.get("config").uploadDir, receipt);
      return ok(
        c,
        SandboxClearResultDtoSchema.parse({
          cleared: true,
          targetSlug,
          partitionKey: receipt?.partitionKey ?? null,
          generation: receipt?.newGeneration ?? 0,
          deletedFileIds: receipt?.deletedFileIds ?? [],
        }),
      );
    },
  );
  return router;
}
