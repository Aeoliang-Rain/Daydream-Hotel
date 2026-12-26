import { SANDBOX_PARTITION_KEY_REGEX, isSandboxStorageSlug } from "@daydream/contracts";
import { and, eq } from "drizzle-orm";
import type { Context } from "hono";
import type { AppDatabase } from "../db/index.js";
import { appIdentities, miniappSandboxPartitions as partitions } from "../db/schema/index.js";
import { requireAuthUser } from "../middlewares/auth-guard.js";
import type { ApiEnv } from "../types.js";
import { AppException } from "./http.js";

export function denyScope(): never {
  throw new AppException("FORBIDDEN_ROLE", "当前分区无权访问");
}

export function conflict(): never {
  throw new AppException("SANDBOX_RESET", "沙盒状态已变更，请刷新后重试");
}

export function assertScope(c: Context<ApiEnv>, slug: string) {
  const caller = c.req.header("X-Daydream-Caller-Scope");
  const raw = c.req.header("X-Daydream-Sandbox-Gen");
  if (caller !== undefined && caller !== slug) denyScope();
  if (!isSandboxStorageSlug(slug)) {
    if (raw !== undefined) denyScope();
    return;
  }
  if (
    !SANDBOX_PARTITION_KEY_REGEX.test(slug) ||
    caller !== slug ||
    !raw ||
    !/^[1-9][0-9]{0,9}$/.test(raw) ||
    Number(raw) > 2147483647
  )
    denyScope();
  return Number(raw);
}

export function formal(c: Context<ApiEnv>, slug: string) {
  if (slug === "shell" || assertScope(c, slug) !== undefined) denyScope();
}

export async function assertRegisteredAppSlug(
  c: Context<ApiEnv>,
  db: AppDatabase,
  slug: string,
  options: { allowShell?: boolean } = {},
): Promise<void> {
  if (isSandboxStorageSlug(slug)) return;
  if (slug === "shell") {
    if (options.allowShell) return;
    denyScope();
  }
  const [registered] = await db
    .select({ id: appIdentities.localAppUuid })
    .from(appIdentities)
    .where(
      and(
        eq(appIdentities.instanceId, c.get("config").instanceId),
        eq(appIdentities.appSlug, slug),
      ),
    )
    .limit(1);
  if (!registered) {
    throw new AppException("RESOURCE_NOT_FOUND", "目标小程序不存在或未注册");
  }
}

export async function lockScope(c: Context<ApiEnv>, db: AppDatabase, slug: string) {
  const expected = assertScope(c, slug);
  if (expected === undefined) return;
  const [row] = await db
    .select()
    .from(partitions)
    .where(
      and(eq(partitions.partitionKey, slug), eq(partitions.ownerUserId, requireAuthUser(c).id)),
    )
    .for("share");
  if (!row) denyScope();
  if (row.generation !== expected) conflict();
}

/**
 * Verifies scope without opening an empty PG transaction for non-sandbox slugs.
 */
export async function verifyScopeOnce(
  c: Context<ApiEnv>,
  db: AppDatabase,
  slug: string,
  options: { requireRegistered?: boolean; allowShell?: boolean } = {},
): Promise<void> {
  const expected = assertScope(c, slug);
  if (expected === undefined) {
    if (options.requireRegistered) {
      await assertRegisteredAppSlug(c, db, slug, { allowShell: options.allowShell });
    }
    return;
  }
  await db.transaction(async (tx) => {
    await lockScope(c, tx, slug);
  });
}

export async function scoped<T>(
  c: Context<ApiEnv>,
  slug: string,
  run: (db: AppDatabase) => Promise<T>,
  options: { allowShell?: boolean } = { allowShell: true },
) {
  const db = c.get("db");
  if (assertScope(c, slug) === undefined) {
    await assertRegisteredAppSlug(c, db, slug, { allowShell: options.allowShell ?? true });
    return run(db);
  }
  return db.transaction(async (tx) => {
    await lockScope(c, tx, slug);
    return run(tx);
  });
}
