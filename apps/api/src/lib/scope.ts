import { SANDBOX_PARTITION_KEY_REGEX, isSandboxStorageSlug } from "@daydream/contracts";
import { and, eq } from "drizzle-orm";
import type { Context } from "hono";
import type { AppDatabase } from "../db/index.js";
import { miniappSandboxPartitions as partitions } from "../db/schema/index.js";
import { requireAuthUser } from "../middlewares/auth-guard.js";
import type { ApiEnv } from "../types.js";
import { AppException } from "./http.js";

export function denyScope(): never {
  throw new AppException("FORBIDDEN_ROLE", "当前分区无权访问");
}
export function conflict(): never {
  throw new AppException("CONFLICT_VERSION", "沙盒状态已变更，请刷新后重试");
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
export async function scoped<T>(
  c: Context<ApiEnv>,
  slug: string,
  run: (db: AppDatabase) => Promise<T>,
) {
  const db = c.get("db");
  if (assertScope(c, slug) === undefined) return run(db);
  return db.transaction(async (tx) => {
    await lockScope(c, tx, slug);
    return run(tx);
  });
}
