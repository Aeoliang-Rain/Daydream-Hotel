import { existsSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { UsernameSchema } from "@daydream/contracts";
import { PGlite } from "@electric-sql/pglite";
import { and, count, eq } from "drizzle-orm";
import { type NodePgDatabase, drizzle as drizzleNodePg } from "drizzle-orm/node-postgres";
import { migrate as migrateNodePg } from "drizzle-orm/node-postgres/migrator";
import type { PgDatabase, PgQueryResultHKT } from "drizzle-orm/pg-core";
import { drizzle as drizzlePglite } from "drizzle-orm/pglite";
import { migrate as migratePglite } from "drizzle-orm/pglite/migrator";
import pg from "pg";
import type { AppConfig } from "../config.js";
import { hashPasswordArgon2id } from "../lib/crypto.js";
import * as schema from "./schema/index.js";

export type AppDatabase = PgDatabase<PgQueryResultHKT, typeof schema>;

export interface DatabaseHandle {
  db: AppDatabase;
  migrate: () => Promise<void>;
  close: () => Promise<void>;
}

const currentDir = dirname(fileURLToPath(import.meta.url));
export const MIGRATIONS_FOLDER = existsSync(resolve(currentDir, "./migrations/meta/_journal.json"))
  ? resolve(currentDir, "./migrations")
  : resolve(currentDir, "../../src/db/migrations");

export function createDatabase(databaseUrl: string): DatabaseHandle {
  if (databaseUrl.startsWith("pglite://")) {
    if (process.env.NODE_ENV === "production") throw new Error("生产禁止 PGlite");
    const rawTarget = databaseUrl.slice("pglite://".length);
    const dataDir =
      !rawTarget || rawTarget === "memory" || rawTarget === ":memory:"
        ? undefined
        : resolve(rawTarget);
    if (dataDir) {
      mkdirSync(dataDir, { recursive: true });
    }
    const client = new PGlite(dataDir);
    const pgliteDb = drizzlePglite(client, { schema });
    return {
      db: pgliteDb as unknown as AppDatabase,
      migrate: async () => {
        await migratePglite(pgliteDb, { migrationsFolder: MIGRATIONS_FOLDER });
      },
      close: async () => {
        await client.close();
      },
    };
  }

  const pool = new pg.Pool({
    connectionString: databaseUrl,
    max: 16,
  });
  const nodeDb: NodePgDatabase<typeof schema> = drizzleNodePg(pool, { schema });
  return {
    db: nodeDb as unknown as AppDatabase,
    migrate: async () => {
      await migrateNodePg(nodeDb, { migrationsFolder: MIGRATIONS_FOLDER });
    },
    close: async () => {
      await pool.end();
    },
  };
}

/**
 * 首个管理员引导初始化（仅在 users 表为空且提供了 BOOTSTRAP_ADMIN_INIT_PASSWORD 时幂等执行一次）
 */
export async function ensureBootstrapAdmin(db: AppDatabase, config: AppConfig): Promise<void> {
  if (!config.bootstrapAdminPassword || !config.bootstrapAdminUsername) {
    return;
  }

  const [existing] = await db.select({ total: count() }).from(schema.users);
  if ((existing?.total ?? 0) > 0) {
    return;
  }

  const username = config.bootstrapAdminUsername.trim().toLowerCase();
  const passwordHash = await hashPasswordArgon2id(config.bootstrapAdminPassword);

  await db.transaction(async (tx) => {
    const [again] = await tx.select({ total: count() }).from(schema.users);
    if ((again?.total ?? 0) > 0) {
      return;
    }

    const [admin] = await tx
      .insert(schema.users)
      .values({
        username,
        displayName: config.bootstrapAdminDisplayName || username,
        email: `${username}@daydream.internal`,
        emailVerified: true,
        role: "admin",
        isActive: true,
      })
      .returning();

    if (admin) {
      await tx.insert(schema.accounts).values({
        userId: admin.id,
        accountId: admin.id,
        providerId: "credential",
        passwordHash,
      });
    }
  });
}

export async function assertAdminReady(db: AppDatabase, config: AppConfig) {
  if (!config.isProduction) return;
  const admins = await db
    .select({ name: schema.users.username })
    .from(schema.users)
    .where(and(eq(schema.users.role, "admin"), eq(schema.users.isActive, true)));
  if (!admins.some(({ name }) => UsernameSchema.safeParse(name).success))
    throw new Error("没有有效的活跃管理员");
}
