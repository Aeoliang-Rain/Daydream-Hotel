import { count } from "drizzle-orm";
import { assertValidConfig, loadConfig } from "../config.js";
import { hashPasswordArgon2id } from "../lib/crypto.js";
import { type AppDatabase, createDatabase } from "./index.js";
import * as schema from "./schema/index.js";

function assertSeedAllowed() {
  if (process.env.NODE_ENV === "production") throw new Error("生产禁止 seed");
}
export async function seedDatabase(db: AppDatabase, adminPassword = "daydream-dev-password") {
  assertSeedAllowed();
  const [existing] = await db.select({ total: count() }).from(schema.users);
  if ((existing?.total ?? 0) > 0) {
    return { skipped: true };
  }

  const passwordHash = await hashPasswordArgon2id(adminPassword);

  return await db.transaction(async (tx) => {
    const insertedUsers = await tx
      .insert(schema.users)
      .values([
        {
          username: "admin",
          displayName: "测试管理员",
          email: "admin@daydream.internal",
          emailVerified: true,
          role: "admin",
          isActive: true,
        },
        {
          username: "member_alpha",
          displayName: "成员甲",
          email: "member_alpha@daydream.internal",
          emailVerified: true,
          role: "member",
          isActive: true,
        },
        {
          username: "member_beta",
          displayName: "成员乙",
          email: "member_beta@daydream.internal",
          emailVerified: true,
          role: "member",
          isActive: true,
        },
        {
          username: "member_gamma",
          displayName: "成员丙",
          email: "member_gamma@daydream.internal",
          emailVerified: true,
          role: "member",
          isActive: true,
        },
      ])
      .returning();

    const admin = insertedUsers[0]!;
    await tx.insert(schema.accounts).values(
      insertedUsers.map((u) => ({
        userId: u.id,
        accountId: u.id,
        providerId: "credential",
        passwordHash,
      })),
    );

    // 预设邀请码
    await tx.insert(schema.inviteCodes).values({
      code: "DH-TEST-INVITE",
      note: "测试邀请码",
      createdBy: admin.id,
      maxUses: 8,
      usedCount: 3,
      expiresAt: new Date(Date.now() + 30 * 24 * 3600 * 1000),
    });

    return { skipped: false };
  });
}

async function runCli() {
  assertSeedAllowed();
  const config = loadConfig();
  assertValidConfig(config);
  const handle = createDatabase(config.databaseUrl);
  try {
    await handle.migrate();
    const res = await seedDatabase(
      handle.db,
      config.bootstrapAdminPassword || "daydream-dev-password",
    );
    console.log(
      res.skipped
        ? "[db:seed] Database already contains users, skipping seed."
        : "[db:seed] Seeded Daydream Hotel members and invitation.",
    );
  } finally {
    await handle.close();
  }
}

const isDirectRun = process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1]);
if (isDirectRun) {
  runCli().catch(() => {
    console.error("[db:seed] Failed.");
    process.exit(1);
  });
}

import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
