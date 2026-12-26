import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { UsernameSchema } from "@daydream/contracts";
import { PGlite } from "@electric-sql/pglite";
import { type SQL, sql } from "drizzle-orm";
import { type NodePgDatabase, drizzle as drizzleNodePg } from "drizzle-orm/node-postgres";
import { migrate as migrateNodePg } from "drizzle-orm/node-postgres/migrator";
import type { PgDatabase, PgQueryResultHKT } from "drizzle-orm/pg-core";
import { drizzle as drizzlePglite } from "drizzle-orm/pglite";
import { migrate as migratePglite } from "drizzle-orm/pglite/migrator";
import type pg from "pg";
import type { AppConfig } from "../config.js";
import { createPgClient, createPgPool } from "./pool.js";

import * as schema from "./schema/index.js";

export type AppDatabase = PgDatabase<PgQueryResultHKT, typeof schema>;

export interface DatabaseHandle {
  db: AppDatabase;
  migrate: (config?: AppConfig) => Promise<void>;
  close: () => Promise<void>;
}

const currentDir = dirname(fileURLToPath(import.meta.url));
export const MIGRATIONS_FOLDER = existsSync(resolve(currentDir, "./migrations/meta/_journal.json"))
  ? resolve(currentDir, "./migrations")
  : resolve(currentDir, "../../src/db/migrations");

// A separate session fences all readers of one database handle, independently
// of transaction pool reuse. Every reconnect gets a new generation.
type Owner = { generation: string; signal: AbortSignal };
const readers = new WeakMap<AppDatabase, () => Promise<Owner>>();
export function readOwner(db: AppDatabase) {
  const get = readers.get(db);
  if (!get) throw Error("Missing reader connection");
  return get();
}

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
    const generation = randomUUID();
    const stop = new AbortController();
    readers.set(pgliteDb as unknown as AppDatabase, async () => ({
      generation,
      signal: stop.signal,
    }));
    return {
      db: pgliteDb as unknown as AppDatabase,
      migrate: async (config) => {
        await client.query("SELECT set_config('daydream.subject_bindings',$1,false)", [
          config?.subjectBindings ?? "{}",
        ]);
        try {
          await migratePglite(pgliteDb, { migrationsFolder: MIGRATIONS_FOLDER });
        } finally {
          await client.query("RESET daydream.subject_bindings");
        }
      },
      close: async () => {
        stop.abort();
        await client.close();
      },
    };
  }

  const pool = createPgPool(databaseUrl, { max: 16, label: "api" });
  const nodeDb: NodePgDatabase<typeof schema> = drizzleNodePg(pool, { schema });
  const db = nodeDb as unknown as AppDatabase;
  let session: pg.Client | undefined;
  let owner: Promise<Owner> | undefined;
  let closing = false;
  async function connectReader() {
    if (closing) throw Error("Reader shutting down");
    const client = createPgClient(databaseUrl, {
      keepAlive: true,
      connectionTimeoutMillis: 5000,
      label: "reader",
    });
    const stop = new AbortController();
    const generation = randomUUID();
    session = client;
    function fence() {
      stop.abort();
      if (client === session) {
        session = undefined;
        owner = undefined;
      }
    }
    client.on("error", fence).once("end", fence);
    try {
      await client.connect();
      await client.query("SELECT pg_advisory_lock(hashtextextended($1,2))", [generation]);
      return { generation, signal: stop.signal };
    } catch (error) {
      fence();
      await client.end();
      throw error;
    }
  }
  readers.set(db, () => {
    owner ??= connectReader();
    return owner;
  });
  return {
    db,
    migrate: async (config) => {
      const client = await pool.connect();
      try {
        await client.query("SELECT set_config('daydream.subject_bindings',$1,false)", [
          config?.subjectBindings ?? "{}",
        ]);
        await migrateNodePg(drizzleNodePg(client, { schema }), {
          migrationsFolder: MIGRATIONS_FOLDER,
        });
      } finally {
        client.release(true);
      }
    },
    close: async () => {
      closing = true;
      await session?.end();
      await pool.end();
    },
  };
}

export type Tx = AppDatabase;
export async function rows<T extends object>(db: Tx, statement: SQL): Promise<T[]> {
  const result = await db.execute(statement);
  return (result as unknown as { rows: T[] }).rows;
}
export async function first<T extends object>(db: Tx, statement: SQL) {
  return (await rows<T>(db, statement))[0];
}

export async function ensureBootstrapAdmin(db: AppDatabase, c: AppConfig) {
  await db.transaction(async (tx) => {
    await tx.execute(sql`LOCK TABLE instances,users IN SHARE ROW EXCLUSIVE MODE`);
    const id = c.instanceId;
    await tx.execute(sql`INSERT INTO instances(instance_id,oidc_issuer,platform_origin,git_origin,auth_origin,timezone)
 VALUES (${id},${c.oidcIssuerUrl},${c.platformOrigin},${c.gitOrigin},${c.authOrigin},${c.instanceTimezone}) ON CONFLICT DO NOTHING`);
    const inst = await first<{ initialized_at: Date | null }>(
      tx,
      sql`SELECT * FROM instances WHERE instance_id=${id} AND oidc_issuer=${c.oidcIssuerUrl}
 AND NOT EXISTS(SELECT 1 FROM instances WHERE instance_id<>${id})`,
    );
    if (!inst) throw Error("Instance binding mismatch");
    await tx.execute(sql`UPDATE instances SET timezone=${c.instanceTimezone},platform_origin=${c.platformOrigin},git_origin=${c.gitOrigin},auth_origin=${c.authOrigin}
 WHERE instance_id=${id}`);
    await tx.execute(
      sql`INSERT INTO global_pool(instance_id) VALUES (${id}) ON CONFLICT DO NOTHING`,
    );
    await tx.execute(
      sql`INSERT INTO staging_transcode_temp(instance_id) VALUES (${id}) ON CONFLICT DO NOTHING`,
    );
    await tx.execute(sql`INSERT INTO bucket_pool(instance_id,bucket,capacity) VALUES
 (${id},'user_files',10737418240),(${id},'app_packages',5368709120),(${id},'chat_media',5368709120) ON CONFLICT DO NOTHING`);
    const bindings = JSON.parse(c.subjectBindings);
    if (!bindings || typeof bindings !== "object" || Array.isArray(bindings))
      throw Error("Invalid subject bindings");
    for (const [uid, sub] of Object.entries(bindings)) {
      if (
        typeof sub !== "string" ||
        !/^[a-zA-Z0-9_-]{1,255}$/.test(sub) ||
        !(await first(
          tx,
          sql`UPDATE users SET instance_id=${id},oidc_issuer=${c.oidcIssuerUrl},oidc_subject=${sub}
 WHERE id=${uid} AND (oidc_subject IS NULL OR oidc_subject=${sub}) RETURNING id`,
        ))
      )
        throw Error("Explicit subject binding failed");
    }
    if (!inst.initialized_at) {
      if (!(await first(tx, sql`SELECT id FROM users LIMIT 1`))) {
        if (!c.bootstrapAdminSubject.trim()) throw Error("Missing initial administrator subject");
        const name = UsernameSchema.parse(c.bootstrapAdminUsername).toLowerCase();
        await tx.insert(schema.users).values({
          username: name,
          displayName: c.bootstrapAdminDisplayName || name,
          email: `${name}@users.invalid`,
          emailVerified: false,
          role: "admin",
          instanceId: id,
          oidcIssuer: c.oidcIssuerUrl,
          oidcSubject: c.bootstrapAdminSubject,
        });
      }
      // Import legacy physical files once, without changing their storage locations.
      await tx.execute(sql`INSERT INTO physical_blobs(blob_id,instance_id,auth_domain,bucket,storage_path,content_sha256,byte_length,thumbnail,total_ref_count)
 SELECT id::text,${id},'app:'||app_slug||':user:'||uploader_id,'user_files',storage_path,'',size_bytes,false,1 FROM files`);
      await tx.execute(
        sql`INSERT INTO blob_references SELECT id::text,'user_file',id::text FROM files`,
      );
      await tx.execute(
        sql`UPDATE global_pool SET settled=coalesce((SELECT sum(size_bytes) FROM files),0) WHERE instance_id=${id}`,
      );
      await tx.execute(
        sql`UPDATE bucket_pool SET settled=coalesce((SELECT sum(size_bytes) FROM files),0) WHERE instance_id=${id} AND bucket='user_files'`,
      );
      await tx.execute(
        sql`UPDATE instances SET initialized_at=clock_timestamp() WHERE instance_id=${id}`,
      );
    }
    if (await first(tx, sql`SELECT id FROM users WHERE instance_id IS NULL LIMIT 1`))
      throw Error("Explicit subject bindings required");
    await assertAdminReady(tx, c);
  });
}
export async function assertAdminReady(db: AppDatabase, c: AppConfig) {
  if (
    !(await first(
      db,
      sql`SELECT id FROM users WHERE instance_id=${c.instanceId} AND oidc_issuer=${c.oidcIssuerUrl} AND oidc_subject IS NOT NULL AND role='admin' AND status='active'`,
    ))
  )
    throw Error("No active administrator");
}
