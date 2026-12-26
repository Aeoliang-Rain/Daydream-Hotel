import { open } from "node:fs/promises";
import type { AppMaintainerResolver } from "@daydream/contracts";
import { sql } from "drizzle-orm";
import type { Context } from "hono";
import { z } from "zod";
import { type AppDatabase, type Tx, first, rows } from "../../db/index.js";
import { AppException, ok } from "../../lib/http.js";
import { createOpenApiRouter } from "../../lib/openapi.js";
import { createRawResponse, setPreservedHeader } from "../../lib/response.js";
import { requireAuthUser } from "../../middlewares/auth-guard.js";
import type { ApiEnv } from "../../types.js";
import { storedFilePath } from "../files/index.js";

import type { StorageQuota } from "../quota/index.js";

const SNAPSHOT_STREAM_RECHECK_MS = 3000;
const SNAPSHOT_STREAM_CHUNK_BYTES = 65536;

type C = Context<ApiEnv>;
const uuid = z.string().uuid();
const field = z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/);
const input = z
  .object({
    localAppUuid: uuid,
    developerUserId: uuid,
    allowedFields: z.array(field).max(64),
    allowedFileIds: z.array(uuid).max(100),
    purpose: z.string().trim().min(1).max(300),
    expiresAt: z.string().datetime(),
  })
  .strict();
const denied = () => new AppException("FORBIDDEN_ROLE", "快照权限不存在或已失效");
type Grant = {
  grant_id: string;
  instance_id: string;
  local_app_uuid: string;
  authorizer_user_id: string;
  developer_user_id: string;
  immutable_repo_id: string;
  authorizer_epoch: string;
  developer_epoch: string;
  allowed_fields: string[];
  allowed_file_ids: string[];
  expires_at: string | Date;
  issued_at: string | Date;
  purpose: string;
};
type App = {
  app_slug: string;
  immutable_repo_id: string;
  data_schema: {
    fields?: Record<string, { delegable?: boolean; type?: string }>;
    files?: { delegable?: boolean };
  };
};
type FileRow = { blob_id: string; auth_domain: string; storage_path: string; clone_id: string };

async function principal(tx: Tx, instance: string, uid: string, lock = false) {
  const user = await first<{ oidc_subject: string; authz_revocation_epoch: string }>(
    tx,
    sql`SELECT oidc_subject,authz_revocation_epoch::text FROM users WHERE id=${uid} AND instance_id=${instance} AND status='active' ${lock ? sql`FOR SHARE` : sql.empty()}`,
  );
  if (!user) throw denied();
  return user;
}

const summary = (g: Grant) => ({
  grantId: g.grant_id,
  instanceId: g.instance_id,
  localAppUuid: g.local_app_uuid,
  authorizerUserId: g.authorizer_user_id,
  developerUserId: g.developer_user_id,
  purpose: g.purpose,
  allowedFields: g.allowed_fields,
  allowedFileIds: g.allowed_file_ids,
  issuedAt: g.issued_at,
  expiresAt: g.expires_at,
  revokedAt: null,
});

export function createSnapshotsModule(
  resolver?: AppMaintainerResolver,
  options: { streamRecheckMs?: number } = {},
) {
  const recheckMs = options.streamRecheckMs ?? SNAPSHOT_STREAM_RECHECK_MS;
  const r = createOpenApiRouter();

  /**
   * Resolves app + maintainer principal and verifies live maintainer access
   * OUTSIDE any PostgreSQL transaction so outbound HTTP never holds DB locks.
   */
  async function verifyAccessOutsideTx(
    db: AppDatabase,
    instanceId: string,
    localAppUuid: string,
    userId: string,
  ) {
    const app = await first<App>(
      db,
      sql`SELECT * FROM app_identities WHERE local_app_uuid=${localAppUuid} AND instance_id=${instanceId}`,
    );
    const dev = await principal(db, instanceId, userId, false);
    if (!app?.immutable_repo_id || !resolver) throw denied();
    const live = await resolver
      .verifyLiveMaintainerAccess({
        instanceId,
        localAppUuid,
        userId,
        oidcSubject: dev.oidc_subject,
        expectedUserEpoch: dev.authz_revocation_epoch,
      })
      .catch(() => null);
    if (!live?.isMaintainer || String(live.immutableRepoId) !== String(app.immutable_repo_id))
      throw denied();
    return { app, epoch: dev.authz_revocation_epoch };
  }

  /**
   * Validates a grant's DB state (without FOR UPDATE lock contention on reads)
   * and verifies live maintainer access outside any DB transaction.
   */
  async function checkLive(db: AppDatabase, c: C, id: string): Promise<Grant> {
    if (!uuid.safeParse(id).success) throw denied();
    const instance = c.get("config").instanceId;
    const uid = requireAuthUser(c).id;
    const grant = await first<Grant>(
      db,
      sql`SELECT * FROM snapshot_grants WHERE instance_id=${instance} AND grant_id=${id} AND developer_user_id=${uid} AND revoked_at IS NULL AND expires_at>clock_timestamp()`,
    );
    if (!grant) throw denied();
    const owner = await principal(db, instance, grant.authorizer_user_id, false);
    const { app, epoch } = await verifyAccessOutsideTx(db, instance, grant.local_app_uuid, uid);
    if (
      owner.authz_revocation_epoch !== String(grant.authorizer_epoch) ||
      epoch !== String(grant.developer_epoch) ||
      String(app.immutable_repo_id) !== String(grant.immutable_repo_id) ||
      !(new Date(grant.expires_at).getTime() > Date.now())
    )
      throw denied();
    return grant;
  }

  /**
   * Lightweight in-transaction DB re-verification (no outbound HTTP) used by
   * mutating endpoints after `checkLive` succeeded.
   */
  async function verifyGrantInTx(tx: Tx, instance: string, uid: string, id: string, lock = false) {
    const grant = await first<Grant>(
      tx,
      sql`SELECT * FROM snapshot_grants WHERE instance_id=${instance} AND grant_id=${id} AND developer_user_id=${uid} AND revoked_at IS NULL AND expires_at>clock_timestamp() ${lock ? sql`FOR SHARE` : sql.empty()}`,
    );
    if (!grant) throw denied();
    const owner = await principal(tx, instance, grant.authorizer_user_id, lock);
    const dev = await principal(tx, instance, uid, lock);
    if (
      owner.authz_revocation_epoch !== String(grant.authorizer_epoch) ||
      dev.authz_revocation_epoch !== String(grant.developer_epoch) ||
      !(new Date(grant.expires_at).getTime() > Date.now())
    )
      throw denied();
    return grant;
  }

  r.use("/snapshots/*", async (c, next) => {
    setPreservedHeader(c, "Cache-Control", "private, no-store, max-age=0");
    setPreservedHeader(c, "Pragma", "no-cache");
    await next();
  });

  r.post("/snapshots/grants", async (c) => {
    const parsed = input.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) throw denied();
    const i = parsed.data;
    const db = c.get("db");
    const instance = c.get("config").instanceId;
    const uid = requireAuthUser(c).id;
    const { app: verifiedApp, epoch: verifiedEpoch } = await verifyAccessOutsideTx(
      db,
      instance,
      i.localAppUuid,
      i.developerUserId,
    );
    return db.transaction(async (tx) => {
      const owner = await principal(tx, instance, uid, true);
      const dev = await principal(tx, instance, i.developerUserId, true);
      if (dev.authz_revocation_epoch !== verifiedEpoch) throw denied();
      const app = await first<App>(
        tx,
        sql`SELECT * FROM app_identities WHERE local_app_uuid=${i.localAppUuid} AND instance_id=${instance} FOR SHARE`,
      );
      if (!app || String(app.immutable_repo_id) !== String(verifiedApp.immutable_repo_id))
        throw denied();
      const fields = [...new Set(i.allowedFields)].filter(
        (k) =>
          app.data_schema.fields?.[k]?.delegable === true &&
          !/password|credential|secret|token|user_?id|file_?id|constructor|prototype/i.test(k),
      );
      const files =
        app.data_schema.files?.delegable === true
          ? await rows<FileRow>(
              tx,
              sql`SELECT b.*,gen_random_uuid() clone_id FROM files f JOIN physical_blobs b ON b.blob_id=f.id::text
 WHERE f.id IN (SELECT value::uuid FROM jsonb_array_elements_text(${JSON.stringify(i.allowedFileIds)}::jsonb)) AND f.uploader_id=${uid} AND f.app_slug=${app.app_slug} AND b.instance_id=${instance} AND NOT b.tombstoned FOR SHARE OF f`,
            )
          : [];
      const grant = await first<Grant>(
        tx,
        sql`WITH t AS (SELECT clock_timestamp() AS now)
 INSERT INTO snapshot_grants(instance_id,local_app_uuid,authorizer_user_id,developer_user_id,authorizer_epoch,developer_epoch,immutable_repo_id,allowed_fields,allowed_file_ids,purpose,issued_at,expires_at)
 SELECT ${instance},${i.localAppUuid},${uid},${i.developerUserId},${owner.authz_revocation_epoch},${dev.authz_revocation_epoch},${app.immutable_repo_id},
 ARRAY(SELECT jsonb_array_elements_text(${JSON.stringify(fields)}::jsonb)),ARRAY(SELECT value::uuid FROM jsonb_array_elements_text(${JSON.stringify(files.map((f) => f.blob_id))}::jsonb)),${i.purpose},t.now,${i.expiresAt}::timestamptz FROM t
 WHERE ${i.expiresAt}::timestamptz>t.now AND ${i.expiresAt}::timestamptz<=t.now+interval '168 hours' RETURNING *`,
      );
      if (!grant) throw denied();
      const records = fields.length
        ? await rows<{ data: Record<string, unknown> }>(
            tx,
            sql`SELECT data FROM miniapp_records WHERE app_slug=${app.app_slug} AND created_by=${uid} AND updated_by=${uid} ORDER BY id LIMIT 100`,
          )
        : [];
      const body = records.map(({ data }) =>
        Object.fromEntries(
          fields
            .filter(
              (k) =>
                Object.hasOwn(data, k) && ["string", "number", "boolean"].includes(typeof data[k]),
            )
            .map((k) => [k, data[k]]),
        ),
      );
      const id = grant.grant_id;
      await tx.execute(
        sql`INSERT INTO snapshot_baselines VALUES (${id},${JSON.stringify(body)}::jsonb)`,
      );
      await tx.execute(
        sql`INSERT INTO snapshot_debug_spaces(grant_id,body) SELECT grant_id,body FROM snapshot_baselines WHERE grant_id=${id}`,
      );
      for (const f of files) {
        await c.get("quota").addReference(tx, {
          instanceId: instance,
          authDomain: f.auth_domain,
          blobId: f.blob_id,
          refKind: "snapshot_baseline",
          refId: id,
        });
        await tx.execute(sql`INSERT INTO snapshot_files VALUES(${id},${f.clone_id},${f.blob_id})`);
      }
      return ok(c, summary(grant), 201);
    });
  });

  r.get("/snapshots/:id", async (c) => {
    const db = c.get("db");
    const g = await checkLive(db, c, c.req.param("id"));
    const data = await first(
      db,
      sql`SELECT b.body baseline,d.body copy,d.generation::text,ARRAY(SELECT clone_id FROM snapshot_files WHERE grant_id=b.grant_id) AS files FROM snapshot_baselines b JOIN snapshot_debug_spaces d USING(grant_id) WHERE b.grant_id=${g.grant_id}`,
    );
    return ok(c, data);
  });

  r.put("/snapshots/:id/copy", async (c) => {
    const parsed = z
      .array(z.record(z.union([z.string(), z.number(), z.boolean()])))
      .max(100)
      .safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) throw denied();
    const db = c.get("db");
    const id = c.req.param("id");
    const uid = requireAuthUser(c).id;
    const instance = c.get("config").instanceId;
    await checkLive(db, c, id);
    return db.transaction(async (tx) => {
      const g = await verifyGrantInTx(tx, instance, uid, id, true);
      if (parsed.data.some((row) => Object.keys(row).some((k) => !g.allowed_fields.includes(k))))
        throw denied();
      return ok(
        c,
        await first(
          tx,
          sql`UPDATE snapshot_debug_spaces SET body=${JSON.stringify(parsed.data)}::jsonb,generation=generation+1 WHERE grant_id=${g.grant_id} RETURNING generation::text`,
        ),
      );
    });
  });

  r.post("/snapshots/:id/reset", async (c) => {
    const db = c.get("db");
    const id = c.req.param("id");
    const uid = requireAuthUser(c).id;
    const instance = c.get("config").instanceId;
    const key = c.req.header("Idempotency-Key");
    if (!uuid.safeParse(key).success) throw denied();
    await checkLive(db, c, id);
    return db.transaction(async (tx) => {
      const g = await verifyGrantInTx(tx, instance, uid, id, true);
      const old = await first(
        tx,
        sql`SELECT generation::text FROM snapshot_resets WHERE grant_id=${g.grant_id} AND request_id=${key}`,
      );
      if (old) return ok(c, old);
      return ok(
        c,
        await first(
          tx,
          sql`WITH d AS (UPDATE snapshot_debug_spaces SET body=(SELECT body FROM snapshot_baselines WHERE grant_id=${g.grant_id}),generation=generation+1 WHERE grant_id=${g.grant_id} RETURNING generation)
 INSERT INTO snapshot_resets SELECT ${g.grant_id},${key},generation FROM d RETURNING generation::text`,
        ),
      );
    });
  });

  r.delete("/snapshots/grants/:id", async (c) => {
    const id = c.req.param("id");
    const uid = requireAuthUser(c).id;
    if (!uuid.safeParse(id).success) throw denied();
    const ids = await c.get("db").transaction(async (tx) => {
      const g = await first<Grant>(
        tx,
        sql`UPDATE snapshot_grants SET revoked_at=coalesce(revoked_at,clock_timestamp()) WHERE grant_id=${id} AND authorizer_user_id=${uid} AND instance_id=${c.get("config").instanceId} RETURNING *`,
      );
      if (!g) throw denied();
      return releaseAttachments(tx, c.get("quota"), g);
    });
    for (const blob of ids) await c.get("quota").confirmPhysicalUnlinkAndRelease(blob);
    return ok(c, { revoked: true });
  });

  r.get("/snapshots/:id/files/:clone", async (c) => {
    const { id, clone } = c.req.param();
    const db = c.get("db");
    const quota = c.get("quota");
    const uid = requireAuthUser(c).id;
    const instance = c.get("config").instanceId;
    if (!uuid.safeParse(clone).success) throw denied();
    // Verify live grant + maintainer outside any DB transaction first.
    await checkLive(db, c, id);
    const lease = await db.transaction(async (tx) => {
      const g = await verifyGrantInTx(tx, instance, uid, id, false);
      const f = await first<FileRow>(
        tx,
        sql`SELECT * FROM snapshot_files JOIN physical_blobs USING(blob_id) WHERE grant_id=${id} AND clone_id=${clone}`,
      );
      if (!f) throw denied();
      return quota.acquireReadLease(tx, g.instance_id, f.auth_domain, f.blob_id);
    });
    if (!lease) throw denied();
    const ext = lease.storagePath.split(".").pop()!;
    const mime: Record<string, string> = {
      pdf: "application/pdf",
      gif: "image/gif",
      webp: "image/webp",
      json: "application/json",
      txt: "text/plain",
    };
    const file = await storedFilePath(c.get("config").uploadDir, {
      id: lease.blobId,
      storagePath: lease.storagePath,
      mimeType: mime[ext] ?? "",
    })
      .then((path) => open(path, "r"))
      .catch(async (e) => {
        await quota.releaseReadLease(lease.leaseId);
        throw e;
      });
    let closed = false;
    let lastCheckedAt = Date.now();
    const aborted = () => void close().catch(() => console.error("Snapshot lease release failed"));
    async function close() {
      if (closed) return;
      closed = true;
      lease!.signal.removeEventListener("abort", aborted);
      try {
        await file.close();
      } finally {
        await quota.releaseReadLease(lease!.leaseId);
      }
    }
    lease.signal.addEventListener("abort", aborted, { once: true });
    if (lease.signal.aborted) {
      await close();
      throw denied();
    }
    const stream = new ReadableStream(
      {
        async pull(controller) {
          try {
            const buf = Buffer.allocUnsafe(SNAPSHOT_STREAM_CHUNK_BYTES);
            const { bytesRead } = await file.read(buf, 0, buf.length, null);
            if (!bytesRead) {
              await close();
              controller.close();
              return;
            }
            // Time-windowed re-verification (outside DB transaction) avoids
            // per-chunk FOR UPDATE & Forgejo HTTP storms while still enforcing
            // prompt revocation during slow downloads.
            const now = Date.now();
            if (now - lastCheckedAt >= recheckMs) {
              await checkLive(db, c, id);
              lastCheckedAt = Date.now();
            }
            lease.signal.throwIfAborted();
            controller.enqueue(buf.subarray(0, bytesRead));
          } catch {
            await close();
            controller.error(denied());
          }
        },
        cancel: close,
      },
      { highWaterMark: 0 },
    );
    return createRawResponse(c, stream, {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Disposition": "attachment",
        "Cache-Control": "private, no-store, max-age=0",
        "X-Accel-Buffering": "no",
      },
    });
  });
  return r;
}

async function releaseAttachments(tx: Tx, quota: StorageQuota, g: Grant) {
  const id = g.grant_id;
  const files = await rows<FileRow>(
    tx,
    sql`SELECT * FROM snapshot_files JOIN physical_blobs USING(blob_id) WHERE grant_id=${id}`,
  );
  for (const f of files)
    await quota.unlinkReference(tx, {
      instanceId: g.instance_id,
      authDomain: f.auth_domain,
      blobId: f.blob_id,
      refKind: "snapshot_baseline",
      refId: id,
    });
  return files.map((f) => f.blob_id);
}

export async function expireSnapshots(db: Tx, quota: StorageQuota, instanceId: string) {
  await db.transaction(async (tx) => {
    const expired = await rows<Grant>(
      tx,
      sql`WITH due AS (
 SELECT grant_id FROM snapshot_grants WHERE instance_id=${instanceId} AND revoked_at IS NULL AND expires_at<=clock_timestamp()
 ORDER BY expires_at LIMIT 50 FOR UPDATE SKIP LOCKED)
 UPDATE snapshot_grants g SET revoked_at=clock_timestamp() FROM due WHERE due.grant_id=g.grant_id RETURNING g.*`,
    );
    for (const g of expired) await releaseAttachments(tx, quota, g);
  });
}
