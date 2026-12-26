import { statfs, unlink } from "node:fs/promises";
import type {
  BlobReferenceKey,
  ChatMediaReclaimProvider,
  ExpandQuotaInput,
  FinalizeWriteActuals,
  QuotaBucketKind,
  QuotaReservationReceipt,
  ReserveQuotaInput,
  StorageQuotaService,
  WriteLeaseState,
} from "@daydream/contracts";
import { sql } from "drizzle-orm";
import { type Tx, first, readOwner, rows } from "../../db/index.js";
import { AppException } from "../../lib/http.js";
import { asStorageBucket, normalizeStoragePath, resolveStoredPath } from "../files/paths.js";

type Lease = {
  receipt_id: string;
  instance_id: string;
  user_id: string;
  auth_domain: string;
  bucket: QuotaBucketKind;
  accounting_day: string;
  idempotency_key: string;
  state: WriteLeaseState;
  fencing_token: string;
  original: string;
  thumbnail: string;
  staging: string;
  storage_path: string | null;
  live: boolean;
};
type Pool = {
  reserved: string;
  settled: string;
  pending: string;
  capacity: string;
  thumbs_reserved: string;
  thumbs_settled: string;
  thumbs_pending: string;
};
type BlobRow = {
  blob_id: string;
  instance_id: string;
  auth_domain: string;
  bucket: string;
  storage_path: string;
  byte_length: string;
  content_sha256: string;
  thumbnail: boolean;
  tombstoned: boolean;
  active_readers: number;
  total_ref_count: number;
  protected_ref_count: number;
};
const leaseFields = sql`*,accounting_day::text AS accounting_day,expires_at>clock_timestamp() AS live`;
const bad = () => new AppException("CONFLICT_VERSION", "写租约或物理块状态无效");
function requireValid(v: unknown): asserts v {
  if (!v) throw bad();
}
function bytes(n: number) {
  requireValid(Number.isSafeInteger(n) && n >= 0);
  return n;
}
function receipt(l: Lease): QuotaReservationReceipt {
  const reservedBucketBytes = +l.original + +l.thumbnail;
  return {
    receiptId: l.receipt_id,
    instanceId: l.instance_id,
    userId: l.user_id,
    authDomain: l.auth_domain,
    bucket: l.bucket,
    idempotencyKey: l.idempotency_key,
    fencingToken: String(l.fencing_token),
    accountingDay: l.accounting_day,
    state: l.state,
    reservedOriginalBytes: +l.original,
    reservedThumbnailBytes: +l.thumbnail,
    reservedStagingBytes: +l.staging,
    reservedBucketBytes,
    reservedGlobalBytes: reservedBucketBytes,
    reservedDailyBytes: reservedBucketBytes,
  };
}
const committed = (r: Pool) => BigInt(r.reserved) + BigInt(r.settled ?? 0) + BigInt(r.pending ?? 0);
async function lockGlobal(tx: Tx, id: string) {
  const g = await first<Pool>(
    tx,
    sql`SELECT * FROM global_pool WHERE instance_id=${id} FOR UPDATE`,
  );
  requireValid(g);
  return g;
}
async function lockPools(tx: Tx, id: string, bucket: string, uid: string, day: string) {
  const global = await lockGlobal(tx, id);
  const pool = await first<Pool>(
    tx,
    sql`SELECT * FROM bucket_pool WHERE instance_id=${id} AND bucket=${bucket} FOR UPDATE`,
  );
  const temp = await first<Pool>(
    tx,
    sql`SELECT * FROM staging_transcode_temp WHERE instance_id=${id} FOR UPDATE`,
  );
  await tx.execute(
    sql`INSERT INTO user_daily_quota(instance_id,user_id,accounting_day) VALUES(${id},${uid},${day}) ON CONFLICT DO NOTHING`,
  );
  const daily = await first<Pool>(
    tx,
    sql`SELECT * FROM user_daily_quota WHERE instance_id=${id} AND user_id=${uid} AND accounting_day=${day} FOR UPDATE`,
  );
  requireValid(pool && temp && daily);
  return { global, pool, temp, daily };
}
async function lockedLease(tx: Tx, rid: string) {
  const hint = await first<Lease>(
    tx,
    sql`SELECT ${leaseFields} FROM write_leases WHERE receipt_id=${rid}`,
  );
  requireValid(hint);
  const pools = await lockPools(
    tx,
    hint.instance_id,
    hint.bucket,
    hint.user_id,
    hint.accounting_day,
  );
  const lease = await first<Lease>(
    tx,
    sql`SELECT ${leaseFields} FROM write_leases WHERE receipt_id=${rid} FOR UPDATE`,
  );
  requireValid(lease);
  return { lease, pools };
}
async function change(
  tx: Tx,
  l: Lease,
  reserved: number,
  thumb: number,
  staging: number,
  settled = 0,
  thumbSettled = 0,
  pending = 0,
  thumbPending = 0,
) {
  const id = l.instance_id;
  await tx.execute(
    sql`UPDATE global_pool SET reserved=reserved+${reserved},settled=settled+${settled},pending=pending+${pending} WHERE instance_id=${id}`,
  );
  await tx.execute(sql`UPDATE bucket_pool SET reserved=reserved+${reserved},settled=settled+${settled},pending=pending+${pending},
 thumbs_reserved=thumbs_reserved+${thumb},thumbs_settled=thumbs_settled+${thumbSettled},thumbs_pending=thumbs_pending+${thumbPending}
 WHERE instance_id=${id} AND bucket=${l.bucket}`);
  await tx.execute(
    sql`UPDATE staging_transcode_temp SET reserved=reserved+${staging} WHERE instance_id=${id}`,
  );
  await tx.execute(
    sql`UPDATE user_daily_quota SET reserved=reserved+${reserved + pending},settled=settled+${settled} WHERE instance_id=${id} AND user_id=${l.user_id} AND accounting_day=${l.accounting_day}`,
  );
}
const isProtected = (r: BlobReferenceKey) =>
  ["chat_pin", "chat_star", "snapshot_baseline"].includes(r.refKind);
export function diskPolicy(env: NodeJS.ProcessEnv = process.env) {
  const floor = Number(env.STORAGE_RESERVE_PERCENT ?? 15);
  const warning = Number(env.STORAGE_WARNING_PERCENT ?? Math.max(20, floor));
  if (
    !Number.isInteger(floor) ||
    floor < 1 ||
    floor > 90 ||
    !Number.isInteger(warning) ||
    warning < floor ||
    warning > 99
  )
    throw Error("Invalid STORAGE_RESERVE_PERCENT / STORAGE_WARNING_PERCENT");
  return { floor: BigInt(floor), warning: BigInt(warning) };
}
export class StorageQuota implements StorageQuotaService<Tx> {
  private nextWarning = 0;
  private provider?: ChatMediaReclaimProvider<Tx>;
  constructor(
    private db: Tx,
    private dir: string,
    private timezone = "UTC",
    private disk = () => statfs(dir, { bigint: true }),
    private policy = diskPolicy(),
  ) {}
  private async check(
    p: Awaited<ReturnType<typeof lockPools>>,
    bucket: string,
    o: number,
    t: number,
    s: number,
  ) {
    const { global, pool, temp, daily } = p;
    const sum = BigInt(bytes(bytes(o) + bytes(t)));
    const stage = BigInt(bytes(s));
    requireValid(t <= 20480 && (!t || bucket === "chat_media"));
    if (
      t &&
      BigInt(pool.thumbs_reserved) +
        BigInt(pool.thumbs_pending) +
        BigInt(pool.thumbs_settled) +
        BigInt(t) >
        BigInt(pool.capacity) / 5n
    ) {
      console.warn("THUMBNAIL_QUOTA_EXCEEDED");
      throw new AppException("THUMBNAIL_QUOTA_EXCEEDED", "缩略图空间不足");
    }
    const { blocks, bsize, bavail } = await this.disk();
    const left = bavail * bsize - BigInt(global.reserved) - BigInt(temp.reserved) - sum - stage;
    const total = blocks * bsize;
    if (left * 100n < total * this.policy.warning && Date.now() >= this.nextWarning) {
      this.nextWarning = Date.now() + 60000;
      console.warn("STORAGE_LOW_SPACE", {
        availableBytes: String(left),
        reservePercent: Number(this.policy.floor),
        warningPercent: Number(this.policy.warning),
      });
    }
    if (
      [global, pool, daily].some((r) => committed(r) + sum > BigInt(r.capacity)) ||
      committed(temp) + stage > BigInt(temp.capacity) ||
      total <= 0n ||
      left * 100n < total * this.policy.floor
    )
      throw new AppException("INSUFFICIENT_STORAGE", "写入空间不足");
  }
  async reserveBeforeWrite(tx: Tx, i: ReserveQuotaInput) {
    const {
      instanceId: id,
      userId: uid,
      bucket,
      authDomain,
      idempotencyKey: key,
      worstCaseFinalBytes: o,
      worstCaseThumbnailBytes: t = 0,
      worstCaseStagingBytes: s,
      storagePath,
    } = i;
    requireValid(authDomain && key);
    const storedPath =
      storagePath === undefined
        ? null
        : normalizeStoragePath({
            bucket,
            blobId: key,
            storagePath,
          });
    await lockGlobal(tx, id);
    const old = await first<Lease>(
      tx,
      sql`SELECT ${leaseFields} FROM write_leases WHERE instance_id=${id} AND user_id=${uid} AND idempotency_key=${key}`,
    );
    if (old) {
      requireValid(
        old.live &&
          old.state === "ACTIVE" &&
          old.auth_domain === authDomain &&
          old.bucket === bucket,
      );
      return receipt(old);
    }
    const now = await first<{ day: string }>(
      tx,
      sql`SELECT (clock_timestamp() AT TIME ZONE ${this.timezone})::date::text AS day FROM users WHERE id=${uid} AND instance_id=${id} AND status='active'`,
    );
    requireValid(now);
    const pools = await lockPools(tx, id, bucket, uid, now.day);
    await this.check(pools, bucket, o, t, s);
    const l = await first<Lease>(
      tx,
      sql`INSERT INTO write_leases(instance_id,user_id,auth_domain,bucket,idempotency_key,accounting_day,original,thumbnail,staging,storage_path)
 VALUES(${id},${uid},${authDomain},${bucket},${key},${now.day},${o},${t},${s},${storedPath}) RETURNING ${leaseFields}`,
    );
    requireValid(l);
    await change(tx, l, o + t, t, s);
    return receipt(l);
  }
  async expandReservation(tx: Tx, i: ExpandQuotaInput) {
    const { lease: l, pools } = await lockedLease(tx, i.receiptId);
    const {
      additionalOriginalBytes: o,
      additionalThumbnailBytes: t = 0,
      additionalStagingBytes: s,
    } = i;
    requireValid(
      l.live &&
        l.state === "ACTIVE" &&
        String(l.fencing_token) === i.fencingToken &&
        +l.thumbnail + t <= 20480,
    );
    await this.check(pools, l.bucket, o, t, s);
    await change(tx, l, o + t, t, s);
    const updated = await first<Lease>(
      tx,
      sql`UPDATE write_leases SET original=original+${o},thumbnail=thumbnail+${t},staging=staging+${s} WHERE receipt_id=${i.receiptId} RETURNING ${leaseFields}`,
    );
    requireValid(updated);
    return receipt(updated);
  }
  async finalizeWrite(tx: Tx, rid: string, token: string, a: FinalizeWriteActuals) {
    const { lease: l } = await lockedLease(tx, rid);
    requireValid(l.live && l.state === "ACTIVE" && String(l.fencing_token) === token);
    const settle = async (part: FinalizeWriteActuals["primaryBlob"], thumb: boolean) => {
      if (!part) return 0;
      const { initialRef: r, blobId: id, actualDiskBytes: size, contentSha256: sha } = part;
      const storagePath =
        part.storagePath ??
        (l.bucket === "app_packages"
          ? id
          : l.bucket === "chat_media"
            ? `chat/${id}`
            : (l.storage_path ?? undefined));
      const relativePath =
        l.bucket === "user_files" && !storagePath
          ? normalizeStoragePath({ bucket: l.bucket, blobId: id, storagePath: l.storage_path })
          : normalizeStoragePath({ bucket: l.bucket, blobId: id, storagePath });
      requireValid(
        bytes(size) <= Number(thumb ? l.thumbnail : l.original) &&
          r.instanceId === l.instance_id &&
          r.authDomain === l.auth_domain &&
          /^[a-f0-9]{64}$/.test(sha) &&
          /^[\w-]+$/.test(id),
      );
      if (part.deduplicatedExistingBlob) {
        requireValid(
          await first(
            tx,
            sql`SELECT blob_id FROM physical_blobs WHERE blob_id=${id} AND instance_id=${l.instance_id} AND bucket=${l.bucket}
 AND auth_domain=${l.auth_domain} AND thumbnail=${thumb} AND content_sha256=${sha} AND byte_length=${size} AND storage_path=${relativePath} AND NOT tombstoned FOR UPDATE`,
          ),
        );
      } else {
        await tx.execute(sql`INSERT INTO physical_blobs(blob_id,instance_id,auth_domain,bucket,storage_path,content_sha256,byte_length,thumbnail)
 VALUES(${id},${l.instance_id},${l.auth_domain},${l.bucket},${relativePath},${sha},${size},${thumb})`);
      }
      await this.addReference(tx, { ...r, blobId: id });
      return part.deduplicatedExistingBlob ? 0 : size;
    };
    const o = await settle(a.primaryBlob, false);
    const t = await settle(a.thumbnailBlob, true);
    const sum = +l.original + +l.thumbnail;
    const refund = sum - o - t;
    await change(tx, l, -sum, -Number(l.thumbnail), -Number(l.staging), o + t, t);
    await tx.execute(sql`UPDATE write_leases SET state='RELEASED' WHERE receipt_id=${rid}`);
    return {
      receiptId: rid,
      settledOriginalBytes: o,
      settledThumbnailBytes: t,
      refundedBucketBytes: refund,
      refundedDailyBytes: refund,
      releasedStagingBytes: +l.staging,
    };
  }
  async fenceAndDrainWrite(
    tx: Tx,
    rid: string,
    _reason: "timeout" | "aborted" | "restart_recovery",
  ): Promise<WriteLeaseState> {
    const { lease: l } = await lockedLease(tx, rid);
    if (l.state !== "ACTIVE") return l.state;
    await tx.execute(sql`UPDATE write_leases SET state='FENCED_DRAINING' WHERE receipt_id=${rid}`);
    return "FENCED_DRAINING";
  }
  async confirmDrainedToPendingDelete(tx: Tx, rid: string, token: string) {
    const { lease: l } = await lockedLease(tx, rid);
    requireValid(l.state === "FENCED_DRAINING" && String(l.fencing_token) === token);
    const sum = +l.original + +l.thumbnail;
    await change(tx, l, -sum, -Number(l.thumbnail), 0, 0, 0, sum, +l.thumbnail);
    await tx.execute(
      sql`UPDATE write_leases SET state='PENDING_PHYSICAL_DELETE' WHERE receipt_id=${rid}`,
    );
    await tx.execute(
      sql`INSERT INTO pending_physical_deletes(blob_id,receipt_id) VALUES(${rid},${rid})`,
    );
  }
  async addReference(tx: Tx, r: BlobReferenceKey) {
    const b = await first<BlobRow>(
      tx,
      sql`SELECT * FROM physical_blobs WHERE blob_id=${r.blobId} AND instance_id=${r.instanceId} AND auth_domain=${r.authDomain} AND NOT tombstoned FOR UPDATE`,
    );
    requireValid(b);
    const delta = (await first(
      tx,
      sql`INSERT INTO blob_references VALUES (${r.blobId},${r.refKind},${r.refId}) ON CONFLICT DO NOTHING RETURNING blob_id`,
    ))
      ? 1
      : 0;
    const totalRefCount = b.total_ref_count + delta;
    const protectedRefCount = b.protected_ref_count + (isProtected(r) ? delta : 0);
    await tx.execute(
      sql`UPDATE physical_blobs SET total_ref_count=${totalRefCount},protected_ref_count=${protectedRefCount} WHERE blob_id=${r.blobId}`,
    );
    return { totalRefCount, protectedRefCount };
  }
  async unlinkReference(tx: Tx, r: BlobReferenceKey) {
    await lockGlobal(tx, r.instanceId);
    const b = await first<BlobRow>(
      tx,
      sql`SELECT * FROM physical_blobs WHERE blob_id=${r.blobId} AND instance_id=${r.instanceId} AND auth_domain=${r.authDomain} FOR UPDATE`,
    );
    requireValid(b);
    const delta = (await first(
      tx,
      sql`DELETE FROM blob_references WHERE blob_id=${r.blobId} AND ref_kind=${r.refKind} AND ref_id=${r.refId} RETURNING blob_id`,
    ))
      ? 1
      : 0;
    const totalRefCount = b.total_ref_count - delta;
    const protectedRefCount = b.protected_ref_count - (isProtected(r) ? delta : 0);
    const tombstoned = totalRefCount === 0 && protectedRefCount === 0;
    await tx.execute(
      sql`UPDATE physical_blobs SET total_ref_count=${totalRefCount},protected_ref_count=${protectedRefCount},tombstoned=${tombstoned} WHERE blob_id=${r.blobId}`,
    );
    if (tombstoned && !b.tombstoned) {
      const n = +b.byte_length;
      const t = b.thumbnail ? n : 0;
      await tx.execute(
        sql`UPDATE global_pool SET settled=settled-${n},pending=pending+${n} WHERE instance_id=${r.instanceId}`,
      );
      await tx.execute(
        sql`UPDATE bucket_pool SET settled=settled-${n},pending=pending+${n},thumbs_settled=thumbs_settled-${t},thumbs_pending=thumbs_pending+${t} WHERE instance_id=${r.instanceId} AND bucket=${b.bucket}`,
      );
      await tx.execute(sql`INSERT INTO pending_physical_deletes(blob_id) VALUES(${r.blobId})`);
    }
    return { tombstoned, totalRefCount, protectedRefCount };
  }
  async acquireReadLease(tx: Tx, instance: string, domain: string, id: string) {
    const b = await first<BlobRow>(
      tx,
      sql`UPDATE physical_blobs SET active_readers=active_readers+1 WHERE instance_id=${instance} AND auth_domain=${domain} AND blob_id=${id} AND NOT tombstoned RETURNING *`,
    );
    if (!b) return null;
    const owner = await readOwner(this.db);
    owner.signal.throwIfAborted();
    const l = await first<{ lease_id: string }>(
      tx,
      sql`INSERT INTO read_leases(blob_id, owner_generation) VALUES(${id},${owner.generation}) RETURNING lease_id`,
    );
    return {
      leaseId: l!.lease_id,
      signal: owner.signal,
      blobId: id,
      storagePath: b.storage_path,
      byteLength: +b.byte_length,
      bucket: b.bucket as QuotaBucketKind,
    };
  }
  async releaseReadLease(leaseId: string) {
    const unlinkBlobId = await this.db.transaction(async (tx) => {
      const r = await first<{ blob_id: string }>(
        tx,
        sql`DELETE FROM read_leases WHERE lease_id=${leaseId} RETURNING blob_id`,
      );
      if (!r) return undefined;
      const blob = await first<{ tombstoned: boolean; active_readers: number }>(
        tx,
        sql`UPDATE physical_blobs SET active_readers=active_readers-1 WHERE blob_id=${r.blob_id} RETURNING tombstoned, active_readers`,
      );
      return blob?.tombstoned && blob.active_readers === 0 ? r.blob_id : undefined;
    });
    if (unlinkBlobId) await this.confirmPhysicalUnlinkAndRelease(unlinkBlobId);
  }
  async confirmPhysicalUnlinkAndRelease(id: string) {
    return this.db.transaction(async (tx) => {
      const unchanged = { settled: false, releasedBytes: 0 };
      const p = await first<{ receipt_id: string | null }>(
        tx,
        sql`SELECT * FROM pending_physical_deletes WHERE blob_id=${id} AND settled_at IS NULL FOR UPDATE`,
      );
      if (!p) return unchanged;
      let n: number;
      let t: number;
      let instance: string;
      let bucket: string;
      let rawPath: string | null = null;
      let blobId = id;
      let lease: Lease | undefined;
      if (p.receipt_id) {
        lease = (await lockedLease(tx, p.receipt_id)).lease;
        requireValid(lease.state === "PENDING_PHYSICAL_DELETE");
        instance = lease.instance_id;
        bucket = lease.bucket;
        t = +lease.thumbnail;
        n = +lease.original + t;
        rawPath = lease.storage_path;
      } else {
        const hint = await first<BlobRow>(
          tx,
          sql`SELECT * FROM physical_blobs WHERE blob_id=${id}`,
        );
        requireValid(hint);
        instance = hint.instance_id;
        bucket = hint.bucket;
        await lockGlobal(tx, instance);
        const b = await first<BlobRow>(
          tx,
          sql`SELECT * FROM physical_blobs WHERE blob_id=${id} FOR UPDATE`,
        );
        requireValid(b?.tombstoned && !b.total_ref_count && !b.protected_ref_count);
        if (b.active_readers) return unchanged;
        n = +b.byte_length;
        t = b.thumbnail ? n : 0;
        rawPath = b.storage_path;
        blobId = b.blob_id;
      }
      // 租约级 chat_media 待删行的物理文件由 chat/media.ts 统一 unlink，quota 只结算账目；
      // blob 级待删行按独立 blob id 走 helper 删除（含 chat/<id>）。
      if (!(lease && bucket === "chat_media")) {
        requireValid(rawPath);
        if (bucket === "user_files") {
          requireValid(/^\d{4}-(?:0[1-9]|1[0-2])\/[\w-]+\.[a-z0-9]+$/.test(rawPath));
          const slash = rawPath.indexOf("/");
          const filename = rawPath.slice(slash + 1);
          requireValid(filename.length > 0 && filename.includes("."));
          blobId = filename.slice(0, filename.lastIndexOf("."));
        }
        if (bucket === "app_packages") {
          requireValid(/^[\w-]{1,200}$/.test(rawPath));
          blobId = rawPath;
        }
        const target = await resolveStoredPath({
          uploadDir: this.dir,
          bucket: asStorageBucket(bucket),
          blobId,
          storagePath: bucket === "chat_media" && rawPath === id ? undefined : rawPath,
        });
        await unlink(target).catch(missing);
      }
      if (lease) {
        await change(tx, lease, 0, 0, -Number(lease.staging), 0, 0, -n, -t);
        await tx.execute(sql`UPDATE write_leases SET state='RELEASED' WHERE receipt_id=${id}`);
      } else {
        await tx.execute(
          sql`UPDATE global_pool SET pending=pending-${n} WHERE instance_id=${instance}`,
        );
        await tx.execute(
          sql`UPDATE bucket_pool SET pending=pending-${n},thumbs_pending=thumbs_pending-${t} WHERE instance_id=${instance} AND bucket=${bucket}`,
        );
      }
      await tx.execute(
        sql`UPDATE pending_physical_deletes SET settled_at=clock_timestamp() WHERE blob_id=${id}`,
      );
      return { settled: true, releasedBytes: n + (lease ? +lease.staging : 0) };
    });
  }
  // An upload holds this advisory lock until its last filesystem operation settles.
  // Expired writers from other services require their own drain acknowledgement.
  async writeReservedFile(receipt: QuotaReservationReceipt, write: () => Promise<void>) {
    await this.db.transaction(async (tx) => {
      const id = receipt.receiptId;
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${id},1))`);
      requireValid(
        await first(
          tx,
          sql`SELECT 1 FROM write_leases WHERE receipt_id=${id} AND fencing_token=${receipt.fencingToken} AND state='ACTIVE' AND expires_at>clock_timestamp() FOR SHARE`,
        ),
      );
      await write();
    });
  }
  async recover(instanceId: string) {
    const local = await readOwner(this.db);
    // Only the end of the dedicated session releases the generation lock.
    // DELETE RETURNING arbitrates simultaneous close, cancellation and recovery.
    await this.db.transaction(async (tx) => {
      await tx.execute(sql`WITH abandoned AS (
        SELECT r.lease_id FROM read_leases r JOIN physical_blobs b USING(blob_id)
        WHERE b.instance_id=${instanceId}
          AND r.owner_generation<>${local.generation}
          AND pg_try_advisory_xact_lock(hashtextextended(r.owner_generation::text,2))
        ORDER BY r.lease_id LIMIT 50 FOR UPDATE OF r SKIP LOCKED
      ), removed AS (
        DELETE FROM read_leases WHERE lease_id IN (SELECT lease_id FROM abandoned) RETURNING blob_id
      ), totals AS (
        SELECT blob_id,count(*) AS n FROM removed GROUP BY blob_id
      )
      UPDATE physical_blobs b SET active_readers=active_readers-t.n
      FROM totals t WHERE t.blob_id=b.blob_id`);
    });
    const expired = await rows<{ receipt_id: string; fencing_token: string }>(
      this.db,
      sql`SELECT receipt_id, fencing_token::text FROM write_leases
      WHERE instance_id=${instanceId} AND bucket IN ('user_files','app_packages') AND storage_path IS NOT NULL AND state IN ('ACTIVE','FENCED_DRAINING')
      AND expires_at<=clock_timestamp() ORDER BY expires_at LIMIT 50`,
    );
    for (const { receipt_id: id, fencing_token: token } of expired) {
      await this.db.transaction(async (tx) => {
        const idle = await first(
          tx,
          sql`SELECT 1 WHERE pg_try_advisory_xact_lock(hashtextextended(${id},1))`,
        );
        if (idle && (await this.fenceAndDrainWrite(tx, id, "timeout")) === "FENCED_DRAINING")
          await this.confirmDrainedToPendingDelete(tx, id, token);
      });
    }
    const pending = await rows<{ blob_id: string }>(
      this.db,
      sql`SELECT p.blob_id FROM pending_physical_deletes p
     LEFT JOIN write_leases l ON p.receipt_id=l.receipt_id LEFT JOIN physical_blobs b ON p.blob_id=b.blob_id
     WHERE p.settled_at IS NULL AND (l.instance_id=${instanceId} OR b.instance_id=${instanceId} AND b.active_readers=0)
     ORDER BY p.created_at LIMIT 50`,
    );
    for (const { blob_id } of pending) await this.confirmPhysicalUnlinkAndRelease(blob_id);
  }
  registerChatReclaimProvider(p: ChatMediaReclaimProvider<Tx>) {
    this.provider = p;
  }
  async reclaimChatMediaIfNeeded(instanceId: string) {
    const result = {
      evictedCount: 0,
      unlinkedBlobIds: [] as string[],
      physicallyReleasedBytes: 0,
      haltedZeroProgress: false,
    };
    const level = async () => {
      const p = await first<Pool>(
        this.db,
        sql`SELECT * FROM bucket_pool WHERE instance_id=${instanceId} AND bucket='chat_media'`,
      );
      requireValid(p);
      return (+p.settled + +p.pending) / +p.capacity;
    };
    if ((await level()) < 0.9) return result;
    while ((await level()) > 0.8) {
      const ids = await this.db.transaction(async (tx) => {
        await lockGlobal(tx, instanceId);
        const batch =
          (await this.provider?.selectAndMarkEvictableOriginals(tx, instanceId, 50)) ?? [];
        requireValid(batch.length <= 50);
        const ids = [];
        for (const item of batch) {
          const b = await first<BlobRow>(
            tx,
            sql`SELECT * FROM physical_blobs WHERE instance_id=${instanceId} AND bucket='chat_media' AND NOT thumbnail AND blob_id=${item.originalBlobId}`,
          );
          if (!b) continue;
          const r = await this.unlinkReference(tx, {
            instanceId,
            authDomain: b.auth_domain,
            blobId: b.blob_id,
            refKind: "chat_original",
            refId: item.mediaId,
          });
          if (r.tombstoned) ids.push(b.blob_id);
        }
        result.evictedCount += batch.length;
        return ids;
      });
      let freed = 0;
      for (const id of ids) {
        const r = await this.confirmPhysicalUnlinkAndRelease(id);
        if (r.settled) result.unlinkedBlobIds.push(id);
        freed += r.releasedBytes;
      }
      if (!freed) {
        result.haltedZeroProgress = true;
        console.warn("Chat media reclamation made no progress");
        break;
      }
      result.physicallyReleasedBytes += freed;
    }
    return result;
  }
}
function missing(error: NodeJS.ErrnoException) {
  if (error.code !== "ENOENT") throw error;
}
