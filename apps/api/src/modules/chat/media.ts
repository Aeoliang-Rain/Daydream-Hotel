import { createHash, randomUUID } from "node:crypto";
import { createReadStream } from "node:fs";
import { lstat, mkdir, open, unlink } from "node:fs/promises";
import { dirname } from "node:path";
import type {
  BlobRefKind,
  ChatMediaReclaimProvider,
  StorageQuotaService,
} from "@daydream/contracts";
import { sql } from "drizzle-orm";
import type { AppDatabase } from "../../db/index.js";
import { downloadStream } from "../files/index.js";
import { resolveStoredPath } from "../files/paths.js";
import {
  type Actor,
  type State,
  type Tx,
  active,
  event,
  one,
  requireThat,
  rows,
  state,
} from "./state.js";
export type Quota = StorageQuotaService<Tx>;
type Media = {
  media_id: string;
  orig_blob: string | null;
  thumb_blob: string | null;
  message_id: string;
  user_id: string;
  status: string;
  orig_size: number;
  thumb_size: number;
  orig_hash: string;
  thumb_hash: string | null;
  expires_at: Date;
  receipt_id: string;
  fencing_token: string;
};
const receipt = (m: Media) => ({
  mediaId: m.media_id,
  origCipherSize: m.orig_size,
  thumbCipherSize: m.thumb_size,
  origCipherSha256: m.orig_hash,
  thumbCipherSha256: m.thumb_hash,
  expiresAt: m.expires_at,
});
const domain = (i: string) => `chat:${i}`;
function ref(instanceId: string, blobId: string, refKind: BlobRefKind, refId: string) {
  return { instanceId, blobId, refId, refKind, authDomain: domain(instanceId) };
}
export async function upload(db: AppDatabase, a: Actor, req: Request, uploadDir: string, q: Quota) {
  const i = a.instance;
  const u = a.user;
  const key = req.headers.get("X-Daydream-Idempotency-Key");
  const declare = /^orig=(\d{1,8});thumb=(\d{1,5})$/.exec(
    req.headers.get("X-Daydream-Media-Declare") ?? "",
  );
  requireThat(
    req.headers.get("content-type") === "application/octet-stream" &&
      key &&
      /^[\w-]{1,100}$/.test(key) &&
      declare &&
      req.body,
  );
  const orig = Number(declare[1]);
  const thumb = Number(declare[2]);
  const size = orig + thumb;
  requireThat(
    orig >= 28 &&
      orig <= (thumb ? 4194304 : 10485788) &&
      (thumb === 0 || (thumb >= 28 && thumb <= 20480)) &&
      size + 14 <= 11534336,
    413,
    "PAYLOAD_TOO_LARGE",
  );
  const length = req.headers.get("content-length");
  requireThat(length === null || Number(length) === size + 14);
  const mediaId = randomUUID();
  const original = randomUUID();
  const thumbnail = thumb ? randomUUID() : null;
  const start = await db.transaction(async (tx) => {
    const existingState = await rows(
      tx,
      sql`select 1 from chat_instance_state where instance_id=${i}`,
    );
    if (!existingState.length) await state(tx, i, true);
    await active(tx, a);
    const [prior] = await rows<Media>(
      tx,
      sql`select * from chat_media_uploads where instance_id=${i} and user_id=${u} and upload_key=${key}`,
    );
    if (prior) {
      requireThat(
        ["STAGED_UNLINKED", "LINKED"].includes(prior.status) &&
          prior.orig_size === orig &&
          prior.thumb_size === thumb,
        409,
        "CONFLICT_VERSION",
      );
      return { prior };
    }
    const lease = await q.reserveBeforeWrite(tx, {
      instanceId: i,
      userId: u,
      authDomain: domain(i),
      bucket: "chat_media",
      idempotencyKey: key,
      worstCaseFinalBytes: orig,
      worstCaseThumbnailBytes: thumb,
      worstCaseStagingBytes: size,
    });
    requireThat(lease.state === "ACTIVE", 409, "CONFLICT_VERSION");
    await tx.execute(sql`insert into chat_media_uploads(instance_id,user_id,media_id,upload_key,status,expires_at,orig_blob,thumb_blob,orig_size,thumb_size,receipt_id,fencing_token)
 values(${i},${u},${mediaId},${key},'WRITING',now()+interval '10 minutes',${original},${thumbnail},${orig},${thumb},${lease.receiptId},${lease.fencingToken})`);
    return { lease };
  });
  const reader = req.body.getReader();
  const head = Buffer.alloc(14);
  const abort = () => {
    void reader.cancel().catch(() => {});
  };
  const deadline = AbortSignal.timeout(120000);
  req.signal.addEventListener("abort", abort, { once: true });
  deadline.addEventListener("abort", abort, { once: true });
  const files = [] as Awaited<ReturnType<typeof open>>[];
  const paths: string[] = [];
  const hashes = [createHash("sha256"), createHash("sha256")] as const;
  let n = 0;
  try {
    for (;;) {
      req.signal.throwIfAborted();
      deadline.throwIfAborted();
      const { done, value } = await reader.read();
      req.signal.throwIfAborted();
      deadline.throwIfAborted();
      if (done) break;
      requireThat(n + value.length <= size + 14, 413, "PAYLOAD_TOO_LARGE");
      let pos = 0;
      if (n < 14) {
        pos = Math.min(14 - n, value.length);
        head.set(value.subarray(0, pos), n);
        n += pos;
        if (n === 14) {
          requireThat(
            head.subarray(0, 5).equals(Buffer.from("DHCM1")) &&
              head[5] === (thumb ? 1 : 0) &&
              head.readUInt32BE(6) === orig &&
              head.readUInt32BE(10) === thumb,
          );
          if (start.lease) {
            for (const id of [original, thumbnail])
              if (id) {
                const path = await resolveStoredPath({
                  uploadDir,
                  bucket: "chat_media",
                  blobId: id,
                  storagePath: `chat/${id}`,
                });
                await mkdir(dirname(path), { recursive: true });
                files.push(await open(path, "wx", 0o600));
                paths.push(path);
              }
          }
        }
      }
      while (pos < value.length) {
        const index = n < 14 + orig ? 0 : 1;
        const block = value.subarray(
          pos,
          pos + Math.min(value.length - pos, 14 + (index ? size : orig) - n),
        );
        hashes[index].update(block);
        const file = files[index];
        if (file) await file.writeFile(block);
        n += block.length;
        pos += block.length;
      }
    }
    requireThat(n === size + 14);
    for (const file of files) await file.close();
    const first = hashes[0].digest("hex");
    const second = thumb ? hashes[1].digest("hex") : null;
    if (start.prior) {
      requireThat(
        first === start.prior.orig_hash && second === start.prior.thumb_hash,
        409,
        "CONFLICT_VERSION",
      );
      return receipt(start.prior);
    }
    const { receiptId, fencingToken } = start.lease;
    return await db.transaction(async (tx) => {
      await active(tx, a);
      const row = await one<Media>(
        tx,
        sql`update chat_media_uploads set status='STAGED_UNLINKED',expires_at=now()+interval '10 minutes',orig_hash=${first},thumb_hash=${second} where media_id=${mediaId} and status='WRITING' returning *`,
      );
      const blob = (blobId: string, actualDiskBytes: number, contentSha256: string) => ({
        blobId,
        actualDiskBytes,
        contentSha256,
        deduplicatedExistingBlob: false,
        storagePath: `chat/${blobId}`,
        initialRef: {
          instanceId: i,
          authDomain: domain(i),
          refKind: "chat_staged_upload" as const,
          refId: mediaId,
        },
      });
      await q.finalizeWrite(tx, receiptId, fencingToken, {
        primaryBlob: blob(original, orig, first),
        thumbnailBlob: thumbnail && second ? blob(thumbnail, thumb, second) : undefined,
      });
      return receipt(row);
    });
  } catch (error) {
    abort();
    const lease = start.lease;
    try {
      if (lease)
        await db.transaction((tx) =>
          q.fenceAndDrainWrite(tx, lease.receiptId, deadline.aborted ? "timeout" : "aborted"),
        );
    } finally {
      await Promise.allSettled(files.map((f) => f.close()));
    }
    if (lease) {
      for (const path of paths) await unlink(path);
      await db.transaction(async (tx) => {
        await q.confirmDrainedToPendingDelete(tx, lease.receiptId, lease.fencingToken);
        await tx.execute(
          sql`delete from chat_media_uploads where media_id=${mediaId} and status='WRITING'`,
        );
      });
    }
    throw error;
  } finally {
    req.signal.removeEventListener("abort", abort);
    deadline.removeEventListener("abort", abort);
    reader.releaseLock();
  }
}
// A writer has a two-minute deadline. Reap abandoned reservations only after the lease is fenced.
export async function recoverWrites(tx: Tx, i: string, uploadDir: string, q: Quota) {
  const abandoned = await rows<Media>(
    tx,
    sql`select * from chat_media_uploads where instance_id=${i} and status='WRITING' and expires_at<now() order by expires_at limit 50 for update`,
  );
  for (const row of abandoned) {
    await q.fenceAndDrainWrite(tx, row.receipt_id, "restart_recovery");
    for (const id of [row.orig_blob, row.thumb_blob])
      if (id)
        await unlink(
          await resolveStoredPath({
            uploadDir,
            bucket: "chat_media",
            blobId: id,
            storagePath: `chat/${id}`,
          }),
        ).catch((error) => {
          if (error.code !== "ENOENT") throw error;
        });
    await q.confirmDrainedToPendingDelete(tx, row.receipt_id, row.fencing_token);
    await tx.execute(
      sql`delete from chat_media_uploads where media_id=${row.media_id} and status='WRITING'`,
    );
  }
}
export async function link(tx: Tx, a: Actor, id: string, media: string[], q: Quota) {
  for (const [pos, m] of media.entries()) {
    const row = await one<Media>(
      tx,
      sql`update chat_media_uploads set status='LINKED',message_id=${id},position=${pos}
 where instance_id=${a.instance} and media_id=${m} and user_id=${a.user} and status='STAGED_UNLINKED' and expires_at>clock_timestamp() returning *`,
    );
    for (const blob of [row.orig_blob, row.thumb_blob])
      if (blob) {
        await q.addReference(
          tx,
          ref(a.instance, blob, blob === row.orig_blob ? "chat_original" : "chat_thumbnail", m),
        );
        await q.unlinkReference(tx, ref(a.instance, blob, "chat_staged_upload", m));
      }
  }
}
export async function protect(
  tx: Tx,
  i: string,
  id: string,
  kind: "chat_pin" | "chat_star",
  by: string,
  on: boolean,
  q: Quota,
) {
  for (const row of await rows<Media>(
    tx,
    sql`select * from chat_media_uploads where instance_id=${i} and message_id=${id} and status='LINKED' for update`,
  )) {
    for (const blob of [row.orig_blob, row.thumb_blob])
      if (blob) {
        const r = ref(i, blob, kind, by ? `${row.media_id}:${by}` : row.media_id);
        if (on) await q.addReference(tx, r);
        else await q.unlinkReference(tx, r);
      }
  }
}
export async function detach(tx: Tx, i: string, q: Quota, messageId?: string) {
  const items = await rows<Media>(
    tx,
    sql`update chat_media_uploads set status='DELETED',message_id=null where instance_id=${i} and
 ${messageId ? sql`message_id=${messageId} and status='LINKED'` : sql`status='STAGED_UNLINKED' and expires_at<=now()`} returning *`,
  );
  const pending: string[] = [];
  for (const row of items) {
    for (const blob of [row.orig_blob, row.thumb_blob])
      if (blob) {
        const kind = messageId
          ? blob === row.orig_blob
            ? "chat_original"
            : "chat_thumbnail"
          : "chat_staged_upload";
        const result = await q.unlinkReference(tx, ref(i, blob, kind, row.media_id));
        if (result.tombstoned) pending.push(blob);
      }
  }
  return pending;
}
export function reclaimProvider(q: Quota): ChatMediaReclaimProvider<Tx> {
  return {
    async selectAndMarkEvictableOriginals(tx, i, limit) {
      const s = await state(tx, i);
      const candidates = await rows<Media>(
        tx,
        sql`select u.* from chat_media_uploads u join chat_messages m using(message_id)
 where u.instance_id=${i} and u.status='LINKED' and u.orig_blob is not null and m.lifecycle_state='active' and not m.pinned and cardinality(m.stars)=0
 order by m.event_seq,u.position limit ${Math.min(50, Math.max(0, limit))} for update of u,m`,
      );
      const result = [];
      for (const row of candidates) {
        if (!row.orig_blob) continue;
        await tx.execute(
          sql`update chat_media_uploads set orig_blob=null where media_id=${row.media_id}`,
        );
        await q.unlinkReference(tx, ref(i, row.orig_blob, "chat_original", row.media_id));
        await event(tx, s, "media_original_evicted", row.message_id, row.media_id);
        result.push({
          messageId: row.message_id,
          mediaId: row.media_id,
          originalBlobId: row.orig_blob,
          reason: "oldest_unprotected_original" as const,
        });
      }
      return result;
    },
  };
}
export async function download(
  db: AppDatabase,
  a: Actor,
  m: string,
  thumb: boolean,
  q: Quota,
  uploadDir: string,
  requestSignal?: AbortSignal,
) {
  const lease = await db.transaction(async (tx) => {
    const row = await one<Media>(
      tx,
      sql`select * from chat_media_uploads where instance_id=${a.instance} and media_id=${m} and
 (status='LINKED' or (status='STAGED_UNLINKED' and user_id=${a.user} and expires_at>now())) for share`,
    );
    const blob = thumb ? row.thumb_blob : row.orig_blob;
    requireThat(blob, 410, "RESOURCE_NOT_FOUND");
    return q.acquireReadLease(tx, a.instance, domain(a.instance), blob);
  });
  requireThat(lease, 410, "RESOURCE_NOT_FOUND");
  let streamStarted = false;
  try {
    const path = await resolveStoredPath({
      uploadDir,
      bucket: "chat_media",
      blobId: lease.blobId,
      storagePath:
        lease.storagePath === lease.blobId || !lease.storagePath ? undefined : lease.storagePath,
    });
    const st = await lstat(path);
    requireThat(st.isFile() && st.size === lease.byteLength);
    const leaseSignal =
      "signal" in lease && lease.signal instanceof AbortSignal ? lease.signal : undefined;
    const nodeStream = createReadStream(path, leaseSignal ? { signal: leaseSignal } : undefined);
    streamStarted = true;
    nodeStream.once(
      "close",
      () =>
        void q
          .releaseReadLease(lease.leaseId)
          .catch(() => console.error("Chat media read lease release failed")),
    );
    const signals = [requestSignal, leaseSignal].filter((s): s is AbortSignal => s !== undefined);
    const abortSignal =
      signals.length > 1 ? AbortSignal.any(signals) : (signals[0] ?? new AbortController().signal);
    const webStream = downloadStream(nodeStream, abortSignal);
    return new Response(webStream, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(st.size),
        "Cache-Control": "private, no-store",
        "Content-Disposition": "attachment",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
      },
    });
  } catch (error) {
    if (!streamStarted) {
      await q.releaseReadLease(lease.leaseId);
    }
    throw error;
  }
}
