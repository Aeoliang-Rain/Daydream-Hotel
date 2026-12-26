import { randomUUID } from "node:crypto";
import type {
  ChatEventKind,
  ChatWireEvent,
  ChatWireMessageRecord,
  KeyTransparencyLogEntry,
} from "@daydream/contracts";
import { sql } from "drizzle-orm";
import { z } from "zod";
import type { AppDatabase } from "../../db/index.js";
import { seq, uuid } from "./keys.js";
import { detach, link, protect } from "./media.js";
import {
  type Actor,
  type Services,
  type State,
  type Tx,
  active,
  binary,
  event,
  expired,
  hash,
  jcs,
  lockDevice,
  one,
  requireThat,
  rotate,
  rows,
  signature,
  state,
} from "./state.js";

const post = z
  .object({
    clientMsgId: z.string().regex(/^[a-zA-Z0-9_-]{1,100}$/),
    channelEpochId: seq,
    senderDeviceId: uuid,
    chainStep: z.number().int().min(0).max(2147483647),
    envelopeKind: z.enum(["text", "share_card", "reaction"]),
    cardLocalAppUuid: uuid.nullable().default(null),
    mediaIds: z.array(uuid).max(4).default([]),
    ivBase64: z.string(),
    paddedCiphertextBase64: z.string(),
    ciphertextSha256: z.string(),
    signatureBase64: z.string(),
  })
  .strict();
type Result = { messageId: string; eventSeq: string; createdAt: Date };
export async function send(tx: Tx, a: Actor, s: State, data: unknown, services: Services) {
  const input = post.parse(data);
  const { ivBase64, paddedCiphertextBase64, ciphertextSha256, signatureBase64, ...meta } = input;
  const i = a.instance;
  const u = a.user;
  const d = meta.senderDeviceId;
  const digest = hash(jcs(input));
  const sender = await lockDevice(tx, i, d, u);
  const [prior] = await rows<Result & { digest: string }>(
    tx,
    sql`select message_id as "messageId",event_seq::text as "eventSeq",created_at as "createdAt",request_digest as digest
 from chat_messages where instance_id=${i} and sender_user_id=${u} and client_msg_id=${meta.clientMsgId}`,
  );
  if (prior) {
    requireThat(prior.digest === digest, 409, "CONFLICT_VERSION");
    return { messageId: prior.messageId, eventSeq: prior.eventSeq, createdAt: prior.createdAt };
  }
  requireThat(meta.channelEpochId === s.epoch && !(await expired(tx, s)), 409, "EPOCH_STALE");
  const body = binary(paddedCiphertextBase64);
  binary(ivBase64, 12);
  requireThat(
    body.length >= 272 &&
      body.length <= 32784 &&
      body.length % 256 === 16 &&
      hash(body) === ciphertextSha256,
  );
  const reaction = meta.envelopeKind === "reaction";
  requireThat(
    (meta.envelopeKind === "share_card") === !!meta.cardLocalAppUuid &&
      (meta.envelopeKind === "text" || !meta.mediaIds.length) &&
      new Set(meta.mediaIds).size === meta.mediaIds.length,
  );
  signature(
    sender.identitySignPubKeyBase64,
    "e2ee-sig",
    { aad: { instanceId: i, senderUserId: u, ...meta }, ivBase64, ciphertextSha256 },
    signatureBase64,
  );
  if (meta.cardLocalAppUuid)
    requireThat(
      await services.canLaunch(tx, u, meta.cardLocalAppUuid),
      403,
      "SHARE_FORBIDDEN_UNPUBLISHED",
    );
  const rate = await one<{ n: number }>(
    tx,
    sql`select count(*)::int n from chat_messages where instance_id=${i} and sender_user_id=${u} and (envelope_kind='reaction')=${reaction} and created_at>clock_timestamp()-interval '10 seconds'`,
  );
  requireThat(rate.n < (reaction ? 20 : 8), 429, "RATE_LIMITED");
  const { next } = await one<{ next: number }>(
    tx,
    sql`select coalesce(max(chain_step)+1,0) as next from chat_messages where instance_id=${i} and sender_device_id=${d} and channel_epoch_id=${s.epoch}`,
  );
  requireThat(meta.chainStep - next <= 256, 409, "RATCHET_GAP_EXCEEDED");
  // A device with stock cannot be silently excluded. A replenished device needs the current step.
  const missing = await rows(
    tx,
    sql`select 1 from chat_device_keys r where r.instance_id=${i} and r.device_id<>${d} and r.revoked_at is null
 and not exists(select 1 from chat_epoch_sender_keys k where k.instance_id=r.instance_id and k.channel_epoch_id=${s.epoch} and k.sender_device_id=${d} and k.recipient_device_id=r.device_id)
 and (exists(select 1 from chat_device_prekeys p where p.instance_id=r.instance_id and p.device_id=r.device_id and p.claimed_at is null and p.invalidated_at is null and p.expires_at>now())) limit 1`,
  );
  requireThat(!missing.length, 409, "ROSTER_STALE");
  const id = randomUUID();
  const result = await one<Result>(
    tx,
    sql`insert into chat_messages(instance_id,message_id,event_seq,sender_user_id,sender_device_id,channel_epoch_id,chain_step,client_msg_id,request_digest,envelope_kind,card_local_app_uuid,iv_base64,padded_ciphertext_base64,ciphertext_sha256,signature_base64)
 values(${i},${id},${String(BigInt(s.seq) + 1n)},${u},${d},${s.epoch},${meta.chainStep},${meta.clientMsgId},${digest},${meta.envelopeKind},${meta.cardLocalAppUuid},${ivBase64},${paddedCiphertextBase64},${ciphertextSha256},${signatureBase64})
 returning message_id as "messageId",event_seq::text as "eventSeq",created_at as "createdAt"`,
  );
  await link(tx, a, id, meta.mediaIds, services.quota);
  await event(tx, s, "message_committed", id);
  await tx.execute(
    sql`update chat_channel_epochs set message_count=message_count+1 where instance_id=${i} and channel_epoch_id=${s.epoch}`,
  );
  if (await expired(tx, s)) await rotate(tx, s, false);
  return result;
}
export async function mutate(
  tx: Tx,
  a: Actor,
  s: State,
  id: string,
  op: string,
  data: unknown,
  services: Services,
) {
  const i = a.instance;
  const q = services.quota;
  const m = await one<{
    owner: string;
    timely: boolean;
    pinned: boolean;
    stars: string[];
    card: string | null;
  }>(
    tx,
    sql`select sender_user_id as owner,created_at>=clock_timestamp()-interval '2 minutes' as timely,pinned,stars,card_local_app_uuid as card
 from chat_messages where instance_id=${i} and message_id=${id} and lifecycle_state='active' for update`,
  );
  if (op === "launch-check") {
    requireThat(m.card);
    const slug = await services.canLaunch(tx, a.user, m.card);
    requireThat(slug, 403, "SHARE_FORBIDDEN_UNPUBLISHED");
    return { localAppUuid: m.card, slug };
  }
  const star = op === "star";
  if (star || op === "pin") {
    requireThat(star || a.admin, 403, "FORBIDDEN_ROLE");
    const { active } = z.object({ active: z.boolean() }).strict().parse(data);
    if ((star ? m.stars.includes(a.user) : m.pinned) === active) return {};
    await protect(tx, i, id, star ? "chat_star" : "chat_pin", star ? a.user : "", active, q);
    if (star)
      await tx.execute(
        sql`update chat_messages set stars=case when ${active} then array_append(stars,${a.user}::uuid) else array_remove(stars,${a.user}::uuid) end where message_id=${id}`,
      );
    else await tx.execute(sql`update chat_messages set pinned=${active} where message_id=${id}`);
    await event(tx, s, star ? "message_starred_changed" : "message_pinned_changed", id);
    return {};
  }
  requireThat(op === "recall" || op === "delete");
  const recall = op === "recall";
  requireThat(recall ? a.user === m.owner && m.timely : a.admin, 403, "FORBIDDEN_ROLE");
  if (m.pinned) await protect(tx, i, id, "chat_pin", "", false, q);
  for (const user of m.stars) await protect(tx, i, id, "chat_star", user, false, q);
  const pending = await detach(tx, i, q, id);
  await tx.execute(sql`update chat_messages set lifecycle_state=${recall ? "recalled" : "admin_deleted"},pinned=false,stars='{}',card_local_app_uuid=null,
 iv_base64=null,padded_ciphertext_base64=null,ciphertext_sha256=null,signature_base64=null where message_id=${id}`);
  await event(tx, s, recall ? "message_recalled" : "message_admin_deleted", id);
  return { pending };
}
export interface SharedMessageRecord extends Omit<ChatWireMessageRecord, "starredByMe"> {
  stars: string[];
}

export function messagesRaw(tx: Tx, instanceId: string, filter = sql.empty()) {
  return rows<SharedMessageRecord>(
    tx,
    sql`select m.message_id as "messageId",m.instance_id as "instanceId",m.event_seq::text as "eventSeq",channel_epoch_id::text as "channelEpochId",
 sender_user_id as "senderUserId",sender_device_id as "senderDeviceId",chain_step as "chainStep",client_msg_id as "clientMsgId",envelope_kind as "envelopeKind",
 card_local_app_uuid as "cardLocalAppUuid", pinned, coalesce(stars,'{}'::uuid[]) as stars,lifecycle_state as "lifecycleState",
 iv_base64 as "ivBase64",padded_ciphertext_base64 as "paddedCiphertextBase64",ciphertext_sha256 as "ciphertextSha256",signature_base64 as "signatureBase64",created_at as "createdAt",
 coalesce((select jsonb_agg(jsonb_build_object('mediaId',media_id,'hasThumbnail',thumb_blob is not null,
 'originalStatus',case when orig_blob is null then 'evicted_by_quota' else 'available' end,
 'origCipherSize',orig_size,'origCipherSha256',orig_hash,'thumbCipherSize',thumb_size,'thumbCipherSha256',thumb_hash) order by position)
 from chat_media_uploads u where u.message_id=m.message_id and status='LINKED'),'[]'::jsonb) as "mediaItems"
 from chat_messages m where instance_id=${instanceId} ${filter} order by m.event_seq desc limit 100`,
  );
}

export function personalizeMessage(
  raw: SharedMessageRecord,
  userId: string,
): ChatWireMessageRecord {
  const { stars, ...rest } = raw;
  return {
    ...rest,
    starredByMe: Array.isArray(stars) && stars.includes(userId),
  };
}

export function messages(tx: Tx, a: Actor, filter = sql.empty()) {
  return rows<ChatWireMessageRecord>(
    tx,
    sql`select m.message_id as "messageId",m.instance_id as "instanceId",m.event_seq::text as "eventSeq",channel_epoch_id::text as "channelEpochId",
 sender_user_id as "senderUserId",sender_device_id as "senderDeviceId",chain_step as "chainStep",client_msg_id as "clientMsgId",envelope_kind as "envelopeKind",
 card_local_app_uuid as "cardLocalAppUuid", pinned, ${a.user}::uuid=any(stars) as "starredByMe",lifecycle_state as "lifecycleState",
 iv_base64 as "ivBase64",padded_ciphertext_base64 as "paddedCiphertextBase64",ciphertext_sha256 as "ciphertextSha256",signature_base64 as "signatureBase64",created_at as "createdAt",
 coalesce((select jsonb_agg(jsonb_build_object('mediaId',media_id,'hasThumbnail',thumb_blob is not null,
 'originalStatus',case when orig_blob is null then 'evicted_by_quota' else 'available' end,
 'origCipherSize',orig_size,'origCipherSha256',orig_hash,'thumbCipherSize',thumb_size,'thumbCipherSha256',thumb_hash) order by position)
 from chat_media_uploads u where u.message_id=m.message_id and status='LINKED'),'[]'::jsonb) as "mediaItems"
 from chat_messages m where instance_id=${a.instance} ${filter} order by m.event_seq desc limit 100`,
  );
}
export const snapshot = { isolationLevel: "repeatable read", accessMode: "read only" } as const;
const historyRequest = z.union([
  z.object({ deviceId: uuid, before: seq }).strict(),
  z.object({ deviceId: uuid, messageIds: z.array(uuid).min(1).max(100) }).strict(),
]);

// Each lookup covers a whole archive in one authorized snapshot. Only the server
// can distinguish an absent row from a message outside the most recent page.
export function history(db: AppDatabase, a: Actor, data: unknown) {
  const input = historyRequest.parse(data);
  return db.transaction(async (tx) => {
    await active(tx, a);
    const devices = await rows(
      tx,
      sql`select 1 from chat_device_keys where instance_id=${a.instance}
      and user_id=${a.user} and device_id=${input.deviceId} and revoked_at is null`,
    );
    requireThat(devices.length, 403, "RECIPIENT_REVOKED");
    if ("before" in input)
      return (await messages(tx, a, sql`and m.event_seq < ${input.before}`)).reverse();
    const ids = input.messageIds;
    requireThat(new Set(ids).size === ids.length);
    const records = await messages(
      tx,
      a,
      sql`and m.message_id in (${sql.join(
        ids.map((id) => sql`${id}`),
        sql`,`,
      )})`,
    );
    const byId = new Map(records.map((m) => [m.messageId, m]));
    return ids.map(
      (messageId) =>
        byId.get(messageId) ?? {
          instanceId: a.instance,
          messageId,
          lifecycleState: "not_retained",
        },
    );
  }, snapshot);
}
export function recalibrate(db: AppDatabase, a: Actor) {
  return db.transaction(async (tx) => {
    const s = await state(tx, a.instance, false);
    return {
      instanceId: s.instance,
      snapshotEventSeq: s.seq,
      activeChannelEpochId: s.epoch,
      activeRosterVersion: s.roster,
      latestKtSeq: s.kt,
      latestKtEntrySha256: s.digest,
      messages: (await messages(tx, a)).reverse(),
    };
  }, snapshot);
}
export interface SharedEventRow {
  eventSeq: string;
  eventKind: ChatEventKind;
  channelEpochId: string;
  messageId: string | null;
  mediaId: string | null;
  kt: KeyTransparencyLogEntry | null;
  createdAt: string;
}

export interface SharedEventsBatch {
  records: SharedEventRow[];
  messagesById: Map<string, SharedMessageRecord>;
}

/**
 * Loads up to 32 chat events and batches all referenced messages in ONE single
 * `ANY(...)` query (eliminating N+1 queries) so both HTTP callers and WS fanout
 * can share the exact same query path.
 */
export async function loadEventsShared(
  db: AppDatabase,
  instanceId: string,
  cursor: string,
): Promise<SharedEventsBatch> {
  let after = cursor;
  return db.transaction(async (tx) => {
    const s = await state(tx, instanceId, false);
    requireThat(
      BigInt(after) <= BigInt(s.seq) && BigInt(s.seq) - BigInt(after) <= 1000n,
      409,
      "CURSOR_EXPIRED_RECALIBRATE",
    );
    const records = await rows<SharedEventRow>(
      tx,
      sql`select e.event_seq::text as "eventSeq",e.event_kind as "eventKind",e.channel_epoch_id::text as "channelEpochId",e.message_id as "messageId",media_id as "mediaId",l.entry as kt,e.created_at as "createdAt"
 from chat_events e left join chat_key_transparency_log l using(instance_id,kt_seq) where e.instance_id=${instanceId} and e.event_seq>${after} order by e.event_seq limit 32`,
    );
    for (const record of records) {
      requireThat(
        BigInt(record.eventSeq) === BigInt(after) + 1n,
        409,
        "CURSOR_EXPIRED_RECALIBRATE",
      );
      after = record.eventSeq;
    }
    const messageIds = Array.from(
      new Set(records.map((r) => r.messageId).filter((id): id is string => id !== null)),
    );
    const messagesById = new Map<string, SharedMessageRecord>();
    if (messageIds.length > 0) {
      const idArray = sql`array[${sql.join(
        messageIds.map((id) => sql`${id}::uuid`),
        sql`,`,
      )}]`;
      const loaded = await messagesRaw(tx, instanceId, sql`and m.message_id = any(${idArray})`);
      for (const msg of loaded) messagesById.set(msg.messageId, msg);
    }
    return { records, messagesById };
  }, snapshot);
}

export function materializeEventsForUser(
  batch: SharedEventsBatch,
  userId: string,
): ChatWireEvent[] {
  return batch.records.map(({ messageId, kt, mediaId, ...record }) => {
    const rawMsg = messageId ? batch.messagesById.get(messageId) : undefined;
    return {
      ...record,
      mediaId: mediaId ?? undefined,
      ktEntry: kt ?? undefined,
      targetMessageId: messageId ?? undefined,
      message: rawMsg ? personalizeMessage(rawMsg, userId) : undefined,
    };
  });
}

export async function events(db: AppDatabase, a: Actor, cursor: string) {
  const shared = await loadEventsShared(db, a.instance, cursor);
  return materializeEventsForUser(shared, a.user);
}
