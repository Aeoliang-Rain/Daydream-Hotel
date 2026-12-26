import type { ChatSignedPreKeyRecord, SealedEpochSenderKeyEnvelope } from "@daydream/contracts";
import { sql } from "drizzle-orm";
import { z } from "zod";
import {
  type Actor,
  type State,
  type Tx,
  binary,
  expired,
  hash,
  lockDevice,
  logDevice,
  one,
  requireThat,
  rotate,
  rows,
  signature,
} from "./state.js";

export const uuid = z
  .string()
  .uuid()
  .regex(/^[a-f0-9-]+$/);
export const seq = z.string().regex(/^(0|[1-9]\d{0,17})$/);
const keyId = z.number().int().nonnegative().max(2147483647);
const signed = z
  .object({
    preKeyId: keyId,
    preKeyKind: z.literal("one_time"),
    preKeyDhPubKeyBase64: z.string(),
    issuedAt: z.string().datetime(),
    expiresAt: z.string().datetime(),
    preKeySignatureBase64: z.string(),
  })
  .strict();
const registration = z
  .object({
    deviceId: uuid.regex(/^.{14}4.{3}-[89ab]/),
    identityDhPubKeyBase64: z.string(),
    identitySignPubKeyBase64: z.string(),
    preKeys: z.array(signed).min(1).max(128),
  })
  .strict();
export const versions = z
  .object({ channelEpochId: seq, rosterVersion: seq, senderDeviceId: uuid })
  .strict();
const envelope = versions
  .extend({
    senderUserId: uuid,
    instanceId: z.string(),
    recipientDeviceId: uuid,
    recipientUserId: uuid,
    recipientPreKeyId: keyId,
    preKeyKind: z.literal("one_time"),
    encBase64: z.string(),
    sealedChainKeyBase64: z.string(),
    sealedChainKeySha256: z.string(),
    senderSignatureBase64: z.string(),
  })
  .strict();

export async function remaining(tx: Tx, i: string, d: string) {
  return (
    await one<{ n: number }>(
      tx,
      sql`select count(*)::int as n from chat_device_prekeys where instance_id=${i} and device_id=${d} and claimed_at is null and invalidated_at is null and expires_at>clock_timestamp()`,
    )
  ).n;
}

export async function register(tx: Tx, a: Actor, s: State, data: unknown, initial: boolean) {
  const { preKeys, ...device } = registration.parse(data);
  const { deviceId: d, identityDhPubKeyBase64: dh, identitySignPubKeyBase64: pk } = device;
  const i = a.instance;
  const u = a.user;
  requireThat(binary(dh, 32).some(Boolean) && binary(pk, 32).some(Boolean) && dh !== pk);
  if (initial) {
    requireThat(preKeys.length === 128);
    await tx.execute(
      sql`insert into chat_device_keys(instance_id,user_id,device_id,identity_dh_pub_key_base64,identity_sign_pub_key_base64) values(${i},${u},${d},${dh},${pk})`,
    );
  } else {
    const known = await lockDevice(tx, i, d, u);
    requireThat(known.identityDhPubKeyBase64 === dh && known.identitySignPubKeyBase64 === pk);
    requireThat((await remaining(tx, i, d)) + preKeys.length <= 128, 409, "CONFLICT_VERSION");
  }
  const now = Date.now();
  for (const p of preKeys) {
    const { preKeySignatureBase64, ...record } = p;
    requireThat(
      binary(p.preKeyDhPubKeyBase64, 32).some(Boolean) &&
        p.preKeyDhPubKeyBase64 !== dh &&
        Date.parse(p.issuedAt) <= now + 60000 &&
        Date.parse(p.expiresAt) > Math.max(now, Date.parse(p.issuedAt)),
    );
    signature(
      pk,
      "prekey",
      { deviceId: d, identityDhPubKeyBase64: dh, instanceId: i, userId: u, ...record },
      preKeySignatureBase64,
    );
  }
  await tx.execute(sql`insert into chat_device_prekeys(instance_id,device_id,pre_key_id,pre_key_kind,public_key,signed_record,expires_at)
 select ${i},${d},(p->>'preKeyId')::int,'one_time',p->>'preKeyDhPubKeyBase64',p,(p->>'expiresAt')::timestamptz from jsonb_array_elements(${JSON.stringify(preKeys)}::jsonb) p`);
  await logDevice(tx, s, u, initial ? "register_device" : "replenish_prekeys", device);
  if (initial) await rotate(tx, s, true);
  return { deviceId: d, remaining: await remaining(tx, i, d) };
}

export interface ClaimOptions {
  deduplicate?: boolean;
  expectedSenderDeviceId?: string;
}

export async function claim(tx: Tx, a: Actor, s: State, data: unknown, options: ClaimOptions = {}) {
  const {
    senderDeviceId,
    channelEpochId,
    rosterVersion,
    recipientDeviceId: d,
  } = versions.extend({ recipientDeviceId: uuid }).parse(data);
  // A device must never claim its own one-time prekeys.
  requireThat(senderDeviceId !== d, 400, "VALIDATION_FAILED");
  if (options.expectedSenderDeviceId !== undefined) {
    requireThat(senderDeviceId === options.expectedSenderDeviceId, 403, "FORBIDDEN_ROLE");
  }
  requireThat(s.roster === rosterVersion, 409, "ROSTER_STALE");
  requireThat(s.epoch === channelEpochId && !(await expired(tx, s)), 409, "EPOCH_STALE");
  const i = a.instance;
  // Acquire device locks in deterministic order to avoid AB-BA deadlocks.
  let recipient: Awaited<ReturnType<typeof lockDevice>>;
  if (senderDeviceId < d) {
    await lockDevice(tx, i, senderDeviceId, a.user);
    recipient = await lockDevice(tx, i, d);
  } else {
    recipient = await lockDevice(tx, i, d);
    await lockDevice(tx, i, senderDeviceId, a.user);
  }

  if (options.deduplicate) {
    const delivered = await rows(
      tx,
      sql`select 1 from chat_epoch_sender_keys
 where instance_id=${i} and channel_epoch_id=${s.epoch} and sender_device_id=${senderDeviceId} and recipient_device_id=${d} limit 1`,
    );
    requireThat(delivered.length === 0, 409, "CONFLICT_VERSION");

    // Idempotently return the already-claimed unused prekey for this
    // (instance, epoch, sender, recipient) tuple instead of burning stock.
    const [existing] = await rows<{ claimedPreKey: ChatSignedPreKeyRecord }>(
      tx,
      sql`select signed_record as "claimedPreKey" from chat_device_prekeys
 where instance_id=${i} and device_id=${d} and claimed_by=${senderDeviceId} and claimed_epoch=${s.epoch}
   and claimed_at is not null and invalidated_at is null and expires_at>clock_timestamp()
 order by pre_key_id asc limit 1`,
    );
    if (existing) {
      return { instanceId: i, ...recipient, ...existing, revokedAt: null };
    }
  }

  const [item] = await rows<{ claimedPreKey: ChatSignedPreKeyRecord }>(
    tx,
    sql`update chat_device_prekeys set claimed_at=now(),claimed_by=${senderDeviceId},claimed_epoch=${s.epoch}
 where instance_id=${i} and device_id=${d} and pre_key_id=(select pre_key_id from chat_device_prekeys where instance_id=${i} and device_id=${d}
 and pre_key_kind='one_time' and claimed_at is null and invalidated_at is null and expires_at>clock_timestamp() order by pre_key_id asc limit 1)
 returning signed_record as "claimedPreKey"`,
  );
  requireThat(item, 409, "PREKEY_EXHAUSTED_AWAIT_REPLENISH");
  const stock = await remaining(tx, i, d);
  if (stock === 31)
    await tx.execute(
      sql`select pg_notify('chat_prekey_low',${JSON.stringify({ i, u: recipient.userId, d, stock })})`,
    );
  return { instanceId: i, ...recipient, ...item, revokedAt: null };
}

export async function deliver(tx: Tx, a: Actor, s: State, data: unknown) {
  const batch: SealedEpochSenderKeyEnvelope[] = z.array(envelope).min(1).max(128).parse(data);
  requireThat(!(await expired(tx, s)), 409, "EPOCH_STALE");
  for (const e of batch) {
    requireThat(e.instanceId === a.instance && e.senderUserId === a.user, 403, "FORBIDDEN_ROLE");
    requireThat(e.rosterVersion === s.roster, 409, "ROSTER_STALE");
    requireThat(e.channelEpochId === s.epoch, 409, "EPOCH_STALE");
    const sender = await lockDevice(tx, s.instance, e.senderDeviceId, a.user);
    await lockDevice(tx, s.instance, e.recipientDeviceId, e.recipientUserId);
    const { sealedChainKeyBase64, senderSignatureBase64, ...signed } = e;
    binary(e.encBase64, 32);
    const sealed = binary(sealedChainKeyBase64);
    requireThat(
      sealed.length >= 32 && sealed.length <= 512 && hash(sealed) === e.sealedChainKeySha256,
    );
    signature(sender.identitySignPubKeyBase64, "sk-sig", signed, senderSignatureBase64);
    const result = await rows(
      tx,
      sql`insert into chat_epoch_sender_keys
 select instance_id,claimed_epoch,claimed_by,device_id,pre_key_id,${JSON.stringify(e)}::jsonb from chat_device_prekeys
 where instance_id=${a.instance} and device_id=${e.recipientDeviceId} and pre_key_id=${e.recipientPreKeyId} and claimed_at is not null and claimed_by=${e.senderDeviceId} and claimed_epoch=${s.epoch} and expires_at>clock_timestamp() and invalidated_at is null returning recipient_device_id`,
    );
    requireThat(result.length, 409, "ROSTER_STALE");
    await tx.execute(
      sql`select pg_notify('chat_sender_key',${JSON.stringify({
        i: a.instance,
        epoch: s.epoch,
        senderUserId: e.senderUserId,
        senderDeviceId: e.senderDeviceId,
        recipientDeviceId: e.recipientDeviceId,
      })})`,
    );
  }
  return { accepted: batch.length };
}
