import { createHash, createPublicKey, verify } from "node:crypto";
import type {
  ChatEventKind,
  ChatRevocationHook,
  KeyTransparencyEntryCore,
  KeyTransparencyLogEntry,
  StorageQuotaService,
} from "@daydream/contracts";
import { type SQL, sql } from "drizzle-orm";
import type { AppDatabase } from "../../db/index.js";

export type Tx = Parameters<Parameters<AppDatabase["transaction"]>[0]>[0];
export interface Services {
  instanceId: string;
  quota: StorageQuotaService<Tx>;
  registerChatRevocationHook(hook: ChatRevocationHook<Tx>): void;
  canLaunch(tx: Tx, userId: string, localAppUuid: string): Promise<string | null>;
}
export type Actor = { instance: string; user: string; admin: boolean };
export class ChatError extends Error {
  constructor(
    public status: 400 | 401 | 403 | 404 | 409 | 410 | 413 | 429 | 503 | 507,
    public code: string,
  ) {
    super(code);
  }
}
export function requireThat(
  test: unknown,
  status: ChatError["status"] = 400,
  code = "VALIDATION_FAILED",
): asserts test {
  if (!test) throw new ChatError(status, code);
}
export function jcs(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .sort()
      .map((k) => `${jcs(k)}:${jcs(o[k])}`)
      .join(",")}}`;
  }
  requireThat(typeof v !== "string" || !/[\uD800-\uDFFF]/u.test(v));
  return JSON.stringify(v);
}
export const hash = (v: string | Buffer) => createHash("sha256").update(v).digest("hex");
export function binary(value: string, size?: number) {
  const b = Buffer.from(value, "base64");
  requireThat(b.toString("base64") === value && (size === undefined || b.length === size));
  return b;
}
export function signature(
  publicKey: string,
  domain: "trust" | "prekey" | "sk-sig" | "e2ee-sig",
  payload: unknown,
  sig: string,
) {
  const key = createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), binary(publicKey, 32)]),
    format: "der",
    type: "spki",
  });
  requireThat(
    verify(null, Buffer.from(`daydream-chat-${domain}-v1\0${jcs(payload)}`), key, binary(sig, 64)),
    403,
    "INVALID_SIGNATURE",
  );
}
export async function rows<T>(tx: Pick<AppDatabase, "execute">, q: SQL): Promise<T[]> {
  const result = await tx.execute(q);
  return (result as { rows: T[] }).rows;
}
export async function one<T>(tx: Pick<AppDatabase, "execute">, q: SQL): Promise<T> {
  const [item] = await rows<T>(tx, q);
  requireThat(item, 404, "RESOURCE_NOT_FOUND");
  return item;
}
export type State = {
  instance: string;
  epoch: string;
  roster: string;
  seq: string;
  kt: string;
  digest: string;
};
export async function state(tx: Tx, instance: string, lock = true): Promise<State> {
  if (lock) {
    await tx.execute(
      sql`insert into chat_instance_state(instance_id) values(${instance}) on conflict do nothing`,
    );
    await tx.execute(
      sql`insert into chat_channel_epochs(instance_id,channel_epoch_id,roster_version) values(${instance},1,1) on conflict do nothing`,
    );
  }
  return one(
    tx,
    sql`select instance_id as instance,active_channel_epoch_id::text as epoch,active_roster_version::text as roster,last_event_seq::text as seq,latest_kt_seq::text as kt,latest_kt_entry_sha256 as digest
 from chat_instance_state where instance_id=${instance} ${lock ? sql`for update` : sql.empty()}`,
  );
}
export async function event(
  tx: Tx,
  s: State,
  kind: ChatEventKind,
  messageId: string | null = null,
  mediaId: string | null = null,
) {
  s.seq = String(BigInt(s.seq) + 1n);
  await tx.execute(
    sql`update chat_instance_state set last_event_seq=${s.seq} where instance_id=${s.instance}`,
  );
  await tx.execute(sql`insert into chat_events(instance_id,event_seq,channel_epoch_id,event_kind,message_id,media_id,kt_seq)
 values(${s.instance},${s.seq},${s.epoch},${kind},${messageId},${mediaId},${kind === "device_key_logged" ? s.kt : null})`);
  await tx.execute(sql`select pg_notify('chat_changed',${s.instance})`);
}
export async function rotate(tx: Tx, s: State, changeRoster: boolean) {
  s.epoch = String(BigInt(s.epoch) + 1n);
  if (changeRoster) s.roster = String(BigInt(s.roster) + 1n);
  await tx.execute(
    sql`update chat_instance_state set active_channel_epoch_id=${s.epoch},active_roster_version=${s.roster} where instance_id=${s.instance}`,
  );
  await tx.execute(
    sql`insert into chat_channel_epochs(instance_id,channel_epoch_id,roster_version) values(${s.instance},${s.epoch},${s.roster})`,
  );
  await event(tx, s, "epoch_rotated");
}
export type PublicDevice = {
  deviceId: string;
  identityDhPubKeyBase64: string;
  identitySignPubKeyBase64: string;
};
export async function logDevice(
  tx: Tx,
  s: State,
  userId: string,
  action: KeyTransparencyEntryCore["action"],
  d: PublicDevice | null,
) {
  s.kt = String(BigInt(s.kt) + 1n);
  const core: KeyTransparencyEntryCore = {
    action,
    userId,
    deviceId: d?.deviceId ?? null,
    identityDhPubKeyBase64: d?.identityDhPubKeyBase64 ?? null,
    identitySignPubKeyBase64: d?.identitySignPubKeyBase64 ?? null,
    instanceId: s.instance,
    ktSeq: s.kt,
    createdAt: new Date().toISOString(),
  };
  const entry: KeyTransparencyLogEntry = {
    ...core,
    prevEntrySha256: s.digest,
    entrySha256: hash(`${s.digest}\0${jcs(core)}`),
  };
  s.digest = entry.entrySha256;
  await tx.execute(
    sql`insert into chat_key_transparency_log values(${s.instance},${s.kt},${JSON.stringify(entry)}::jsonb)`,
  );
  await tx.execute(
    sql`update chat_instance_state set latest_kt_seq=${s.kt},latest_kt_entry_sha256=${s.digest} where instance_id=${s.instance}`,
  );
  await event(tx, s, "device_key_logged");
}
export async function lockDevice(tx: Tx, instance: string, device: string, owner?: string) {
  const [d] = await rows<PublicDevice & { userId: string; registeredAt: Date }>(
    tx,
    sql`select device_id as "deviceId",user_id as "userId",registered_at as "registeredAt",
 identity_dh_pub_key_base64 as "identityDhPubKeyBase64",identity_sign_pub_key_base64 as "identitySignPubKeyBase64" from chat_device_keys
 where instance_id=${instance} and device_id=${device} and revoked_at is null for update`,
  );
  requireThat(d && (!owner || owner === d.userId), 403, "RECIPIENT_REVOKED");
  return d;
}
export const revocationHook: ChatRevocationHook<Tx> = {
  async onPrincipalRevoked(tx, { instanceId: i, userId: u, deviceId: d, reason, targetUserEpoch }) {
    requireThat((reason === "device_revoked") === !!d);
    const s = await state(tx, i);
    const op = d ? `device:${d}` : `user:${targetUserEpoch}`;
    const [prior] = await rows<{ newChannelEpochId: string; newRosterVersion: string }>(
      tx,
      sql`select epoch::text as "newChannelEpochId",roster::text as "newRosterVersion" from chat_revocations where instance_id=${i} and user_id=${u} and operation=${op}`,
    );
    if (prior) return prior;
    const device = d ? await lockDevice(tx, i, d, u) : null;
    await tx.execute(
      sql`update chat_device_keys set revoked_at=clock_timestamp() where instance_id=${i} and user_id=${u} and revoked_at is null and (${d}::uuid is null or device_id=${d})`,
    );
    await tx.execute(sql`update chat_device_prekeys set invalidated_at=now() where instance_id=${i} and device_id in
 (select device_id from chat_device_keys where instance_id=${i} and user_id=${u} and revoked_at is not null) and claimed_at is null and invalidated_at is null`);
    await tx.execute(sql`update chat_device_requests set status='cancelled',changed_at=clock_timestamp()
      where instance_id=${i} and user_id=${u} and status in ('approved','pending','recovery')
      and (${d}::uuid is null or signer=${d} or device_id=${d})`);
    await logDevice(tx, s, u, d ? "revoke_device" : "deactivate_user", device);
    await rotate(tx, s, true);
    await tx.execute(sql`select pg_notify('chat_revoked',${JSON.stringify({ i, u, d })})`);
    await tx.execute(
      sql`insert into chat_revocations values(${i},${u},${op},${s.epoch},${s.roster})`,
    );
    return { newChannelEpochId: s.epoch, newRosterVersion: s.roster };
  },
};
export async function active(tx: Tx, a: Actor) {
  const [member] = await rows<{ admin: boolean }>(
    tx,
    sql`select role='admin' as admin from users u where id=${a.user} and coalesce(to_jsonb(u)->>'status',case when to_jsonb(u)->>'is_active'='true' then 'active' end)='active'`,
  );
  requireThat(member, 401, "AUTH_REQUIRED");
  a.admin = member.admin;
}
export async function expired(tx: Tx, s: State) {
  return (
    await one<{ due: boolean }>(
      tx,
      sql`select message_count>=1000 or created_at<=clock_timestamp()-interval '24 hours' as due from chat_channel_epochs where instance_id=${s.instance} and channel_epoch_id=${s.epoch}`,
    )
  ).due;
}
