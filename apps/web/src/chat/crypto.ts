import type {
  ChatCiphertextMessageAad,
  ChatCleartextPayload,
  ChatDeviceKeyBundle,
  ChatSignedPreKeyRecord,
  KeyTransparencyEntryCore,
  KeyTransparencyLogEntry,
  PostEncryptedChatMessageRequest,
  SealedEpochSenderKeyEnvelope,
} from "@daydream/contracts";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";

import { z } from "zod";

export type Bytes = Uint8Array<ArrayBuffer>;
export const utf = (s: string) => new TextEncoder().encode(s);
const decode = (b: Bytes) => new TextDecoder("utf8", { fatal: true }).decode(b);
export const random = (n = 32) => crypto.getRandomValues(new Uint8Array(n));
export const b64 = (a: Uint8Array) => {
  let s = "";
  for (let i = 0; i < a.length; i += 8192) s += String.fromCharCode(...a.subarray(i, i + 8192));
  return btoa(s);
};
export function check(condition: unknown, message = "Invalid encrypted record"): asserts condition {
  if (!condition) throw new Error(message);
}
export function bytes(s: string, len?: number) {
  const b = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  check(b64(b) === s && (len === undefined || b.length === len));
  return b;
}
export const hash = (b: Uint8Array) => bytesToHex(sha256(b));
export function jcs(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  if (v !== null && typeof v === "object") {
    const obj = v as Record<string, unknown>;
    return `{${Object.keys(obj)
      .sort()
      .map((k) => `${jcs(k)}:${jcs(obj[k])}`)
      .join(",")}}`;
  }
  check(
    v === null ||
      typeof v === "boolean" ||
      (typeof v === "number" && Number.isFinite(v)) ||
      (typeof v === "string" && !/[\uD800-\uDFFF]/u.test(v)),
  );
  return JSON.stringify(v);
}
export const prefixes = {
  preKeySign: "daydream-chat-prekey-v1\0",
  safetyNumberSeed: "daydream-chat-safety-v1\0",
  hpkeInfo: "daydream-chat-hpke-info-v1\0",
  hpkeSealAad: "daydream-chat-sk-aad-v1\0",
  senderKeyEnvelopeSign: "daydream-chat-sk-sig-v1\0",
  messageAad: "daydream-chat-e2ee-msg-v1\0",
  messageSign: "daydream-chat-e2ee-sig-v1\0",
};
export const input = (domain: keyof typeof prefixes, v: unknown) => utf(prefixes[domain] + jcs(v));
export type Device = Omit<ChatDeviceKeyBundle, "claimedPreKey" | "registeredAt">;
export type Identity = { device: Device; sign: Bytes; dh: Bytes };
export function identity(
  instanceId: string,
  userId: string,
  deviceId: string = crypto.randomUUID(),
  sign = random(),
  dh = random(),
): Identity {
  return {
    device: {
      instanceId,
      userId,
      deviceId,
      revokedAt: null,
      identitySignPubKeyBase64: b64(ed25519.getPublicKey(sign)),
      identityDhPubKeyBase64: b64(x25519.getPublicKey(dh)),
    },
    sign,
    dh,
  };
}
export function signTrust(id: Identity, payload: unknown) {
  return sign(id.sign, utf(`daydream-chat-trust-v1\0${jcs(payload)}`));
}
function sign(key: Bytes, b: Bytes) {
  return b64(ed25519.sign(b, key));
}
function verify(d: Device, sig: string, b: Bytes) {
  check(
    ed25519.verify(bytes(sig, 64), b, bytes(d.identitySignPubKeyBase64, 32), { zip215: false }),
  );
}
export function preKeyPayload(d: Device, p: Omit<ChatSignedPreKeyRecord, "preKeySignatureBase64">) {
  const { deviceId, userId, instanceId, identityDhPubKeyBase64 } = d;
  const { preKeyId, preKeyKind, issuedAt, expiresAt, preKeyDhPubKeyBase64 } = p;
  return {
    deviceId,
    userId,
    instanceId,
    identityDhPubKeyBase64,
    preKeyId,
    preKeyKind,
    issuedAt,
    expiresAt,
    preKeyDhPubKeyBase64,
  };
}
export function preKey(
  id: Identity,
  preKeyId: number,
  secret = random(),
  issuedAt = new Date().toISOString(),
  expiresAt = new Date(Date.now() + 31 * 86400000).toISOString(),
) {
  const p = {
    preKeyId,
    preKeyKind: "one_time" as const,
    preKeyDhPubKeyBase64: b64(x25519.getPublicKey(secret)),
    issuedAt,
    expiresAt,
  };
  return {
    secret,
    record: {
      ...p,
      preKeySignatureBase64: sign(id.sign, input("preKeySign", preKeyPayload(id.device, p))),
    },
  };
}
export function verifyPreKey(d: Device, p: ChatSignedPreKeyRecord, now = Date.now()) {
  check(
    !d.revokedAt &&
      p.preKeyKind === "one_time" &&
      Date.parse(p.issuedAt) <= now &&
      Date.parse(p.expiresAt) > now,
  );
  verify(d, p.preKeySignatureBase64, input("preKeySign", preKeyPayload(d, p)));
}
export function transparencyHash(prev: string, e: KeyTransparencyEntryCore) {
  const {
    action,
    createdAt,
    deviceId,
    identityDhPubKeyBase64,
    identitySignPubKeyBase64,
    instanceId,
    ktSeq,
    userId,
  } = e;
  return hash(
    utf(
      `${prev}\0${jcs({
        action,
        createdAt,
        deviceId,
        identityDhPubKeyBase64,
        identitySignPubKeyBase64,
        instanceId,
        ktSeq,
        userId,
      })}`,
    ),
  );
}
type Membership = { joined: string; left?: string };
type SafetyCheck = { binding: string; verified: boolean; changed: boolean };
export type Anchor = {
  seq: string;
  digest: string;
  devices: Device[];
  roster?: string;
  membership?: Record<string, Membership>;
  safety?: Record<string, SafetyCheck>;
};
export function rosterDevice(anchor: Anchor, id: string, roster: string) {
  const device = anchor.devices.find((d) => d.deviceId === id);
  const span = anchor.membership?.[id];
  if (
    !device ||
    !span ||
    BigInt(roster) < BigInt(span.joined) ||
    (span.left && BigInt(roster) >= BigInt(span.left))
  )
    return;
  // Identity keys are immutable for a device ID. Verify past commits at their own roster.
  return { ...device, revokedAt: null };
}
export const genesis = (): Anchor => ({ seq: "0", digest: "0".repeat(64), devices: [] });
export function extend(
  instanceId: string,
  anchor: Anchor,
  entries: KeyTransparencyLogEntry[],
  self?: string,
) {
  let roster = BigInt(anchor.roster ?? "1");
  const membership = { ...anchor.membership };
  let safety = anchor.safety;
  const revoke = (d: Device, at: string) => {
    devices.set(d.deviceId, { ...d, revokedAt: at });
    const span = membership[d.deviceId];
    if (span) membership[d.deviceId] = { ...span, left: String(roster) };
  };
  let { seq, digest } = anchor;
  const devices = new Map(anchor.devices.map((d) => [d.deviceId, d]));
  for (const e of entries) {
    check(
      e.instanceId === instanceId &&
        e.ktSeq === String(BigInt(seq) + 1n) &&
        e.prevEntrySha256 === digest &&
        e.entrySha256 === transparencyHash(digest, e),
      "透明日志断链",
    );
    const { deviceId, userId, identitySignPubKeyBase64, identityDhPubKeyBase64 } = e;
    if (e.action !== "replenish_prekeys") roster++;
    if (e.action === "deactivate_user") {
      for (const d of devices.values())
        if (d.userId === userId && !d.revokedAt) revoke(d, e.createdAt);
    } else {
      check(deviceId && identitySignPubKeyBase64 && identityDhPubKeyBase64);
      const old = devices.get(deviceId);
      if (e.action === "register_device") {
        check(!old);
        membership[deviceId] = { joined: String(roster) };
        devices.set(deviceId, {
          instanceId,
          userId,
          deviceId,
          identitySignPubKeyBase64,
          identityDhPubKeyBase64,
          revokedAt: null,
        });
      } else {
        check(
          old &&
            !old.revokedAt &&
            old.userId === userId &&
            old.identityDhPubKeyBase64 === identityDhPubKeyBase64 &&
            old.identitySignPubKeyBase64 === identitySignPubKeyBase64,
        );
        if (e.action === "revoke_device") revoke(old, e.createdAt);
        else check(e.action === "replenish_prekeys");
      }
    }
    if (self && safety && e.action !== "replenish_prekeys") {
      safety = reconcileSafety(instanceId, self, [...devices.values()], safety);
    }
    seq = e.ktSeq;
    digest = e.entrySha256;
  }
  return {
    seq,
    digest,
    devices: [...devices.values()],
    roster: String(roster),
    membership,
    safety,
  };
}
function compare(a: string, b: string) {
  const x = utf(a);
  const y = utf(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const delta = Number(x[i]) - Number(y[i]);
    if (delta) return delta;
  }
  return x.length - y.length;
}
function safetyDevices(instanceId: string, userId: string, all: Device[]) {
  const devices = all
    .filter((d) => d.instanceId === instanceId && d.userId === userId && d.revokedAt === null)
    .sort((a, b) => compare(a.deviceId, b.deviceId))
    .map(({ deviceId, identityDhPubKeyBase64, identitySignPubKeyBase64 }) => ({
      deviceId,
      identityDhPubKeyBase64,
      identitySignPubKeyBase64,
    }));
  return devices;
}
// Bind both halves to exactly the public inputs of the displayed safety number.
export function safetyBinding(instance: string, self: string, peer: string, all: Device[]) {
  return hash(
    utf(
      jcs([
        instance,
        self,
        safetyDevices(instance, self, all),
        peer,
        safetyDevices(instance, peer, all),
      ]),
    ),
  );
}
export function reconcileSafety(
  instance: string,
  self: string,
  devices: Device[],
  checks: Record<string, SafetyCheck>,
) {
  const next = { ...checks };
  for (const [peer, entry] of Object.entries(checks)) {
    if (!entry.changed && safetyBinding(instance, self, peer, devices) !== entry.binding)
      next[peer] = { ...entry, verified: false, changed: true };
  }
  return next;
}
export function fingerprint(instanceId: string, userId: string, all: Device[]) {
  const devices = safetyDevices(instanceId, userId, all);
  check(devices.length, "没有活跃设备");
  const seed = input("safetyNumberSeed", { devices, userId, instanceId });
  const first = sha512(seed);
  let last = first;
  for (let i = 1; i < 5200; i++) last = sha512(concatBytes(last, seed));
  const groups = Array.from({ length: 6 }, (_, i) =>
    String(last.slice(5 * i, 5 * i + 5).reduce((n, b) => 256 * n + b, 0) % 100000).padStart(5, "0"),
  );
  return { first, last, seed, groups, block: groups.join("") };
}
export const safetyNumber = (instance: string, a: string, b: string, devices: Device[]) =>
  [a, b]
    .sort(compare)
    .map((id) => fingerprint(instance, id, devices).block)
    .join("");

export async function aes(
  op: "encrypt" | "decrypt",
  key: Bytes | CryptoKey,
  iv: Bytes,
  value: Bytes,
  additionalData = new Uint8Array(),
) {
  const k =
    key instanceof Uint8Array
      ? await crypto.subtle.importKey("raw", key, "AES-GCM", false, [op])
      : key;
  return new Uint8Array(await crypto.subtle[op]({ name: "AES-GCM", iv, additionalData }, k, value));
}
type Envelope = SealedEpochSenderKeyEnvelope;
export type Info = Omit<
  Envelope,
  "encBase64" | "sealedChainKeyBase64" | "sealedChainKeySha256" | "senderSignatureBase64"
>;
const empty = new Uint8Array();
const kem = concatBytes(utf("KEM"), new Uint8Array([0, 32]));
const suite = concatBytes(utf("HPKE"), new Uint8Array([0, 32, 0, 1, 0, 2]));
const label = (id: Bytes, name: string, data: Bytes) =>
  concatBytes(utf("HPKE-v1"), id, utf(name), data);
function derive(id: Bytes, prk: Bytes, name: string, info: Bytes, n: number) {
  return expand(sha256, prk, concatBytes(new Uint8Array([0, n]), label(id, name, info)), n);
}
// RFC 9180 ``4.1,5.1. Only single-shot authenticated KEM, sequence zero.
export function schedule(dh: Bytes, enc: Bytes, recipient: Bytes, sender: Bytes, info: Info) {
  const eae = extract(sha256, label(kem, "eae_prk", dh), empty);
  dh.fill(0);
  const shared = derive(kem, eae, "shared_secret", concatBytes(enc, recipient, sender), 32);
  eae.fill(0);
  const context = concatBytes(
    new Uint8Array([2]),
    extract(sha256, label(suite, "psk_id_hash", empty), empty),
    extract(sha256, label(suite, "info_hash", input("hpkeInfo", info)), empty),
  );
  const secret = extract(sha256, label(suite, "secret", empty), shared);
  const key = derive(suite, secret, "key", context, 32);
  const nonce = derive(suite, secret, "base_nonce", context, 12);
  secret.fill(0);
  return { key, nonce, shared };
}
async function wrap(
  op: "encrypt" | "decrypt",
  info: Info,
  dh: Bytes,
  enc: Bytes,
  pkR: Bytes,
  pkS: Bytes,
  payload: Bytes,
) {
  const { key, nonce, shared } = schedule(dh, enc, pkR, pkS, info);
  shared.fill(0);
  try {
    return await aes(
      op,
      key,
      nonce,
      payload,
      input("hpkeSealAad", { ...info, encBase64: b64(enc) }),
    );
  } finally {
    key.fill(0);
    if (op === "encrypt") payload.fill(0);
  }
}
function agree(a: Bytes, b: Bytes, c: Bytes, d: Bytes) {
  const x = x25519.getSharedSecret(a, b);
  const y = x25519.getSharedSecret(c, d);
  const combined = concatBytes(x, y);
  x.fill(0);
  y.fill(0);
  return combined;
}
export async function seal(
  id: Identity,
  info: Info,
  recipient: Device,
  p: ChatSignedPreKeyRecord,
  chain: Bytes,
  startStep: number,
  ephemeral = random(),
  now = Date.now(),
): Promise<Envelope> {
  verifyPreKey(recipient, p, now);
  check(
    info.recipientPreKeyId === p.preKeyId &&
      info.recipientDeviceId === recipient.deviceId &&
      info.recipientUserId === recipient.userId &&
      info.instanceId === recipient.instanceId &&
      info.instanceId === id.device.instanceId &&
      info.senderDeviceId === id.device.deviceId &&
      info.senderUserId === id.device.userId &&
      info.preKeyKind === "one_time",
  );
  const enc = x25519.getPublicKey(ephemeral);
  const pkR = bytes(p.preKeyDhPubKeyBase64, 32);
  const dh = agree(ephemeral, pkR, id.dh, pkR);
  ephemeral.fill(0);
  const ct = await wrap(
    "encrypt",
    info,
    dh,
    enc,
    pkR,
    x25519.getPublicKey(id.dh),
    utf(jcs({ chainKeyBase64: b64(chain), channelEpochId: info.channelEpochId, startStep })),
  );
  const signed = { ...info, encBase64: b64(enc), sealedChainKeySha256: hash(ct) };
  return {
    ...signed,
    sealedChainKeyBase64: b64(ct),
    senderSignatureBase64: sign(id.sign, input("senderKeyEnvelopeSign", signed)),
  };
}
export async function unseal(
  e: Envelope,
  sender: Device,
  self: Device,
  epoch: string,
  roster: string,
  readSecret: (n: number) => Promise<Bytes | undefined>,
) {
  const { sealedChainKeyBase64, senderSignatureBase64, ...signed } = e;
  const { sealedChainKeySha256, encBase64, ...info } = signed;
  check(
    !sender.revokedAt &&
      !self.revokedAt &&
      info.instanceId === self.instanceId &&
      info.instanceId === sender.instanceId &&
      info.channelEpochId === epoch &&
      info.rosterVersion === roster &&
      info.senderUserId === sender.userId &&
      info.senderDeviceId === sender.deviceId &&
      info.recipientDeviceId === self.deviceId &&
      info.recipientUserId === self.userId &&
      info.preKeyKind === "one_time",
  );
  const ct = bytes(sealedChainKeyBase64);
  check(hash(ct) === sealedChainKeySha256);
  verify(sender, senderSignatureBase64, input("senderKeyEnvelopeSign", signed));
  const enc = bytes(encBase64, 32);
  const pkS = bytes(sender.identityDhPubKeyBase64, 32);
  // The caller atomically installs the authenticated chain and deletes the stored OPK.
  const sk = await readSecret(info.recipientPreKeyId);
  if (!sk) return;
  let dh: Bytes;
  let pkR: Bytes;
  try {
    pkR = x25519.getPublicKey(sk);
    dh = agree(sk, enc, sk, pkS);
  } finally {
    sk.fill(0);
  }
  const payload = await wrap("decrypt", info, dh, enc, pkR, pkS, ct);
  try {
    const { chainKeyBase64, channelEpochId, startStep } = JSON.parse(decode(payload));
    check(channelEpochId === epoch && Number.isSafeInteger(startStep) && startStep >= 0);
    return new Ratchet(bytes(chainKeyBase64, 32), startStep);
  } finally {
    payload.fill(0);
  }
}

export class Ratchet {
  readonly skipped = new Map<number, Bytes>();
  constructor(
    public chain: Bytes,
    public step = 0,
  ) {}
  take(target: number): Bytes {
    check(Number.isSafeInteger(target) && target >= 0);
    if (target < this.step) {
      const key = this.skipped.get(target);
      check(key, "消息密钥已销毁");
      this.skipped.delete(target);
      return key;
    }
    if (target - this.step > 256)
      throw Object.assign(new Error("RATCHET_GAP_EXCEEDED"), {
        status: 409,
        code: "RATCHET_GAP_EXCEEDED",
      });
    for (;;) {
      const key = hmac(sha256, this.chain, utf("daydream-chat-msg-key-v1\x01"));
      const next = hmac(sha256, this.chain, utf("daydream-chat-chain-next-v1\x02"));
      this.chain.fill(0);
      this.chain = next;
      const s = this.step++;
      for (const [n, k] of this.skipped)
        if (target - n > 256) {
          k.fill(0);
          this.skipped.delete(n);
        }
      if (s === target) return key;
      this.skipped.set(s, key);
    }
  }
  destroy() {
    this.chain.fill(0);
    for (const k of this.skipped.values()) k.fill(0);
    this.skipped.clear();
  }
}
const key = z.string().regex(/^[A-Za-z0-9+/]{43}=$/);
const nonce = z.string().regex(/^[A-Za-z0-9+/]{16}$/);
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const media = z.object({
  mediaId: z.string().uuid(),
  originalFileName: z.string(),
  mimeType: z.string(),
  origKeyBase64: key,
  origIvBase64: nonce,
  origCipherSha256: digest,
  origCipherSize: z.number().int().min(28).max(10485788),
});
const attachment = z
  .discriminatedUnion("mediaKind", [
    media.extend({ mediaKind: z.literal("file") }).strict(),
    media
      .extend({
        mediaKind: z.literal("image"),
        mimeType: z.literal("image/webp"),
        width: z.number().int().positive().max(2560),
        height: z.number().int().positive().max(2560),
        origCipherSize: z.number().int().min(28).max(4194304),
        thumbKeyBase64: key,
        thumbIvBase64: nonce,
        thumbCipherSha256: digest,
        thumbCipherSize: z.number().int().min(28).max(20480),
      })
      .strict(),
  ])
  .refine((v) => v.mediaKind !== "image" || v.origKeyBase64 !== v.thumbKeyBase64);
export const payload = z.discriminatedUnion("kind", [
  z
    .object({
      kind: z.literal("text"),
      markdown: z.string().refine((v) => utf(v).length <= 16384),
      replyTo: z
        .object({ messageId: z.string(), senderUserId: z.string(), previewSnippet: z.string() })
        .strict()
        .optional(),
      mentions: z.array(z.string()).optional(),
      attachments: z.array(attachment).max(4).optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal("share_card"),
      localAppUuid: z.string().uuid(),
      title: z.string().min(1).max(160),
      summary: z.string().max(2000),
      deepLinkState: z.record(z.unknown()).optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal("reaction"),
      targetMessageId: z.string(),
      reactionKey: z.enum(["thumbs_up", "heart", "sparkle", "celebrate"]),
      active: z.boolean(),
    })
    .strict(),
]);
export function pad(clear: ChatCleartextPayload) {
  check(payload.safeParse(clear).success);
  const value = utf(jcs(clear));
  const size = Math.ceil((4 + value.length) / 256) * 256;
  check(size <= 32768);
  const data = new Uint8Array(size);
  new DataView(data.buffer).setUint32(0, value.length);
  data.set(value, 4);
  value.fill(0);
  return data;
}
export function unpad(data: Bytes): ChatCleartextPayload {
  check(data.length > 0 && data.length <= 32768 && data.length % 256 === 0);
  const end = 4 + new DataView(data.buffer, data.byteOffset).getUint32(0);
  check(end <= data.length && data.length - end < 256 && data.subarray(end).every((b) => b === 0));
  const plain = decode(data.subarray(4, end));
  const v = JSON.parse(plain);
  check(jcs(v) === plain && payload.safeParse(v).success);
  return v;
}
export function messageAad(
  instanceId: string,
  senderUserId: string,
  m: Pick<
    PostEncryptedChatMessageRequest,
    | "channelEpochId"
    | "senderDeviceId"
    | "chainStep"
    | "clientMsgId"
    | "envelopeKind"
    | "cardLocalAppUuid"
    | "mediaIds"
  >,
): ChatCiphertextMessageAad {
  const {
    channelEpochId,
    senderDeviceId,
    chainStep,
    clientMsgId,
    envelopeKind,
    cardLocalAppUuid = null,
    mediaIds = [],
  } = m;
  return {
    instanceId,
    senderUserId,
    channelEpochId,
    senderDeviceId,
    chainStep,
    clientMsgId,
    envelopeKind,
    cardLocalAppUuid,
    mediaIds,
  };
}
export async function encrypt(
  id: Identity,
  ratchet: Ratchet,
  aad: ChatCiphertextMessageAad,
  clear: ChatCleartextPayload,
  iv = random(12),
): Promise<PostEncryptedChatMessageRequest> {
  const plain = pad(clear);
  const key = ratchet.take(aad.chainStep);
  try {
    const encrypted = await aes("encrypt", key, iv, plain, input("messageAad", aad));
    const ciphertextSha256 = hash(encrypted);
    const ivBase64 = b64(iv);
    const { instanceId, senderUserId, ...fields } = aad;
    check(instanceId === id.device.instanceId && senderUserId === id.device.userId);
    return {
      ...fields,
      ivBase64,
      paddedCiphertextBase64: b64(encrypted),
      ciphertextSha256,
      signatureBase64: sign(id.sign, input("messageSign", { aad, ciphertextSha256, ivBase64 })),
    };
  } finally {
    plain.fill(0);
    key.fill(0);
  }
}
export async function decrypt(
  sender: Device,
  ratchet: Ratchet,
  m: PostEncryptedChatMessageRequest,
) {
  const aad = messageAad(sender.instanceId, sender.userId, m);
  const { ciphertextSha256, ivBase64 } = m;
  const encrypted = bytes(m.paddedCiphertextBase64);
  check(sender.deviceId === m.senderDeviceId && hash(encrypted) === ciphertextSha256);
  verify(sender, m.signatureBase64, input("messageSign", { aad, ciphertextSha256, ivBase64 }));
  const key = ratchet.take(aad.chainStep);
  try {
    const plain = await aes(
      "decrypt",
      key,
      bytes(ivBase64, 12),
      encrypted,
      input("messageAad", aad),
    );
    try {
      const clear = unpad(plain);
      check(clear.kind === m.envelopeKind);
      check(
        jcs(clear.kind === "text" ? (clear.attachments?.map((a) => a.mediaId) ?? []) : []) ===
          jcs(aad.mediaIds),
      );
      if (clear.kind === "share_card") check(clear.localAppUuid === aad.cardLocalAppUuid);
      return clear;
    } finally {
      plain.fill(0);
    }
  } finally {
    key.fill(0);
  }
}
