import type {
  ChatCiphertextMessageAad,
  ChatCleartextPayload,
  KeyTransparencyEntryCore,
} from "@daydream/contracts";
import { x25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
// @vitest-environment node
import { expect, it } from "vitest";
import {
  type Device,
  type Info,
  Ratchet,
  bytes,
  decrypt,
  encrypt,
  extend,
  fingerprint,
  genesis,
  hash,
  identity,
  input,
  jcs,
  pad,
  preKey,
  prefixes,
  rosterDevice,
  safetyBinding,
  safetyNumber,
  schedule,
  seal,
  transparencyHash,
  unpad,
  unseal,
  utf,
} from "./crypto";
import v from "./fixtures/protocol.json";

const { aliceSender: a, bobRecipient: b, bobSecondDeviceForOrderTest: second } = v.devices;
const { oneTimePreKey1001: p } = b;
const hp = v.hpkeSealedSenderKey;
const info = hp.infoObject as Info;
const instance = info.instanceId;
const make = (d: typeof a) =>
  identity(
    instance,
    d.userId,
    d.deviceId,
    hexToBytes(d.identitySignPrivHex),
    hexToBytes(d.identityDhPrivHex),
  );
const alice = make(a);
const bob = make(b);
const devices = [alice.device, bob.device];
const msg = v.ratchetAndMessageStep0;
const chain = () => hexToBytes(msg.chainKey0Hex);
function check(domain: keyof typeof prefixes, value: unknown, length: number, sha: string) {
  const b = input(domain, value);
  expect(b.length).toBe(length);
  expect(hash(b)).toBe(sha);
}
it("freezes all seven domains and rejects transparency rollback", () => {
  for (const k of Object.keys(prefixes) as (keyof typeof prefixes)[])
    expect(bytesToHex(utf(prefixes[k]))).toBe(v.domainPrefixesWithTrailingNulHex[k].utf8Hex);
  const entries = v.keyTransparencyChain.map((e) => {
    const core = e.entryCore as KeyTransparencyEntryCore;
    expect(jcs(core)).toBe(e.entryCoreJcs);
    expect(transparencyHash(e.prevEntrySha256, core)).toBe(e.entrySha256);
    return { ...core, prevEntrySha256: e.prevEntrySha256, entrySha256: e.entrySha256 };
  });
  const tail = extend(instance, genesis(), entries);
  expect(tail.devices).toEqual(devices);
  expect(() => extend(instance, tail, entries)).toThrow();
  expect(() => extend(instance, genesis(), entries.slice(1))).toThrow();
});
it("checks the sending roster at the closing epoch, even across replenishment and revocation", () => {
  const entries = v.keyTransparencyChain.map((e) => ({
    ...(e.entryCore as KeyTransparencyEntryCore),
    prevEntrySha256: e.prevEntrySha256,
    entrySha256: e.entrySha256,
  }));
  const anchor = extend(instance, genesis(), entries);
  const binding = safetyBinding(instance, a.userId, b.userId, devices);
  anchor.safety = { [b.userId]: { binding, verified: true, changed: false } };
  const log = (previous: typeof anchor, action: KeyTransparencyEntryCore["action"]) => {
    const core: KeyTransparencyEntryCore = {
      instanceId: instance,
      ktSeq: String(BigInt(previous.seq) + 1n),
      createdAt: new Date().toISOString(),
      action,
      userId: b.userId,
      deviceId: b.deviceId,
      identitySignPubKeyBase64: bob.device.identitySignPubKeyBase64,
      identityDhPubKeyBase64: bob.device.identityDhPubKeyBase64,
    };
    return extend(
      instance,
      previous,
      [
        {
          ...core,
          prevEntrySha256: previous.digest,
          entrySha256: transparencyHash(previous.digest, core),
        },
      ],
      a.userId,
    );
  };
  const refilled = log(anchor, "replenish_prekeys");
  expect(refilled.roster).toBe(anchor.roster);
  expect(refilled.safety).toEqual(anchor.safety);
  const revoked = log(refilled, "revoke_device");
  expect(rosterDevice(revoked, b.deviceId, "1")).toBeUndefined();
  expect(rosterDevice(revoked, b.deviceId, refilled.roster)).toEqual(bob.device);
  expect(rosterDevice(revoked, b.deviceId, revoked.roster)).toBeUndefined();
  expect(revoked.safety?.[b.userId]).toMatchObject({ verified: false, changed: true });
});
it("rejects late envelopes before reading a key and permits retry after a failed install", async () => {
  const envelope = {
    ...hp.senderSignatureObject,
    sealedChainKeyBase64: hp.sealedChainKeyBase64,
    senderSignatureBase64: hp.senderSignatureBase64,
  } as Parameters<typeof unseal>[0];
  const stored = hexToBytes(p.privHex);
  let reads = 0;
  const read = async () => {
    reads++;
    return stored.slice();
  };
  await expect(unseal(envelope, alice.device, bob.device, "2", "1", read)).rejects.toThrow();
  await expect(unseal(envelope, alice.device, bob.device, "1", "2", read)).rejects.toThrow();
  expect(reads).toBe(0);
  const pending = await unseal(envelope, alice.device, bob.device, "1", "1", read);
  pending?.destroy();
  expect(pending?.chain.every((x) => x === 0)).toBe(true);
  const restored = await unseal(envelope, alice.device, bob.device, "1", "1", read);
  expect(restored?.chain).toEqual(chain());
  expect(reads).toBe(2);
});
it("matches both 5200-round halves independent of perspective and device order", () => {
  const s = v.safetyNumberVerification;
  for (const row of [s.aliceHalf, s.bobHalfSingleDevice]) {
    const f = fingerprint(instance, row.userId, devices);
    expect(hash(f.seed)).toBe(row.seedUtf8Sha256);
    expect(bytesToHex(f.first)).toBe(row.round0Sha512Hex);
    expect(bytesToHex(f.last)).toBe(row.round5199Sha512Hex);
    expect(f.groups).toEqual(row.groups);
    expect(f.block).toBe(row.block30);
  }
  const extra: Device = { ...bob.device, ...second };
  for (const [left, right] of [
    [a, b],
    [b, a],
  ] as const) {
    expect(safetyNumber(instance, left.userId, right.userId, devices)).toBe(s.safetyNumber60Digits);
    for (const list of [
      [extra, ...devices],
      [...devices, extra],
    ])
      expect(safetyNumber(instance, left.userId, right.userId, list)).toBe(
        s.multiDeviceShuffledOrderSafetyNumber60Digits,
      );
  }
  expect(() => fingerprint(instance, b.userId, [])).toThrow();
});
it("matches authenticated KEM, key schedule, OPK, signatures and consumes the private key once", async () => {
  const { secret, record } = preKey(
    bob,
    p.preKeyId,
    hexToBytes(p.privHex),
    p.signedPayload.issuedAt,
    p.signedPayload.expiresAt,
  );
  expect(record.preKeyDhPubKeyBase64).toBe(p.pubBase64);
  expect(record.preKeySignatureBase64).toBe(p.signatureBase64);
  check("preKeySign", p.signedPayload, p.signingInputByteLength, p.signingInputSha256);
  check("hpkeInfo", info, hp.infoInputByteLength, hp.infoInputSha256);
  check("hpkeSealAad", hp.aadObject, hp.aadInputByteLength, hp.aadInputSha256);
  check(
    "senderKeyEnvelopeSign",
    hp.senderSignatureObject,
    hp.senderSigningInputByteLength,
    hp.senderSigningInputSha256,
  );
  const pk = bytes(p.pubBase64);
  const eph = hexToBytes(hp.ephemeralSkHex);
  const keys = schedule(
    concatBytes(x25519.getSharedSecret(eph, pk), x25519.getSharedSecret(alice.dh, pk)),
    bytes(hp.encBase64),
    pk,
    bytes(a.identityDhPubKeyBase64),
    info,
  );
  expect(bytesToHex(keys.key)).toBe(hp.hpkeDerivedKeyHex);
  expect(bytesToHex(keys.shared)).toBe(hp.hpkeSharedSecretHex);
  expect(bytesToHex(keys.nonce)).toBe(hp.hpkeDerivedBaseNonceHex);
  const e = await seal(
    alice,
    info,
    bob.device,
    record,
    chain(),
    0,
    eph,
    Date.parse(record.issuedAt),
  );
  expect(e).toEqual({
    ...hp.senderSignatureObject,
    sealedChainKeyBase64: hp.sealedChainKeyBase64,
    senderSignatureBase64: hp.senderSignatureBase64,
  });
  expect(bytes(e.sealedChainKeyBase64).length).toBe(hp.sealedChainKeyByteLength);
  const take = async () => (secret.some(Boolean) ? secret : undefined);
  await expect(
    unseal({ ...e, recipientDeviceId: a.deviceId }, alice.device, bob.device, "1", "1", take),
  ).rejects.toThrow();
  const r = await unseal(e, alice.device, bob.device, "1", "1", take);
  expect(r?.chain).toEqual(chain());
  expect(secret.every((n) => !n)).toBe(true);
  expect(await unseal(e, alice.device, bob.device, "1", "1", take)).toBeUndefined();
});
it("reproduces the complete padded wire message, erases keys, rejects replay and modifications", async () => {
  const clear = msg.cleartext as ChatCleartextPayload;
  check("messageAad", msg.aadObject, msg.aadInputByteLength, msg.aadInputSha256);
  check("messageSign", msg.signatureObject, msg.signingInputByteLength, msg.signingInputSha256);
  expect(pad(clear).length).toBe(msg.paddedPlainByteLength);
  const original = chain();
  const r = new Ratchet(original);
  expect(bytesToHex(r.take(0))).toBe(msg.messageKey0Hex);
  expect(original.every((x) => !x)).toBe(true);
  expect(bytesToHex(r.chain)).toBe(msg.chainKey1Hex);
  for (let i = 0; i < 2; i++) {
    const m = await encrypt(
      alice,
      new Ratchet(chain()),
      msg.aadObject as ChatCiphertextMessageAad,
      clear,
      bytes(msg.ivBase64),
    );
    expect(m.paddedCiphertextBase64).toBe(msg.paddedCiphertextWithTagBase64);
    expect(bytes(m.paddedCiphertextBase64).length).toBe(msg.paddedCiphertextByteLength);
    expect(m.signatureBase64).toBe(msg.signatureBase64);
    expect(m.ciphertextSha256).toBe(msg.ciphertextSha256);
    const receive = new Ratchet(chain());
    for (const patch of [
      { chainStep: 1 },
      { mediaIds: ["x", "y"] },
      { senderDeviceId: b.deviceId },
      { signatureBase64: p.signatureBase64 },
      { paddedCiphertextBase64: hp.sealedChainKeyBase64 },
    ])
      await expect(decrypt(alice.device, receive, { ...m, ...patch })).rejects.toThrow();
    expect(await decrypt(alice.device, receive, m)).toEqual(clear);
    await expect(decrypt(alice.device, receive, m)).rejects.toThrow();
  }
});
it("bounds skipped keys and UTF-8 length", () => {
  const r = new Ratchet(chain());
  expect(() => r.take(257)).toThrow("RATCHET_GAP_EXCEEDED");
  r.take(256);
  expect(r.skipped.size).toBe(256);
  expect(bytesToHex(r.take(0))).toBe(msg.messageKey0Hex);
  expect(() => r.take(0)).toThrow();
  expect(() => pad({ kind: "text", markdown: "a".repeat(16385) })).toThrow();
});

it("rejects signed payloads with malformed previews, media or cards before rendering", () => {
  for (const value of [
    { kind: "text", markdown: "ok", mentions: [{}] },
    { kind: "text", markdown: "ok", attachments: [{ mediaId: "../x" }] },
    { kind: "text", markdown: "ok", replyTo: { previewSnippet: [] } },
    { kind: "share_card", localAppUuid: crypto.randomUUID(), title: {}, summary: "x" },
    { kind: "reaction", targetMessageId: "1", reactionKey: "<iframe>", active: true },
  ]) {
    const raw = utf(jcs(value));
    const data = new Uint8Array(256);
    new DataView(data.buffer).setUint32(0, raw.length);
    data.set(raw, 4);
    expect(() => unpad(data)).toThrow();
  }
});
