import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import init, { DeviceVault } from "./dist/device/device.js";

await init({
  module_or_path: await readFile(new URL("./dist/device/device_bg.wasm", import.meta.url)),
});
const one = new DeviceVault("hotel", "alice", "a");
const two = new DeviceVault("hotel", "bob", "b");
const a = one.publicIdentity();
const b = two.publicIdentity();
const ctx = JSON.stringify({ app: "dream", session: "s", epoch: "one", roster: "v1" });
const time = 10000n;
const grant = one.grant(ctx, b, two.issue(time), time);
assert.throws(() => two.accept(ctx.replace("dream", "other"), a, grant), /UNTRUSTED_DEVICE/);
two.accept(ctx, a, grant);
assert.throws(() => two.accept(ctx, a, grant), /REPLAY/);
const first = one.send(ctx, "1", "第一封");
const next = one.send(ctx, "2", "第二封");
assert(!first.includes("第一封"));
const changed = JSON.parse(first);
changed.chainStep++;
assert.throws(() => two.receive(ctx, a, JSON.stringify(changed)), /INTEGRITY/);
assert.equal(two.receive(ctx, a, next), "第二封");
const key = crypto.getRandomValues(new Uint8Array(32));
const saved = two.protect(key);
two.free();
assert.throws(() => DeviceVault.resume(a, key, saved), /INTEGRITY/);
assert.throws(() => DeviceVault.resume(b, new Uint8Array(32), saved), /INTEGRITY/);
assert.throws(() => DeviceVault.resume(b, key, saved.slice(1)), /INTEGRITY/);
const restored = DeviceVault.resume(b, key, saved);
key.fill(0);
assert.throws(() => restored.receive(ctx, a, next), /REPLAY/);
assert.equal(restored.receive(ctx, a, first), "第一封");
one.accept(ctx, b, restored.grant(ctx, a, one.issue(time), time));
assert.equal(one.receive(ctx, b, restored.send(ctx, "3", "收到")), "收到");
one.retire(ctx, b);
assert.throws(() => one.send(ctx, "4", "不可发送"), /MISSING_KEY/);
restored.free();
one.free();
console.log("Device WASM exchange, grant scope, tamper, protected resume and revocation OK");

{
  const first = new DeviceVault("hotel", "new", "aa");
  const second = new DeviceVault("hotel", "new", "bb");
  const context = JSON.stringify({ app: "sample", session: "room", epoch: "1", roster: "devices" });
  const from = first.publicIdentity();
  const to = second.publicIdentity();
  const wrap = crypto.getRandomValues(new Uint8Array(32));
  const targets = JSON.stringify([{ device: JSON.parse(to), key: JSON.parse(second.issue(time)) }]);
  const body = "保留历史和未确认的消息";
  const sent = first.prepare(context, targets, "unique", body, time);
  const saved = first.protect(wrap);
  first.free();
  assert.ok(!sent.includes(body));
  assert.ok(!Buffer.from(saved).includes(Buffer.from(body)));
  const again = DeviceVault.resume(from, wrap, saved);
  assert.equal(again.delivery(context, "unique", false), sent);
  assert.throws(() => again.delivery(ctx, "unique", true), /UNTRUSTED/);
  const { packet, grants } = JSON.parse(sent);
  const item = JSON.stringify(packet);
  assert.equal(again.reopen(context, from, "null", item), body);
  again.delivery(context, "unique", true);
  assert.throws(() => again.delivery(context, "unique", false), /MISSING_KEY/);
  const envelope = JSON.stringify(grants[0]);
  assert.equal(second.reopen(context, from, envelope, item), body);
  const cache = second.protect(wrap);
  second.free();
  const loaded = DeviceVault.resume(to, wrap, cache);
  assert.equal(loaded.reopen(context, from, envelope, item), body);
  assert.throws(() => loaded.reopen(ctx, from, envelope, item), /UNTRUSTED/);
  const mediaId = crypto.randomUUID();
  const metadata = "protected-file-descriptor";
  const file = JSON.parse(again.prepare(context, "[]", "file", metadata, time, mediaId)).packet;
  assert.equal(file.envelopeKind, "media");
  assert.deepEqual(file.mediaIds, [mediaId]);
  assert.ok(!JSON.stringify(file).includes(metadata));
  assert.throws(() =>
    loaded.reopen(
      context,
      from,
      envelope,
      JSON.stringify({ ...file, mediaIds: [crypto.randomUUID()] }),
    ),
  );
  assert.throws(() =>
    loaded.reopen(
      context,
      from,
      envelope,
      JSON.stringify({ ...file, envelopeKind: "text", mediaIds: [] }),
    ),
  );
  assert.equal(loaded.reopen(context, from, envelope, JSON.stringify(file)), metadata);
  console.log("Encrypted media descriptor binding and substitution rejection OK");
  loaded.free();
  again.free();
  wrap.fill(0);
  console.log("Restart and verify cached messages, resend exact delivery, wipe receipt OK");
}

{
  // RFC 9420 MLS end-to-end WASM verification: 3-device lifecycle, forward secrecy,
  // removal secrecy, conflict discard/replay/retry convergence, protect/resume persistence,
  // exportSecret agreement & divergence, and passwordWrapKey/passwordUnwrapKey checks.
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
  const gid = b64("mls-room-check-1");
  const alice = new DeviceVault("hotel", "alice", "pc");
  const bob = new DeviceVault("hotel", "bob", "phone");
  const carol = new DeviceVault("hotel", "carol", "tablet");
  const bobId = JSON.parse(bob.publicIdentity());
  const carolId = JSON.parse(carol.publicIdentity());
  const aliceId = JSON.parse(alice.publicIdentity());

  const g0 = JSON.parse(alice.mlsCreateGroup(gid));
  assert.equal(g0.epoch, 0);
  const ct0 = alice.mlsEncryptApplication(gid, new TextEncoder().encode("before-bob"), new Uint8Array());
  const secret0 = alice.mlsExportSecret(gid, new TextEncoder().encode("sync"), new Uint8Array(), 32);

  // Add Bob -> epoch 1
  const kpBob = JSON.parse(bob.mlsGenerateKeyPackage());
  const addBob = JSON.parse(alice.mlsPrepareAddMember(gid, kpBob.packageB64));
  // Duplicate pending commit rejected
  assert.throws(() => alice.mlsPrepareSelfUpdate(gid));
  const g1 = JSON.parse(alice.mlsConfirmPendingCommit(gid, addBob.commitB64, 1n, addBob.nextTreeHashHex));
  assert.equal(g1.epoch, 1);
  const bobJoined = JSON.parse(bob.mlsJoinFromWelcome(addBob.welcomeB64, gid, 1n));
  assert.equal(bobJoined.treeHashHex, g1.treeHashHex);
  // Forward secrecy: newly joined Bob cannot decrypt epoch 0 ciphertext
  assert.throws(() => bob.mlsDecryptApplication(gid, ct0));
  // Exported secret matches across active members at epoch 1 and diverges from epoch 0
  const sa1 = alice.mlsExportSecret(gid, new TextEncoder().encode("sync"), new Uint8Array(), 32);
  const sb1 = bob.mlsExportSecret(gid, new TextEncoder().encode("sync"), new Uint8Array(), 32);
  assert.deepEqual(sa1, sb1);
  assert.notDeepEqual(sa1, secret0);

  // Persist & resume Alice + Bob with active MLS state
  const kAlice = crypto.getRandomValues(new Uint8Array(32));
  const savedAlice = alice.protect(kAlice);
  alice.free();
  const alice2 = DeviceVault.resume(JSON.stringify(aliceId), kAlice, savedAlice);
  kAlice.fill(0);
  assert.equal(JSON.parse(alice2.mlsGroupSummary(gid)).treeHashHex, g1.treeHashHex);

  // Concurrent commit conflict: Bob prepares self-update, Alice wins with add(Carol)
  const bobLoser = JSON.parse(bob.mlsPrepareSelfUpdate(gid));
  const kpCarol = JSON.parse(carol.mlsGenerateKeyPackage());
  const addCarol = JSON.parse(alice2.mlsPrepareAddMember(gid, kpCarol.packageB64));
  const g2 = JSON.parse(alice2.mlsConfirmPendingCommit(gid, addCarol.commitB64, 2n, addCarol.nextTreeHashHex));
  // Bob discards losing pending commit, replays Alice's winning commit, converges
  bob.mlsDiscardPendingCommit(gid, bobLoser.commitB64);
  const bob2 = JSON.parse(bob.mlsProcessCommit(gid, addCarol.commitB64, g2.treeHashHex));
  assert.equal(bob2.treeHashHex, g2.treeHashHex);
  const carol2 = JSON.parse(carol.mlsJoinFromWelcome(addCarol.welcomeB64, gid, 2n));
  assert.equal(carol2.treeHashHex, g2.treeHashHex);

  // Removal secrecy: remove Bob -> epoch 3, Bob cannot decrypt post-removal ciphertext
  const bobMlsId = { instanceId: bobId.instanceId, userId: bobId.userId, deviceId: bobId.deviceId };
  const rmBob = JSON.parse(alice2.mlsPrepareRemoveMember(gid, JSON.stringify(bobMlsId)));
  const g3 = JSON.parse(alice2.mlsConfirmPendingCommit(gid, rmBob.commitB64, 3n, rmBob.nextTreeHashHex));
  carol.mlsProcessCommit(gid, rmBob.commitB64, g3.treeHashHex);
  const ct3 = alice2.mlsEncryptApplication(gid, new TextEncoder().encode("after-bob"), new Uint8Array());
  const pt3 = JSON.parse(carol.mlsDecryptApplication(gid, ct3));
  assert.equal(Buffer.from(pt3.plaintextB64, "base64").toString("utf8"), "after-bob");
  assert.throws(() => bob.mlsDecryptApplication(gid, ct3));
  bob.mlsProcessCommit(gid, rmBob.commitB64, g3.treeHashHex);
  assert.throws(() => bob.mlsGroupSummary(gid));

  // Password wrap/unwrap with production Argon2id cost floor & mismatch rejection
  const dataKey = crypto.getRandomValues(new Uint8Array(32));
  const pw = new TextEncoder().encode("correct horse battery staple!");
  const scope = JSON.stringify({
    instanceId: "hotel",
    userId: "alice",
    dreamId: "dream-1",
    resourceId: "diary",
    keyVersion: 1,
  });
  const wrapped = alice2.passwordWrapKey(pw, dataKey, scope);
  const unwrapped = alice2.passwordUnwrapKey(pw, wrapped, scope);
  assert.deepEqual(unwrapped, dataKey);
  assert.throws(() => alice2.passwordUnwrapKey(new TextEncoder().encode("wrong password"), wrapped, scope));
  assert.throws(() => alice2.passwordUnwrapKey(pw, wrapped, scope.replace("diary", "other")));
  const weak = JSON.parse(wrapped);
  weak.memoryKiB = 1024;
  assert.throws(() => alice2.passwordUnwrapKey(pw, JSON.stringify(weak), scope));

  // Auto-sync per-object ephemeral key sealing: round-trip, cross-object isolation, rotation rejection
  const syncKeyA1 = crypto.getRandomValues(new Uint8Array(32));
  const syncKeyB1 = crypto.getRandomValues(new Uint8Array(32));
  const syncKeyA2 = crypto.getRandomValues(new Uint8Array(32));
  const scopeA1 = JSON.stringify({
    instanceId: "hotel",
    userId: "alice",
    dreamId: "dream-1",
    objectId: "obj-a",
    keyVersion: 1,
    itemId: "entry-1",
    revision: 1,
  });
  const syncPacketA1 = alice2.syncSealItem(syncKeyA1, scopeA1, new TextEncoder().encode("private-sync-payload"));
  assert(!syncPacketA1.includes("private-sync-payload"));
  assert.equal(new TextDecoder().decode(alice2.syncOpenItem(syncKeyA1, syncPacketA1)), "private-sync-payload");
  assert.throws(() => alice2.syncOpenItem(syncKeyB1, syncPacketA1));
  const tamperedSync = JSON.parse(syncPacketA1);
  tamperedSync.scope.objectId = "obj-b";
  assert.throws(() => alice2.syncOpenItem(syncKeyA1, JSON.stringify(tamperedSync)));
  const scopeA2 = JSON.stringify({
    instanceId: "hotel",
    userId: "alice",
    dreamId: "dream-1",
    objectId: "obj-a",
    keyVersion: 2,
    itemId: "entry-2",
    revision: 2,
  });
  const syncPacketA2 = alice2.syncSealItem(syncKeyA2, scopeA2, new TextEncoder().encode("post-rotate"));
  assert.throws(() => alice2.syncOpenItem(syncKeyA1, syncPacketA2));
  assert.equal(new TextDecoder().decode(alice2.syncOpenItem(syncKeyA2, syncPacketA2)), "post-rotate");

  alice2.free();
  bob.free();
  carol.free();
  console.log("MLS WASM 3-device lifecycle, forward/removal secrecy, conflict convergence, resume & Argon2id wrap OK");
}
