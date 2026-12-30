import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import init, { DeviceVault, openSyncCachePacket } from "./dist/device/device.js";

await init({
  module_or_path: await readFile(new URL("./dist/device/device_bg.wasm", import.meta.url)),
});
{
  // A managed room uses the standard MLS library and keeps only the exact
  // unacknowledged ciphertext in its device outbox.
  const id = () => crypto.randomUUID();
  const bytes = (s) => new TextEncoder().encode(s);
  const dream = id();
  const room = id();
  const gid = Buffer.from(room.replaceAll("-", ""), "hex").toString("base64");
  const alice = new DeviceVault("hotel", "alice", "a");
  const bob = new DeviceVault("hotel", "bob", "b");
  const from = alice.publicIdentity();
  const to = bob.publicIdentity();
  const initial = JSON.parse(alice.mlsCreateRoom(gid, dream));
  const add = JSON.parse(alice.mlsPrepareAddMember(gid, JSON.parse(bob.mlsGenerateKeyPackage()).packageB64));
  const wrap = crypto.getRandomValues(new Uint8Array(32));
  const restart = DeviceVault.resume(from, wrap, alice.protect(wrap));
  alice.free();
  const waiting = JSON.parse(restart.mlsPendingMembership(gid, 0n, initial.treeHashHex));
  assert.deepEqual(waiting.bundle, add);
  assert.deepEqual(waiting.addedDevices, [{ travelerId: "bob", deviceId: "b", historyMode: "after_join" }]);
  assert.throws(() => restart.mlsPendingMembership(gid, 1n, initial.treeHashHex));
  assert.throws(() => restart.mlsProcessCommit(gid, add.commitB64, initial.treeHashHex));
  restart.mlsProcessCommit(gid, add.commitB64, add.nextTreeHashHex);
  assert.equal(restart.mlsPendingMembership(gid, 1n, add.nextTreeHashHex), "null");
  assert.throws(() => bob.mlsJoinRoom(add.welcomeB64, gid, 2n, dream));
  bob.mlsJoinRoom(add.welcomeB64, gid, 1n, dream);
  assert.throws(() => bob.mlsJoinRoom(add.welcomeB64, gid, 1n, dream));
  assert.throws(() => bob.mlsRequireMode(gid, false));
  assert.throws(() => restart.mlsRequireDream(gid, id()));
  const message = id();
  const file = id();
  const text = "第一封";
  const metadata = "protected-file-descriptor";
  const coordinates = (key, attachment) =>
    bytes(JSON.stringify(["daydream.delivery/1", room, "room", key, null, null, ...(attachment ? [attachment] : [])]));
  const aad = coordinates(message);
  const packet = JSON.parse(restart.mlsQueueDelivery(gid, message, bytes(text), aad));
  const fileMsg = id();
  const attachmentAad = coordinates(fileMsg, file);
  assert.throws(() => restart.mlsQueueDelivery(gid, fileMsg, bytes(metadata), attachmentAad, id()));
  assert.throws(() => restart.mlsQueueDelivery(gid, fileMsg, bytes(metadata), attachmentAad));
  const attachment = JSON.parse(restart.mlsQueueDelivery(gid, fileMsg, bytes(metadata), attachmentAad, file));
  assert.equal(attachment.fileId, file);
  assert.ok(!JSON.stringify(attachment).includes(metadata));
  assert.throws(() => restart.mlsQueueDelivery(gid, message, bytes("again"), aad), /REPLAY/);
  const saved = restart.protect(wrap);
  restart.free();
  assert.ok(!Buffer.from(saved).includes(bytes(metadata)));
  assert.throws(() => DeviceVault.resume(to, wrap, saved), /INTEGRITY/);
  assert.throws(() => DeviceVault.resume(from, new Uint8Array(32), saved), /INTEGRITY/);
  assert.throws(() => DeviceVault.resume(from, wrap, saved.slice(1)), /INTEGRITY/);
  const restored = DeviceVault.resume(from, wrap, saved);
  restored.mlsRequireDream(gid, dream);
  restored.mlsRequireMode(gid, true);
  assert.deepEqual(JSON.parse(restored.mlsPendingDelivery(gid, message)), packet);
  assert.deepEqual(JSON.parse(restored.mlsPendingDelivery(gid, fileMsg)), attachment);
  const list = (v) => JSON.parse(v.mlsListPendingDeliveries(gid));
  assert.deepEqual(list(restored), [
    { id: message, attachment: false }, { id: fileMsg, attachment: true },
  ].sort((a, b) => (a.id < b.id ? -1 : 1)));
  assert.deepEqual(list(bob), []);
  assert.throws(() => restored.mlsDiscardDelivery(gid, message, attachment.ciphertextB64), /INTEGRITY/);
  assert.throws(() => restored.mlsDiscardDelivery(gid, id(), packet.ciphertextB64), /MISSING_KEY/);
  assert.throws(() => restored.mlsSettleDelivery(gid, message, attachment.ciphertextB64), /INTEGRITY/);
  assert.deepEqual(JSON.parse(restored.mlsPendingDelivery(gid, message)), packet);
  const read = (device, delivery, expected, data) => {
    const value = JSON.parse(device.mlsOpenDelivery(gid, delivery.ciphertextB64));
    assert.equal(value.plaintextB64, Buffer.from(expected).toString("base64"));
    assert.equal(value.aadB64, Buffer.from(data).toString("base64"));
    assert.equal(value.sender.deviceId, "a");
    assert.equal(value.epoch, 1);
  };
  read(restored, packet, text, aad);
  read(restored, attachment, metadata, attachmentAad);
  assert.throws(() => bob.mlsOpenDelivery(gid, packet.ciphertextB64.slice(1)));
  read(bob, attachment, metadata, attachmentAad);
  const loaded = DeviceVault.resume(to, wrap, bob.protect(wrap));
  bob.free();
  read(loaded, attachment, metadata, attachmentAad);
  assert.throws(() => loaded.mlsDecryptApplication(gid, attachment.ciphertextB64));
  read(loaded, packet, text, aad);
  assert.equal(restored.mlsSettleDelivery(gid, message, packet.ciphertextB64), true);
  assert.equal(restored.mlsPendingDelivery(gid, message), "null");
  assert.deepEqual(list(restored), [{ id: fileMsg, attachment: true }]);
  assert.throws(() => restored.mlsSettleDelivery(gid, message, packet.ciphertextB64), /MISSING_KEY/);
  const removed = JSON.parse(restored.mlsPrepareRemoveMember(gid, JSON.stringify({
    instanceId: "hotel", userId: "bob", deviceId: "b",
  })));
  const withdrawing = JSON.parse(restored.mlsPendingMembership(gid, 1n, add.nextTreeHashHex));
  assert.deepEqual(withdrawing.removedDevices, ["b"]);
  restored.mlsConfirmPendingCommit(gid, removed.commitB64, 2n, removed.nextTreeHashHex);
  assert.equal(loaded.mlsProcessCommit(gid, removed.commitB64, removed.nextTreeHashHex), "null");
  assert.throws(() => loaded.mlsOpenDelivery(gid, packet.ciphertextB64));
  restored.mlsLeaveLocal(gid);
  restored.mlsCreateRoom(gid, dream);
  assert.equal(restored.mlsPendingDelivery(gid, fileMsg), "null");
  assert.throws(() => restored.mlsOpenDelivery(gid, attachment.ciphertextB64));
  loaded.free();
  restored.free();
  wrap.fill(0);
  console.log("MLS room consent scope, dropped receipt, exact retry, attachment and removal OK");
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
  const scopeA = "11111111-1111-4111-8111-111111111111";
  const scopeB = "22222222-2222-4222-8222-222222222222";
  const g0 = JSON.parse(alice.mlsCreateScoped(gid, scopeA));
  assert.equal(g0.epoch, 0);
  alice.mlsRequireDream(gid, scopeA);
  alice.mlsRequireMode(gid, false);
  assert.throws(() => alice.mlsRequireMode(gid, true));
  assert.throws(() => alice.mlsRequireDream(gid, scopeB));
  const otherGroup = b64("mls-room-check-2");
  alice.mlsCreateScoped(otherGroup, scopeB);
  alice.mlsRequireDream(otherGroup, scopeB);
  assert.throws(() => alice.mlsRequireDream(otherGroup, scopeA));
  const ct0 = alice.mlsEncryptApplication(
    gid,
    new TextEncoder().encode("before-bob"),
    new Uint8Array(),
  );
  const secret0 = alice.mlsExportSecret(
    gid,
    new TextEncoder().encode("sync"),
    new Uint8Array(),
    32,
  );

  // Add Bob -> epoch 1
  const kpBob = JSON.parse(bob.mlsGenerateKeyPackage());
  const addBob = JSON.parse(alice.mlsPrepareAddMember(gid, kpBob.packageB64));
  // Duplicate pending commit rejected
  assert.throws(() => alice.mlsPrepareSelfUpdate(gid));
  const g1 = JSON.parse(
    alice.mlsConfirmPendingCommit(gid, addBob.commitB64, 1n, addBob.nextTreeHashHex),
  );
  assert.equal(g1.epoch, 1);
  const bobJoined = JSON.parse(bob.mlsJoinFromWelcome(addBob.welcomeB64, gid, 1n));
  assert.equal(bobJoined.treeHashHex, g1.treeHashHex);
  // Forward secrecy: newly joined Bob cannot decrypt epoch 0 ciphertext
  assert.throws(() => bob.mlsDecryptApplication(gid, ct0));
  // Delivery persists an authenticated local copy without weakening ordinary MLS replay checks.
  const deliveryAad = new TextEncoder().encode("mailbox");
  const sealed = JSON.parse(alice.mlsPrepareDelivery(
    gid, new TextEncoder().encode("authenticated-delivery"), deliveryAad,
  ));
  assert.equal(sealed.epoch, 1);
  assert(!JSON.stringify(sealed).includes("authenticated-delivery"));
  const readDelivery = (vault) => {
    const message = JSON.parse(vault.mlsOpenDelivery(gid, sealed.ciphertextB64));
    assert.equal(message.epoch, 1);
    assert.equal(message.sender.deviceId, aliceId.deviceId);
    assert.equal(message.aadB64, b64("mailbox"));
    assert.equal(message.plaintextB64, b64("authenticated-delivery"));
  };
  readDelivery(alice);
  readDelivery(bob);
  readDelivery(bob);
  assert.throws(() => bob.mlsDecryptApplication(gid, sealed.ciphertextB64));
  assert.throws(() => alice.mlsOpenDelivery(otherGroup, sealed.ciphertextB64));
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
  readDelivery(alice2);
  alice2.mlsRequireDream(gid, scopeA);
  alice2.mlsRequireDream(otherGroup, scopeB);
  assert.throws(() => alice2.mlsRequireDream(gid, scopeB));
  assert.equal(JSON.parse(alice2.mlsGroupSummary(gid)).treeHashHex, g1.treeHashHex);

  // Concurrent commit conflict: Bob prepares self-update, Alice wins with add(Carol)
  const bobLoser = JSON.parse(bob.mlsPrepareSelfUpdate(gid));
  const kpCarol = JSON.parse(carol.mlsGenerateKeyPackage());
  const addCarol = JSON.parse(alice2.mlsPrepareAddMember(gid, kpCarol.packageB64));
  const g2 = JSON.parse(
    alice2.mlsConfirmPendingCommit(gid, addCarol.commitB64, 2n, addCarol.nextTreeHashHex),
  );
  // Bob discards losing pending commit, replays Alice's winning commit, converges
  bob.mlsDiscardPendingCommit(gid, bobLoser.commitB64);
  const bob2 = JSON.parse(bob.mlsProcessCommit(gid, addCarol.commitB64, g2.treeHashHex));
  assert.equal(bob2.treeHashHex, g2.treeHashHex);
  const carol2 = JSON.parse(carol.mlsJoinFromWelcome(addCarol.welcomeB64, gid, 2n));
  assert.equal(carol2.treeHashHex, g2.treeHashHex);

  // Concurrent cross-epoch delivery: Alice sends at epoch 2 while Bob commits Self-Update
  // to epoch 3; Carol processes epoch 3 commit FIRST, then decrypts Alice's in-flight epoch 2 message.
  const ct2InFlight = alice2.mlsEncryptApplication(
    gid,
    new TextEncoder().encode("in-flight-epoch-2"),
    new Uint8Array(),
  );
  const updBob = JSON.parse(bob.mlsPrepareSelfUpdate(gid));
  const g3Upd = JSON.parse(
    bob.mlsConfirmPendingCommit(gid, updBob.commitB64, 3n, updBob.nextTreeHashHex),
  );
  carol.mlsProcessCommit(gid, updBob.commitB64, g3Upd.treeHashHex);
  alice2.mlsProcessCommit(gid, updBob.commitB64, g3Upd.treeHashHex);
  const pt2InFlight = JSON.parse(carol.mlsDecryptApplication(gid, ct2InFlight));
  assert.equal(pt2InFlight.epoch, 2);
  assert.equal(
    Buffer.from(pt2InFlight.plaintextB64, "base64").toString("utf8"),
    "in-flight-epoch-2",
  );
  // Replay of decrypted prior-epoch ciphertext is rejected.
  assert.throws(() => carol.mlsDecryptApplication(gid, ct2InFlight));

  // Removal secrecy + PCS prior-epoch purge: remove Bob -> epoch 4.
  // Pre-removal epoch 3 ciphertext cannot be decrypted after Remove PCS purge,
  // and removed Bob cannot decrypt post-removal epoch 4 ciphertext.
  const ct3PreRemove = alice2.mlsEncryptApplication(
    gid,
    new TextEncoder().encode("pre-remove-epoch-3"),
    new Uint8Array(),
  );
  const bobMlsId = { instanceId: bobId.instanceId, userId: bobId.userId, deviceId: bobId.deviceId };
  const rmBob = JSON.parse(alice2.mlsPrepareRemoveMember(gid, JSON.stringify(bobMlsId)));
  const g4 = JSON.parse(
    alice2.mlsConfirmPendingCommit(gid, rmBob.commitB64, 4n, rmBob.nextTreeHashHex),
  );
  carol.mlsProcessCommit(gid, rmBob.commitB64, g4.treeHashHex);
  assert.throws(() => carol.mlsDecryptApplication(gid, ct3PreRemove));
  const ct4 = alice2.mlsEncryptApplication(
    gid,
    new TextEncoder().encode("after-bob"),
    new Uint8Array(),
  );
  const pt4 = JSON.parse(carol.mlsDecryptApplication(gid, ct4));
  assert.equal(pt4.epoch, 4);
  assert.equal(Buffer.from(pt4.plaintextB64, "base64").toString("utf8"), "after-bob");
  assert.throws(() => bob.mlsDecryptApplication(gid, ct4));
  bob.mlsProcessCommit(gid, rmBob.commitB64, g4.treeHashHex);
  assert.throws(() => bob.mlsGroupSummary(gid));

  // Batch KeyPackage generation (`PERF-05`)
  const batchKps = JSON.parse(carol.mlsGenerateKeyPackages(4));
  assert.equal(batchKps.packages.length, 4);
  for (const kp of batchKps.packages) {
    assert.equal(kp.ciphersuite, 1);
    assert.ok(typeof kp.packageB64 === "string" && kp.packageB64.length > 0);
  }
  assert.throws(() => carol.mlsGenerateKeyPackages(0));
  assert.throws(() => carol.mlsGenerateKeyPackages(65));

  // Password wrap/unwrap with production Argon2id cost floor & location/scope mismatch rejection
  const dataKey = crypto.getRandomValues(new Uint8Array(32));
  const pw = new TextEncoder().encode("correct horse battery staple!");
  const scope = JSON.stringify({
    instanceId: "hotel",
    userId: "alice",
    dreamId: "dream-1",
    resourceId: "diary",
    location: "local",
    keyVersion: 1,
  });
  const wrapped = alice2.passwordWrapKey(pw, dataKey, scope);
  const unwrapped = alice2.passwordUnwrapKey(pw, wrapped, scope);
  assert.deepEqual(unwrapped, dataKey);
  assert.throws(() =>
    alice2.passwordUnwrapKey(new TextEncoder().encode("wrong password"), wrapped, scope),
  );
  assert.throws(() => alice2.passwordUnwrapKey(pw, wrapped, scope.replace("diary", "other")));
  assert.throws(() => alice2.passwordUnwrapKey(pw, wrapped, scope.replace('"local"', '"cloud"')));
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
  const syncPacketA1 = alice2.syncSealItem(
    syncKeyA1,
    scopeA1,
    new TextEncoder().encode("private-sync-payload"),
  );
  assert(!syncPacketA1.includes("private-sync-payload"));
  assert.equal(
    new TextDecoder().decode(openSyncCachePacket("hotel", "alice", syncKeyA1, syncPacketA1, scopeA1)),
    "private-sync-payload",
  );
  assert.throws(() => openSyncCachePacket("hotel", "bob", syncKeyA1, syncPacketA1, scopeA1));
  assert.throws(() => openSyncCachePacket("other", "alice", syncKeyA1, syncPacketA1, scopeA1));
  assert.equal(
    new TextDecoder().decode(alice2.syncOpenItem(syncKeyA1, syncPacketA1, scopeA1)),
    "private-sync-payload",
  );
  assert.throws(() => alice2.syncOpenItem(syncKeyB1, syncPacketA1, scopeA1));
  for (const changed of [
    { instanceId: "other-hotel" },
    { userId: "bob" },
    { dreamId: "dream-2" },
    { objectId: "obj-b" },
    { itemId: "other" },
    { keyVersion: 2 },
    { revision: 2 },
  ]) {
    const expected = JSON.stringify({ ...JSON.parse(scopeA1), ...changed });
    assert.throws(() => alice2.syncOpenItem(syncKeyA1, syncPacketA1, expected));
  }
  const tamperedSync = JSON.parse(syncPacketA1);
  tamperedSync.scope.objectId = "obj-b";
  assert.throws(() => alice2.syncOpenItem(syncKeyA1, JSON.stringify(tamperedSync), scopeA1));
  const scopeA2 = JSON.stringify({
    instanceId: "hotel",
    userId: "alice",
    dreamId: "dream-1",
    objectId: "obj-a",
    keyVersion: 2,
    itemId: "entry-2",
    revision: 2,
  });
  const syncPacketA2 = alice2.syncSealItem(
    syncKeyA2,
    scopeA2,
    new TextEncoder().encode("post-rotate"),
  );
  assert.throws(() => alice2.syncOpenItem(syncKeyA1, syncPacketA2, scopeA2));
  assert.equal(
    new TextDecoder().decode(alice2.syncOpenItem(syncKeyA2, syncPacketA2, scopeA2)),
    "post-rotate",
  );

  alice2.free();
  bob.free();
  carol.free();
  console.log(
    "MLS WASM 3-device lifecycle, forward/removal secrecy, conflict convergence, resume & Argon2id wrap OK",
  );
}

{
  // Real worker.js + real device_bg.wasm verification for SEC-06, SEC-22 & PERF-05:
  // - Single open IDB handle + 0 readwrite commits on read-only ops
  // - Batch mlsGenerateKeyPackages commits once
  // - Uint8Array buffers passed to mlsEncryptApplication / passwordSealPayload / passwordOpenPayload are wiped
  // - Sealed UnlockGuard in IDB enforces 3-strike lockout (4th wrong password -> PASSWORD_LOCKED)
  const storeData = new Map();
  let idbOpens = 0;
  let idbWriteCommits = 0;
  const makeRequest = (fn) => {
    const req = {};
    queueMicrotask(() => {
      try {
        req.result = fn();
        req.onsuccess?.();
      } catch (e) {
        req.error = e;
        req.onerror?.();
      }
    });
    return req;
  };
  const fakeDb = {
    createObjectStore() {},
    transaction(_store, mode = "readonly") {
      const tx = { oncomplete: null, onabort: null };
      let aborted = false;
      let writes = 0;
      tx.abort = () => {
        aborted = true;
        queueMicrotask(() => tx.onabort?.());
      };
      const os = {
        get: (key) =>
          makeRequest(() => {
            const val = storeData.get(key);
            if (mode === "readonly") queueMicrotask(() => tx.oncomplete?.());
            return val;
          }),
        put: (val, key) => {
          writes += 1;
          storeData.set(key, val);
          queueMicrotask(() => {
            if (!aborted) {
              idbWriteCommits += 1;
              tx.oncomplete?.();
            }
          });
        },
        delete: (key) => {
          writes += 1;
          storeData.delete(key);
          queueMicrotask(() => {
            if (!aborted) {
              idbWriteCommits += 1;
              tx.oncomplete?.();
            }
          });
        },
      };
      return {
        ...tx,
        objectStore: () => os,
        set oncomplete(fn) {
          tx.oncomplete = fn;
        },
        set onabort(fn) {
          tx.onabort = fn;
        },
      };
    },
    close() {},
  };
  globalThis.indexedDB = {
    open() {
      idbOpens += 1;
      const req = { result: fakeDb };
      queueMicrotask(() => {
        req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
  };
  const origFetch = globalThis.fetch;
  let allowProof = true;
  let proofContext = "room-login";
  let proofBody;
  globalThis.fetch = async (url, req) => {
    if (url === "../client/rpc") {
      assert.equal(req.headers["X-Daydream-Context"], proofContext);
      const { command, data } = JSON.parse(req.body);
      assert.equal(command, "roomDevice");
      proofBody = req.body;
      if (req.headers["X-Daydream-Worker"]) {
        assert.match(data.requestDigest, /^[a-f0-9]{64}$/);
        if (Object.hasOwn(data, "ref")) assert.equal(data.ref, true);
        assert.equal(data.dreamCall, undefined);
        assert.equal(data.ticket, undefined);
        assert.deepEqual(Object.keys(data.args), ["groupIdB64"]);
      } else {
        assert.ok(data.dreamCall && data.device);
      }
      assert.ok(!("plaintext" in data.args) && !("plaintextB64" in data.args));
      return Response.json({
        approved: true, nonce: allowProof ? data.nonce : "stale",
        op: data.op, device: data.device, groupIdB64: data.args.groupIdB64,
      });
    }
    const u = String(url);
    if (u.endsWith("device_bg.wasm")) {
      const bytes = await readFile(new URL("./dist/device/device_bg.wasm", import.meta.url));
      return new Response(bytes, { headers: { "content-type": "application/wasm" } });
    }
    return origFetch(url);
  };
  const replies = new Map();
  globalThis.self = {
    onmessage: null,
    postMessage(msg, transfer) {
      const resolve = replies.get(msg.id);
      if (resolve) {
        replies.delete(msg.id);
        const delivered =
          msg.value instanceof Uint8Array &&
          Array.isArray(transfer) &&
          transfer.includes(msg.value.buffer)
            ? { ...msg, value: new Uint8Array(msg.value) }
            : msg;
        resolve(delivered);
      }
    },
  };
  await import("./dist/device/worker.js");
  let nextId = 1;
  const callWorker = (payload) =>
    new Promise((resolve) => {
      const id = nextId++;
      replies.set(id, resolve);
      globalThis.self.onmessage({ data: { id, temporary: false, ...payload } });
    });

  const created = await callWorker({ instance: "inst-w", user: "alice-w", op: "create" });
  assert.equal(created.ok, true);
  const { generation, device } = created.value;
  const base = { instance: "inst-w", user: "alice-w", generation };
  const dreamOne = "11111111-1111-4111-8111-111111111111";
  const browserTicket = (dream, identity = device) => ({
    context: "room-login",
    business: {
      dreamCall: crypto.randomUUID(), dream, device: identity.deviceId,
      source: "local", digest: "d".repeat(64), epoch: 1,
    },
  });

  // Missing deviceId rejected with DEVICE_CHANGED
  const noDev = await callWorker({ ...base, op: "mlsGenerateKeyPackages", args: { count: 4 } });
  assert.deepEqual(noDev, { id: noDev.id, ok: false, code: "DEVICE_CHANGED" });

  // PERF-05: Batch 4 KeyPackages commits exactly once
  const commitsBeforeBatch = idbWriteCommits;
  const batchRes = await callWorker({
    ...base,
    ...browserTicket(dreamOne),
    op: "mlsGenerateKeyPackages",
    args: { deviceId: device.deviceId, dream: dreamOne, count: 4 },
  });
  assert.equal(batchRes.ok, true);
  assert.equal(batchRes.value.packages.length, 4);
  assert.equal(idbWriteCommits - commitsBeforeBatch, 1);

  // Each dream joins through the regular Worker entry. Switching accounts
  // drops the current in-memory vault so both reads use persisted membership.
  const inviter = new DeviceVault(base.instance, "inviter", "pc");
  const rooms = [
    {
      dream: "11111111-1111-4111-8111-111111111111",
      groupIdB64: Buffer.from("room-one").toString("base64"),
    },
    {
      dream: "22222222-2222-4222-8222-222222222222",
      groupIdB64: Buffer.from("room-two").toString("base64"),
    },
  ];
  const memberships = [];
  for (const [index, room] of rooms.entries()) {
    inviter.mlsCreateScoped(room.groupIdB64, room.dream);
    const pkg = batchRes.value.packages[index];
    const add = JSON.parse(inviter.mlsPrepareAddMember(room.groupIdB64, pkg.packageB64));
    const confirmed = JSON.parse(
      inviter.mlsConfirmPendingCommit(room.groupIdB64, add.commitB64, 1n, add.nextTreeHashHex),
    );
    const joined = await callWorker({
      ...base,
      ...browserTicket(room.dream),
      op: "mlsJoinFromWelcome",
      args: {
        ...room,
        deviceId: device.deviceId,
        welcomeB64: add.welcomeB64,
        epoch: confirmed.epoch,
      },
    });
    assert.equal(joined.ok, true);
    assert.equal(joined.value.treeHashHex, confirmed.treeHashHex);
    memberships.push(confirmed);
  }
  const incoming = inviter.mlsEncryptApplication(
    rooms[0].groupIdB64, new TextEncoder().encode("synthetic incoming"), new Uint8Array(),
  );
  inviter.free();
  const otherAccount = await callWorker({ instance: base.instance, user: "other-w", op: "create" });
  assert.equal(otherAccount.ok, true);
  const beforeReopen = idbWriteCommits;
  for (const [index, room] of rooms.entries()) {
    const args = { ...room, deviceId: device.deviceId };
    const summary = await callWorker({ ...base, ...browserTicket(room.dream), op: "mlsGroupSummary", args });
    assert.equal(summary.ok, true);
    assert.equal(summary.value.treeHashHex, memberships[index].treeHashHex);
    assert.equal(summary.value.epoch, memberships[index].epoch);
    const differentDream = { ...args, dream: rooms[1 - index].dream };
    const outside = await callWorker({
      ...base, ...browserTicket(differentDream.dream), op: "mlsGroupSummary", args: differentDream,
    });
    assert.equal(outside.ok, false);
    assert.equal(outside.value, undefined);
    assert.equal(idbWriteCommits, beforeReopen);
    const reopened = await callWorker({ ...base, ...browserTicket(room.dream), op: "mlsGroupSummary", args });
    assert.equal(reopened.ok, true);
    assert.deepEqual(reopened.value, summary.value);
  }
  console.log("Two Worker dream memberships joined, persisted, reopened and read only in scope OK");

  // Create group, read-only summary skips commit, encrypt wipes Uint8Array
  const explicitGroup = crypto.randomUUID();
  const gid = Buffer.from(explicitGroup.replaceAll("-", ""), "hex").toString("base64");
  const grp = await callWorker({
    ...base,
    ...browserTicket(rooms[0].dream),
    op: "mlsCreateGroup",
    args: {
      deviceId: device.deviceId,
      dream: "11111111-1111-4111-8111-111111111111",
      groupIdB64: gid,
    },
  });
  assert.equal(grp.ok, true);
  const commitsBeforeSummary = idbWriteCommits;
  for (const dream of [undefined, "22222222-2222-4222-8222-222222222222"]) {
    const denied = await callWorker({
      ...base,
      ...browserTicket(dream),
      op: "mlsGroupSummary",
      args: { deviceId: device.deviceId, groupIdB64: gid, dream },
    });
    assert.equal(denied.ok, false);
  }
  const sum = await callWorker({
    ...base,
    ...browserTicket(dreamOne),
    op: "mlsGroupSummary",
    args: {
      deviceId: device.deviceId,
      dream: "11111111-1111-4111-8111-111111111111",
      groupIdB64: gid,
    },
  });
  assert.equal(sum.ok, true);
  assert.equal(idbWriteCommits, commitsBeforeSummary, "read-only mlsGroupSummary must not commit");

  const pt = new TextEncoder().encode("worker-secret-msg");
  const aad = new TextEncoder().encode("worker-aad");
  const enc = await callWorker({
    ...base,
    ...browserTicket(dreamOne),
    op: "mlsEncryptApplication",
    args: {
      deviceId: device.deviceId,
      dream: "11111111-1111-4111-8111-111111111111",
      groupIdB64: gid,
      plaintext: pt,
      aad,
    },
  });
  assert.equal(enc.ok, true);
  assert.ok(
    pt.every((b) => b === 0),
    "worker must wipe plaintext Uint8Array",
  );
  assert.ok(
    aad.every((b) => b === 0),
    "worker must wipe aad Uint8Array",
  );

  // Existing creator-managed groups require a fresh business proof too.
  {
    const hash = async (text) => Buffer.from(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)),
    ).toString("hex");
    const checkedArgs = () => JSON.parse(proofBody).data.args;
    assert.deepEqual(checkedArgs(), {
      groupIdB64: gid,
      plaintextHash: await hash("worker-secret-msg"),
      aadHash: await hash("worker-aad"),
    });
    const common = { dream: dreamOne, deviceId: device.deviceId, groupIdB64: gid };
    const act = (op, args = {}, ticket = browserTicket(dreamOne)) =>
      callWorker({ ...base, ...ticket, op, args: { ...common, ...args } });
    const before = idbWriteCommits;
    for (const op of [
      "mlsGenerateKeyPackages", "mlsGroupSummary", "mlsEncryptApplication",
      "mlsDecryptApplication", "mlsExportSecret", "mlsLeaveLocal",
      "mlsPrepareDelivery", "mlsOpenDelivery", "mlsPrepareSelfUpdate",
      "mlsPrepareAddMember", "mlsPrepareRemoveMember", "mlsConfirmPendingCommit",
      "mlsDiscardPendingCommit", "mlsProcessCommit",
    ]) {
      const denied = await act(op, {}, {});
      assert.equal(denied.code, "ROOM_ACCESS_DENIED", op);
      assert.equal(denied.value, undefined);
    }

    const malformed = browserTicket(dreamOne);
    malformed.business.unrelated = "extra";
    const oldProof = proofBody;
    assert.equal((await act("mlsGroupSummary", {}, malformed)).ok, false);
    assert.equal(proofBody, oldProof);
    const incomingArgs = { groupIdB64: rooms[0].groupIdB64, ciphertextB64: incoming };
    const snapshot = () => ({
      label: new TextEncoder().encode("ddh-snapshot"), context: new Uint8Array(8), len: 32,
    });
    allowProof = false;
    for (const [op, input] of [
      ["mlsGroupSummary", {}], ["mlsDecryptApplication", incomingArgs],
      ["mlsPrepareSelfUpdate", {}],
    ]) {
      const denied = await act(op, input);
      assert.equal(denied.ok, false);
      assert.equal(denied.value, undefined);
      assert.equal(JSON.parse(proofBody).data.op, op);
      assert.equal(idbWriteCommits, before);
    }
    allowProof = true;
    // Even if the remote site would approve, the worker keeps the key local.
    const priorProof = proofBody;
    const refusedKey = await act("mlsExportSecret", snapshot());
    assert.equal(refusedKey.code, "ROOM_ACCESS_DENIED");
    assert.equal(refusedKey.value, undefined);
    assert.equal(proofBody, priorProof);
    assert.equal(idbWriteCommits, before);
    const opened = await act("mlsDecryptApplication", incomingArgs);
    assert.equal(opened.value?.plaintextB64, btoa("synthetic incoming"));
    assert.deepEqual(checkedArgs(), {
      groupIdB64: incomingArgs.groupIdB64, ciphertextHash: await hash(incoming),
    });

    const update = await act("mlsPrepareSelfUpdate");
    assert.equal(update.ok, true);
    const { commitB64, nextTreeHashHex, expectedEpoch } = update.value;
    assert.deepEqual(checkedArgs().bundle, { commitB64, nextTreeHashHex, expectedEpoch });
    assert.equal((await act("mlsDiscardPendingCommit", { commitB64 })).ok, true);

    // A history grant binds this source, the message body and this dispatch.
    // Neither a fetch nor a history transfer sends a source digest upstream.
    const text = "synthetic history";
    const id = crypto.randomUUID();
    const target = crypto.randomUUID();
    const pair = Buffer.from(crypto.randomUUID().replaceAll("-", ""), "hex").toString("base64");
    const bytes = (s) => new TextEncoder().encode(s);
    const delivery = (message, sourceId = null) => ({
      groupIdB64: sourceId ? pair : gid,
      plaintext: bytes(message),
      aad: bytes(JSON.stringify([
        "daydream.delivery/1", explicitGroup, "mail", sourceId ? crypto.randomUUID() : id,
        sourceId, sourceId ? target : null,
      ])),
    });
    const first = await act("mlsPrepareDelivery", delivery(text));
    assert.equal(first.ok, true);
    assert.deepEqual(checkedArgs().delivery, first.value);
    assert.equal(checkedArgs().plaintextHash, await hash(text));
    const original = { ciphertextB64: first.value.ciphertextB64 };
    assert.equal((await act("mlsOpenDelivery", original)).ok, true);
    assert.deepEqual(checkedArgs(), { groupIdB64: gid, ...original });
    const openForHistory = async (ticket) => {
      const input = { ...original, historySource: true };
      assert.equal((await act("mlsOpenDelivery", input, ticket)).ok, true);
      assert.deepEqual(checkedArgs(), { groupIdB64: gid, ...input });
    };
    const history = browserTicket(dreamOne);
    await openForHistory(history);
    assert.equal((await act("mlsCreateGroup", { groupIdB64: pair }, history)).ok, true);
    const recipient = new DeviceVault(base.instance, "recipient", target);
    const pkg = JSON.parse(recipient.mlsGenerateKeyPackages(1)).packages[0];
    const add = await act("mlsPrepareAddMember", {
      groupIdB64: pair, packageB64: pkg.packageB64,
    }, history);
    assert.equal(add.ok, true);
    assert.deepEqual(checkedArgs().bundle, {
      commitB64: add.value.commitB64, expectedEpoch: 0, welcomeB64: add.value.welcomeB64,
      nextTreeHashHex: add.value.nextTreeHashHex,
    });
    const added = await act("mlsConfirmPendingCommit", {
      groupIdB64: pair, epoch: 1, commitB64: add.value.commitB64,
      treeHash: add.value.nextTreeHashHex,
    }, history);
    assert.equal(added.value?.members.length, 2);
    recipient.mlsJoinScoped(add.value.welcomeB64, pair, 1n, dreamOne);
    const forwarded = await act("mlsPrepareDelivery", delivery(text, id), history);
    assert.equal(forwarded.ok, true);
    assert.equal(checkedArgs().historySource, true);
    assert.deepEqual(checkedArgs().delivery, forwarded.value);
    assert.ok(!proofBody.includes(text) && !proofBody.includes(btoa(text)));
    assert.ok(!proofBody.includes(await hash(text)) && !("plaintextHash" in checkedArgs()));
    const received = JSON.parse(recipient.mlsOpenDelivery(pair, forwarded.value.ciphertextB64));
    assert.equal(received.plaintextB64, btoa(text));
    recipient.free();
    assert.equal((await act("mlsPrepareDelivery", delivery(text, id), history)).ok, false);

    for (const difference of ["body", "source", "dispatch"]) {
      const t = browserTicket(dreamOne);
      await openForHistory(t);
      const beforeMismatch = idbWriteCommits;
      const changed = delivery(difference === "body" ? "different" : text,
        difference === "source" ? crypto.randomUUID() : id);
      const denied = await act("mlsPrepareDelivery", changed,
        difference === "dispatch" ? browserTicket(dreamOne) : t);
      assert.equal(denied.ok, false);
      assert.equal(denied.value, undefined);
      assert.equal(idbWriteCommits, beforeMismatch);
      assert.equal(JSON.parse(proofBody).data.op, "mlsOpenDelivery");
      assert.ok(changed.plaintext.every((b) => b === 0));
    }
    const remove = await act("mlsPrepareRemoveMember", {
      groupIdB64: pair, target: added.value.members.find((m) => m.deviceId === target),
    });
    assert.equal(remove.ok, true);
    assert.deepEqual(checkedArgs().bundle, {
      commitB64: remove.value.commitB64, expectedEpoch: 1,
      nextTreeHashHex: remove.value.nextTreeHashHex,
    });
    assert.equal((await act("mlsDiscardPendingCommit", {
      groupIdB64: pair, commitB64: remove.value.commitB64,
    })).ok, true);
    console.log("Worker creator-routed MLS proofs, rejected state rollback and scoped history OK");
  }

  // SEC-07 & SEC-22: passwordSealPayload (0 IDB commits!) + 3 wrong passwordOpenPayload -> 4th PASSWORD_LOCKED
  const pwScope = {
    instanceId: "inst-w",
    userId: "alice-w",
    dreamId: "dream-w",
    resourceId: "diary-w",
    location: "local",
    keyVersion: 1,
  };
  const commitsBeforeSeal = idbWriteCommits;
  const sealPw = new TextEncoder().encode("correct-worker-pass");
  const sealPt = new TextEncoder().encode('{"secret":"ok"}');
  const sealed = await callWorker({
    ...base,
    op: "passwordSealPayload",
    args: { deviceId: device.deviceId, scope: pwScope, password: sealPw, plaintext: sealPt },
  });
  assert.equal(sealed.ok, true);
  assert.equal(idbWriteCommits, commitsBeforeSeal, "read-only passwordSealPayload must not commit");
  assert.ok(sealPw.every((b) => b === 0));
  assert.ok(sealPt.every((b) => b === 0));

  // A resource refusal is not a failed password. The guard and persisted
  // snapshot are unchanged, and a subsequent supported restore still works.
  const overBudget = structuredClone(sealed.value);
  overBudget.wrappedKey.mCostKib = 524289;
  const rejectedPassword = new TextEncoder().encode("correct-worker-pass");
  const rejected = await callWorker({
    ...base,
    op: "passwordOpenPayload",
    args: {
      deviceId: device.deviceId,
      scope: pwScope,
      password: rejectedPassword,
      sealed: overBudget,
    },
  });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.code, "RECOVERY_RESOURCE_LIMIT");
  assert.ok(rejectedPassword.every((b) => b === 0));
  assert.equal(idbWriteCommits, commitsBeforeSeal);

  // Normal unlocked open succeeds with 0 IDB commits
  const okOpen = await callWorker({
    ...base,
    op: "passwordOpenPayload",
    args: {
      deviceId: device.deviceId,
      scope: pwScope,
      password: new TextEncoder().encode("correct-worker-pass"),
      sealed: sealed.value,
    },
  });
  assert.equal(okOpen.ok, true);
  assert.equal(new TextDecoder().decode(okOpen.value), '{"secret":"ok"}');
  assert.equal(idbWriteCommits, commitsBeforeSeal, "normal passwordOpenPayload must not commit");

  // 3 wrong password attempts -> 4th attempt returns PASSWORD_LOCKED (even with correct password!)
  for (let i = 0; i < 3; i++) {
    const wrong = await callWorker({
      ...base,
      op: "passwordOpenPayload",
      args: {
        deviceId: device.deviceId,
        scope: pwScope,
        password: new TextEncoder().encode(`wrong-pass-${i}`),
        sealed: sealed.value,
      },
    });
    assert.equal(wrong.ok, false);
    assert.equal(wrong.code, "INTEGRITY");
  }
  const locked = await callWorker({
    ...base,
    op: "passwordOpenPayload",
    args: {
      deviceId: device.deviceId,
      scope: pwScope,
      password: new TextEncoder().encode("correct-worker-pass"),
      sealed: sealed.value,
    },
  });
  assert.equal(locked.ok, false);
  assert.equal(locked.code, "PASSWORD_LOCKED");
  assert.equal(idbOpens, 1, "worker must reuse single open IDB handle");

  // PERF-P1-3: Hot vault cache reuses in-memory DeviceVault across repeated syncSealItem /
  // syncOpenItem / mlsGroupSummary / 64-KP batch calls without re-invoking DeviceVault.resume,
  // and cleanly invalidates when IndexedDB revision advances externally (multi-tab write).
  const origResume = DeviceVault.resume;
  let resumeCalls = 0;
  DeviceVault.resume = (...a) => {
    resumeCalls += 1;
    return origResume.apply(DeviceVault, a);
  };
  try {
    const syncKey = crypto.getRandomValues(new Uint8Array(32));
    const syncScope = {
      instanceId: "inst-w",
      userId: "alice-w",
      dreamId: "dream-hot",
      objectId: "obj-hot",
      keyVersion: 1,
      itemId: "item-1",
      revision: 1,
    };
    const commitsBeforeHot = idbWriteCommits;
    for (let i = 0; i < 10; i++) {
      const sealedItem = await callWorker({
        ...base,
        op: "syncSealItem",
        args: {
          deviceId: device.deviceId,
          keyBytes: new Uint8Array(syncKey),
          scope: { ...syncScope, itemId: `item-${i}` },
          plaintext: new TextEncoder().encode(`payload-${i}`),
        },
      });
      assert.equal(sealedItem.ok, true);
      const openedItem = await callWorker({
        ...base,
        op: "syncOpenItem",
        args: {
          deviceId: device.deviceId,
          keyBytes: new Uint8Array(syncKey),
          scope: { ...syncScope, itemId: `item-${i}` },
          packet: sealedItem.value,
        },
      });
      assert.equal(openedItem.ok, true);
      assert.equal(new TextDecoder().decode(openedItem.value), `payload-${i}`);
    }
    assert.equal(
      resumeCalls,
      0,
      "hot vault cache must avoid DeviceVault.resume on repeated sync ops",
    );
    assert.equal(idbWriteCommits, commitsBeforeHot, "read-only sync ops must not commit to IDB");

    // Batch 64 KeyPackages in worker executes in a single IDB commit using cached hot vault.
    const batch64 = await callWorker({
      ...base,
      ...browserTicket(dreamOne),
      op: "mlsGenerateKeyPackages",
      args: { deviceId: device.deviceId, dream: dreamOne, count: 64 },
    });
    assert.equal(batch64.ok, true);
    assert.equal(batch64.value.packages.length, 64);
    assert.equal(resumeCalls, 0, "64-KP batch must reuse hot vault without resume");
    assert.equal(idbWriteCommits - commitsBeforeHot, 1, "64-KP batch must commit once");

    // Simulate another tab updating IndexedDB revision -> hot vault MUST invalidate & resume fresh.
    const scopeKey = JSON.stringify(["inst-w", "alice-w"]);
    const record = storeData.get(scopeKey);
    storeData.set(scopeKey, { ...record, revision: (record.revision ?? 0) + 1 });
    const afterExternalUpdate = await callWorker({
      ...base,
      ...browserTicket(dreamOne),
      op: "mlsGroupSummary",
      args: {
        deviceId: device.deviceId,
        dream: "11111111-1111-4111-8111-111111111111",
        groupIdB64: gid,
      },
    });
    assert.equal(afterExternalUpdate.ok, true);
    assert.equal(resumeCalls, 1, "external IDB revision bump must invalidate hot vault and resume");
  } finally {
    DeviceVault.resume = origResume;
  }

  // The simulated backend returns a nonce-bound authorization. A valid
  // queue is durable. Failed or stale replies leave the prior vault intact.
  {
    const dream = rooms[0].dream;
    const id = crypto.randomUUID();
    const session = crypto.randomUUID();
    const groupIdB64 = Buffer.from(session.replaceAll("-", ""), "hex").toString("base64");
    const fileId = crypto.randomUUID();
    const ticket = browserTicket(dream);
    const managed = {
      ...base, ...ticket,
      business: { ...ticket.business, session, ref: crypto.randomUUID(), ticket: crypto.randomUUID(), permission: "e2eeSend" },
    };
    const common = { deviceId: device.deviceId, dream, groupIdB64 };
    const roomOp = (op, args = {}) => callWorker({ ...managed, op, args: { ...common, ...args } });
    const before = idbWriteCommits;
    const unbound = await callWorker({ ...base, op: "mlsCreateGroup", args: common });
    assert.equal(unbound.ok, false);
    const badPort = new MessageChannel();
    badPort.port1.onmessage = () => {
      badPort.port1.postMessage({ approved: true });
      badPort.port1.close();
    };
    assert.equal((await callWorker({
      ...managed, op: "mlsCreateGroup", args: common, authorization: badPort.port2,
    })).ok, false);
    assert.equal(idbWriteCommits, before);
    const createRoom = await roomOp("mlsCreateGroup");
    assert.equal(createRoom.ok, true);
    assert.equal(idbWriteCommits, before + 1);
    const withBrowser = (changed, identity = managed, args = common, op = "mlsGroupSummary") => {
      const channel = new MessageChannel();
      channel.port1.onmessage = async ({ data }) => {
        const input = changed ? { ...data, ticket: crypto.randomUUID() } : data;
        const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(input)));
        const body = JSON.stringify({ command: "roomDevice", data: {
          op: data.op, nonce: data.nonce, device: data.device,
          args: { groupIdB64: data.args.groupIdB64 },
          ...(data.ref === undefined ? {} : { ref: true }),
          requestDigest: Buffer.from(digest).toString("hex"),
        } });
        channel.port1.postMessage({ body, headers: {
          "X-Daydream-Context": managed.context, "X-Daydream-Worker": "test-session",
        } });
        channel.port1.close();
      };
      return callWorker({
        ...identity, op, args, authorization: channel.port2,
      });
    };
    assert.equal((await withBrowser(true)).ok, false);
    assert.equal((await withBrowser(false)).ok, true);
    assert.ok(!proofBody.includes(managed.business.dreamCall));
    assert.ok(!proofBody.includes(managed.business.ticket));
    const explicit = { ...base, ...browserTicket(dream) };
    const explicitArgs = { ...common, groupIdB64: gid };
    assert.equal((await withBrowser(true, explicit, explicitArgs)).ok, false);
    assert.equal((await withBrowser(false, explicit, explicitArgs)).ok, true);
    assert.equal(JSON.parse(proofBody).data.ref, undefined);
    assert.ok(!proofBody.includes(explicit.business.dreamCall));
    const snapshot = (len = 32) => ({
      ...explicitArgs, label: new TextEncoder().encode("ddh-snapshot"), context: new Uint8Array(8), len,
    });
    const exportKey = (changed = false, len = 32) =>
      withBrowser(changed, explicit, snapshot(len), "mlsExportSecret");
    assert.equal((await exportKey(true)).ok, false);
    assert.equal((await exportKey(false, 16)).ok, false);
    allowProof = false;
    assert.equal((await exportKey()).ok, false);
    allowProof = true;
    const key = await exportKey();
    assert.equal(key.value?.length, 32);
    key.value.fill(0);
    assert.deepEqual(JSON.parse(proofBody).data.args, { groupIdB64: gid });
    assert.equal(idbWriteCommits, before + 1);
    const privateText = "device-only-file-description";
    const coordinates = JSON.stringify(["daydream.delivery/1", session, "room", id, null, null, fileId]);
    const prepare = () => ({
      id, fileId, plaintext: new TextEncoder().encode(privateText),
      aad: new TextEncoder().encode(coordinates),
    });
    const refused = prepare();
    allowProof = false;
    assert.equal((await roomOp("mlsQueueDelivery", refused)).ok, false);
    assert.ok(refused.plaintext.every((b) => b === 0));
    assert.equal(idbWriteCommits, before + 1);
    allowProof = true;
    const absent = await roomOp("mlsPendingDelivery", { id });
    assert.equal(absent.ok, true);
    assert.equal(absent.value, null);
    const sample = prepare();
    const queued = await roomOp("mlsQueueDelivery", sample);
    assert.equal(queued.ok, true);
    assert.equal(queued.value.fileId, fileId);
    assert.ok(sample.plaintext.every((b) => b === 0) && sample.aad.every((b) => b === 0));
    assert.equal(idbWriteCommits, before + 2);
    assert.ok(!proofBody.includes(privateText));
    assert.ok(!proofBody.includes(Buffer.from(privateText).toString("base64")));
    const request = JSON.parse(proofBody).data;
    assert.deepEqual(request.args.delivery, queued.value);
    assert.equal(request.args.aadB64, Buffer.from(coordinates).toString("base64"));
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(privateText));
    assert.equal(request.args.plaintextHash, Buffer.from(digest).toString("hex"));
    assert.equal((await roomOp("mlsQueueDelivery", prepare())).ok, false);
    assert.deepEqual((await roomOp("mlsPendingDelivery", { id })).value, queued.value);
    const ciphertextB64 = queued.value.ciphertextB64;
    // Reopen the protected state as after a different tab or a worker restart.
    const scope = JSON.stringify([base.instance, base.user]);
    const refreshState = () => {
      const stored = storeData.get(scope);
      storeData.set(scope, { ...stored, revision: stored.revision + 1 });
    };
    refreshState();
    const expected = [{ id, attachment: true }];
    const listPending = () => roomOp("mlsListPendingDeliveries");
    assert.deepEqual((await listPending()).value, expected);
    assert.deepEqual(JSON.parse(proofBody).data.args, { groupIdB64 });
    assert.ok(!proofBody.includes(id) && !proofBody.includes(fileId));
    const browserList = await withBrowser(false, managed, common, "mlsListPendingDeliveries");
    assert.deepEqual(browserList.value, expected);
    assert.deepEqual(JSON.parse(proofBody).data.args, { groupIdB64 });
    assert.equal(idbWriteCommits, before + 2);
    for (const op of ["mlsListPendingDeliveries", "mlsDiscardDelivery"]) {
      const refused = await callWorker({ ...explicit, op, args: { ...common, id, ciphertextB64 } });
      assert.equal(refused.ok, false);
      assert.equal(refused.value, undefined);
    }
    for (const op of ["mlsOpenDelivery", "mlsDecryptApplication", "mlsGroupSummary", "mlsLeaveLocal"]) {
      const cross = await callWorker({ ...base, op, args: { ...common, ciphertextB64 } });
      assert.equal(cross.ok, false);
      assert.equal(cross.value, undefined);
    }
    assert.equal((await roomOp("mlsSettleDelivery", { id, ciphertextB64: "wrong" })).ok, false);
    allowProof = false;
    assert.equal((await roomOp("mlsSettleDelivery", { id, ciphertextB64 })).ok, false);
    assert.equal((await roomOp("mlsDiscardDelivery", { id, ciphertextB64 })).ok, false);
    assert.equal((await listPending()).ok, false);
    assert.equal((await roomOp("mlsOpenDelivery", { ciphertextB64 })).ok, false);
    allowProof = true;
    assert.equal(idbWriteCommits, before + 2);
    const retry = await roomOp("mlsPendingDelivery", { id });
    assert.deepEqual(retry.value, queued.value);
    const reopened = await roomOp("mlsOpenDelivery", { ciphertextB64 });
    assert.equal(reopened.ok, true);
    assert.equal(reopened.value.plaintextB64, Buffer.from(privateText).toString("base64"));
    const settled = await roomOp("mlsSettleDelivery", { id, ciphertextB64 });
    assert.equal(settled.value, true);
    assert.equal((await roomOp("mlsPendingDelivery", { id })).value, null);
    assert.deepEqual((await listPending()).value, []);

    // A lost receipt and an explicit user discard are separate paths. Never
    // remove a later packet just because it reused an earlier business ID.
    const next = await roomOp("mlsQueueDelivery", prepare());
    assert.equal(next.ok, true);
    const commitCount = idbWriteCommits;
    const discard = (token) => roomOp("mlsDiscardDelivery", token);
    assert.equal((await discard({ id, ciphertextB64 })).ok, false);
    const active = { id, ciphertextB64: next.value.ciphertextB64 };
    assert.equal((await discard({ ...active, id: crypto.randomUUID() })).ok, false);
    refreshState();
    assert.deepEqual((await listPending()).value, expected);
    assert.deepEqual((await roomOp("mlsPendingDelivery", { id })).value, next.value);
    assert.equal(idbWriteCommits, commitCount);
    const cancelled = await discard(active);
    assert.equal(cancelled.value, true);
    const proof = JSON.parse(proofBody).data;
    assert.equal(proof.op, "mlsDiscardDelivery");
    assert.deepEqual(proof.args, { groupIdB64, ...active });
    assert.equal(idbWriteCommits, commitCount + 1);
    refreshState();
    assert.deepEqual((await listPending()).value, []);
    assert.equal((await roomOp("mlsPendingDelivery", { id })).value, null);
    assert.equal((await roomOp("mlsSettleDelivery", active)).ok, false);
    assert.equal((await discard(active)).ok, false);
    assert.equal(idbWriteCommits, commitCount + 1);
    console.log("Worker room scope, durable outbox, separate discard and receipt OK");
  }

  // A business UI has no grant to remove a persistent device. A failed
  // response, mismatched challenge or stale session must leave it intact.
  const persisted = JSON.stringify([base.instance, base.user]);
  const previous = storeData.get(persisted);
  const context = "session-a";
  const proofService = globalThis.fetch;
  const denyDeletion = async () => {
    const denial = await callWorker({ ...base, context, op: "clear" });
    assert.equal(denial.code, "DEVICE_CHANGED");
    assert.equal(storeData.get(persisted), previous);
  };
  globalThis.fetch = async (url, opts) => {
    assert.equal(url, "../client/rpc");
    assert.equal(opts.headers["X-Daydream-Context"], context);
    return new Response("", { status: 403 });
  };
  await denyDeletion();
  globalThis.fetch = async () => Response.json({ nonce: "old", cleared: device.deviceId });
  await denyDeletion();

  proofContext = context;
  globalThis.fetch = proofService;
  // Separate worker instances model a logout and a new incognito login.
  // The same account has a real existing identity which must not be reused,
  // replaced, or even opened by either temporary worker.
  const commitsBeforeTemporary = idbWriteCommits;
  const incognito = { instance: base.instance, user: base.user, temporary: true, context };
  await import("./dist/device/worker.js?isolated=first");
  const first = await callWorker({ ...incognito, op: "create" });
  assert.equal(first.ok, true);
  assert.notEqual(first.value.device.deviceId, device.deviceId);
  const ephemeral = { ...incognito, generation: first.value.generation };
  const temporaryPackage = await callWorker({
    ...browserTicket(dreamOne, first.value.device), ...ephemeral, op: "mlsGenerateKeyPackages",
    args: { deviceId: first.value.device.deviceId, dream: dreamOne, count: 1 },
  });
  assert.equal(temporaryPackage.ok, true);
  assert(temporaryPackage.value.packages[0].packageB64);
  assert.deepEqual((await callWorker({ ...incognito, op: "create" })).value, first.value);
  assert.equal((await callWorker({ ...ephemeral, op: "attest" })).code, "UNTRUSTED_DEVICE");
  assert.equal((await callWorker({ ...ephemeral, op: "clear" })).code, "UNTRUSTED_DEVICE");
  for (const changed of [{ temporary: false }, { user: "bob" }, { context: "next" }]) {
    const refused = await callWorker({ ...incognito, ...changed, op: "status" });
    assert.equal(refused.code, "DEVICE_CHANGED");
  }
  await import("./dist/device/worker.js?isolated=second");
  const next = { ...incognito, context: "session-b" };
  assert.equal((await callWorker({ ...next, op: "status" })).value, null);
  const second = await callWorker({ ...next, op: "create" });
  assert.equal(second.ok, true);
  assert.notEqual(second.value.device.deviceId, first.value.device.deviceId);
  assert.equal(idbOpens, 1);
  assert.equal(idbWriteCommits, commitsBeforeTemporary);
  assert.equal(storeData.get(persisted), previous);

  globalThis.fetch = origFetch;
  console.log("Temporary login uses a separate memory-only worker and preserves the saved identity");
  console.log(
    "Worker.js IDB handle reuse, hot vault cache, read-only zero-commit, buffer wipe & sealed UnlockGuard lockout OK",
  );
}
