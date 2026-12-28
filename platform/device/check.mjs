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
  const legacy = new DeviceVault("hotel", "alice", "pc");
  const bob = new DeviceVault("hotel", "bob", "phone");
  const carol = new DeviceVault("hotel", "carol", "tablet");
  const bobId = JSON.parse(bob.publicIdentity());
  const carolId = JSON.parse(carol.publicIdentity());
  const aliceId = JSON.parse(legacy.publicIdentity());

  // Reopen a historical group with no recorded dream. Reading never assigns
  // ownership. Only a matching, freshly retrieved record restores its scope.
  const g0 = JSON.parse(legacy.mlsCreateGroup(gid));
  const legacyKey = crypto.getRandomValues(new Uint8Array(32));
  const savedLegacy = legacy.protect(legacyKey);
  legacy.free();
  const alice = DeviceVault.resume(JSON.stringify(aliceId), legacyKey, savedLegacy);
  legacyKey.fill(0);
  assert.equal(g0.epoch, 0);
  const scopeA = "11111111-1111-4111-8111-111111111111";
  const scopeB = "22222222-2222-4222-8222-222222222222";
  assert.throws(() => alice.mlsRequireDream(gid, scopeA));
  assert.throws(() => alice.mlsRequireDream(gid, scopeB));
  assert.throws(() => alice.mlsRecoverScope(gid, scopeA, 1n, g0.treeHashHex));
  assert.throws(() => alice.mlsRecoverScope(gid, scopeA, 0n, "00".repeat(32)));
  assert.throws(() => alice.mlsRequireDream(gid, scopeA));
  alice.mlsRecoverScope(gid, scopeA, 0n, g0.treeHashHex);
  alice.mlsRequireDream(gid, scopeA);
  assert.throws(() => alice.mlsRecoverScope(gid, scopeB, 0n, g0.treeHashHex));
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
  globalThis.fetch = async (url) => {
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
      globalThis.self.onmessage({ data: { id, ...payload } });
    });

  const created = await callWorker({ instance: "inst-w", user: "alice-w", op: "create" });
  assert.equal(created.ok, true);
  const { generation, device } = created.value;
  const base = { instance: "inst-w", user: "alice-w", generation };

  // Missing deviceId rejected with DEVICE_CHANGED
  const noDev = await callWorker({ ...base, op: "mlsGenerateKeyPackages", args: { count: 4 } });
  assert.deepEqual(noDev, { id: noDev.id, ok: false, code: "DEVICE_CHANGED" });

  // PERF-05: Batch 4 KeyPackages commits exactly once
  const commitsBeforeBatch = idbWriteCommits;
  const batchRes = await callWorker({
    ...base,
    op: "mlsGenerateKeyPackages",
    args: { deviceId: device.deviceId, count: 4 },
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
  inviter.free();
  const otherAccount = await callWorker({ instance: base.instance, user: "other-w", op: "create" });
  assert.equal(otherAccount.ok, true);
  const beforeReopen = idbWriteCommits;
  for (const [index, room] of rooms.entries()) {
    const args = { ...room, deviceId: device.deviceId };
    const summary = await callWorker({ ...base, op: "mlsGroupSummary", args });
    assert.equal(summary.ok, true);
    assert.equal(summary.value.treeHashHex, memberships[index].treeHashHex);
    assert.equal(summary.value.epoch, memberships[index].epoch);
    const differentDream = { ...args, dream: rooms[1 - index].dream };
    const outside = await callWorker({ ...base, op: "mlsGroupSummary", args: differentDream });
    assert.equal(outside.ok, false);
    assert.equal(outside.value, undefined);
    const restore = await callWorker({
      ...base,
      op: "mlsRecoverScope",
      args: { ...differentDream, epoch: summary.value.epoch, treeHash: summary.value.treeHashHex },
    });
    assert.equal(restore.ok, false);
    assert.equal(restore.value, undefined);
    assert.equal(idbWriteCommits, beforeReopen);
    const reopened = await callWorker({ ...base, op: "mlsGroupSummary", args });
    assert.equal(reopened.ok, true);
    assert.deepEqual(reopened.value, summary.value);
  }
  console.log("Two Worker dream memberships joined, persisted, reopened and read only in scope OK");

  // Create group, read-only summary skips commit, encrypt wipes Uint8Array
  const gid = Buffer.from("worker-mls-room").toString("base64");
  const grp = await callWorker({
    ...base,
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
      op: "mlsGroupSummary",
      args: { deviceId: device.deviceId, groupIdB64: gid, dream },
    });
    assert.equal(denied.ok, false);
  }
  const sum = await callWorker({
    ...base,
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
      op: "mlsGenerateKeyPackages",
      args: { deviceId: device.deviceId, count: 64 },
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

  globalThis.fetch = origFetch;
  console.log(
    "Worker.js IDB handle reuse, hot vault cache, read-only zero-commit, buffer wipe & sealed UnlockGuard lockout OK",
  );
}
