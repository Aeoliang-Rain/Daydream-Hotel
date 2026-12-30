// Integration driver for the managed room path. As in verify-mls.mjs, only
// the device WASM creates MLS packets and commits. All control operations
// here use the room consent, including key packages and Welcome delivery.
import assert from "node:assert/strict";
import { randomUUID as uuid } from "node:crypto";
import { createMlsClient } from "../sdk/dist/e2ee.js";

const encode = (text) => new TextEncoder().encode(text);
const coordinates = (session, id, fileId) =>
  encode(JSON.stringify(["daydream.delivery/1", session, "room", id, null, null, ...(fileId ? [fileId] : [])]));
const devices = (members) => members.map((entry) => entry.deviceId).sort();

export function managedRoom(peer, permit, app) {
  const { session } = permit;
  const gid = Buffer.from(session.replaceAll("-", ""), "hex").toString("base64");
  const address = { groupId: session, transportGroup: session, route: "room" };
  const raw = async (command, body = {}, status = 200) => {
    const result = await peer.exec("mls", {
      ...permit, command, mls: { deviceId: peer.device, ...body },
    }, status);
    if (status === 403) assert.equal(result.error, "ROOM_ACCESS_DENIED");
    return result;
  };
  const control = createMlsClient((command, body) => raw(command, body));
  const summary = () => {
    peer.vault.mlsRequireDream(gid, app.dream);
    peer.vault.mlsRequireMode(gid, true);
    return JSON.parse(peer.vault.mlsGroupSummary(gid));
  };
  const pending = (id) => JSON.parse(peer.vault.mlsPendingDelivery(gid, id));
  const status = async (members) => {
    const state = await peer.exec("status", permit);
    assert.equal(state.context.app, app.dream);
    assert.equal(state.context.epoch, String(app.epoch));
    assert.equal(state.context.session, session);
    assert.ok(state.context.roster);
    assert.equal(typeof state.latest, "string");
    for (const flag of ["manager", "managerAvailable", "owner", "initialized", "joined"])
      assert.equal(typeof state[flag], "boolean");
    if (state.owner) assert.ok(state.manager);
    if (state.manager) assert.ok(state.managerAvailable && (!state.initialized || state.joined));
    assert(Number.isSafeInteger(state.available) && state.available >= 0);
    if (members) {
      assert.deepEqual(devices(state.devices), members.map((m) => m.device).sort());
      for (const member of members) {
        assert.deepEqual(state.devices.find((d) => d.deviceId === member.device), member.identity);
      }
    }
    return state;
  };
  async function publish() {
    const { packageB64 } = JSON.parse(peer.vault.mlsGenerateKeyPackage());
    const result = await control.publishKeyPackages([packageB64]);
    assert.equal(result.inserted, 1);
    assert(result.available > 0);
    return packageB64;
  }
  async function create() {
    assert.equal((await status()).initialized, false);
    const group = JSON.parse(peer.vault.mlsCreateRoom(gid, app.dream));
    const saved = await control.createGroup(session, group.treeHashHex);
    assert.equal(saved.epoch, 0);
    assert.equal(saved.treeHash, group.treeHashHex);
    assert.throws(() => peer.vault.mlsRequireMode(gid, false));
    const ready = await status();
    assert(ready.owner && ready.initialized && ready.joined);
    return group;
  }
  async function commit(bundle, addedDevices, removedDevices, { beforeSubmit, restart } = {}) {
    const pendingMembership = (group) => JSON.parse(
      peer.vault.mlsPendingMembership(gid, BigInt(group.epoch), group.treeHashHex),
    );
    if (restart) {
      // Losing connectivity before submission must preserve the exact proposal.
      peer.restart();
      const recovered = pendingMembership(summary());
      assert.deepEqual(recovered, { bundle, addedDevices, removedDevices });
      ({ bundle, addedDevices, removedDevices } = recovered);
    }
    const proposal = {
      groupId: session,
      expectedEpoch: bundle.expectedEpoch,
      commitB64: bundle.commitB64,
      nextTreeHash: bundle.nextTreeHashHex,
      addedDevices,
      removedDevices,
      ...(bundle.welcomeB64 && { welcomeB64: bundle.welcomeB64 }),
    };
    await beforeSubmit?.(proposal);
    const ack = await control.submitCommit(proposal);
    assert.equal(ack.epoch, bundle.expectedEpoch + 1);
    assert.equal(ack.treeHash, bundle.nextTreeHashHex);
    // If the response was lost, replay the accepted commit from the log
    // after restart. The owner must not consume a second KeyPackage.
    if (restart) peer.restart();
    const local = restart ? await sync() : JSON.parse(
      peer.vault.mlsConfirmPendingCommit(gid, bundle.commitB64, BigInt(ack.epoch), ack.treeHash),
    );
    assert.equal(local.treeHashHex, ack.treeHash);
    assert.equal(pendingMembership(local), null);
    return local;
  }
  async function add(target, options) {
    const { userId: travelerId, deviceId } = target.identity;
    const key = await control.claimKeyPackage(deviceId);
    assert.equal(key.deviceId, target.device);
    assert.equal(key.travelerId, travelerId);
    const bundle = JSON.parse(peer.vault.mlsPrepareAddMember(gid, key.packageB64));
    const member = { deviceId, travelerId, historyMode: "after_join" };
    return commit(bundle, [member], [], options);
  }
  async function remove(target) {
    const { instanceId, userId, deviceId } = target.identity;
    const identity = JSON.stringify({ instanceId, userId, deviceId });
    const bundle = JSON.parse(peer.vault.mlsPrepareRemoveMember(gid, identity));
    const group = await commit(bundle, [], [deviceId]);
    assert(!devices(group.members).includes(deviceId));
    return group;
  }
  async function sync() {
    let local = summary();
    for (;;) {
      const page = await control.fetchCommitsPage(session, local.epoch);
      for (const entry of page.commits) {
        assert.equal(entry.epoch, local.epoch + 1);
        local = JSON.parse(peer.vault.mlsProcessCommit(gid, entry.commitB64, entry.treeHash));
        assert.equal(local.treeHashHex, entry.treeHash);
        assert.equal(local.epoch, entry.epoch);
      }
      if (!page.hasMore) break;
      assert(page.commits.length);
    }
    const remote = await control.groupStatus(session);
    assert.equal(local.epoch, remote.epoch);
    assert.equal(local.treeHashHex, remote.treeHash);
    return local;
  }
  async function join({ rejoin = false } = {}) {
    const welcomes = await control.fetchWelcomes();
    assert.equal(welcomes.length, 1);
    const [welcome] = welcomes;
    assert.equal(welcome.groupId, session);
    if (rejoin) assert(summary().epoch < welcome.epoch);
    const joined = JSON.parse(
      peer.vault.mlsJoinRoom(welcome.welcomeB64, gid, BigInt(welcome.epoch), app.dream),
    );
    assert.equal(joined.epoch, welcome.epoch);
    const local = await sync();
    assert.equal((await control.ackWelcome(welcome.id)).completed, true);
    assert.deepEqual(await control.fetchWelcomes(), []);
    return local;
  }

  // Unqueued proposals are used only for explicitly rejected requests.
  async function queue(text, { id = uuid(), fileId, persist = true } = {}) {
    const state = await status();
    const group = summary();
    const remote = await control.groupStatus(session);
    assert.deepEqual(remote.revokedDeviceIds, []);
    assert.equal(group.treeHashHex, remote.treeHash);
    assert.equal(group.epoch, remote.epoch);
    assert.deepEqual(devices(group.members), devices(state.devices));
    const body = encode(text);
    const aad = coordinates(session, id, fileId);
    try {
      const sealed = JSON.parse(persist
        ? peer.vault.mlsQueueDelivery(gid, id, body, aad, fileId)
        : peer.vault.mlsPrepareDelivery(gid, body, aad));
      assert.equal(sealed.epoch, remote.epoch);
      if (persist) {
        assert.equal(sealed.fileId, fileId);
        assert.deepEqual(pending(id), sealed);
      }
      const delivery = { ...address, id, ...sealed, ...(fileId && { fileId }) };
      const request = { ...permit, delivery, roster: state.context.roster };
      assert(!JSON.stringify(request).includes(text));
      return request;
    } finally {
      body.fill(0);
      aad.fill(0);
    }
  }
  function settle(request, receipt) {
    const { id, epoch, ciphertextB64 } = request.delivery;
    const { seq } = receipt;
    assert(Number.isSafeInteger(seq) && seq > 0);
    assert.deepEqual(receipt, { ...address, id, epoch, seq, stored: true });
    assert.deepEqual({ ...address, id, ...pending(id) }, request.delivery);
    assert.equal(peer.vault.mlsSettleDelivery(gid, id, ciphertextB64), true);
    assert.equal(pending(id), null);
  }
  function open(item) {
    assert.equal(item.state, "SEALED");
    const { delivery } = item;
    assert.equal(item.id, delivery.id);
    assert.equal(item.message, delivery.id);
    assert.equal(item.sequence, String(delivery.seq));
    assert.equal(item.own, delivery.senderId === peer.identity.userId);
    assert.equal(item.attachment, Boolean(delivery.fileId));
    assert.equal(delivery.groupId, session);
    assert.equal(delivery.transportGroup, session);
    assert.equal(delivery.route, "room");
    assert.equal(delivery.targetDeviceId ?? null, null);
    assert.equal(delivery.sourceId ?? null, null);
    peer.vault.mlsRequireDream(gid, app.dream);
    peer.vault.mlsRequireMode(gid, true);
    const result = JSON.parse(peer.vault.mlsOpenDelivery(gid, delivery.ciphertextB64));
    assert.equal(result.epoch, delivery.epoch);
    assert.equal(result.groupIdB64, gid);
    assert.equal(result.sender.instanceId, peer.identity.instanceId);
    assert.equal(result.sender.deviceId, delivery.senderDevice);
    assert.equal(result.sender.userId, delivery.senderId);
    const aad = coordinates(session, delivery.id, delivery.fileId);
    assert.equal(result.aadB64, Buffer.from(aad).toString("base64"));
    return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(result.plaintextB64, "base64"));
  }
  return { gid, control, raw, status, publish, create, add, remove, sync, join, queue, pending, settle, open };
}

export async function billed(db, dream, peer) {
  const used = await db.query(
    "SELECT coalesce(sum(bytes),0)::bigint AS n FROM billed_size WHERE traveler_id=$1 AND dream_id=$2",
    [peer.identity.userId, dream],
  );
  return Number(used.rows[0].n);
}

export async function storedDelivery(db, dream, peer, before, request, receipt) {
  const { id, ciphertextB64 } = request.delivery;
  const cipher = Buffer.from(ciphertextB64, "base64");
  assert.equal((await billed(db, dream, peer)) - before, cipher.length);
  const result = await db.query(
    `SELECT s.ledger_key,b.payload,b.replica,d.ciphertext,d.seq::text
       FROM secure_message s
       JOIN mls_delivery d ON d.id=s.message_id AND d.seq=s.n AND d.sender_device=s.sender
       JOIN journal j ON j.k=s.ledger_key AND j.traveler_id=d.sender_id AND j.dream_id=$3
       JOIN record_blob b ON b.digest=j.digest
      WHERE s.message_id=$1 AND s.room=$2 AND NOT s.retracted AND d.sender_id=$4
        AND d.sender_device=$5 AND d.group_id=s.room AND d.transport_group=s.room AND d.route='room'`,
    [id, request.session, dream, peer.identity.userId, peer.device],
  );
  assert.equal(result.rowCount, 1);
  const [row] = result.rows;
  assert.equal(row.seq, String(receipt.seq));
  assert.equal(row.ledger_key, "@sealed/" + id);
  assert.deepEqual(row.payload, row.replica);
  assert.deepEqual(JSON.parse(row.payload.toString()), { delivery: id });
  assert.deepEqual(row.ciphertext, cipher);
  return row;
}
