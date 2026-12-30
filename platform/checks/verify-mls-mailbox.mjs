// Node 24 runs the same type-only TypeScript mailbox orchestration used by the
// web/native host. All keys, MLS messages and commits come from the real WASM.
import assert from "node:assert/strict";
import { randomUUID as uuid } from "node:crypto";
import { createMailbox } from "../../apps/web/v2/mls-mailbox.ts";
import { createMlsClient } from "../sdk/dist/e2ee.js";

export function mailboxChecks({ mlsCall, alice, bob, bob2, groupId, gidB64, db }) {
  const route = "mail";
  const address = { groupId, route };
  const gid = (id) => id === groupId ? gidB64 : Buffer.from(id.replaceAll("-", ""), "hex").toString("base64");
  const prepare = (sourceId, target) => ({ ...address, sourceId, targetDeviceId: target.device });
  const byDevice = new Map([alice, bob, bob2].map((actor) => [actor.device, actor]));
  const lastPosts = new Map();
  const secrets = [];

  function client(actor) {
    const { vault } = actor;
    const control = createMlsClient(async (command, params) => {
      if (command === "mlsPostMessage") {
        assert(!Object.hasOwn(params, "plaintext"));
        assert(!Object.hasOwn(params, "text"));
        lastPosts.set(params.id, params);
      }
      return (await mlsCall(command, actor, params)).result;
    });
    const summary = async (id) => JSON.parse(vault.mlsGroupSummary(gid(id)));
    async function create(id) {
      const state = JSON.parse(vault.mlsCreateGroup(gid(id)));
      return control.createGroup(id, state.treeHashHex);
    }
    async function add(id, targetDevice, historyMode = "after_join") {
      const receiver = byDevice.get(targetDevice);
      const kp = JSON.parse(receiver.vault.mlsGenerateKeyPackage());
      await mlsCall("mlsPublishKeyPackages", receiver, { packagesB64: [kp.packageB64] });
      const claimed = await control.claimKeyPackage(targetDevice);
      const bundle = JSON.parse(vault.mlsPrepareAddMember(gid(id), claimed.packageB64));
      const accepted = await control.submitCommit({
        groupId: id, expectedEpoch: bundle.expectedEpoch, commitB64: bundle.commitB64,
        nextTreeHash: bundle.nextTreeHashHex, welcomeB64: bundle.welcomeB64,
        addedDevices: [{ travelerId: receiver.user, deviceId: targetDevice, historyMode }],
        removedDevices: [],
      });
      return vault.mlsConfirmPendingCommit(gid(id), bundle.commitB64,
        BigInt(accepted.epoch), bundle.nextTreeHashHex);
    }
    async function sync(id) {
      const state = await summary(id);
      for (const entry of await control.fetchCommits(id, state.epoch)) {
        vault.mlsProcessCommit(gid(id), entry.commitB64, entry.treeHash);
      }
    }
    async function join() {
      for (const welcome of await control.fetchWelcomes()) {
        vault.mlsJoinFromWelcome(welcome.welcomeB64, gid(welcome.groupId), BigInt(welcome.epoch));
        await sync(welcome.groupId);
        await control.ackWelcome(welcome.id);
      }
    }
    const mailbox = createMailbox({
      control, summary, create, add, sync, join, device: async () => actor.identity, encodeGroup: gid,
      beforeSend: async (id) => {
        const server = await control.groupStatus(id);
        assert.equal((await summary(id)).epoch, server.epoch);
        assert.equal(server.revokedDeviceIds.length, 0);
      },
      local: async (op, data) => {
        if (op === "mlsPrepareDelivery")
          return JSON.parse(vault.mlsPrepareDelivery(data.groupIdB64, data.plaintext, data.aad));
        assert.equal(op, "mlsOpenDelivery");
        return JSON.parse(vault.mlsOpenDelivery(data.groupIdB64, data.ciphertextB64));
      },
    });
    return { ...mailbox, add, create };
  }

  const a = client(alice);
  const b = client(bob);
  const b2 = client(bob2);
  async function send(id) {
    const text = "courier-test-" + uuid();
    secrets.push(text);
    const used = async () => Number((await db.query(
      "SELECT coalesce(sum(bytes),0)::bigint AS used FROM billed_size WHERE traveler_id=$1 AND dream_id=(SELECT dream_id FROM mls_group WHERE id=$2)",
      [alice.user, id],
    )).rows[0].used);
    const before = await used();
    const receipt = await a.post(id, route, text);
    assert.equal(await used() - before, Buffer.from(lastPosts.get(receipt.id).ciphertextB64, "base64").length);
    assert.equal(receipt.stored, true);
    assert.equal(receipt.groupId, id);
    assert(!JSON.stringify(lastPosts.get(receipt.id)).includes(text));
    assert(!("ciphertextB64" in receipt));
    // Retrying the identical stored packet is idempotent, without a new receipt.
    const duplicate = (await mlsCall("mlsPostMessage", alice, lastPosts.get(receipt.id))).result;
    assert.equal(duplicate.seq, receipt.seq);
    assert.equal(duplicate.id, receipt.id);
    assert.equal(await used() - before, Buffer.from(lastPosts.get(receipt.id).ciphertextB64, "base64").length);
    return { ...receipt, text };
  }
  let initial;
  let next;
  return {
    async beforeBob() {
      initial = await send(groupId);
      await mlsCall("mlsFetchMessages", bob, address, 403);
    },
    async joinedBob() {
      assert.deepEqual((await b.fetch(groupId, route)).items, []);
      await mlsCall("mlsPrepareHistory", alice, prepare(initial.id, bob), 403);
      next = await send(groupId);
      const received = await b.fetch(groupId, route);
      assert.equal(received.items.length, 1);
      assert.equal(received.items[0].text, next.text);
      assert.equal(received.items[0].id, next.id);
      assert.deepEqual((await b.fetch(groupId, route, received.cursor)).items, []);
      assert.deepEqual((await b.fetch(groupId, "separate")).items, []);
      assert.equal((await b.fetch(groupId, route)).items[0].text, next.text);
    },
    async joinedDevice() {
      assert.deepEqual((await b2.fetch(groupId, route)).items, []);
      await mlsCall("mlsPrepareHistory", bob, prepare(next.id, bob2), 403);
      await mlsCall("mlsPrepareHistory", alice, prepare(initial.id, bob2), 403);
      const sent = await a.shareHistory(prepare(next.id, bob2));
      assert.equal(sent.stored, true);
      assert.equal(sent.joinKind, "device");
      assert.equal(sent.historyMode, "current_snapshot");
      assert.notEqual(lastPosts.get(sent.id).transportGroup, groupId);
      const inbox = await b2.fetch(groupId, route);
      assert.equal(inbox.items.length, 1);
      assert.equal(inbox.items[0].text, next.text);
      assert.equal(inbox.items[0].sourceId, next.id);
      assert.equal((await b.fetch(groupId, route)).items.length, 1);
      await mlsCall("mlsPrepareHistory", alice, prepare(next.id, bob2), 409);
    },
    async removed() {
      const current = await send(groupId);
      await mlsCall("mlsFetchMessages", bob, address, 403);
      await mlsCall("mlsPrepareHistory", alice, prepare(initial.id, bob), 403);
      assert.equal((await b2.fetch(groupId, route)).items.at(-1).text, current.text);
      // A different group selects individual older messages. An unselected
      // message and its old epoch remain outside the new member's authority.
      const other = uuid();
      await a.create(other);
      const approved = await send(other);
      const hidden = await send(other);
      await a.add(other, bob.device, "approved_history");
      assert.equal((await b.fetch(other, route)).items.length, 0);
      const sent = await a.shareHistory({groupId:other,route,sourceId:approved.id,targetDeviceId:bob.device});
      assert.equal(sent.joinKind, "member");
      assert.equal(sent.historyMode, "approved_history");
      assert.equal(sent.stored, true);
      const inbox = await b.fetch(other, route);
      assert.deepEqual(inbox.items.map((entry) => entry.text), [approved.text]);
      assert(!JSON.stringify(inbox).includes(hidden.text));
      const dump = await db.query("SELECT ciphertext FROM mls_delivery");
      for (const row of dump.rows) for (const secret of secrets)
        assert(!row.ciphertext.includes(Buffer.from(secret)));
    },
  };
}
