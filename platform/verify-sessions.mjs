import { billed, managedRoom, storedDelivery } from "./checks/managed-room.mjs";
import { stageProgram } from "./checks/program-fixture.mjs";
import { personalSession } from "./checks/personal-confirmation.mjs";
import { fixtureSource } from "./checks/verify-source.mjs";
import assert from "node:assert/strict";
import { createHash, sign, randomUUID as uuid } from "node:crypto";
import { readFileSync } from "node:fs";
import init, { DeviceVault } from "./device/dist/device/device.js";
import { attachments } from "./sdk/dist/files.js";
import { openMedia, packMedia } from "./sdk/dist/private-media.js";
import { verifyProgram } from "./sdk/dist/program.js";

const pack = JSON.stringify;
const now = () => BigInt(Math.floor(Date.now() / 1000));
const file = (path) => readFileSync(new URL(path, import.meta.url));
const hash = (x) => createHash("sha256").update(x).digest("hex");
export async function signedExample({ rpc, db, builder, instance }, name, title, slug = name, customize) {
  const sourceURL = fixtureSource(db, slug);
  const { id: dream } = await rpc(
    "create",
    { slug, title, summary: "协议五独立梦境", category: "生活", source: sourceURL },
    "studio",
  );
  const pkg = JSON.parse(file(`./fixtures/programs/${name}/dream.json`));
  const { packageManifestDigest: digest } = JSON.parse(file(`./fixtures/programs/${name}/dream.lock.json`));
  const delivered = structuredClone(pkg);
  for (const layer of Object.values(delivered.layers)) {
    if (layer.role !== "cloud") continue;
    assert.equal(hash(Buffer.from(layer.body, "base64url")), layer.sha256);
    Reflect.deleteProperty(layer, "body");
  }
  await verifyProgram(delivered, digest);
  const revision = hash(name).slice(0, 40);
  if (customize) {
    customize(pkg);
    const ctx = await stageProgram(
      { rpc, db, builder, instance }, { dream, source: sourceURL, revision, pkg },
    );
    await rpc("publish", { dream, digest: ctx.digest, policy: "compatible" }, "studio");
    return ctx;
  }
  const signature = sign(
    null,
    Buffer.from(["ddh-program-v1", instance, dream, revision, sourceURL, digest].join("\n")),
    builder.privateKey,
  );
  await rpc("queue", { dream, revision }, "studio");
  await db.query(
    "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)",
    [dream, digest, pkg.version, revision, pkg, signature],
  );
  await db.query(
    "update build_job set status='verified',digest=$1 where dream_id=$2 and revision=$3",
    [digest, dream, revision],
  );
  await rpc("publish", { dream, digest, policy: "compatible" }, "studio");
  return {
    dream,
    digest,
    version: pkg.version,
    sdk: 5,
    protocolVersion: 5,
    hostSdkVersion: "0.5.1",
    manifestVersion: 1,
    source: pkg.defaultFrontend,
  };
}
export async function traveler(args, ctx, name, allow = []) {
  const { db, instance, rpc } = args;
  await db.query("insert into traveler(subject,name) values($1,$1)", [name]);
  const call = (cmd, data = {}, status = 200) => rpc(cmd, data, "traveler", status, name);
  const login = await personalSession(args, name);
  const { id: user } = login.me;
  await call("allowProgram", { dream: ctx.dream, digest: ctx.digest, allow });
  const { epoch, result } = await call("open", ctx);
  await verifyProgram(result, ctx.digest);
  ctx.epoch = epoch;
  async function add() {
    const device = uuid();
    const vault = new DeviceVault(instance, user, device);
    const identity = JSON.parse(vault.publicIdentity());
    async function certify(action, target = identity) {
      const proof = await login.call("beginDevice", { action, signer: device, target });
      await login.device(proof.nonce);
      const signature = vault.attest(pack(proof), action, pack(target), now());
      return (await login.call("confirmDevice", { nonce: proof.nonce, signature })).state;
    }
    async function exec(action, v = {}, code = 200, context = {}) {
      const response = await call(
        "sealed",
        { ...ctx, source: "bridge", ...context, sealed: { action, device, ...v } },
        code,
      );
      return response.error ? response : response.result;
    }
    async function choose(session, access) {
      const permission = access === "read" ? "e2eeRead" : "e2eeSend";
      const consent = { session, permission, purpose: "来信投递和阅读" };
      const proof = await exec("begin", consent);
      assert.equal(proof.scope.app, ctx.dream);
      assert.equal(proof.scope.package, ctx.digest);
      assert.equal(proof.scope.device, device);
      const signature = vault.permit(pack(proof), pack(proof.scope), now());
      const { ticket } = await exec("confirm", { ...consent, signature });
      const permit = { session, permission, ticket };
      await managedRoom({ device, vault, exec }, permit, ctx).publish();
      return permit;
    }
    return { device, vault, certify, identity, exec, choose, trust: await certify("enroll") };
  }
  return { user, call, add };
}
export async function verifySessions(args) {
  await init({ module_or_path: file("./device/dist/device/device_bg.wasm") });
  const { rpc, db } = args;
  const ctx = await signedExample(args, "courier", "云上信使");
  let published;
  for (let offset = 0; !published; offset += 24) {
    const list = await rpc("catalog", { limit: 24, offset, protocol: 5 });
    published = list.find((x) => x.id === ctx.dream);
    if (list.length < 24) break;
  }
  assert.equal(published?.manifest.secure, true);
  const first = await traveler(args, ctx, "northcourier", ["localCompute"]);
  const second = await traveler(args, ctx, "southcourier", ["localCompute"]);
  const a = await first.add();
  const b = await second.add();
  assert.equal(a.trust, "trusted");
  assert.equal(b.trust, "trusted");
  const own = await a.exec("member");
  const recipient = await b.exec("member");
  assert.notEqual(own.member, first.user);
  assert.notEqual(recipient.member, second.user);
  const { session } = await a.exec("create");
  await a.exec("create", {}, 403, { source: "not-declared" });
  await a.exec("create", {}, 409, { epoch: ctx.epoch + 1 });
  await a.exec("rooms", { permission: "e2eeView" }, 403);
  const read = { session, permission: "e2eeRead", purpose: "阅读来信" };
  await a.exec("begin", read, 403);
  async function change(operation, cap, rest) {
    const { revision } = await rpc("sdkPolicy", {}, "admin");
    return rpc(operation, { cap, revision, ...rest }, "admin");
  }
  const policy = (cap, mode) => change("setSdkPolicy", cap, { mode, rules: [] });
  await policy("e2eeRead", "open");
  assert.equal((await a.exec("begin", read, 403)).error, "READER_NOT_APPROVED");
  await change("trustReader", "e2eeRead", { target: ctx.dream, digest: ctx.digest, trusted: true });
  const send = await a.choose(session, "send");
  const reader = await a.choose(session, "read");
  const owner = managedRoom(a, send, ctx);
  const ownInbox = managedRoom(a, reader, ctx);
  await owner.create();
  await a.exec("invite", { ...send, member: second.user }, 403);
  await a.exec("invite", { ...send, member: recipient.member });
  await owner.status([a]);
  await owner.raw("mlsClaimKeyPackage", { targetDevice: b.device }, 403);
  const receive = await b.choose(session, "read");
  const recipientInbox = managedRoom(b, receive, ctx);
  await b.exec("send", receive, 403);
  await b.exec("list", { ...receive, device: a.device }, 403);
  await a.exec("list", send, 403);
  await owner.status([a, b]);
  await owner.add(b);
  await recipientInbox.join();

  async function deliver(body, fileId) {
    const v = await owner.queue(body, { fileId });
    const before = await billed(db, ctx.dream, a);
    const out = await a.exec("send", v);
    assert.deepEqual(await a.exec("send", v), out);
    owner.settle(v, out);
    const { ciphertext } = await storedDelivery(db, ctx.dream, a, before, v, out);
    assert(!ciphertext.includes(body));
    return { id: out.id, v, receipt: out, sequence: String(out.seq) };
  }
  const text = `message-${uuid()}`;
  const original = await deliver(text);
  const list = async (peer, permit) => (await peer.exec("list", permit)).items;
  assert.equal(recipientInbox.open((await list(b, receive))[0]), text);
  assert.equal(ownInbox.open((await list(a, reader))[0]), text);
  const c = await second.add();
  assert.equal(c.trust, "pending");
  await c.exec("rooms", { permission: "e2eeRead" }, 403);
  assert.equal(await b.certify("approve", c.identity), "trusted");
  // A trusted second device still has to opt into this room itself.
  await owner.status([a, b]);
  await owner.raw("mlsClaimKeyPackage", { targetDevice: c.device }, 403);
  const delayed = await owner.queue("not-yet-delivered", { persist: false });
  const fresh = await c.choose(session, "read");
  const addedInbox = managedRoom(c, fresh, ctx);
  const expanded = await owner.status([a, b, c]);
  const old = (await list(c, fresh))[0];
  assert.equal(old.state, "MISSING_KEY");
  assert(!("delivery" in old));
  assert.equal((await a.exec("send", original.v, 409)).error, "ROSTER_CHANGED");
  const reviewed = { ...delayed, roster: expanded.context.roster };
  assert.equal((await a.exec("send", reviewed, 409)).error, "RECIPIENT_NOT_READY");
  await owner.add(c);
  await addedInbox.join();
  await recipientInbox.sync();
  // A lost receipt can be recovered after approving the new roster. A
  // never-stored packet from the previous epoch may not be delivered.
  const current = await owner.status([a, b, c]);
  assert.equal(current.context.roster, expanded.context.roster);
  const priorBill = await billed(db, ctx.dream, a);
  const retry = { ...original.v, roster: current.context.roster };
  assert.deepEqual(await a.exec("send", retry), original.receipt);
  assert.equal((await a.exec("send", reviewed, 409)).error, "MLS_GROUP_CHANGED");
  assert.equal(await billed(db, ctx.dream, a), priorBill);
  assert.deepEqual((await list(b, receive)).map((x) => x.message), [original.id]);
  const unavailable = await list(c, fresh);
  assert.equal(unavailable.length, 1);
  assert.equal(unavailable[0].state, "MISSING_KEY");
  assert(!("delivery" in unavailable[0]));
  assert.throws(() => c.vault.mlsOpenDelivery(addedInbox.gid, original.v.delivery.ciphertextB64));
  const live = await deliver(`three-devices-${uuid()}`);
  const incoming = await list(c, fresh);
  assert.equal(incoming.length, 2);
  assert.equal(incoming[0].state, "MISSING_KEY");
  assert(!("delivery" in incoming[0]));
  assert.equal(incoming[1].message, live.id);
  assert.equal(addedInbox.open(incoming[1]), recipientInbox.open((await list(b, receive))[1]));
  // The deterministic thumbnail here replaces only canvas resampling. The two
  // AEAD blocks, MLS-bound descriptor, attachment staging and transport are real.
  const image = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMBApLY3VAAAAAASUVORK5CYII=",
    "base64",
  );
  const thumb = Buffer.concat([image, Buffer.from(uuid())]);
  const originalName = `${uuid()}.png`;
  const packed = await packMedia(
    new File([image], originalName, { type: "image/png" }),
    async () => new Blob([thumb]),
  );
  const cipher = Buffer.from(await packed.body.arrayBuffer());
  assert(!cipher.includes(image));
  assert(!cipher.includes(originalName));
  const toFile = (peer, ticket, message) =>
    attachments({ request: (cmd, value) => peer.exec(cmd, { ...ticket, ...value, message }) });
  const id = await toFile(a, send).upload(packed.body, { request: uuid(), name: "sealed.bin" });
  const photo = await deliver(packed.describe(id), id);
  const descriptor = addedInbox.open(
    (await list(c, fresh)).find((item) => item.message === photo.id),
  );
  assert.equal(descriptor, packed.describe(id));
  const thumbBytes = async (bytes) => new Blob([bytes]);
  const medium = await openMedia(toFile(c, fresh, photo.id).stream(id), id, descriptor, thumbBytes);
  assert.equal(medium.name, originalName);
  assert.equal(hash(await medium.original()), hash(image));
  assert.equal(hash(new Uint8Array(await (await medium.image(false)).arrayBuffer())), hash(thumb));
  medium.dispose();
  const altered = Buffer.from(cipher);
  altered[14] ^= 1;
  await assert.rejects(openMedia([altered], id, descriptor, thumbBytes));
  await assert.rejects(openMedia([cipher.subarray(0, -1)], id, descriptor, thumbBytes));
  await assert.rejects(openMedia([cipher], uuid(), descriptor, thumbBytes));
  const metadata = (
    await db.query(
      "select a.kind,a.name, (select count(*) from attachment_chunk ac where ac.file_id=a.id and part=-1)::int as thumbs from attachment a where a.id=$1",
      [id],
    )
  ).rows[0];
  assert.deepEqual(metadata, { name: "sealed.bin", kind: "application/ciphertext", thumbs: 0 });
  const rows = (
    await db.query(
      `SELECT b.payload,b.replica,d.ciphertext FROM secure_message m
         JOIN mls_delivery d ON m.n=d.seq AND m.message_id=d.id
         JOIN journal j ON j.k=m.ledger_key JOIN record_blob b USING(digest) WHERE m.room=$1`,
      [session],
    )
  ).rows;
  assert.equal(rows.length, 3);
  for (const { payload, replica, ciphertext } of rows) {
    assert(hash(payload) === hash(replica));
    for (const secret of [text, originalName, image, thumb, descriptor]) {
      assert(!payload.includes(secret));
      assert(!ciphertext.includes(secret));
    }
  }
  assert.equal(
    (await db.query("select count(*)::int as n from cloud_run where dream=$1", [ctx.dream])).rows[0]
      .n,
    0,
  );
  const stale = await owner.queue("awaiting-device-revocation", { persist: false });
  assert.equal(await b.certify("revoke", c.identity), "revoked");
  await c.exec("list", fresh, 403);
  await c.exec("fileRead", { ...fresh, message: photo.id, id, part: 0 }, 403);
  assert.equal((await a.exec("send", photo.v, 409)).error, "ROSTER_CHANGED");
  const reduced = await owner.status([a, b]);
  assert.deepEqual((await owner.control.groupStatus(session)).revokedDeviceIds, [c.device]);
  // Updating the business roster alone cannot remove a device from MLS.
  const notRemoved = await a.exec("send", { ...stale, roster: reduced.context.roster }, 409);
  assert.equal(notRemoved.error, "ROSTER_CHANGED");
  await owner.remove(c);
  await recipientInbox.sync();
  const tail = await deliver(`after-revocation-${uuid()}`);
  assert.notEqual(tail.v.roster, photo.v.roster);
  assert.notEqual(tail.v.roster, original.v.roster);
  assert.equal(recipientInbox.open((await list(b, receive))[0]), text);
  assert.equal(
    (await db.query("select 1 from secure_consent where device=$1", [c.device])).rowCount,
    0,
  );
  const after = (await list(b, receive)).find((x) => x.message === tail.id);
  assert.equal(after.sequence, tail.sequence);
  assert.equal(recipientInbox.open(after), ownInbox.open((await list(a, reader)).at(-1)));
  assert.throws(() => c.vault.mlsOpenDelivery(addedInbox.gid, tail.v.delivery.ciphertextB64));
  assert.equal(
    (await db.query(
      `SELECT 1 FROM mls_delivery d JOIN mls_group_member m ON m.group_id=d.group_id
        WHERE d.id=$1 AND m.device_id=$2 AND m.joined_epoch<=d.epoch
          AND (m.removed_epoch IS NULL OR m.removed_epoch>d.epoch)`,
      [tail.id, c.device],
    )).rowCount,
    0,
  );

  const priorGrant = await b.choose(session, "send");
  const priorSender = managedRoom(b, priorGrant, ctx);
  const priorAnswer = await priorSender.queue("before-member-removal");
  const priorReceipt = await b.exec("send", priorAnswer);
  priorSender.settle(priorAnswer, priorReceipt);
  assert.equal(ownInbox.open((await list(a, reader)).at(-1)), "before-member-removal");
  const waiting = await owner.queue("awaiting-member-rejoin", { persist: false });
  await a.exec("remove", { ...send, member: recipient.member });
  await b.exec("list", receive, 403);
  await b.exec("fileRead", { ...receive, message: photo.id, id, part: 0 }, 403);
  await owner.status([a]);
  await a.exec("invite", { ...send, member: recipient.member });
  const rejoined = await b.choose(session, "read");
  const again = managedRoom(b, rejoined, ctx);
  assert.equal((await list(b, rejoined)).length, 0);
  const renewed = await owner.status([a, b]);
  assert.deepEqual((await owner.control.groupStatus(session)).revokedDeviceIds, [b.device]);
  const staleMember = await a.exec("send", { ...waiting, roster: renewed.context.roster }, 409);
  assert.equal(staleMember.error, "ROSTER_CHANGED");
  await owner.remove(b);
  await owner.add(b);
  await again.join({ rejoin: true });
  assert.deepEqual(await list(b, rejoined), []);
  await b.exec("fileRead", { ...rejoined, message: photo.id, id, part: 0 }, 404);
  const welcome = await deliver(`rejoined-${uuid()}`);
  assert.deepEqual((await list(b, rejoined)).map((m) => m.message), [welcome.id]);
  assert.equal(again.open((await list(b, rejoined))[0]), ownInbox.open((await list(a, reader)).at(-1)));

  const replyGrant = await b.choose(session, "send");
  const replying = managedRoom(b, replyGrant, ctx);
  const { context } = await replying.status([a, b]);
  const expired = { ...priorAnswer, ...replyGrant, roster: context.roster };
  assert.equal((await b.exec("send", expired, 409)).error, "MLS_DELIVERY_CONFLICT");
  const answer = `reply-${uuid()}`;
  const reply = await replying.queue(answer);
  const before = await billed(db, ctx.dream, b);
  const receipt = await b.exec("send", reply);
  replying.settle(reply, receipt);
  await storedDelivery(db, ctx.dream, b, before, reply, receipt);
  assert.equal(ownInbox.open((await list(a, reader)).at(-1)), answer);
  assert.equal(again.open((await list(b, rejoined)).at(-1)), answer);
  // A second device of the owner has to join like every other device. Keep
  // a separate room with no such device to test losing the last manager.
  const { session: abandoned } = await a.exec("create");
  const otherSend = await a.choose(abandoned, "send");
  const oldManager = managedRoom(a, otherSend, ctx);
  await oldManager.create();
  await a.exec("invite", { ...otherSend, member: recipient.member });
  const guestGrant = await b.choose(abandoned, "send");
  const guest = managedRoom(b, guestGrant, ctx);
  await oldManager.add(b);
  await guest.join();
  const queued = await guest.queue("membership-ended", { persist: false });
  const standby = await first.add();
  assert.equal(standby.trust, "pending");
  assert.equal(await a.certify("approve", standby.identity), "trusted");
  const nextGrant = await standby.choose(session, "send");
  const nextOwner = managedRoom(standby, nextGrant, ctx);
  const waitingToJoin = await nextOwner.status([a, b, standby]);
  assert(!waitingToJoin.owner && !waitingToJoin.manager && !waitingToJoin.joined);
  await nextOwner.raw("mlsClaimKeyPackage", { targetDevice: b.device }, 403);
  await owner.add(standby);
  await nextOwner.join();
  await replying.sync();
  const joined = await nextOwner.status([a, b, standby]);
  assert(joined.manager && !joined.owner && joined.joined);
  assert.equal(await standby.certify("revoke", a.identity), "revoked");
  await a.exec("status", send, 403);
  const alone = await guest.status([b]);
  assert(!alone.manager && !alone.managerAvailable);
  assert.equal((await b.exec("send", { ...queued, roster: alone.context.roster }, 409)).error,
    "ROOM_MANAGER_UNAVAILABLE");
  const replaced = await nextOwner.status([b, standby]);
  assert(replaced.manager && !replaced.owner);
  assert.deepEqual((await nextOwner.control.groupStatus(session)).revokedDeviceIds, [a.device]);
  await nextOwner.remove(a);
  await replying.sync();
  const resumed = "new-manager-" + uuid();
  const prepared = await nextOwner.queue(resumed);
  const accepted = await standby.exec("send", prepared);
  nextOwner.settle(prepared, accepted);
  assert.equal(again.open((await list(b, rejoined)).at(-1)), resumed);
  await policy("e2eeSend", "disabled");
  await standby.exec("status", nextGrant, 403);
  await a.exec("status", send, 403);
  await b.exec("send", reply, 403);
  await policy("e2eeSend", "open");
  await policy("e2eeRead", "disabled");
  await b.exec("list", rejoined, 403);
  for (const peer of [a, b, c, standby]) peer.vault.free();
  console.log(
    "Protocol 5 Courier: managed MLS, two travelers, four WASM vaults, owner device replacement, missing manager, replies, own reads, replay, missing history, media, revocation, rejoin and policy denial OK",
  );
}
