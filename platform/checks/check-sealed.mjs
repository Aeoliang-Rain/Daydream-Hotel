import { billed, managedRoom, storedDelivery } from "./managed-room.mjs";
import { agreement } from "../verify-legal.mjs";
import { notificationPreferences, pushDelivery } from "../sdk/dist/push.js";
import { personalSession } from "./personal-confirmation.mjs";
import { currentProgram } from "./program-fixture.mjs";
import { businessLayer, notebookRoutes } from "./business.mjs";
import { signedExample } from "../verify-sessions.mjs";
import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID as uuid } from "node:crypto";
import { DeviceVault } from "../device/dist/device/device.js";

const time = () => BigInt(Math.floor(Date.now() / 1000));
const pack = JSON.stringify;
// Receive the same content-free wake notices as an opted-in hotel session.
// The visit exists solely in the disposable hotel used by verify.mjs.
async function roomInbox({ rpc, db }, app, session, sender, recipient) {
  const visit = uuid();
  const legal = agreement((await rpc("legalRead")).snapshot);
  const login = await rpc("me", { legal }, "traveler", 200, recipient.subject, undefined, visit, true);
  assert.equal(login.id, recipient.user);
  const call = (cmd, data, status = 200) =>
    rpc(cmd, data, "traveler", status, recipient.subject, undefined, visit, false, login.legalSequence);
  const notices = pushDelivery(call);
  const settings = notificationPreferences(call, app);
  const saved = await settings.save("secure", {
    kinds: ["remote"], muted: false, from: 0, to: 0, utcOffset: 0, perHour: 60, senders: [],
  });
  assert.equal(saved.state.remote, "AUTHORIZED");
  await notices.local();
  const next = async (receipt) => {
    const { items } = await notices.pull();
    assert.equal(items.length, 1);
    const [event] = items;
    assert.deepEqual(event, {
      id: event.id, dream: app.dream, digest: app.digest, epoch: app.epoch, category: "secure",
    });
    assert.deepEqual(await notices.click(event.id), event);
    assert.deepEqual((await notices.pull()).items, []);
    const rows = await db.query(
      "SELECT id,request FROM push_notice WHERE dream=$1 AND room=$2 AND actor=$3 AND sender=$4 " +
        "AND category='secure' AND message IS NOT DISTINCT FROM $5::bigint",
      [app.dream, session, recipient.user, sender.user, receipt?.seq ?? null],
    );
    assert.equal(rows.rowCount, 1);
    assert.equal(rows.rows[0].id, event.id);
    if (receipt) assert.equal(rows.rows[0].request, receipt.id);
    return event.id;
  };
  return {
    next,
    async empty(receipt) {
      assert.deepEqual((await notices.pull()).items, []);
      const rows = await db.query(
        "SELECT 1 FROM push_notice WHERE dream=$1 AND room=$2 AND request=$3",
        [app.dream, session, receipt.id],
      );
      assert.equal(rows.rowCount, 0);
    },
    stale: (id) => call("pushInbox", { op: "click", id }, 403),
    forget: () => notices.forget(),
  };
}

export async function verifyRooms(args) {
  const { rpc, db, instance } = args;
  const courier = await signedExample(args, "courier", "密封信箱", "sealedletters", (pkg) => {
    // Declare a normal database and a normal folder in this same signed
    // release to check that neither can address the room's ledger or media.
    pkg.resources.push(...currentProgram().resources, {
      id: "papers", label: "普通文件", kind: "folder", location: "cloud",
      access: "owner", classification: "ordinary", encrypted: false,
    });
    pkg.layers.filing = businessLayer(pkg, [
      ...notebookRoutes(),
      { intent: "papers.list", operation: "records.request",
        input: { resource: "papers", operation: { command: "fileList" } }, display: "all" },
    ]);
    pkg.layers.main.requires.filing = 1;
  });
  const { dream, digest } = courier;
  const app = { ...courier, source: "bridge" };
  const consent = { dream, digest, allow: ["localCompute", "read", "write"] };
  async function person(name) {
    await db.query("insert into traveler(subject,name) values($1,$1)", [name]);
    const call = (command, v, status = 200) => rpc(command, v, "traveler", status, name);
    const login = await personalSession(args, name);
    const user = login.me.id;
    await call("allowProgram", consent);
    const opened = await call("open", courier);
    app.epoch = opened.epoch;
    const { member } = (
      await db.query("SELECT member FROM app_member WHERE dream=$1 AND account=$2", [dream, user])
    ).rows[0];
    async function enroll() {
      const device = uuid();
      const vault = new DeviceVault(instance, user, device);
      const identity = JSON.parse(vault.publicIdentity());
      const begin = await login.call("beginDevice", {
        signer: device,
        action: "enroll",
        target: identity,
      });
      const signature = vault.attest(pack(begin), "enroll", pack(identity), time());
      await login.device(begin.nonce);
      await login.call("confirmDevice", { nonce: begin.nonce, signature });
      return { device, identity, vault };
    }
    const first = await enroll();
    const { device, identity } = first;
    let vault = first.vault;
    function restart() {
      const key = randomBytes(32);
      try {
        const state = vault.protect(Uint8Array.from(key));
        vault.free();
        vault = DeviceVault.resume(pack(identity), Uint8Array.from(key), state);
      } finally {
        key.fill(0);
      }
    }
    async function exec(action, params = {}, code = 200, override = {}) {
      const sealed = { action, device, ...params };
      const res = await call("sealed", { ...app, ...override, sealed }, code);
      return res.error ? res : res.result;
    }
    async function allow(session, permission) {
      const input = { session, permission, purpose: "room integration test" };
      const proof = await exec("begin", input);
      const scope = proof.scope;
      assert.equal(scope.app, dream);
      assert.equal(scope.device, device);
      assert.equal(scope.user, user);
      assert.equal(scope.package, digest);
      assert.throws(
        () => vault.permit(pack(proof), pack({ ...scope, session: uuid() }), time()),
        /UNTRUSTED/,
      );
      const signature = vault.permit(pack(proof), pack(scope), time());
      const { ticket } = await exec("confirm", { ...input, signature });
      await exec("confirm", { ...input, signature }, 403);
      return { session, permission, ticket };
    }
    return {
      device, identity, get vault() { return vault; }, exec, member, user,
      allow, call, enroll, login, restart, subject: name,
    };
  }
  const a = await person("nova");
  const b = await person("lark");
  const { epoch } = app;
  const { session } = await a.exec("create");
  await a.exec("begin", { session, permission: "e2eeRead", purpose: "test" }, 403);
  await b.exec("begin", { session, permission: "e2eeView", purpose: "test" }, 403);
  let send = await a.allow(session, "e2eeSend");
  await a.exec("list", send, 403);
  const inbox = await roomInbox(args, app, session, a, b);
  await a.exec("invite", { ...send, member: b.user }, 403);
  await a.exec("invite", { ...send, member: b.member });
  const invitation = await inbox.next();
  assert.equal((await b.exec("rooms", { permission: "e2eeSend" }))[0].joined, false);
  const cap = "e2eeRead";
  async function change(command, fields, product = "admin", expected = 200) {
    const { revision } = await rpc("sdkPolicy", {}, "admin");
    return rpc(command, { revision, cap, ...fields }, product, expected);
  }
  const review = { target: dream, digest, trusted: true };
  const check = { session, permission: cap, purpose: "test" };
  await change("trustReader", review, "admin", 403);
  await change("setSdkPolicy", { mode: "open", rules: [] });
  assert.equal((await a.exec("begin", check, 403)).error, "READER_NOT_APPROVED");
  await change("trustReader", { ...review, dream }, "studio", 403);
  await change("trustReader", { ...review, digest: "a".repeat(64) }, "admin", 403);
  await change("trustReader", review);
  assert.ok(
    (await rpc("sdkPolicy", {}, "admin")).readers.some(
      (x) => x.dream === dream && x.digest === digest && x.approved,
    ),
  );
  await b.exec("begin", { session, permission: "e2eeView", purpose: "test" }, 403);
  // Changing the hotel policy also invalidates pre-existing send leases.
  await a.exec("status", send, 403);
  send = await a.allow(session, "e2eeSend");
  const writer = managedRoom(a, send, app);
  await writer.publish();
  const initial = await writer.create();
  const address = { groupId: session, route: "room" };
  await writer.status([a]);
  await writer.raw("mlsClaimKeyPackage", { targetDevice: b.device }, 403);
  const view = await b.allow(session, cap);
  await inbox.stale(invitation);
  const receiver = managedRoom(b, view, app);
  await b.exec("send", view, 403);
  await b.exec("status", { ...send, device: a.device }, 403);
  await b.exec("status", { ...view, permission: "e2eeSend" }, 403);
  await b.exec("status", view, 403, { digest: "1".repeat(64) });
  await b.exec("status", view, 409, { epoch: epoch + 1 });
  const waiting = await receiver.raw("mlsGroupStatus", { groupId: session }, 409);
  assert.equal(waiting.error, "RECIPIENT_NOT_READY");
  const grant = await b.allow(session, "e2eeSend");
  const anotherSender = managedRoom(b, grant, app);
  await anotherSender.raw("mlsCreateGroup", { groupId: session, treeHash: initial.treeHashHex }, 403);
  await anotherSender.raw("mlsClaimKeyPackage", { targetDevice: a.device }, 403);
  await writer.status([a, b]);
  const missing = await writer.raw("mlsClaimKeyPackage", { targetDevice: b.device }, 409);
  assert.equal(missing.error, "MLS_KEY_PACKAGE_EXHAUSTED");
  await receiver.raw("mlsPublishKeyPackages", { packagesB64: ["invalid"] }, 400);
  const packageB64 = await receiver.publish();
  await writer.add(b, {
    restart: true,
    async beforeSubmit(proposal) {
      await anotherSender.raw("mlsSubmitCommit", proposal, 403);
      for (const historyMode of ["current_snapshot", "approved_history"]) {
        const addedDevices = [{ ...proposal.addedDevices[0], historyMode }];
        await writer.raw("mlsSubmitCommit", { ...proposal, addedDevices }, 403);
      }
    },
  });
  assert.deepEqual(await receiver.control.publishKeyPackages([packageB64]), { inserted: 0, available: 0 });
  assert.equal((await receiver.status()).available, 0);
  const explicit = async (peer, command, body, status = 403) => {
    const response = await peer.call(command, { ...app, mls: { ...body, deviceId: peer.device } }, status);
    if (status === 403) assert.equal(response.error, "MLS_ACCESS_DENIED");
    return response;
  };
  const [welcome] = await receiver.control.fetchWelcomes();
  const ordinaryWelcomes = await explicit(b, "mlsFetchWelcomes", {}, 200);
  assert.deepEqual(ordinaryWelcomes.result.welcomes, []);
  await explicit(b, "mlsAckWelcome", { welcomeId: welcome.id });
  await receiver.join();
  assert.equal((await receiver.status([a, b])).owner, false);
  await receiver.raw("mlsGroupStatus", { groupId: uuid() }, 403);
  await receiver.raw("mlsFetchMessages", address, 403);
  await explicit(b, "mlsFetchMessages", address);
  await explicit(a, "mlsGroupStatus", { groupId: session });
  const text = `private-message-${uuid()}`;
  const message = uuid();
  const post = await writer.queue(text, { id: message });
  const { delivery } = post;
  assert.ok(!pack(post).includes(text));
  await assert.rejects(writer.queue(text, { id: message }), /REPLAY/);
  const before = await billed(db, dream, a);
  for (const patch of [
    { text: "unexpected-field" }, { epoch: delivery.epoch + 1 }, { ciphertextB64: "invalid" }, { transportGroup: uuid() },
  ]) {
    const invalid = await a.exec("send", { ...post, delivery: { ...delivery, ...patch } }, 400);
    assert.equal(invalid.error, "INVALID_MLS_REQUEST");
  }
  const unreviewed = await a.exec("send", { ...post, roster: "0".repeat(64) }, 409);
  assert.equal(unreviewed.error, "ROSTER_CHANGED");
  await writer.raw("mlsPostMessage", delivery, 403);
  await explicit(a, "mlsPostMessage", delivery);
  assert.equal(await billed(db, dream, a), before);
  const pair = await Promise.all([a.exec("send", post), a.exec("send", post)]);
  assert.deepEqual(pair[0], pair[1]);
  // A restart after the hotel commits but before the client sees a receipt
  // must retry the original bytes, without running MLS encryption again.
  a.restart();
  const pending = writer.pending(message);
  assert.equal(pending.ciphertextB64, delivery.ciphertextB64);
  const retry = { ...post, delivery: { ...address, id: message, transportGroup: session, ...pending } };
  assert.deepEqual(retry, post);
  const ack = await a.exec("send", retry);
  assert.deepEqual(ack, pair[0]);
  const conflict = await writer.queue("changed-content", { id: message, persist: false });
  assert.notEqual(conflict.delivery.ciphertextB64, delivery.ciphertextB64);
  assert.equal((await a.exec("send", conflict, 409)).error, "MLS_DELIVERY_CONFLICT");
  assert.throws(
    () => a.vault.mlsSettleDelivery(writer.gid, message, conflict.delivery.ciphertextB64),
    /INTEGRITY/,
  );
  writer.settle(retry, ack);
  a.restart();
  assert.equal(writer.pending(message), null);
  const notice = await inbox.next(ack);
  const history = { ...address, sourceId: message, targetDeviceId: b.device };
  await writer.raw("mlsPrepareHistory", history, 403);
  await explicit(a, "mlsPrepareHistory", history);
  const raw = await storedDelivery(db, dream, a, before, post, ack);
  assert(!raw.payload.includes(text));
  assert(!raw.ciphertext.includes(text));
  await a.call("records", {
    ...app, source: "main", resource: "notebook", operation: { kind: "kvGet", key: raw.ledger_key },
  }, 400);
  const { items } = await b.exec("list", view);
  assert.equal(items.length, 1);
  assert.equal(items[0].state, "SEALED");
  assert.equal((await b.exec("list", { ...view, after: items[0].sequence })).items.length, 0);
  assert.equal(receiver.open(items[0]), text);
  assert.equal(receiver.open(items[0]), text);
  assert.throws(() => b.vault.mlsDecryptApplication(receiver.gid, delivery.ciphertextB64));
  const sha = (x) => createHash("sha256").update(x).digest("hex");
  const opaque = crypto.getRandomValues(new Uint8Array(1550));
  const part = sha(opaque);
  const request = uuid();
  const file = {
    request,
    name: "sealed.bin",
    bytes: opaque.length,
    kind: "application/ciphertext",
    checksum: sha(part),
  };
  await b.exec("fileBegin", { ...view, ...file }, 403);
  await a.exec("fileBegin", { ...send, ...file, name: "hidden.txt" }, 400);
  const { id } = await a.exec("fileBegin", { ...send, ...file });
  const chunk = {
    request,
    id,
    part: 0,
    data: Buffer.from(opaque).toString("base64"),
    sha256: part,
  };
  await a.exec("filePart", { ...send, ...chunk });
  for (const cap of ["fileUpload", "fileDelete"]) await a.call("grant", { dream, cap });
  const ordinary = { ...app, source: "main", issuingModule: "filing" };
  const { run } = await a.login.call("startPrivacyRun", ordinary);
  const folder = (operation, status = 200) => a.login.call("privacyRead", {
    ...ordinary, resource: "papers", run, request: uuid(), operation,
  }, status);
  await folder({ command: "fileCommit", id, request }, 404);
  await a.exec("fileCommit", { ...send, id, request });
  const media = uuid();
  const mediaQuery = { ...view, id, message: media, part: 0 };
  await b.exec("fileRead", mediaQuery, 404);
  const mediaPost = await writer.queue("media-descriptor", { id: media, fileId: id });
  const beforeMedia = await billed(db, dream, a);
  const wrongFile = { ...mediaPost, delivery: { ...mediaPost.delivery, fileId: uuid() } };
  assert.equal((await a.exec("send", wrongFile, 400)).error, "INVALID_MLS_REQUEST");
  const mediaAck = await a.exec("send", mediaPost);
  assert.deepEqual(await a.exec("send", mediaPost), mediaAck);
  writer.settle(mediaPost, mediaAck);
  await storedDelivery(db, dream, a, beforeMedia, mediaPost, mediaAck);
  const mediaNotice = await inbox.next(mediaAck);
  const mediaItems = (await b.exec("list", { ...view, after: items[0].sequence })).items;
  assert.equal(mediaItems.length, 1);
  assert.equal(mediaItems[0].delivery.fileId, id);
  assert.equal(receiver.open(mediaItems[0]), "media-descriptor");
  await b.exec("fileExport", mediaQuery, 403);
  const downloaded = await b.exec("fileRead", mediaQuery);
  assert.equal(downloaded.data, chunk.data);
  await b.exec("fileRead", { ...mediaQuery, message }, 404);
  await a.exec("fileRead", { ...send, id, message: media, part: 0 }, 403);
  assert.deepEqual((await folder({ command: "fileList" })).value, []);
  await folder({ command: "fileRead", id, part: 0 }, 404);
  await folder({ command: "fileDelete", id, request: uuid() }, 404);
  await a.login.call("endPrivacyRun", { ...ordinary, run });
  await b.exec("retract", { ...grant, message: media }, 403);
  await a.exec("retract", { ...send, message: media });
  await inbox.stale(mediaNotice);
  assert.equal(await billed(db, dream, a), beforeMedia - opaque.length);
  assert.equal((await a.exec("send", mediaPost, 409)).error, "MLS_DELIVERY_CONFLICT");
  await b.exec("fileRead", mediaQuery, 404);
  console.log(
    "Encrypted attachment staged commit, MLS binding, private listing, session-only fetch and retract OK",
  );
  await a.exec("retract", { ...send, message });
  await inbox.stale(notice);
  assert.equal(await billed(db, dream, a), before);
  const retracted = (await b.exec("list", view)).items;
  assert.equal(retracted.length, 2);
  for (const item of retracted) {
    assert.equal(item.state, "RETRACTED");
    assert(!("delivery" in item));
  }
  assert.equal((await a.exec("send", post, 409)).error, "MLS_DELIVERY_CONFLICT");
  const pendingDevice = await b.enroll();
  await b.exec("list", { ...view, device: pendingDevice.device }, 403);
  await b.exec("close", view);
  await b.exec("list", view, 403);
  // Closing the short-lived lease does not discard this device's approved membership.
  await writer.status([a, b]);
  const view2 = await b.allow(session, cap);
  assert.equal((await b.exec("list", view2)).items.length, 2);
  await a.exec("remove", { ...send, member: b.member });
  await b.exec("list", view2, 403);
  assert.equal((await a.exec("send", post, 409)).error, "ROSTER_CHANGED");
  await writer.status([a]);
  await writer.remove(b);
  const solo = await writer.queue("after-removal");
  const soloReceipt = await a.exec("send", solo);
  writer.settle(solo, soloReceipt);
  await inbox.empty(soloReceipt);
  await b.exec("list", view2, 403);
  await a.exec("retract", { ...send, message: soloReceipt.id });
  assert.equal(await billed(db, dream, a), before);
  await inbox.forget();
  await a.call("revoke", { dream, cap: "open" });
  await a.exec("status", send, 403);
  await a.call("allowProgram", consent);
  await a.exec("status", send, 403);
  const plain = await a.allow(session, cap);
  const other = (await a.exec("create")).session;
  await a.exec("list", { ...plain, session: other }, 403);
  await a.exec("send", plain, 403);
  await a.exec("mls", {
    ...plain, command: "mlsClaimKeyPackage", mls: { deviceId: a.device, targetDevice: b.device },
  }, 403);
  await a.exec("list", plain);
  await change("trustReader", { ...review, trusted: false });
  await a.exec("list", plain, 403);
  await change("trustReader", review);
  assert.equal((await a.exec("list", plain, 403)).error, "CONSENT_EXPIRED");
  await change("setSdkPolicy", { mode: "disabled", rules: [] });
  assert.ok((await rpc("sdkPolicy", {}, "admin")).readers.every((x) => !x.approved));
  console.log(
    "Reader version approval, non-admin denial, session restriction, separate send, revoke and stale lease OK",
  );
  const cleanup = await rpc("reviewCleanup", {}, "admin");
  assert.equal(cleanup.estimated, opaque.length);
  const cleaned = await rpc("cleanStorage", { confirm: cleanup.plan }, "admin");
  assert.equal(cleaned.references, 1);
  assert.equal(cleaned.worker.removedBytes, opaque.length);
  assert.equal((await rpc("reviewCleanup", {}, "admin")).estimated, 0);
  console.log("Retracted media storage fully reclaimed OK");
  a.vault.free();
  b.vault.free();
  pendingDevice.vault.free();
  console.log(
    "Managed MLS: device proof, room isolation, invitation, one-use package, concurrent retry, restart, metering, push, pagination, retraction and revocation OK",
  );
}
