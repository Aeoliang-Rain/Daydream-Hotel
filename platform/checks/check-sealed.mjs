import assert from "node:assert/strict";
import { createHash, randomUUID as uuid } from "node:crypto";
import { DeviceVault } from "../device/dist/device/device.js";

const time = () => BigInt(Math.floor(Date.now() / 1000));
const pack = JSON.stringify;
export async function verifyRooms({ rpc, db, instance, data }) {
  const { dream, digest, epoch, version, sdk } = data;
  const app = { dream, digest, epoch, version, sdk };
  async function person(name) {
    await db.query("insert into traveler(subject,name) values($1,$1)", [name]);
    const call = (command, v, status = 200) => rpc(command, v, "traveler", status, name);
    const user = (await call("me", {})).id;
    await call("grant", { dream, cap: "open" });
    await call("open", app);
    const { member } = (
      await db.query("SELECT member FROM app_member WHERE dream=$1 AND account=$2", [dream, user])
    ).rows[0];
    async function enroll() {
      const device = uuid();
      const vault = new DeviceVault(instance, user, device);
      const identity = JSON.parse(vault.publicIdentity());
      const begin = await call("beginDevice", {
        signer: device,
        action: "enroll",
        target: identity,
      });
      const signature = vault.attest(pack(begin), "enroll", pack(identity), time());
      await call("confirmDevice", { nonce: begin.nonce, signature });
      return { device, identity, vault };
    }
    const { device, vault, identity } = await enroll();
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
    return { device, identity, vault, exec, member, user, allow, call, enroll };
  }
  const a = await person("nova");
  const b = await person("lark");
  const { session } = await a.exec("create");
  await a.exec("begin", { session, permission: "e2eeRead", purpose: "test" }, 403);
  await b.exec("begin", { session, permission: "e2eeView", purpose: "test" }, 403);
  const send = await a.allow(session, "e2eeSend");
  await a.exec("list", send, 403);
  await a.exec("invite", { ...send, member: b.user }, 403);
  await a.exec("invite", { ...send, member: b.member });
  assert.equal((await b.exec("rooms"))[0].joined, false);
  const view = await b.allow(session, "e2eeView");
  await b.exec("prepare", view, 403);
  await b.exec("status", { ...send, device: a.device }, 403);
  await b.exec("status", { ...view, permission: "e2eeSend" }, 403);
  await b.exec("status", view, 403, { digest: "1".repeat(64) });
  await b.exec("status", view, 409, { epoch: epoch + 1 });
  await a.exec("prepare", send, 409);
  const key = JSON.parse(b.vault.issue(time()));
  await b.exec("prekey", { ...view, key: { ...key, preKeyId: 2 } }, 400);
  await b.exec("prekey", { ...view, key });
  const { context, recipients } = await a.exec("prepare", send);
  assert.equal(recipients.length, 1);
  assert.deepEqual(recipients[0].device, b.identity);
  const envelope = JSON.parse(a.vault.grant(pack(context), pack(b.identity), pack(key), time()));
  const text = `private-message-${uuid()}`;
  const message = uuid();
  const packet = JSON.parse(a.vault.send(pack(context), message, text));
  const post = { ...send, context, grants: [envelope], packet };
  assert.ok(!pack(post).includes(text));
  await a.exec("send", { ...post, packet: { ...packet, markdown: text } }, 400);
  await a.exec("send", { ...post, packet: { ...packet, chainStep: 11 } }, 400);
  await a.exec("send", { ...post, grants: [] }, 409);
  await a.exec("send", { ...post, grants: [{ ...envelope, senderSignatureBase64: "a" }] }, 400);
  await a.exec("send", { ...post, context: { ...context, session: uuid() } }, 409);
  const pair = await Promise.all([a.exec("send", post), a.exec("send", post)]);
  assert.equal(pair[0].sequence, pair[1].sequence);
  assert.notEqual(pair[0].duplicate, pair[1].duplicate);
  await b.exec("prekey", { ...view, key }, 409);
  assert.equal((await a.exec("prepare", send)).recipients.length, 0);
  const raw = (
    await db.query(
      "SELECT b.payload,b.replica,s.ledger_key FROM secure_message s JOIN journal j ON j.k=s.ledger_key JOIN record_blob b USING(digest) WHERE s.message_id=$1",
      [message],
    )
  ).rows;
  assert.equal(raw.length, 1);
  assert.deepEqual(raw[0].payload, raw[0].replica);
  assert.ok(!raw[0].payload.toString().includes(text));
  assert.deepEqual(JSON.parse(raw[0].payload.toString()), packet);
  await rpc("read", { ...app, key: raw[0].ledger_key }, "traveler", 400);
  const { items } = await b.exec("list", view);
  assert.equal(items.length, 1);
  assert.equal(items[0].state, "SEALED");
  assert.equal((await b.exec("list", { ...view, after: items[0].sequence })).items.length, 0);
  b.vault.accept(pack(items[0].context), pack(items[0].sender), pack(items[0].envelope));
  const read = () =>
    b.vault.receive(pack(items[0].context), pack(items[0].sender), pack(items[0].packet));
  assert.equal(read(), text);
  assert.throws(read, /REPLAY/);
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
  await a.call("fileCommit", { ...app, id, request }, 404);
  await a.exec("fileCommit", { ...send, id, request });
  const media = uuid();
  const mediaQuery = { ...view, id, message: media, part: 0 };
  await b.exec("fileRead", mediaQuery, 404);
  const delivery = JSON.parse(
    a.vault.prepare(pack(context), "[]", media, "media-descriptor", time(), id),
  );
  await a.exec(
    "send",
    { ...send, ...delivery, packet: { ...delivery.packet, mediaIds: [uuid()] } },
    400,
  );
  await a.exec("send", { ...send, ...delivery });
  assert.equal((await a.exec("send", { ...send, ...delivery })).duplicate, true);
  const mediaItems = (await b.exec("list", { ...view, after: items[0].sequence })).items;
  assert.equal(mediaItems.length, 1);
  assert.deepEqual(mediaItems[0].packet.mediaIds, [id]);
  assert.equal(
    b.vault.reopen(pack(context), pack(a.identity), "null", pack(mediaItems[0].packet)),
    "media-descriptor",
  );
  await b.exec("fileExport", mediaQuery, 403);
  const downloaded = await b.exec("fileRead", mediaQuery);
  assert.equal(downloaded.data, chunk.data);
  await b.exec("fileRead", { ...mediaQuery, message }, 404);
  await a.exec("fileRead", { ...send, id, message: media, part: 0 }, 403);
  assert.deepEqual((await a.call("fileList", app)).result, []);
  await a.call("fileRead", { ...app, id, part: 0 }, 404);
  await a.call("fileDelete", { ...app, id, request: uuid() }, 404);
  await a.exec("retract", { ...send, message: media });
  await b.exec("fileRead", mediaQuery, 404);
  console.log(
    "Encrypted attachment staged commit, signed binding, private listing, session-only fetch and retract OK",
  );
  await a.exec("retract", { ...send, message });
  assert.equal((await b.exec("list", view)).items[0].state, "RETRACTED");
  await a.exec("send", post, 409);
  const pending = await b.enroll();
  await b.exec("list", { ...view, device: pending.device }, 403);
  await b.exec("close", view);
  await b.exec("list", view, 403);
  const view2 = await b.allow(session, "e2eeView");
  await a.exec("remove", { ...send, member: b.member });
  await b.exec("list", view2, 403);
  await a.exec("send", post, 409);
  await a.call("revoke", { dream, cap: "open" });
  await a.exec("status", send, 403);
  await a.call("grant", { dream, cap: "open" });
  await a.exec("status", send, 403);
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
  const plain = await a.allow(session, cap);
  const other = (await a.exec("create")).session;
  await a.exec("list", { ...plain, session: other }, 403);
  await a.exec("prepare", plain, 403);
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
  pending.vault.free();
  console.log(
    "Sealed transport: device proof, room scope, pending user, consume once, concurrent retry, ciphertext journal, tamper, pagination, retract and revoke OK",
  );
}
