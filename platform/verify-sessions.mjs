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
export async function signedExample({ rpc, db, builder, instance }, name, title, slug = name) {
  const sourceURL = fixtureSource(db, slug);
  const { id: dream } = await rpc(
    "create",
    { slug, title, summary: "协议五独立梦境", category: "生活", source: sourceURL },
    "studio",
  );
  const pkg = JSON.parse(file(`./examples/${name}/dream.json`));
  const { packageManifestDigest: digest } = JSON.parse(file(`./examples/${name}/dream.lock.json`));
  const delivered = structuredClone(pkg);
  for (const layer of Object.values(delivered.layers)) {
    if (layer.role !== "cloud") continue;
    assert.equal(hash(Buffer.from(layer.body, "base64url")), layer.sha256);
    Reflect.deleteProperty(layer, "body");
  }
  await verifyProgram(delivered, digest);
  const revision = hash(name).slice(0, 40);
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
export async function traveler({ db, instance, rpc }, ctx, name, allow = []) {
  await db.query("insert into traveler(subject,name) values($1,$1)", [name]);
  const call = (cmd, data = {}, status = 200) => rpc(cmd, data, "traveler", status, name);
  const { id: user } = await call("me");
  await call("allowProgram", { dream: ctx.dream, digest: ctx.digest, allow });
  const { epoch, result } = await call("open", ctx);
  await verifyProgram(result, ctx.digest);
  ctx.epoch = epoch;
  async function add() {
    const device = uuid();
    const vault = new DeviceVault(instance, user, device);
    const identity = JSON.parse(vault.publicIdentity());
    async function certify(action, target = identity) {
      const proof = await call("beginDevice", { action, signer: device, target });
      const signature = vault.attest(pack(proof), action, pack(target), now());
      return (await call("confirmDevice", { nonce: proof.nonce, signature })).state;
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
      if (access === "read") {
        for (let i = 0; i < 6; i++)
          await exec("prekey", { ...permit, key: JSON.parse(vault.issue(now())) });
      }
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
  assert.equal((await rpc("catalog")).find((x) => x.id === ctx.dream).manifest.secure, true);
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
  await a.exec("invite", { ...send, member: second.user }, 403);
  await a.exec("invite", { ...send, member: recipient.member });
  const receive = await b.choose(session, "read");
  await b.exec("send", receive, 403);
  await b.exec("list", { ...receive, device: a.device }, 403);
  await a.exec("list", send, 403);
  async function deliver(body, fileId) {
    const { context, recipients } = await a.exec("prepare", send);
    const id = uuid();
    const delivery = JSON.parse(
      a.vault.prepare(pack(context), pack(recipients), id, body, now(), fileId),
    );
    const v = { ...delivery, ...send };
    assert(!pack(v).includes(body));
    const out = await a.exec("send", v);
    assert.equal((await a.exec("send", v)).duplicate, true);
    a.vault.delivery(pack(context), id, true);
    return { id, v, sequence: out.sequence };
  }
  const text = `message-${uuid()}`;
  const original = await deliver(text);
  const list = async (peer, permit) => (await peer.exec("list", permit)).items;
  function decrypt(peer, item) {
    assert.equal(item.state, "SEALED");
    return peer.vault.reopen(
      pack(item.context),
      pack(item.sender),
      pack(item.envelope),
      pack(item.packet),
    );
  }
  assert.equal(decrypt(b, (await list(b, receive))[0]), text);
  assert.equal(decrypt(a, (await list(a, reader))[0]), text);
  const c = await second.add();
  assert.equal(c.trust, "pending");
  await c.exec("rooms", { permission: "e2eeRead" }, 403);
  assert.equal(await b.certify("approve", c.identity), "trusted");
  const fresh = await c.choose(session, "read");
  const old = (await list(c, fresh))[0];
  assert.equal(old.state, "MISSING_KEY");
  assert(!("packet" in old));
  await a.exec("send", original.v, 409);
  const live = await deliver(`three-devices-${uuid()}`);
  const incoming = await list(c, fresh);
  assert.equal(incoming.length, 2);
  assert.equal(incoming[1].message, live.id);
  assert.equal(decrypt(c, incoming[1]), decrypt(b, (await list(b, receive))[1]));
  // The deterministic thumbnail here replaces only canvas resampling. The two
  // AEAD blocks, signed descriptor, attachment staging and transport are real.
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
  const descriptor = decrypt(
    c,
    (await list(c, fresh)).find((item) => item.message === photo.id),
  );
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
      "select b.payload,b.replica from secure_message m join journal j on j.k=m.ledger_key join record_blob b using(digest) where m.room=$1",
      [session],
    )
  ).rows;
  assert.equal(rows.length, 3);
  for (const { payload, replica } of rows) {
    assert(hash(payload) === hash(replica));
    for (const secret of [text, originalName, image, thumb, descriptor])
      assert(!payload.includes(secret));
  }
  assert.equal(
    (await db.query("select count(*)::int as n from cloud_run where dream=$1", [ctx.dream])).rows[0]
      .n,
    0,
  );
  assert.equal(await b.certify("revoke", c.identity), "revoked");
  await c.exec("list", fresh, 403);
  await c.exec("fileRead", { ...fresh, message: photo.id, id, part: 0 }, 403);
  await a.exec("send", photo.v, 409);
  const tail = await deliver(`after-revocation-${uuid()}`);
  assert.notEqual(tail.v.context.roster, photo.v.context.roster);
  assert.notEqual(tail.v.context.roster, original.v.context.roster);
  assert.equal(decrypt(b, (await list(b, receive))[0]), text);
  assert.equal(
    (await db.query("select 1 from secure_consent where device=$1", [c.device])).rowCount,
    0,
  );
  assert((await list(b, receive)).some((x) => x.message === tail.id));
  assert.equal(
    (
      await db.query(
        "select count(*)::int n from secure_envelope e join secure_message m using(channel) where m.message_id=$1 and e.recipient=$2",
        [tail.id, c.device],
      )
    ).rows[0].n,
    0,
  );
  await a.exec("remove", { ...send, member: recipient.member });
  await b.exec("list", receive, 403);
  await a.exec("invite", { ...send, member: recipient.member });
  const rejoined = await b.choose(session, "read");
  assert.equal((await list(b, rejoined)).length, 0);
  await b.exec("fileRead", { ...rejoined, message: photo.id, id, part: 0 }, 404);
  await policy("e2eeSend", "disabled");
  await a.exec("prepare", send, 403);
  await policy("e2eeSend", "open");
  await policy("e2eeRead", "disabled");
  await b.exec("list", rejoined, 403);
  for (const peer of [a, b, c]) peer.vault.free();
  console.log(
    "Protocol 5 Courier: two travelers, three WASM vaults, session-bound send/read, replay, missing history, signed media/thumbnail, key rotation, revoke, rejoin and policy denial OK",
  );
}
