import assert from "node:assert/strict";
import { randomBytes, randomUUID as uuid } from "node:crypto";
import { readFileSync } from "node:fs";
import init, { DeviceVault } from "./device/dist/device/device.js";
import { attachments } from "./sdk/dist/files.js";
import { startCloudSession } from "./sdk/dist/privacy.js";
import { storageHost } from "./sdk/dist/storage-host.js";
import { signedExample, traveler } from "./verify-sessions.mjs";
const pack = JSON.stringify;
export async function verifyStorage(args) {
  const { rpc, db, instance, session, decide } = args;
  await init({
    module_or_path: readFileSync(new URL("./device/dist/device/device_bg.wasm", import.meta.url)),
  });
  const ctx = await signedExample(args, "satchel", "旅途行囊");
  assert.equal(
    (await rpc("catalog")).find((x) => x.id === ctx.dream).manifest.managedRecords,
    true,
  );
  const promptLog = [];
  async function participant(name, project = ctx) {
    const ctx = project;
    const actor = await traveler(args, ctx, name, ["localCompute", "localState", "read", "write"]);
    const member = (
      await db.query("SELECT member FROM app_member WHERE dream=$1 AND account=$2", [
        ctx.dream,
        actor.user,
      ])
    ).rows[0].member;
    async function client(peer) {
      const attested = session();
      const pushSession = uuid();
      const { legalSequence } = await attested.send("me", {}, 200, name, { interactive: true, pushSession });
      const extra = { pushSession, legalSequence, visitExpires: attested.auth.expires };
      const consent = (descriptor) => attested.send("consentUpload", descriptor, null, name, extra);
      let upload;
      const connect = () =>
        startCloudSession(
          (cmd, data) => attested.send(cmd, data, null, name, extra),
          ctx,
          "main",
          async (prompt) => {
            promptLog.push(prompt.mode);
            await decide(prompt, "once", attested.cookie);
          },
        );
      const bridge = storageHost({ instance, id: actor.user }, ctx, {
        check: () => {},
        authorizeUpload: async (...args) => upload?.(...args),
        current: () => ({ device: peer.identity, generation: peer.device }),
        resized: async (bytes) => new Blob([bytes]),
        operation: (op, generation, args) => {
          assert.equal(generation, peer.device);
          const { vault } = peer;
          if (op === "storageSeal")
            return JSON.parse(vault.storageSeal(pack(args.context), pack(args.targets), args.text));
          if (op === "storageOpen")
            return vault.storageOpen(pack(args.context), pack(args.delivery));
          if (op === "storageShare")
            return JSON.parse(
              vault.storageShare(pack(args.context), pack(args.delivery), pack(args.targets)),
            );
          throw Error("OPERATION_DENIED");
        },
      });
      const login = await connect();
      return {
        peer,
        bridge,
        login,
        connect,
        store: bridge.cloud(login),
        consent,
        setUpload: (authorize) => {
          upload = authorize;
        },
      };
    }
    return { ...actor, member, client, ...(await client(await actor.add())) };
  }
  const a = await participant("satchelowner");
  const b = await participant("satchelreader");
  const resources = (await a.call("open", ctx)).result.resources;
  const resource = (name) => resources.find((r) => r.id === name);
  const message = `protected-${uuid()}`;
  const local = [resource("localDraw"), resource("draft")];
  const saved = [];
  for (const r of local) {
    const item = uuid();
    const sealed = await a.bridge.seal(r, item, { message });
    assert(!pack(sealed).includes(message));
    saved.push({ r, item, sealed });
  }
  const wrapping = randomBytes(32);
  const state = a.peer.vault.protect(Uint8Array.from(wrapping));
  const enrollmentVault = a.peer.vault;
  a.peer.vault = DeviceVault.resume(pack(a.peer.identity), Uint8Array.from(wrapping), state);
  wrapping.fill(0);
  for (const { r, item, sealed } of saved) {
    assert.equal((await a.bridge.open(r, item, JSON.parse(pack(sealed)))).message, message);
    const altered = structuredClone(sealed);
    altered.body.data = altered.body.data.slice(1);
    await assert.rejects(a.bridge.open(r, item, altered));
    await assert.rejects(a.bridge.open(r, uuid(), sealed));
    await assert.rejects(b.bridge.open(r, item, sealed), /MISSING_KEY/);
  }
  assert.equal(
    (await db.query("SELECT count(*)::int n FROM journal WHERE dream_id=$1", [ctx.dream])).rows[0]
      .n,
    0,
  );
  const { verifyOrdinaryRestore } = await import("./checks/verify-ordinary.mjs");
  await verifyOrdinaryRestore(args, ctx, participant, resource);
  const notes = resource("notes");
  const item = uuid();
  const x = await a.store.put(notes, item, { message });
  await assert.rejects(a.store.put(notes, item, { message }), /ENCRYPTED_OBJECT_CHANGED/);
  const y = await a.store.put(notes, item, { message: "revision-2" }, x.revision);
  const z = await a.store.put(notes, item, { message: "revision-3" }, y.revision);
  assert.equal((await a.store.get(notes, item)).value.message, "revision-3");
  assert.equal((await a.store.get(notes, item, x.revision)).value.message, message);
  await assert.rejects(
    a.login.request("notes", {
      command: "vaultManage",
      item,
      member: b.member,
      history: "history",
      device: a.peer.device,
    }),
    /STORAGE_DENIED/,
  );
  const readByB = (revision) => b.store.get(notes, item, revision, a.member);
  await assert.rejects(readByB(x.revision), /STORAGE_DENIED/);
  let signedGrant;
  const signing = a.bridge.cloud({
    request: (resource, operation, request) => {
      if (operation.command === "vaultManage") signedGrant = structuredClone(operation);
      return a.login.request(resource, operation, request);
    },
  });
  await signing.manage(notes, item, b.member, "future");
  assert.ok(signedGrant?.proof);
  await assert.rejects(a.login.request("notes", signedGrant), /STORAGE_DENIED/);
  await assert.rejects(
    a.login.request("notes", { ...signedGrant, history: "history" }),
    /STORAGE_DENIED/,
  );
  await assert.rejects(a.store.share(notes, item, x.revision, b.member), /STORAGE_DENIED/);
  await assert.rejects(readByB(z.revision), /STORAGE_DENIED/);
  const future = await a.store.put(notes, item, { message: "after-join" }, z.revision);
  assert.equal((await readByB()).value.message, "after-join");
  await a.store.manage(notes, item, b.member, "current");
  await assert.rejects(readByB(), /MISSING_KEY/);
  await a.store.share(notes, item, future.revision, b.member);
  assert.equal((await readByB()).value.message, "after-join");
  await assert.rejects(a.store.share(notes, item, z.revision, b.member), /STORAGE_DENIED/);
  await a.store.manage(notes, item, b.member, "history");
  await a.store.share(notes, item, x.revision, b.member);
  assert.equal((await readByB(x.revision)).value.message, message);
  await a.store.manage(notes, item, b.member, "revoke");
  await assert.rejects(readByB(x.revision), /STORAGE_DENIED/);
  await a.store.manage(notes, item, b.member, "future");
  await assert.rejects(readByB(x.revision), /STORAGE_DENIED/);
  const newIdentity = await a.add();
  assert.equal(newIdentity.trust, "pending");
  assert.equal(await a.peer.certify("approve", newIdentity.identity), "trusted");
  const c = await a.client(newIdentity);
  await assert.rejects(c.store.get(notes, item), /MISSING_KEY/);
  await a.store.share(notes, item, future.revision);
  assert.equal((await c.store.get(notes, item)).value.message, "after-join");
  assert.equal(await a.peer.certify("revoke", newIdentity.identity), "revoked");
  await assert.rejects(c.store.get(notes, item), /STORAGE_DENIED/);
  assert.equal(promptLog.length, 0);
  await a.call("grant", { dream: ctx.dream, cap: "fileUpload" });
  await a.call("grant", { dream: ctx.dream, cap: "fileDelete" });
  const clear = Buffer.from(`file-${uuid()}`);
  const image = new File([clear], `${uuid()}.png`, { type: "image/png" });
  const media = resource("media");
  const attachment = uuid();
  // Force a post-upload journal rejection, then a lost commit response. The
  // first reservation must be cancellable and the second must remain visible.
  await db.query("INSERT INTO record_limits VALUES('person',$1,10000000,1)", [a.user]);
  try {
    await assert.rejects(a.store.put(media, attachment, image), /RECORD_TOO_LARGE/);
  } finally {
    await db.query("DELETE FROM record_limits WHERE scope='person' AND target=$1", [a.user]);
  }
  const staged = (
    await db.query(
      "SELECT cancelled,committed IS NULL AS unpublished FROM attachment WHERE dream_id=$1",
      [ctx.dream],
    )
  ).rows;
  assert.deepEqual(staged, [{ cancelled: true, unpublished: true }]);
  assert.equal(
    (await db.query("SELECT 1 FROM journal WHERE dream_id=$1 AND k LIKE '@file/%'", [ctx.dream]))
      .rowCount,
    0,
  );
  let uploaded;
  const disconnected = a.bridge.cloud({
    request: async (resource, operation, request) => {
      const result = await a.login.request(resource, operation, request);
      if (operation.command === "fileCommit") assert.equal(result.staged, true);
      if (operation.command === "vaultPut") {
        uploaded = result;
        throw Error("NETWORK_AFTER_COMMIT");
      }
      return result;
    },
  });
  await assert.rejects(disconnected.put(media, attachment, image), /NETWORK_AFTER_COMMIT/);
  const decrypted = (await a.store.get(media, attachment)).value;
  assert.deepEqual(Buffer.from(await decrypted.original()), clear);
  assert.deepEqual(Buffer.from(await (await decrypted.image(false)).arrayBuffer()), clear);
  decrypted.dispose();
  await verifySharedStorage(args, participant, ctx, a, async () => {
    const existing = (await a.store.get(media, attachment)).value;
    assert.deepEqual(Buffer.from(await existing.original()), clear);
    existing.dispose();
  });
  const privatePhoto = resource("privatePhotos");
  const other = uuid();
  // A local selection and an existing write grant cannot authorize upload.
  // Reserve a single encrypted version under the same attested login.
  await a.call("revoke", { dream: ctx.dream, cap: "fileUpload" });
  await assert.rejects(a.store.put(privatePhoto, other, image), /DENIED/);
  let approved;
  a.setUpload(async (descriptor, folder, picked) => {
    assert.equal(picked, image);
    assert.equal(folder.id, privatePhoto.id);
    assert.equal(descriptor.folder, privatePhoto.id);
    assert.equal(descriptor.vault.device, a.peer.device);
    assert.equal(descriptor.vault.digest, ctx.digest);
    assert.equal(descriptor.vault.item, other);
    assert.equal(descriptor.vault.parent, null);
    assert(!pack(descriptor).includes(image.name));
    await a.consent(descriptor);
    approved = descriptor;
    await assert.rejects(
      a.consent({ ...descriptor, vault: { ...descriptor.vault, revision: uuid() } }),
      /CONFLICT/,
    );
  });
  const privateMedia = await a.store.put(privatePhoto, other, image);
  a.setUpload(undefined);
  assert.equal(privateMedia.revision, approved.vault.revision);
  assert.equal(
    (
      await db.query(
        "SELECT FROM upload_consent WHERE traveler_id=$1 AND dream_id=$2 AND request_id=$3",
        [a.user, ctx.dream, approved.request],
      )
    ).rowCount,
    0,
  );
  await assert.rejects(a.store.put(privatePhoto, uuid(), image), /DENIED/);
  await a.call("grant", { dream: ctx.dream, cap: "fileUpload" });
  const journal = resource("privateNotes");
  const personal = uuid();
  await a.store.put(journal, personal, { message });
  assert.equal(promptLog.length, 0);
  assert.equal((await a.store.get(journal, personal)).value.message, message);
  assert.equal(promptLog.length, 1);
  (await a.store.get(privatePhoto, other)).value.dispose();
  assert.equal(promptLog.length, 2);
  for (const [dbName, folder, total] of [
    ["plain", "plainFolder", 2],
    ["privatePlain", "privatePlainFolder", 4],
  ]) {
    await a.login.records(dbName).kv.get("test");
    await a.login.request(folder, { command: "fileList" });
    assert.equal(promptLog.length, total);
  }
  const blobs = (
    await db.query(
      "SELECT b.payload,b.replica FROM encrypted_edition e JOIN record_blob b USING(digest) WHERE e.owner=$1",
      [a.user],
    )
  ).rows;
  assert(blobs.length >= 7);
  for (const { payload, replica } of blobs)
    for (const secret of [image.name, clear, message]) {
      assert(!payload.includes(secret));
      assert(!replica.includes(secret));
    }
  const files = (
    await db.query("SELECT id,name,kind FROM visible_attachment WHERE dream_id=$1", [ctx.dream])
  ).rows;
  assert.equal(files.length, 2);
  for (const { id, name, kind } of files) {
    assert.equal(name, "sealed.bin");
    assert.equal(kind, "application/ciphertext");
    await assert.rejects(
      a.login.request("media", { command: "fileRead", device: a.peer.device, id, part: 0 }),
      /STORAGE_DENIED/,
    );
  }
  await assert.rejects(
    attachments({
      request: (command, data) =>
        a.login.request("media", { ...data, device: a.peer.device, command }),
    }).upload(new Blob([clear], { type: "application/ciphertext" }), {
      name: image.name,
      request: uuid(),
    }),
    /INVALID_ENCRYPTED_OBJECT/,
  );
  const cases = [];
  for (const history of ["future", "current", "history", "window"]) {
    const key = uuid();
    const first = await a.store.put(notes, key, { message: "first" });
    const saved = await a.store.put(notes, key, { message: "snapshot" }, first.revision);
    if (history === "window") {
      const { rows } = await db.query(
        "SELECT floor(extract(epoch FROM created)*1000)::bigint AS stamp FROM encrypted_edition WHERE version IN ($1,$2) ORDER BY change_id",
        [first.revision, saved.revision],
      );
      const stamp = Number(rows[1].stamp);
      assert(stamp > Number(rows[0].stamp));
      const options = { historyWindow: [stamp, stamp + 1], expectedRevision: saved.revision };
      await assert.rejects(
        a.store.manage(notes, key, b.member, "history", {
          ...options,
          expectedRevision: first.revision,
        }),
        /ENCRYPTED_OBJECT_CHANGED/,
      );
      await assert.rejects(a.store.manage(notes, key, b.member, "future", options));
      await assert.rejects(
        a.store.manage(notes, key, b.member, "history", { historyWindow: [stamp, stamp] }),
      );
      const checked = a.bridge.cloud({
        request: async (name, op, request) => {
          if (op.command === "vaultManage") {
            const { historyWindow, ...broader } = op;
            assert.deepEqual(historyWindow, options.historyWindow);
            await assert.rejects(a.login.request(name, broader), /STORAGE_DENIED/);
            await assert.rejects(
              a.login.request(name, { ...op, historyWindow: [0, stamp + 1] }),
              /STORAGE_DENIED/,
            );
          }
          return a.login.request(name, op, request);
        },
      });
      await checked.manage(notes, key, b.member, "history", options);
      await assert.rejects(a.store.share(notes, key, first.revision, b.member), /STORAGE_DENIED/);
    } else await a.store.manage(notes, key, b.member, history);
    if (history !== "future") await a.store.share(notes, key, saved.revision, b.member);
    if (history === "history") await a.store.share(notes, key, first.revision, b.member);
    cases.push({ key, first, saved, history });
  }
  const { point } = await rpc("checkpoint", {}, "admin");
  for (const test of cases)
    test.later = await a.store.put(notes, test.key, { message: "later" }, test.saved.revision);
  const selected = cases.find((test) => test.history === "window");
  assert.equal(
    (await b.store.get(notes, selected.key, selected.later.revision, a.member)).value.message,
    "later",
  );
  const review = { point, scope: "dream", dream: ctx.dream, confirmScope: "dream" };
  const before = await rpc("inspect", review, "admin");
  assert.equal(before.changes, cases.length);
  const decisions = before.conflicts.map(({ id }) => ({
    id,
    choice: "restore",
    reason: "Verified encrypted history fixture",
  }));
  await rpc("restore", { ...review, confirm: before.plan, decisions }, "admin");
  await assert.rejects(a.store.get(notes, item), /DATA_GENERATION_CHANGED/);
  ctx.epoch = (await a.call("open", ctx)).epoch;
  a.store = a.bridge.cloud(await a.connect());
  b.store = b.bridge.cloud(await b.connect());
  for (const { key, first, saved, later, history } of cases) {
    const receive = (revision) => b.store.get(notes, key, revision, a.member);
    assert.equal((await a.store.get(notes, key)).revision, saved.revision);
    await assert.rejects(receive(later.revision), /NOT_FOUND/);
    if (history === "future") await assert.rejects(receive(), /STORAGE_DENIED/);
    else assert.equal((await receive()).value.message, "snapshot");
    if (history === "history") assert.equal((await receive(first.revision)).value.message, "first");
    else await assert.rejects(receive(first.revision), /STORAGE_DENIED/);
  }
  await a.store.remove(media, attachment, uploaded.revision);
  await assert.rejects(a.store.get(media, attachment), /NOT_FOUND/);
  await a.store.remove(privatePhoto, other, privateMedia.revision);
  await a.store.remove(notes, item, future.revision);
  await assert.rejects(a.store.get(notes, item), /NOT_FOUND/);
  // Tighten the single-file ceiling after a real chunk is accepted. It
  // cancels the reservation before the packet is ever published.
  let policy = (await rpc("sdkPolicy", {}, "admin")).revision;
  const updateBudget = async (runtime) => {
    const out = await rpc(
      "setQuota",
      { scope: "dream", target: ctx.dream, revision: policy, runtime },
      "admin",
    );
    policy = out.revision;
    return out;
  };
  const currentLogin = await a.connect();
  let stoppedUpload;
  const stream = attachments({
    request: async (command, data) => {
      const value = await currentLogin.request("media", {
        ...data,
        command,
        device: a.peer.device,
      });
      if (command === "filePart") {
        stoppedUpload = data.id;
        const report = await rpc("sdkPolicy", {}, "admin");
        assert.equal(report.dreams.find((d) => d.id === ctx.dream).reserved, 16384);
        const changed = await updateBudget({ uploadBytes: 64 });
        assert.equal(changed.stopped.cancelledUploads, 1);
      }
      return value;
    },
  });
  const blob = new Blob([randomBytes(16384)], { type: "application/ciphertext" });
  await assert.rejects(
    stream.upload(blob, { name: "sealed.bin", request: uuid() }),
    /UPLOAD_EXPIRED/,
  );
  assert.equal(
    (await db.query("SELECT cancelled FROM attachment WHERE id=$1", [stoppedUpload])).rows[0]
      .cancelled,
    true,
  );
  await assert.rejects(
    stream.upload(blob, { name: "sealed.bin", request: uuid() }),
    /UPLOAD_LIMIT_EXCEEDED/,
  );
  await updateBudget(null);
  assert.equal(
    (await rpc("sdkPolicy", {}, "admin")).dreams.find((d) => d.id === ctx.dream).reserved,
    0,
  );
  await currentLogin.close();
  console.log(
    "Upload policy: in-flight cap reduction cancels reservation and blocks publication OK",
  );
  enrollmentVault.free();
  for (const actor of [a, b, c]) {
    actor.bridge.dispose();
    actor.peer.vault.free();
  }
  console.log(
    "Encrypted storage: local JSON and file, vault restart, signed ACL replay denial, atomic attachment quota rollback, lost commit response, four privacy combinations, 3 history policies and signed time range across real rollback, key recovery and revocation OK",
  );
}

async function verifySharedStorage(args, participant, primary, first, readCommitted) {
  const { rpc, db } = args;
  const another = await signedExample(args, "satchel", "第二只行囊", "satchel2");
  const second = await participant("satchelother", another);
  await second.call("grant", { dream: another.dream, cap: "fileUpload" });
  const policy = () => rpc("sdkPolicy", {}, "admin");
  const before = await policy();
  const { used, reserved } = before.instanceUsage;
  const scope = { scope: "instance", target: null };
  let revision = before.revision;
  const set = async (data) => {
    const result = await rpc("setQuota", { ...scope, ...data, revision }, "admin");
    revision = result.revision;
    return result.stopped;
  };
  const bytes = 64;
  const cap = { bytes: used + bytes, item: 65536 };
  const parties = [first, second].map((party, i) => {
    const project = [primary, another][i];
    const request = (command, data) =>
      party.login.request("media", { command, device: party.peer.device, ...data });
    return {
      begin: async () => {
        const descriptor = {
          request: uuid(), bytes, name: "sealed.bin",
          kind: "application/ciphertext", checksum: randomBytes(32).toString("hex"),
        };
        const { id } = await request("fileBegin", descriptor);
        return {
          id,
          repeat: () => request("fileBegin", descriptor),
          abort: () => request("fileAbort", { request: descriptor.request, id }),
        };
      },
      limits: async () => (await party.call("check", { ...project, limits: true })).result,
    };
  });
  try {
    assert(!("instanceUsage" in (await first.call("sdkPolicy"))));
    assert(!("instanceUsage" in (await rpc("sdkPolicy", { dream: primary.dream }, "studio"))));
    await rpc("setQuota", { ...cap, ...scope, target: primary.dream, revision }, "admin", 403);
    await rpc("setQuota", { ...cap, ...scope, dream: primary.dream, revision }, "studio", 403);
    await set(cap);
    const race = await Promise.allSettled(parties.map((p) => p.begin()));
    const i = race.findIndex((entry) => entry.status === "fulfilled");
    assert.notEqual(i, -1);
    assert.match(race[1 - i].reason.message, /QUOTA_EXCEEDED/);
    const held = race[i].value;
    assert.equal((await held.repeat()).id, held.id);
    assert.deepEqual((await policy()).instanceUsage, { used: used + bytes, reserved: reserved + bytes });
    for (const p of parties) assert.equal((await p.limits()).remainingBytes, 0);
    assert.equal((await held.abort()).cancelled, true);
    const other = parties[1 - i];
    assert.equal((await other.limits()).remainingBytes, bytes);
    const expired = await other.begin();
    await db.query("UPDATE attachment SET expires=clock_timestamp()-interval '1 second' WHERE id=$1", [expired.id]);
    assert.equal((await parties[i].limits()).remainingBytes, bytes);
    await assert.rejects(expired.repeat(), /UPLOAD_EXPIRED/);
    const pending = await other.begin();
    const stopped = await set({ ...cap, bytes: used });
    assert.equal(stopped.cancelledUploads, 1);
    await assert.rejects(pending.repeat(), /UPLOAD_EXPIRED/);
    assert.deepEqual((await policy()).instanceUsage, { used, reserved });
    await set({ ...cap, bytes: Math.max(0, used - 1) });
    assert.equal((await parties[i].limits()).remainingBytes, 0);
    await assert.rejects(other.begin(), /QUOTA_EXCEEDED/);
    await readCommitted();
  } finally {
    await set({ inherit: true });
    await second.login.close();
    second.bridge.dispose();
    second.peer.vault.free();
  }
  console.log("Shared storage across two signed dreams: race, replay, abort, expiry, reduced cap and committed read OK");
}
