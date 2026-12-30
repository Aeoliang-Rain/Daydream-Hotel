import assert from "node:assert/strict";
import { randomUUID as uuid } from "node:crypto";

export async function verifyAttachmentAccess({
  db,
  ctx,
  external,
  open,
  poll,
  read,
  decide,
  session,
  hash,
  rpc,
}) {
  const alice = (await open(external)).run;
  const bob = session();
  await bob.send("me", {}, 200, "bob", { interactive: true });
  const other = (await bob.send("startPrivacyRun", { ...ctx, source: "main" }, 200, "bob")).run;
  const asOwner = (operation, status = 200) => poll(read(alice, "photos", operation), status);
  const asGuest = (operation, status = 200, resource = "photos") =>
    bob.send("privacyRead", read(other, resource, operation), status, "bob");
  const member = (
    await db.query(
      "SELECT m.member FROM app_member m JOIN traveler t ON m.account=t.id WHERE m.dream=$1 AND t.subject='bob'",
      [ctx.dream],
    )
  ).rows[0].member;
  const record = (operation, subject = "alice") =>
    rpc("records", { ...ctx, resource: "albums", operation }, "traveler", 200, subject);
  const commit = async (action) =>
    (await record({ kind: "commit", request: uuid(), actions: [{ table: "moments", ...action }] }))
      .changes[0];
  const moment = await commit({ kind: "create", values: { title: "Sunrise" } });
  const visible = async () =>
    (await record({ kind: "list", selection: { table: "moments" } }, "bob")).rows.length;
  const bytes = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    "base64",
  );
  async function upload() {
    const request = uuid();
    const {
      value: { id },
    } = await asOwner({
      command: "fileBegin",
      request,
      bytes: bytes.length,
      kind: "image/png",
      name: "travel.png",
      checksum: hash(hash(bytes)),
    });
    await asOwner({
      command: "filePart",
      request,
      id,
      part: 0,
      data: bytes.toString("base64"),
      sha256: hash(bytes),
    });
    await asOwner({ command: "fileCommit", request, id });
    return id;
  }
  const point = (await rpc("checkpoint", {}, "admin")).point;
  const inherited = await upload();
  const independent = await upload();
  const initial = { command: "filePolicy", id: inherited };
  const preflight = read(alice, "photos", initial);
  await decide(await poll(preflight), "running");
  assert.deepEqual((await poll(preflight)).value, {
    revision: 0,
    name: "travel.png",
    independent: [],
    linked: null,
    ceiling: [],
  });
  const readFile = (id, variant = "original") => ({ command: "fileRead", id, variant, part: 0 });
  const gate = read(other, "photos", { command: "fileList" });
  const request = await bob.send("privacyRead", gate, 200, "bob");
  assert.equal(request.state, "pending");
  assert.equal(request.value, undefined);
  await decide(request, "running", bob.cookie);
  const listing = await bob.send("privacyRead", gate, 200, "bob");
  assert.ok(!JSON.stringify(listing).includes(inherited));
  await asGuest(readFile(inherited), 404);
  const share = (id, revision, direct = [], ceiling = [], linked = moment.id) => ({
    command: "fileShare",
    id,
    revision,
    independent: direct,
    ceiling,
    linked,
  });
  // SEC-03: fileShare never inherits read preferences; each share needs a fresh once prompt.
  const shareAsOwner = async (operation, status = 200) => {
    const req = read(alice, "photos", operation);
    const pending = await poll(req);
    assert.equal(pending.state, "pending");
    await decide(pending, "once");
    return poll(req, status);
  };
  await shareAsOwner(share(inherited, 0, [uuid()]), 403);
  await shareAsOwner(share(inherited, 0, [], [member], uuid()), 404);
  await shareAsOwner(share(inherited, 0));
  await shareAsOwner(share(inherited, 0, [member]), 409);
  await asGuest(readFile(inherited), 404);
  assert.equal(await visible(), 1);
  await shareAsOwner(share(inherited, 1, [], [member]));
  await shareAsOwner(share(independent, 0));
  await asGuest(readFile(independent), 404);
  await shareAsOwner(share(independent, 1, [member]));
  const account = (await db.query("SELECT id FROM traveler WHERE subject='bob'")).rows[0].id;
  const report = () =>
    rpc("fileStorage", { dream: ctx.dream, traveler: account, role: "recipient" }, "admin");
  const coverage = await report();
  assert.equal(coverage.files, 2);
  assert.equal(coverage.references, 4);
  const inspect = () =>
    rpc("inspect", { dream: ctx.dream, point, scope: "dream", confirmScope: "dream" }, "admin");
  const before = await inspect();
  assert.equal(before.conflicts.length, 1);
  assert.equal(before.conflicts[0].affected, 2);
  assert.deepEqual(before.conflicts[0].related, [account]);
  const variants = ["original", "thumbnail", "preview"];
  for (const variant of variants) {
    const own = (await asOwner(readFile(inherited, variant))).value;
    assert.equal((await asGuest(readFile(inherited, variant))).value.sha256, own.sha256);
    assert.equal((await asGuest(readFile(independent, variant))).value.sha256, own.sha256);
  }
  // Disabling the linked table must also protect existing thumbnails
  // and cached previews. Independent file grants survive this policy change.
  const policy = await rpc("recordPolicy", {}, "admin");
  const modes = policy.modes.filter((mode) => mode !== "strict");
  const impact = await rpc("recordPolicy", { modes }, "admin");
  const narrowed = await rpc(
    "setRecordPolicy",
    { ...policy, modes, confirmAffected: impact.affected },
    "admin",
  );
  try {
    for (const variant of variants) {
      const blocked = await asGuest(readFile(inherited, variant), 403);
      assert.equal(blocked.error, "TABLE_MODE_DISABLED");
      assert.ok((await asGuest(readFile(independent, variant))).value.data);
    }
  } finally {
    await rpc("setRecordPolicy", { ...policy, revision: narrowed.revision }, "admin");
  }
  assert.ok((await asGuest(readFile(inherited))).value.data);
  await asGuest(initial, 404);
  const guestShare = read(other, "photos", share(inherited, 1, [member]));
  const guestShareGate = await bob.send("privacyRead", guestShare, 200, "bob");
  assert.equal(guestShareGate.state, "pending");
  await decide(guestShareGate, "once", bob.cookie);
  await bob.send("privacyRead", guestShare, 404, "bob");
  await asGuest({ command: "fileDelete", id: inherited, request: uuid() }, 403);
  const wrong = read(other, "ids", readFile(inherited, "preview"));
  const otherGate = await bob.send("privacyRead", wrong, 200, "bob");
  assert.equal(otherGate.state, "pending");
  await decide(otherGate, "once", bob.cookie);
  await bob.send("privacyRead", wrong, 404, "bob");
  await shareAsOwner(share(inherited, 2, [], []));
  assert.equal(await visible(), 1);
  assert.equal((await report()).files, 1);
  assert.notEqual((await inspect()).plan, before.plan);
  for (const variant of variants) {
    await asGuest(readFile(inherited, variant), 404);
    assert.ok((await asGuest(readFile(independent, variant))).value.data);
  }
  await shareAsOwner(share(inherited, 3, [], [member]));
  await shareAsOwner(share(inherited, 4, [], [], null));
  for (const variant of variants) await asGuest(readFile(inherited, variant), 404);
  await shareAsOwner(share(inherited, 5, [], [member]));
  await commit({ kind: "delete", ...moment });
  assert.equal(await visible(), 0);
  for (const variant of variants) await asGuest(readFile(inherited, variant), 404);
  assert.equal((await asOwner(initial)).value.linked, null);
  assert.ok((await asGuest(readFile(independent))).value.data);
  await shareAsOwner(share(independent, 3, [], [], null));
  await asGuest(readFile(independent), 404);
  assert.equal((await report()).files, 0);
  await external.send("endPrivacyRun", { ...ctx, run: alice });
  await bob.send("endPrivacyRun", { ...ctx, run: other }, 200, "bob");
  console.log(
    "Attachments: explicit owner ceiling, unlink, independent access, stale writes, storage report and recovery conflicts, recipient limits, table withdrawal and record deletion, folder isolation, both preview sizes and original OK",
  );
}
