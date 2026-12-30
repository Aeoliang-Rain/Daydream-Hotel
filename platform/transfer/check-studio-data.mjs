// Imported by check-recovery.mjs on a disposable PG17 cluster only.
import assert from "node:assert/strict";
import { createDecipheriv, createHash, randomBytes, randomUUID as uuid } from "node:crypto";
import { businessLayer, notebookRoutes } from "../checks/business.mjs";
import { currentProgram, notebook, stageProgram } from "../checks/program-fixture.mjs";
import { fixtureSource } from "../checks/verify-source.mjs";
const hash = (b) => createHash("sha256").update(b).digest("hex");
const json = (b) => Buffer.from(JSON.stringify(b));
export async function verifyStudio({
  registry,
  db,
  rpc,
  studio,
  instance,
  alice,
  bob,
  carol,
  builder,
  start,
  stop,
}) {
  const source = fixtureSource(db, "book");
  const one = async (sql, p = []) => (await db.query(sql, p)).rows[0];
  const create = async (slug) =>
    (
      await studio(
        "create",
        { slug, summary: "阅读", category: "书籍", title: "书单", source },
        200,
        "carol",
      )
    ).id;
  const dream = await create("catalog");
  const other = await create("second");
  const call = (op, data, code, user, auth) =>
    rpc("studioData", { dream, op, ...data }, "studio", code, user ?? "carol", auth);
  const read = (data) => call("status", data);
  const grant = async (permissions, hours = 1) =>
    call("grant", { authority: (await read()).authority, maintainer: alice, permissions, hours });
  const review = (task, p = {}) => call("preview", { task, ...p });
  const commit = (task, plan, status = 200, p = {}) =>
    call("activate", { task, confirm: plan.plan, confirmDream: dream, ...p }, status);
  assert.equal((await call("projects")).length, 2);
  assert.equal((await read()).enabled, true);
  assert.deepEqual((await read()).permissions, [
    "read",
    "import",
    "export",
    "migrate",
    "publish",
    "policy",
    "quota",
  ]);
  await call("status", {}, 403, "alice");
  await call(
    "grant",
    { authority: 0, maintainer: alice, permissions: ["read"], hours: 3 },
    403,
    "carol",
    1,
  );
  await grant(["read"]);
  await call("grant", { authority: 0, maintainer: alice, permissions: ["read"], hours: 3 }, 409);
  await call("status", {}, 200, "alice");
  const key = randomBytes(32);
  const beginExport = () => ({ batch: uuid(), kind: "export", secret: key.toString("base64url") });
  await call("begin", beginExport(), 403, "alice");
  await db.query("UPDATE studio_delegate SET expires=clock_timestamp()-interval '1 second'");
  await call("status", {}, 403, "alice");
  await grant(["export"]);
  const delegated = await call("begin", beginExport(), 200, "alice");
  await grant([], 0);
  await call("download", { task: delegated.id, offset: 0 }, 403, "alice");
  console.log(
    "Studio: owner/non-admin, read-only, revoked export, expiry, stale delegation and fresh auth OK",
  );

  const { member } = await one(
    "INSERT INTO app_member(dream,account) VALUES($1,$2) RETURNING member",
    [dream, bob],
  );
  const image = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    "base64",
  );
  const file = (id, b, kind) => ({
    id,
    name: id,
    kind,
    sha256: hash(b),
    bytes: b.length,
    content: b.toString("base64"),
  });
  const body = randomBytes(340000);
  const row = { id: "book1", data: { title: "一本书", read: true }, files: ["cover", "appendix"] };
  const doc = {
    format: "daydream.source/1",
    schema: 1,
    records: [
      row,
      { id: "book2", data: { title: "另一本", read: false } },
      { id: "personal", member, data: { note: "privateRecordMarker", progress: 37 } },
      { id: "unmapped", member: uuid(), data: { note: "notMine" } },
    ],
    files: [file("cover", image, "image/png"), file("appendix", body, "application/octet-stream")],
  };
  async function upload(raw, opts = {}, exercise = false) {
    const params = {
      kind: "import",
      source: "catalog-v1",
      batch: uuid(),
      bytes: raw.length,
      sha256: hash(raw),
      ...opts,
    };
    const task = (await call("begin", params)).id;
    if (exercise) {
      assert.equal((await call("begin", params)).id, task);
      await call("begin", { ...params, source: "another" }, 409);
      await call("preview", { task, dream: other }, 409);
    }
    for (let offset = 0; offset < raw.length; offset += 262144) {
      const block = raw.subarray(offset, offset + 262144);
      const slice = {
        task,
        dream: params.dream ?? dream,
        offset,
        chunk: block.toString("base64"),
        sha256: hash(block),
      };
      if (exercise && offset === 0) await call("upload", { ...slice, sha256: "0".repeat(64) }, 400);
      if (exercise && offset === 0) {
        const tiny = block.subarray(0, 1);
        await call("upload", { ...slice, chunk: tiny.toString("base64"), sha256: hash(tiny) }, 400);
      }
      const r = await call("upload", slice);
      if (exercise && offset === 0) {
        assert.deepEqual(await call("upload", slice), r);
        await call("pause", { task });
        await call("upload", slice, 409);
        await stop();
        await start();
        assert.equal((await call("resume", { task })).progress, block.length);
      }
    }
    return task;
  }
  const reserved = [];
  for (let i = 0; i < 16; i++) {
    const task = await call("begin", {
      kind: "import",
      source: "reserve",
      batch: uuid(),
      bytes: 32 * 1024 * 1024,
      sha256: hash("reserve"),
    });
    reserved.push(task.id);
  }
  await call("begin", beginExport(), 429);
  for (const task of reserved) await call("cancel", { task });
  const part = await upload(json(doc), {}, true);
  const plan = await review(part);
  assert.equal(plan.unmapped, 1);
  assert.equal(plan.added, 5);
  assert.equal(plan.blocked, false);
  assert.equal((await read()).records, 0);
  await commit(part, plan, 409, { confirmDream: other });
  await call("activate", { task: part, confirm: plan.plan, confirmDream: dream }, 403, "carol", 1);
  const receipt = await commit(part, plan);
  assert.ok(receipt.guard);
  assert.deepEqual(await commit(part, plan), receipt);
  assert.equal((await read()).files, 2);
  const extra = await upload(json(doc));
  const repeat = await commit(extra, await review(extra));
  assert.equal(repeat.applied, 0);
  assert.equal(repeat.revision, receipt.revision);
  const corrupt = structuredClone(doc);
  corrupt.files[0].sha256 = "a".repeat(64);
  await call("preview", { task: await upload(json(corrupt)) }, 400);
  for (const data of [{ password: "no" }, { token: "invalid" }, { nested: {} }]) {
    const task = await upload(json({ ...doc, files: [], records: [{ id: "fake", data }] }));
    await call("preview", { task }, 400);
    await call("cancel", { task });
    await call("resume", { task }, 409);
  }
  console.log(
    "Studio: chunk digest, pause and resume through restart, isolated unknown member, bad attachment, batch replay and context checks OK",
  );

  const exported = await call("begin", beginExport());
  const chunks = [];
  for (let offset = 0; offset < exported.total; ) {
    const part = await call("download", { task: exported.id, offset });
    const block = Buffer.from(part.chunk, "base64");
    assert.equal(hash(block), part.sha256);
    offset += block.length;
    chunks.push(block);
  }
  const cipher = Buffer.concat(chunks);
  assert.equal(hash(cipher), exported.sha256);
  assert.equal(cipher.subarray(0, 8).toString(), "DDHDATA1");
  const decipher = createDecipheriv("aes-256-gcm", key, cipher.subarray(8, 20));
  decipher.setAAD(cipher.subarray(0, 8));
  decipher.setAuthTag(cipher.subarray(-16));
  const plain = Buffer.concat([decipher.update(cipher.subarray(20, -16)), decipher.final()]);
  assert(
    !plain.includes("privateRecordMarker") && !plain.includes("notMine") && !plain.includes(bob),
  );
  const view = JSON.parse(plain);
  assert.equal(view.manifest.count, 2);
  assert.equal(view.manifest.files, 2);
  assert.deepEqual(view.records[0], row);
  assert.equal(view.files.find((f) => f.id === "appendix").sha256, hash(body));
  assert(view.files.find((f) => f.id === "cover").thumbnail.length > 0);
  const unrelatedPoint = (await rpc("checkpoint", {}, "admin")).point;
  const target = await upload(cipher, { dream: other, secret: key.toString("base64url") });
  const again = await review(target, { dream: other });
  const imported = await commit(target, again, 200, { dream: other, confirmDream: other });
  assert(imported.guard);
  assert.deepEqual(
    await commit(target, again, 200, { dream: other, confirmDream: other }),
    imported,
  );
  const fingerprints = async (app) =>
    (
      await db.query(
        "SELECT k,digest FROM journal WHERE dream_id=$1 AND k LIKE '@content/%' AND k<>'@content/root' ORDER BY k",
        [app],
      )
    ).rows;
  assert.deepEqual(await fingerprints(other), await fingerprints(dream));
  const badkey = await upload(cipher, { secret: randomBytes(32).toString("base64url") });
  await call("preview", { task: badkey }, 400);
  console.log(
    "Studio: authenticated encrypted export and import into empty app, exact record IDs, attachment and thumbnail hashes, member exclusions, wrong key rejected",
  );

  const delta = json({
    ...doc,
    files: [],
    records: [{ ...row, data: { ...row.data, title: "新名字" } }],
  });
  const stage = await upload(delta);
  const old = await review(stage);
  const inserted = await upload(
    json({ ...doc, files: [], records: [{ id: "book3", data: { title: "第三本", read: false } }] }),
  );
  await commit(inserted, await review(inserted));
  await commit(stage, old, 409);
  const changed = await commit(stage, await review(stage));
  assert.equal(changed.applied, 1);
  assert.equal((await read()).records, 3);
  assert.equal(
    (await one("SELECT count(*) FROM journal WHERE traveler_id=$1 AND k LIKE '@member/%'", [bob]))
      .count,
    "1",
  );
  console.log(
    "Studio: intervening write invalidated review, new catalog revision preserved member progress and omitted records",
  );

  async function edition(version, rule, dreamId = dream) {
    const dream = dreamId;
    const manifest = currentProgram({ version, title: "书单" });
    manifest.dataMigrations = rule ? [rule] : [];
    manifest.requirements.required = ["content.read"];
    manifest.layers.bridge = businessLayer(manifest, [
      ...notebookRoutes(),
      {
        intent: "article.list",
        operation: "content.request",
        input: { type: "list", offset: 0 },
        display: "all",
      },
      {
        intent: "article.page",
        operation: "content.request",
        input: { type: "part", offset: { $: "offset" }, asset: { $: "asset" } },
        display: "all",
      },
    ]);
    const owner = (cmd, data, role, status) => rpc(cmd, data, role, status, "carol");
    return stageProgram(
      { rpc: owner, db, builder, instance },
      { dream, source, revision: randomBytes(20).toString("hex"), pkg: manifest },
    );
  }
  const publish = (opts, code = 200) =>
    studio("publish", { dream, policy: "compatible", ...opts }, code, "carol");
  const approve = (pkg) => notebook(rpc, pkg).admit("bob");
  const content = async (pkg, epoch, params = {}, code = 200) =>
    (
      await rpc(
        "studioContent",
        { ...pkg, epoch, type: "list", offset: 0, ...params },
        "traveler",
        code,
        "bob",
      )
    ).result;
  const first = await edition("1.0.0");
  const original = await create("first");
  const packaged = await edition("0.1.5", undefined, original);
  const raw = json({ ...doc, records: [row] });
  const param = {
    kind: "import",
    source: "catalog-v1",
    batch: uuid(),
    bytes: raw.length,
    sha256: hash(raw),
  };
  await call("begin", { ...param, rules: { package: first.digest } }, 400);
  await call("begin", { ...param, dream: original, package: packaged.digest }, 403, "alice");
  const pending = await upload(raw, { dream: original, package: packaged.digest });
  const viewFirst = await review(pending, { dream: original });
  assert.equal(viewFirst.package, packaged.digest);
  registry.serve("hidden");
  await commit(pending, viewFirst, 502, { dream: original, confirmDream: original });
  registry.serve("changed");
  await commit(pending, viewFirst, 409, { dream: original, confirmDream: original });
  const unchanged = await read({ dream: original });
  assert(!unchanged.currentDigest && !unchanged.records);
  registry.serve();
  console.log("Unavailable or changed source blocks atomic activation without data changes");
  await commit(pending, viewFirst, 200, { dream: original, confirmDream: original });
  const deployed = await read({ dream: original });
  assert.equal(deployed.currentDigest, packaged.digest);
  assert.equal(deployed.records, 1);
  const epoch = Number((await one("SELECT epoch FROM hotel_instance")).epoch);
  console.log("Studio: first signed release with data, deny disguised release in import task OK");
  await publish(first);
  await content(first, epoch, {}, 403);
  await approve(first);
  assert.equal((await rpc("open", first, "traveler", 200, "bob")).epoch, epoch);
  const progress = { key: "progress", value: "read", request: uuid() };
  await notebook(rpc, { ...first, epoch }).set(progress, 200, "bob");
  const visible = await content(first, epoch);
  assert.equal(visible.records.length, 3);
  assert(!JSON.stringify(visible).includes("privateRecordMarker"));
  const fileBytes = [];
  let offset = 0;
  do {
    const part = await content(first, epoch, { type: "part", asset: "appendix", offset });
    const block = Buffer.from(part.content, "base64");
    assert(block.length <= 16384);
    assert.equal(hash(block), part.sha256);
    assert.equal(part.fileSha256, hash(body));
    fileBytes.push(block);
    offset = part.next;
  } while (offset !== null);
  assert.deepEqual(Buffer.concat(fileBytes), body);
  await content(first, epoch, { type: "part", asset: "../path" }, 400);
  console.log(
    "Studio: protocol 5 signed declaration, runtime consent, bounded public-only records and exact 16 KiB streaming OK",
  );
  const up = { from: 1, to: 2, steps: [{ op: "booleanState", field: "read", target: "state" }] };
  const second = await edition("2.0.0", up);
  await publish({ ...second, base: first.digest }, 409);
  const migrate = (rules, user = "carol", code = 200) =>
    call("begin", { batch: uuid(), kind: "migrate", rules }, code, user);
  const rules = { ...up, package: second.digest };
  await grant(["migrate"]);
  await migrate(rules, "alice", 403);
  await grant(["publish"]);
  await migrate(rules, "alice", 403);
  const mismatch = await migrate({
    ...rules,
    steps: [{ op: "rename", field: "read", target: "state" }],
  });
  await call("preview", { task: mismatch.id }, 400);
  const move = await migrate(rules);
  const plan2 = await review(move.id);
  assert.equal(plan2.package, second.digest);
  assert.equal(plan2.changed, 3);
  assert.deepEqual(plan2.steps, up.steps);
  // Raise a controlled error after publication starts. No package, data,
  // epoch, history or guard change must survive the rolled-back transaction.
  await db.query(
    "CREATE FUNCTION interrupt() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'isolated failure';END;$$; CREATE TRIGGER hold BEFORE INSERT ON journal FOR EACH ROW EXECUTE FUNCTION interrupt()",
  );
  const points = async () => (await one("SELECT count(*) FROM recovery_guard")).count;
  const oldPoints = await points();
  await commit(move.id, plan2, 503);
  await db.query("DROP TRIGGER hold ON journal; DROP FUNCTION interrupt()");
  assert.equal(await points(), oldPoints);
  assert.equal((await read()).currentDigest, first.digest);
  assert.equal((await read()).schema, 1);
  const next = await commit(move.id, plan2);
  assert.equal(next.schema, 2);
  assert.equal((await read()).currentDigest, second.digest);
  await content(first, next.epoch, {}, 409);
  await notebook(rpc, { ...first, epoch: next.epoch }).set(
    { key: "obsolete-write", value: true, request: uuid() },
    409,
    "bob",
  );
  await approve(second);
  assert.equal((await rpc("open", second, "traveler", 200, "bob")).epoch, next.epoch);
  const current = notebook(rpc, { ...second, epoch: next.epoch });
  assert.equal((await current.read(progress.key, 200, "bob")).value, progress.value);
  assert.equal((await current.read("obsolete-write", 200, "bob")).value, null);
  await content(second, changed.epoch, {}, 409);
  const latest = await content(second, next.epoch);
  assert.equal(latest.records[0].data.state, "read");
  assert.equal(latest.records[1].data.state, "unread");
  const fix = await migrate({
    from: 2,
    to: 2,
    steps: [{ op: "default", field: "rating", value: 1 }],
  });
  const fixed = await commit(fix.id, await review(fix.id));
  assert.equal((await content(second, fixed.epoch)).records[0].data.rating, 1);
  const priorPoint = { dream, point: fixed.guard, scope: "dream" };
  const priorReview = await studio("inspect", priorPoint, 200, "carol");
  assert(priorReview.plan && priorReview.changes > 0);
  const undo = { from: 2, to: 1, steps: [{ op: "stateBoolean", field: "state", target: "read" }] };
  const reverse = await edition("2.0.1", undo);
  const back = await migrate({ ...undo, package: reverse.digest });
  const rev = await commit(back.id, await review(back.id));
  await approve(reverse);
  const restored = (await content(reverse, rev.epoch)).records[0].data;
  assert.equal(restored.read, true);
  assert.equal(restored.rating, 1);
  console.log(
    "Studio: signed joint activation, denied undeclared rules, rollback after injected abort, safe retry, forced old-client update, stale epoch, forward repair and reverse migration OK",
  );
  const incompatible = { dream, point: fixed.guard, scope: "dream" };
  const beforeBlocks = await points();
  const blocked = await studio("inspect", incompatible, 200, "carol");
  assert.equal(blocked.schemaBlockCount, 1);
  assert.deepEqual(blocked.schemaBlocks, [{ dream, version: reverse.version, requiredSchema: 2 }]);
  assert(!blocked.plan);
  const forced = await studio(
    "restore",
    { ...incompatible, confirm: priorReview.plan, confirmScope: "dream" },
    409,
    "carol",
  );
  assert.equal(forced.error, "DATA_MIGRATION_REQUIRED");
  const all = { point: fixed.guard, scope: "hotel" };
  const full = await rpc("inspect", all, "admin");
  assert.deepEqual(full.schemaBlocks, blocked.schemaBlocks);
  assert(!full.plan);
  await rpc("restore", { ...all, confirmScope: "hotel", confirm: "forged" }, "admin", 409);
  await db.query("UPDATE traveler SET name='new name' WHERE id=$1", [carol]);
  const person = await rpc(
    "inspect",
    { scope: "traveler", traveler: carol, point: fixed.guard },
    "admin",
  );
  assert.equal(person.schemaBlockCount, undefined);
  assert(person.plan);
  assert.equal(await points(), beforeBlocks);
  assert.equal((await read()).schema, 1);
  assert.equal((await read()).currentDigest, reverse.digest);
  console.log(
    "Studio: conflicting schema requires version with schema 2 for app and hotel; owner traveler unaffected, zero side effects",
  );
  assert.equal(person.profiles, 1);
  await rpc(
    "restore",
    {
      scope: "traveler",
      traveler: carol,
      point: fixed.guard,
      confirmScope: "traveler",
      confirm: person.plan,
    },
    "admin",
  );
  assert.equal((await one("SELECT name FROM traveler WHERE id=$1", [carol])).name, "C");
  assert.equal((await read()).currentDigest, reverse.digest);
  assert.equal((await read()).schema, 1);
  const revoke = { dream, base: reverse.digest, digest: second.digest, policy: "revoke" };
  await rpc("restrictEdition", revoke, "admin");
  await content(second, rev.epoch, {}, 410);
  const targetPoint = { dream, point: changed.guard, scope: "dream" };
  const plan3 = await studio("inspect", targetPoint, 200, "carol");
  const recovered = await studio(
    "restore",
    { ...targetPoint, confirm: plan3.plan, confirmScope: "dream" },
    200,
    "carol",
  );
  const live = await read();
  assert.equal(live.currentDigest, reverse.digest);
  const freshEpoch = +(await one("SELECT epoch FROM hotel_instance")).epoch;
  assert(freshEpoch > rev.epoch);
  await content(reverse, rev.epoch, {}, 409);
  await content(second, freshEpoch, {}, 410);
  await content(first, freshEpoch, {}, 409);
  await approve(reverse);
  const reloaded = await content(reverse, freshEpoch);
  assert.equal(reloaded.schema, 1);
  assert.equal(reloaded.records.length, 3);
  console.log(
    "Studio: compatible point from earlier package restored, active digest retained, stale epoch and revoked edition denied",
  );
  assert.equal(live.schema, 1);
  assert.equal(live.records, 3);
  assert.equal((await read({ dream: other })).records, 2);
  assert.equal(
    (await one("SELECT count(*) FROM journal WHERE traveler_id=$1 AND k LIKE '@member/%'", [bob]))
      .count,
    "1",
  );
  console.log(
    "Studio: app guard recovery by non-admin creator kept other app and member progress intact",
  );
  const fullGuard = { scope: "hotel", point: recovered.guard };
  const allowed = await rpc("inspect", fullGuard, "admin");
  assert(allowed.plan && !allowed.schemaBlockCount);
  await rpc("restore", { ...fullGuard, confirm: allowed.plan, confirmScope: "hotel" }, "admin");
  assert.equal((await read()).currentDigest, reverse.digest);
  const fullEpoch = +(await one("SELECT epoch FROM hotel_instance")).epoch;
  assert(fullEpoch > freshEpoch);
  await content(second, fullEpoch, {}, 410);
  await content(reverse, freshEpoch, {}, 409);
  await approve(reverse);
  assert.equal((await content(reverse, fullEpoch)).records[0].data.rating, 1);
  console.log(
    "Studio: owner profile restored independently, compatible hotel rollback restored content but kept current code and revocations",
  );

  // The first import had no journal rows in this dream. Its own locked guard
  // remains discoverable even if a later full rollback discarded staging tasks.
  const prior = { scope: "dream", dream: other, point: imported.guard };
  const list = (actor, status = 200) => studio("points", { dream: other }, status, actor);
  await list("alice", 403);
  await studio("setRecoveryDelegate", { dream: other, maintainer: alice, hours: 1 }, 200, "carol");
  for (const user of ["carol", "alice"]) {
    const visible = await list(user);
    const guarded = visible.find((p) => p.id === imported.guard);
    assert.equal(guarded.records, 0);
    assert.equal(guarded.guardKind, "import");
    for (const meta of ["actor", "source", "locked", "automatic", "guard"]) {
      assert(!Object.hasOwn(guarded, meta));
    }
    for (const point of [unrelatedPoint, receipt.guard]) {
      assert(!visible.some((p) => p.id === point));
      await studio("inspect", { ...prior, point }, 403, user);
    }
    await studio("inspect", { scope: "hotel", point: imported.guard }, 403, user);
    await studio(
      "inspect",
      { scope: "traveler", traveler: alice, point: imported.guard },
      403,
      user,
    );
  }
  const preview = await studio("inspect", prior, 200, "alice");
  assert(preview.plan && preview.changes > 0);
  const approval = { ...prior, confirmScope: "dream", confirm: preview.plan };
  const empty = await studio("restore", approval, 200, "alice");
  assert.equal(empty.count, preview.changes);
  assert(empty.guard);
  const after = await read({ dream: other });
  assert.equal(after.records, 0);
  assert.equal(after.files, 0);
  assert.equal((await read()).currentDigest, reverse.digest);
  assert.equal((await read()).records, 3);
  await studio("restore", approval, 409, "alice");
  const redo = { ...prior, point: empty.guard };
  const redoPlan = await studio("inspect", redo, 200, "carol");
  await studio("restore", { ...redo, confirmScope: "dream", confirm: redoPlan.plan }, 200, "carol");
  assert.equal((await read({ dream: other })).records, 2);
  assert.equal((await read({ dream: other })).files, 2);
  console.log(
    "Studio: creator and delegate restored an empty import guard, isolated and reversible",
  );
}
