// Dedicated, disposable cluster only. Use the same application and real
// rollback/attachment transactions as check-recovery. Never fill a real disk.
import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID as uuid } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { folderSession, verifyRecoveryPoint } from "../checks/check-files.mjs";

const digest = (body) => createHash("sha256").update(body).digest("hex");

export async function pressure({ db, rpc, admin, data, start, stop, backend, root }) {
  const one = async (sql, args = []) => (await db.query(sql, args)).rows[0];
  const until = async (sql) => {
    for (let i = 0; i < 200; i++) {
      if ((await one(sql)).ok) return;
      await delay(60);
    }
    throw Error(`Timed out: ${sql}`);
  };
  const { dream } = data;
  const owner = (await rpc("me")).id;
  let request = folderSession(rpc, data);
  const report = () => admin("fileStorage", { traveler: owner, dream });
  const picture = (await report()).objects.find((x) => x.kind === "image/png");
  const read = (variant) => request("fileRead", { id: picture.id, variant });
  const thumbnail = await read("thumbnail");
  const purge = () => admin("purgePreview");
  const before = await purge();
  const check = async () => {
    for (let i = 0; i < 3; i++) {
      await request("fileList");
      assert.deepEqual(await read("thumbnail"), thumbnail);
    }
  };
  await check();
  const cold = await report();
  assert.equal(cold.previewCache.entries, 0);
  assert.equal(cold.previewCache.generated, before.generated);
  const warm = async () => {
    const results = await Promise.all(Array.from({ length: 5 }, () => read("preview")));
    assert(results.every((p) => p.sha256 === results[0].sha256));
  };
  if (!backend) {
    const initial = cold.thresholds;
    let revision = initial.revision;
    const configure = async (warning, reserve, minimum) => {
      const next = await admin("setStorageThresholds", {
        ...initial,
        revision,
        warning,
        reserve,
        minimum,
      });
      revision = next.revision;
    };
    await configure(99, 0, Number.MAX_SAFE_INTEGER);
    assert.deepEqual(await read("preview"), thumbnail);
    assert.equal((await report()).previewCache.generated, before.generated);
    await rpc("grant", { dream, cap: "fileUpload" });
    await request(
      "fileBegin",
      {
        name: "test.bin",
        bytes: 1,
        checksum: digest("1"),
        kind: "application/octet-stream",
        request: uuid(),
      },
      507,
    );
    await configure(99, 0, 0);
    const mark = await report();
    if (mark.free <= mark.warning) {
      await read("preview");
      const limited = (await report()).previewCache;
      assert.equal(limited.entries, 0);
      assert.equal(limited.generated, before.generated + 1);
      console.log("Preview: warning allows one render without re-caching");
    }
    await configure(initial.warning, initial.reserve, initial.minimum);
  } else {
    assert.equal(cold.free, null);
    assert.equal(cold.total, null);
    assert(cold.logical > 0);
    await rpc("grant", { dream, cap: "fileUpload" });
  }
  const high = await report();
  assert(backend || high.free > high.warning);
  await warm();
  const cached = await report();
  assert.equal(cached.previewCache.generated, high.previewCache.generated + 1);
  assert.equal(cached.previewCache.hits, high.previewCache.hits + 4);
  assert.equal(cached.previewCache.entries, 1);
  const removed = await purge();
  assert.equal(removed.released, cached.previewCache.bytes);
  await check();
  const dropped = await report();
  assert.equal(dropped.previewCache.entries, 0);
  assert.equal(dropped.previewCache.generated, cached.previewCache.generated);
  assert.equal(dropped.thumbnails, cold.thumbnails);
  console.log(
    "Preview: 5 parallel requests, 1 generation, 4 hits, zero regenerations on list or thumbnail",
    removed.released,
  );

  const measure = async () => {
    const view = await report();
    const seal = await admin("checkpointStatus");
    return {
      logical: view.logical,
      unique: view.physical,
      thumbnail: view.thumbnails,
      metadata: seal.metaBytes,
      versions: seal.versionBytes,
      replica: seal.replicaBytes,
      db: view.metrics.bytes,
      staged: view.metrics.staged,
    };
  };
  const baseline = await measure();
  const point = async () => (await admin("checkpoint")).point;
  const unmodified = await point();
  await point();
  const idle = await measure();
  for (const name of ["logical", "unique", "thumbnail", "versions", "replica"])
    assert.equal(idle[name], baseline[name]);
  assert.equal((await verifyRecoveryPoint(rpc, unmodified)).valid, true);
  console.log("Idle samples", baseline, idle);
  const keys = ["qa-write-repeat", "qa-untouched"];
  const save = async (key, seq, revision) => {
    const operation = {
      kind: "commit",
      request: uuid(),
      actions: [{ kind: "kvSet", key, value: { seq }, revision }],
    };
    const result = await rpc("records", { ...data, resource: "notebook", operation });
    return result.changes[0].revision;
  };
  let revision = await save(keys[0], 0);
  await save(keys[1], 0);
  const unchanged = async () =>
    one(
      "SELECT count(*) n,max(j.digest) h FROM journal j JOIN managed_item m ON m.ledger=j.k " +
        "WHERE m.alias=$1 AND m.dream=$2 AND m.owner=$3",
      [keys[1], dream, owner],
    );
  const guard = await unchanged();
  assert.equal(guard.n, "1");
  const repeated = await measure();
  for (let seq = 1; seq <= 16; seq++) {
    revision = await save(keys[0], seq, revision);
  }
  const updated = await measure();
  assert.deepEqual(await unchanged(), guard);
  assert(updated.versions - repeated.versions < 1024);
  assert.equal(updated.unique, idle.unique);
  console.log(
    "16 updates changed only one record; version bytes",
    updated.versions - repeated.versions,
  );

  const upload = async (parts, abort = false) => {
    const requestId = uuid();
    const { id } = await request("fileBegin", {
      name: "fixture.bin",
      kind: "application/octet-stream",
      request: requestId,
      bytes: parts.reduce((n, p) => n + p.length, 0),
      checksum: digest(parts.map(digest).join("\n")),
    });
    for (const [part, bytes] of parts.entries())
      await request("filePart", {
        id,
        request: requestId,
        part,
        sha256: digest(bytes),
        data: bytes.toString("base64"),
      });
    await request(abort ? "fileAbort" : "fileCommit", { id, request: requestId });
    return id;
  };
  const remove = (id) => request("fileDelete", { id, request: uuid() });
  const chunkSize = 524288;
  const large = Array.from({ length: 8 }, () => randomBytes(chunkSize));
  const bytes = large.length * chunkSize;
  const first = await upload(large);
  const shared = await upload(large);
  const same = await measure();
  assert.equal(same.unique - updated.unique, bytes);
  assert.equal(same.logical - updated.logical, 2 * bytes);
  const locked = await point();
  await remove(first);
  const again = await measure();
  assert.equal(again.unique, same.unique);
  assert.equal(again.logical, same.logical - bytes);
  const replacement = await upload([randomBytes(chunkSize), ...large.slice(1)]);
  const changed = await measure();
  assert.equal(changed.unique, same.unique + chunkSize);
  assert.equal(changed.logical, same.logical);
  await remove(replacement);
  const churn = [];
  for (let n = 0; n < 4; n++) churn.push(await upload([randomBytes(4096)]));
  for (const id of churn) await remove(id);
  await upload([randomBytes(16384)], true);
  const cleanup = await admin("reviewCleanup");
  assert.equal(cleanup.estimated, chunkSize + 4 * 4096 + 16384);
  const held = await admin("fileStorage", { traveler: owner, dream, state: "protected" });
  assert.equal(held.reclaimable, 0);
  assert(held.objects.some((item) => item.id === first && item.point === locked && item.held));
  assert(
    cleanup.protected.some(
      (item) => item.file === first && item.point === locked && item.locked && item.bytes === bytes,
    ),
  );
  console.log(
    "Locked 4 MiB file attributed to correct traveler, dream and point with zero reclaimable bytes",
  );
  console.log(
    "Shared original stored once",
    bytes,
    "replacement delta",
    changed.unique - same.unique,
    "planned cleanup",
    cleanup.estimated,
  );
  const queue = await one("select count(*) n from chunk_retirement");
  assert.equal(queue.n, "0");
  // Stop the disposable hotel after the delete has reached the volume,
  // before the same worker can commit completion. On disconnect the queue
  // entry must survive. This trigger exists only in this private test DB.
  await db.query(`CREATE FUNCTION hold_retirement_for_test() RETURNS trigger LANGUAGE plpgsql AS $$
   BEGIN PERFORM pg_advisory_xact_lock(741291); RAISE EXCEPTION 'interrupted worker'; END $$;
   CREATE TRIGGER retirement_interrupted BEFORE DELETE ON chunk_retirement
   FOR EACH ROW EXECUTE FUNCTION hold_retirement_for_test()`);
  await db.query("SELECT pg_advisory_lock(741291)");
  const worker = admin("cleanStorage", { confirm: cleanup.plan }).then(
    () => true,
    () => false,
  );
  try {
    await until(
      "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND objid=741291 AND NOT granted) ok",
    );
    await stop();
    assert(!(await worker));
  } finally {
    await db.query("SELECT pg_advisory_unlock(741291)");
    await db.query(
      "DROP TRIGGER retirement_interrupted ON chunk_retirement; DROP FUNCTION hold_retirement_for_test()",
    );
  }
  const queued = await one("SELECT count(*) n,sum(bytes) bytes FROM chunk_retirement");
  assert.equal(queued.n, "6");
  assert.equal(+queued.bytes, cleanup.estimated);
  await start();
  await until("SELECT NOT EXISTS(SELECT FROM chunk_retirement) ok");
  const row = await one(
    "SELECT count(*) n,sum((detail->>'bytes')::integer) bytes FROM event_log WHERE action='removedChunk' AND detail->>'batch'=(SELECT detail->>'batch' FROM event_log WHERE action='cleanStorage' ORDER BY n DESC LIMIT 1)",
  );
  assert.equal(row.n, queued.n);
  assert.equal(row.bytes, queued.bytes);
  const ending = await measure();
  assert.equal(ending.unique, again.unique);
  assert.equal(ending.logical, again.logical);
  assert.equal(ending.staged, 0);
  for (const [part, content] of large.entries()) {
    const saved = await request("fileRead", { id: shared, part });
    assert.equal(digest(Buffer.from(saved.data, "base64")), digest(content));
  }
  assert.deepEqual(await read("thumbnail"), thumbnail);
  for (const id of [locked, unmodified])
    assert.equal((await verifyRecoveryPoint(rpc, id)).valid, true);
  console.log(
    "Interrupted after volume delete; restarted, retired references",
    row.n,
    "bytes",
    row.bytes,
    "active and protected material verified",
  );

  // Only the disposable recovery database and its synthetic volume are used.
  // A SHARE lock lets the read-only upload preflight reserve and write the
  // bytes, but prevents the transaction from publishing a chunk reference.
  const blockedOnParts = (mode) =>
    until(`SELECT EXISTS (SELECT FROM pg_locks WHERE locktype='relation'
      AND relation='attachment_chunk'::regclass AND NOT granted
      AND mode='${mode}' AND pg_backend_pid()=ANY(pg_blocking_pids(pid))) ok`);
  const beginSingle = async (content, name, kind) => {
    const requestId = uuid();
    const sha256 = digest(content);
    const { id } = await request("fileBegin", {
      request: requestId,
      name,
      kind,
      bytes: content.length,
      checksum: digest(sha256),
    });
    return { id, request: requestId, part: 0, sha256, data: content.toString("base64") };
  };
  const slots = async () =>
    (
      await one(
        "SELECT count(*)::int AS n FROM attachment WHERE traveler_id=$1 AND committed IS NULL " +
          "AND NOT cancelled AND expires>now() AND epoch=(SELECT epoch FROM hotel_instance)",
        [owner],
      )
    ).n;
  const slotCount = await slots();
  const reserved = (await report()).reclamation.reserved;
  const payload = randomBytes(16_385);
  const discarded = await upload([payload]);
  await remove(discarded);
  const firstPlan = await admin("reviewCleanup");
  assert.equal(firstPlan.estimated, payload.length);
  const item = (plan) =>
    plan.candidates.find((x) => x.references.some((r) => r.file === discarded));
  assert.equal(item(firstPlan).estimated, payload.length);
  const partial = await beginSingle(payload, "disconnected.bin", "application/octet-stream");
  assert.equal(await slots(), slotCount + 1);
  assert.equal((await report()).reclamation.reserved, reserved + payload.length);
  const checkHidden = async () => {
    assert(!(await request("fileList")).some((file) => file.id === partial.id));
    await request("fileRead", { id: partial.id, part: 0 }, 404);
    const prior = await request("fileRead", { id: shared, part: 0 });
    assert.equal(digest(Buffer.from(prior.data, "base64")), digest(large[0]));
  };
  await checkHidden();
  await db.query("BEGIN");
  try {
    await db.query("LOCK TABLE attachment_chunk IN SHARE MODE");
    const result = request("filePart", partial).then(
      () => "unexpected-success",
      (err) => err,
    );
    await blockedOnParts("RowExclusiveLock");
    await stop();
    const interruption = await result;
    assert(interruption instanceof TypeError && interruption.cause, "expected a lost connection");
  } finally {
    await db.query("ROLLBACK");
  }
  const stage = await one(
    "SELECT object_key,bytes,hash FROM chunk_staging WHERE file_id=$1 AND part=0",
    [partial.id],
  );
  assert.match(stage.object_key, /^[0-9a-f]{64}$/);
  assert.equal(stage.bytes, payload.length);
  assert.equal(stage.hash, digest(payload));
  // Both the local volume and object-fixture keep bytes under the fixture root.
  const path = join(root, stage.object_key.slice(0, 2), stage.object_key);
  assert.deepEqual(readFileSync(path), payload);
  assert.equal(
    await one("SELECT 1 FROM attachment_chunk WHERE file_id=$1", [partial.id]),
    undefined,
  );
  assert.equal(await one("SELECT 1 FROM visible_attachment WHERE id=$1", [partial.id]), undefined);
  // The interrupted upload and discarded file reference the same physical
  // bytes. Their overlap is visible in both views and invalidates the plan.
  await start();
  const slice = await admin("fileStorage", { traveler: owner, dream, state: "unreferenced" });
  assert.equal(slice.stagingOverlap, payload.length);
  assert.equal(slice.reclaimable, 0);
  const invalidated = await admin("cleanStorage", { confirm: firstPlan.plan }, 409);
  assert.equal(invalidated.error, "CLEANUP_REVIEW_REQUIRED");
  const overlap = await admin("reviewCleanup");
  assert.equal(item(overlap).id, item(firstPlan).id);
  assert.equal(item(overlap).staged, 1);
  assert.equal(item(overlap).estimated, 0);
  assert.equal(overlap.staged, 1);
  assert.equal(overlap.estimated, 0);
  const released = await admin("cleanStorage", { confirm: overlap.plan });
  assert.equal(released.estimated, 0);
  assert.equal(released.worker.removedBytes, 0);
  assert.deepEqual(readFileSync(path), payload);
  assert.equal(
    (await one("SELECT count(*) n FROM chunk_staging WHERE file_id=$1", [partial.id])).n,
    "1",
  );
  await checkHidden();
  await stop();
  // Simulate elapsed retention time only for this uncommitted upload. No
  // production timeout changes or manual removal of the staged object.
  for (const statement of [
    "UPDATE attachment SET expires=now()-interval '1 minute' WHERE id=$1 AND committed IS NULL",
    "UPDATE chunk_staging SET expires=now()-interval '1 minute' WHERE file_id=$1 AND part=0",
  ])
    assert.equal((await db.query(statement, [partial.id])).rowCount, 1);
  await start();
  await checkHidden();
  await until(
    "SELECT NOT EXISTS(SELECT FROM chunk_staging) AND NOT EXISTS(SELECT FROM chunk_retirement) ok",
  );
  assert(!existsSync(path));
  const reclaimed = (await report()).reclamation;
  assert.equal(reclaimed.reserved, reserved);
  assert.equal(reclaimed.pending, 0);
  assert.equal(await slots(), slotCount);
  assert(reclaimed.recent.some((e) => e.action === "removedChunk" && e.bytes === payload.length));
  await checkHidden();
  console.log("PASS unpublished upload disconnected after staging, restart and expiry", {
    bytesRemoved: payload.length,
    slotsBeforeAndAfter: slotCount,
    reservedBeforeAndAfter: reserved,
  });

  // A second, white, one-pixel PNG contrasts with the original black fixture.
  const white = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR4nGP4/x8AAwAB//wl3FEAAAAASUVORK5CYII=",
    "base64",
  );
  const image = await beginSingle(white, "white.png", "image/png");
  await request("filePart", image);
  await request("fileCommit", { id: image.id, request: image.request });
  const secondPreview = () => request("fileRead", { id: image.id, variant: "preview" });
  const empty = await purge();
  const [blackView, whiteView] = await Promise.all([read("preview"), secondPreview()]);
  assert.equal(blackView.checksum, thumbnail.checksum);
  assert.equal(whiteView.checksum, digest(digest(white)));
  assert.notEqual(blackView.sha256, whiteView.sha256);
  for (const view of [blackView, whiteView])
    assert.equal(digest(Buffer.from(view.data, "base64")), view.sha256);
  assert.equal((await report()).previewCache.generated, empty.generated + 2);
  // UUIDs may share a cache slot, so measure a hit directly after that image.
  assert.deepEqual(await secondPreview(), whiteView);
  const hot = (await report()).previewCache;
  assert.deepEqual(await secondPreview(), whiteView);
  const reread = (await report()).previewCache;
  assert.equal(reread.hits, hot.hits + 1);
  assert.equal(reread.generated, hot.generated);

  // Cancel after the server has begun the cold read, before rendering. A
  // follow-up for that image and a different image must remain usable.
  await purge();
  await db.query("BEGIN");
  const cancel = new AbortController();
  try {
    await db.query("LOCK TABLE attachment_chunk IN ACCESS EXCLUSIVE MODE");
    const stopped = request(
      "fileRead",
      { id: image.id, variant: "preview" },
      200,
      "alice",
      undefined,
      cancel.signal,
    ).then(
      () => "unexpected-success",
      (err) => err.name,
    );
    await blockedOnParts("AccessShareLock");
    cancel.abort();
    assert.equal(await stopped, "AbortError");
  } finally {
    cancel.abort();
    await db.query("ROLLBACK");
  }
  assert.deepEqual(await read("preview"), blackView);
  assert.deepEqual(await secondPreview(), whiteView);
  const authorized = (await report()).previewCache;
  await rpc("revoke", { dream, cap: "open" });
  const denied = await request("fileRead", { id: image.id, variant: "preview" }, 403);
  assert.equal(typeof denied, "string");
  const afterRevocation = (await report()).previewCache;
  assert.equal(afterRevocation.generated, authorized.generated);
  assert.equal(afterRevocation.hits, authorized.hits);
  await rpc("allowProgram", {
    dream,
    digest: data.digest,
    allow: ["localCompute", "read", "write"],
  });
  await rpc("open", data);
  request = folderSession(rpc, data);
  assert.deepEqual(await secondPreview(), whiteView);
  console.log("PASS two cold images, warm hit, cancelled read, withdrawal and renewed access");
}
