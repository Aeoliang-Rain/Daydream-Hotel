// Dedicated, disposable cluster only. Use the same application and real
// rollback/attachment transactions as check-recovery. Never fill a real disk.
import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID as uuid } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";

const digest = (body) => createHash("sha256").update(body).digest("hex");

export async function pressure({ db, rpc, admin, data, start, stop, backend }) {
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
  const request = async (cmd, params = {}, status = 200) =>
    (await rpc(cmd, { ...data, ...params }, "traveler", status)).result;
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
  assert.equal((await admin("verifyPoint", { point: unmodified })).valid, true);
  console.log("Idle samples", baseline, idle);
  let revision = 0;
  const keys = ["qa-write-repeat", "qa-untouched"];
  for (const key of keys) {
    const saved = await request("write", { key, value: { seq: 0 }, request: uuid(), revision: 0 });
    if (key === keys[0]) revision = saved.revision;
  }
  const unchanged = async () =>
    one("SELECT count(*) n,max(digest) h FROM journal WHERE k=$1", [keys[1]]);
  const guard = await unchanged();
  const repeated = await measure();
  for (let seq = 1; seq <= 16; seq++) {
    revision = (await request("write", { key: keys[0], value: { seq }, request: uuid(), revision }))
      .revision;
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
    assert.equal((await admin("verifyPoint", { point: id })).valid, true);
  console.log(
    "Interrupted after volume delete; restarted, retired references",
    row.n,
    "bytes",
    row.bytes,
    "active and protected material verified",
  );
}
