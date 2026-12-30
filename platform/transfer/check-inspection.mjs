// Run only from check-recovery with its dedicated, disposable database.
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";

export async function verifyInspection({
  db,
  rpc,
  admin,
  studio,
  checkpoint,
  confirm,
  alice,
  delegation,
  data,
}) {
  const one = async (sql, args = []) => (await db.query(sql, args)).rows[0];
  const until = async (sql, args = []) => {
    const start = performance.now();
    while (performance.now() - start < 3500) {
      const row = await one(sql, args);
      if (row) return row;
      await delay(15);
    }
    throw Error("Expected recovery lock transition did not complete");
  };
  const blocked = () =>
    until(
      "SELECT pid FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))",
    );
  const timed = async (sql, args, run) => {
    await db.query("BEGIN");
    try {
      await db.query(sql, args);
      await run();
    } finally {
      await db.query("ROLLBACK");
    }
  };
  const holdReview = (run) =>
    timed("SELECT 1 FROM restore_review WHERE actor=$1 FOR UPDATE", [alice], run);
  const metrics = {};
  // Several pages of live data, distinct from the large rollback in the caller.
  const bytes = Buffer.from(JSON.stringify("inspection"));
  const hash = createHash("sha256").update(bytes).digest("hex");
  await db.query("INSERT INTO record_blob VALUES ($1,$2,$2) ON CONFLICT DO NOTHING", [hash, bytes]);
  await db.query(
    "WITH ids AS (SELECT gen_random_uuid() id,n FROM generate_series(1,129)n), " +
      "items AS (INSERT INTO managed_item(id,dream,resource,collection,owner,ledger,alias) " +
      "SELECT id,$2,'notebook','',$1,'@record/'||id,'window-'||n FROM ids RETURNING ledger) " +
      "INSERT INTO journal(traveler_id,dream_id,k,digest,request_id) SELECT $1,$2,ledger,$3,gen_random_uuid() FROM items",
    [alice, data.dream, hash],
  );
  const target = { scope: "dream", dream: data.dream, point: await checkpoint() };
  const write = (key) => ({
    ...data,
    resource: "notebook",
    operation: {
      kind: "commit",
      request: randomUUID(),
      actions: [{ kind: "kvSet", key, value: "saved" }],
    },
  });
  for (const user of ["alice", "bob"]) await rpc("open", data, "traveler", 200, user);

  // A held write-side shared boundary must permit an entire inspection.
  const started = performance.now();
  await timed("SELECT pg_advisory_xact_lock_shared(208001)", [], async () => {
    assert.equal((await admin("inspect", target)).changes, 0);
  });
  metrics.previewMs = Math.round(performance.now() - started);
  const before = await one("SELECT xmin::text stamp FROM restore_review WHERE actor=$1", [alice]);
  const ac = new AbortController();
  let worker;
  await holdReview(async () => {
    // Pause at the review upsert. A normal write by the same account must
    // finish before this request is released, even while its client cancels.
    const pending = rpc("inspect", target, "admin", 200, "alice", undefined, undefined, ac.signal);
    const cancelled = assert.rejects(pending, { name: "AbortError" });
    worker = (await blocked()).pid;
    const start = performance.now();
    await rpc("records", write("inspection-foreground"));
    metrics.foregroundMs = Math.round(performance.now() - start);
    ac.abort();
    await cancelled;
    await delay(100);
  });
  const released = performance.now();
  await until(
    "SELECT 1 WHERE NOT EXISTS(SELECT FROM pg_locks WHERE pid=$1 AND locktype='virtualxid' AND granted)",
    [worker],
  );
  metrics.releaseMs = Math.round(performance.now() - released);
  assert.deepEqual(
    await one("SELECT xmin::text stamp FROM restore_review WHERE actor=$1", [alice]),
    before,
  );

  // Change the delegation during admission. A queued request must see the
  // current decision when the recovery boundary becomes available.
  await studio("setRecoveryDelegate", delegation);
  let queued;
  await timed("SELECT pg_advisory_xact_lock(208001)", [], async () => {
    queued = studio("inspect", target, 403, "carol");
    await blocked();
    await studio("setRecoveryDelegate", { ...delegation, hours: 0 });
  });
  await queued;

  // A confirmed operation retains its exclusive lock until transaction end.
  const plan = await admin("inspect", target);
  assert.equal(plan.changes, 1);
  const next = write("inspection-queued");
  let restoring;
  let writing;
  let sentAt;
  await holdReview(async () => {
    restoring = admin("restore", confirm(target, plan));
    const pid = (await blocked()).pid;
    assert.ok(
      await one(
        "SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND objid=208001 AND granted AND mode='ExclusiveLock'",
        [pid],
      ),
    );
    sentAt = performance.now();
    writing = rpc("records", next, "traveler", 409, "bob");
    await until(
      "SELECT 1 FROM pg_locks WHERE locktype='advisory' AND objid=208001 AND NOT granted AND mode='ShareLock' AND $1=ANY(pg_blocking_pids(pid))",
      [pid],
    );
  });
  assert.equal((await restoring).count, 1);
  assert.equal((await writing).error, "DATA_GENERATION_CHANGED");
  metrics.queuedMs = Math.round(performance.now() - sentAt);
  assert.equal(
    await one("SELECT 1 FROM managed_receipt WHERE request=$1", [next.operation.request]),
    undefined,
  );
  assert.equal(
    await one("SELECT 1 FROM managed_item WHERE dream=$1 AND alias=$2", [
      data.dream,
      next.operation.actions[0].key,
    ]),
    undefined,
  );
  console.log(
    "PASS inspection batches, concurrent write, cancellation, revocation, recovery lock",
    metrics,
  );
}
