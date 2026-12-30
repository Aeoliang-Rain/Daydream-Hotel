// Only called by check-recovery.mjs on its disposable PostgreSQL database.
// Change the resolved metadata to test a race between preview and execution.
// Positive restores always run under the actual signed contract.
import assert from "node:assert/strict";
import { randomUUID as uuid } from "node:crypto";

async function withTables(db, dream, edit, test) {
  const { rows } = await db.query(
    "SELECT tables FROM managed_contract WHERE dream=$1 AND resource='notebook'",
    [dream],
  );
  const original = rows[0].tables;
  const changed = structuredClone(original);
  edit(changed);
  assert.notDeepEqual(changed, original);
  const set = async (from, to) => {
    const result = await db.query(
      "UPDATE managed_contract SET tables=$3 WHERE dream=$1 AND resource='notebook' AND tables=$2",
      [dream, from, to],
    );
    assert.equal(result.rowCount, 1);
  };
  await set(original, changed);
  try {
    await test();
  } finally {
    await set(changed, original);
  }
}

const choices = (plan, keep) =>
  plan.conflicts.map(({ id, object }) => ({
    id,
    choice: object === keep ? "keep" : "restore",
    reason: "核对当前表权限与记录归属",
  }));

export async function missingTable({ db, admin, confirm }, scope, plan, table) {
  const input = confirm(scope, plan, { decisions: choices(plan) });
  await withTables(db, scope.dream, (tables) => delete tables[table], async () => {
    // Check the still-pending confirmation first. No new preview may replace it.
    const refused = await admin("restore", input, 409);
    assert.equal(refused.error, "RESTORE_DEPENDENCY_MISSING");
    const absent = await admin("inspect", scope, 409);
    assert.equal(absent.error, "RESTORE_DEPENDENCY_MISSING");
    assert.equal(absent.plan, undefined);
  });
}

export async function checkTableRecovery({
  db, data, alice, bob, rpc, admin, studio, allow, currentEpoch,
  inspect, confirm, checkpoint, request, commit, put,
}) {
  const { dream } = data;
  const list = async (table, user = "alice", status = 200) =>
    (await request(data, { kind: "list", selection: { table } }, user, status)).rows;
  const point = async () => ({ scope: "dream", dream, point: await checkpoint() });
  const delegated = (scope) => studio("inspect", scope, 200, "carol");

  data.epoch = await currentEpoch();
  const initial = (await commit(data, {
    kind: "create", table: "personal", values: { title: "owner-before" },
  })).changes[0];
  const personal = await point();
  await commit(data, {
    kind: "update", table: "personal", ...initial, values: { title: "owner-after" },
  });
  assert.deepEqual(await list("personal", "bob"), []);
  const privateView = await delegated(personal);
  assert.equal(privateView.changes, 1);
  assert.equal(privateView.requiresAdmin, false);
  assert.equal(privateView.conflictCount, 0);
  assert.equal((await studio("restore", confirm(personal, privateView), 200, "carol")).count, 1);
  data.epoch = await currentEpoch();
  assert.equal((await list("personal"))[0].values.title, "owner-before");
  assert.deepEqual(await list("personal", "bob"), []);

  // These two contracts do not admit client writes. Seed only test records,
  // then go through the hotel's real inspection and restore endpoints.
  const seed = async (name, owner) => {
    const id = uuid();
    const ledger = "@record/" + id;
    await db.query(
      "INSERT INTO managed_item(id,dream,owner,resource,collection,ledger) VALUES($1,$2,$3,'notebook',$4,$5)",
      [id, dream, owner, name, ledger],
    );
    const write = (title) => put(ledger, { title }, owner);
    await write(name + "-before");
    return { id, ledger, write };
  };
  const bulletin = await seed("bulletin", bob);
  const staff = await seed("staff", alice);
  const staffTitle = async () => {
    const { rows } = await db.query(
      "SELECT b.payload FROM journal j JOIN record_blob b USING(digest) " +
      "WHERE j.traveler_id=$1 AND j.dream_id=$2 AND j.k=$3 ORDER BY j.change_id DESC LIMIT 1",
      [alice, dream, staff.ledger],
    );
    return JSON.parse(rows[0].payload.toString("utf8")).title;
  };
  const restricted = await point();
  await bulletin.write("bulletin-after");
  await staff.write("staff-after");
  assert.equal((await list("bulletin"))[0].values.title, "bulletin-after");
  await list("staff", "alice", 403);
  await list("staff", "bob", 403);
  const limited = await delegated(restricted);
  assert.equal(limited.requiresAdmin, true);
  assert.equal(limited.conflictCount, 2);
  assert.equal(limited.plan, undefined);
  assert.deepEqual(limited.conflicts, []);

  const review = async (visibleTo) => {
    const p = await inspect(restricted);
    assert.equal(p.changes, 2);
    assert.equal(p.conflicts.length, 2);
    assert(!JSON.stringify(p).includes("staff-before"));
    const info = (item) => p.conflicts.find((c) => c.object === item.id);
    assert.deepEqual(info(bulletin).owners, [bob]);
    assert.deepEqual(info(bulletin).related, visibleTo);
    assert.deepEqual(info(staff).owners, [alice]);
    assert.deepEqual(info(staff).related, []);
    return p;
  };
  const restore = (p, status, decisions = choices(p)) =>
    admin("restore", confirm(restricted, p, { decisions }), status);
  const original = await review([alice]);
  await rpc("revoke", { dream, cap: "open" }, "traveler", 200, "bob");
  assert.deepEqual(await list("bulletin"), []);
  assert.equal((await restore(original, 409)).error, "REVIEW_REQUIRED");
  const removed = await review([]);
  await allow(data, "bob");
  assert.equal((await restore(removed, 409)).error, "REVIEW_REQUIRED");
  const fresh = await review([alice]);
  // The reader set is identical for these two contracts. The permission
  // itself is part of the review and must still invalidate confirmation.
  await withTables(db, dream, (tables) => {
    tables.bulletin.permission = "members";
  }, async () => {
    assert.equal((await restore(fresh, 409)).error, "REVIEW_REQUIRED");
  });
  await missingTable({ db, admin, confirm }, restricted, await review([alice]), "staff");
  assert.equal(await staffTitle(), "staff-after");
  const partial = await review([alice]);
  assert.equal(
    (await restore(partial, 409, choices(partial).slice(0, 1))).error,
    "CONFLICT_REVIEW_REQUIRED",
  );
  const decisions = await review([alice]);
  assert.equal((await restore(decisions, 200, choices(decisions, staff.id))).count, 1);
  data.epoch = await currentEpoch();
  assert.equal((await list("bulletin"))[0].values.title, "bulletin-before");
  assert.equal(await staffTitle(), "staff-after");
  const remaining = await inspect(restricted);
  assert.equal(remaining.conflicts.length, 1);
  assert.equal(remaining.conflicts[0].object, staff.id);
  assert.equal((await restore(remaining, 200)).count, 1);
  assert.equal(await staffTitle(), "staff-before");
  data.epoch = await currentEpoch();
  await list("staff", "alice", 403);
  await list("staff", "bob", 403);
  assert.equal((await inspect(restricted)).changes, 0);
  console.log("Own, read-only and management-only restores, current rights and missing table OK");
}
