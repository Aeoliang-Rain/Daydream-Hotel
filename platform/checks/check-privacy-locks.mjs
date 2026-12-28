import { strict as assert } from "node:assert";
import { setTimeout as delay } from "node:timers/promises";

// A polling RPC locks its traveler before its prompt. Hold that first row
// until the real HTTPS decision reaches the same lock. If the decision took
// the prompt first (including via an audit FK), NOWAIT fails immediately.
export async function checkPrivacyLocks({ db, poll, read, run, decide }) {
  const request = read(run);
  const prompt = await poll(request);
  assert.equal(prompt.state, "pending");
  const locked = await db.query("SELECT actor FROM cloud_run WHERE id=$1", [run]);
  assert.equal(locked.rowCount, 1);
  let decision;
  await db.query("BEGIN");
  try {
    const actor = await db.query("SELECT 1 FROM traveler WHERE id=$1 FOR UPDATE", [
      locked.rows[0].actor,
    ]);
    assert.equal(actor.rowCount, 1);
    decision = decide(prompt, "once");
    // Also observe the rejection while the lock is held so a failed network
    // request cannot become an unhandled rejection before the cleanup.
    let error;
    decision.catch((e) => {
      error = e;
    });
    let waiting = false;
    for (let i = 0; i < 150; i++) {
      if (error) throw error;
      const blocked = await db.query(
        "SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pg_backend_pid()=ANY(pg_blocking_pids(pid))",
      );
      if (blocked.rowCount) {
        waiting = true;
        break;
      }
      await delay(20);
    }
    assert(waiting, "approval did not wait for traveler");
    const held = await db.query("SELECT 1 FROM cloud_prompt WHERE id=$1 FOR UPDATE NOWAIT", [
      prompt.id,
    ]);
    assert.equal(held.rowCount, 1);
  } finally {
    await db.query("ROLLBACK");
    await decision;
  }
  assert.equal((await poll({ ...request, prompt: prompt.id })).state, "approved");

  // Exercise both orderings without artificial locks. A poll may lawfully
  // observe pending state, but neither transaction may lose a decision.
  for (let i = 0; i < 6; i++) {
    const data = read(run);
    const challenge = await poll(data);
    assert.equal(challenge.state, "pending");
    const next = { ...data, prompt: challenge.id };
    const [result] = await Promise.all([poll(next), decide(challenge, "once")]);
    const final = result.state === "pending" ? await poll(next) : result;
    assert.equal(final.state, "approved");
    assert.equal(final.value.value, "sample-secret");
    await poll(next, 410);
  }
  console.log("Cloud privacy: traveler-before-prompt locking, poll versus decision, no replay OK");
}
