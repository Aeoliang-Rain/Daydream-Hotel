// Move a point captured by the hotel to a test clock slot, keeping both
// production roots and boundaries intact. Only disposable suites use this.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

export async function retimePoint(db, id, slot, locked = false) {
  assert.equal(process.env.TRANSFER_TEST_DISPOSABLE, "isolated");
  assert(Number.isSafeInteger(slot));
  const date = new Date(slot * 3_600_000);
  const captured = `${date.toISOString().slice(0, -1).replace("T", " ")}000`;
  await db.query("BEGIN");
  try {
    await db.query("SELECT pg_advisory_xact_lock(208001)");
    const current = await db.query(
      "SELECT s.document FROM checkpoint c JOIN checkpoint_seal s ON s.point=c.id " +
        "JOIN checkpoint_mirror m ON m.point=c.id AND m.document=s.document AND m.checksum=s.checksum " +
        "WHERE c.id=$1 AND NOT EXISTS (SELECT FROM recovery_guard g WHERE g.point=c.id) FOR UPDATE",
      [id],
    );
    assert.equal(current.rowCount, 1);
    const { document } = current.rows[0];
    assert.equal(document.id, id);
    assert(Number.isSafeInteger(document.boundary) && document.boundary >= 0);
    assert(Number.isSafeInteger(document.profiles.through) && document.profiles.through >= 0);
    assert.match(document.profiles.root, /^[a-f0-9]{64}$/);
    assert.match(document.root, /^[a-f0-9]{64}$/);
    // Canonical field order is defined by Seal and ProfileSeal in seals.rs.
    const seal = {
      id,
      boundary: document.boundary,
      slot,
      captured,
      locked,
      root: document.root,
      profiles: { through: document.profiles.through, root: document.profiles.root },
    };
    const checksum = createHash("sha256").update(JSON.stringify(seal)).digest("hex");
    await db.query("UPDATE checkpoint SET captured=$2,slot=$3,locked=$4 WHERE id=$1", [
      id,
      date,
      slot,
      locked,
    ]);
    for (const table of ["checkpoint_seal", "checkpoint_mirror"]) {
      const updated = await db.query(
        `UPDATE ${table} SET document=$2, checksum=$3 WHERE point=$1`,
        [id, seal, checksum],
      );
      assert.equal(updated.rowCount, 1);
    }
    await db.query("COMMIT");
    return id;
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  }
}
