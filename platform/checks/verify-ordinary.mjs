import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { startCloudSession } from "../sdk/dist/privacy.js";

// The normal SDK runs in the same suite. Exercise the authenticated envelope
// emitted by a restarted native profile, with neither an interactive grant nor
// a tool. The hotel must enforce every boundary itself.
export async function verifyOrdinaryRestore({ db, session }, ctx, participant, resource) {
  const owner = "satchelrestore";
  const actor = await participant(owner);
  const client = session("internal", false);
  const extras = {
    pushSession: randomUUID(),
    ordinaryRestore: true,
    privacySession: null,
    visit: null,
    interactive: false,
    visitExpires: Math.floor(Date.now() / 1000) + 900,
  };
  async function send(command, data, subject = owner, args = extras) {
    const { rows } = await db.query(
      "SELECT e.sequence::text AS id FROM legal_event e JOIN traveler a ON a.id=e.account WHERE a.subject=$1 AND e.issue=(SELECT digest FROM legal_issue WHERE scope='hotel' ORDER BY revision DESC LIMIT 1) AND e.purpose='' AND e.action='accepted' ORDER BY e.sequence DESC LIMIT 1",
      [subject],
    );
    return client.send(command, data, null, subject, {
      ...args,
      legalSequence: Number(rows[0]?.id),
    });
  }
  const start = { ...ctx, source: "main", resource: "notes" };
  const begin = (data, opts = extras) =>
    send("startPrivacyRun", { ...start, ...data }, owner, opts);
  const noLogin = /PRIVACY_LOGIN_REQUIRED/;
  try {
    await assert.rejects(
      begin({ ordinaryRestore: true }, { ...extras, ordinaryRestore: false }),
      noLogin,
    );
    await assert.rejects(begin({}, { ...extras, privacySession: client.auth }), noLogin);
    await assert.rejects(begin({}, { ...extras, visitExpires: 1 }), noLogin);
    await assert.rejects(begin({ pairedReader: {} }), noLogin);
    for (const id of ["privateNotes", "privatePhotos", "localDraw", "draft"])
      await assert.rejects(begin({ resource: id, classification: "ordinary" }), noLogin);
    const restored = await startCloudSession(
      (command, data) => send(command, { resource: "notes", ...data }),
      ctx,
      "main",
      () => assert.fail("ordinary run cannot open a prompt"),
    );
    const op = {
      ...ctx,
      run: restored.run,
      resource: "notes",
      request: randomUUID(),
      operation: { command: "vaultGet", item: randomUUID(), device: actor.peer.device },
    };
    const denied = /PRIVACY_CONTEXT_CHANGED|PRIVACY_LOGIN_REQUIRED/;
    await assert.rejects(send("privacyRead", { ...op, resource: "privateNotes" }), noLogin);
    await assert.rejects(send("privacyRead", { ...op, resource: "media" }), denied);
    await assert.rejects(send("privacyRead", { ...op, pairedReader: {} }), noLogin);
    await assert.rejects(
      send("privacyRead", { ...op, operation: { ...op.operation, resource: "privateNotes" } }),
      noLogin,
    );
    await assert.rejects(send("privacyRead", op, "satchelreader"), denied);
    await assert.rejects(
      send("privacyRead", op, owner, { ...extras, pushSession: randomUUID() }),
      denied,
    );
    const api = actor.bridge.cloud(restored);
    const item = randomUUID();
    const notes = resource("notes");
    const value = { restored: randomUUID() };
    await api.put(notes, item, value);
    assert.deepEqual((await api.get(notes, item)).value, value);
    // An old signed package is no longer authoritative when a publisher
    // changes the current resource to private. Emulate that committed state
    // in the disposable fixture and restore it before the next case.
    const change = await db.query(
      "UPDATE cloud_object SET declaration=$2,revision=1 WHERE dream=$1 AND resource='notes' AND revision=0 AND declaration='null'::jsonb",
      [ctx.dream, resource("privateNotes").privacy],
    );
    assert.equal(change.rowCount, 1);
    try {
      await assert.rejects(api.get(notes, item), /PRIVACY_CONTEXT_CHANGED/);
      await assert.rejects(begin({}), /PRIVACY_CONTEXT_CHANGED/);
    } finally {
      await db.query(
        "UPDATE cloud_object SET declaration='null'::jsonb,revision=0 WHERE dream=$1 AND resource='notes'",
        [ctx.dream],
      );
    }
    await actor.call("revoke", { dream: ctx.dream, cap: "open" });
    await assert.rejects(api.get(notes, item), /DENIED|GRANT|PERMISSION/);
    const pending = await db.query("SELECT 1 FROM cloud_prompt WHERE run=$1", [restored.run]);
    assert.equal(pending.rowCount, 0);
    console.log(
      "Restored native ordinary encrypted round trip, resource, private, tool, session, account, reclassification and grant boundaries OK",
    );
  } finally {
    actor.bridge.dispose();
    actor.peer.vault.free();
  }
}
