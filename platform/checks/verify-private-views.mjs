// V29 cloud. Drives the actual trusted approval endpoint and checks the
// pending wire format independently of UI and SDK rendering.
import assert from "node:assert/strict";
import { randomUUID as uuid } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
export async function verifyDerived({
  db,
  ctx,
  external,
  open,
  poll,
  read,
  decide,
  prefs,
  hash,
  rpc,
}) {
  const { run } = await open(external);
  const text = `private-note-${uuid()}`;
  const name = `private-photo-${uuid()}.png`;
  const journal = (operation) => read(run, "journal", operation);
  const photo = (operation) => read(run, "photos", operation);
  const noLeak = (data) => {
    const body = JSON.stringify(data);
    for (const secret of [text, name, "sample-secret"]) assert(!body.includes(secret));
  };
  const pending = async (data) => {
    const result = await poll(data);
    noLeak(result);
    assert.deepEqual(
      Object.keys(result).sort(),
      ["id", "expires", "state", "url", "mode", "transport"].sort(),
    );
    assert.equal(result.state, "pending");
    return result;
  };
  const approve = async (data, choice = "once") => {
    const reminder = await pending(data);
    const html = await decide(reminder, choice);
    noLeak(html);
    const approved = await poll({ ...data, prompt: reminder.id });
    assert.equal(approved.state, "approved");
    return approved.value;
  };
  const seed = () =>
    poll(
      journal({
        kind: "commit",
        request: uuid(),
        actions: [{ kind: "create", table: "entries", values: { text } }],
      }),
    );
  await seed();
  const selection = { table: "entries" };
  const search = journal({ kind: "list", selection: { ...selection, filter: { text } } });
  await poll({ ...search, allow: true }, 400);
  await poll({ ...search, choice: "remember" }, 400);
  assert.equal((await rpc("records", search, "traveler", 403)).error, "PRIVACY_REQUIRED");
  const notice = await pending(search);
  await poll({ ...search, prompt: notice.id, operation: { kind: "count", selection } }, 409);
  await decide(notice, "once");
  const found = await poll({ ...search, prompt: notice.id });
  assert.equal(found.value.rows[0].values.text, text);
  await poll(search, 410);
  const observe = () => journal({ kind: "subscribe", selection });
  const stream = await approve(observe());
  assert.equal(stream.rows.length, 1);
  await seed();
  const advance = () => journal({ kind: "poll", selection, cursor: stream.cursor });
  const delta = advance();
  const alert = await pending(delta);
  const exists = async (cursor) =>
    (await db.query("SELECT known FROM managed_subscription WHERE cursor_id=$1", [cursor])).rows;
  const old = await exists(stream.cursor);
  assert.equal(old.length, 1);
  noLeak(old);
  await delay(stream.intervalMs + 20);
  await decide(alert, "remember");
  const next = (await poll({ ...delta, prompt: alert.id })).value;
  assert.equal(next.rows.length, 1);
  assert.equal(next.rows[0].values.text, text);
  assert.equal((await exists(stream.cursor)).length, 0);
  const journalId = (await prefs.list()).find((p) => p.resource === "journal").object;
  assert.equal((await exists(next.cursor)).length, 1);
  // Populate the real thumbnail store and warm the on-demand preview cache.
  const bytes = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    "base64",
  );
  const request = uuid();
  const upload = await poll(
    photo({
      command: "fileBegin",
      request,
      bytes: bytes.length,
      kind: "image/png",
      name,
      checksum: hash(hash(bytes)),
    }),
  );
  const id = upload.value.id;
  await poll(
    photo({
      command: "filePart",
      id,
      request,
      part: 0,
      data: bytes.toString("base64"),
      sha256: hash(bytes),
    }),
  );
  await poll(photo({ command: "fileCommit", id, request }));
  const preview = (variant) => photo({ command: "fileRead", id, variant });
  const thumb = await approve(preview("thumbnail"));
  assert.equal(thumb.kind, "image/jpeg");
  const warmed = await approve(preview("preview"), "remember");
  assert.equal(warmed.kind, "image/jpeg");
  assert.equal((await poll(preview("preview"))).value.sha256, warmed.sha256);
  const photosId = (await prefs.list()).find((p) => p.resource === "photos").object;
  await external.send("forgetPrivacy", { object: photosId });
  assert.equal((await exists(next.cursor)).length, 1);
  const cached = preview("preview");
  const gate = await pending(cached);
  await poll({ ...cached, prompt: gate.id, operation: preview("thumbnail").operation }, 409);
  await decide(gate, "cancel");
  assert.equal((await poll(cached, 403)).error, "PRIVACY_CANCELLED");
  await pending(preview("thumbnail"));
  await pending(photo({ command: "fileList" }));
  assert.equal((await approve(preview("preview"))).sha256, warmed.sha256);
  assert.equal((await poll(journal({ kind: "count", selection }))).value.count, 2);
  await external.send("forgetPrivacy", { object: journalId });
  assert.equal((await exists(next.cursor)).length, 0);
  const stale = journal({ kind: "poll", selection, cursor: next.cursor });
  const retry = await pending(stale);
  await decide(retry, "once");
  assert.equal((await poll(stale, 409)).error, "SUBSCRIPTION_RESET");
  const resumed = await approve(observe());
  assert.equal(resumed.rows.length, 2);
  await external.send("endPrivacyRun", { ...ctx, run });
  assert.equal((await exists(resumed.cursor)).length, 0);
  await poll(preview("preview"), 409);
  await poll(advance(), 409);
  const events = (
    await db.query(
      "SELECT detail FROM event_log WHERE action='privacyChoice' AND detail->>'dream'=$1",
      [ctx.dream],
    )
  ).rows;
  assert(events.length >= 6);
  noLeak(events);
  for (const { detail } of events)
    assert.deepEqual(Object.keys(detail).sort(), ["choice", "dream", "id", "mode"]);
  console.log(
    "V29 cloud: search, subscription delta, thumbnail and warmed preview gated. No pending payload, forged decision or stale stream. Redacted audit, isolated forget, close and retry OK.",
  );
}
