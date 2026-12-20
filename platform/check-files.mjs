import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID as uuid } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const hash = (data) => createHash("sha256").update(data).digest("hex");
const jpegSource = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
  "base64",
);
export async function exerciseFiles({ rpc, data, root, instance, db, backend }) {
  const { dream, version, sdk, digest, epoch } = data;
  const running = { dream, version, sdk, digest, epoch };
  const session = uuid();
  const file = async (cmd, params = {}, status = 200, actor = "alice", login = session) => {
    const out = await rpc(
      cmd,
      { ...running, ...params },
      "traveler",
      status,
      actor,
      undefined,
      login,
    );
    return out.error ?? out.result;
  };
  let request = uuid();
  const chunks = [randomBytes(524288), Buffer.from("last bytes")];
  const sample = {
    name: "sample.bin",
    bytes: chunks[0].length + chunks[1].length,
    kind: "application/octet-stream",
    checksum: hash(chunks.map(hash).join("\n")),
    request,
  };
  await file("fileBegin", sample, 403);
  const consent = (item, login = session, status = 200) =>
    rpc("consentUpload", { dream, ...item }, "traveler", status, "alice", undefined, login);
  const nextLogin = uuid();
  await consent(sample);
  await consent(sample);
  await consent(sample, nextLogin, 409);
  await file("fileBegin", { ...sample, pushSession: session }, 403, "alice", nextLogin);
  await file("fileBegin", { ...sample, checksum: "b".repeat(64) }, 409);
  const nextFile = { ...sample, request: uuid() };
  await consent(nextFile);
  const subtask = await file("fileBegin", nextFile);
  await file("fileAbort", { id: subtask.id, request: nextFile.request });
  await file("fileBegin", nextFile, 409);
  let { id } = await file("fileBegin", sample);
  await file("fileBegin", { ...sample, request: uuid() }, 403);
  await file("fileBegin", { ...sample, name: "different" }, 409);
  const part = (i) => ({
    id,
    request,
    part: i,
    sha256: hash(chunks[i]),
    data: chunks[i].toString("base64"),
  });
  await file("filePart", { ...part(1), sha256: "a".repeat(64) }, 400);
  await file("filePart", part(1));
  await file("filePart", part(1), 403, "alice", nextLogin);
  console.log(
    "S2.5 file selection bound to login, request and checksum; aborted task and changed session rejected",
  );
  assert.deepEqual((await file("fileBegin", sample)).received, [1]);
  await file("filePart", part(1));
  await file("fileCommit", { id, request }, 409);
  assert.equal((await file("fileList")).length, 0);
  await rpc("revoke", { dream, cap: "fileUpload" });
  await file("filePart", part(0), 403);
  await rpc("grant", { dream, cap: "fileUpload" });
  assert.equal(await file("filePart", part(0), 409), "UPLOAD_EXPIRED");
  assert.equal(await file("fileCommit", { id, request }, 409), "UPLOAD_EXPIRED");
  request = uuid();
  sample.request = request;
  const replacement = await file("fileBegin", sample);
  assert.notEqual(replacement.id, id);
  id = replacement.id;
  await file("filePart", part(1));
  if (backend === "local") {
    const marker = join(root, "daydream.volume");
    writeFileSync(marker, uuid());
    try {
      await file("filePart", part(0), 503);
    } finally {
      writeFileSync(marker, instance);
    }
  }
  await file("filePart", part(0));
  await file("fileCommit", { id, request });
  assert.equal((await file("fileCommit", { id, request })).committed, true);
  await file("fileRead", { id, part: 0 }, 404, "bob");
  await file("read", { key: `@file/${id}` }, 400);
  const duplicate = async (v, pieces) => {
    const { id } = await file("fileBegin", v);
    for (const [part, bytes] of pieces.entries())
      await file("filePart", {
        id,
        request: v.request,
        part,
        data: bytes.toString("base64"),
        sha256: hash(bytes),
      });
    await file("fileCommit", { id, request: v.request });
    return id;
  };
  await duplicate({ ...sample, request: uuid() }, chunks);
  const pic = await duplicate(
    {
      request: uuid(),
      name: "icon.png",
      kind: "image/png",
      bytes: jpegSource.length,
      checksum: hash(hash(jpegSource)),
    },
    [jpegSource],
  );
  await rpc("revoke", { dream, cap: "fileUpload" });
  assert.equal((await file("fileList")).length, 3);
  for (const n of [0, 1]) {
    const part = await file("fileRead", { id, part: n });
    assert.equal(hash(Buffer.from(part.data, "base64")), hash(chunks[n]));
  }
  const small = await file("fileRead", { id: pic, variant: "thumbnail" });
  assert.equal(small.kind, "image/jpeg");
  assert.equal((await file("fileRead", { id: pic, variant: "preview" })).kind, "image/jpeg");
  await rpc("fileStorage", {}, "traveler", 403);
  const who = (await rpc("me")).id;
  const report = await rpc("fileStorage", { dream, traveler: who }, "admin");
  assert.equal(report.backend, backend);
  assert.equal(report.files, 3);
  assert.equal(report.physical, sample.bytes + jpegSource.length);
  assert.equal(report.logical, sample.bytes * 2 + jpegSource.length);
  assert.ok(report.thumbnails > 0 && report.tables.length > 0);
  const summary = await rpc("fileStorage", { dream, traveler: who, includeTables: false }, "admin");
  assert.equal(summary.tables, null);
  assert.equal(summary.logical, report.logical);
  await rpc("storageTables", {}, "traveler", 403);
  await rpc("storageTables", {}, "studio", 403);
  const tables = await rpc("storageTables", {}, "admin");
  assert.deepEqual(tables.map((t) => t.name).sort(), report.tables.map((t) => t.name).sort());
  assert(tables.every((t) => t.table >= 0 && t.indexes >= 0));
  assert(
    tables.every(
      (t, i) => !i || tables[i - 1].table + tables[i - 1].indexes >= t.table + t.indexes,
    ),
  );
  assert.equal((await rpc("fileStorage", { dream: uuid() }, "admin")).files, 0);
  const { point } = await rpc("checkpoint", {}, "admin");
  const del = { id: pic, request: uuid() };
  await file("fileDelete", del, 403);
  await rpc("grant", { dream, cap: "fileDelete" });
  await file("fileDelete", del);
  await file("fileDelete", del);
  await file("fileRead", { id: pic, variant: "thumbnail" }, 404);
  // A rollback must still work after cleanup of a cancelled duplicate and
  // an expired partial upload. Reviving a lease invalidates an earlier plan.
  await rpc("reviewCleanup", {}, "traveler", 403);
  await rpc("cleanStorage", {}, "studio", 403);
  await rpc("grant", { dream, cap: "fileUpload" });
  const stage = async (payload, mode) => {
    const request = uuid();
    const args = { ...sample, bytes: payload.length, checksum: hash(hash(payload)), request };
    const { id } = await file("fileBegin", args);
    await file("filePart", {
      id,
      request,
      part: 0,
      sha256: hash(payload),
      data: payload.toString("base64"),
    });
    if (mode === "abort") await file("fileAbort", { request, id });
    if (mode === "commit") await file("fileCommit", { request, id });
    return { id, request, args };
  };
  const cancelled = await stage(chunks[1], "abort");
  const other = randomBytes(127);
  const orphan = await stage(other, "commit");
  await file("fileDelete", { id: orphan.id, request: uuid() });
  const abandoned = await stage(randomBytes(101), "leave");
  const inspect = () => rpc("reviewCleanup", {}, "admin");
  const first = await inspect();
  assert(first.protected.some((x) => x.file === pic && x.point === point && x.locked));
  assert.equal(first.estimated, 127);
  assert.equal(first.shared, 1);
  assert.equal(first.expired, 2); // cancelled by revocation, then by explicit abort
  await db.query("UPDATE attachment SET expires=now()-interval '1 minute' WHERE id=$1", [
    abandoned.id,
  ]);
  await rpc("cleanStorage", { confirm: first.plan }, "admin", 409);
  const second = await inspect();
  assert.equal(second.estimated, 228);
  assert.equal(second.expired, 3);
  const prior = (
    await db.query("SELECT object_key FROM attachment_chunk WHERE file_id=$1", [orphan.id])
  ).rows[0].object_key;
  const cleaned = await rpc("cleanStorage", { confirm: second.plan }, "admin");
  assert.equal(cleaned.references, 4);
  assert.equal(cleaned.worker.failed, 0);
  assert.equal(cleaned.worker.removedBytes, 228);
  await rpc("cleanStorage", { confirm: second.plan }, "admin", 409);
  await file("fileBegin", cancelled.args, 409);
  assert.equal((await inspect()).estimated, 0);
  const next = await stage(other, "commit");
  const key = (
    await db.query("SELECT object_key FROM attachment_chunk WHERE file_id=$1", [next.id])
  ).rows[0].object_key;
  assert.notEqual(key, prior);
  assert.equal((await file("fileRead", { id: next.id, part: 0 })).data, other.toString("base64"));
  await file("fileDelete", { id: next.id, request: uuid() });
  const another = await inspect();
  await rpc("cleanStorage", { confirm: another.plan }, "admin");
  assert.equal((await file("fileRead", { id, part: 1 })).data, chunks[1].toString("base64"));
  const stats = (await rpc("fileStorage", {}, "admin")).reclamation;
  assert.equal(stats.pending, 0);
  assert(stats.recent.some((e) => e.action === "removedChunk"));
  await rpc("revoke", { dream, cap: "fileUpload" });
  console.log(
    "Cleanup OK",
    backend,
    "stale plan, expiry, cancellation, reupload, shared & checkpoint refs",
  );
  const health = await rpc("checkpointStatus", {}, "admin");
  assert(health.directoryHealthy && health.replicaBytes > 0 && health.locked >= 1);
  assert(Array.isArray(health.gaps));
  let auto;
  for (let i = 0; i < 40 && !auto; i++) {
    auto = (await rpc("points", {}, "admin")).find((p) => p.automatic);
    if (!auto) await new Promise((r) => setTimeout(r, 250));
  }
  assert(auto);
  await rpc("setPointLock", { point: auto.id, locked: true }, "studio", 403);
  await rpc("setPointLock", { point, locked: false }, "admin", 409);
  await rpc("setPointLock", { point: auto.id, locked: true }, "admin");
  await rpc("setPointLock", { point: auto.id, locked: true }, "admin", 409);
  assert((await rpc("points", {}, "admin")).some((p) => p.id === auto.id && p.locked));
  await rpc("setPointLock", { point: auto.id, locked: false }, "admin");
  assert((await rpc("checkpointStatus", {}, "admin")).directoryHealthy);
  console.log("Checkpoint inventory and automatic hold OK");
  const verify = async (p = point) => {
    let r = await rpc("verifyPoint", { point: p }, "admin");
    for (let i = 0; i < 60 && r.pending && r.jobId; i++) {
      await new Promise((res) => setTimeout(res, 250));
      r = await rpc("verifyPointStatus", { jobId: r.jobId }, "admin");
    }
    return r;
  };
  await rpc("verifyPoint", { point }, "studio", 403);
  assert((await verify()).valid);
  const backup = (await db.query("SELECT * FROM checkpoint_seal WHERE point=$1", [point])).rows[0];
  await db.query("UPDATE checkpoint_seal SET checksum='bad' WHERE point=$1", [point]);
  await rpc("reviewCleanup", {}, "admin", 409);
  assert.equal((await verify()).repairs, 1);
  await db.query("DELETE FROM checkpoint WHERE id=$1", [point]);
  assert(
    (await rpc("points", {}, "admin")).some(
      (p) => p.id === point && p.problem === "MISSING_DIRECTORY",
    ),
  );
  assert.equal((await verify()).repairs, 1);
  assert.equal(
    (await db.query("SELECT boundary FROM checkpoint WHERE id=$1", [point])).rows[0].boundary,
    String(backup.document.boundary),
  );
  const alternate = (await rpc("checkpoint", {}, "admin")).point;
  await db.query("UPDATE checkpoint_seal SET checksum='broken' WHERE point=$1", [point]);
  await db.query("UPDATE checkpoint_mirror SET checksum='broken' WHERE point=$1", [point]);
  assert.equal((await verify()).problem, "POINT_CORRUPT");
  await rpc("inspect", { scope: "hotel", point }, "admin", 503);
  assert.equal((await verify(alternate)).valid, true);
  await db.query("UPDATE checkpoint_mirror SET checksum=$2 WHERE point=$1", [
    point,
    backup.checksum,
  ]);
  assert((await verify()).valid);
  const fileBlob = (
    await db.query("SELECT digest FROM journal WHERE k=$1 AND digest IS NOT NULL LIMIT 1", [
      `@file/${id}`,
    ])
  ).rows[0].digest;
  await db.query("UPDATE record_blob SET replica='bad'::bytea WHERE digest=$1", [fileBlob]);
  assert.equal((await verify()).repairs, 1);
  const stripe = (await db.query("SELECT stripe FROM repair_link WHERE file_id=$1 LIMIT 1", [id]))
    .rows[0].stripe;
  await db.query("UPDATE repair_stripe SET payload='bad'::bytea WHERE stripe=$1", [stripe]);
  assert.equal((await verify()).repairs, 1);
  if (backend === "local") {
    const paths = async () =>
      (
        await db.query("SELECT object_key FROM attachment_chunk WHERE file_id=$1 ORDER BY part", [
          id,
        ])
      ).rows.map((r) => join(root, r.object_key.slice(0, 2), r.object_key));
    const oldPaths = await paths();
    writeFileSync(oldPaths[0], "bad");
    assert.equal((await verify()).repairs, 1);
    const restored = await paths();
    assert.notEqual(oldPaths[0], restored[0]);
    assert((await verify(alternate)).valid);
    assert.equal(
      hash(Buffer.from((await file("fileRead", { id, part: 0 })).data, "base64")),
      hash(chunks[0]),
    );
    assert.equal(
      (
        await db.query("SELECT count(*) FROM attachment_chunk WHERE object_key=$1", [
          restored[0].split(/[\\/]/).at(-1),
        ])
      ).rows[0].count,
      "2",
    );
    writeFileSync(restored[0], "corrupt-0");
    writeFileSync(restored[1], "corrupt-1");
    assert.equal((await verify()).valid, false);
    assert.equal((await verify(alternate)).valid, false);
    await rpc("inspect", { scope: "hotel", point }, "admin", 503);
    await rpc("reviewCleanup", {}, "admin", 409);
    // Independent material in the fixture supplies the lost second object.
    writeFileSync(restored[1], chunks[1]);
    assert.equal((await verify()).repairs, 1);
    assert((await verify(alternate)).valid);
  }
  console.log(
    "Recovery integrity OK",
    backend,
    "directory loss, damaged seals, record replica, parity",
    backend === "local" ? "shared chunk and excess damage" : "",
  );
  const scope = { scope: "hotel", confirmScope: "hotel", point };
  const { plan, changes } = await rpc("inspect", scope, "admin");
  assert.equal(changes, 1);
  await rpc("restore", { ...scope, confirm: plan }, "admin");
  await file("fileList", {}, 409);
  running.epoch += 1;
  assert.deepEqual(await file("fileRead", { id: pic, variant: "thumbnail" }), small);
  data.epoch = running.epoch;
  assert.equal((await db.query("SELECT count(*) FROM attachment_chunk")).rows[0].count, "6");
  console.log(
    "Files OK",
    backend,
    "resume, checksum, dedup, consent, isolation, thumbnails, recovery",
  );
}
