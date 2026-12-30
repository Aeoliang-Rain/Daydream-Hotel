import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID as uuid } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { notebookRoutes } from "./business.mjs";
import { currentProgram } from "./program-fixture.mjs";

const hash = (data) => createHash("sha256").update(data).digest("hex");
const jpegSource = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
  "base64",
);
// The same signed application exercises managed records and an ordinary
// cloud folder. The private hotel endpoint still checks the release, login,
// resource, current epoch, grant and individual upload approval on every call.
export function recoveryProgram(options = {}) {
  const base = {
    location: "cloud",
    classification: "ordinary",
    encrypted: false,
    access: "owner",
  };
  return currentProgram({
    routes: [
      ...notebookRoutes(),
      {
        intent: "archive.open",
        operation: "records.request",
        input: {
          resource: "archive",
          operation: { command: "fileRead", id: { $: "id" }, part: { $: "part" } },
        },
        display: "all",
      },
    ],
    ...options,
    resources: [
      {
        ...base,
        id: "notebook",
        label: "笔记",
        kind: "database",
        schema: {
          version: 1,
          kv: true,
          tables: {
            docs: {
              permission: "members",
              columns: { title: { type: "text", required: true } },
            },
          },
        },
      },
      { ...base, id: "archive", label: "附件", kind: "folder" },
    ],
  });
}

export function folderSession(rpc, context, session = uuid()) {
  const runs = new Map();
  return async (
    command,
    params = {},
    status = 200,
    actor = "alice",
    login = session,
    signal = undefined,
  ) => {
    const { dream, version, sdk, digest, epoch, manifestVersion, protocolVersion, hostSdkVersion } =
      context;
    const resource = "archive";
    const ctx = {
      dream,
      version,
      sdk,
      digest,
      epoch,
      manifestVersion,
      protocolVersion,
      hostSdkVersion,
      issuingModule: "bridge",
      resource,
    };
    const send = (cmd, data, expected) =>
      rpc(cmd, data, "traveler", expected, actor, undefined, login, signal, {
        ordinaryRestore: true,
        interactive: false,
        visitExpires: Math.floor(Date.now() / 1000) + 900,
      });
    const key = JSON.stringify([dream, digest, epoch, login, actor]);
    if (!runs.has(key)) {
      runs.set(key, send("startPrivacyRun", { ...ctx, source: "main" }, 200));
    }
    const { run, resourceBound } = await runs.get(key);
    assert.equal(resourceBound, true);
    assert.ok(run);
    const out = await send(
      "privacyRead",
      {
        ...ctx,
        run,
        request: uuid(),
        operation: { command, ...params },
      },
      status,
    );
    if (status === 200) assert.equal(out.state, "approved");
    return out.error ?? out.value;
  };
}

export async function exerciseFiles({ rpc, data, root, instance, db, backend }) {
  const { dream } = data;
  const running = { ...data };
  const session = uuid();
  const file = folderSession(rpc, running, session);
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
    rpc(
      "consentUpload",
      { dream, folder: "archive", ...item },
      "traveler",
      status,
      "alice",
      undefined,
      login,
    );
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
  const billed = async () =>
    Number(
      (
        await db.query(
          "SELECT coalesce(sum(bytes),0) AS bytes FROM billed_size WHERE dream_id=$1 AND traveler_id=(SELECT id FROM traveler WHERE subject='alice')",
          [dream],
        )
      ).rows[0].bytes,
    );
  const baselineBytes = await billed();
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
  // Two independent uploads share physical chunks but each owns one logical file.
  const secondUpload = { ...sample, request: uuid() };
  const twin = { id: (await file("fileBegin", secondUpload)).id, request: secondUpload.request };
  assert.notEqual(twin.id, id);
  await file("filePart", { ...part(1), ...twin });
  const different = Buffer.alloc(chunks[1].length);
  assert.equal(
    await file(
      "filePart",
      {
        ...part(1),
        ...twin,
        sha256: hash(different),
        data: different.toString("base64"),
      },
      409,
    ),
    "IDEMPOTENCY_CONFLICT",
  );
  const uploads = [{ id, request }, twin];
  const saved = await Promise.all(uploads.map((item) => file("filePart", { ...part(0), ...item })));
  assert.deepEqual(
    saved.map((result) => result.received),
    [0, 0],
  );
  const commits = await Promise.all(uploads.map((item) => file("fileCommit", item)));
  assert.deepEqual(
    commits,
    uploads.map(({ id }) => ({ id, committed: true })),
  );
  assert.equal((await file("fileCommit", { id, request })).committed, true);
  const refs = await db.query(
    "SELECT part, count(*)::int AS refs, count(DISTINCT object_key)::int AS objects " +
      "FROM attachment_chunk WHERE file_id=ANY($1::uuid[]) GROUP BY part ORDER BY part",
    [[id, twin.id]],
  );
  assert.deepEqual(
    refs.rows,
    [0, 1].map((part) => ({ part, refs: 2, objects: 1 })),
  );
  assert.equal(await billed(), baselineBytes + 2 * sample.bytes);
  await file("fileRead", { id, part: 0 }, 404, "bob");
  await rpc(
    "records",
    {
      ...running,
      resource: "notebook",
      operation: { kind: "kvGet", key: `@file/${id}` },
    },
    "traveler",
    400,
  );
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
  for (const item of uploads) {
    for (const n of [0, 1]) {
      const part = await file("fileRead", { id: item.id, part: n });
      assert.equal(hash(Buffer.from(part.data, "base64")), hash(chunks[n]));
    }
  }
  console.log(
    "PASS concurrent identical uploads, two references, one object per part and exact billing",
    backend,
  );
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
  assert.equal(report.metrics.bytes, report.metrics.trend[0]?.database ?? null);
  assert.equal(report.metrics.databaseHour, report.metrics.trend[0]?.at ?? null);
  const interactive = await rpc(
    "fileStorage",
    { dream, traveler: who, includeTables: false },
    "admin",
  );
  const latest = interactive.metrics.trend[0];
  assert.equal(interactive.metrics.bytes, latest?.database ?? null);
  assert.equal(interactive.metrics.databaseHour, latest?.at ?? null);
  assert.equal(interactive.logical, report.logical);
  assert.equal(interactive.files, report.files);
  assert.equal(interactive.tables, null);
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
  assert.equal(first.staged, 0);
  assert.equal(first.candidates.length, first.objects + first.shared);
  assert.equal(
    first.candidates.reduce((sum, x) => sum + x.estimated, 0),
    first.estimated,
  );
  assert.equal(first.candidates.flatMap((x) => x.references).length, first.references);
  assert(first.candidates.every((x) => x.traveler === who && x.dream === dream));
  const held = first.candidates.find((x) => x.references.some((r) => r.file === cancelled.id));
  assert.equal(held.estimated, 0);
  assert(held.shared > 0);
  assert(
    first.candidates.some(
      (x) =>
        x.estimated === other.length &&
        x.references.some((r) => r.file === orphan.id && r.reason === "unreferenced"),
    ),
  );
  assert(!JSON.stringify(first.candidates).includes(sample.name));
  assert(!first.candidates.some((x) => x.references.some((r) => r.file === pic)));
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
  // A document without a profile boundary is incomplete even if both
  // copies have matching checksums. An independent current point must work.
  const incomplete = {
    id: point,
    boundary: backup.document.boundary,
    slot: backup.document.slot,
    captured: backup.document.captured,
    locked: backup.document.locked,
    root: backup.document.root,
  };
  for (const table of ["checkpoint_seal", "checkpoint_mirror"]) {
    await db.query(`UPDATE ${table} SET document=$2,checksum=$3 WHERE point=$1`, [
      point,
      incomplete,
      hash(JSON.stringify(incomplete)),
    ]);
  }
  assert.equal((await verify()).problem, "POINT_CORRUPT");
  await rpc("inspect", { scope: "hotel", point }, "admin", 503);
  assert.equal((await verify(alternate)).valid, true);
  await db.query("UPDATE checkpoint_mirror SET document=$2,checksum=$3 WHERE point=$1", [
    point,
    backup.document,
    backup.checksum,
  ]);
  assert.equal((await verify()).repairs, 1);
  assert.equal((await verify()).valid, true);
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

// Positive recovery checks only. The fault cases above inspect their own terminal results.
export async function verifyHealthyPoint(call, point) {
  async function request(command, data, deadline) {
    const start = performance.now();
    const end = Math.min(deadline, start + 12_000);
    assert(start < end, `${command} exceeded verification budget`);
    const controller = new AbortController();
    let timer;
    const expired = new Promise((_, reject) => {
      timer = setTimeout(
        () => {
          controller.abort();
          reject(new Error(`${command} timed out`));
        },
        Math.ceil(end - start),
      );
    });
    try {
      const result = await Promise.race([call(command, data, controller.signal), expired]);
      assert(performance.now() <= end, `${command} exceeded verification budget`);
      assert(result && !Object.hasOwn(result, "error"), `${command} returned an error`);
      return result;
    } finally {
      clearTimeout(timer);
    }
  }

  let state = await request("verifyPoint", { point }, performance.now() + 12_000);
  const { jobId } = state;
  assert(typeof jobId === "string" && jobId.trim(), "missing verification job");
  const deadline = performance.now() + 60 * 250;
  let checked = 0;
  let repairs = 0;
  for (let polls = 0; ; polls++) {
    assert(state.jobId === jobId && state.point === point, "verification target changed");
    assert(Number.isSafeInteger(state.checked) && state.checked >= checked, "invalid progress");
    assert(Number.isSafeInteger(state.repairs) && state.repairs >= repairs, "invalid repair count");
    assert.equal(state.problem, null);
    if (state.pending !== true) {
      assert.equal(state.pending, false);
      assert.equal(state.status, "completed");
      assert.equal(state.valid, true);
      return state;
    }
    assert(state.status === "queued" || state.status === "running", "invalid pending state");
    assert.equal(state.valid, false);
    checked = state.checked;
    repairs = state.repairs;
    assert(polls < 60 && performance.now() < deadline, "verification still pending");
    await delay(250);
    state = await request("verifyPointStatus", { jobId }, deadline);
  }
}

export function verifyRecoveryPoint(rpc, point) {
  const call = (cmd, data, signal) =>
    rpc(cmd, data, "admin", 200, undefined, undefined, undefined, signal);
  return verifyHealthyPoint(call, point);
}
