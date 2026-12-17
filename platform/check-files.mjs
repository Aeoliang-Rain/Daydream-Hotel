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
  const file = async (cmd, params = {}, status = 200, actor = "alice") => {
    const out = await rpc(cmd, { ...running, ...params }, "traveler", status, actor);
    return out.error ?? out.result;
  };
  const request = uuid();
  const chunks = [randomBytes(524288), Buffer.from("last bytes")];
  const sample = {
    name: "sample.bin",
    bytes: chunks[0].length + chunks[1].length,
    kind: "application/octet-stream",
    checksum: hash(chunks.map(hash).join("\n")),
    request,
  };
  await file("fileBegin", sample, 403);
  await rpc("consentUpload", { dream, request });
  const { id } = await file("fileBegin", sample);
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
  assert.deepEqual((await file("fileBegin", sample)).received, [1]);
  await file("filePart", part(1));
  await file("fileCommit", { id, request }, 409);
  assert.equal((await file("fileList")).length, 0);
  await rpc("revoke", { dream, cap: "fileUpload" });
  await file("filePart", part(0), 403);
  await rpc("grant", { dream, cap: "fileUpload" });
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
  assert.equal((await rpc("fileStorage", { dream: uuid() }, "admin")).files, 0);
  const { point } = await rpc("checkpoint", {}, "admin");
  const del = { id: pic, request: uuid() };
  await file("fileDelete", del, 403);
  await rpc("grant", { dream, cap: "fileDelete" });
  await file("fileDelete", del);
  await file("fileDelete", del);
  await file("fileRead", { id: pic, variant: "thumbnail" }, 404);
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
