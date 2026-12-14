import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spool } from "../apps/api/dist/modules/catalog/pack.js";
import { transcode } from "../apps/api/dist/modules/files/index.js";
import { fullCatalog } from "./test-wasi-supervisor.mjs";

const dir = mkdtempSync(join(tmpdir(), "catalog-load-"));
const image = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
  "base64",
);
const gc = () => {
  global.gc();
  global.gc();
  return process.memoryUsage();
};
const raw = await fullCatalog();
const block = Buffer.alloc(65536, 1);
let high = 0;
const sample = () => {
  high = Math.max(high, process.memoryUsage().heapUsed);
};
async function read(catalog) {
  const res = new Response(new Uint8Array(catalog), {
    headers: { "Content-Type": "application/json" },
  });
  const data = await res.arrayBuffer();
  assert(Buffer.from(data).equals(raw));
  assert.equal(JSON.parse(Buffer.from(data).toString("utf8")).payload.items.length, 64);
  sample();
}
async function write() {
  let left = 256;
  const body = new ReadableStream({
    pull(controller) {
      if (!left--) controller.close();
      else controller.enqueue(block);
      if ((left & 7) === 0) sample();
    },
  });
  const request = new Request("https://example.test/upload", {
    method: "POST",
    duplex: "half",
    body,
  });
  const result = await spool(request, dir, randomUUID());
  assert.equal(result.size, 16777216);
  sample();
}
try {
  const work = (catalog) =>
    Promise.all([read(catalog), read(catalog), write(), transcode(image, "image/png")]);
  await work(raw);
  const before = gc();
  const catalog = Buffer.from(raw);
  // Serving retains only the signed wire bytes. Each reader decodes its own copy.
  const resident = gc().heapUsed - before.heapUsed + catalog.byteLength;
  high = before.heapUsed;
  const waiter = setInterval(sample, 2);
  try {
    await work(catalog);
    sample();
  } finally {
    clearInterval(waiter);
  }
  const after = gc();
  const peak = high - before.heapUsed;
  const retained = after.heapUsed - before.heapUsed;
  console.log({ catalog: catalog.length, resident, peak, retained, before, after });
  assert(resident <= 524288 && peak < 6291456 && retained < 1048576);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
