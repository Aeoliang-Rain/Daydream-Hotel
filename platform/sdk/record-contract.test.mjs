import assert from "node:assert/strict";
import { test } from "node:test";
import { validRecordFunctions, validRecordSchema } from "./dist/record-contract.js";
import { storageHost } from "./dist/storage-host.js";

const columns = { title: { type: "text" }, link: { type: "uuid" } };
const table = { columns };
const schema = (posts) => ({ version: 1, tables: { posts, authors: table } });

test("all four table presets are independent of schema mode and privacy prompts", () => {
  for (const permission of [undefined, "own", "members", "readOnly", "admin"]) {
    for (const spec of [
      table,
      { mode: "free" },
      { mode: "mixed", columns: { details: { type: "json" } } },
    ]) {
      const value = schema({ ...spec, permission });
      assert(validRecordSchema(value, false));
      assert(validRecordSchema(value, true));
    }
  }
  for (const invalid of [null, "read", "write", "anyone", { own: null }, [], false]) {
    assert(!validRecordSchema(schema({ ...table, permission: invalid }), false));
  }
  for (const spec of [
    { ...table, mode: "mixed" },
    { ...table, share: "read" },
    { ...table, grants: [] },
    { columns: { title: { type: "text", ownerOnly: true } } },
    { columns: { details: { type: "json" } } },
    { columns: null },
    null,
  ])
    assert(!validRecordSchema(schema(spec), false));
});

test("named query shape and binding checks precede packaging", () => {
  const query = (sql) =>
    validRecordSchema({ ...schema(table), queries: { items: { version: 1, sql } } }, false);
  assert(query("SELECT COUNT(*) FROM posts JOIN authors ON link=authors.id WHERE title=:filter"));
  assert(query("SELECT title,link FROM posts WHERE title=:filter AND link=:target"));
  for (const invalid of [
    "SELECT * FROM posts;",
    "SELECT * FROM missing",
    "SELECT absent FROM posts",
    "SELECT title FROM posts WHERE title=:key OR link=:other",
    "SELECT * FROM posts WHERE title=:key AND link=:key",
    "SELECT * FROM posts JOIN authors ON title=authors.id",
    "SELECT * FROM posts JOIN unknown ON link=unknown.id",
    "SELECT * FROM posts WHERE",
    "SELECT title FROM posts WHERE title=:x AND",
  ])
    assert(!query(invalid));
});

test("record functions cannot turn a declaration into general table access", () => {
  const resource = {
    id: "db",
    kind: "database",
    access: "owner",
    location: "cloud",
    encrypted: false,
    classification: "ordinary",
    schema: schema({ ...table, permission: "readOnly" }),
  };
  const fn = {
    layer: "cloud",
    audience: ["ui"],
    input: { id: "string", revision: "string" },
    output: { id: "string", revision: "string" },
    idempotent: true,
    risk: "medium",
    sideEffect: "write",
  };
  const target = { operation: "record", resource: "db", table: "posts", verb: "create" };
  const valid = (cloud, db = resource, action = fn) =>
    validRecordFunctions({
      actions: [{ ...action, cloud }],
      resources: [db],
      layers: { cloud: { role: "cloud", kind: "wasm" } },
    });
  for (const verb of ["create", "update", "delete", "read"]) {
    const action =
      verb === "read" ? { ...fn, sideEffect: "none", output: { title: "string" } } : fn;
    assert(valid({ ...target, verb }, resource, action));
    assert(valid({ ...target, verb, elevate: [verb] }, resource, action));
    assert(!valid({ ...target, verb, elevate: [verb, verb] }, resource, action));
    assert(
      !valid(
        { ...target, verb, elevate: [verb === "create" ? "read" : "create"] },
        resource,
        action,
      ),
    );
  }
  for (const invalid of [
    null,
    "record",
    { ...target, table: "missing" },
    { ...target, verb: "all" },
    { ...target, elevate: "create" },
    { ...target, roles: ["editor"] },
    { operation: "compute", elevate: ["create"] },
  ])
    assert(!valid(invalid));
  for (const change of [
    { encrypted: true },
    { classification: "private" },
    { access: "function" },
    { location: "local" },
  ])
    assert(!valid(target, { ...resource, ...change }));
  const merge = { operation: "merge", table: "posts", resource: "db", fields: ["title"] };
  assert(valid({ ...merge, elevate: ["read", "update"] }));
  assert(!valid({ ...merge, elevate: ["delete"] }));
});

test("encrypted upload approval covers the exact selection, staging and version, with no implicit repeat", async () => {
  const id = () => crypto.randomUUID();
  const actor = { id: id(), instance: id() };
  const context = {
    dream: id(),
    digest: "a".repeat(64),
    epoch: 1,
    version: "0.1.0",
    hostSdkVersion: "0.5.1",
  };
  const device = { deviceId: id(), userId: actor.id, instanceId: actor.instance };
  const resource = {
    id: "notes",
    kind: "folder",
    location: "cloud",
    access: "owner",
    encrypted: true,
  };
  const picked = new File(["private contents"], "travel.txt", { type: "text/plain" });
  const permits = [];
  const stages = [];
  let accept = false;
  let confirmed;
  const bridge = storageHost(actor, context, {
    check: () => {},
    current: async () => ({ device, generation: "session" }),
    operation: async (op, generation, args) => {
      assert.equal(op, "storageSeal");
      assert.equal(generation, "session");
      confirmed = args.context;
      return { revision: args.context.revision };
    },
    authorizeUpload: async (descriptor, folder, file) => {
      assert.equal(folder, resource);
      assert.equal(file, picked);
      assert.equal(descriptor.name, "sealed.bin");
      assert.equal(descriptor.kind, "application/ciphertext");
      assert(!JSON.stringify(descriptor).includes(file.name));
      assert(!JSON.stringify(descriptor).includes("private contents"));
      permits.push(descriptor);
      if (!accept) throw Error("CANCELLED");
    },
  });
  const store = bridge.cloud({
    request: async (folder, op) => {
      assert.equal(folder, resource.id);
      assert.equal(op.device, device.deviceId);
      if (op.command === "vaultPrepare") return { targets: [] };
      stages.push(op.command);
      const consent = permits.at(-1);
      if (op.command === "fileBegin") {
        const { command, device, ...bound } = op;
        assert.deepEqual({ ...bound, dream: context.dream, folder }, consent);
        return { id: id(), received: [], committed: false };
      }
      if (op.command === "filePart") return { received: op.part };
      if (op.command === "fileCommit") return { id: op.id, staged: true };
      if (op.command === "vaultPut") {
        assert.deepEqual(consent.vault, {
          device: device.deviceId,
          item: op.item,
          revision: op.packet.revision,
          parent: confirmed.parent,
          digest: context.digest,
        });
        assert.equal(consent.checksum, confirmed.checksum);
        return { revision: op.packet.revision };
      }
      throw Error("UNEXPECTED_OPERATION");
    },
  });
  const selected = id();
  await assert.rejects(store.put(resource, selected, picked), /CANCELLED/);
  assert.deepEqual(stages, []);
  accept = true;
  const result = await store.put(resource, selected, picked);
  assert.deepEqual(stages, ["fileBegin", "filePart", "fileCommit", "vaultPut"]);
  assert.equal(result.revision, permits[1].vault.revision);
  accept = false;
  await assert.rejects(store.put(resource, selected, picked, result.revision), /CANCELLED/);
  assert.equal(stages.length, 4);
  assert.equal(permits[2].vault.parent, result.revision);
  assert.equal(new Set(permits.map((p) => p.request)).size, 3);
});
