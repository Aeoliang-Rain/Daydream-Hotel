import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { bindHost } from "./dist/host.js";
import {
  defaultProtocols,
  dream,
  evaluate,
  libraryProtocols,
  manifestVersion,
  protocolVersion,
  sdkVersion,
  supportsLibrary,
  transferQueue,
} from "./dist/index.js";
test("live capability reads do not cache limits or survive close", async () => {
  let remaining = 5;
  const h = bindHost(
    { dream: "app" },
    {},
    async () => ({ available: ["read"], limits: { remainingBytes: remaining } }),
    async () => {},
    async () => {},
    () => {},
  );
  const x = dream(h.bridge);
  assert.equal((await x.env.getLimits()).remainingBytes, 5);
  remaining = 0;
  assert.equal((await x.env.getLimits()).remainingBytes, 0);
  h.close();
  await assert.rejects(x.capabilities(), /CLOSED/);
});
test("constraints keep input alternatives separate from real limits", () => {
  const env = { platform: "web", device: "tablet", input: ["pen"], width: 400, height: 500 };
  const rules = [
    { inputs: [["touch"], ["pen"]], performance: { space: 2 }, recommended: { width: 800 } },
  ];
  assert.equal(evaluate(rules, env, { limits: { space: 2 } }).compatible, true);
  assert.equal(evaluate(rules, env, { limits: { space: 1 } }).compatible, false);
});
test("identity, subscriptions, concurrency, no replay, immediate revocation", async () => {
  let writes = 0;
  let events = 0;
  let stopped = 0;
  const h = bindHost(
    { dream: "id", digest: "p", version: "v", sdk: 4 },
    {},
    () => ({}),
    async (cmd, v) => {
      assert.equal(v.dream, "id");
      assert.equal(v.hostSdkVersion, sdkVersion);
      assert.equal(v.protocolVersion, 4);
      assert.equal(v.manifestVersion, 1);
      if (cmd === "write") {
        writes++;
        throw Error("UPDATE_REQUIRED");
      }
      return { state: "CURRENT", epoch: 1 };
    },
    () => Promise.resolve(),
    () => stopped++,
  );
  const d = dream(h.bridge);
  await d.app.checkUpdate();
  d.app.onUpdateRequired(() => events++);
  await Promise.allSettled([
    h.bridge.request("write", {
      dream: "fake",
      hostSdkVersion: "99.0.0",
      manifestVersion: 7,
      protocolVersion: 1,
    }),
    d.records.write("x", 1, 0),
  ]);
  assert.deepEqual([events, writes], [1, 2]);
  h.notify({ state: "VERSION_REVOKED" });
  await assert.rejects(d.records.read("x"), /CLOSED/);
  assert.equal(stopped, 1);
});

test("a full volume never stalls unrelated messages or retries implicitly", async () => {
  const queue = transferQueue();
  const log = [];
  let full = true;
  const first = queue.schedule("upload", async () => {
    log.push("file");
    if (full) throw Error("STORAGE_FULL");
    return "ok";
  });
  const other = queue.schedule("text", async () => {
    log.push("message");
  });
  await assert.rejects(first, /STORAGE_FULL/);
  await other;
  assert.deepEqual(queue.failed(), ["upload"]);
  assert.deepEqual(log, ["file", "message"]);
  full = false;
  assert.equal(await queue.retry("upload"), "ok");
  assert.deepEqual(log, ["file", "message", "file"]);
  assert.deepEqual(queue.failed(), []);
  await assert.rejects(queue.retry("upload"), /UNKNOWN_REQUEST/);
});
test("file transfer resumes with the original request and validates downloads", async () => {
  const calls = [];
  const payload = new Uint8Array(524289).fill(77);
  const blob = new Blob([payload], { type: "application/octet-stream" });
  const buffer = Buffer.from(payload);
  const { createHash } = await import("node:crypto");
  const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
  let checksum;
  let corrupt = false;
  const files = dream({
    async request(cmd, v) {
      calls.push(cmd);
      if (cmd === "fileBegin") {
        checksum = v.checksum;
        return { id: "id", received: [0], committed: false };
      }
      if (cmd === "filePart") {
        assert.equal(v.request, "fixed");
        assert.equal(v.part, 1);
        assert.equal(v.data, "TQ==");
        return;
      }
      if (cmd === "fileCommit") return;
      if (cmd === "fileRead") {
        const piece = buffer.subarray(v.part * 524288, (v.part + 1) * 524288);
        return {
          data: piece.toString("base64"),
          sha256: corrupt ? "0".repeat(64) : hash(piece),
          checksum,
          bytes: buffer.length,
        };
      }
      throw Error("unexpected command");
    },
  }).files;
  assert.equal(await files.upload(blob, { name: "data", request: "fixed" }), "id");
  assert.deepEqual(calls, ["fileBegin", "filePart", "fileCommit"]);
  const content = [];
  for await (const part of files.stream("id")) content.push(part);
  assert.deepEqual(Buffer.concat(content), buffer);
  corrupt = true;
  await assert.rejects(files.stream("id").next(), /FILE_CORRUPT/);
});

test("software, SDK, protocol and manifest compatibility are independent", () => {
  const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf-8"));
  const release = read("../release.json");
  assert.equal(read("./package.json").version, sdkVersion);
  assert.equal(release.sdkVersion, sdkVersion);
  assert.equal(release.previewVersion, `${release.softwareVersion}-preview`);
  assert.equal(release.protocolVersion, protocolVersion);
  assert.deepEqual(release.defaultProtocols, defaultProtocols);
  assert.deepEqual(release.formats["daydream.library"].protocols, libraryProtocols);
  assert.ok(supportsLibrary(read("../examples/library/protocol4.fixture.json").manifest));
  assert.equal(sdkVersion, "0.5.0");
  assert.equal(protocolVersion, 5);
  assert.equal(manifestVersion, 1);
  const data = { format: "daydream.library/1", sdk: 4 };
  assert.ok(!supportsLibrary({ ...data, sdk: 3 }));
  assert.ok(supportsLibrary({ ...data, sdk: 3 }, [5, 4, 3]));
  assert.ok(supportsLibrary(data));
  for (const sdkVersion of ["0.4.1", "1.0.0", "7.2.0-alpha.1+test"])
    assert.ok(supportsLibrary({ ...data, sdkVersion }));
  for (const sdkVersion of [null, 4, "1.0", "01.0.0", "1.2.3-01", "1.0.0+", "1.2.3+..", "1.2.3\n"])
    assert.ok(!supportsLibrary({ ...data, sdkVersion }));
  assert.ok(supportsLibrary({ ...data, sdk: 4 }));
  assert.ok(!supportsLibrary({ ...data, sdk: 2 }));
  assert.ok(supportsLibrary({ ...data, sdk: 2 }, [4, 3, 2]));
  assert.ok(!supportsLibrary({ ...data, sdk: 5 }, [5]));
  assert.ok(!supportsLibrary({ ...data, sdk: "0.4.1" }));
  assert.ok(!supportsLibrary({ ...data, manifestVersion: 2 }));
  assert.ok(!supportsLibrary({ ...data, protocolVersion: 5 }));
});

test("sealed bridge denies raw RPC, detaches references and disposes pending reads on update", async () => {
  const setup = (hooks) =>
    bindHost(
      { dream: "test", sdk: 4 },
      {},
      async () => ({}),
      async () => {
        throw Error("transport");
      },
      async () => {},
      () => {},
      hooks,
    );
  const absent = setup();
  await assert.rejects(dream(absent.bridge).e2ee.sessions.open("example"), /E2EE_UNAVAILABLE/);
  await assert.rejects(absent.bridge.request("sealed", {}), /DENIED/);
  absent.close();
  let release;
  let disposed = 0;
  const original = { ref: "one", access: "view", expires: 42 };
  const h = setup({
    request: async (cmd, args) => {
      if (cmd === "sessions.open") {
        assert.deepEqual(args, { purpose: "example", access: "view" });
        return original;
      }
      assert.equal(cmd, "messages.read");
      return new Promise((r) => {
        release = r;
      });
    },
    dispose() {
      disposed++;
    },
  });
  const sdk = dream(h.bridge);
  const handle = await sdk.e2ee.sessions.open("example");
  handle.ref = "forged";
  assert.equal(original.ref, "one");
  const pending = sdk.e2ee.messages.read("one", "message");

  h.notify({ state: "UPDATE_REQUIRED", target: "new" });
  release({ text: "must not be returned" });
  await assert.rejects(pending, /CLOSED/);
  h.close();
  assert.equal(disposed, 1);
  const opened = setup({ request: async () => ({ text: "approved" }), dispose() {} });
  const readable = dream(opened.bridge);
  assert.deepEqual(await readable.e2ee.messages.read("one", "message"), { text: "approved" });
  await assert.rejects(readable.e2ee.messages.send("one", "text"), /PRIVATE_SESSION/);
  await assert.rejects(readable.records.write("leak", "text", 1), /PRIVATE_SESSION/);
  await assert.rejects(readable.files.list(), /PRIVATE_SESSION/);
  await assert.rejects(readable.e2ee.attachments.prepare("one"), /PRIVATE_SESSION/);
  await assert.rejects(readable.e2ee.sessions.open("body in purpose"), /PRIVATE_SESSION/);
  opened.close();
});
