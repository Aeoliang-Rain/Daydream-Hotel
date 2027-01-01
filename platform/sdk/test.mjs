import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  checkManagePrompt,
  checkPrivacyPrompt,
  client,
  manageLocalPermissions,
  openCloudManage,
} from "./dist/client.js";
import { attachments } from "./dist/client.js";
import { createMlsClient } from "./dist/e2ee.js";
import { bindHost } from "./dist/host.js";
import {
  cloudPreferences,
  defaultProtocols,
  dream,
  evaluate,
  manifestVersion,
  protocolVersion,
  pullCompleteEncryptedSync,
  pullEncryptedSync,
  readCachedSync,
  sdkVersion,
  startCloudSession,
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
  let checks = 0;
  let events = 0;
  let stopped = 0;
  const h = bindHost(
    { dream: "id", digest: "p", version: "v", sdk: 5 },
    {},
    () => ({}),
    async (cmd, v) => {
      assert.equal(v.dream, "id");
      assert.equal(v.hostSdkVersion, sdkVersion);
      assert.equal(v.protocolVersion, 5);
      assert.equal(v.manifestVersion, 1);
      assert.equal(cmd, "check");
      assert.equal(v.dreamCall, undefined);
      if (++checks > 1) {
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
    h.bridge.request("check", {
      dreamCall: "forged",
      dream: "fake",
      hostSdkVersion: "99.0.0",
      manifestVersion: 7,
      protocolVersion: 1,
    }),
    d.app.checkUpdate(),
  ]);
  assert.deepEqual([events, checks], [1, 3]);
  h.notify({ state: "VERSION_REVOKED" });
  await assert.rejects(d.app.checkUpdate(), /CLOSED/);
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
  const files = attachments({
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
  });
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
  assert.deepEqual(release.formats, {
    "daydream.dream": { protocols: [protocolVersion], manifestVersion },
  });
  assert.deepEqual(defaultProtocols, [protocolVersion]);
  assert.equal(sdkVersion, "0.7.0");
  assert.equal(protocolVersion, 5);
  assert.equal(manifestVersion, 1);
});

test("sealed bridge denies raw RPC, detaches references and disposes pending reads on update", async () => {
  const setup = (hooks) =>
    bindHost(
      { dream: "test", sdk: 5 },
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
  await assert.rejects(dream(absent.bridge).e2ee.sessions.open("example"), /INVALID_SECURE_ACCESS/);
  await assert.rejects(
    dream(absent.bridge).e2ee.sessions.open("example", "read"),
    /E2EE_UNAVAILABLE/,
  );
  await assert.rejects(absent.bridge.request("sealed", {}), /DENIED/);
  absent.close();
  let release;
  let disposed = 0;
  const original = { ref: "one", access: "read", expires: 42 };
  const h = setup({
    request: async (cmd, args) => {
      if (cmd === "sessions.open") {
        assert.deepEqual(args, { purpose: "example", access: "read" });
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
  const handle = await sdk.e2ee.sessions.open("example", "read");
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
  assert.equal(readable.records, undefined);
  assert.equal(readable.files, undefined);
  for (const cmd of ["records", "fileList", "fileBegin"])
    await assert.rejects(opened.bridge.request(cmd, {}), /DENIED/);
  await assert.rejects(readable.e2ee.attachments.prepare("one"), /PRIVATE_SESSION/);
  await assert.rejects(readable.e2ee.sessions.open("body in purpose", "send"), /PRIVATE_SESSION/);
  opened.close();
});

test("SEC-04 & REQ-07: renderer never caches or forwards raw syncKey and exposes R11 management APIs", async () => {
  const seen = [];
  const call = async (cmd, data) => {
    seen.push([cmd, data]);
    if (cmd === "startPrivacyRun") return { run: "run-1" };
    if (cmd === "privacyRead") {
      return {
        state: "approved",
        value: data.operation.kind === "authorizeCacheRead" ? { authorized: true } : { ok: true },
        syncKey: {
          objectId: "obj-1",
          localDigest: "d".repeat(64),
          mode: "once",
          version: 1,
          keyB64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        },
      };
    }
    if (cmd === "syncCachedRead") {
      assert.equal(Object.hasOwn(data, "syncKey"), false);
      return { objectId: "obj-1", resource: "diary", keyVersion: 1, items: [] };
    }
    if (cmd === "syncPull") {
      return { epoch: 2, dream: data.dream, objects: [], nextCursor: "cursor-2" };
    }
    if (cmd === "openCloudManage") {
      return {
        state: "pending",
        id: "11111111-1111-4111-8111-111111111111",
        mode: "external",
        url: "https://id.example/_ddh/manage/11111111-1111-4111-8111-111111111111",
        expires: 9999999999,
      };
    }
    if (cmd === "checkManagePrompt") return { state: "completed", discardSyncKey: true };
    if (cmd === "checkPrivacyPrompt") return { state: "approved", choice: "once" };
    if (cmd === "manageLocalPermissions") {
      return { managed: true, changed: true, revoked: ["clipboardRead"], clearedLocal: [] };
    }
    if (cmd === "endPrivacyRun") return { ended: true };
    throw Error(`unexpected ${cmd}`);
  };
  const ctx = {
    dream: "22222222-2222-4222-8222-222222222222",
    digest: "a".repeat(64),
    version: "0.1.0",
    epoch: 2,
    hostSdkVersion: sdkVersion,
  };
  const session = await startCloudSession(
    call,
    { ...ctx, issuingModule: "bridge" },
    "main",
    async () => {},
  );
  const res = await session.request("diary", { kind: "list", limit: 1 });
  assert.deepEqual(res, { ok: true });
  assert.equal(Object.hasOwn(session, "takeSyncKey"), false);
  const cacheRequest = await session.authorizeCacheRead("diary");
  const consent = seen.at(-1)[1];
  assert.deepEqual(consent.operation, { kind: "authorizeCacheRead" });
  assert.equal(cacheRequest, consent.request);
  assert.equal(consent.issuingModule, "bridge");
  await readCachedSync(call, {
    ...ctx,
    cacheRequest,
    resource: "diary",
    localDigest: "d".repeat(64),
    issuingModule: "bridge",
    run: session.run,
    syncKey: { version: 1, keyB64: "forged-key" },
  });
  assert.equal(seen.at(-1)[1].cacheRequest, cacheRequest);
  assert.equal(seen.at(-1)[1].issuingModule, "bridge");
  assert.equal(seen.at(-1)[1].digest, ctx.digest);
  assert.equal(seen.at(-1)[1].epoch, ctx.epoch);
  const pulled = await pullEncryptedSync(call, ctx, "diary", "cursor-1");
  assert.equal(pulled.nextCursor, "cursor-2");
  assert.equal(seen.find(([c]) => c === "syncPull")[1].cursor, "cursor-1");
  await session.close();

  // REQ-07 typed R11 governance APIs
  const api = client(call);
  const manage = await openCloudManage(call, { kind: "login" });
  assert.equal(manage.state, "pending");
  assert.equal((await checkManagePrompt(call, manage.id)).discardSyncKey, true);
  assert.equal((await checkPrivacyPrompt(call, manage.id)).state, "approved");
  assert.deepEqual((await manageLocalPermissions(call, { object: "obj-1" })).revoked, [
    "clipboardRead",
  ]);
  assert.equal((await api.openCloudManage({ kind: "privacy", object: "obj-1" })).state, "pending");
  assert.equal((await api.checkManagePrompt(manage.id)).state, "completed");
  assert.equal((await api.checkPrivacyPrompt(manage.id)).choice, "once");
  assert.equal((await api.manageLocalPermissions()).changed, true);
  const prefs = cloudPreferences(call);
  assert.equal((await prefs.openManage("obj-1")).state, "pending");
  assert.equal((await prefs.checkManage(manage.id)).state, "completed");
  assert.equal((await prefs.checkPrompt(manage.id)).state, "approved");
});

test("MLS mailbox sends only ciphertext and verifies receipts, cursors and history targets", async () => {
  const id = crypto.randomUUID();
  const groupId = crypto.randomUUID();
  const targetDeviceId = crypto.randomUUID();
  const message = {
    id,
    groupId,
    transportGroup: groupId,
    route: "mail",
    epoch: 2,
    ciphertextB64: "cGFja2V0",
    plaintext: "must not cross the wire",
  };
  const receipt = {
    id,
    groupId,
    transportGroup: groupId,
    epoch: 2,
    route: "mail",
    stored: true,
    seq: 7,
  };
  const envelope = {
    ...receipt,
    ciphertextB64: message.ciphertextB64,
    senderId: crypto.randomUUID(),
    senderDevice: crypto.randomUUID(),
    sourceId: null,
    targetDeviceId: null,
  };
  let response = receipt;
  const calls = [];
  const api = createMlsClient(async (command, data) => {
    calls.push([command, data]);
    return response;
  });
  assert.deepEqual(await api.postMessage(message), receipt);
  assert.equal(calls[0][0], "mlsPostMessage");
  assert.deepEqual(Object.keys(calls[0][1]).sort(), [
    "ciphertextB64",
    "epoch",
    "groupId",
    "id",
    "route",
    "transportGroup",
  ]);
  for (const wrong of [
    { id: crypto.randomUUID() },
    { epoch: 1 },
    { route: "misrouted" },
    { seq: 0 },
    { stored: false },
  ]) {
    response = { ...receipt, ...wrong };
    await assert.rejects(api.postMessage(message), /INVALID_MLS_RESPONSE/);
  }
  response = { messages: [envelope], hasMore: true };
  assert.equal((await api.fetchMessages(groupId, "mail", 6)).cursor, 7);
  await assert.rejects(api.fetchMessages(groupId, "mail", 7), /INVALID_MLS_RESPONSE/);
  response = { messages: [], hasMore: true };
  await assert.rejects(api.fetchMessages(groupId, "mail"), /INVALID_MLS_RESPONSE/);
  const target = { groupId, route: "mail", sourceId: id, targetDeviceId };
  response = {
    historyMode: "approved_history",
    joinKind: "device",
    source: envelope,
    transportGroup: null,
    targetDeviceId,
  };
  assert.equal((await api.prepareHistory(target)).source.id, id);
  for (const wrong of [{ historyMode: "after_join" }, { targetDeviceId: crypto.randomUUID() }]) {
    response = { ...response, ...wrong };
    await assert.rejects(api.prepareHistory(target), /INVALID_MLS_RESPONSE/);
  }
  const count = calls.length;
  await assert.rejects(api.postMessage({ ...message, targetDeviceId }), /INVALID_MLS_REQUEST/);
  assert.equal(calls.length, count);
});

test("sync completes every page of one logical object or fails explicitly", async () => {
  const ctx = {
    dream: "dream",
    digest: "a".repeat(64),
    epoch: 1,
    version: "1.0.0",
    hostSdkVersion: sdkVersion,
  };
  const packet = (id) => ({
    format: "daydream.autosync/1",
    scope: {
      instanceId: "hotel",
      userId: "reader",
      dreamId: "dream",
      objectId: "db",
      itemId: String(id),
      keyVersion: 2,
      revision: 1,
    },
    nonceB64: "A".repeat(16),
    ciphertextB64: "A".repeat(24),
  });
  const part = (items, nextCursor) => ({
    ...ctx,
    nextCursor,
    objects: [
      {
        objectId: "db",
        resource: "book",
        kind: "database",
        keyVersion: 2,
        localDigests: ["b".repeat(64)],
        items,
      },
    ],
  });
  const pages = (last) => {
    let id;
    return async (cmd, data) => {
      assert.equal(cmd, "syncPull");
      assert.equal(data.resource, "book");
      if (!id) {
        id = data.pullId;
        assert.ok(id);
        assert.equal(data.cursor, undefined);
        return part(
          Array.from({ length: 128 }, (_, i) => packet(i)),
          "page-2",
        );
      }
      assert.equal(data.pullId, id);
      assert.equal(data.cursor, "page-2");
      return last;
    };
  };
  const pull = (last) => pullCompleteEncryptedSync(pages(last), ctx, "book");
  const complete = await pull(part([packet(128)], null));
  assert.equal(complete.objects.length, 1);
  assert.equal(complete.objects[0].items.length, 129);
  assert.equal(complete.nextCursor, null);
  const paused = [{ resource: "notes", objectId: "diary", error: "TABLE_MODE_DISABLED" }];
  const full = (entries) =>
    pullCompleteEncryptedSync(
      async (_, data) =>
        data.cursor
          ? part([packet(1)], null)
          : { ...ctx, objects: [], paused: entries, nextCursor: "next" },
      ctx,
    );
  const filtered = await full(paused);
  assert.deepEqual(filtered.paused, paused);
  assert.deepEqual(
    filtered.objects.map((item) => item.resource),
    ["book"],
  );
  for (const conflict of [{ resource: "book" }, { objectId: "db" }])
    await assert.rejects(full([{ ...paused[0], ...conflict }]), /PRIVACY_CONTEXT_CHANGED/);
  await assert.rejects(pull({ ...part([packet(128)], null), paused }), /PRIVACY_CONTEXT_CHANGED/);
  await assert.rejects(pull(part([packet(0)], null)), /SYNC_PULL_INCOMPLETE/);
  await assert.rejects(pull(part([packet(128)], "page-2")), /SYNC_PULL_INCOMPLETE/);
  await assert.rejects(pull({ ...part([], null), digest: "changed" }), /PRIVACY_CONTEXT_CHANGED/);
  await assert.rejects(pull({ ...part([], null), epoch: 2 }), /PRIVACY_CONTEXT_CHANGED/);
  const other = packet(128);
  other.scope.userId = "other";
  await assert.rejects(pull(part([other], null)), /PRIVACY_CONTEXT_CHANGED/);
  const controller = new AbortController();
  const call = async (...args) => {
    controller.abort(Error("interrupted"));
    return pages(null)(...args);
  };
  await assert.rejects(
    pullCompleteEncryptedSync(call, ctx, "book", controller.signal),
    /interrupted/,
  );
});

test("PERF-13: attachment upload avoids double Blob read, bounds concurrency, and stream prefetches", async () => {
  const partSize = 524288;
  const totalParts = 6;
  const payload = new Uint8Array(partSize * totalParts);
  for (let i = 0; i < totalParts; i++) payload.fill(i + 1, i * partSize, (i + 1) * partSize);
  const rawBlob = new Blob([payload], { type: "application/octet-stream" });
  let sliceCalls = 0;
  const trackedBlob = new Proxy(rawBlob, {
    get(target, prop) {
      if (prop === "slice") {
        return (...args) => {
          sliceCalls += 1;
          return target.slice(...args);
        };
      }
      const value = Reflect.get(target, prop, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });

  const { createHash } = await import("node:crypto");
  const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
  let checksum = "";
  let inFlightUpload = 0;
  let maxUploadConcurrency = 0;
  let inFlightRead = 0;
  let maxReadConcurrency = 0;
  const uploadedParts = new Map();
  const progress = [];

  const files = attachments({
    async request(cmd, v) {
      if (cmd === "fileBegin") {
        checksum = v.checksum;
        return { id: "file-perf", received: [], committed: false };
      }
      if (cmd === "filePart") {
        inFlightUpload += 1;
        maxUploadConcurrency = Math.max(maxUploadConcurrency, inFlightUpload);
        await new Promise((r) => setTimeout(r, 15));
        uploadedParts.set(v.part, Buffer.from(v.data, "base64"));
        inFlightUpload -= 1;
        return;
      }
      if (cmd === "fileCommit") return;
      if (cmd === "fileRead") {
        inFlightRead += 1;
        maxReadConcurrency = Math.max(maxReadConcurrency, inFlightRead);
        await new Promise((r) => setTimeout(r, 10));
        const piece = uploadedParts.get(v.part);
        inFlightRead -= 1;
        return {
          data: piece.toString("base64"),
          sha256: hash(piece),
          checksum,
          bytes: payload.byteLength,
          kind: "application/octet-stream",
        };
      }
      throw Error(`unexpected ${cmd}`);
    },
  });

  const id = await files.upload(trackedBlob, {
    name: "big.bin",
    request: "perf-req",
    onProgress: (done, total) => progress.push([done, total]),
  });
  assert.equal(id, "file-perf");
  assert.equal(sliceCalls, totalParts, "each Blob chunk must be read only once");
  assert.ok(maxUploadConcurrency >= 2 && maxUploadConcurrency <= 4);
  assert.equal(progress.at(-1)[0], payload.byteLength);

  const chunks = [];
  for await (const chunk of files.stream("file-perf")) {
    chunks.push(chunk);
    await new Promise((r) => setTimeout(r, 12));
  }
  assert.ok(maxReadConcurrency >= 2, "stream should prefetch upcoming chunks");
  assert.deepEqual(Buffer.concat(chunks), Buffer.from(payload));

  // Fail-fast regression: when part 0 fails on a 10-part upload, workers stop without uploading remaining parts
  const failBlob = new Blob([new Uint8Array(partSize * 10)], {
    type: "application/octet-stream",
  });
  const attemptedParts = [];
  let committedAfterFail = false;
  let progressAfterFail = 0;
  let part0Failed = false;
  const failingFiles = attachments({
    async request(cmd, v) {
      if (cmd === "fileBegin") return { id: "file-fail", received: [], committed: false };
      if (cmd === "filePart") {
        attemptedParts.push(v.part);
        if (v.part === 0) {
          await new Promise((r) => setTimeout(r, 5));
          part0Failed = true;
          throw Error("STORAGE_FULL");
        }
        await new Promise((r) => setTimeout(r, 20));
        return;
      }
      if (cmd === "fileCommit") {
        committedAfterFail = true;
        return;
      }
      throw Error(`unexpected ${cmd}`);
    },
  });
  await assert.rejects(
    failingFiles.upload(failBlob, {
      name: "fail.bin",
      request: "fail-req",
      onProgress: () => {
        if (part0Failed) progressAfterFail += 1;
      },
    }),
    /STORAGE_FULL/,
  );
  assert.ok(
    attemptedParts.length <= 4,
    `expected fail-fast <= 4 in-flight parts, got ${attemptedParts.length}`,
  );
  assert.equal(committedAfterFail, false);
  assert.equal(progressAfterFail, 0);
});

test("cloud prompts distinguish local waiting from external navigation", async () => {
  const id = "22222222-2222-4222-8222-222222222222";
  const context = {
    dream: "33333333-3333-4333-8333-333333333333",
    digest: "b".repeat(64),
    version: "0.1.0",
    epoch: 1,
    hostSdkVersion: sdkVersion,
    issuingModule: "bridge",
  };
  const url = `https://auth.example.test/_ddh/privacy/${id}`;
  for (const [mode, address, valid] of [
    ["internal", undefined, true],
    ["internal", url, true],
    ["external", url, true],
    ["external", undefined, false],
    ["internal", url.replace("https:", "http:"), false],
    ["internal", `${url}?next=unexpected`, false],
    ["external", url.replace(id, "another"), false],
    ["untrusted", url, false],
  ]) {
    const shown = [];
    const cancelled = [];
    const request = async (cmd, body) => {
      if (cmd === "startPrivacyRun") return { run: "bound" };
      if (cmd === "privacyRead") {
        if (body.prompt === id) return { state: "approved", value: "visible" };
        return {
          state: "pending",
          mode,
          id,
          expires: Math.floor(Date.now() / 1000) + 30,
          ...(address === undefined ? {} : { url: address }),
        };
      }
      if (cmd === "cancelPrivacy") return cancelled.push(body.prompt);
      if (cmd === "endPrivacyRun") return;
      assert.fail(cmd);
    };
    const session = await startCloudSession(request, context, "main", async (prompt) => {
      shown.push(prompt.url);
    });
    try {
      const read = session.request("diary", { kind: "list" });
      if (valid) {
        assert.equal(await read, "visible");
        assert.deepEqual(shown, [address]);
        assert.deepEqual(cancelled, []);
      } else {
        await assert.rejects(read, /PRIVACY_CONTEXT_CHANGED/);
        assert.deepEqual(shown, []);
        assert.deepEqual(cancelled, [id]);
      }
    } finally {
      await session.close();
    }
  }
});

test("startCloudSession handles prompt approval, abort cancellation, close guard, and manage polling", async () => {
  const promptId = "33333333-3333-4333-8333-333333333333";
  const calls = [];
  let pollCount = 0;
  const call = async (cmd, data) => {
    calls.push([cmd, data]);
    if (cmd === "startPrivacyRun") return { run: "run-lifecycle" };
    if (cmd === "privacyRead") {
      if (!data.prompt) {
        return {
          state: "pending",
          id: promptId,
          mode: "internal",
          url: `https://id.example/_ddh/privacy/${promptId}`,
          expires: Math.floor(Date.now() / 1000) + 120,
        };
      }
      pollCount += 1;
      if (pollCount === 1) {
        return {
          state: "pending",
          id: promptId,
          mode: "internal",
          url: `https://id.example/_ddh/privacy/${promptId}`,
          expires: Math.floor(Date.now() / 1000) + 120,
        };
      }
      return { state: "approved", value: { ok: "yes" } };
    }
    if (cmd === "cancelPrivacy") return { cancelled: true };
    if (cmd === "endPrivacyRun") return { ended: true };
    throw Error(`unexpected ${cmd}`);
  };
  const ctx = {
    dream: "44444444-4444-4444-8444-444444444444",
    digest: "b".repeat(64),
    version: "0.1.0",
    epoch: 1,
    hostSdkVersion: sdkVersion,
  };
  const opened = [];
  const session = await startCloudSession(
    call,
    { ...ctx, issuingModule: "bridge" },
    "main",
    async (prompt) => {
      opened.push(prompt.id);
    },
  );
  const approved = await session.request("notes", { kind: "list" });
  assert.deepEqual(approved, { ok: "yes" });
  assert.deepEqual(opened, [promptId]);
  assert.equal(pollCount, 2);

  // Aborting during open triggers cancelPrivacy cleanup.
  const ac = new AbortController();
  const abortingSession = await startCloudSession(
    call,
    ctx,
    "main",
    async () => {
      ac.abort(new Error("USER_ABORT"));
    },
    ac.signal,
  );
  await assert.rejects(abortingSession.request("notes", { kind: "list" }), /USER_ABORT/);
  assert.ok(
    calls.some(([cmd, payload]) => cmd === "cancelPrivacy" && payload.prompt === promptId),
    "abort must send cancelPrivacy",
  );

  // Closing sends endPrivacyRun (idempotent) and blocks subsequent requests.
  await session.close();
  await session.close();
  assert.equal(
    calls.filter(([cmd]) => cmd === "endPrivacyRun").length,
    1,
    "endPrivacyRun sent once on close",
  );
  await assert.rejects(session.request("notes", { kind: "list" }), /PRIVACY_CONTEXT_CHANGED/);
});
