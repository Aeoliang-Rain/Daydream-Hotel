import assert from "node:assert/strict";
import { resolveObjectURL } from "node:buffer";
import { once } from "node:events";
import { createServer } from "node:http";
import { setImmediate as tick } from "node:timers/promises";
import {
  apiFetch,
  apiFetchPaginated,
  authenticatedBlob,
  clearLocalSession,
  configureDaydreamSdk,
  createSocialActions,
  invalidateAuthenticatedAsset,
  isGateLocked,
  passkeyAvailable,
  retainAuthenticatedAsset,
} from "../packages/sdk/dist/host.js";
import { testPort } from "./test-ports.mjs";
for (const drawer of [true, { deprecated: true, code: "DEPRECATED_COMMENT_DRAWER" }]) {
  const actions = createSocialActions(async (op, args) => {
    assert.equal(op, "drawer");
    assert.deepEqual(args, {});
    return drawer;
  });
  assert.deepEqual(await actions.openCommentDrawer(), drawer);
}
const card = { title: "Example", summary: "A summary" };
for (const reply of [
  { ok: true, messageId: "m", eventSeq: "9007199254740993" },
  ...[
    "SHARE_FORBIDDEN_UNPUBLISHED",
    "SHARE_CANCELLED",
    "SHARE_RATE_LIMITED",
    "CONNECTION_CHANGED",
    "CHAT_UNAVAILABLE",
  ].map((code) => ({ ok: false, code })),
]) {
  const actions = createSocialActions(async (op, args) => {
    assert.equal(op, "requestShareCard");
    assert.deepEqual(args, card);
    return reply;
  });
  assert.deepEqual(await actions.requestShareCard(card), reply);
}
const invalidActions = createSocialActions(async () => ({ ok: true }));
await assert.rejects(invalidActions.openCommentDrawer());
await assert.rejects(invalidActions.requestShareCard(card));

const id = "01234567-89ab-4cde-8fab-0123456789ab";
const file = `/api/v1/files/${id}`;
const me = "/api/v1/auth/me";
const json = (data) => JSON.stringify({ ok: true, data });
let session = "old";
let calls = 0;
let reads = 0;
let writes = 0;
const config = {
  authMode: "bearer",
  requireBridge: true,
  getBearerToken() {
    reads++;
    return session;
  },
  setBearerToken(v) {
    writes++;
    session = v;
  },
};
configureDaydreamSdk(config);
await assert.rejects(apiFetch(me));
assert.equal(reads, 0);
assert(!passkeyAvailable("capacitor:"));
const answer = (value, headers = {}) => ({
  status: 200,
  headers: { "content-type": "application/json", ...headers },
  body: new TextEncoder().encode(value).buffer,
});
let handler = () => answer(json(1));
const nativeA = { origin: "https://a.invalid", headerName: "X-App", connectionGeneration: 1 };
const nativeB = { origin: "https://b.invalid", headerName: "X-App", connectionGeneration: 2 };
const boundA = "https://a.invalid\nx-app\n1";
let connection = nativeA;
let rejected = 0;
const native = {
  supportsExpectedConnection: true,
  getConnectionInfo: () => connection,
  isGateReady: () => true,
  request(req) {
    const expected = req.expectedConnection;
    const target = connection;
    if (
      !this.isGateReady() ||
      expected?.connectionGeneration !== target.connectionGeneration ||
      expected.origin !== target.origin ||
      expected.headerName !== target.headerName.toLowerCase()
    ) {
      rejected++;
      return { code: "CONNECTION_CHANGED" };
    }
    calls++;
    return handler(req, target);
  },
};
function freshStore() {
  const store = {
    getItem(k) {
      return this[k] ?? null;
    },
    setItem(k, v) {
      this[k] = v;
    },
    removeItem(k) {
      delete this[k];
    },
  };
  window.sessionStorage = store;
  return store;
}
globalThis.window = { __DAYDREAM_BRIDGE__: native };
freshStore().setItem("dh_session_binding", boundA);
configureDaydreamSdk(config);
for (const url of [
  "https://foreign.invalid/api/v1/auth/me",
  "//foreign.invalid/api/",
  "/account",
  "/api/../x",
  "/api/%2e%2e/x",
  "/api/%2Ffoo",
  "/api/\\other",
])
  await assert.rejects(apiFetch(url));
assert.equal(calls, 0);
assert.equal(reads, 0);
assert.equal(await apiFetch(me), 1);
handler = () =>
  answer(JSON.stringify({ ok: true, data: [1], meta: { hasMore: false, nextCursor: null } }));
assert.deepEqual((await apiFetchPaginated("/api/v1/social/feed")).data, [1]);
handler = (req) => {
  assert.equal(req.path, "/api/v1/files/upload");
  assert.equal(req.method, "POST");
  assert.equal(req.headers.authorization, "Bearer old");
  assert.match(req.headers["content-type"], /^multipart\/form-data; boundary=/);
  assert(new TextDecoder().decode(req.body).includes("sample"));
  return answer(json({ id }));
};
const form = new FormData();
form.set("file", new Blob(["sample"]), "f.txt");
assert.equal((await apiFetch("/api/v1/files/upload", { method: "POST", body: form })).id, id);
for (const mime of ["text/plain", "application/json", "image/webp", "application/pdf"]) {
  handler = () => answer("sample", { "content-type": mime, "x-daydream-file": id });
  assert.equal(await (await authenticatedBlob(file)).text(), "sample");
  assert(!isGateLocked());
}
handler = () => ({
  ...answer(JSON.stringify({ ok: false, error: { code: "FORBIDDEN_ROLE", message: "denied" } })),
  status: 403,
});
for (const read of [
  () => apiFetch(me),
  () => apiFetchPaginated(me),
  () => authenticatedBlob(file),
]) {
  await assert.rejects(read(), { name: "DaydreamApiError", code: "FORBIDDEN_ROLE", status: 403 });
  assert.equal(isGateLocked(), false);
}

const badResponses = [
  ...[204, 205, 304].map((status) => [
    String(status),
    () => ({
      status,
      headers: { "content-type": "image/webp", "x-daydream-file": id },
      body: new ArrayBuffer(0),
    }),
  ]),
  ["HTML", () => answer("public", { "content-type": "text/html" })],
  ["missing envelope", () => answer('{"data":"public"}')],
  ["not a response", () => null],
  ["invalid status", () => ({ ...answer(json(1)), status: 600 })],
  ["invalid headers", () => answer(json(1), { "bad name": "x" })],
  ["invalid body", () => ({ ...answer(json(1)), body: json(1) })],
  [
    "bridge rejected",
    async () => {
      throw new Error("bridge failure");
    },
  ],
];
for (const [name, respond] of badResponses) {
  for (const read of [
    () => apiFetch(me),
    () => apiFetchPaginated(me),
    () => authenticatedBlob(file),
  ]) {
    configureDaydreamSdk(config);
    handler = respond;
    calls = reads = 0;
    await assert.rejects(read(), /平台连接已锁定/, name);
    assert.equal(isGateLocked(), true, name);
    assert.equal(calls, 1, name);
    assert.equal(reads, 1, name);
    await assert.rejects(apiFetch("/api/v1/members/me", { method: "PATCH", body: "{}" }), /已锁定/);
    assert.equal(calls, 1, name);
    assert.equal(reads, 1, name);
  }
}
console.log("Bridge mismatches locked before retry:", badResponses.length * 3);

// Hold the reply until the bridge has actually accepted this request.
async function dispatch(start) {
  const controller = new AbortController();
  const accepted = Promise.withResolvers();
  const reply = Promise.withResolvers();
  handler = (request) => {
    accepted.resolve(request);
    return reply.promise;
  };
  const response = start(controller.signal);
  const request = await accepted.promise;
  return { controller, request, response, reply };
}

for (const read of [apiFetch, apiFetchPaginated]) {
  configureDaydreamSdk(config);
  calls = reads = 0;
  await assert.rejects(read(me, { signal: AbortSignal.abort() }), { name: "AbortError" });
  assert.deepEqual([reads, calls, isGateLocked()], [0, 0, false]);
  for (const [name, respond] of badResponses) {
    for (const stale of [false, true]) {
      configureDaydreamSdk(config);
      calls = reads = 0;
      const { controller, response, reply } = await dispatch((signal) => read(me, { signal }));
      if (stale) clearLocalSession();
      else controller.abort();
      reply.resolve(respond());
      await assert.rejects(response, stale ? /会话已变更/ : { name: "AbortError" }, name);
      assert.deepEqual([isGateLocked(), reads, calls], [!stale, 1, 1], name);
      handler = () => answer(json(1));
      const retry = apiFetch("/api/v1/members/me", { method: "PATCH", body: "{}" });
      if (stale) assert.equal(await retry, 1);
      else await assert.rejects(retry, /已锁定/, name);
      assert.deepEqual([reads, calls], stale ? [2, 2] : [1, 1], name);
    }
  }
}
for (const start of [
  (signal) => apiFetch(me, { signal }),
  (signal) => apiFetchPaginated("/api/v1/social/feed", { signal }),
  (signal) => apiFetch("/api/v1/auth/login", { method: "POST", signal }),
]) {
  configureDaydreamSdk(config);
  session = "current";
  const { controller, response, reply } = await dispatch(start);
  controller.abort();
  reply.resolve(
    answer(JSON.stringify({ ok: true, data: [], meta: { hasMore: false } }), {
      "x-daydream-session-token": "cancelled",
    }),
  );
  await assert.rejects(response, { name: "AbortError" });
  assert.equal(isGateLocked(), false);
  assert.equal(session, "current");
}
console.log("Bridge cancellation and stale-session mismatch checks:", badResponses.length * 4);

const login = "/api/v1/auth/login";
const verify = "/api/v1/auth/passkey/verify-authentication";
const signIns = [login, "/api/v1/auth/register-with-invite", verify];
const interruptions = ["pre-abort", "encoding", "dispatched", "denied"];
const signIn = (path, signal) => apiFetch(path, { method: "POST", body: "{}", signal });
const withToken = (value) => answer(json({}), { "x-daydream-session-token": value });

async function interruptSignIn(path, phase) {
  const before = { calls, writes, session };
  if (phase === "pre-abort" || phase === "encoding") {
    const controller = new AbortController();
    if (phase === "pre-abort") controller.abort();
    const response = signIn(path, controller.signal);
    controller.abort();
    await assert.rejects(response, { name: "AbortError" });
    assert.equal(calls, before.calls);
  } else {
    const { controller, response, reply } = await dispatch((signal) => signIn(path, signal));
    if (phase === "denied") {
      reply.resolve({
        ...answer(
          JSON.stringify({ ok: false, error: { code: "UNAUTHORIZED", message: "denied" } }),
        ),
        status: 401,
      });
      await assert.rejects(response, { name: "DaydreamApiError", status: 401 });
    } else {
      controller.abort();
      reply.resolve(withToken("cancelled"));
      await assert.rejects(response, { name: "AbortError" });
    }
    assert.equal(calls, before.calls + 1);
  }
  assert.deepEqual([session, writes, isGateLocked()], [before.session, before.writes, false]);
}

for (const path of signIns) {
  for (const phase of interruptions) {
    for (const read of [apiFetch, apiFetchPaginated]) {
      for (const cancel of [false, true]) {
        configureDaydreamSdk(config);
        session = "member";
        const { controller, response, reply } = await dispatch((signal) => read(me, { signal }));
        if (cancel) controller.abort();
        await interruptSignIn(path, phase);
        reply.resolve(answer("public", { "content-type": "text/html" }));
        await assert.rejects(response, cancel ? { name: "AbortError" } : /已锁定/);
        assert(isGateLocked());
        const before = [reads, calls];
        await assert.rejects(apiFetch("/api/v1/members/me", { method: "PATCH" }), /已锁定/);
        assert.deepEqual([reads, calls], before);
      }
    }
  }
}
console.log(
  "Gate mismatches across interrupted sign-ins:",
  signIns.length * interruptions.length * 4,
);

// A same-session response can still deliver data without permission to renew.
for (const phase of interruptions) {
  configureDaydreamSdk(config);
  session = "member";
  const pending = await dispatch(() => apiFetch(me));
  await interruptSignIn(login, phase);
  pending.reply.resolve(withToken("renewed"));
  assert.deepEqual(await pending.response, {});
  assert.equal(session, phase === "pre-abort" ? "renewed" : "member");
}
configureDaydreamSdk(config);
const older = await dispatch(() => apiFetch(me));
handler = () => withToken("latest");
await apiFetch(me);
older.reply.resolve(withToken("older"));
await older.response;
assert.equal(session, "latest");

for (const firstFinishesFirst of [false, true]) {
  session = "member";
  const first = await dispatch(() => signIn(login));
  const second = await dispatch(() => signIn(verify));
  if (firstFinishesFirst) {
    first.reply.resolve(withToken("superseded"));
    await assert.rejects(first.response, /已被取代/);
    assert.equal(session, "member");
  }
  second.reply.resolve(withToken("latest"));
  await second.response;
  if (!firstFinishesFirst) {
    first.reply.resolve(withToken("superseded"));
    await assert.rejects(first.response, /会话已变更/);
  }
  assert.equal(session, "latest");
}

const options = "/api/v1/auth/passkey/generate-authenticate-options";
const challengeHeader = "x-daydream-passkey-challenge";
const oldOptions = await dispatch(() => apiFetch(options));
handler = () => answer(json({}), { [challengeHeader]: "current" });
await apiFetch(options);
oldOptions.reply.resolve(answer(json({}), { [challengeHeader]: "old" }));
await oldOptions.response;
const cancelled = await dispatch((signal) => apiFetch(options, { signal }));
cancelled.controller.abort();
cancelled.reply.resolve(answer(json({}), { [challengeHeader]: "cancelled" }));
await assert.rejects(cancelled.response, { name: "AbortError" });
const verification = await dispatch(() => signIn(verify));
assert.equal(verification.request.headers[challengeHeader], "current");
verification.reply.resolve(withToken("verified"));
await verification.response;
assert.equal(session, "verified");

configureDaydreamSdk(config);
let resume;
handler = () =>
  new Promise((r) => {
    resume = r;
  });
const late = apiFetch(me);
await tick();
handler = () => answer(json({}), { "x-daydream-session-token": "new" });
await apiFetch("/api/v1/auth/login", { method: "POST" });
resume(answer(json({}), { "x-daydream-session-token": "stale" }));
await assert.rejects(late);
assert.equal(session, "new");
handler = () =>
  new Promise((r) => {
    resume = r;
  });
const lateLogout = apiFetch(me);
await tick();
handler = () => {
  throw new Error("offline");
};
await assert.rejects(apiFetch("/api/v1/auth/logout", { method: "POST" }));
assert.equal(session, null);
resume(answer(json({}), { "x-daydream-session-token": "revived" }));
await assert.rejects(lateLogout);
assert.equal(session, null);
const origin = "https://suite.invalid";
const variant = `${origin}${file}?v=1`;
const otherId = "11234567-89ab-4cde-8fab-0123456789ab";
const otherFile = `/api/v1/files/${otherId}`;
configureDaydreamSdk({ ...config, apiBaseUrl: origin });
calls = reads = 0;
for (const path of [`https://foreign.invalid${file}`, `${file}/extra`, me]) {
  assert.throws(() => retainAuthenticatedAsset(path, () => {}));
  assert.throws(() => invalidateAuthenticatedAsset(path));
}
assert.equal(calls, 0);
assert.equal(reads, 0);
function imageReply(fileId) {
  return answer("sample", { "content-type": "image/webp", "x-daydream-file": fileId });
}
function retain(path) {
  const values = [];
  const release = retainAuthenticatedAsset(path, (v) => values.push(v));
  return { values, release, current: () => values.at(-1) };
}
const deleteFile = (signal) => apiFetch(variant, { method: "DELETE", signal });
const deleted = () => answer(json({ deleted: true }), { "x-daydream-session-token": "renewed" });
const assetCases = ["invalidate", "login", "logout"].map((action) => ({ action }));
for (const action of ["delete", "cancel-delete"]) {
  assetCases.push({ action });
  for (const path of signIns) {
    for (const phase of interruptions) assetCases.push({ action, path, phase });
  }
}
for (const { action, path, phase } of assetCases) {
  for (const pending of [false, true]) {
    configureDaydreamSdk({ ...config, apiBaseUrl: origin });
    session = "member";
    const delayed = [];
    handler = ({ method, path }) => {
      if (method === "POST") return answer(json({}), { "x-daydream-session-token": "next" });
      if (path === otherFile) return imageReply(otherId);
      if (pending) return new Promise((resolve) => delayed.push(resolve));
      return imageReply(id);
    };
    const unrelated = retain(otherFile);
    const first = retain(variant);
    const second = retain(file);
    const third = retain(`/api/v1/files/${id.toUpperCase()}?v=2`);
    await tick();
    const oldUrl = first.current();
    const otherUrl = unrelated.current();
    assert(resolveObjectURL(otherUrl));
    if (pending) assert.equal(delayed.length, 1);
    else {
      assert(resolveObjectURL(oldUrl));
      assert.equal(second.current(), oldUrl);
      assert.equal(third.current(), oldUrl);
    }
    third.release();
    if (!pending) assert(resolveObjectURL(oldUrl));
    if (action === "delete" || action === "cancel-delete") {
      const { controller, request, response, reply } = await dispatch((signal) =>
        apiFetch(pending ? file : variant, { method: "DELETE", signal }),
      );
      assert.equal(request.method, "DELETE");
      if (action === "cancel-delete") controller.abort();
      if (phase) {
        await interruptSignIn(path, phase);
        assert.equal(first.current(), oldUrl);
        if (oldUrl) assert(resolveObjectURL(oldUrl));
      }
      reply.resolve(deleted());
      if (controller.signal.aborted) await assert.rejects(response, { name: "AbortError" });
      else assert.deepEqual(await response, { deleted: true });
      const fenced = phase && phase !== "pre-abort";
      assert.equal(session, controller.signal.aborted || fenced ? "member" : "renewed");
      assert.equal(isGateLocked(), false);
    }
    if (action === "invalidate") invalidateAuthenticatedAsset(`${file}?v=3`);
    if (action === "login") await apiFetch("/api/v1/auth/login", { method: "POST" });
    if (action === "logout") clearLocalSession();
    assert.equal(first.current(), null);
    assert.equal(second.current(), null);
    if (oldUrl) assert.equal(resolveObjectURL(oldUrl), undefined);
    const changedSession = action === "login" || action === "logout";
    assert.equal(unrelated.current(), changedSession ? null : otherUrl);
    assert.equal(!!resolveObjectURL(otherUrl), !changedSession);
    const before = [[...first.values], [...second.values]];
    handler = () => imageReply(id);
    const replacement = retain(file);
    await tick();
    const freshUrl = replacement.current();
    for (const complete of delayed) complete(imageReply(id));
    await tick();
    assert.deepEqual([first.values, second.values], before);
    assert.equal(first.current(), null);
    first.release();
    second.release();
    assert.equal(replacement.current(), freshUrl);
    assert(resolveObjectURL(freshUrl));
    replacement.release();
    unrelated.release();
    assert.equal(resolveObjectURL(freshUrl), undefined);
    assert.equal(resolveObjectURL(otherUrl), undefined);
  }
}
console.log("Asset lifecycle: 8/8 plus cancelled DELETE with complete and pending GET: 2/2");
console.log("Confirmed DELETE across interrupted sign-ins:", (assetCases.length - 5) * 2);

// Actual changes isolate delayed results, including a DELETE of the same file ID.
for (const change of [...signIns, "reconfigure", "logout"]) {
  configureDaydreamSdk({ ...config, apiBaseUrl: origin });
  session = "member";
  const staleRead = await dispatch(() => apiFetch(me));
  const staleDelete = await dispatch(deleteFile);
  handler = () => withToken("new-member");
  if (change === "reconfigure") {
    configureDaydreamSdk({ ...config, apiBaseUrl: origin });
    session = "new-member";
  } else if (change === "logout") {
    await apiFetch("/api/v1/auth/logout", { method: "POST" });
  } else await signIn(change);
  handler = () => imageReply(id);
  const fresh = retain(file);
  await tick();
  const url = fresh.current();
  staleRead.reply.resolve(answer("public", { "content-type": "text/html" }));
  await assert.rejects(staleRead.response, /会话已变更/);
  staleDelete.reply.resolve(deleted());
  await assert.rejects(staleDelete.response, /会话已变更/);
  assert.equal(isGateLocked(), false);
  assert.equal(session, change === "logout" ? null : "new-member");
  assert.equal(fresh.current(), url);
  assert(resolveObjectURL(url));
  fresh.release();
}

for (const cancel of [false, true]) {
  for (const status of [403, 404, 500, "rejected", "invalid"]) {
    configureDaydreamSdk({ ...config, apiBaseUrl: origin });
    handler = () => imageReply(id);
    const first = retain(file);
    const second = retain(variant);
    await tick();
    const url = first.current();
    assert(resolveObjectURL(url));
    const { controller, response, reply } = await dispatch(deleteFile);
    if (cancel) controller.abort();
    const mismatch = typeof status !== "number";
    if (status === "rejected") reply.reject(new Error("offline"));
    else if (status === "invalid") reply.resolve(answer(json({ deleted: false })));
    else
      reply.resolve({
        ...answer(
          JSON.stringify({ ok: false, error: { code: "FORBIDDEN_ROLE", message: "denied" } }),
        ),
        status,
      });
    const failure = mismatch ? /已锁定/ : { name: "DaydreamApiError", status };
    await assert.rejects(response, cancel ? { name: "AbortError" } : failure);
    assert.equal(isGateLocked(), mismatch);
    assert.equal(first.current(), url);
    assert.equal(second.current(), url);
    assert(resolveObjectURL(url));
    first.release();
    second.release();
  }

  configureDaydreamSdk({ ...config, apiBaseUrl: origin });
  const { controller, response, reply } = await dispatch(deleteFile);
  if (cancel) controller.abort();
  clearLocalSession();
  handler = () => imageReply(id);
  const fresh = retain(file);
  await tick();
  const freshUrl = fresh.current();
  reply.resolve(deleted());
  await assert.rejects(response, /会话已变更/);
  assert.equal(fresh.current(), freshUrl);
  assert(resolveObjectURL(freshUrl));
  assert.equal(session, null);
  assert.equal(isGateLocked(), false);
  fresh.release();
}
console.log("Failed or unconfirmed DELETE preserved images: 10/10, stale DELETE isolated: 2/2");
globalThis.window = undefined;
const original = fetch;
try {
  for (const outcome of ["network", "interrupted", "confirmed"]) {
    configureDaydreamSdk({ ...config, requireBridge: false, apiBaseUrl: origin });
    session = "member";
    const controller = new AbortController();
    globalThis.fetch = async (_url, init) => {
      const reply = init.method === "DELETE" ? deleted() : imageReply(id);
      if (init.method === "DELETE") {
        if (outcome === "network") throw new TypeError("offline");
        controller.abort();
        if (outcome === "interrupted") {
          reply.body = new ReadableStream({ start: (stream) => stream.error(init.signal.reason) });
        }
      }
      return new Response(reply.body, { headers: reply.headers });
    };
    const ref = retain(file);
    await tick();
    const url = ref.current();
    assert(resolveObjectURL(url));
    const error = outcome === "network" ? TypeError : { name: "AbortError" };
    await assert.rejects(deleteFile(controller.signal), error);
    assert.equal(ref.current(), outcome === "confirmed" ? null : url);
    assert.equal(!!resolveObjectURL(url), outcome !== "confirmed");
    assert.equal(isGateLocked(), false);
    assert.equal(session, "member");
    ref.release();
  }
} finally {
  globalThis.fetch = original;
}
console.log("Fetch DELETE: network failure, interrupted body and confirmed deletion passed");
let redirected = 0;
const server = createServer((req, res) => {
  if (req.url === "/target") redirected++;
  res.writeHead(Number(req.url.split("/").pop()) || 200, { location: "/target" });
  res.end();
});
server.listen(testPort(40), "127.0.0.1");
await once(server, "listening");
try {
  const url = `http://127.0.0.1:${server.address().port}`;
  configureDaydreamSdk({ ...config, requireBridge: false, apiBaseUrl: url });
  session = "test";
  globalThis.fetch = (path, init) => {
    assert.equal(init.credentials, "omit");
    assert.equal(init.redirect, "error");
    return original(path, init);
  };
  for (const code of [301, 302, 307, 308]) await assert.rejects(apiFetch(`/api/${code}`));
  assert.equal(redirected, 0);
} finally {
  globalThis.fetch = original;
  server.close();
}
console.log(
  "SDK bridge, JSON, pages, multipart, four Blob types, fallback, auth and image races, redirect targets=0",
);

globalThis.window = { __DAYDREAM_BRIDGE__: native };
freshStore().setItem("dh_session_binding", boundA);
const {
  openBridgeConnectionSettingsAndReset: settings,
  readBridgeConnectionInfo: info,
  scopeHeaders,
} = await import("../packages/sdk/dist/host.js");
const sdk = await import("../packages/sdk/dist/index.js");
for (const name of [
  "apiFetch",
  "clearLocalSession",
  "configureDaydreamSdk",
  "authenticatedBlob",
  "useHostShellFileUpload",
])
  assert(!(name in sdk));
for (const name of ["useSocialActions", "useFileUpload", "useMiniAppKV", "useMiniAppCollection"])
  assert.throws(() => sdk[name]("other", { appSlug: "target" }));
const partitionKey = `sbx-${"a".repeat(32)}`;
const partitionOptions = { callerScope: partitionKey, sandboxGeneration: 4 };
const opId = crypto.randomUUID();
const clearPath = `/api/v1/storage/sandbox/probe?expectedGeneration=4&opId=${opId}`;
const clearHeaders = scopeHeaders(partitionOptions);
for (const [path, method] of [
  ["/api/v1/plugins/registry", "GET"],
  ["/api/v1/plugins/probe/bundle", "GET"],
  ["/api/v1/sandbox/partitions/probe", "POST"],
  [clearPath, "DELETE"],
]) {
  const invoke = (signal) => apiFetch(path, { method, signal, headers: clearHeaders });
  configureDaydreamSdk(config);
  calls = reads = 0;
  await assert.rejects(invoke(AbortSignal.abort()), { name: "AbortError" });
  assert.deepEqual([reads, calls], [0, 0]);
  for (const delayed of [false, true]) {
    configureDaydreamSdk(config);
    const run = await dispatch(invoke);
    if (delayed) run.controller.abort();
    run.reply.resolve({ ...answer(""), status: 205 });
    await assert.rejects(run.response);
    assert(isGateLocked());
  }
}
for (const headerName of [
  "authorization",
  "X-Internal-Proxy-Secret",
  "cookie",
  "X-Forwarded-For",
  "X-Daydream-Caller-Scope",
  "bad field",
]) {
  native.getConnectionInfo = () => ({ ...nativeA, headerName });
  assert.equal(await info(), null);
}
native.getConnectionInfo = () => ({
  origin: "https://example.org",
  headerName: "X-App",
  value: "hidden",
  connectionGeneration: 1,
});
assert.deepEqual(await info(), {
  origin: "https://example.org",
  headerName: "x-app",
  connectionGeneration: 1,
});
for (const origin of [
  "http://example.org",
  "https://example.org/",
  "https://u@example.org",
  "https://example.org?x",
]) {
  native.getConnectionInfo = () => ({ ...nativeA, origin });
  assert.equal(await info(), null);
}
native.getConnectionInfo = () => connection;
for (const outcome of [
  "cancelled",
  "updated",
  true,
  false,
  undefined,
  "exception",
  "retained",
  "unknown",
  "notReady",
  "throw",
  "noCheck",
]) {
  connection = nativeA;
  freshStore().setItem("dh_session_binding", boundA);
  configureDaydreamSdk({
    ...config,
    setBearerToken: (v) => {
      if (outcome === "throw") throw Error("secret");
      if (outcome !== "retained") session = v;
    },
    getBearerToken: () => {
      reads++;
      return outcome === "unknown" ? undefined : session;
    },
  });
  native.isGateReady = () => true;
  session = "old";
  const panel = Promise.withResolvers();
  native.openConnectionSettings = () => panel.promise;
  const inFlight = await dispatch((signal) => apiFetch(me, { signal }));
  const queued = apiFetch(me, { method: "PATCH", body: "{}" });
  const pending = settings();
  calls = reads = 0;
  await assert.rejects(settings());
  await assert.rejects(queued);
  await assert.rejects(apiFetch(me));
  inFlight.reply.resolve(answer(json({}), { "x-daydream-session-token": "late" }));
  await assert.rejects(inFlight.response);
  assert.deepEqual([reads, calls, session], [0, 0, "old"]);
  if (outcome !== "cancelled" && outcome !== false) connection = nativeB;
  if (outcome === "notReady") native.isGateReady = () => false;
  if (outcome === "noCheck") native.isGateReady = undefined;
  if (outcome === "exception") panel.reject(Error("secret"));
  else
    panel.resolve(
      outcome === "updated" || outcome === "cancelled"
        ? { status: outcome }
        : typeof outcome === "string"
          ? true
          : outcome,
    );
  if (outcome === true || outcome === "updated") {
    assert.deepEqual(await pending, { updated: true });
    assert.equal(session, null);
    handler = (r) => {
      assert(!r.headers.authorization);
      return answer(json({}));
    };
    await apiFetch(me);
  } else if (outcome === "cancelled" || outcome === false) {
    assert.deepEqual(await pending, { updated: false });
    assert(!isGateLocked());
    assert.equal(session, "old");
  } else {
    await assert.rejects(pending, /锁定/);
    assert(isGateLocked());
  }
}
native.isGateReady = () => true;
native.openConnectionSettings = async () => false;
await assert.rejects(settings());
assert(isGateLocked());
native.openConnectionSettings = async () => {
  connection = { ...nativeA, connectionGeneration: 3 };
  return true;
};
await settings();
assert(!isGateLocked());
let leaks = 0;
for (const mode of [
  "exception",
  "undefined",
  "interrupted",
  "retained",
  "updated",
  "cancelled",
  "falseCancel",
  "changed",
  "header",
  "info",
  "unready",
  "missing",
  "write",
  "read",
  "legacy",
]) {
  const store = freshStore();
  connection = nativeA;
  let opened = 0;
  const storageConfig = {
    ...config,
    hasBearerToken: () => "dh_session" in store,
    getBearerToken: () => store.getItem("dh_session"),
    setBearerToken: (v) => (v ? store.setItem("dh_session", v) : store.removeItem("dh_session")),
  };
  native.getConnectionInfo = () => connection;
  native.isGateReady = () => true;
  native.openConnectionSettings = async () => {
    opened++;
    assert(store.getItem("dh_connection_pending"));
    if (mode === "cancelled") return false;
    connection = nativeB;
    if (mode === "exception") throw Error();
    if (mode === "interrupted") return new Promise(() => {});
    if (mode === "undefined" || mode === "missing") return;
    if (mode === "falseCancel") return { status: "cancelled" };
    return true;
  };
  configureDaydreamSdk(storageConfig);
  handler = () => answer(json({}), { "x-daydream-session-token": "A" });
  await apiFetch("/api/v1/auth/login", { method: "POST" });
  assert.equal(store.getItem("dh_session"), "A");
  assert.equal(store.getItem("dh_session_binding"), boundA);
  handler = (r) => {
    if (connection !== nativeA && r.headers.authorization === "Bearer A") leaks++;
    return answer(json(r.headers.authorization ?? "none"));
  };
  if (mode === "changed") connection = nativeB;
  else if (mode === "header") connection = { ...nativeA, headerName: "X-Other" };
  else if (mode === "legacy") store.removeItem("dh_session_binding");
  else if (mode === "info")
    native.getConnectionInfo = () => {
      throw Error();
    };
  else if (mode === "unready") native.isGateReady = () => false;
  else {
    if (mode === "retained") store.removeItem = () => {};
    if (mode === "write") store.setItem = () => {};
    if (mode === "read")
      store.getItem = () => {
        throw Error();
      };
    if (mode === "interrupted") {
      const interrupted = await import("../packages/sdk/dist/client.js?panel");
      interrupted.configureDaydreamSdk(storageConfig);
      void interrupted.openBridgeConnectionSettingsAndReset();
      await tick();
      assert.equal(opened, 1);
    } else if (mode === "cancelled" || mode === "updated") await settings();
    else await assert.rejects(settings());
    if (mode === "missing") native.openConnectionSettings = undefined;
    if (mode === "read" || mode === "write") {
      assert.equal(opened, 0);
      assert(isGateLocked());
      continue;
    }
  }
  configureDaydreamSdk(storageConfig);
  calls = 0;
  if (mode === "updated" || mode === "cancelled") {
    assert.equal(await apiFetch(me), mode === "updated" ? "none" : "Bearer A");
    assert.equal(store.getItem("dh_connection_pending"), null);
  } else {
    await assert.rejects(apiFetch(me));
    await assert.rejects(apiFetch("/api/v1/plugins/registry"));
    assert(isGateLocked());
    assert.equal(calls, 0, mode);
  }
}
assert.equal(leaks, 0);
console.log("Native settings / reload: old credentials at new destination", leaks);
// Recheck both the binding and readiness after the erase was actually observed.
for (const fault of ["unchangedGeneration", "changedDuringErase", "unreadyAfterErase"]) {
  const store = freshStore();
  store.setItem("dh_session_binding", boundA);
  connection = nativeA;
  session = "old";
  let ready = true;
  native.isGateReady = () => ready;
  native.getConnectionInfo = () => connection;
  native.openConnectionSettings = async () => {
    connection =
      fault === "unchangedGeneration" ? { ...nativeB, connectionGeneration: 1 } : nativeB;
    return true;
  };
  configureDaydreamSdk({
    ...config,
    getBearerToken() {
      assert.equal(session, null);
      if (fault === "changedDuringErase") connection = { ...nativeA, connectionGeneration: 3 };
      if (fault === "unreadyAfterErase") ready = false;
      return session;
    },
  });
  await assert.rejects(settings(), /锁定/);
  assert(isGateLocked() && store.getItem("dh_connection_pending"));
  assert.equal(session, null);
  calls = 0;
  await assert.rejects(apiFetch(me));
  assert.equal(calls, 0);
}
// Old clients and unbound credentials must fail before the credential getter runs.
native.openConnectionSettings = undefined;
native.isGateReady = () => true;
connection = nativeA;
const incompatible = [
  { supportsExpectedConnection: undefined },
  { supportsExpectedConnection: false },
  { getConnectionInfo: undefined },
  { isGateReady: undefined },
  ...[undefined, null, 0, -1, 1.5, "1", Number.MAX_SAFE_INTEGER + 1].map(
    (connectionGeneration) => ({
      getConnectionInfo: () => ({ ...nativeA, connectionGeneration }),
    }),
  ),
];
const host = await import("../packages/sdk/dist/host.js");
for (const overrides of incompatible) {
  window.__DAYDREAM_BRIDGE__ = { ...native, ...overrides };
  freshStore().setItem("dh_session_binding", boundA);
  configureDaydreamSdk({ ...config, requireBridge: false });
  session = "old";
  calls = reads = 0;
  await assert.rejects(apiFetch(me), /升级/);
  assert(host.bridgeNeedsUpgrade() && isGateLocked());
  assert.deepEqual([calls, reads, session], [0, 0, null]);
}
window.__DAYDREAM_BRIDGE__ = native;
native.getConnectionInfo = () => connection;
for (const binding of [
  null,
  "https://a.invalid\nx-app",
  boundA.replace("x-app", "other"),
  boundA.replace("a.invalid", "b.invalid"),
  boundA.replace("1", "2"),
]) {
  const store = freshStore();
  if (binding) store.setItem("dh_session_binding", binding);
  configureDaydreamSdk({ ...config, hasBearerToken: () => true });
  session = "old";
  calls = reads = 0;
  await assert.rejects(apiFetch(me), /锁定/);
  assert.deepEqual([calls, reads, session], [0, 0, null]);
}

// Switch between a captured snapshot and native acceptance, including A -> B -> A.
for (const target of [nativeB, { ...nativeA, connectionGeneration: 3 }]) {
  connection = nativeA;
  freshStore().setItem("dh_session_binding", boundA);
  const snapshot = Promise.withResolvers();
  native.getConnectionInfo = () => snapshot.promise;
  configureDaydreamSdk(config);
  session = "old";
  calls = rejected = 0;
  const pending = apiFetch(me);
  connection = target;
  snapshot.resolve(nativeA);
  await assert.rejects(pending, /锁定/);
  assert.deepEqual([calls, rejected, session, isGateLocked()], [0, 1, null, true]);
}
native.getConnectionInfo = () => connection;
for (const stale of [false, true]) {
  connection = nativeA;
  freshStore().setItem("dh_session_binding", boundA);
  configureDaydreamSdk(config);
  session = "old";
  const pending = await dispatch(() => apiFetch(me));
  if (stale) {
    handler = () => withToken("new");
    await apiFetch(login, { method: "POST" });
  }
  pending.reply.reject({ code: "CONNECTION_CHANGED" });
  await assert.rejects(pending.response);
  assert.equal(isGateLocked(), !stale);
  assert.equal(session, stale ? "new" : null);
}
console.log(
  "Native admission: incompatible",
  incompatible.length,
  "invalid bindings 5, stale targets 2, change errors 2",
);

connection = nativeA;
native.isGateReady = () => true;
native.getConnectionInfo = () => connection;
freshStore().setItem("dh_session_binding", boundA);
configureDaydreamSdk(config);
let authorized = true;
handler = (req) => {
  if (req.headers["x-daydream-caller-scope"] === "formal" && authorized) return imageReply(id);
  return {
    status: 403,
    headers: { "content-type": "application/json" },
    body: new TextEncoder().encode(
      JSON.stringify({ ok: false, error: { code: "FORBIDDEN_ROLE", message: "denied" } }),
    ).buffer,
  };
};
const formal = { callerScope: "formal" };
let loaded;
retainAuthenticatedAsset(
  file,
  (v) => {
    loaded = v;
  },
  formal,
);
await tick();
assert(resolveObjectURL(loaded));
const viewed = [];
for (const options of [
  { callerScope: "other" },
  ...Array(2).fill({ callerScope: partitionKey, sandboxGeneration: 4 }),
])
  retainAuthenticatedAsset(file, (v) => viewed.push(v), options);
await tick();
assert.deepEqual(viewed, [null, null, null]);
authorized = false;
retainAuthenticatedAsset(file, (v) => viewed.push(v), formal);
await tick();
assert.equal(viewed.at(-1), null);
assert.equal(loaded, null);
for (const switched of [false, true]) {
  configureDaydreamSdk(config);
  handler = (r) => imageReply(r.path === file ? id : otherId);
  const a = retain(file);
  const b = retain(otherFile);
  await tick();
  const urls = [a.current(), b.current()];
  assert(urls.every((u) => resolveObjectURL(u)));
  const clear = await dispatch((signal) =>
    apiFetch(clearPath, { method: "DELETE", signal, headers: clearHeaders }),
  );
  clear.controller.abort();
  if (switched) clearLocalSession();
  handler = () => imageReply(id);
  const again = retain(file);
  await tick();
  clear.reply.resolve(
    answer(
      json({
        cleared: true,
        targetSlug: "probe",
        partitionKey,
        generation: 5,
        deletedFileIds: [id, otherId],
      }),
    ),
  );
  await assert.rejects(clear.response);
  assert(urls.every((u) => !resolveObjectURL(u)));
  assert.equal(!!again.current(), switched);
  again.release();
}
console.log(
  "Four scoped endpoints, cancellation, generation receipts, cached authorization and settings passed",
);
