import assert from "node:assert/strict";
import { resolveObjectURL } from "node:buffer";
import { once } from "node:events";
import { createServer } from "node:http";
import { setImmediate as tick } from "node:timers/promises";
import {
  apiFetch,
  apiFetchBytes,
  apiFetchPaginated,
  apiFetchRawJson,
  authenticatedBlob,
  clearLocalSession,
  configureDaydreamSdk,
  createSocialActions,
  invalidateAuthenticatedAsset,
  isGateLocked,
  onSessionReset,
  passkeyAvailable,
  resolveApiUrl,
  resolveFileUrl,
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
let calls = 0;
let reads = 0;
let rejected = 0;
configureDaydreamSdk({ requireBridge: true });
await assert.rejects(apiFetch(me));
assert(!passkeyAvailable("capacitor:"));
const answer = (value, headers = {}) => ({
  status: 200,
  headers: { "content-type": "application/json", ...headers },
  body: new TextEncoder().encode(value).buffer,
});
let handler = () => answer(json(1));

const snapshot = (instanceId, connectionGeneration) => ({
  instanceId,
  connectionGeneration,
  authenticatedUserId: "member",
  profile: { instanceId, services: { platformOrigin: `https://${instanceId}.invalid` } },
});
const nativeA = snapshot("a", 1);
const nativeB = snapshot("b", 2);
let connection = nativeA;
const native = {
  bridgeVersion: 2,
  getConnectionSnapshot: async () => structuredClone(connection),
  async apiRequest(req) {
    if (req.expectedGeneration !== connection.connectionGeneration) {
      rejected++;
      throw { code: "CONNECTION_CHANGED" };
    }
    assert(!req.headers.authorization && !req.headers.cookie);
    calls++;
    reads++;
    const reply = await handler(
      {
        ...req,
        body: req.bodyBase64
          ? Uint8Array.from(Buffer.from(req.bodyBase64, "base64")).buffer
          : undefined,
      },
      connection,
    );
    if (reply == null) return reply;
    return {
      ...reply,
      bodyBase64:
        reply.body instanceof ArrayBuffer ? Buffer.from(reply.body).toString("base64") : undefined,
    };
  },
};
const config = { requireBridge: true, bridge: native };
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
  assert.equal(req.headers.authorization, undefined);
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

const structuralResponses = [
  [
    "304",
    () => ({
      status: 304,
      headers: { "content-type": "image/webp", "x-daydream-file": id },
      body: new ArrayBuffer(0),
    }),
  ],
  ["not a response", () => null],
  ["invalid status", () => ({ ...answer(json(1)), status: 600 })],
  ["invalid headers", () => answer(json(1), { "bad name": "x" })],
  ["invalid body", () => ({ ...answer(json(1)), body: json(1) })],
  [
    "protocol violation",
    async () => {
      throw { code: "PROTOCOL_VIOLATION" };
    },
  ],
  ["redirect", () => ({ ...answer(json(1)), status: 302 })],
  ["redirect status", () => ({ ...answer(json(1)), status: 308 })],
];
for (const [name, respond] of structuralResponses) {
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
console.log("Bridge structural violations locked before retry:", structuralResponses.length * 3);

const recoverableResponses = [
  [
    "204",
    () => ({
      status: 204,
      headers: { "content-type": "image/webp", "x-daydream-file": id },
      body: new ArrayBuffer(0),
    }),
    "SERVICE_UNAVAILABLE",
    204,
  ],
  [
    "205",
    () => ({
      status: 205,
      headers: { "content-type": "image/webp", "x-daydream-file": id },
      body: new ArrayBuffer(0),
    }),
    "SERVICE_UNAVAILABLE",
    205,
  ],
  ["HTML", () => answer("public", { "content-type": "text/html" }), "SERVICE_UNAVAILABLE", 200],
  ["missing envelope", () => answer('{"data":"public"}'), "SERVICE_UNAVAILABLE", 200],
  ["missing success data", () => answer('{"ok":true}'), "SERVICE_UNAVAILABLE", 200],
  ["missing error payload", () => answer('{"ok":false,"error":{}}'), "SERVICE_UNAVAILABLE", 200],
  [
    "bridge rejected",
    async () => {
      throw new Error("bridge failure");
    },
    "SERVICE_UNAVAILABLE",
    0,
  ],
  [
    "bridge forbidden",
    async () => {
      throw { code: "FORBIDDEN" };
    },
    "FORBIDDEN",
    0,
  ],
  [
    "secure storage unavailable",
    async () => {
      throw { code: "SECURE_STORAGE_UNAVAILABLE" };
    },
    "SECURE_STORAGE_UNAVAILABLE",
    0,
  ],
];
for (const [name, respond, code, status] of recoverableResponses) {
  for (const read of [() => apiFetch(me), () => apiFetchPaginated(me)]) {
    configureDaydreamSdk(config);
    handler = respond;
    calls = reads = 0;
    await assert.rejects(read(), { name: "DaydreamApiError", code, status }, name);
    assert.equal(isGateLocked(), false, name);
    assert.deepEqual([reads, calls], [1, 1], name);
    handler = (req) => {
      assert.equal(req.path, "/api/v1/members/me");
      assert.equal(req.method, "PATCH");
      return answer(json("ok"));
    };
    assert.equal(await apiFetch("/api/v1/members/me", { method: "PATCH", body: "{}" }), "ok", name);
    assert.equal(isGateLocked(), false, name);
  }
}
console.log("Recoverable protocol responses did not lock:", recoverableResponses.length * 2);

for (const status of [204, 205]) {
  configureDaydreamSdk(config);
  handler = () => ({
    status,
    headers: { "content-type": "image/webp", "x-daydream-file": id },
    body: new ArrayBuffer(0),
  });
  await assert.rejects(authenticatedBlob(file), {
    name: "DaydreamApiError",
    code: "SERVICE_UNAVAILABLE",
    status,
  });
  assert.equal(isGateLocked(), false);
  handler = () => imageReply(id);
  assert.equal(await (await authenticatedBlob(file)).text(), "sample");
  assert.equal(isGateLocked(), false);
}
for (const [name, respond] of [
  ["HTML asset", () => answer("public", { "content-type": "text/html" })],
  ["missing asset header", () => answer('{"data":"public"}')],
]) {
  configureDaydreamSdk(config);
  handler = respond;
  await assert.rejects(authenticatedBlob(file), /平台连接已锁定/, name);
  assert.equal(isGateLocked(), true, name);
}
console.log("File response header/MIME safety locks preserved");

const recoverableBridgeCodes = [
  "REQUEST_FORBIDDEN",
  "SERVICE_UNAVAILABLE",
  "TIMEOUT",
  "PAYLOAD_TOO_LARGE",
];
for (const code of recoverableBridgeCodes) {
  configureDaydreamSdk(config);
  calls = reads = 0;
  handler = async () => {
    throw { code };
  };
  await assert.rejects(apiFetch(me), { name: "DaydreamApiError", code, status: 0 });
  assert.equal(isGateLocked(), false, code);
  handler = (req) => {
    assert.equal(req.path, "/api/v1/members/me");
    assert.equal(req.method, "PATCH");
    return answer(json("ok"));
  };
  assert.equal(await apiFetch("/api/v1/members/me", { method: "PATCH", body: "{}" }), "ok");
  assert.equal(isGateLocked(), false, code);
}
console.log("Recoverable bridge errors preserved session:", recoverableBridgeCodes.length);

const resetOptions = [];
const stopResets = onSessionReset((options) => resetOptions.push(options));
const statusCases = [
  [400, "VALIDATION_FAILED"],
  [401, "AUTH_REQUIRED"],
  [403, "REQUEST_FORBIDDEN"],
  [404, "RESOURCE_NOT_FOUND"],
  [408, "TIMEOUT"],
  [409, "CONFLICT_VERSION"],
  [413, "PAYLOAD_TOO_LARGE"],
  [422, "VALIDATION_FAILED"],
  [429, "RATE_LIMITED"],
  [500, "SERVICE_UNAVAILABLE"],
  [502, "SERVICE_UNAVAILABLE"],
  [504, "TIMEOUT"],
];
for (const [status, code] of statusCases) {
  for (const envelope of [true, false]) {
    configureDaydreamSdk(config);
    resetOptions.length = 0;
    handler = () =>
      envelope
        ? {
            ...answer(JSON.stringify({ ok: false, error: { code, message: "mapped" } })),
            status,
          }
        : { ...answer("upstream failure", { "content-type": "text/plain" }), status };
    await assert.rejects(
      apiFetch(me),
      { name: "DaydreamApiError", code, status },
      `${status}/${envelope}`,
    );
    assert.equal(isGateLocked(), false, `${status}/${envelope}`);
    assert.deepEqual(
      resetOptions,
      status === 401 ? [{ wipeStorage: false }] : [],
      `${status}/${envelope}`,
    );
  }
}
console.log("Bridge HTTP status mapping and auth session clearing passed:", statusCases.length * 2);

{
  const originalFetch = globalThis.fetch;
  try {
    const fetched = [];
    let reply = {
      status: 200,
      headers: { "content-type": "application/json", "x-daydream-csrf": "csrf-1" },
      body: JSON.stringify({ ok: true, data: { ok: true } }),
    };
    globalThis.fetch = async (url, init) => {
      fetched.push({ url: String(url), method: init.method, headers: new Headers(init.headers) });
      return new Response(reply.body, { status: reply.status, headers: reply.headers });
    };
    configureDaydreamSdk({ apiBaseUrl: "https://suite.invalid" });
    resetOptions.length = 0;
    assert.deepEqual(await apiFetch(me), { ok: true });
    assert.equal(fetched.at(-1).headers.get("x-daydream-csrf"), null);
    reply = {
      status: 200,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ok: true, data: { updated: true } }),
    };
    assert.deepEqual(await apiFetch("/api/v1/members/me", { method: "PATCH", body: "{}" }), {
      updated: true,
    });
    assert.equal(fetched.at(-1).headers.get("x-daydream-csrf"), "csrf-1");
    reply = {
      status: 401,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ok: false, error: { code: "AUTH_REQUIRED", message: "expired" } }),
    };
    await assert.rejects(apiFetch("/api/v1/members/me", { method: "PATCH", body: "{}" }), {
      name: "DaydreamApiError",
      code: "AUTH_REQUIRED",
      status: 401,
    });
    assert.equal(isGateLocked(), false);
    assert.deepEqual(resetOptions, [{ wipeStorage: false }]);
    reply = {
      status: 403,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ok: false, error: { code: "FORBIDDEN_ROLE", message: "denied" } }),
    };
    await assert.rejects(apiFetch("/api/v1/members/me", { method: "PATCH", body: "{}" }), {
      name: "DaydreamApiError",
      code: "FORBIDDEN_ROLE",
      status: 403,
    });
    assert.equal(fetched.at(-1).headers.get("x-daydream-csrf"), null);
    assert.equal(isGateLocked(), false);
    reply = {
      status: 502,
      headers: { "content-type": "text/html" },
      body: "bad gateway",
    };
    await assert.rejects(apiFetch(me), {
      name: "DaydreamApiError",
      code: "SERVICE_UNAVAILABLE",
      status: 502,
    });
    assert.equal(isGateLocked(), false);
  } finally {
    globalThis.fetch = originalFetch;
  }
}
console.log("Browser CSRF/session/error mapping passed");

configureDaydreamSdk(config);
handler = (req) => {
  assert.equal(req.path, "/api/v1/meta/source");
  assert.equal(req.method, "GET");
  return answer(JSON.stringify({ name: "source", version: 1 }));
};
assert.deepEqual(await apiFetchRawJson("/api/v1/meta/source"), { name: "source", version: 1 });
assert.equal(isGateLocked(), false);
calls = reads = 0;
await assert.rejects(apiFetchRawJson("/api/v1/members/me"), {
  name: "DaydreamApiError",
  code: "SERVICE_UNAVAILABLE",
  status: 0,
});
assert.deepEqual([reads, calls], [0, 0]);
for (const [name, respond, code, status] of [
  [
    "invalid json",
    () => answer("not json", { "content-type": "text/plain" }),
    "SERVICE_UNAVAILABLE",
    0,
  ],
  ["null json", () => answer("null"), "SERVICE_UNAVAILABLE", 0],
  ["array json", () => answer("[]"), "SERVICE_UNAVAILABLE", 0],
  [
    "server failure",
    () => ({ ...answer("oops", { "content-type": "text/plain" }), status: 502 }),
    "SERVICE_UNAVAILABLE",
    502,
  ],
  [
    "no content",
    () => ({ status: 204, headers: {}, body: new ArrayBuffer(0) }),
    "SERVICE_UNAVAILABLE",
    204,
  ],
  ["unauthorized", () => ({ ...answer("{}"), status: 401 }), "AUTH_REQUIRED", 401],
]) {
  configureDaydreamSdk(config);
  resetOptions.length = 0;
  handler = respond;
  await assert.rejects(
    apiFetchRawJson("/api/v1/meta/source"),
    { name: "DaydreamApiError", code, status },
    name,
  );
  assert.equal(isGateLocked(), false, name);
  assert.deepEqual(resetOptions, status === 401 ? [{ wipeStorage: false }] : [], name);
}
stopResets();
console.log("Raw /meta/source success and recoverable failures passed");

configureDaydreamSdk(config);
calls = reads = 0;
const mediaHeaders = {
  "X-Daydream-Idempotency-Key": "media-upload_1",
  "X-Daydream-Media-Declare": "orig=1024;thumb=128",
};
handler = (req) => {
  assert.equal(req.path, "/api/v1/chat/media/upload");
  assert.equal(req.method, "POST");
  assert.equal(
    req.headers["x-daydream-idempotency-key"],
    mediaHeaders["X-Daydream-Idempotency-Key"],
  );
  assert.equal(req.headers["x-daydream-media-declare"], mediaHeaders["X-Daydream-Media-Declare"]);
  return answer(json({ uploaded: true }));
};
assert.equal(
  (
    await apiFetch("/api/v1/chat/media/upload", {
      method: "POST",
      headers: mediaHeaders,
      body: "{}",
    })
  ).uploaded,
  true,
);
assert.equal(isGateLocked(), false);
for (const [path, method, headers, body] of [
  [me, "GET", { "X-Daydream-Idempotency-Key": "media-upload_1" }],
  [me, "GET", { "X-Daydream-Media-Declare": "orig=1024;thumb=128" }],
  ["/api/v1/chat/media/upload", "GET", { "X-Daydream-Idempotency-Key": "media-upload_1" }],
  ["/api/v1/members/me", "POST", { "X-Daydream-Idempotency-Key": "media-upload_1" }, "{}"],
  ["/api/v1/chat/media/upload", "POST", { "X-Daydream-Idempotency-Key": "bad key!" }, "{}"],
  ["/api/v1/chat/media/upload", "POST", { "X-Daydream-Idempotency-Key": "a".repeat(101) }, "{}"],
  [
    "/api/v1/chat/media/upload",
    "POST",
    { "X-Daydream-Media-Declare": "orig=123456789;thumb=1" },
    "{}",
  ],
  [
    "/api/v1/chat/media/upload",
    "POST",
    { "X-Daydream-Media-Declare": "orig=1;thumb=123456" },
    "{}",
  ],
  ["/api/v1/chat/media/upload", "POST", { "X-Daydream-Media-Declare": "thumb=1;orig=1" }, "{}"],
]) {
  const beforeCalls = calls;
  await assert.rejects(
    apiFetch(path, { method, headers, ...(body !== undefined ? { body } : {}) }),
    /禁止保留请求头/,
  );
  assert.equal(calls, beforeCalls);
}
assert.equal(isGateLocked(), false);
console.log("Media upload bridge headers whitelisted: 10/10");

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
  for (const [name, respond] of structuralResponses) {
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
  for (const [name, respond] of recoverableResponses) {
    for (const stale of [false, true]) {
      configureDaydreamSdk(config);
      calls = reads = 0;
      const { controller, response, reply } = await dispatch((signal) => read(me, { signal }));
      if (stale) clearLocalSession();
      else controller.abort();
      reply.resolve(respond());
      await assert.rejects(response, stale ? /会话已变更/ : { name: "AbortError" }, name);
      assert.deepEqual([isGateLocked(), reads, calls], [false, 1, 1], name);
      handler = () => answer(json(1));
      assert.equal(await apiFetch("/api/v1/members/me", { method: "PATCH", body: "{}" }), 1, name);
      assert.deepEqual([reads, calls], [2, 2], name);
    }
  }
}
for (const start of [
  (signal) => apiFetch(me, { signal }),
  (signal) => apiFetchPaginated("/api/v1/social/feed", { signal }),
  (signal) => apiFetch("/api/v1/auth/login", { method: "POST", signal }),
]) {
  configureDaydreamSdk(config);
  const { controller, response, reply } = await dispatch(start);
  controller.abort();
  reply.resolve(answer(JSON.stringify({ ok: true, data: [], meta: { hasMore: false } })));
  await assert.rejects(response, { name: "AbortError" });
  assert.equal(isGateLocked(), false);
}
console.log(
  "Bridge cancellation and stale-session mismatch checks:",
  (structuralResponses.length + recoverableResponses.length) * 4,
);
const login = "/api/v1/auth/login";
const verify = "/api/v1/auth/passkey/verify-authentication";
const signIns = [login, "/api/v1/auth/register-with-invite", verify];
const interruptions = ["pre-abort", "encoding", "dispatched", "denied"];
const signIn = (path, signal) => apiFetch(path, { method: "POST", body: "{}", signal });
const successfulReply = () => answer(json({}));

async function interruptSignIn(path, phase) {
  const before = { calls };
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
      reply.resolve(successfulReply());
      await assert.rejects(response, { name: "AbortError" });
    }
    assert.equal(calls, before.calls + 1);
  }
  assert(!isGateLocked());
}

for (const path of signIns) {
  for (const phase of interruptions) {
    for (const read of [apiFetch, apiFetchPaginated]) {
      for (const cancel of [false, true]) {
        configureDaydreamSdk(config);
        const { controller, response, reply } = await dispatch((signal) => read(me, { signal }));
        if (cancel) controller.abort();
        await interruptSignIn(path, phase);
        reply.resolve(answer("public", { "content-type": "text/html" }));
        await assert.rejects(
          response,
          phase === "denied"
            ? /会话已变更/
            : cancel
              ? { name: "AbortError" }
              : { name: "DaydreamApiError" },
        );
        assert.equal(isGateLocked(), false);
        handler = (req) => {
          assert.equal(req.path, "/api/v1/members/me");
          assert.equal(req.method, "PATCH");
          return answer(json("ok"));
        };
        assert.equal(await apiFetch("/api/v1/members/me", { method: "PATCH", body: "{}" }), "ok");
        assert.equal(isGateLocked(), false);
      }
    }
  }
}
console.log(
  "Recoverable mismatches across interrupted sign-ins:",
  signIns.length * interruptions.length * 4,
);

configureDaydreamSdk(config);
const older = await dispatch(() => apiFetch(me));
handler = () => successfulReply();
await apiFetch(me);
older.reply.resolve(successfulReply());
await older.response;

for (const firstFinishesFirst of [false, true]) {
  const first = await dispatch(() => signIn(login));
  const second = await dispatch(() => signIn(verify));
  if (firstFinishesFirst) {
    first.reply.resolve(successfulReply());
    await assert.rejects(first.response, /已被取代/);
  }
  second.reply.resolve(successfulReply());
  await second.response;
  if (!firstFinishesFirst) {
    first.reply.resolve(successfulReply());
    await assert.rejects(first.response, /会话已变更/);
  }
}

configureDaydreamSdk(config);
let resume;
handler = () =>
  new Promise((r) => {
    resume = r;
  });
const late = apiFetch(me);
await tick();
handler = () => answer(json({}));
await apiFetch("/api/v1/auth/login", { method: "POST" });
resume(answer(json({})));
await assert.rejects(late);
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
resume(answer(json({})));
await assert.rejects(lateLogout);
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
const deleted = () => answer(json({ deleted: true }));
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
    const delayed = [];
    handler = ({ method, path }) => {
      if (method === "POST") return answer(json({}));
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
        assert.equal(first.current(), phase === "denied" ? null : oldUrl);
        if (oldUrl) assert.equal(!!resolveObjectURL(oldUrl), phase !== "denied");
      }
      reply.resolve(deleted());
      if (phase === "denied") await assert.rejects(response, /会话已变更/);
      else if (controller.signal.aborted) await assert.rejects(response, { name: "AbortError" });
      else assert.deepEqual(await response, { deleted: true });
      assert.equal(isGateLocked(), false);
    }
    if (action === "invalidate") invalidateAuthenticatedAsset(`${file}?v=3`);
    if (action === "login") await apiFetch("/api/v1/auth/login", { method: "POST" });
    if (action === "logout") clearLocalSession();
    assert.equal(first.current(), null);
    assert.equal(second.current(), null);
    if (oldUrl) assert.equal(resolveObjectURL(oldUrl), undefined);
    const changedSession = action === "login" || action === "logout" || phase === "denied";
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
  const staleRead = await dispatch(() => apiFetch(me));
  const staleDelete = await dispatch(deleteFile);
  handler = () => successfulReply();
  if (change === "reconfigure") {
    configureDaydreamSdk({ ...config, apiBaseUrl: origin });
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
    if (status === "rejected") reply.reject(new Error("offline"));
    else if (status === "invalid") reply.resolve(answer(json({ deleted: false })));
    else
      reply.resolve({
        ...answer(
          JSON.stringify({ ok: false, error: { code: "FORBIDDEN_ROLE", message: "denied" } }),
        ),
        status,
      });
    await assert.rejects(response, cancel ? { name: "AbortError" } : { name: "DaydreamApiError" });
    assert.equal(isGateLocked(), false);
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
  assert.equal(isGateLocked(), false);
  fresh.release();
}
console.log("Failed or unconfirmed DELETE preserved images: 10/10, stale DELETE isolated: 2/2");
const original = fetch;
try {
  for (const outcome of ["network", "interrupted", "confirmed"]) {
    configureDaydreamSdk({ apiBaseUrl: origin });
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
  configureDaydreamSdk({ apiBaseUrl: url });
  globalThis.fetch = (path, init) => {
    assert.equal(init.credentials, "include");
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

const host = await import("../packages/sdk/dist/host.js");
const { scopeHeaders, bindNativeHost, validateDistinctHttpsServices } = host;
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
    await assert.rejects(
      run.response,
      delayed
        ? { name: "AbortError" }
        : { name: "DaydreamApiError", code: "SERVICE_UNAVAILABLE", status: 205 },
    );
    assert.equal(isGateLocked(), false);
  }
}

assert(!("bindNativeHost" in sdk));
const services = {
  platformOrigin: "https://app.example.test",
  gitOrigin: "https://git.example.test",
  authOrigin: "https://auth.example.test",
};
const issuer = "https://auth.example.test/auth/v1/";
validateDistinctHttpsServices(services, issuer);
const sharedHttp = {
  platformOrigin: "http://127.0.0.1:8080/prefix",
  gitOrigin: "http://127.0.0.1:8080/prefix",
  authOrigin: "http://127.0.0.1:8080/prefix",
};
validateDistinctHttpsServices(sharedHttp, "http://127.0.0.1:8080/prefix/auth/v1/");
for (const prefix of [
  "http://LOCAL:8080/一个 前缀/",
  "HTTP://LOCAL:8080/一个 前缀/",
  "HtTpS://LOCAL:8443/一个 前缀;v=1/",
  "http://127.0.0.1:8080/a%20b/",
  "http://LOCAL:8080/a\\b/",
]) {
  validateDistinctHttpsServices(
    { platformOrigin: prefix, gitOrigin: prefix, authOrigin: prefix },
    `${prefix.replace(/\/+$/, "")}/auth/v1/`,
  );
}
validateDistinctHttpsServices(
  { ...services, platformOrigin: "https://app.example.test/prefix/" },
  "https://auth.example.test/custom/oidc/",
);
for (const value of [
  "https://git.example.test:9443/prefix",
  "https://git.example.test.",
  "http://a.invalid",
  "http://localhost:3000/base",
  "http://10.0.0.5:8080/prefix",
  "https://[::1]:9443/base/",
])
  validateDistinctHttpsServices({ ...services, platformOrigin: value }, issuer);
for (const invalid of [
  "",
  "not a url",
  "ftp://example.test",
  "file:///tmp/x",
  "https://u@a.invalid/path",
  "https://u:p@a.invalid/path",
  "https://a.invalid/prefix?x",
  "https://a.invalid/prefix#x",
  "https://a.invalid/prefix?",
  "https://a.invalid/prefix#",
  "https://a.invalid/prefix\n",
  "https://a.invalid/pre\tfix",
  "https://a.invalid/pre\u0000fix",
]) {
  assert.throws(
    () => validateDistinctHttpsServices({ ...services, platformOrigin: invalid }, issuer),
    /INVALID_INSTANCE_TOPOLOGY/,
  );
  assert.throws(
    () => validateDistinctHttpsServices({ ...services, authOrigin: invalid }, issuer),
    /INVALID_INSTANCE_TOPOLOGY/,
  );
  assert.throws(
    () => validateDistinctHttpsServices(services, invalid),
    /INVALID_INSTANCE_TOPOLOGY/,
  );
}
for (const name of [
  "cookie",
  "authorization",
  "origin",
  "referer",
  "sec-fetch-mode",
  "host",
  "x-daydream-client",
]) {
  configureDaydreamSdk(config);
  await assert.rejects(apiFetch(me, { headers: { [name]: "x" } }));
}
for (const connectionGeneration of [0, -1, null, "1", 1.5, Number.MAX_SAFE_INTEGER + 1]) {
  configureDaydreamSdk({
    ...config,
    bridge: { ...native, getConnectionSnapshot: () => snapshot("a", connectionGeneration) },
  });
  await assert.rejects(apiFetch(me));
  assert(isGateLocked());
}
for (const next of [nativeB, snapshot("a", 3)]) {
  connection = nativeA;
  const delayed = Promise.withResolvers();
  configureDaydreamSdk({
    ...config,
    bridge: { ...native, getConnectionSnapshot: () => delayed.promise },
  });
  calls = rejected = 0;
  const pending = apiFetch(me);
  connection = next;
  delayed.resolve(nativeA);
  await assert.rejects(pending, { name: "DaydreamApiError", code: "CONNECTION_CHANGED" });
  assert.deepEqual([calls, rejected, isGateLocked()], [0, 1, false]);
  connection = nativeA;
  configureDaydreamSdk(config);
  const old = await dispatch(() => apiFetch(me));
  connection = next;
  old.reply.resolve(answer(json("prior")));
  await assert.rejects(old.response);
  assert(isGateLocked());
}
for (const stale of [false, true]) {
  connection = nativeA;
  configureDaydreamSdk(config);
  const pending = await dispatch(() => apiFetch(me));
  if (stale) configureDaydreamSdk(config);
  pending.reply.reject({ code: "CONNECTION_CHANGED" });
  await assert.rejects(
    pending.response,
    stale ? /会话已变更/ : { name: "DaydreamApiError", code: "CONNECTION_CHANGED" },
  );
  assert.equal(isGateLocked(), false);
}
{
  const cap = "a".repeat(43);
  const recorded = [];
  const probeRequest = {
    entryUrl: services.platformOrigin,
    overrides: {
      authOrigin: services.authOrigin,
      gitOrigin: services.gitOrigin,
      oidcIssuerUrl: issuer,
    },
    checkServices: true,
  };
  const probeResult = {
    ok: true,
    instanceId: "a",
    discoveredServices: services,
    oidcIssuerUrl: issuer,
    catalog: { enabled: false },
    checks: {
      platform: { status: "ok", httpStatus: 200 },
      auth: { status: "ok", httpStatus: 200 },
      git: { status: "ok", httpStatus: 200 },
    },
  };
  const pins = [
    {
      kid: "root-1",
      publicKeyBase64: "A".repeat(44),
      sha256Fingerprint: "0".repeat(64),
    },
  ];
  const cloned = {
    immutableRepoId: "repo-1",
    cloneUrlHttps: "https://git.example.test/org/repo-1",
    worktreePath: "C:\\work\\repo-1",
  };
  const bridge = bindNativeHost(cap, async (method, key, args) => {
    assert.equal(key, cap);
    recorded.push([method, args]);
    if (method === "probeInstance") return probeResult;
    if (method === "updateCatalogTrustPins") return snapshot("a", 8);
    if (method === "pickDirectory") return "C:\\work";
    if (method === "cancelRepoOperation") return undefined;
    if (method === "cloneExistingMiniAppRepo") return cloned;
    if (method === "createAndCloneMiniAppRepo") return cloned;
    throw Error(method);
  });
  assert.equal("openNativeSecretHeaderEditor" in bridge, false);
  assert.equal(await bridge.probeInstance(7, probeRequest), probeResult);
  assert.equal((await bridge.updateCatalogTrustPins(7, "a", pins)).connectionGeneration, 8);
  assert.equal(await bridge.pickDirectory(7, "C:\\default"), "C:\\work");
  assert.equal(await bridge.pickDirectory(7), "C:\\work");
  assert.equal(await bridge.cancelRepoOperation(7, "task-1"), undefined);
  assert.deepEqual(
    await bridge.cloneExistingMiniAppRepo(7, "repo-1", "C:\\work", "task-2"),
    cloned,
  );
  assert.deepEqual(await bridge.createAndCloneMiniAppRepo(7, "slug", "C:\\work", "task-3"), cloned);
  assert.deepEqual(recorded, [
    ["probeInstance", [7, probeRequest]],
    ["updateCatalogTrustPins", [7, "a", pins]],
    ["pickDirectory", [7, "C:\\default"]],
    ["pickDirectory", [7]],
    ["cancelRepoOperation", [7, "task-1"]],
    ["cloneExistingMiniAppRepo", [7, "repo-1", "C:\\work", "task-2"]],
    ["createAndCloneMiniAppRepo", [7, "slug", "C:\\work", "task-3"]],
  ]);
}
connection = nativeA;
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

for (const order of ["reply-first", "event-first", "lost", "late-ack"]) {
  let g = 7;
  let writes = 0;
  let old;
  let paused;
  let serial = 0;
  const subscriptions = new Map();
  const rendered = [];
  const reset = [];
  const bridge = bindNativeHost("a".repeat(43), async (method, _cap, args, callback) => {
    if (method === "getConnectionSnapshot") return snapshot("a", g);
    if (method === "subscribeHostEvents") {
      assert.equal(args[0], g);
      const subscriptionId = `s${++serial}`;
      subscriptions.set(subscriptionId, { g, callback });
      if (g === 7) old = callback;
      if (g === 8 && order === "late-ack") {
        g = 9;
        subscriptions.clear();
        await tick();
      }
      return { subscriptionId };
    }
    if (method === "unsubscribeHostEvents") {
      const [id, expected] = args;
      await tick();
      if (subscriptions.get(id)?.g === expected) subscriptions.delete(id);
      else throw { code: "CONNECTION_CHANGED" };
      return;
    }
    if (method === "updateCatalogTrustPins") {
      writes++;
      assert.deepEqual(args, [7, "a", []]);
      subscriptions.clear();
      g = 8;
      const event = {
        kind: "connection_invalidated",
        oldGeneration: 7,
        newSnapshot: snapshot("a", 8),
        reason: "catalog_trust_updated",
      };
      if (order === "event-first" || order === "late-ack") old(event);
      if (order === "reply-first") paused = () => old(event);
      if (order === "lost") {
        g = 9;
        throw { code: "CONNECTION_CHANGED" };
      }
      return snapshot("a", 8);
    }
    throw Error(method);
  });
  await host.watchNativeConnection(
    bridge,
    (options) => reset.push(options),
    (s) => rendered.push(s.connectionGeneration),
    assert.fail,
  );
  if (order === "lost")
    await assert.rejects(bridge.updateCatalogTrustPins(7, "a", []), {
      code: "CONNECTION_CHANGED",
    });
  else await bridge.updateCatalogTrustPins(7, "a", []);
  await tick();
  paused?.();
  if (g === 8) {
    const current = [...subscriptions.values()].find((item) => item.g === 8);
    g = 9;
    subscriptions.clear();
    current.callback({
      kind: "connection_invalidated",
      oldGeneration: 8,
      newSnapshot: snapshot("a", 9),
      reason: "revoked",
    });
  }
  await tick();
  old({
    kind: "connection_invalidated",
    oldGeneration: 7,
    newSnapshot: snapshot("a", 8),
    reason: "switched",
  });
  await tick();
  assert.equal(writes, 1);
  assert.equal(rendered.at(-1), 9);
  assert.equal(rendered.filter((v) => v === 9).length, 1);
  assert.deepEqual(
    [...subscriptions.values()].map((item) => item.g),
    [9],
  );
  assert(reset.length > 0);
  assert(reset.every((options) => options && typeof options.wipeStorage === "boolean"));
  assert.deepEqual(reset[0], { wipeStorage: true });
  if (order === "lost") assert(reset.every((options) => options.wipeStorage === true));
  else assert(reset.some((options) => options.wipeStorage === false));
}
console.log(
  "Host event order, lost notifications, late acknowledgements and no write replay passed",
);

const httpSnapshot = (platformOrigin, connectionGeneration = 1) => ({
  instanceId: "a",
  connectionGeneration,
  authenticatedUserId: "member",
  profile: {
    instanceId: "a",
    displayName: "HTTP",
    services: {
      platformOrigin,
      gitOrigin: "http://10.0.0.5:3000/git",
      authOrigin: "http://127.0.0.1:8081/auth",
    },
    oidcIssuerUrl: "http://127.0.0.1:8081/auth/v1/",
    catalogRootPublicKeys: [],
  },
});
for (const platformOrigin of [
  "http://192.168.0.5:8080/prefix",
  "http://127.0.0.1:3000",
  "https://[::1]:9443/base/",
  "https://app.example.test/prefix/",
  "http://LOCAL:8080/一个 前缀/",
  "HTTP://LOCAL:8080/prefix/",
  "HtTpS://LOCAL:8443/一个 前缀;v=1/",
  "http://127.0.0.1:8080/a%20b/",
  "http://LOCAL:8080/a\\b/",
]) {
  connection = httpSnapshot(platformOrigin);
  handler = (req) => {
    assert.equal(req.path, me);
    return answer(json(1));
  };
  configureDaydreamSdk(config);
  assert.equal(await apiFetch(me), 1);
}
for (const platformOrigin of [
  "ftp://host/path",
  "http://u:p@host/path",
  "not a url",
  "http://host/prefix?x",
  "http://host/prefix#x",
  "http://host/prefix?",
  "http://host/prefix#",
  "http://host/prefix\n",
  "http://host/pre\tfix",
  "http://host/pre\u0000fix",
]) {
  configureDaydreamSdk({
    ...config,
    bridge: { ...native, getConnectionSnapshot: async () => httpSnapshot(platformOrigin) },
  });
  calls = 0;
  await assert.rejects(apiFetch(me), /平台连接已锁定/);
  assert.equal(calls, 0);
}
connection = httpSnapshot("http://192.168.1.20:8080/prefix-a");
handler = () => answer(json(1));
configureDaydreamSdk(config);
assert.equal(await apiFetch(me), 1);
calls = 0;
connection = httpSnapshot("http://192.168.1.20:8080/prefix-b");
await assert.rejects(apiFetch(me), /平台连接已锁定/);
assert.equal(calls, 0);
configureDaydreamSdk({ apiBaseUrl: "http://127.0.0.1:8080/prefix/" });
assert.equal(resolveApiUrl(me), "http://127.0.0.1:8080/prefix/api/v1/auth/me");
assert.equal(resolveFileUrl(file), `http://127.0.0.1:8080/prefix${file}`);
for (const [base, expected] of [
  ["http://LOCAL:8080/一个 前缀/", "http://LOCAL:8080/一个 前缀"],
  ["HTTP://LOCAL:8080/prefix/", "HTTP://LOCAL:8080/prefix"],
  ["HtTpS://LOCAL:8443/一个 前缀;v=1/", "HtTpS://LOCAL:8443/一个 前缀;v=1"],
  ["http://127.0.0.1:8080/a%20b/", "http://127.0.0.1:8080/a%20b"],
  ["http://LOCAL:8080/a\\b/", "http://LOCAL:8080/a\\b"],
]) {
  configureDaydreamSdk({ apiBaseUrl: base });
  assert.equal(resolveApiUrl(me), `${expected}${me}`);
  assert.equal(resolveFileUrl(file), `${expected}${file}`);
}
for (const invalid of [
  "ftp://host/prefix",
  "https://u@host/prefix",
  "https://host/prefix?x",
  "https://host/prefix#x",
  "https://host/prefix?",
  "https://host/prefix#",
  "https://host/prefix\n",
  "https://host/pre\tfix",
  "https://host/pre\u0000fix",
])
  assert.throws(() => configureDaydreamSdk({ apiBaseUrl: invalid }), /无效 API 源/);
connection = httpSnapshot("http://192.168.1.20:8080/prefix");
handler = (req) => {
  assert.equal(req.path, "/api/v1/catalog");
  assert.equal(req.method, "GET");
  return answer("catalog", { "content-type": "application/json" });
};
configureDaydreamSdk(config);
calls = 0;
assert.equal(new TextDecoder().decode(await apiFetchBytes("/api/v1/catalog", 16)), "catalog");
assert.equal(calls, 1);
handler = () => ({ status: 204, headers: {}, body: new ArrayBuffer(0) });
assert.equal((await apiFetchBytes("/api/v1/catalog", 16)).length, 0);
connection = nativeA;
configureDaydreamSdk(config);
const resetEvents = [];
const stopResetEvents = host.onSessionReset((options) => resetEvents.push(options));
configureDaydreamSdk(config);
configureDaydreamSdk(config, { wipeStorage: false });
clearLocalSession();
clearLocalSession(false);
stopResetEvents();
assert.deepEqual(resetEvents, [
  { wipeStorage: true },
  { wipeStorage: false },
  { wipeStorage: true },
  { wipeStorage: false },
]);
console.log("Native HTTP(S) prefixes, private addresses, catalog bytes and isolation passed");
