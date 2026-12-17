import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { AppException, fail } from "../apps/api/dist/lib/http.js";
import {
  ApiErrorEnvelopeSchema,
  CanonicalDecimalStringSchema,
  CommandDeclarationSchema,
  ERROR_HTTP_STATUS,
  EgressError,
  GuestControlMessageSchema,
  GuestErrorCodeSchema,
  GuestErrorPayloadSchema,
  GuestInitSchema,
  GuestRequestSchema,
  KvKeySchema,
  KvPutRequestSchema,
  LimitRequirementsSchema,
  MiniAppPermissionsSchema,
  NetEndpointDeclarationSchema,
  ReplySchema,
  buildCommandInvocation,
  checkMessage,
  computeCommandsPolicyHash,
  computeNetPolicyHash,
  computePermissionsPolicyHash,
  deriveCapabilities,
  diffCommandsPolicies,
  diffNetPolicies,
  guestResults,
  isSdkVersionCompatible,
  matchDeclaredEndpoint,
  parseWireJson,
  resolveLimits,
  validateCustomHeadersGroup,
  validateDistinctHttpsServices,
  validateEgressOrigin,
  validateMergedCustomHeaders,
  validateSingleOriginNativeServices,
} from "../packages/contracts/dist/index.js";
import { guardSource, guardSources } from "./check-guards.mjs";
import { listenProbe, testPort } from "./test-ports.mjs";

const origins = {
  platformOrigin: "https://app.example.test",
  gitOrigin: "https://git.example.test",
  authOrigin: "https://auth.example.test",
};
const issuer = "https://auth.example.test/auth/v1/";
const headerFixture = JSON.parse(
  readFileSync(
    new URL("../packages/contracts/fixtures/custom-header-vectors.json", import.meta.url),
    "utf8",
  ),
);
assert(headerFixture.cases.length > 0);
for (const entry of headerFixture.cases) {
  const input = [{ name: entry.name, value: entry.value }];
  if (entry.valid) {
    assert.deepEqual(validateCustomHeadersGroup(input), [entry.expected], JSON.stringify(entry));
  } else {
    assert.throws(() => validateCustomHeadersGroup(input), /INVALID_CUSTOM_HEADERS/);
  }
}
assert.deepEqual(
  validateMergedCustomHeaders(
    [{ name: "X-Test", value: "manual" }],
    [{ name: "x-test", value: "discovered" }],
    "https://app.example.test",
    true,
  ),
  [{ name: "X-Test", value: "manual" }],
);
assert.deepEqual(
  validateMergedCustomHeaders(
    [{ name: "X-Other", value: "manual" }],
    [{ name: "x-test", value: "discovered" }],
    "https://app.example.test",
    true,
  ),
  [
    { name: "x-test", value: "discovered" },
    { name: "X-Other", value: "manual" },
  ],
);
validateDistinctHttpsServices(origins, issuer, true);
for (const auth of [
  issuer.slice(0, -1),
  `${issuer}?x`,
  `${issuer}#`,
  issuer.replace("auth.", "app."),
  issuer.replace("https:", "http:"),
])
  assert.throws(
    () => validateDistinctHttpsServices(origins, auth, true),
    /INVALID_INSTANCE_TOPOLOGY/,
  );
for (const gitOrigin of [
  "https://app.example.test:8443",
  "https://app.example.test.",
  "https://git.example.test/",
  "https://user@git.example.test",
  "http://git.example.test",
  "https://git.example.test/path",
])
  assert.throws(() => validateDistinctHttpsServices({ ...origins, gitOrigin }, issuer, true));
for (const host of [
  "127.0.0.1",
  "10.2.3.4",
  "[::1]",
  "[::ffff:7f00:1]",
  "localhost",
  "192.168.0.1",
])
  assert.throws(() =>
    validateDistinctHttpsServices(
      {
        platformOrigin: "https://app.example.org",
        gitOrigin: "https://auth.example.org",
        authOrigin: `https://${host}`,
      },
      `https://${host}/auth/v1/`,
    ),
  );
const single = {
  platformOrigin: "https://hotel.example.test",
  gitOrigin: "https://hotel.example.test",
  authOrigin: "https://hotel.example.test",
};
const singleIssuer = "https://hotel.example.test/auth/v1/";
validateSingleOriginNativeServices(single, singleIssuer, true);
assert.throws(
  () => validateSingleOriginNativeServices(single, singleIssuer),
  /INVALID_INSTANCE_TOPOLOGY/,
);
for (const issuer of [
  singleIssuer.slice(0, -1),
  `${singleIssuer}?x`,
  singleIssuer.replace("/auth/v1/", "/other/"),
  singleIssuer.replace("https:", "http:"),
])
  assert.throws(
    () => validateSingleOriginNativeServices(single, issuer, true),
    /INVALID_INSTANCE_TOPOLOGY/,
  );
for (const services of [
  { ...single, gitOrigin: "https://git.example.test" },
  { ...single, authOrigin: "https://auth.example.test" },
  { ...single, platformOrigin: "http://hotel.example.test" },
  { ...single, platformOrigin: "https://hotel.example.test:8443" },
  { ...single, gitOrigin: "https://hotel.example.test/path" },
])
  assert.throws(
    () => validateSingleOriginNativeServices(services, singleIssuer, true),
    /INVALID_INSTANCE_TOPOLOGY/,
  );
const codes = {
  400: ["INVALID_INSTANCE_TOPOLOGY"],
  401: ["NATIVE_PROOF_REPLAYED", "STALE_PRE_DEACTIVATION_PROOF", "TOKEN_PAIR_MISMATCH"],
  403: [
    "INVITE_TARGET_MISMATCH",
    "FORBIDDEN_BROWSER_CONTEXT",
    "RECIPIENT_REVOKED",
    "SHARE_FORBIDDEN_UNPUBLISHED",
    "PERMISSION_DENIED",
  ],
  409: [
    "CURSOR_EXPIRED_RECALIBRATE",
    "EPOCH_STALE",
    "ROSTER_STALE",
    "RATCHET_GAP_EXCEEDED",
    "PREKEY_EXHAUSTED_AWAIT_REPLENISH",
    "AMBIGUOUS_OR_MISSING_PRODUCER_JOB",
    "SANDBOX_RESET",
    "IDEMPOTENCY_CONFLICT",
  ],
  410: ["DEPRECATED_COMMENT_DRAWER"],
  503: ["REVOCATION_INCOMPLETE"],
  507: ["INSUFFICIENT_STORAGE", "THUMBNAIL_QUOTA_EXCEEDED", "RECORD_QUOTA_EXCEEDED"],
};
const ctx = { json: (body, status) => ({ status, body }) };
for (const [status, names] of Object.entries(codes))
  for (const code of names) {
    const expected = Number(status);
    assert.equal(ERROR_HTTP_STATUS[code], expected);
    assert.equal(new AppException(code, "failure").status, expected);
    const result = fail(ctx, code, "failure");
    assert.equal(result.status, expected);
    assert.deepEqual(ApiErrorEnvelopeSchema.parse(result.body), {
      ok: false,
      error: { code, message: "failure" },
    });
    for (const bad of [
      { code },
      { code, message: 0 },
      { code, message: "x".repeat(513) },
      { code, message: "bad", details: { token: "private" } },
    ]) {
      assert(!ApiErrorEnvelopeSchema.safeParse({ ok: false, error: bad }).success);
    }
    assert(!ApiErrorEnvelopeSchema.safeParse({ ...result.body, secret: "extra" }).success);
    assert.deepEqual(fail(ctx, code, "bad", { token: "secret" }).body.error, {
      code,
      message: "请求未完成",
    });
  }
const versions = { currentVersion: 2, expectedVersion: 1 };
for (const key of ["currentValue", "currentData"]) {
  const result = fail(ctx, "CONFLICT_VERSION", "conflict", { ...versions, [key]: { token: "x" } });
  assert.deepEqual(result.body.error.details, versions);
}
assert(!Object.hasOwn(ERROR_HTTP_STATUS, "CONNECTION_CHANGED"));
assert(!("drawer" in guestResults));
assert(!("requestShareCard" in guestResults));
for (const key of [
  "members.list",
  "kv.get",
  "kv.set",
  "kv.delete",
  "kv.list",
  "collection.list",
  "collection.get",
  "collection.count",
  "collection.create",
  "collection.update",
  "collection.delete",
  "collection.batch",
  "collection.subscribe",
  "collection.unsubscribe",
  "files.upload",
  "files.asset",
  "files.pick",
  "files.readHandle",
  "files.saveHandle",
  "files.uploadHandle",
  "social.requestShareCard",
  "social.announce",
  "host.setTitle",
  "host.setCapsule",
  "host.confirm",
  "host.openExternal",
  "host.clipboardWrite",
  "host.close",
  "net.status",
  "net.requestAccess",
  "net.request",
  "compute.status",
  "compute.requestAccess",
  "compute.run",
  "compute.cancel",
])
  assert(key in guestResults, key);

const theme = {
  mode: "light",
  tokens: {
    colorNeutralBackground1: "var(--colorNeutralBackground1)",
    colorNeutralForeground1: "var(--colorNeutralForeground1)",
    colorBrandBackground: "var(--colorBrandBackground)",
    colorBrandForeground1: "var(--colorBrandForeground1)",
    colorNeutralStroke1: "var(--colorNeutralStroke1)",
    fontFamilyBase: "var(--fontFamilyBase)",
    fontSizeBase300: "var(--fontSizeBase300)",
    borderRadiusMedium: "var(--borderRadiusMedium)",
    shadow4: "var(--shadow4)",
  },
};
const memberId = crypto.randomUUID();
const init = {
  type: "init",
  protocol: 3,
  sdkVersion: "3.0.0",
  app: {
    slug: "demo-app",
    name: "Demo App",
    version: "1.0.0",
    displayMode: "standard",
    accentPreset: "amber",
    category: "Tools",
  },
  user: {
    id: memberId,
    username: "member",
    displayName: "Member",
    avatarUrl: null,
    role: "member",
    avatarFileId: null,
    createdAt: "2026-01-01T00:00:00.000Z",
    passkeys: [],
  },
  env: { formFactor: "desktop" },
  launch: { state: { page: 1 } },
  capabilities: ["kv.storage", "net.egress"],
  limits: {},
  code: "export default function App(){return null}",
  css: "",
  theme,
};
assert.deepEqual(GuestInitSchema.parse(init), init);
assert.deepEqual(
  GuestInitSchema.parse({
    ...init,
    capabilities: { required: ["kv.storage"], optional: ["net.egress"] },
  }).capabilities,
  { required: ["kv.storage"], optional: ["net.egress"] },
);
assert.equal(
  GuestInitSchema.parse({ ...init, capabilities: { required: ["kv.storage"] } }).capabilities
    .optional.length,
  0,
);
for (const bad of [
  { ...init, protocol: 1 },
  { ...init, protocol: 2 },
  { ...init, extra: true },
  { ...init, app: {} },
  { ...init, user: {} },
  { ...init, user: { ...init.user, id: "not-a-uuid" } },
  { ...init, env: { formFactor: "watch" } },
  { ...init, launch: [] },
  { ...init, capabilities: [1] },
  { ...init, limits: { maxKvBytes: 0 } },
  { ...init, code: "" },
  { ...init, css: "x".repeat(262145) },
  { ...init, theme: { ...theme, tokens: { ...theme.tokens, extra: "value" } } },
  { ...init, theme: { ...theme, mode: "sepia" } },
])
  assert(!GuestInitSchema.safeParse(bad).success);

const args = { title: "Title", summary: "Description", deepLinkState: { page: 1 } };
const request = { type: "request", id: 1, op: "social.requestShareCard", args };
assert.deepEqual(GuestRequestSchema.parse(request), request);
for (const bad of [
  { ...args, appSlug: "other" },
  { ...args, title: 1 },
  { ...args, deepLinkState: [] },
  { title: "Test" },
])
  assert(!GuestRequestSchema.safeParse({ ...request, args: bad }).success);
for (const bad of [
  { ...request, id: 0 },
  { ...request, id: 1.5 },
  { ...request, id: -1 },
  { ...request, op: "requestShareCard" },
  { ...request, op: "drawer", args: {} },
  { ...request, extra: true },
])
  assert(!GuestRequestSchema.safeParse(bad).success);
const kvSetRequest = {
  type: "request",
  id: 2,
  op: "kv.set",
  args: { key: "pref", body: { scope: "shared", value: { a: 1 }, ifAbsent: true } },
};
assert.deepEqual(GuestRequestSchema.parse(kvSetRequest), kvSetRequest);
assert(
  !GuestRequestSchema.safeParse({
    ...kvSetRequest,
    args: { key: "pref", body: { scope: "shared", value: 1, ifAbsent: true, expectedVersion: 2 } },
  }).success,
);
assert(
  GuestRequestSchema.safeParse({
    type: "request",
    id: 3,
    op: "collection.list",
    args: { collection: "notes" },
  }).success,
);
assert(
  GuestRequestSchema.safeParse({
    type: "request",
    id: 4,
    op: "compute.run",
    args: { commandId: "echo", args: { text: "hello" } },
  }).success,
);
assert(
  GuestRequestSchema.safeParse({
    type: "request",
    id: 5,
    op: "host.confirm",
    args: { title: "Title", body: "Body" },
  }).success,
);
assert(
  GuestRequestSchema.safeParse({
    type: "request",
    id: 6,
    op: "net.request",
    args: {
      endpointId: "vendor",
      path: "/v1/items",
      method: "GET",
      headers: { accept: "application/json" },
      timeoutMs: 5000,
    },
  }).success,
);
for (const bad of [
  { type: "request", id: 7, op: "kv.get", args: { key: "." } },
  { type: "request", id: 7, op: "kv.get", args: { key: ".." } },
  {
    type: "request",
    id: 8,
    op: "net.request",
    args: { endpointId: "vendor", path: "/v1/../secret" },
  },
  {
    type: "request",
    id: 9,
    op: "host.openExternal",
    args: { url: "http://example.test" },
  },
])
  assert(!GuestRequestSchema.safeParse(bad).success);

const resultReply = { type: "result", id: 1, data: { ok: true } };
assert.deepEqual(ReplySchema.parse(resultReply), resultReply);
const errorReply = {
  type: "error",
  id: 2,
  error: {
    code: "NET_CONSENT_REQUIRED",
    message: "Consent required",
    status: 403,
    retryAfterSeconds: 2,
    conflict: true,
    issues: [{ path: ["key"], message: "bad" }],
    details: { endpoint: "vendor" },
  },
  conflict: true,
};
assert.deepEqual(ReplySchema.parse(errorReply), errorReply);
for (const bad of [
  { type: "error", id: 1, error: { code: "UNKNOWN_CODE", message: "bad" } },
  { type: "error", id: 1, error: { code: "VALIDATION_FAILED", message: "" } },
  { type: "error", id: 1, error: { code: "VALIDATION_FAILED", message: "bad", extra: 1 } },
  { type: "error", id: 1, error: { code: "VALIDATION_FAILED", message: "bad", status: 200 } },
  { type: "error", id: 1, error: { code: "VALIDATION_FAILED", message: "bad", status: 600 } },
  { type: "result", id: 0, data: null },
  { type: "result", id: 1, data: null, extra: true },
  { type: "unknown", id: 1 },
])
  assert(!ReplySchema.safeParse(bad).success);
for (const code of [
  "NET_BLOCKED",
  "NET_NOT_DECLARED",
  "NET_CONSENT_REQUIRED",
  "NET_CONSENT_REVOKED",
  "COMMAND_CONSENT_REQUIRED",
  "COMMAND_CONSENT_REVOKED",
  "COMMAND_NOT_FOUND",
  "COMMAND_TIMEOUT",
  "COMMAND_CANCELLED",
  "COMMAND_FAILED",
  "INVALID_COMMAND_ARGS",
  "OUTPUT_LIMIT_EXCEEDED",
  "CONSENT_REQUIRED",
  "CONSENT_DENIED",
  "NOT_IMPLEMENTED",
  "SANDBOX_RESET",
  "IDEMPOTENCY_CONFLICT",
  "RECORD_QUOTA_EXCEEDED",
  "PERMISSION_DENIED",
])
  assert(GuestErrorPayloadSchema.parse({ code, message: "failure" }).code === code);

const fineGrainedGuestCodes = [
  "NET_REDIRECT_BLOCKED",
  "NET_CORS_BLOCKED",
  "NET_TIMEOUT",
  "NET_RESPONSE_TOO_LARGE",
  "NET_UPSTREAM_ERROR",
  "NET_UNAVAILABLE",
  "PERMISSION_DENIED_BY_USER",
  "USER_GESTURE_REQUIRED",
  "CAPABILITY_NOT_DECLARED",
  "CAPABILITY_UNAVAILABLE",
  "COMPUTE_TIMEOUT",
  "COMPUTE_MEMORY_LIMIT",
  "COMPUTE_TRAP",
  "COMPUTE_VFS_QUOTA",
  "COMPUTE_INVALID_MODULE",
  "COMPUTE_CONCURRENCY_LIMIT",
  "COMPUTE_CANCELLED",
  "TIMEOUT",
  "ABORTED",
  "HOST_DISCONNECTED",
  "PROTOCOL_ERROR",
];
assert.equal(fineGrainedGuestCodes.length, 21);
for (const code of fineGrainedGuestCodes) {
  assert.equal(GuestErrorCodeSchema.parse(code), code);
  for (const retryable of [true, false]) {
    const payload = GuestErrorPayloadSchema.parse({ code, message: "failure", retryable });
    assert.equal(payload.code, code);
    assert.equal(payload.retryable, retryable);
  }
}

const saveHandleId = "11111111-1111-4111-8111-111111111111";
for (const args of [{ handleId: saveHandleId, name: "report.txt" }, { handleId: saveHandleId }]) {
  const parsed = GuestRequestSchema.parse({
    type: "request",
    id: 101,
    op: "files.saveHandle",
    args,
  });
  assert.deepEqual(parsed.args, args);
}
for (const title of [null, "Valid Title"]) {
  const parsed = GuestRequestSchema.parse({
    type: "request",
    id: 102,
    op: "host.setTitle",
    args: { title },
  });
  assert.equal(parsed.args.title, title);
}
assert(
  !GuestRequestSchema.safeParse({
    type: "request",
    id: 102,
    op: "host.setTitle",
    args: { title: "x".repeat(49) },
  }).success,
);
assert.equal(
  GuestRequestSchema.parse({
    type: "request",
    id: 103,
    op: "host.clipboardWrite",
    args: { text: "x".repeat(60000) },
  }).args.text.length,
  60000,
);
assert(
  !GuestRequestSchema.safeParse({
    type: "request",
    id: 103,
    op: "host.clipboardWrite",
    args: { text: "x".repeat(70000) },
  }).success,
);
const stdin2MiB = "x".repeat(2 * 1048576);
assert.equal(
  GuestRequestSchema.parse({
    type: "request",
    id: 104,
    op: "compute.run",
    args: { commandId: "echo", args: {}, stdin: stdin2MiB },
  }).args.stdin.length,
  2 * 1048576,
);
assert(
  !GuestRequestSchema.safeParse({
    type: "request",
    id: 104,
    op: "compute.run",
    args: { commandId: "echo", args: {}, stdin: "x".repeat(4 * 1048576 + 10) },
  }).success,
);

const messageCode = (action) => {
  try {
    action();
    return "NO_ERROR";
  } catch (error) {
    return error?.code;
  }
};
assert.equal(
  messageCode(() => checkMessage({ value: "x".repeat(200) }, 100)),
  "PAYLOAD_TOO_LARGE",
);
assert.equal(
  messageCode(() => checkMessage({ blob: new Blob(["x".repeat(200)]) }, 100)),
  "PAYLOAD_TOO_LARGE",
);
if (typeof File === "function") {
  assert.equal(
    messageCode(() => checkMessage({ file: new File(["x".repeat(200)], "big.txt") }, 100)),
    "PAYLOAD_TOO_LARGE",
  );
}
let nested = "leaf";
for (let depth = 0; depth < 40; depth++) nested = { a: nested };
assert.equal(
  messageCode(() => checkMessage(nested)),
  "PROTOCOL_ERROR",
);
assert.deepEqual(guestResults["members.list"].parse([]), []);
assert.deepEqual(guestResults["kv.get"].parse({ value: null, version: 0 }), {
  value: null,
  version: 0,
});
assert.deepEqual(guestResults["host.confirm"].parse({ confirmed: true }), { confirmed: true });
assert.deepEqual(guestResults["compute.run"].parse({ exitCode: 0 }), {
  exitCode: 0,
  stdoutBytes: 0,
  stderrText: "",
  outputs: [],
});

const sent = { ok: true, messageId: "test", eventSeq: "9007199254740993" };
const share = guestResults["social.requestShareCard"];
assert.deepEqual(share.parse(sent), sent);
for (const code of [
  "SHARE_FORBIDDEN_UNPUBLISHED",
  "SHARE_CANCELLED",
  "SHARE_RATE_LIMITED",
  "CONNECTION_CHANGED",
  "CHAT_UNAVAILABLE",
])
  assert.deepEqual(share.parse({ ok: false, code }), { ok: false, code });
for (const bad of [
  { ...sent, token: "x" },
  { ok: true },
  { ...sent, eventSeq: 1 },
  { ...sent, eventSeq: "01" },
  { ...sent, eventSeq: "0" },
  { ok: false, code: "OTHER" },
])
  assert(!share.safeParse(bad).success);

assert.deepEqual(parseWireJson('{"id":9007199254740993}', true), {
  id: "9007199254740993",
});
assert.deepEqual(parseWireJson('{"id":-9007199254740993}', true), {
  id: "-9007199254740993",
});
assert.equal(parseWireJson('{"id":9007199254740991}').id, 9007199254740991);
assert.equal(parseWireJson('{"n":0}').n, 0);
for (const raw of [
  '{"id":9007199254740993}',
  '{"id":-9007199254740993}',
  '{"n":-0}',
  '{"n":1.5}',
  '{"n":1e2}',
  '{"n":01}',
  '{"a":1,"\\u0061":2}',
  '{"a":1,"a":2}',
  '{"__proto__":1}',
])
  assert.throws(() => parseWireJson(raw), Error, raw);
for (const raw of ['{"n":1.5}', '{"n":1e2}', '{"n":01}', '{"n":9007199254740993.5}'])
  assert.throws(() => parseWireJson(raw, true), Error, raw);

for (const value of ["0", "-0.5", "12", "-123.45", "0.125", "9007199254740991"])
  assert.equal(CanonicalDecimalStringSchema.parse(value), value);
for (const value of [
  "-0",
  "-0.0",
  "01",
  "+1",
  ".5",
  "1.",
  "1.20",
  "1.0",
  "1e3",
  "12345678901234567",
  "1.1234567890123",
  "NaN",
  "Infinity",
  "",
])
  assert(!CanonicalDecimalStringSchema.safeParse(value).success, value);

for (const origin of [
  "https://api.vendor.test",
  "https://a.b.example.org",
  "https://sub.domain.vendor.test",
])
  assert.equal(validateEgressOrigin(origin), origin);
for (const origin of [
  "https://API.vendor.test",
  "http://api.vendor.test",
  "https://api.vendor.test:443",
  "https://api.vendor.test:8443",
  "https://api.vendor.test/",
  "https://api.vendor.test/path",
  "https://api.vendor.test?x=1",
  "https://api.vendor.test#x",
  "https://user@api.vendor.test",
  "https://user:pass@api.vendor.test",
  "https://*.vendor.test",
  "https://127.0.0.1",
  "https://127.1",
  "https://[::1]",
  "https://2130706433",
  "https://0x7f000001",
  "https://localhost",
  "https://api.localhost",
  "https://api.local",
  "https://api.internal",
  "https://api.lan",
  "https://api.home.arpa",
  "https://api.intranet",
  "https://api.corp",
  "https://api.localdomain",
  "https://api.invalid",
  "https://singlelabel",
  "https://api.vendor.test\\path",
  "https://api.vendor.test\n",
])
  assert.throws(
    () => validateEgressOrigin(origin),
    (error) => error instanceof EgressError && error.code === "NET_BLOCKED",
    origin,
  );
for (const forbidden of [
  ["https://app.example.test"],
  ["https://app.example.test/"],
  ["https://app.example.test/prefix"],
  ["HTTPS://APP.EXAMPLE.TEST"],
]) {
  assert.throws(
    () => validateEgressOrigin("https://app.example.test", forbidden),
    (error) => error instanceof EgressError && error.code === "NET_BLOCKED",
  );
}
assert.equal(
  validateEgressOrigin("https://api.vendor.test", ["https://app.example.test"]),
  "https://api.vendor.test",
);

const endpointDeclaration = NetEndpointDeclarationSchema.parse({
  id: "vendor",
  origin: "https://api.vendor.test",
  paths: ["/v1/", "/health"],
  methods: ["GET", "POST"],
  purpose: "Fetch vendor data",
  sends: ["none"],
  receives: ["json"],
});
const endpointList = [endpointDeclaration];
assert.equal(
  matchDeclaredEndpoint("https://api.vendor.test/v1/items?x=1", "GET", endpointList).id,
  "vendor",
);
assert.equal(
  matchDeclaredEndpoint("https://api.vendor.test/health", "POST", endpointList).id,
  "vendor",
);
assert.equal(
  matchDeclaredEndpoint("https://api.vendor.test/v1/items?x=%2e", "GET", endpointList).id,
  "vendor",
);
for (const [url, method] of [
  ["https://api.vendor.test/v1/items", "DELETE"],
  ["https://api.vendor.test/v10", "GET"],
  ["https://api.vendor.test/v1", "POST"],
  ["https://api.vendor.test/healthz", "GET"],
  ["https://other.vendor.test/v1/items", "GET"],
  ["https://api.vendor.test/v2/items", "GET"],
])
  assert.throws(
    () => matchDeclaredEndpoint(url, method, endpointList),
    (error) => error instanceof EgressError && error.code === "NET_NOT_DECLARED",
    `${method} ${url}`,
  );
for (const url of [
  "https://api.vendor.test/v1/../secret",
  "https://api.vendor.test/v1/%2e%2e/secret",
  "https://api.vendor.test/v1/%2E%2e/secret",
  "https://api.vendor.test/v1%2fsecret",
  "https://api.vendor.test/v1\\secret",
  "https://api.vendor.test/v1/items#fragment",
  "https://api.vendor.test:443/v1/items",
  "https://user@api.vendor.test/v1/items",
  "https://api.vendor.test/v1/items\n",
  "http://api.vendor.test/v1/items",
])
  assert.throws(
    () => matchDeclaredEndpoint(url, "GET", endpointList),
    (error) => error instanceof EgressError && error.code === "NET_BLOCKED",
    url,
  );
assert.throws(
  () =>
    matchDeclaredEndpoint("https://api.vendor.test/v1/items", "GET", endpointList, [
      "https://api.vendor.test",
    ]),
  (error) => error instanceof EgressError && error.code === "NET_BLOCKED",
);

const makeEndpoint = (id, overrides = {}) => ({
  id,
  origin: "https://api.vendor.test",
  paths: ["/v1/"],
  methods: ["GET"],
  purpose: "Fetch vendor data",
  sends: ["none"],
  receives: ["json"],
  ...overrides,
});
const netA = {
  endpoints: [
    makeEndpoint("beta", { origin: "https://api2.vendor.test" }),
    makeEndpoint("alpha", {
      paths: ["/b", "/a"],
      methods: ["POST", "GET"],
      sends: ["user_input", "app_data"],
      receives: ["json", "text"],
    }),
  ],
};
const netB = {
  endpoints: [
    makeEndpoint("alpha", {
      paths: ["/a", "/b"],
      methods: ["GET", "POST"],
      sends: ["app_data", "user_input"],
      receives: ["text", "json"],
    }),
    makeEndpoint("beta", { origin: "https://api2.vendor.test" }),
  ],
};
const netHashA = await computeNetPolicyHash(netA);
assert.match(netHashA, /^[0-9a-f]{64}$/);
assert.equal(await computeNetPolicyHash(netB), netHashA);
assert.notEqual(
  await computeNetPolicyHash({
    endpoints: [makeEndpoint("alpha", { origin: "https://api3.vendor.test" })],
  }),
  await computeNetPolicyHash({ endpoints: [makeEndpoint("alpha")] }),
);
assert.notEqual(
  await computeNetPolicyHash({
    endpoints: [makeEndpoint("alpha", { purpose: "Fetch vendor updates" })],
  }),
  await computeNetPolicyHash({ endpoints: [makeEndpoint("alpha")] }),
);
assert.deepEqual(diffNetPolicies(null, netA), {
  added: ["alpha", "beta"],
  modified: [],
  removed: [],
});
assert.deepEqual(diffNetPolicies(netA, netB), { added: [], modified: [], removed: [] });
const netNext = {
  endpoints: [
    makeEndpoint("alpha", {
      purpose: "Fetch vendor updates",
      paths: ["/b", "/a"],
      methods: ["POST", "GET"],
      sends: ["user_input", "app_data"],
      receives: ["json", "text"],
    }),
    makeEndpoint("gamma", { origin: "https://api3.vendor.test" }),
  ],
};
assert.deepEqual(diffNetPolicies(netA, netNext), {
  added: ["gamma"],
  modified: ["alpha"],
  removed: ["beta"],
});
assert.deepEqual(diffNetPolicies(netA, null), {
  added: [],
  modified: [],
  removed: ["alpha", "beta"],
});

const commandDeclaration = CommandDeclarationSchema.parse({
  id: "convert",
  module: "compute/convert.wasm",
  purpose: "Convert input files",
  args: [
    {
      name: "source",
      type: "string",
      flag: "--source",
      required: true,
      maxLength: 16,
      pattern: "^[a-z0-9 ;$()-]+$",
    },
    { name: "count", type: "integer", flag: "--count", min: 1, max: 10 },
    { name: "ratio", type: "number", flag: "--ratio", min: "0.5", max: "2.5" },
    { name: "verbose", type: "boolean", flag: "--verbose" },
    { name: "pretty", type: "boolean" },
    { name: "mode", type: "enum", flag: "--mode", values: ["fast", "safe"] },
    { name: "input", type: "file", access: "read", required: true, maxBytes: 1024 },
    { name: "output", type: "file", access: "write", maxBytes: 2048 },
  ],
  limits: { timeoutMs: 1500, memoryPages: 64 },
});
const handleId = "01234567-89ab-4cde-8fab-0123456789ab";
const invocation = buildCommandInvocation(commandDeclaration, {
  source: "a b; $(id)",
  count: 3,
  ratio: 1.25,
  verbose: true,
  pretty: false,
  mode: "safe",
  input: handleId,
});
assert.deepEqual(invocation.argv, [
  "convert",
  "--source",
  "a b; $(id)",
  "--count",
  "3",
  "--ratio",
  "1.25",
  "--verbose",
  "false",
  "--mode",
  "safe",
  "/in/input",
  "/out/output",
]);
assert.deepEqual(invocation.readFiles, [
  {
    name: "input",
    virtualPath: "/in/input",
    handleId,
    maxBytes: 1024,
  },
]);
assert.deepEqual(invocation.writeFiles, [
  {
    name: "output",
    virtualPath: "/out/output",
    maxBytes: 2048,
  },
]);
const invocationWithFlagOff = buildCommandInvocation(
  CommandDeclarationSchema.parse({
    id: "flag",
    module: "compute/flag.wasm",
    purpose: "Check boolean flags",
    args: [
      { name: "verbose", type: "boolean", flag: "--verbose" },
      { name: "pretty", type: "boolean" },
    ],
    limits: { timeoutMs: 500, memoryPages: 8 },
  }),
  { verbose: false, pretty: true },
);
assert.deepEqual(invocationWithFlagOff.argv, ["flag", "true"]);
assert.equal(invocationWithFlagOff.readFiles.length, 0);
assert.equal(invocationWithFlagOff.writeFiles.length, 0);
for (const [input, pattern] of [
  [{ source: "missing required", count: 1 }, /Missing required command argument: input/],
  [
    {
      source: "a b",
      count: 3,
      ratio: 1.25,
      verbose: true,
      pretty: false,
      mode: "safe",
      input: handleId,
      unknown: 1,
    },
    /Unknown command argument: unknown/,
  ],
  [
    {
      source: "UPPER",
      count: 3,
      ratio: 1.25,
      verbose: true,
      pretty: false,
      mode: "safe",
      input: handleId,
    },
    /does not match pattern/,
  ],
  [
    {
      source: "x".repeat(17),
      count: 3,
      ratio: 1.25,
      verbose: true,
      pretty: false,
      mode: "safe",
      input: handleId,
    },
    /Invalid string argument/,
  ],
  [
    {
      source: "a b",
      count: 0,
      ratio: 1.25,
      verbose: true,
      pretty: false,
      mode: "safe",
      input: handleId,
    },
    /Invalid integer argument/,
  ],
  [
    {
      source: "a b",
      count: 1.5,
      ratio: 1.25,
      verbose: true,
      pretty: false,
      mode: "safe",
      input: handleId,
    },
    /Invalid integer argument/,
  ],
  [
    {
      source: "a b",
      count: 3,
      ratio: 3,
      verbose: true,
      pretty: false,
      mode: "safe",
      input: handleId,
    },
    /Invalid number argument/,
  ],
  [
    {
      source: "a b",
      count: 3,
      ratio: -0,
      verbose: true,
      pretty: false,
      mode: "safe",
      input: handleId,
    },
    /Invalid number argument/,
  ],
  [
    {
      source: "a b",
      count: 3,
      ratio: 1.25,
      verbose: true,
      pretty: false,
      mode: "other",
      input: handleId,
    },
    /Invalid enum argument/,
  ],
  [
    {
      source: "a b",
      count: 3,
      ratio: 1.25,
      verbose: "yes",
      pretty: false,
      mode: "safe",
      input: handleId,
    },
    /Invalid boolean argument/,
  ],
  [
    {
      source: "a b",
      count: 3,
      ratio: 1.25,
      verbose: true,
      pretty: false,
      mode: "safe",
      input: "not-a-uuid",
    },
    /Invalid file handle/,
  ],
  [
    {
      source: "a b",
      count: 3,
      ratio: 1.25,
      verbose: true,
      pretty: false,
      mode: "safe",
      input: handleId,
      output: handleId,
    },
    /Unexpected value for output argument/,
  ],
])
  assert.throws(() => buildCommandInvocation(commandDeclaration, input), pattern);
for (const bad of [
  { timeoutMs: 99, memoryPages: 1 },
  { timeoutMs: 30001, memoryPages: 1 },
  { timeoutMs: 100, memoryPages: 0 },
  { timeoutMs: 100, memoryPages: 1025 },
])
  assert(
    !CommandDeclarationSchema.safeParse({
      id: "bounds",
      module: "compute/bounds.wasm",
      purpose: "Check limits bounds",
      args: [],
      limits: bad,
    }).success,
  );
assert(
  !CommandDeclarationSchema.safeParse({
    id: "pattern",
    module: "compute/pattern.wasm",
    purpose: "Reject unsafe patterns",
    args: [{ name: "text", type: "string", pattern: "(a+)+" }],
    limits: { timeoutMs: 100, memoryPages: 1 },
  }).success,
);
assert(
  !CommandDeclarationSchema.safeParse({
    id: "dup",
    module: "compute/dup.wasm",
    purpose: "Reject duplicate args",
    args: [
      { name: "text", type: "string" },
      { name: "text", type: "integer", min: 0, max: 1 },
    ],
    limits: { timeoutMs: 100, memoryPages: 1 },
  }).success,
);

const inspectDeclaration = CommandDeclarationSchema.parse({
  id: "inspect",
  module: "compute/inspect.wasm",
  purpose: "Inspect input file",
  args: [
    {
      name: "input",
      type: "file",
      access: "read",
      required: true,
      accept: ["text/plain", "image/png"],
    },
  ],
  limits: { timeoutMs: 500, memoryPages: 16 },
});
const commandsA = [commandDeclaration, inspectDeclaration];
const commandsB = [
  {
    ...inspectDeclaration,
    args: inspectDeclaration.args.map((arg) => ({
      ...arg,
      ...(arg.type === "file" && arg.accept ? { accept: [...arg.accept].reverse() } : {}),
    })),
  },
  {
    ...commandDeclaration,
    args: [...commandDeclaration.args]
      .reverse()
      .map((arg) => (arg.type === "enum" ? { ...arg, values: [...arg.values].reverse() } : arg)),
  },
];
const digestsA = {
  "compute/convert.wasm": "1".repeat(64),
  "compute/inspect.wasm": "2".repeat(64),
};
const digestsB = {
  "compute/inspect.wasm": "2".repeat(64),
  "compute/convert.wasm": "1".repeat(64),
};
const commandsHash = await computeCommandsPolicyHash(commandsA, digestsA);
assert.match(commandsHash, /^[0-9a-f]{64}$/);
assert.equal(await computeCommandsPolicyHash(commandsB, digestsB), commandsHash);
assert.notEqual(
  await computeCommandsPolicyHash(commandsA, {
    ...digestsA,
    "compute/convert.wasm": "3".repeat(64),
  }),
  commandsHash,
);
assert.deepEqual(
  diffCommandsPolicies(
    { commands: commandsA, moduleDigestsByPath: digestsA },
    { commands: commandsB, moduleDigestsByPath: digestsB },
  ),
  { added: [], modified: [], removed: [], modulesChanged: [] },
);
const modifiedDeclaration = { ...commandDeclaration, purpose: "Convert input data files" };
const addedDeclaration = CommandDeclarationSchema.parse({
  id: "newcmd",
  module: "compute/new.wasm",
  purpose: "New command",
  args: [],
  limits: { timeoutMs: 500, memoryPages: 8 },
});
const commandsDiff = diffCommandsPolicies(
  commandsA,
  [modifiedDeclaration, inspectDeclaration, addedDeclaration],
  digestsA,
  { ...digestsA, "compute/inspect.wasm": "4".repeat(64) },
);
assert.deepEqual(commandsDiff, {
  added: ["newcmd"],
  modified: ["convert"],
  removed: [],
  modulesChanged: ["compute/inspect.wasm"],
});

assert.equal(isSdkVersionCompatible("3.0.0", ">=2.0.0 <3.0.0"), false);
for (const legacy of [
  { files: { pick: true } },
  { social: { shareCard: true } },
  { externalLinks: true },
  { camera: true },
])
  assert(!MiniAppPermissionsSchema.safeParse(legacy).success);
const declarations = MiniAppPermissionsSchema.parse({
  clipboard: { read: { rationale: "Paste a room code" }, write: true },
  audio: { background: { rationale: "Continue listening" } },
  location: { level: "coarse", rationale: "Show nearby rooms" },
  camera: { rationale: "Video call" },
  vault: { rationale: "Store local preferences" },
});
assert.deepEqual(deriveCapabilities(declarations).required.sort(), [
  "audio.background",
  "audio.playback",
  "clipboard.read",
  "clipboard.write",
  "location",
  "media.camera",
  "storage.vault",
]);
assert.equal(
  await computePermissionsPolicyHash({ audio: true, clipboard: true }),
  await computePermissionsPolicyHash({ clipboard: { write: true }, audio: { playback: true } }),
);
assert.notEqual(
  await computePermissionsPolicyHash(declarations),
  await computePermissionsPolicyHash({
    ...declarations,
    location: { ...declarations.location, level: "precise" },
  }),
);
const audioFrame = {
  type: "mediaAudioFrame",
  streamId: crypto.randomUUID(),
  sampleRate: 48000,
  channels: 1,
  seq: 0,
  pcm: new Float32Array(4096),
};
assert(GuestControlMessageSchema.safeParse(audioFrame).success);
assert(
  !GuestControlMessageSchema.safeParse({ ...audioFrame, pcm: new Float32Array(4097) }).success,
);
assert(!GuestControlMessageSchema.safeParse({ ...audioFrame, pcm: new Uint8Array(128) }).success);

assert.equal(isSdkVersionCompatible("3.0.0", ">=3.0.0 <4.0.0"), true);
assert.equal(isSdkVersionCompatible("3.0.0", "^3.0.0"), true);
assert.equal(isSdkVersionCompatible("3.0.0", "3.0.0"), true);
assert.equal(isSdkVersionCompatible("3.1.0", "^3.1.0"), true);
{
  const requirements = LimitRequirementsSchema.parse({
    limits: {
      requiredMin: { maxCollectionRecords: 5000 },
      preferredMin: { maxNetConcurrency: 4 },
      selfMax: { maxVaultKeys: 10 },
    },
  });
  const snapshot = resolveLimits(
    { maxCollectionRecords: 8000, maxNetConcurrency: 2 },
    requirements,
  );
  assert.deepEqual(snapshot.unavailable, []);
  assert.deepEqual(snapshot.degraded, ["maxNetConcurrency"]);
  assert.equal(snapshot.values.maxVaultKeys, 10);
  assert.deepEqual(resolveLimits({ maxCollectionRecords: 4000 }, requirements).unavailable, [
    "maxCollectionRecords",
  ]);
  assert.throws(() => resolveLimits({ maxNetConcurrency: 999 }));
  assert.throws(() => resolveLimits({ typo: 5 }));
  assert.throws(() =>
    LimitRequirementsSchema.parse({
      limits: { requiredMin: { maxKvBytes: 10 }, selfMax: { maxKvBytes: 9 } },
    }),
  );
}
assert.equal(isSdkVersionCompatible("3.1.0", "^3.2.0"), false);
assert.equal(isSdkVersionCompatible("3.1.0", "3.1.0"), true);
assert.equal(isSdkVersionCompatible("3.1.1", "3.1.0"), false);
assert.equal(isSdkVersionCompatible("4.0.0", ">=3.0.0 <4.0.0"), false);
assert.equal(isSdkVersionCompatible("1.9.9", ">=3.0.0 <4.0.0"), false);
assert.equal(isSdkVersionCompatible("3.1.0+abc", "^3.1.0"), true);
assert.equal(isSdkVersionCompatible("3.0", ">=3.0.0 <4.0.0"), false);
assert.equal(isSdkVersionCompatible("3.0.0", ">=1.0.0"), false);
assert.equal(isSdkVersionCompatible("3.0.0", "*"), false);

for (const key of ["a", "a.b:c_d-1", ".env", "x".repeat(128)])
  assert.equal(KvKeySchema.parse(key), key);
for (const key of [".", "..", "", "a/b", "a b", "a#b", "x".repeat(129)])
  assert(!KvKeySchema.safeParse(key).success, JSON.stringify(key));
assert.deepEqual(KvPutRequestSchema.parse({ value: 1 }), { scope: "user", value: 1 });
assert(
  KvPutRequestSchema.safeParse({ value: 1, scope: "app", ifAbsent: true, expectedVersion: 0 })
    .success,
);
for (const bad of [
  { value: 1, scope: "app", ifAbsent: true, expectedVersion: 2 },
  { value: 1, extra: true },
  { value: 1, expectedVersion: -1 },
  { value: 1, scope: "global" },
])
  assert(!KvPutRequestSchema.safeParse(bad).success);

const symbol = String.fromCodePoint(0x1f375);
for (const value of [symbol, "\\uD83C\\uDF75", "\\u{1F375}", "\\u2600"]) {
  for (const file of ["ui.ts", "ui.tsx", "ui.js", "style.css", "manifest.json"]) {
    const source =
      file === "manifest.json"
        ? JSON.stringify({ name: value })
        : file === "style.css"
          ? `p{content:"${value}"}`
          : `const label="${value}"`;
    assert.throws(() => guardSource(file, source), /ZERO-EMOJI/);
  }
}
for (const source of [
  'const c="\\x23ff0000"',
  'const c="#"+"abcdef"',
  "const s={borderRadius:8}",
  'const s={["font"+"Size"]:16}',
  'const s={boxShadow:"0 0 4px black"}',
  '<div style={{color:"red"}}/>',
  '<div style={{ fontFamily:"Arial" }}/>',
  '<div className="text-[10px]"/>',
  'el.style.fontSize="1rem"',
  'el.style.setProperty("border-radius","20%")',
  "<div style={{fontSize: (18 satisfies number)}} />",
  "const n = 18 as const; const size = n!; const s = {fontSize: (size satisfies number)}",
  'const color = "rebecca" + "purple"; const s = {color}',
  'const red = "red"; const s = {borderTop: `1px solid ${red}`}',
  'const s = {border: "1px solid red"}',
  'const shade = "navy"; const s = {outline: shade}',
  'const name = "fontSize"; el.style[name as string] = "18px"',
  'const s = {backgroundImage: "linear-gradient(Canvas, AliceBlue)"}',
  'const s = {color: "var(--colorBrandForeground1, red)"}',
  'const x = "currentColor"; { const x = "white"; el.style.color = x }',
  'let tokens = {colorBrandBackground:"blue"}; const s={background:tokens.colorBrandBackground}',
  'el.style["setProperty"]("font-size","21px")',
  'const k="set"+"Property"; (el.style as any)[k satisfies string]("color","teal")',
  '((el.style as any)["set" + "Property" satisfies string]!)("font","18px Arial")',
  'const k="cssText"; el["style"][k as string] = "font-size:" + "19px"',
  "el.style.cssText = unknownStyle",
  'el["setAttribute"]("st" + "yle", "border-radius:4px")',
  'const set="setAttribute"; (el as any)[set]("style", styleFromNetwork())',
  'Object["assign"](el["style"], {["font" + "Size"]:23})',
  "Object.assign(el.style, fromOutside())",
  'Object["assign"](el.style, {get color(){return "navy"}})',
  'el.style["cssText"] += futureStyle()',
  'el.style["removeProperty"](unknownProperty)',
  'el.style.setProperty("--x", "19px"); el.style.fontSize="var(--x)"',
  'el.style["setProperty"]("--paint","navy"); el.style.color="var(--paint)"',
  '<div style={{"--x":"19px",fontSize:"var(--x)"}}/>',
  '<div style={{"--x":"red",backgroundColor:"var(--x)"}}/>',
  "const x={color:tokens.colorMadeUp}",
  'const x={fontSize:"var(--fontSizeBase300, var(--fontSizeBase200, 19px))"}',
  '<FluentBadge color="red" />',
  "const a = b; const b = a; el.style.color = a",
  "const n = unknownSize(); const s = {fontSize: n}",
])
  assert.throws(() => guardSource("ui.tsx", source), /USE-TOKEN/);
assert.throws(
  () => guardSource("ui.ts", "const n = <number>(16!); const s = {fontSize:n}"),
  /USE-TOKEN/,
);
assert.throws(() => guardSource("ui.js", 'el.style["fontSize"] = "20px"'), /USE-TOKEN/);
assert.throws(() => guardSource("ui.js", 'const c="yellow"; el.style["color"]=c'), /USE-TOKEN/);
assert.throws(() => guardSource("ui.js", 'window.confirm("继续？")'), /NATIVE-DIALOG/);
for (const css of [
  "color:blue",
  "color:oklch(1 0 0)",
  "font-size:14px",
  "font-family:Arial",
  'font-family:"Arial"',
  "border-radius:4px",
  "box-shadow:0 1px 2px black",
  "border:1px solid red",
  "border-top: solid aqua",
  "border-bottom: 1px dashed BlUe",
  "border-right: solid papayawhip",
  "border-left: solid darkslategrey",
  "border-color: currentColor linen",
  "outline:1px solid r\\65 d",
  "background:linear-gradient(90deg,\nvar(--colorBrandBackground),blue)",
  "background-image:repeating-conic-gradient(transparent, hotpink 25%)",
  "border-image:radial-gradient(white,transparent) 1",
  "font:italic 16px/2 sans-serif",
  "text-decoration: underline dotted darkgoldenrod",
  "filter:drop-shadow(1px 1px black)",
  "--accent: red; color:var(--accent)",
  "--x:19px; --y:var(--x); font-size:var(--y)",
  "--x:19px; font:var(--x) var(--fontFamilyBase)",
  "--ink:teal; background:linear-gradient(var(--ink),transparent)",
  "--ink:navy; outline:1px solid var(--ink)",
  "--radius:9px; border-start-end-radius:var(--radius)",
  "--shade:0 0 3px; box-shadow:var(--shade)",
  "--face:'Arial';font-family:var(--face)",
  "color:var(--colorBrandForeground99)",
  "font-size:var(--fontSizeBase999, var(--fontSizeBase300))",
  "--a:var(--b);--b:var(--a);fill:var(--a)",
  "--fontSizeBase300:21px; font-size:var(--fontSizeBase300)",
  "--x:var(--colorBrandBackground, red); stroke:var(--x)",
])
  assert.throws(() => guardSource("style.css", `div{${css}}`), /USE-TOKEN/);
assert.throws(() => guardSource("manifest.json", '{"accent":"\\u0023fff"}'), /USE-TOKEN/);
guardSource(
  "room.tsx",
  '<div style={{color:tokens.colorNeutralForeground1,borderRadius:"var(--borderRadiusMedium)"}}>茶室</div>',
);
guardSource("style.css", "div{color:var(--colorBrandForeground1);box-shadow:var(--shadow4)}");
guardSource(
  "ui.tsx",
  'const n=("var(--fontSizeBase300)" as const)!; const s={fontSize:n satisfies string};',
);
guardSource("ui.tsx", 'const x="red"; { const x="currentColor"; el.style["color"]=x }');
guardSource("ui.tsx", "const border = `1px solid ${tokens.colorNeutralStroke1}`; const s={border}");
guardSource("ui.ts", 'const k="fontSize"; el.style[k]=tokens.fontSizeBase300');
guardSource(
  "style.css",
  "p{outline:var(--strokeWidthThin) solid Highlight; border: 1px solid currentColor; background:linear-gradient(90deg, transparent, var(--colorBrandBackground) 75%)}",
);
guardSource(
  "style.css",
  "p{font:inherit; background:initial; border-color:unset; color:CanvasText}",
);
guardSource("icon.svg", '<svg><path fill="url(#abc)" stroke="currentColor"/></svg>');
guardSource("ui.tsx", '<svg><path fill="url(#paint)" stroke="none"/></svg>');
guardSource("manifest.json", '{"icon":"Book","name":"茶室"}');
for (const data of [
  '{"panel":[{"style":{"fontSize":23}}]}',
  '{"style":{"color":"rebeccapurple"}}',
  '{"style":{"--x":"navy","color":"var(--x)"}}',
  '{"style":{"fontSize":[19]}}',
])
  assert.throws(() => guardSource("data.json", data), /USE-TOKEN/);
for (const data of ['{"title":"\\uD83C\\uDF75"}', JSON.stringify({ label: symbol })])
  assert.throws(() => guardSource("data.json", data), /ZERO-EMOJI/);
const alias = ["ui.css", "p{font-size:var(--a, var(--fontSizeBase300, var(--text-sm)))}"];
const defs = ["data.json", '{"--a":"var(--b)","--b":"var(--fontSizeBase200)"}'];
guardSources([alias, defs]);
for (const other of [
  ["other.css", ":root{--b:19px}"],
  ["override.ts", 'el.style["setProperty"]("--fontSizeBase200","17px")'],
  ["theme.css", ".a{--text-sm:19px}"],
])
  assert.throws(() => guardSources([alias, defs, other]), /USE-TOKEN/);
guardSource(
  "style.css",
  ":root{--unit:19px}p{width:var(--unit);height:var(--unit);gap:var(--unit);grid:auto / var(--unit)}",
);
guardSource(
  "ui.tsx",
  'const obj={"--ink":tokens.colorNeutralForeground1,color:"var(--ink)"};Object["assign"](el.style,obj);el.style["removeProperty"]("color")',
);
guardSource(
  "ui.tsx",
  'el["setAttribute"]("style","--x:var(--fontSizeBase300);font-size:var(--x)")',
);
// Exercise both the source grammar and the compiler's actual declarations.
for (const word of [
  "[--tw-ring-color:plum] ring-1",
  "md:hover:![font-size:27px]",
  "dark:[color:tomato]!",
  "[background:indigo]",
  "[border:1px_solid_teal]",
  "text-[27px]",
  "bg-[tomato]",
  "!hover:bg-[tomato]",
  "drop-shadow-[1px_2px_3px_indigo]",
  "drop-shadow-red-500",
  "[--color-red-500:var(--colorBrandForeground1)] text-red-500",
  "text-[color:var(--colorBrandBackground,var(--ink))]",
  "[--x:29px] md:text-(length:--x)",
  "text-[length:var(--size)]",
  "text-[color:var(--ink)]",
  "text-(length:--size)",
  "text-(color:--ink)",
  "text-(length:--fontSizeBase300,29px)",
  "text-4xl",
  "hover:decoration-red-500",
  "border-x-[teal]",
  "shadow-lg",
  "font-bold",
  "rounded-3xl",
  ...[
    "text",
    "bg",
    "border",
    "outline",
    "ring",
    "fill",
    "stroke",
    "decoration",
    "accent",
    "caret",
    "shadow",
    "from",
    "via",
    "to",
    "rounded",
    "font",
  ].map((root) => `${root}-(--ink)`),
]) {
  const defs = ["defs.css", ":root{--size:29px;--ink:teal}"];
  for (const entry of [
    ["view.tsx", `<div className="${word}"/>`],
    ["theme.json", JSON.stringify({ list: [`block ${word} flex`] })],
  ])
    assert.throws(() => guardSources([entry, defs]), /USE-TOKEN/, word);
}
for (const css of [
  '@property --fontSizeBase300{syntax:"*";inherits:true}',
  '@property --fui-font-size-300{syntax:"<length>";inherits:false;initial-value:31px}',
  '@property --text-sm{syntax:"*";inherits:false}',
  '@property --x{syntax:"*";inherits:true}p{--x:var(--fontSizeBase300);font-size:var(--x)}',
  '@property --x{syntax:"<length>";inherits:false;initial-value:31px}p{--y:var(--x);font-size:var(--y)}',
  '@property --x{syntax:"<color>";inherits:true;initial-value:indigo}p{--x:var(--colorBrandBackground);color:var(--x)}',
  '@property --x{syntax:"*";inherits:true;initial-value:var(--colorBrandBackground)}p{--x:teal;color:var(--x)}',
]) {
  assert.throws(() => guardSource("theme.css", css), /USE-TOKEN/);
  assert.throws(() => guardSource("sheet.ts", `const sheet=${JSON.stringify(css)}`), /USE-TOKEN/);
  assert.throws(() => guardSource("panel.html", `<style>${css}</style>`), /USE-TOKEN/);
}
for (const source of [
  'const keys=Object.freeze({nested:{size:"font"+"Size"}});const view=<p style={{[keys.nested["size"]]:"26px"}}/>',
  'const obj={tone:"color"} satisfies Record<string,string>;const style={[obj.tone]:"teal"};const view=<div style={style}/>',
  'const keys={a:{name:"font-size"}} as const; Object.assign(el.style,{[keys.a.name]:"26px"})',
  'const k={size:"width"};k.size="fontSize";const view=<div style={{[k.size]:"19px"}}/>',
  'const view=<div style={{[unknown]:"red"}}/>',
  "const view=<div style={{...{[unknown]:readValue()}}}/>",
  'const s=el["style"];s["setProperty"]["call"](s,"font-size","24px")',
  'CSSStyleDeclaration.prototype.setProperty.apply(el.style,["color","teal"])',
  'const fn=CSSStyleDeclaration["prototype"]["setProperty"];Reflect["apply"](fn,el.style,["font-size","28px"])',
  'const args=["style","color:teal"] as const;HTMLElement.prototype.setAttribute["apply"](el,args)',
  'const attr=Element.prototype["setAttribute"];attr.call(el,"style","font-size:28px")',
  'const s=el.style; const fn=s.setProperty.bind(s); const set=fn;set("font-size","25px")',
  'const s=el.style;let setter;setter=s.setProperty["bind"](s,"color");setter["apply"](null,["teal"])',
  'let f=el.setAttribute.bind(el,"style");f.call(null,"color:teal")',
  'el.style.setProperty.bind(el.style,"font-size")("24px")',
  'const s=el.style;const f=s.setProperty.bind(s,"--tone");f("teal");s.color="var(--tone)"',
  'const {setProperty:put}=el.style;put.call(el.style,"color","teal")',
  "Reflect.apply(el.style.setProperty,el.style,unknownArgs)",
  "el.style.setProperty.apply(el.style,argsFromOutside())",
  'function write(){put("29px")} const put=el.style.setProperty.bind(el.style,"font-size");write()',
  'function write(){const put=f;put("29px")} const f=el.style.setProperty.bind(el.style,"font-size");write()',
  'const args=["color","CanvasText"];args[1]="teal";el.style.setProperty.apply(el.style,args)',
  'const args=["color","CanvasText"];args.splice(1,1,"teal");Reflect.apply(el.style.setProperty,el.style,args)',
  'const fn=el.style.setProperty.bind(el.style);fn("color","CanvasText");fn("color","teal")',
  "const set=el.style.setProperty;export {set}",
  'const k={tone:"color"};const data={};Object.assign(data,{[k.tone]:"teal"});const v=<p style={data}/>',
  'const k={tone:"color"};let data={[k.tone]:"teal"};const v=<p style={data ?? {}}/>',
  'const keys={tone:"color"};const v=<div style={Object.assign({}, {[keys.tone]:"teal"})}/>',
  "consume(el.style.setProperty)",
  'const fn=el.setAttribute.bind(el,"style");consume(fn)',
  "const fn=el.style.setProperty; send(fn)",
  'const view=<div className="[--size:29px] text-(length:--size)"/>',
  "const view=<div className={`flex ${name} [color:teal]`}/>",
])
  assert.throws(() => guardSource("view.tsx", source), /USE-TOKEN/, source);
for (const source of [
  'const KEYS=Object.freeze({props:{size:"font"+"Size"},values:{body:"var(--fui-font-size-300)"}} as const);const styles={[KEYS.props.size]:KEYS["values"].body};const view=<div style={{...styles}}/>',
  'const keys={key:"Size"} satisfies Record<string,string>;Object.assign(el.style,{[`font${keys.key}`]:tokens.fontSizeBase300})',
  'const obj={tone:"color"};const data={[obj.tone]:"teal",[other]:42};',
  'const s=el.style;const set=s.setProperty.bind(s,"font-size");set("var(--fontSizeBase300)");set.apply(null,["var(--fontSizeBase200)"])',
  'const attr=Element.prototype.setAttribute;Reflect.apply(attr,el,["style","color:Highlight"])',
  'const args=["color","CanvasText"];CSSStyleDeclaration.prototype.setProperty.apply(el.style,args)',
  'const s=el.style;const f=s.setProperty;const put=f.bind(s,"color");Reflect.apply(put,null,["CanvasText"])',
  'const v=<div className="drop-shadow-accent [--w:2px] ring-(length:--w) [--ink:CanvasText] text-[color:var(--ink,Highlight)]"/>',
  'const v=<div className="shadow-none rounded-none bg-[Canvas] text-[color:CanvasText]"/>',
  'const v=<div className="md:dark:[color:CanvasText] text-sm font-semibold ring-1 ring-accent shadow-xs rounded-md"/>',
])
  guardSource("panel.tsx", source);
guardSources([
  [
    "classes.json",
    JSON.stringify({
      classes:
        "text-[length:var(--size)] hover:bg-(--ink) [--size:var(--fontSizeBase300)] [width:24px] gap-[7px] p-[5px]",
    }),
  ],
  [
    "theme.css",
    '@property --gap{syntax:"<length>";inherits:false;initial-value:10px}p{--ink:var(--colorBrandBackground);padding:var(--gap)}',
  ],
]);
assert.throws(() => guardSource("theme.css", "p{@apply hover:text-[28px]}"), /USE-TOKEN/);
// Compare each indirect form with identical input at the style sink.
const sizeToken = "var(--fontSizeBase300)";
const inkToken = "var(--colorBrandForeground1)";
const route = (code) => `const K=Object.freeze({size:"fontSize",tone:"color"} as const);${code}`;
for (const [before, read] of [
  ["const list=Object.freeze([{[K.size]:V}] as const);", "list[0]"],
  ['const list=[{[K.size]:V}] as const;const i="0";', "list[i]"],
  ["const list=[...[{}, {[K.size]:V}]];", "list.at(-1)"],
  ["const list=[{}, {[K.size]:V}];", "list[dynamic]"],
  ["const list=[{[K.size]:V},{}];", "list.at(dynamic)"],
  ["const {box:{sample:x}}={box:{sample:{[K.size]:V}}};", "x"],
  ['const key="a";const {[key]:x}={a:{[K.size]:V}};', "x"],
  ["const {sample:x={[K.size]:V}}={};", "x"],
  ["const {unused,...x}={unused:1,[K.size]:V};", "x"],
  ["const [a,,third={[K.size]:V},...tail]=[0];", "third"],
  ["const [a,,...tail]=[0,1,{[K.size]:V}];", "tail[0]"],
  ["let x; ({rules:[x]}={rules:[{[K.size]:V}]});", "x"],
  ['var x={};if(flag)x={[K.size]:V};else x={width:"2px"};', "x"],
  ["let x={};x||={[K.size]:V};", "x"],
  ["const f=({list:[x]})=>x;", "f({list:[{[K.size]:V}]})"],
  ["function f({item:x}){const y=x;return y}", "f({item:{[K.size]:V}})"],
  ["const a=[{[K.size]:V}]; const pick=()=>a[0];", "pick()"],
  ["", "(([x])=>x)([{[K.size]:V}])"],
  ["", "Object.fromEntries([[K.size,V]] as const)"],
  ["", "Object.assign({},...( [{[K.size]:V}] as const))"],
  ["", "(0,({...{[K.size]:V}} satisfies object))"],
  ["", "flag?{}:{[K.size]:V}"],
  ["", "flag && {[K.size]:V}"],
  ["", "({} || {[K.size]:V})"],
  ["", "({} ?? {[K.size]:V})"],
]) {
  for (const sink of ["const v=<p style={READ}/>", "Object.assign(el.style,READ)"]) {
    const sample = route(before + sink.replace("READ", read));
    const negative = sample.replace("V", '"26px"');
    assert.throws(() => guardSource("styles.tsx", negative), /USE-TOKEN/, negative);
    const positive = sample.replace("V", JSON.stringify(sizeToken));
    assert.doesNotThrow(() => guardSource("styles.tsx", positive), positive);
  }
}
for (const source of [
  'const view=<div style={{[key]:"var(--fontSizeBase300)"}}/>',
  "const view=<div style={external()}/>",
  "const a=[{}];external(a);const view=<div style={a[0]}/>",
  "const {assign:copy}=Object;copy(el.style,external())",
  "let a={};for(a of items) {const view=<div style={a}/>}",
  'const a={};[a[other]]=["teal"];const view=<div style={a}/>',
  'const c=flag?"setAttribute":"other";el[c]("style","color:teal")',
  "const view=<div style={{...external()}}/>",
  "const view=<div style={flag?{}:external()}/>",
  "const view=<div style={Object.fromEntries([[key,tokens.colorNeutralForeground1]])}/>",
  "const x=[{}]; const y=x; y[0][key]=value;const view=<div style={x[0]}/>",
  'const x=[{}];x.push({[K.tone]:"red"});const view=<div style={x[i]}/>',
  'const view=<div style={{[K.tone]:flag?"teal":tokens.colorNeutralForeground1}}/>',
  "const x={get a(){return {}}};const view=<div style={x.a}/>",
  "const next=()=>next(); const view=<div style={next()}/>",
  'function f({x}){return <p style={x}/>} f({x:{[K.size]:"26px"}})',
  'const v=(({a:[x]})=><div style={x}/>)({a:[{[K.tone]:"teal"}]})',
  'const a=["color:teal"];el.style.cssText=a.at(0)',
  'const {x}={x:"teal"};el.style.setProperty(K.tone,x)',
  'const {x}={x:"color:teal"};el.setAttribute("style",x)',
  'const [x]=[K.tone];el.style[x]="teal"',
  "el.style[unknown]=tokens.fontSizeBase300",
  "const s=el.style;s.width=opaque()",
  'import {panel} from "./panel";const v=<div style={panel.style}/>',
  'function f(x){return <p style={x}/>} f({[K.size]:"var(--fontSizeBase300)"});[{[K.size]:"26px"}].map(f)',
  'function f(x){return <p style={x}/>} f({[K.size]:"var(--fontSizeBase300)"});f.call(null,{[K.size]:"26px"})',
  'function Box({x}){return <p style={x}/>} Box({x:{[K.size]:"var(--fontSizeBase300)"}});const v=<Box x={{[K.size]:"26px"}}/>',
  'export function f(x){return <p style={x}/>} f({[K.size]:"var(--fontSizeBase300)"})',
  'const o={};Object.setPrototypeOf(o,{[K.size]:"26px"});const v=<p style={o}/>',
  'const d={[K.size]:"var(--fontSizeBase300)"};const p=[d,{[K.size]:"26px"}];Object.assign(...p);const v=<p style={d}/>',
  'const l=[{[K.size]:"var(--fontSizeBase300)"}];Array.prototype.unshift.call(l,{[K.size]:"26px"});const v=<p style={l[0]}/>',
  'const o={[K.size]:"var(--fontSizeBase300)"};Object.assign.call(Object,o,{[K.size]:"26px"});const v=<p style={o}/>',
  'const o={[K.size]:"var(--fontSizeBase300)"};Reflect.apply(Object.assign,Object,[o,{[K.size]:"26px"}]);const v=<p style={o}/>',
  'const l=[{[K.size]:"var(--fontSizeBase300)"}];const op=flag?"unshift":"slice";(l as any)[op]({[K.size]:"26px"});const v=<p style={l[0]}/>',
  'const a=[{[K.size]:"26px"},{[K.size]:"var(--fontSizeBase300)"}];const i=0&&1;const v=<p style={a[i]}/>',
  'const a=[{[K.size]:"26px"},{[K.size]:"var(--fontSizeBase300)"}];const i=flag&&1;const v=<p style={a[i]}/>',
  'const [copy]=[Object.assign];copy(el.style,{[K.size]:"26px"})',
  'const t={c:Object.assign};t.c(el.style,{[K.size]:"26px"})',
  'const t={c:Object.assign};external(t);t.c(el.style,{[K.size]:"26px"})',
  'externalHelper(el.style,{[K.size]:"26px"})',
  'Reflect.set(el.style,K.size,"26px")',
  'const {set}=Reflect;set(el.style,K.size,"26px")',
  'Object.defineProperty(el.style,K.size,{value:"26px"})',
  'el.setAttributeNS(null,"style","color:teal")',
  'sheet.insertRule("h1{color:teal}")',
  "sheet.replaceSync(opaque())",
  'const entries:any[]=[];entries.push(["style",{[K.size]:"26px"}]);const props=Object.fromEntries(entries);const v=<h1 {...props}/>',
  'const props=Object.fromEntries([["style",{[K.size]:"26px"}]] as const);const v=React.createElement("h1",props)',
  'const attr=flag?"style":"id";const props={[attr]:{[K.size]:"26px"}}',
  'const a=flag?"font-size":"color";const b=flag?"26px":"teal";const css=`${a}:${b}`',
  'const cls=`${flag?"text-":"bg-"}[27px]`',
])
  assert.throws(() => guardSource("styles.tsx", route(source)), /USE-TOKEN/, source);
for (const source of [
  "const v=(({a:[x]})=><div style={x}/>)({a:[{[K.tone]:tokens.colorBrandForeground1}]})",
  'const data={[K.tone]:"teal",[other]:getNumber()};consume(data)',
  'const data={favoriteColor:"teal",mask:42,filter:search()};consume(data)',
  'const {x}={x:"color:CanvasText"};el.setAttribute("style",x)',
  'el.setAttributeNS(null,"style","color:CanvasText")',
  "Reflect.set(el.style,K.tone,tokens.colorBrandForeground1)",
  "const [x]=[K.tone];el.style[x]=tokens.colorBrandForeground1",
  "const [x]=[K.tone];el.style.setProperty(x,tokens.colorBrandForeground1)",
  'const a=["color:Highlight"];el.style.cssText=a.at(0)',
  'const view=<p style={{width:"26px",...(mobile&&{height:"32px"})}}/>',
  'const props={style:{[K.size]:"var(--fontSizeBase300)"}};const v=React.createElement("h1",props)',
  'const apply=(s:any)=>s.setProperty("color","CanvasText");apply(el.style)',
  "function Wrap(props:any){return <div {...props}/>}",
])
  assert.doesNotThrow(() => guardSource("styles.tsx", route(source)), source);
for (const [name, js] of [
  ["-webkit-border-start-color", "WebkitBorderStartColor"],
  ["-moz-border-end", "MozBorderEnd"],
  ["-o-border-before", "OBorderBefore"],
  ["-ms-border-after-color", "msBorderAfterColor"],
  ["-webkit-text-emphasis-color", "WebkitTextEmphasisColor"],
  ["-webkit-text-emphasis", "WebkitTextEmphasis"],
  ["-epub-text-emphasis-color", "EpubTextEmphasisColor"],
  ["-epub-text-emphasis", "EpubTextEmphasis"],
  ["-webkit-text-fill-color", "WebkitTextFillColor"],
  ["-webkit-text-stroke", "WebkitTextStroke"],
  ["-webkit-tap-highlight-color", "WebkitTapHighlightColor"],
  ["-webkit-column-rule", "WebkitColumnRule"],
  ["-moz-border-top-colors", "MozBorderTopColors"],
  ["-ms-grid-line-color", "msGridLineColor"],
  ["mask-image", "maskImage"],
  ["custom-paint-color", "customPaintColor"],
]) {
  for (const [file, form] of [
    ["a.css", `a{${name}:V}`],
    ["a.tsx", `<p style={{${js}:"V"}}/>`],
    ["a.tsx", `el.style.setProperty("${name}","V")`],
    ["a.tsx", `<p className="[${name}:V]"/>`],
  ]) {
    assert.throws(() => guardSource(file, form.replace("V", "teal")), /USE-TOKEN/, form);
    assert.doesNotThrow(() => guardSource(file, form.replace("V", inkToken)), form);
  }
}
for (const decl of [
  "-webkit-border-top-left-radius:5px",
  "-khtml-border-radius:6px",
  "-moz-border-radius-topleft:6px",
  "-webkit-box-shadow:0 1px 1px",
  "-webkit-font-size-delta:23px",
  "-ms-font-family:serif",
  "-o-font-size:18px",
  "-webkit-filter:drop-shadow(0 1px tomato)",
  "-webkit-text-emphasis:filled dot teal",
  "-epub-text-emphasis:filled dot tomato",
  "--tone:teal;-webkit-text-emphasis-color:var(--tone)",
  "mask:linear-gradient(var(--colorNeutralForeground1),teal)",
  "-webkit-mask-image:linear-gradient(white,transparent)",
  ...[
    "#fed",
    "rgb(1 2 3)",
    "hsla(0,0%,0%,1)",
    "hwb(0 0% 0%)",
    "lab(20 0 0)",
    "lch(90 1 2)",
    "oklab(0 0 0)",
    "oklch(0 0 0)",
    "color(srgb 0 0 0)",
    "color-mix(in srgb,Canvas,Highlight)",
    "light-dark(Canvas,Highlight)",
  ].map((value) => `-webkit-border-start-color:${value}`),
])
  assert.throws(() => guardSource("a.css", `p{${decl}}`), /USE-TOKEN/, decl);
guardSource(
  "a.css",
  "p{color-scheme:dark;forced-color-adjust:auto;print-color-adjust:exact;-webkit-print-color-adjust:exact;color-interpolation-filters:sRGB;color-rendering:auto;caret-color:auto;accent-color:auto;-webkit-text-emphasis:filled dot var(--colorBrandForeground1);-epub-text-emphasis:filled dot var(--colorBrandForeground1);-webkit-box-shadow:var(--shadow4);-webkit-font-size-delta:var(--fontSizeBase300);-webkit-border-bottom-left-radius:var(--borderRadiusMedium)}",
);
const buildStyles = guardSources([
  ["data.json", JSON.stringify({ words: ["md:hover:[width:27px]", "text-(length:--body)"] })],
  ["view.tsx", 'const className="text-sm bg-(--colorBrandBackground)"'],
  ["styles.css", ":root{--body:var(--fontSizeBase300)}"],
]);
const css = await buildStyles();
assert.match(css, /width:\s*27px/);
assert.match(css, /font-size:\s*var\(--body\)/);
assert.match(css, /background-color:\s*var\(--colorBrandBackground\)/);
const base = process.env.DAYDREAM_TEST_PORT_BASE;
try {
  Reflect.deleteProperty(process.env, "DAYDREAM_TEST_PORT_BASE");
  assert.equal(testPort(100), 0);
  process.env.DAYDREAM_TEST_PORT_BASE = "41000";
  assert.equal(testPort(999), 41999);
  for (const offset of [20, 21, 30, 31, 50, 52, 100, 400]) {
    const { EventEmitter } = await import("node:events");
    const probe = new EventEmitter();
    const attempts = [];
    probe.listen = (port) => {
      attempts.push(port);
      queueMicrotask(() => {
        if (attempts.length === 1) probe.emit("error", { code: "EADDRINUSE" });
        else probe.emit("listening");
      });
    };
    probe.address = () => ({ port: attempts.at(-1) });
    assert.equal(await listenProbe(probe, offset), 41002 + offset);
    assert.deepEqual(attempts, [41000 + offset, 41002 + offset]);
  }
  assert.throws(() => testPort(1000));
  for (const value of ["", "65535", "0", "41000oops"]) {
    process.env.DAYDREAM_TEST_PORT_BASE = value;
    assert.throws(() => testPort(1));
  }
} finally {
  if (base === undefined) Reflect.deleteProperty(process.env, "DAYDREAM_TEST_PORT_BASE");
  else process.env.DAYDREAM_TEST_PORT_BASE = base;
}
console.log("Topology, HTTP, RPC, guard and port boundary tests passed");
