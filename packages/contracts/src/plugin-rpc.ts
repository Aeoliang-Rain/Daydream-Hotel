import { z } from "zod";
import { CurrentUserDtoSchema, MemberSummarySchema } from "./auth.js";
import {
  EGRESS_RECEIVES_TYPES,
  EgressMethodSchema,
  MAX_NET_REQUEST_BYTES,
  MAX_NET_RESPONSE_BYTES,
  MAX_NET_TIMEOUT_MS,
  NetEndpointPathSchema,
} from "./egress.js";
import { CursorPaginationMetaSchema } from "./envelope.js";
import { ErrorCodeSchema } from "./errors.js";
import { UploadedFileDtoSchema } from "./files.js";
import { DataItem, DataListArgs, DataPage, DataPutArgs } from "./managed-data.js";
import {
  CollectionBatchRequestSchema,
  CollectionCreateRequestSchema,
  CollectionEventSchema,
  CollectionNameSchema,
  CollectionOrderBySchema,
  CollectionOrderSchema,
  CollectionPatchRequestSchema,
  CollectionRecordDtoSchema,
  CollectionSortTypeSchema,
  ConsentDecisionSchema,
  GuestThemeSchema,
  KvKeySchema,
  KvListItemSchema,
  KvListQuerySchema,
  KvPutRequestSchema,
  KvScopeSchema,
  KvValueDtoSchema,
  LocationPermissionLevelSchema,
  MiniAppAccentPresetSchema,
  MiniAppDisplayModeSchema,
  PermissionIdSchema,
  PermissionStatusDtoSchema,
  SDK_VERSION,
  VaultKeySchema,
} from "./miniapp.js";
import { ActivityEventDtoSchema, AnnounceFeedRequestSchema } from "./social.js";

const id = z.number().int().positive().safe();
const fileId = z.string().uuid();
const empty = z.object({}).strict();
const collection = CollectionNameSchema;
const key = KvKeySchema;
const kv = z.object({ key, scope: KvScopeSchema.default("user") }).strict();
const deleted = z.object({ deleted: z.boolean() }).strict();
const request = <K extends string, T extends z.ZodTypeAny>(op: K, args: T) =>
  z.object({ type: z.literal("request"), id, op: z.literal(op), args }).strict();

export const GuestErrorCodeSchema = z.union([
  ErrorCodeSchema,
  z.enum([
    "NET_BLOCKED",
    "NET_NOT_DECLARED",
    "NET_CONSENT_REQUIRED",
    "NET_CONSENT_REVOKED",
    "NET_REDIRECT_BLOCKED",
    "NET_CORS_BLOCKED",
    "NET_TIMEOUT",
    "NET_RESPONSE_TOO_LARGE",
    "NET_UPSTREAM_ERROR",
    "NET_UNAVAILABLE",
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
    "PERMISSION_DENIED_BY_USER",
    "PERMISSION_DENIED_ONCE",
    "PERMISSION_DENIED_PERMANENTLY",
    "NEEDS_RECONSENT",
    "VAULT_LOCKED",
    "VAULT_VERIFICATION_FAILED",
    "VAULT_QUOTA_EXCEEDED",
    "VAULT_INTEGRITY_ERROR",
    "MEDIA_HARDWARE_UNAVAILABLE",
    "MEDIA_SUSPENDED_BACKGROUND",
    "MEDIA_STREAM_CLOSED",
    "CAPTURE_BUSY",
    "LOCATION_UNAVAILABLE",
    "NOTIFICATION_RATE_LIMITED",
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
  ]),
]);
export type GuestErrorCode = z.infer<typeof GuestErrorCodeSchema>;

export const GuestErrorPayloadSchema = z
  .object({
    code: GuestErrorCodeSchema,
    message: z.string().min(1).max(512),
    status: z.number().int().min(400).max(599).optional(),
    retryable: z.boolean().optional(),
    retryAfterSeconds: z.number().int().min(0).optional(),
    conflict: z.boolean().optional(),
    issues: z
      .array(
        z
          .object({
            path: z.array(z.union([z.string().max(128), z.number().int()])).max(16),
            message: z.string().max(256),
          })
          .strict(),
      )
      .max(32)
      .optional(),
    details: z.record(z.unknown()).optional(),
  })
  .strict();
export type GuestErrorPayload = z.infer<typeof GuestErrorPayloadSchema>;

export const ReplySchema = z.discriminatedUnion("type", [
  z.object({ type: z.literal("result"), id, data: z.unknown() }).strict(),
  z
    .object({
      type: z.literal("error"),
      id,
      error: GuestErrorPayloadSchema,
      conflict: z.boolean().optional(),
    })
    .strict(),
]);
export type Reply = z.infer<typeof ReplySchema>;

const capabilityToken = z.string().min(1).max(64);
export const GuestCapabilitiesSchema = z.union([
  z.array(capabilityToken).max(64),
  z
    .object({
      required: z.array(capabilityToken).default([]),
      optional: z.array(capabilityToken).default([]),
    })
    .passthrough(),
]);
export type GuestCapabilities = z.infer<typeof GuestCapabilitiesSchema>;

export const GuestEnvSchema = z
  .object({
    formFactor: z.enum(["mobile", "tablet", "desktop"]),
  })
  .passthrough();
export type GuestEnv = z.infer<typeof GuestEnvSchema>;

export const GuestLimitsSchema = z
  .object({
    maxUploadBytes: z.number().int().min(1).max(26214400).optional(),
    maxRequestBytes: z.number().int().min(1).max(67108864).optional(),
    maxMessageBytes: z.number().int().min(1).max(67108864).optional(),
    maxResponseBytes: z.number().int().min(1).max(67108864).optional(),
    maxNetRequestBytes: z.number().int().min(1).max(MAX_NET_REQUEST_BYTES).optional(),
    maxNetResponseBytes: z.number().int().min(1).max(MAX_NET_RESPONSE_BYTES).optional(),
    maxNetTimeoutMs: z.number().int().min(1).max(MAX_NET_TIMEOUT_MS).optional(),
    maxNetConcurrency: z.number().int().min(1).max(16).optional(),
    maxNetRatePerMin: z.number().int().min(1).max(600).optional(),
    maxCommandTimeoutMs: z.number().int().min(100).max(30000).optional(),
    maxConcurrentCommands: z.number().int().min(1).max(16).optional(),
    maxKvBytes: z.number().int().min(1).max(262144).optional(),
    maxCollectionRecords: z.number().int().min(1).max(1000000).optional(),
  })
  .passthrough();
export type GuestLimits = z.infer<typeof GuestLimitsSchema>;

export const GuestAppSchema = z
  .object({
    slug: z.string().min(1).max(64),
    name: z.string().min(1).max(64).optional(),
    version: z.string().min(1).max(64).optional(),
    localAppUuid: z.string().uuid().optional(),
    displayMode: MiniAppDisplayModeSchema.optional(),
    accentPreset: MiniAppAccentPresetSchema.optional(),
    category: z.string().max(32).optional(),
  })
  .passthrough();
export type GuestApp = z.infer<typeof GuestAppSchema>;

export const GuestLaunchSchema = z.union([z.record(z.unknown()), z.string().max(256)]);
export type GuestLaunch = z.infer<typeof GuestLaunchSchema>;

export const GuestInitSchema = z
  .object({
    type: z.literal("init").optional(),
    protocol: z.literal(3),
    sdkVersion: z
      .string()
      .min(1)
      .max(64)
      .regex(/^3\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/)
      .default(SDK_VERSION),
    app: GuestAppSchema,
    user: CurrentUserDtoSchema,
    env: GuestEnvSchema,
    launch: GuestLaunchSchema,
    capabilities: GuestCapabilitiesSchema,
    limits: GuestLimitsSchema,
    code: z.string().min(1).max(786432),
    css: z.string().max(262144),
    theme: GuestThemeSchema.optional(),
  })
  .strict();
export type GuestInit = z.infer<typeof GuestInitSchema>;

export const GuestControlMessageSchema = z.discriminatedUnion("type", [
  z.object({ type: z.literal("theme"), theme: GuestThemeSchema }).strict(),
  z
    .object({
      type: z.literal("env"),
      env: GuestEnvSchema.optional(),
      formFactor: z.enum(["mobile", "tablet", "desktop"]).optional(),
    })
    .passthrough(),
  z
    .object({
      type: z.literal("visibility"),
      visible: z.boolean().optional(),
      state: z.enum(["visible", "hidden"]).optional(),
    })
    .passthrough(),
  z
    .object({
      type: z.literal("beforeUnmount"),
      reason: z.string().min(1).max(64).optional(),
      timeoutMs: z.number().int().min(0).max(30000).optional(),
    })
    .passthrough(),
  z
    .object({
      type: z.literal("collectionEvent"),
      collection,
      event: CollectionEventSchema.optional(),
      eventType: z.enum(["created", "updated", "deleted"]).optional(),
      recordId: z.string().uuid().optional(),
      version: z.number().int().min(1).optional(),
      updatedAt: z.string().datetime().optional(),
    })
    .passthrough(),
  z
    .object({
      type: z.literal("computeProgress"),
      callId: z.string().uuid().optional(),
      execGeneration: z.number().int().min(0).optional(),
      slotId: z.string().min(1).max(64).optional(),
      commandId: z.string().min(1).max(64).optional(),
      phase: z.string().max(64).optional(),
      progress: z.unknown().optional(),
      exitCode: z.number().int().min(0).max(255).optional(),
      stdoutBytes: z.number().int().min(0).optional(),
      stderrText: z.string().max(65536).optional(),
      elapsedMs: z.number().int().min(0).optional(),
      timeoutMs: z.number().int().min(0).max(30000).optional(),
    })
    .passthrough(),
  z
    .object({
      type: z.literal("permissionChanged"),
      permission: PermissionIdSchema,
      status: PermissionStatusDtoSchema,
      epoch: z.number().int().min(0),
    })
    .strict(),
  z
    .object({
      type: z.literal("mediaAudioFrame"),
      streamId: z.string().uuid(),
      sampleRate: z.number().int().min(8000).max(48000),
      channels: z.literal(1),
      pcm: z.custom<Float32Array>(
        (value) => value instanceof Float32Array && value.byteLength <= 16384,
      ),
      seq: z.number().int().min(0),
    })
    .strict(),
  z
    .object({
      type: z.literal("mediaVideoFrame"),
      streamId: z.string().uuid(),
      mimeType: z.enum(["image/jpeg", "image/webp"]),
      width: z.number().int().min(1).max(1920),
      height: z.number().int().min(1).max(1920),
      frame: z.custom<Uint8Array>(
        (value) => value instanceof Uint8Array && value.byteLength <= 262144,
      ),
      seq: z.number().int().min(0),
    })
    .strict(),
  z
    .object({
      type: z.literal("mediaStreamState"),
      streamId: z.string().uuid(),
      kind: z.enum(["microphone", "camera", "screen"]),
      state: z.enum(["active", "suspended", "ended", "revoked"]),
      reason: z.string().max(128).optional(),
    })
    .strict(),
  z
    .object({
      type: z.literal("audioControl"),
      muted: z.boolean(),
      action: z.enum(["pause", "resume", "stop"]).optional(),
    })
    .strict(),
  z
    .object({
      type: z.literal("backgroundAudioState"),
      active: z.boolean(),
      playing: z.boolean(),
      positionSec: z.number().min(0),
      durationSec: z.number().min(0),
      title: z.string().max(80).nullable().optional(),
      ended: z.boolean().optional(),
      stoppedReason: z.string().max(128).optional(),
    })
    .strict(),
  z.object({ type: z.literal("invalidate"), fileId }).strict(),
]);
export type GuestControlMessage = z.infer<typeof GuestControlMessageSchema>;

export interface ShareCardRpcInput {
  title: string;
  summary: string;
  deepLinkState?: Record<string, unknown>;
}

export type ShareCardRpcResult =
  | { ok: true; messageId: string; eventSeq: string }
  | {
      ok: false;
      code:
        | "SHARE_FORBIDDEN_UNPUBLISHED"
        | "SHARE_CANCELLED"
        | "SHARE_RATE_LIMITED"
        | "CONNECTION_CHANGED"
        | "CHAT_UNAVAILABLE";
    };

const shareCardInput = z
  .object({
    title: z.string().trim().min(1).max(128),
    summary: z.string().max(512),
    deepLinkState: z.record(z.unknown()).optional(),
  })
  .strict();

const shareCardResult = z.discriminatedUnion("ok", [
  z
    .object({
      ok: z.literal(true),
      messageId: z.string().min(1).max(128),
      eventSeq: z.string().regex(/^[1-9][0-9]*$/),
    })
    .strict(),
  z
    .object({
      ok: z.literal(false),
      code: z.enum([
        "SHARE_FORBIDDEN_UNPUBLISHED",
        "SHARE_CANCELLED",
        "SHARE_RATE_LIMITED",
        "CONNECTION_CHANGED",
        "CHAT_UNAVAILABLE",
      ]),
    })
    .strict(),
]);

const collectionListArgs = z
  .object({
    collection,
    limit: z.coerce.number().int().min(1).max(200).default(50),
    order: CollectionOrderSchema.default("desc"),
    orderBy: CollectionOrderBySchema.default("createdAt"),
    sortType: CollectionSortTypeSchema.default("string"),
    mineOnly: z.boolean().default(false),
    filter: z.union([z.string().max(8192), z.record(z.unknown())]).optional(),
    cursor: z.string().max(2048).nullable().optional(),
    query: z.record(z.unknown()).optional(),
  })
  .strict();

const collectionCountArgs = z
  .object({
    collection,
    filter: z.union([z.string().max(8192), z.record(z.unknown())]).optional(),
    mineOnly: z.boolean().default(false),
  })
  .strict();

const collectionArgs = z.object({ collection }).strict();
const collectionIdArgs = z.object({ collection, id: fileId }).strict();
const collectionCreateArgs = z.object({ collection, body: CollectionCreateRequestSchema }).strict();
const collectionUpdateArgs = z
  .object({ collection, id: fileId, body: CollectionPatchRequestSchema })
  .strict();
const collectionDeleteArgs = z
  .object({ collection, id: fileId, expectedVersion: z.number().int().min(1).optional() })
  .strict();
const collectionBatchArgs = z.object({ collection, body: CollectionBatchRequestSchema }).strict();

const uploadedBlob = z.custom<Blob>(
  (v) => typeof Blob !== "undefined" && v instanceof Blob && v.size <= 25 * 1048576,
);

const pickedFileSchema = z
  .object({
    handleId: z.string().uuid(),
    name: z.string().min(1).max(255),
    mimeType: z.string().min(1).max(128),
    sizeBytes: z
      .number()
      .int()
      .min(0)
      .max(25 * 1048576),
    lastModified: z.number().int().min(0).optional(),
    maxBytes: z
      .number()
      .int()
      .min(1)
      .max(25 * 1048576)
      .optional(),
  })
  .strict();
export type PickedFile = z.infer<typeof pickedFileSchema>;

const filePickArgs = z
  .object({
    accept: z.array(z.string().min(1).max(64)).max(16).optional(),
    multiple: z.boolean().default(false),
    maxBytes: z
      .number()
      .int()
      .min(1)
      .max(25 * 1048576)
      .default(25 * 1048576),
  })
  .strict();

const handleArgs = z
  .object({
    handleId: z.string().uuid(),
    name: z.string().trim().min(1).max(255).optional(),
  })
  .strict();
const fileSaveHandleArgs = z.union([
  handleArgs,
  z
    .object({
      name: z.string().trim().min(1).max(255),
      mimeType: z.string().min(1).max(128).default("application/octet-stream"),
      blob: uploadedBlob,
    })
    .strict(),
]);

const ackSchema = z.union([z.literal(true), z.object({ ok: z.literal(true) }).strict()]);

const DISPLAY_EMOJI_PATTERN =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u;
const displayText = (limit: number) =>
  z
    .string()
    .regex(/^[^\p{Cc}]*$/u, "展示文字不能包含控制字符")
    .trim()
    .min(1)
    .max(limit)
    .refine((value) => !DISPLAY_EMOJI_PATTERN.test(value), "展示文字不能包含 Emoji");

const hostSetCapsuleArgs = z
  .object({
    visible: z.boolean().optional(),
    title: z.string().trim().min(1).max(80).optional(),
    actions: z
      .array(
        z
          .object({
            id: z.string().regex(/^[a-z][a-z0-9_-]{0,31}$/),
            label: z.string().trim().min(1).max(32),
            icon: z.string().min(1).max(64).optional(),
          })
          .strict(),
      )
      .max(4)
      .optional(),
  })
  .passthrough();

const hostConfirmArgs = z
  .object({
    title: z.string().trim().min(1).max(80).optional(),
    message: z.string().trim().min(1).max(512).optional(),
    body: z.string().trim().min(1).max(512).optional(),
    confirmText: z.string().trim().min(1).max(32).optional(),
    cancelText: z.string().trim().min(1).max(32).optional(),
    confirmLabel: z.string().trim().min(1).max(32).optional(),
    cancelLabel: z.string().trim().min(1).max(32).optional(),
    destructive: z.boolean().optional(),
  })
  .passthrough();

const hostOpenExternalArgs = z
  .object({
    url: z
      .string()
      .max(2048)
      .url()
      .refine((value) => {
        try {
          return new URL(value).protocol === "https:";
        } catch {
          return false;
        }
      }, "仅支持 HTTPS 链接"),
  })
  .strict();

const hostClipboardWriteArgs = z
  .object({
    text: z
      .string()
      .refine(
        (value) => new TextEncoder().encode(value).byteLength <= 65536,
        "剪贴板内容超出 64 KiB 上限",
      ),
  })
  .strict();

const netRequestAccessArgs = z
  .object({
    endpointIds: z
      .array(z.string().regex(/^[a-z][a-z0-9_-]{0,63}$/))
      .max(8)
      .optional(),
    endpointId: z
      .string()
      .regex(/^[a-z][a-z0-9_-]{0,63}$/)
      .optional(),
    reason: z.string().max(256).optional(),
  })
  .passthrough();
const computeRequestAccessArgs = z
  .object({
    commandIds: z.array(z.string().min(1).max(64)).max(16).optional(),
    commandId: z.string().min(1).max(64).optional(),
    reason: z.string().max(256).optional(),
  })
  .passthrough();

const netRequestArgs = z
  .object({
    endpointId: z.string().regex(/^[a-z][a-z0-9_-]{0,63}$/),
    path: NetEndpointPathSchema,
    method: EgressMethodSchema.default("GET"),
    headers: z.record(z.string().max(512)).optional(),
    query: z.record(z.string().max(512)).optional(),
    body: z
      .union([z.string().max(MAX_NET_REQUEST_BYTES), z.record(z.unknown()), z.array(z.unknown())])
      .optional(),
    bodyBase64: z
      .string()
      .max(Math.ceil(MAX_NET_REQUEST_BYTES / 3) * 4)
      .optional(),
    contentType: z.string().min(1).max(128).optional(),
    timeoutMs: z.number().int().min(100).max(MAX_NET_TIMEOUT_MS).default(10000),
  })
  .strict();

const netResponseSchema = z
  .object({
    status: z.number().int().min(100).max(599),
    statusText: z.string().max(128).optional(),
    headers: z.record(z.string()).optional(),
    contentType: z.string().max(128).optional(),
    bodyType: z.enum(EGRESS_RECEIVES_TYPES).optional(),
    body: z.unknown().optional(),
    json: z.unknown().optional(),
    text: z.string().max(MAX_NET_RESPONSE_BYTES).optional(),
    base64: z
      .string()
      .max(Math.ceil(MAX_NET_RESPONSE_BYTES / 3) * 4)
      .optional(),
    bytes: z.number().int().min(0).max(MAX_NET_RESPONSE_BYTES).optional(),
  })
  .strict();
export type NetResponse = z.infer<typeof netResponseSchema>;

const consentAckSchema = z
  .object({
    decision: ConsentDecisionSchema.optional(),
    granted: z.boolean().optional(),
    consent: ConsentDecisionSchema.nullable().optional(),
  })
  .strict()
  .refine(
    (value) =>
      value.decision !== undefined || value.granted !== undefined || value.consent !== undefined,
  );

const netStatusSchema = z
  .object({
    available: z.boolean().optional(),
    enabled: z.boolean().optional(),
    granted: z.boolean().optional(),
    consent: ConsentDecisionSchema.nullable().optional(),
    decision: ConsentDecisionSchema.nullable().optional(),
    endpoints: z
      .array(z.union([z.string().min(1).max(64), z.record(z.unknown())]))
      .max(8)
      .optional(),
    maxRequestBytes: z.number().int().min(1).optional(),
    maxResponseBytes: z.number().int().min(1).optional(),
    maxTimeoutMs: z.number().int().min(1).optional(),
    maxConcurrency: z.number().int().min(1).optional(),
    maxRatePerMin: z.number().int().min(1).optional(),
    requestBytes: z.number().int().min(0).optional(),
    responseBytes: z.number().int().min(0).optional(),
  })
  .strict();

const computeStatusSchema = z
  .object({
    available: z.boolean().optional(),
    enabled: z.boolean().optional(),
    granted: z.boolean().optional(),
    consent: ConsentDecisionSchema.nullable().optional(),
    decision: ConsentDecisionSchema.nullable().optional(),
    wasiVersion: z.enum(["none", "0.2", "preview1"]).optional(),
    commands: z
      .array(z.union([z.string().min(1).max(64), z.record(z.unknown())]))
      .max(16)
      .optional(),
    maxTimeoutMs: z.number().int().min(1).optional(),
    maxConcurrency: z.number().int().min(1).optional(),
    maxOutputBytes: z.number().int().min(1).optional(),
  })
  .strict();

const computeRunArgs = z
  .object({
    commandId: z.string().regex(/^[a-z][a-z0-9_-]{0,63}$/),
    args: z.record(z.unknown()).default({}),
    stdin: z
      .union([
        z
          .string()
          .refine(
            (v) => new TextEncoder().encode(v).byteLength <= 4194304,
            "stdin 超出 4 MiB 上限",
          ),
        z.record(z.unknown()),
        z.array(z.unknown()),
      ])
      .optional(),
    stdinText: z
      .string()
      .refine((v) => new TextEncoder().encode(v).byteLength <= 4194304, "stdinText 超出 4 MiB 上限")
      .optional(),
    stdinBase64: z
      .string()
      .max(Math.ceil(4194304 / 3) * 4)
      .optional(),
    slotId: z.string().min(1).max(64).optional(),
    timeoutMs: z.number().int().min(100).max(30000).optional(),
  })
  .strict();

const computeOutputSchema = z
  .object({
    name: z.string().min(1).max(64).optional(),
    virtualPath: z.string().min(1).max(256).optional(),
    handleId: z.string().uuid().optional(),
    bytes: z.number().int().min(0).max(16777216).optional(),
    sizeBytes: z.number().int().min(0).max(16777216).optional(),
    size: z.number().int().min(0).max(16777216).optional(),
    mimeType: z.string().min(1).max(128).optional(),
  })
  .strict();

const computeRunResultSchema = z
  .object({
    ok: z.boolean().optional(),
    degraded: z.boolean().optional(),
    code: z.string().min(1).max(64).optional(),
    commandId: z.string().min(1).max(64).optional(),
    callId: z.string().uuid().optional(),
    execGeneration: z.number().int().min(0).optional(),
    slotId: z.string().min(1).max(64).optional(),
    exitCode: z.number().int().min(0).max(255),
    stdout: z.string().max(1048576).optional(),
    stdoutText: z.string().max(1048576).optional(),
    stdoutBytes: z.number().int().min(0).max(8388608).default(0),
    stderrText: z.string().max(65536).default(""),
    outputs: z.array(computeOutputSchema).max(16).default([]),
    durationMs: z.number().int().min(0).max(30000).optional(),
    timeoutMs: z.number().int().min(100).max(30000).optional(),
  })
  .strict();

const computeCancelArgs = z
  .object({
    callId: z.string().uuid().optional(),
    runId: z.string().uuid().optional(),
    jobId: z.string().min(1).max(128).optional(),
    slotId: z.string().min(1).max(64).optional(),
  })
  .strict()
  .refine(
    (value) =>
      value.callId !== undefined ||
      value.runId !== undefined ||
      value.jobId !== undefined ||
      value.slotId !== undefined,
  );

const permissionQueryArgs = z.object({ permission: PermissionIdSchema }).strict();
const permissionRequestArgs = z
  .object({
    permission: PermissionIdSchema,
    desiredPrecision: LocationPermissionLevelSchema.optional(),
  })
  .strict();
const permissionOpenSettingsArgs = z.object({ permission: PermissionIdSchema.optional() }).strict();

const vaultTierSchema = z.enum(["standard", "protected"]);
const vaultGetArgs = z
  .object({
    key: VaultKeySchema,
    tier: vaultTierSchema.optional(),
  })
  .strict();
const vaultSetArgs = z
  .object({
    key: VaultKeySchema,
    value: z.unknown(),
    tier: vaultTierSchema.default("standard"),
    expectedVersion: z.number().int().min(0).optional(),
    ifAbsent: z.boolean().optional(),
    ttlMs: z.number().int().min(1000).max(315360000000).optional(),
  })
  .strict()
  .refine((value) => !(value.expectedVersion !== undefined && value.ifAbsent === true), {
    message: "ifAbsent 不能与 expectedVersion 同时使用",
    path: ["expectedVersion"],
  });
const vaultDeleteArgs = z
  .object({
    key: VaultKeySchema,
    tier: vaultTierSchema.optional(),
    expectedVersion: z.number().int().min(1).optional(),
  })
  .strict();
const vaultListArgs = z
  .object({
    prefix: z.string().max(128).optional(),
    tier: vaultTierSchema.optional(),
    limit: z.number().int().min(1).max(200).default(100),
    cursor: z.string().max(256).optional(),
  })
  .strict();

const mediaCapturePhotoArgs = z
  .object({
    facingMode: z.enum(["user", "environment"]).default("user"),
    maxDimension: z.number().int().min(320).max(2560).default(1280),
    quality: z.number().min(0.5).max(0.95).default(0.86),
    mimeType: z.enum(["image/webp", "image/jpeg"]).default("image/webp"),
  })
  .strict();
const mediaRecordAudioClipArgs = z
  .object({ maxDurationSec: z.number().int().min(5).max(120).default(30) })
  .strict();
const mediaCaptureScreenArgs = z
  .object({
    maxWidth: z.number().int().min(640).max(1920).default(1280),
    maxFps: z.number().int().min(1).max(15).default(5),
  })
  .strict();
const mediaOpenStreamArgs = z
  .object({
    kind: z.enum(["microphone", "camera"]),
    sampleRate: z
      .union([z.literal(8000), z.literal(16000), z.literal(24000), z.literal(48000)])
      .optional(),
    facingMode: z.enum(["user", "environment"]).optional(),
    maxWidth: z.number().int().min(160).max(1280).optional(),
    maxHeight: z.number().int().min(120).max(720).optional(),
    maxFps: z.number().int().min(1).max(30).optional(),
  })
  .strict();
const mediaCloseStreamArgs = z.object({ streamId: z.string().uuid() }).strict();

const audioSetStateArgs = z
  .object({
    playing: z.boolean(),
    title: z.string().max(80).optional(),
  })
  .strict();
const audioBackgroundTitle = displayText(80);
const audioBackgroundSubtitle = displayText(120);
const audioBackgroundSetSourceArgs = z.discriminatedUnion("sourceType", [
  z
    .object({
      sourceType: z.literal("handle"),
      handleId: z.string().uuid(),
      title: audioBackgroundTitle,
      subtitle: audioBackgroundSubtitle.optional(),
      autoplay: z.boolean().default(true),
      loop: z.boolean().default(false),
    })
    .strict(),
  z
    .object({
      sourceType: z.literal("blob"),
      blob: z.custom<Blob>(
        (value) =>
          typeof Blob !== "undefined" &&
          value instanceof Blob &&
          value.size > 0 &&
          value.size <= 16 * 1048576,
      ),
      mimeType: z.enum([
        "audio/mpeg",
        "audio/ogg",
        "audio/wav",
        "audio/webm",
        "audio/mp4",
        "audio/aac",
      ]),
      title: audioBackgroundTitle,
      subtitle: audioBackgroundSubtitle.optional(),
      autoplay: z.boolean().default(true),
      loop: z.boolean().default(false),
    })
    .strict(),
]);
const audioBackgroundControlArgs = z
  .object({
    action: z.enum(["play", "pause", "stop", "seek"]),
    positionSec: z.number().min(0).max(86400).optional(),
  })
  .strict();

const notificationTagSchema = z.string().regex(/^[A-Za-z0-9_-]{1,32}$/);
const notificationsSendArgs = z
  .object({
    title: displayText(80),
    body: displayText(200),
    tag: notificationTagSchema.optional(),
  })
  .strict();
const notificationsScheduleArgs = z
  .object({
    title: displayText(80),
    body: displayText(200),
    delayMs: z.number().int().min(1000).max(86400000),
    tag: notificationTagSchema.optional(),
  })
  .strict();
const notificationsCancelArgs = z
  .object({
    id: z.string().uuid().optional(),
    all: z.boolean().optional(),
  })
  .strict();

const locationGetCurrentPositionArgs = z
  .object({
    desiredAccuracy: LocationPermissionLevelSchema.default("coarse"),
    timeoutMs: z.number().int().min(1000).max(15000).default(10000),
  })
  .strict();
const hapticsTriggerArgs = z
  .object({ kind: z.enum(["light", "medium", "heavy", "success", "warning", "error"]) })
  .strict();

export const GuestRequestSchema = z.discriminatedUnion("op", [
  request("members.list", empty),
  request("data.list", DataListArgs),
  request("data.put", DataPutArgs),
  request("kv.get", kv),
  request("kv.set", z.object({ key, body: KvPutRequestSchema }).strict()),
  request("kv.delete", kv),
  request("kv.list", KvListQuerySchema),
  request("collection.list", collectionListArgs),
  request("collection.get", collectionIdArgs),
  request("collection.count", collectionCountArgs),
  request("collection.create", collectionCreateArgs),
  request("collection.update", collectionUpdateArgs),
  request("collection.delete", collectionDeleteArgs),
  request("collection.batch", collectionBatchArgs),
  request("collection.subscribe", collectionArgs),
  request("collection.unsubscribe", collectionArgs),
  request(
    "files.upload",
    z
      .object({
        file: z.custom<File>(
          (v) =>
            typeof File !== "undefined" &&
            v instanceof File &&
            v.name.length <= 255 &&
            v.size <= 25 * 1048576,
        ),
      })
      .strict(),
  ),
  request("files.asset", z.object({ fileId }).strict()),
  request("files.pick", filePickArgs),
  request("files.readHandle", handleArgs),
  request("files.saveHandle", fileSaveHandleArgs),
  request("files.uploadHandle", handleArgs),
  request("social.requestShareCard", shareCardInput satisfies z.ZodType<ShareCardRpcInput>),
  request("social.announce", AnnounceFeedRequestSchema.omit({ appSlug: true }).strict()),
  request(
    "host.setTitle",
    z.object({ title: z.union([z.string().trim().min(1).max(48), z.null()]) }).strict(),
  ),
  request("host.setCapsule", hostSetCapsuleArgs),
  request("host.confirm", hostConfirmArgs),
  request("host.openExternal", hostOpenExternalArgs),
  request("host.clipboardWrite", hostClipboardWriteArgs),
  request("host.close", empty),
  request("net.status", empty),
  request("net.requestAccess", netRequestAccessArgs),
  request("net.request", netRequestArgs),
  request("compute.status", empty),
  request("compute.requestAccess", computeRequestAccessArgs),
  request("compute.run", computeRunArgs),
  request("compute.cancel", computeCancelArgs),
  request("permissions.query", permissionQueryArgs),
  request("permissions.queryAll", empty),
  request("permissions.request", permissionRequestArgs),
  request("permissions.openSettings", permissionOpenSettingsArgs),
  request("vault.get", vaultGetArgs),
  request("vault.set", vaultSetArgs),
  request("vault.delete", vaultDeleteArgs),
  request("vault.list", vaultListArgs),
  request("vault.stats", empty),
  request("vault.lockProtected", empty),
  request("vault.clear", empty),
  request("media.capturePhoto", mediaCapturePhotoArgs),
  request("media.recordAudioClip", mediaRecordAudioClipArgs),
  request("media.captureScreen", mediaCaptureScreenArgs),
  request("media.openStream", mediaOpenStreamArgs),
  request("media.closeStream", mediaCloseStreamArgs),
  request("audio.setState", audioSetStateArgs),
  request("audio.backgroundSetSource", audioBackgroundSetSourceArgs),
  request("audio.backgroundControl", audioBackgroundControlArgs),
  request("audio.backgroundStatus", empty),
  request("clipboard.read", empty),
  request("notifications.send", notificationsSendArgs),
  request("notifications.schedule", notificationsScheduleArgs),
  request("notifications.cancel", notificationsCancelArgs),
  request("notifications.listScheduled", empty),
  request("location.getCurrentPosition", locationGetCurrentPositionArgs),
  request("display.requestWakeLock", empty),
  request("display.releaseWakeLock", empty),
  request("haptics.trigger", hapticsTriggerArgs),
]);
export type GuestRequest = z.infer<typeof GuestRequestSchema>;

const collectionPageSchema = z
  .object({
    data: z.array(CollectionRecordDtoSchema.strict()).max(200),
    meta: CursorPaginationMetaSchema.strict(),
  })
  .strict();

const kvListResultSchema = z
  .object({
    data: z.array(KvListItemSchema.strict()).max(100),
    meta: CursorPaginationMetaSchema.strict(),
  })
  .strict();

const collectionBatchResultSchema = z.union([
  z.object({ results: z.array(z.unknown()).max(50) }).strict(),
  z.array(z.unknown()).max(50),
]);

const collectionSubscribeResultSchema = z.union([
  z.object({ subscribed: z.boolean() }).strict(),
  z.literal(true),
]);

const vaultEntrySchema = z
  .object({
    key: VaultKeySchema,
    tier: vaultTierSchema,
    version: z.number().int().min(1),
    plaintextBytes: z.number().int().min(0),
    updatedAt: z.string(),
    expiresAt: z.number().int().nullable(),
  })
  .strict();

const vaultGetResultSchema = z
  .object({
    value: z.unknown().nullable(),
    version: z.number().int().min(0),
    tier: vaultTierSchema.nullable().optional(),
    updatedAt: z.string().nullable().optional(),
    expiresAt: z.number().int().nullable().optional(),
  })
  .strict();

const vaultSetResultSchema = z
  .object({
    key: VaultKeySchema,
    version: z.number().int().min(1),
    tier: vaultTierSchema,
    plaintextBytes: z.number().int().min(0),
    updatedAt: z.string(),
    expiresAt: z.number().int().nullable(),
  })
  .strict();

const vaultListResultSchema = z
  .object({
    items: z.array(vaultEntrySchema).max(200),
    hasMore: z.boolean(),
    nextCursor: z.string().nullable(),
  })
  .strict();

const vaultStatsResultSchema = z
  .object({
    keyCount: z.number().int().min(0),
    totalPlaintextBytes: z.number().int().min(0),
    maxKeys: z.number().int().min(1),
    maxTotalBytes: z.number().int().min(1),
    maxEntryBytes: z.number().int().min(1),
    protectedUnlocked: z.boolean(),
    vaultEpoch: z.number().int().min(1),
  })
  .strict();

const vaultClearResultSchema = z
  .object({
    cleared: z.literal(true),
    vaultEpoch: z.number().int().min(1),
  })
  .strict();

const mediaPhotoResultSchema = z
  .object({
    handleId: z.string().uuid(),
    width: z.number().int().min(1),
    height: z.number().int().min(1),
    sizeBytes: z.number().int().min(1),
    mimeType: z.string().min(1).max(128),
  })
  .strict();

const mediaAudioClipResultSchema = z
  .object({
    handleId: z.string().uuid(),
    durationMs: z.number().int().min(0),
    sizeBytes: z.number().int().min(1),
    mimeType: z.string().min(1).max(128),
  })
  .strict();

const mediaCaptureScreenResultSchema = z
  .object({
    streamId: z.string().uuid(),
    width: z.number().int().min(1),
    height: z.number().int().min(1),
  })
  .strict();

const mediaStreamResultSchema = z
  .object({
    streamId: z.string().uuid(),
    kind: z.enum(["microphone", "camera"]),
    sampleRate: z.number().int().optional(),
    width: z.number().int().optional(),
    height: z.number().int().optional(),
  })
  .strict();

const audioPlaybackStateSchema = z
  .object({
    muted: z.boolean(),
    allowed: z.boolean(),
  })
  .strict();

const audioBackgroundStateSchema = z
  .object({
    playing: z.boolean(),
    durationSec: z.number().min(0),
    positionSec: z.number().min(0),
    title: z.string(),
  })
  .strict();

const audioBackgroundControlResultSchema = z
  .object({
    playing: z.boolean(),
    durationSec: z.number().min(0),
    positionSec: z.number().min(0),
    active: z.boolean(),
  })
  .strict();

const audioBackgroundStatusResultSchema = z
  .object({
    active: z.boolean(),
    playing: z.boolean(),
    durationSec: z.number().min(0),
    positionSec: z.number().min(0),
    title: z.string().nullable(),
    subtitle: z.string().nullable(),
  })
  .strict();

const clipboardReadResultSchema = z.object({ text: z.string().max(65536) }).strict();

const notificationSendResultSchema = z
  .object({
    id: z.string().uuid(),
    deliveredVia: z.enum(["system", "in_app"]),
  })
  .strict();

const notificationScheduleResultSchema = z
  .object({
    id: z.string().uuid(),
    fireAt: z.string(),
  })
  .strict();

const notificationCancelResultSchema = z
  .object({ cancelledCount: z.number().int().min(0) })
  .strict();

const notificationScheduledItemSchema = z
  .object({
    id: z.string().uuid(),
    title: z.string(),
    body: z.string(),
    fireAt: z.string(),
    tag: z.string().nullable(),
  })
  .strict();

const locationPositionResultSchema = z
  .object({
    latitude: z.number().min(-90).max(90),
    longitude: z.number().min(-180).max(180),
    accuracyMeters: z.number().min(0),
    precision: LocationPermissionLevelSchema,
    timestamp: z.number().int().min(0),
  })
  .strict();

const wakeLockResultSchema = z.object({ active: z.boolean() }).strict();
const wakeLockReleasedResultSchema = z.object({ active: z.literal(false) }).strict();

export const guestResults = {
  "members.list": z.array(MemberSummarySchema.strict()),
  "data.list": DataPage,
  "data.put": DataItem,
  "kv.get": KvValueDtoSchema.strict(),
  "kv.set": KvValueDtoSchema.strict(),
  "kv.delete": deleted,
  "kv.list": kvListResultSchema,
  "collection.list": collectionPageSchema,
  "collection.get": CollectionRecordDtoSchema.strict(),
  "collection.count": z.object({ count: z.number().int().min(0) }).strict(),
  "collection.create": CollectionRecordDtoSchema.strict(),
  "collection.update": CollectionRecordDtoSchema.strict(),
  "collection.delete": deleted,
  "collection.batch": collectionBatchResultSchema,
  "collection.subscribe": collectionSubscribeResultSchema,
  "collection.unsubscribe": collectionSubscribeResultSchema,
  "files.upload": UploadedFileDtoSchema.strict(),
  "files.asset": uploadedBlob,
  "files.pick": z.union([
    z.object({ files: z.array(pickedFileSchema).max(8) }).strict(),
    z.array(pickedFileSchema).max(8),
    pickedFileSchema,
  ]),
  "files.readHandle": z.union([
    uploadedBlob,
    z
      .object({
        handleId: z.string().uuid().optional(),
        name: z.string().min(1).max(255).optional(),
        mimeType: z.string().min(1).max(128).optional(),
        sizeBytes: z.number().int().min(0).optional(),
        text: z.string().max(1048576).optional(),
        base64: z.string().max(5592408).optional(),
      })
      .strict(),
  ]),
  "files.saveHandle": pickedFileSchema,
  "files.uploadHandle": UploadedFileDtoSchema.strict(),
  "social.requestShareCard": shareCardResult satisfies z.ZodType<ShareCardRpcResult>,
  "social.announce": ActivityEventDtoSchema.strict(),
  "host.setTitle": ackSchema,
  "host.setCapsule": ackSchema,
  "host.confirm": z.union([z.object({ confirmed: z.boolean() }).strict(), z.boolean()]),
  "host.openExternal": ackSchema,
  "host.clipboardWrite": ackSchema,
  "host.close": ackSchema,
  "net.status": netStatusSchema,
  "net.requestAccess": consentAckSchema,
  "net.request": netResponseSchema,
  "compute.status": computeStatusSchema,
  "compute.requestAccess": consentAckSchema,
  "compute.run": computeRunResultSchema,
  "compute.cancel": z.union([
    z.object({ cancelled: z.boolean() }).strict(),
    z.object({ canceled: z.boolean() }).strict(),
  ]),
  "permissions.query": PermissionStatusDtoSchema,
  "permissions.queryAll": z.array(PermissionStatusDtoSchema),
  "permissions.request": PermissionStatusDtoSchema,
  "permissions.openSettings": ackSchema,
  "vault.get": vaultGetResultSchema,
  "vault.set": vaultSetResultSchema,
  "vault.delete": deleted,
  "vault.list": vaultListResultSchema,
  "vault.stats": vaultStatsResultSchema,
  "vault.lockProtected": ackSchema,
  "vault.clear": vaultClearResultSchema,
  "media.capturePhoto": mediaPhotoResultSchema,
  "media.recordAudioClip": mediaAudioClipResultSchema,
  "media.captureScreen": mediaCaptureScreenResultSchema,
  "media.openStream": mediaStreamResultSchema,
  "media.closeStream": ackSchema,
  "audio.setState": audioPlaybackStateSchema,
  "audio.backgroundSetSource": audioBackgroundStateSchema,
  "audio.backgroundControl": audioBackgroundControlResultSchema,
  "audio.backgroundStatus": audioBackgroundStatusResultSchema,
  "clipboard.read": clipboardReadResultSchema,
  "notifications.send": notificationSendResultSchema,
  "notifications.schedule": notificationScheduleResultSchema,
  "notifications.cancel": notificationCancelResultSchema,
  "notifications.listScheduled": z.array(notificationScheduledItemSchema).max(8),
  "location.getCurrentPosition": locationPositionResultSchema,
  "display.requestWakeLock": wakeLockResultSchema,
  "display.releaseWakeLock": wakeLockReleasedResultSchema,
  "haptics.trigger": ackSchema,
} as const;

export type GuestResultMap = {
  [K in keyof typeof guestResults]: z.infer<(typeof guestResults)[K]>;
};

export function checkMessage(value: unknown, max = 327680, maxDepth = 32): void {
  const encoder = new TextEncoder();
  const ancestors = new Set<object>();
  let binaryBytes = 0;

  const failStructure = (): never => {
    const error = Error("消息结构非法") as Error & { code: string };
    error.code = "PROTOCOL_ERROR";
    throw error;
  };
  const failLimit = (): never => {
    const error = Error("消息超限") as Error & { code: string };
    error.code = "PAYLOAD_TOO_LARGE";
    throw error;
  };
  const jsonStringBytes = (text: string): number => encoder.encode(JSON.stringify(text)).byteLength;

  const measure = (current: unknown, depth: number): number => {
    if (depth > maxDepth) return failStructure();
    if (current === null) return 4;
    const type = typeof current;
    if (type === "string") return jsonStringBytes(current as string);
    if (type === "number") {
      const number = current as number;
      return Number.isFinite(number) ? encoder.encode(JSON.stringify(number)).byteLength : 4;
    }
    if (type === "boolean") return current ? 4 : 5;
    if (type === "undefined") return 4;
    if (type === "bigint" || type === "symbol" || type === "function") return failStructure();
    const object = current as object;
    if (typeof Blob !== "undefined" && object instanceof Blob) {
      binaryBytes += object.size;
      if (typeof File !== "undefined" && object instanceof File) {
        binaryBytes += encoder.encode(object.name).byteLength;
      }
      if (binaryBytes > max) failLimit();
      return 2;
    }
    if (object instanceof ArrayBuffer) {
      binaryBytes += object.byteLength;
      if (binaryBytes > max) failLimit();
      return 2;
    }
    if (ArrayBuffer.isView(object)) {
      binaryBytes += object.byteLength;
      if (binaryBytes > max) failLimit();
      return 2;
    }
    if (ancestors.has(object)) return failStructure();
    if (Object.getOwnPropertySymbols(object).length > 0) return failStructure();
    ancestors.add(object);
    try {
      if (Array.isArray(object)) {
        let bytes = 2;
        for (let index = 0; index < object.length; index += 1) {
          if (index > 0) bytes += 1;
          const item: unknown = object[index];
          bytes += item === undefined ? 4 : measure(item, depth + 1);
          if (bytes + binaryBytes > max) failLimit();
        }
        return bytes;
      }
      let bytes = 2;
      let first = true;
      for (const key of Object.keys(object)) {
        const item = (object as Record<string, unknown>)[key];
        if (item === undefined) continue;
        if (!first) bytes += 1;
        first = false;
        bytes += jsonStringBytes(key) + 1 + measure(item, depth + 1);
        if (bytes + binaryBytes > max) failLimit();
      }
      return bytes;
    } finally {
      ancestors.delete(object);
    }
  };

  const totalBytes = value === undefined ? 0 : measure(value, 0) + binaryBytes;
  if (totalBytes > max) failLimit();
}
