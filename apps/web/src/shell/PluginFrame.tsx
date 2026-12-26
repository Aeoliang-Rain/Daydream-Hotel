import { type LimitRequirements, defaultLimits, resolveLimits } from "@daydream/contracts";
import {
  type CollectionEvent,
  CollectionEventSchema,
  type CommandDeclaration,
  type CommandsPolicyDiff,
  type CurrentUserDto,
  type GuestErrorCode,
  GuestErrorCodeSchema,
  type GuestErrorPayload,
  GuestErrorPayloadSchema,
  type GuestRequest,
  GuestRequestSchema,
  type LocationPermissionLevel,
  type MiniAppPermissions,
  type NetEndpointDeclaration,
  type NetPermissions,
  type NetPolicyDiff,
  type PermissionId,
  type PermissionStatusDto,
  type PickedFile,
  type PluginBundleDto,
  type PluginRegistryItem,
  type SandboxPartitionDto,
  type ShareCardRpcInput,
  type UploadedFileDto,
  buildCommandInvocation,
  bytesDigest,
  checkMessage,
  computeCommandsPolicyHash,
  computeNetPolicyHash,
  deriveCapabilities,
  diffCommandsPolicies,
  diffNetPolicies,
  guestResults,
  inspectWasm,
  isAllowedEgressRequestHeader,
  isAllowedEgressResponseHeader,
  matchDeclaredEndpoint,
  validateEgressOrigin,
  verifyBundle,
} from "@daydream/contracts";
import {
  apiFetch,
  apiFetchPaginated,
  authenticatedBlob,
  currentSession,
  maxUploadBytes,
  nativeHost,
  onAssetInvalidated,
  onSessionReset,
  resolveApiUrl,
  scopeHeaders,
  useCurrentUser,
} from "@daydream/sdk/host";
import { Button, guestTheme } from "@daydream/ui";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { z } from "zod";
import {
  controlBackgroundAudio,
  getBackgroundAudioStatus,
  setBackgroundAudioSource,
  stopBackgroundAudioForApp,
  subscribeBackgroundAudioState,
} from "./BackgroundAudioEngine.js";
import type {
  ConsentCommandsView,
  ConsentDecision,
  ConsentDecisionResult,
  ConsentNetView,
  ConsentProvenance,
} from "./ConsentDialog.js";
import { EgressBrokerFrame } from "./EgressBrokerFrame.js";
import {
  cancelNotification,
  getCurrentPosition,
  listScheduledNotifications,
  minLocationPrecision,
  readClipboardText,
  releaseWakeLock,
  requestWakeLock,
  scheduleNotification,
  sendNotification,
  triggerHaptic,
} from "./ExtensionBrokers.js";
import { MediaBroker, type MediaIndicators } from "./MediaBroker.js";
import {
  type PermissionAuditEntry,
  appendAudit,
  applyPermissionDecision,
  clearRoomOnceGrants,
  deriveHostAppKey,
  evaluatePermission,
  getCachedAuditEntries,
  getPermissionEpoch,
  hasOnceGrant,
  listAuditEntries,
  locationManifestLevel,
  permissionLabel,
  permissionRationale,
  queryAllPermissions,
  rememberKnownApp,
  setPermissionFromSettings,
  subscribePermissionChanges,
} from "./PermissionLedger.js";
import { VaultBroker } from "./VaultBroker.js";
import {
  type WasiCommandFileInput,
  type WasiCommandRunResult,
  WasiSupervisorFrame,
} from "./WasiSupervisorFrame.js";
import {
  decodeBase64Strict,
  encodeBase64,
  isArrayBufferLike,
  toOwnedArrayBuffer,
} from "./binary.js";
import { loadSignedBundle } from "./catalog.js";
import { loadLimitPolicy } from "./limitPolicy";
import { loadRegistry } from "./registry.js";
import { useShellStore } from "./store.js";
import { type VisibilityPoller, createVisibilityPoller } from "./visibilityPoller.js";

export type { PermissionAuditEntry };

const EMOJI_RE =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u;
const CONTROL_RE = /\p{Cc}/u;

const MAX_LAUNCH_BYTES = 16384;
const RETRYABLE_GUEST_ERROR_CODES: ReadonlySet<string> = new Set([
  "RATE_LIMITED",
  "NET_TIMEOUT",
  "NET_UPSTREAM_ERROR",
  "NET_UNAVAILABLE",
  "COMMAND_TIMEOUT",
  "COMPUTE_TIMEOUT",
  "COMPUTE_CONCURRENCY_LIMIT",
  "TIMEOUT",
  "SERVICE_UNAVAILABLE",
  "INTERNAL_ERROR",
  "REVOCATION_INCOMPLETE",
]);

const boot = z
  .object({ type: z.literal("boot"), bootNonce: z.string().regex(/^[a-f0-9]{32}$/) })
  .strict();
const readySchema = z.object({ type: z.literal("ready") }).passthrough();

type ConsentKind = "net" | "commands" | "permission";
type PolicyConsentKind = "net" | "commands";

interface RuntimeMeta {
  permissions: MiniAppPermissions;
  wasiVersion: "none" | "0.2" | "preview1";
  wasmModules: Map<string, { bytes: Uint8Array; sha256: string; wasmMaxPages: number }>;
  sourceCommitSha?: string;
  signed: boolean;
  allowed?: () => readonly [
    ReadonlySet<string>,
    ReadonlySet<string>,
    ReadonlySet<string>,
    ReadonlySet<string>,
  ];
}

interface StoredHandle {
  id: string;
  name: string;
  mimeType: string;
  sizeBytes: number;
  lastModified: number;
  bytes: Uint8Array;
}

interface CollectionSubscription {
  id: string;
  collection: string;
  controller: AbortController;
  refs: number;
  polling: boolean;
  since: string;
  poller?: VisibilityPoller;
  reader?: ReadableStreamDefaultReader<Uint8Array<ArrayBuffer>>;
}

export interface ConsentDialogModel {
  mode: ConsentKind;
  provenance: ConsentProvenance;
  permission?: PermissionId;
  rationale?: string | null;
  locationLevel?: LocationPermissionLevel;
  net?: ConsentNetView;
  commands?: ConsentCommandsView;
}

export interface HostConfirmDialogOptions {
  title: string;
  body: string;
  confirmLabel: string;
  cancelLabel: string;
  destructive: boolean;
}

export type HostCapsuleState = Record<string, unknown>;

export type HostActionPayload =
  | { kind: "pick"; accept?: string[]; multiple: boolean; maxBytes: number }
  | { kind: "saveHandle"; name: string; mimeType: string; bytes: Uint8Array }
  | { kind: "clipboardWrite"; text: string }
  | { kind: "clipboardRead" };

export type HostActionRequest = HostActionPayload & { signal: AbortSignal };

export type HostActionResult =
  | { kind: "pick"; files: File[] }
  | { kind: "saveHandle"; confirmed: true }
  | { kind: "clipboardWrite"; confirmed: true }
  | { kind: "clipboardRead"; text: string };

export interface PermissionSnapshot {
  net: {
    granted: boolean;
    decision: ConsentDecision | null;
    policyHash: string | null;
    endpointCount: number;
  };
  commands: {
    granted: boolean;
    decision: ConsentDecision | null;
    policyHash: string | null;
    commandCount: number;
    wasiVersion: string;
  };
  audit: PermissionAuditEntry[];
  permissions?: PermissionStatusDto[];
}

export interface PrivacyIndicators {
  micActive: boolean;
  cameraActive: boolean;
  screenActive: boolean;
  audioPlaying: boolean;
  audioMuted: boolean;
}

export type MediaCaptureRequest =
  | {
      kind: "photo";
      options: {
        facingMode: "user" | "environment";
        maxDimension: number;
        quality: number;
        mimeType: "image/webp" | "image/jpeg";
      };
    }
  | {
      kind: "audio";
      options: { maxDurationSec: number };
    };

export interface MediaCaptureResult {
  bytes: Uint8Array;
  mimeType?: string;
  name?: string;
  width?: number;
  height?: number;
  durationMs?: number;
}

export interface PluginFrameController {
  revokeConsent(scope: PolicyConsentKind): void;
  setAudioMuted?: (muted: boolean) => void;
}

export interface PluginFrameProps {
  item: PluginRegistryItem & {
    summaryItem?: {
      packageManifestDigest?: string;
      localAppUuid?: string;
      sourceId?: string;
    };
    localAppUuid?: string;
    sdkRange?: string;
    sourceCommitSha?: string;
  };
  partition?: SandboxPartitionDto;
  bundle?: PluginBundleDto;
  reload: () => void;
  retry: { used: boolean; identity?: string };
  launchState?: unknown;
  requestConsent?: (model: ConsentDialogModel) => Promise<ConsentDecisionResult>;
  requestConfirm?: (options: HostConfirmDialogOptions) => Promise<boolean>;
  requestOpenExternal?: (url: string, hostname: string) => Promise<boolean>;
  requestHostAction?: (request: HostActionRequest) => Promise<HostActionResult | null>;
  requestMediaCapture?: (request: MediaCaptureRequest) => Promise<MediaCaptureResult | null>;
  onPrivacyIndicatorsChange?: (indicators: PrivacyIndicators) => void;
  onStrikeBanner?: (info: { permission: PermissionId; label: string }) => void;
  onOpenPermissionsSettings?: (permission?: PermissionId) => void;
  onRuntimeError?: (message: string) => void;
  onTitleChange?: (title: string | null) => void;
  onCapsuleChange?: (capsule: HostCapsuleState | null) => void;
  onClose?: () => void;
  onPermissionsChange?: (snapshot: PermissionSnapshot) => void;
  controllerRef?: { current: PluginFrameController | null };
}

type CodedError = Error & {
  code?: string;
  status?: number;
  retryAfterSeconds?: number;
  retryAfterMs?: number;
  retryable?: boolean;
  details?: Record<string, unknown>;
};

type NetRequestArgs = Extract<GuestRequest, { op: "net.request" }>["args"];
type ComputeRunArgs = Extract<GuestRequest, { op: "compute.run" }>["args"];
type PickArgs = Extract<GuestRequest, { op: "files.pick" }>["args"];
type ComputeCancelArgs = Extract<GuestRequest, { op: "compute.cancel" }>["args"];

let forbiddenOrigins: Set<string> | null = null;
let forbiddenOriginsPromise: Promise<Set<string>> | null = null;

onSessionReset(() => {
  forbiddenOrigins = null;
  forbiddenOriginsPromise = null;
});

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function randomUuid(): string {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function randomHex(bytes = 16): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (value) =>
    value.toString(16).padStart(2, "0"),
  ).join("");
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function readBlobBytes(blob: Blob): Promise<Uint8Array> {
  if (typeof blob.arrayBuffer === "function") {
    return new Uint8Array(await blob.arrayBuffer());
  }
  return new Promise<Uint8Array>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      resolve(
        reader.result instanceof ArrayBuffer ? new Uint8Array(reader.result) : new Uint8Array(0),
      );
    };
    reader.onerror = () => reject(reader.error ?? Error("BLOB_READ_FAILED"));
    reader.readAsArrayBuffer(blob);
  });
}

function decodeBase64(value: string, maxBytes?: number): Uint8Array {
  return decodeBase64Strict(value, maxBytes);
}

function codedError(
  code: string,
  message: string,
  options: {
    status?: number;
    retryAfterSeconds?: number;
    retryable?: boolean;
    details?: Record<string, unknown>;
  } = {},
): CodedError {
  const error = Error(message) as CodedError;
  error.code = code;
  if (options.status !== undefined) error.status = options.status;
  if (options.retryAfterSeconds !== undefined) {
    error.retryAfterSeconds = options.retryAfterSeconds;
  }
  if (options.retryable !== undefined) error.retryable = options.retryable;
  if (options.details !== undefined) error.details = options.details;
  return error;
}

function mapGuestErrorCode(raw: string): GuestErrorCode {
  if (GuestErrorCodeSchema.safeParse(raw).success) return raw as GuestErrorCode;
  switch (raw) {
    case "EXEC_TIMEOUT":
      return "COMPUTE_TIMEOUT";
    case "EXEC_GENERATION_STALE":
      return "COMPUTE_CANCELLED";
    case "MEMORY_LIMIT_EXCEEDED":
      return "COMPUTE_MEMORY_LIMIT";
    case "INVALID_WASM_MODULE":
      return "COMPUTE_INVALID_MODULE";
    case "VFS_QUOTA_EXCEEDED":
      return "COMPUTE_VFS_QUOTA";
    case "REQUEST_FORBIDDEN":
      return "PERMISSION_DENIED";
    default:
      return "INTERNAL_ERROR";
  }
}

function toGuestErrorPayload(error: unknown): GuestErrorPayload {
  const record = isPlainRecord(error) ? error : {};
  const rawCode =
    typeof record.code === "string" && record.code.length > 0
      ? record.code
      : typeof record.name === "string" && record.name === "AbortError"
        ? "INTERNAL_ERROR"
        : "INTERNAL_ERROR";
  const code = mapGuestErrorCode(rawCode);
  const rawMessage =
    typeof record.message === "string" && record.message.trim().length > 0
      ? record.message.trim()
      : typeof error === "string" && error.length > 0
        ? error
        : code;
  const message = rawMessage.slice(0, 512);
  const details: Record<string, unknown> = isPlainRecord(record.details)
    ? { ...record.details }
    : {};
  if (rawCode !== code && details.originalCode === undefined) {
    details.originalCode = rawCode;
  }
  if (typeof record.retryable === "boolean" && details.retryable === undefined) {
    details.retryable = record.retryable;
  }
  const status =
    typeof record.status === "number" &&
    Number.isInteger(record.status) &&
    record.status >= 400 &&
    record.status <= 599
      ? record.status
      : code === "RATE_LIMITED"
        ? 429
        : undefined;
  let retryAfterSeconds: number | undefined;
  if (
    typeof record.retryAfterSeconds === "number" &&
    Number.isFinite(record.retryAfterSeconds) &&
    record.retryAfterSeconds >= 0
  ) {
    retryAfterSeconds = Math.ceil(record.retryAfterSeconds);
  } else if (
    typeof record.retryAfterMs === "number" &&
    Number.isFinite(record.retryAfterMs) &&
    record.retryAfterMs >= 0
  ) {
    retryAfterSeconds = Math.max(0, Math.ceil(record.retryAfterMs / 1000));
  } else if (
    typeof details.retryAfterSeconds === "number" &&
    Number.isFinite(details.retryAfterSeconds) &&
    details.retryAfterSeconds >= 0
  ) {
    retryAfterSeconds = Math.ceil(details.retryAfterSeconds);
  }
  const rawDetails = record.details;
  const detailsRetryable =
    isPlainRecord(rawDetails) && typeof rawDetails.retryable === "boolean"
      ? rawDetails.retryable
      : undefined;
  let retryable: boolean;
  if (typeof record.retryable === "boolean") retryable = record.retryable;
  else if (detailsRetryable !== undefined) retryable = detailsRetryable;
  else retryable = retryAfterSeconds !== undefined || RETRYABLE_GUEST_ERROR_CODES.has(code);
  const payload: GuestErrorPayload = {
    code,
    message,
    retryable,
  };
  if (status !== undefined) payload.status = status;
  if (retryAfterSeconds !== undefined) payload.retryAfterSeconds = retryAfterSeconds;
  const conflict =
    typeof record.conflict === "boolean"
      ? record.conflict
      : code === "CONFLICT_VERSION"
        ? true
        : details.conflict === true;
  if (conflict) payload.conflict = true;
  if (Array.isArray(record.issues)) {
    const issues = record.issues
      .flatMap((issue: unknown) => {
        if (!isPlainRecord(issue)) return [];
        const candidatePath = issue.path;
        const messageText = issue.message;
        if (!Array.isArray(candidatePath) || typeof messageText !== "string") return [];
        const rawPath: unknown[] = candidatePath;
        const path = rawPath
          .filter(
            (part: unknown): part is string | number =>
              (typeof part === "string" && part.length <= 128) ||
              (typeof part === "number" && Number.isInteger(part)),
          )
          .slice(0, 16);
        if (path.length !== rawPath.length || rawPath.length > 16) return [];
        return [{ path, message: messageText.slice(0, 256) }];
      })
      .slice(0, 32);
    if (issues.length > 0) payload.issues = issues;
  }
  if (Object.keys(details).length > 0) payload.details = details;
  const parsed = GuestErrorPayloadSchema.safeParse(payload);
  if (parsed.success) return parsed.data;
  return {
    code: "INTERNAL_ERROR",
    message: "请求未完成",
    status: 500,
  };
}

function normalizeUser(raw: unknown): CurrentUserDto {
  const record = isPlainRecord(raw) ? raw : {};
  const uuidSchema = z.string().uuid();
  const text = (key: string, fallback: string): string =>
    typeof record[key] === "string" && (record[key] as string).length > 0
      ? (record[key] as string)
      : fallback;
  const rawId = record.id;
  const id =
    typeof rawId === "string" && uuidSchema.safeParse(rawId).success
      ? rawId
      : "00000000-0000-4000-8000-000000000000";
  const rawAvatarFileId = record.avatarFileId;
  const avatarFileId =
    typeof rawAvatarFileId === "string" && uuidSchema.safeParse(rawAvatarFileId).success
      ? rawAvatarFileId
      : null;
  return {
    id,
    username: text("username", "guest"),
    displayName: text("displayName", "Guest"),
    avatarUrl: typeof record.avatarUrl === "string" ? record.avatarUrl : null,
    role: record.role === "admin" ? "admin" : "member",
    avatarFileId,
    createdAt: text("createdAt", "1970-01-01T00:00:00.000Z"),
    passkeys: Array.isArray(record.passkeys)
      ? record.passkeys.flatMap((item) => {
          if (!isPlainRecord(item)) return [];
          const { id: passkeyId, name, deviceType, backedUp, createdAt } = item;
          if (
            typeof passkeyId !== "string" ||
            typeof name !== "string" ||
            typeof deviceType !== "string" ||
            typeof backedUp !== "boolean" ||
            typeof createdAt !== "string"
          ) {
            return [];
          }
          return [{ id: passkeyId, name, deviceType, backedUp, createdAt }];
        })
      : [],
  };
}

function normalizeLaunchState(state: unknown): Record<string, unknown> {
  if (!isPlainRecord(state)) return {};
  try {
    const serialized = JSON.stringify(state);
    if (!serialized) return {};
    if (new TextEncoder().encode(serialized).byteLength > MAX_LAUNCH_BYTES) return {};
    const parsed: unknown = JSON.parse(serialized);
    return isPlainRecord(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function currentFormFactor(): "mobile" | "tablet" | "desktop" {
  const width = typeof window !== "undefined" ? window.innerWidth : 1024;
  if (width < 768) return "mobile";
  if (width < 900) return "tablet";
  return "desktop";
}

function capsuleRect(): {
  top: number;
  right: number;
  bottom: number;
  left: number;
  width: number;
  height: number;
} {
  if (typeof document !== "undefined") {
    const element = document.querySelector('[role="toolbar"][aria-label^="小程序宿主胶囊栏"]');
    if (element) {
      const rect = element.getBoundingClientRect();
      return {
        top: Math.round(rect.top),
        right: Math.round(rect.right),
        bottom: Math.round(rect.bottom),
        left: Math.round(rect.left),
        width: Math.round(rect.width),
        height: Math.round(rect.height),
      };
    }
  }
  const width = typeof window !== "undefined" ? window.innerWidth : 1024;
  const height = 32;
  const top = 10;
  const right = 16;
  const box = 184;
  const left = Math.max(0, width - right - box);
  return { top, right, bottom: top + height, left, width: box, height };
}

function buildEnvSnapshot(): {
  formFactor: "mobile" | "tablet" | "desktop";
  visible: boolean;
  safeArea: { top: string; right: string; bottom: string; left: string };
  capsule: {
    top: number;
    right: number;
    bottom: number;
    left: number;
    width: number;
    height: number;
  };
} {
  return {
    formFactor: currentFormFactor(),
    visible: typeof document === "undefined" || document.visibilityState !== "hidden",
    safeArea: {
      top: "env(safe-area-inset-top, 0px)",
      right: "env(safe-area-inset-right, 0px)",
      bottom: "env(safe-area-inset-bottom, 0px)",
      left: "env(safe-area-inset-left, 0px)",
    },
    capsule: capsuleRect(),
  };
}

async function loadForbiddenOrigins(): Promise<Set<string>> {
  if (forbiddenOrigins) return forbiddenOrigins;
  if (forbiddenOriginsPromise) return forbiddenOriginsPromise;
  forbiddenOriginsPromise = (async () => {
    const data = await apiFetch<{
      services?: { platformOrigin?: unknown; gitOrigin?: unknown; authOrigin?: unknown };
      oidcIssuerUrl?: unknown;
    }>("/api/v1/auth/instance");
    const set = new Set<string>();
    if (
      typeof window !== "undefined" &&
      window.location?.origin &&
      window.location.origin !== "null"
    ) {
      set.add(window.location.origin);
    }
    const candidates = [
      data?.services?.platformOrigin,
      data?.services?.gitOrigin,
      data?.services?.authOrigin,
      data?.oidcIssuerUrl,
    ];
    for (const raw of candidates) {
      if (typeof raw !== "string" || raw.length === 0) continue;
      set.add(raw);
      set.add(raw.trim().toLowerCase());
      try {
        const origin = new URL(raw).origin;
        set.add(origin);
        set.add(origin.toLowerCase());
      } catch {
        /* Ignore malformed instance origins; valid ones remain forbidden. */
      }
    }
    forbiddenOrigins = set;
    forbiddenOriginsPromise = null;
    return set;
  })().catch((error) => {
    forbiddenOriginsPromise = null;
    throw error;
  });
  return forbiddenOriginsPromise;
}

function currentModuleDigests(meta: RuntimeMeta): Record<string, string> {
  const digests: Record<string, string> = {};
  for (const [path, module] of meta.wasmModules) digests[path] = module.sha256;
  return digests;
}

function guessMimeType(name: string): string {
  const lower = name.toLowerCase();
  if (lower.endsWith(".json")) return "application/json";
  if (lower.endsWith(".txt")) return "text/plain";
  if (lower.endsWith(".csv")) return "text/csv";
  if (lower.endsWith(".png")) return "image/png";
  if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
  if (lower.endsWith(".webp")) return "image/webp";
  if (lower.endsWith(".gif")) return "image/gif";
  if (lower.endsWith(".pdf")) return "application/pdf";
  if (lower.endsWith(".svg")) return "image/svg+xml";
  if (lower.endsWith(".html")) return "text/html";
  return "application/octet-stream";
}

async function prepareLocalMeta(
  item: PluginRegistryItem,
  bundle: PluginBundleDto,
): Promise<RuntimeMeta> {
  const permissions = item.permissions ?? {};
  const wasiVersion = item.wasiVersion ?? "none";
  const wasmModules = new Map<
    string,
    { bytes: Uint8Array; sha256: string; wasmMaxPages: number }
  >();
  const assets = bundle.wasmAssets ?? [];
  if (assets.length > 0) {
    if (wasiVersion === "none" || assets.length > 8) throw Error("INVALID_WASM_MODULE");
    let total = 0;
    for (const asset of assets) {
      if (asset.bytes <= 0 || asset.bytes > 4194304 || asset.wasmMaxPages > 1024) {
        throw Error("INVALID_WASM_MODULE");
      }
      total += asset.bytes;
      if (total > 4194304) throw Error("INVALID_WASM_MODULE");
      const bytes = decodeBase64(asset.base64);
      if (bytes.byteLength !== asset.bytes) throw Error("INVALID_WASM_MODULE");
      if ((await bytesDigest(bytes)) !== asset.sha256) throw Error("INVALID_WASM_MODULE");
      if (inspectWasm(bytes, wasiVersion) !== asset.wasmMaxPages) {
        throw Error("INVALID_WASM_MODULE");
      }
      if (
        typeof WebAssembly !== "undefined" &&
        typeof WebAssembly.validate === "function" &&
        !WebAssembly.validate(new Uint8Array(bytes))
      ) {
        throw Error("INVALID_WASM_MODULE");
      }
      wasmModules.set(asset.path, {
        bytes,
        sha256: asset.sha256,
        wasmMaxPages: asset.wasmMaxPages,
      });
    }
  }
  return {
    permissions,
    wasiVersion,
    wasmModules,
    signed: false,
  };
}

function buildShareCardArgs(args: ShareCardRpcInput): ShareCardRpcInput {
  return {
    title: args.title,
    summary: args.summary,
    ...(args.deepLinkState !== undefined ? { deepLinkState: args.deepLinkState } : {}),
  };
}

export function PluginFrame(props: PluginFrameProps) {
  const { item, partition, bundle, reload, retry, launchState } = props;
  const user = useCurrentUser();
  const client = useQueryClient();
  const mount = useRef<HTMLDivElement>(null);
  const [error, setError] = useState(false);
  const [limitError, setLimitError] = useState("");
  const [degraded, setDegraded] = useState("");
  const hostRef = useRef<PluginFrameProps>(props);
  hostRef.current = props;
  const launchKey = (() => {
    try {
      return JSON.stringify(launchState ?? null);
    } catch {
      return "";
    }
  })();

  useEffect(() => {
    const holder = mount.current;
    if (!holder) return;
    const container = holder;
    // Restart the embedded runtime whenever the serialized launch state changes.
    void launchKey;
    for (const stale of Array.from(container.querySelectorAll("iframe"))) stale.remove();
    const session = currentSession();
    const aborter = new AbortController();
    const signal = aborter.signal;
    const mountAbort = new AbortController();
    const slug = partition?.partitionKey ?? item.slug;
    const sandbox = !!partition || !!bundle;
    const localAppUuid =
      typeof item.summaryItem?.localAppUuid === "string"
        ? item.summaryItem.localAppUuid
        : typeof item.localAppUuid === "string"
          ? item.localAppUuid
          : null;
    const appKey = deriveHostAppKey({
      sandbox,
      partitionKey: partition?.partitionKey ?? (sandbox ? slug : null),
      localAppUuid,
      slug: item.slug,
    });
    const scope = { callerScope: slug, sandboxGeneration: partition?.generation };
    const channel = new MessageChannel();
    const port = channel.port1;
    const frame = document.createElement("iframe");
    const nonce = randomHex();
    let meta: RuntimeMeta | null = null;
    let limits = defaultLimits;
    let limitsPoller: VisibilityPoller | null = null;
    async function applyPolicy(requirements?: LimitRequirements, refresh = false) {
      const policy = await loadLimitPolicy(signal);
      if (signal.aborted || finished) throw Error("INITIALIZATION_ABORTED");
      const resolved = resolveLimits(
        { ...policy, maxUploadBytes: Math.min(maxUploadBytes(), policy.maxUploadBytes) },
        requirements,
      );
      const blocked = resolved.unavailable[0];
      setDegraded(resolved.degraded.map((k) => `${k} · ${resolved.values[k]}`).join("，"));
      if (blocked) {
        setLimitError(
          `${blocked} 需要 ${requirements?.limits.requiredMin?.[blocked]}，当前 ${resolved.values[blocked]}。请调整部署限额后重试。`,
        );
        throw Error("LIMIT_UNAVAILABLE");
      }
      const changed = JSON.stringify(limits) !== JSON.stringify(resolved.values);
      limits = resolved.values;
      if (refresh && changed) {
        supervisor?.terminate("room_closed");
        supervisor = null;
        postToGuest({ type: "env", env: { ...buildEnvSnapshot(), limits } });
      }
      if (!refresh) {
        limitsPoller?.stop();
        limitsPoller = createVisibilityPoller({
          intervalMs: 30000,
          immediate: false,
          signal,
          onTick: () => applyPolicy(requirements, true),
          onError: () => {
            if (!signal.aborted) stopNow(true);
          },
        });
        limitsPoller.start();
      }
    }
    signal.addEventListener("abort", () => limitsPoller?.stop(), { once: true });
    let allowedCaps = new Set<string>();
    let finished = false;
    let unmounting = false;
    let active = false;
    let consumed = false;
    let mounted = false;
    let loads = 0;
    let last = 0;
    let timer = 0;
    let deadline = 0;
    let unmountTimer = 0;
    let handshakeListener: ((event: MessageEvent) => void) | undefined;
    let rejectInit: ((error: Error) => void) | undefined;
    let resizeObserver: ResizeObserver | null = null;
    const inflight = new Set<number>();
    const handles = new Map<string, StoredHandle>();
    let handleBytes = 0;
    const subscriptions = new Map<string, CollectionSubscription>();
    const auditEntries: PermissionAuditEntry[] = [];
    const netTimestamps: number[] = [];
    let netInflight = 0;
    let netConsentEpoch = 0;
    let commandsConsentEpoch = 0;
    let netBroker: EgressBrokerFrame | null = null;
    let brokerHash: string | null = null;
    let supervisor: WasiSupervisorFrame | null = null;
    let netHashPromise: Promise<string | null> | null = null;
    let commandsHashPromise: Promise<string | null> | null = null;
    let netHashValue: string | null = null;
    let commandsHashValue: string | null = null;
    let pendingPayload: { code: string; css: string } | null = null;
    let resolveInit: (() => void) | undefined;
    let runtimeSource = "";
    let lastGestureAt = 0;
    let gestureConsumed = true;
    let pendingHostApproval = false;
    let permissionStatuses: Partial<Record<PermissionId, PermissionStatusDto>> = {};
    let permissionRefreshSeq = 0;
    let mediaIndicators: MediaIndicators = {
      micActive: false,
      cameraActive: false,
      screenActive: false,
    };
    let foregroundAudioPlaying = false;
    let foregroundAudioMuted = false;
    let foregroundAudioAllowed = true;
    let roomCleaned = false;
    let unsubscribePermission: (() => void) | null = null;
    let unsubscribeBackgroundAudio: (() => void) | null = null;
    const mediaBroker = new MediaBroker({
      userId: user.id,
      appKey,
      postControl: (message) => postToGuest(message),
      onIndicatorsChange: (indicators) => {
        mediaIndicators = { ...indicators };
        emitPrivacyIndicators();
      },
      isPermissionGranted: async (permission) => {
        const evaluated = await evaluateRoomPermission(permission);
        return evaluated.status.granted;
      },
    });
    const vaultBroker = new VaultBroker({
      policy: () => limits,
      userId: user.id,
      appKey,
      appName: item.name,
      sandbox,
      requireUserGesture: () => {
        if (pendingHostApproval) {
          pendingHostApproval = false;
          return true;
        }
        return consumeUserGesture();
      },
      confirmProtectedUnlock: async ({ appName }) => {
        const requestConfirm = hostRef.current.requestConfirm;
        if (!requestConfirm) return false;
        try {
          return await requestConfirm({
            title: "解锁高敏加密储存仓",
            body: `允许「${appName}」解锁高敏加密储存仓（5 分钟内有效，切后台自动锁定）`,
            confirmLabel: "验证并解锁",
            cancelLabel: "取消",
            destructive: false,
          });
        } catch {
          return false;
        }
      },
    });

    const controller: PluginFrameController = {
      revokeConsent: (kind) => {
        revokeConsent(kind);
      },
      setAudioMuted: (muted: boolean) => {
        foregroundAudioMuted = muted;
        if (!muted) foregroundAudioAllowed = true;
        postToGuest({ type: "audioControl", muted, action: muted ? "pause" : "resume" });
        emitPrivacyIndicators();
      },
    };
    const controllerRef = hostRef.current.controllerRef;
    if (controllerRef) controllerRef.current = controller;

    const valid = () =>
      !finished &&
      !signal.aborted &&
      session === currentSession() &&
      frame.isConnected &&
      frame.parentElement === container;

    function postToGuest(message: unknown, transfer?: Transferable[]) {
      if (!valid() || !active) return;
      try {
        if (transfer && transfer.length > 0) port.postMessage(message, transfer);
        else port.postMessage(message);
      } catch {
        /* The host frame may be tearing down. */
      }
    }

    function currentPermissions(): MiniAppPermissions {
      return meta?.permissions ?? item.permissions ?? {};
    }

    function requireCapability(...capabilities: string[]) {
      const allowed = new Set(deriveCapabilities(currentPermissions()).required);
      if (!capabilities.some((capability) => allowed.has(capability))) {
        throw codedError("PERMISSION_DENIED", "当前小程序未声明所需能力", { status: 403 });
      }
    }

    function permissionDigests(): Record<string, string> {
      return meta ? currentModuleDigests(meta) : {};
    }

    function buildPolicySnapshot(kind: PolicyConsentKind): unknown {
      const permissions = currentPermissions();
      if (kind === "net") {
        if (!permissions.net) return null;
        return {
          ...(permissions.net.rationale !== undefined
            ? { rationale: permissions.net.rationale }
            : {}),
          endpoints: permissions.net.endpoints.map((endpoint) => ({ ...endpoint })),
        };
      }
      return {
        commands: [...(permissions.commands ?? [])],
        moduleDigestsByPath: permissionDigests(),
      };
    }

    function mapConsentDecision(status: PermissionStatusDto | undefined): ConsentDecision | null {
      if (!status) return null;
      if (status.granted) return "granted";
      if (
        status.state === "denied_once" ||
        status.state === "denied_permanently" ||
        status.state === "disabled"
      ) {
        return "revoked";
      }
      return null;
    }

    function buildPermissionSnapshot(): PermissionSnapshot {
      const permissions = currentPermissions();
      const netStatus = permissionStatuses["net.egress"];
      const commandStatus = permissionStatuses["compute.commands"];
      return {
        net: {
          granted: netStatus?.granted === true,
          decision: mapConsentDecision(netStatus),
          policyHash: netHashValue,
          endpointCount: permissions.net?.endpoints.length ?? 0,
        },
        commands: {
          granted: commandStatus?.granted === true,
          decision: mapConsentDecision(commandStatus),
          policyHash: commandsHashValue,
          commandCount: permissions.commands?.length ?? 0,
          wasiVersion: meta?.wasiVersion ?? item.wasiVersion ?? "none",
        },
        audit: [...auditEntries],
        permissions: Object.values(permissionStatuses).filter(
          (status): status is PermissionStatusDto => status !== undefined,
        ),
      };
    }

    function notifyPermissions() {
      hostRef.current.onPermissionsChange?.(buildPermissionSnapshot());
    }

    function syncAuditFromLedger() {
      const cached = getCachedAuditEntries(user.id, appKey, 200);
      auditEntries.length = 0;
      auditEntries.push(...cached);
      notifyPermissions();
    }

    async function refreshPermissions(): Promise<void> {
      const seq = ++permissionRefreshSeq;
      try {
        const statuses = await queryAllPermissions(user.id, appKey, {
          permissions: currentPermissions(),
          moduleDigestsByPath: permissionDigests(),
        });
        if (seq !== permissionRefreshSeq || !valid()) return;
        const next: Partial<Record<PermissionId, PermissionStatusDto>> = {};
        for (const status of statuses) next[status.permission] = status;
        permissionStatuses = next;
        notifyPermissions();
      } catch {
        /* Permission refresh is best-effort; requests evaluate synchronously. */
      }
    }

    async function refreshAudit(): Promise<void> {
      try {
        const entries = await listAuditEntries(user.id, appKey, 200);
        if (!valid()) return;
        auditEntries.length = 0;
        auditEntries.push(...entries);
        notifyPermissions();
      } catch {
        /* Audit hydration is best-effort. */
      }
    }

    function recordAudit(entry: PermissionAuditEntry) {
      void appendAudit(user.id, appKey, entry).catch(() => {});
      syncAuditFromLedger();
    }

    async function ensureNetHash(): Promise<string | null> {
      if (!meta) return null;
      const net = meta.permissions.net;
      if (!net) return null;
      if (!netHashPromise) {
        netHashPromise = computeNetPolicyHash(net).catch(() => null);
      }
      netHashValue = await netHashPromise;
      return netHashValue;
    }

    async function ensureCommandsHash(): Promise<string | null> {
      if (!meta) return null;
      const commands = meta.permissions.commands;
      if (!commands || commands.length === 0) return null;
      if (!commandsHashPromise) {
        commandsHashPromise = computeCommandsPolicyHash(commands, currentModuleDigests(meta)).catch(
          () => null,
        );
      }
      commandsHashValue = await commandsHashPromise;
      return commandsHashValue;
    }

    function ensureBothHashes() {
      void ensureNetHash().then(() => {
        if (valid()) notifyPermissions();
      });
      void ensureCommandsHash().then(() => {
        if (valid()) notifyPermissions();
      });
    }

    function provenanceForApp(): ConsentProvenance {
      if (sandbox) return { kind: "sandbox" };
      const commitSha =
        meta?.sourceCommitSha ??
        (typeof (item as { sourceCommitSha?: unknown }).sourceCommitSha === "string"
          ? String((item as { sourceCommitSha?: unknown }).sourceCommitSha)
          : undefined);
      if (commitSha) {
        return { kind: "source", commitSha };
      }
      const sourceId =
        typeof item.summaryItem?.sourceId === "string" && item.summaryItem.sourceId.length > 0
          ? item.summaryItem.sourceId
          : typeof (item as { sourceId?: unknown }).sourceId === "string"
            ? String((item as { sourceId?: unknown }).sourceId)
            : "external";
      return { kind: "subscription", sourceId };
    }

    function buildPolicyConsentModel(
      kind: PolicyConsentKind,
      previousSnapshot: unknown | null,
    ): ConsentDialogModel {
      const permissions = currentPermissions();
      if (kind === "net") {
        const net: NetPermissions = permissions.net ?? { endpoints: [] };
        let previous: NetPermissions | null = null;
        if (isPlainRecord(previousSnapshot) && Array.isArray(previousSnapshot.endpoints)) {
          previous = {
            endpoints: previousSnapshot.endpoints as NetEndpointDeclaration[],
            ...(typeof previousSnapshot.rationale === "string"
              ? { rationale: previousSnapshot.rationale }
              : {}),
          };
        }
        const diff: NetPolicyDiff | null = previous ? diffNetPolicies(previous, net) : null;
        return {
          mode: "net",
          provenance: provenanceForApp(),
          rationale: net.rationale ?? null,
          net: { endpoints: net.endpoints, rationale: net.rationale ?? null, previous, diff },
        };
      }
      const commands = permissions.commands ?? [];
      const currentDigests = permissionDigests();
      let previous: {
        commands: CommandDeclaration[];
        moduleDigestsByPath?: Record<string, string>;
      } | null = null;
      if (isPlainRecord(previousSnapshot) && Array.isArray(previousSnapshot.commands)) {
        previous = {
          commands: previousSnapshot.commands as CommandDeclaration[],
          ...(isPlainRecord(previousSnapshot.moduleDigestsByPath)
            ? {
                moduleDigestsByPath: previousSnapshot.moduleDigestsByPath as Record<string, string>,
              }
            : {}),
        };
      }
      const diff: CommandsPolicyDiff | null = previous
        ? diffCommandsPolicies(
            previous,
            { commands: [...commands], moduleDigestsByPath: currentDigests },
            previous.moduleDigestsByPath,
            currentDigests,
          )
        : null;
      return {
        mode: "commands",
        provenance: provenanceForApp(),
        commands: {
          commands: [...commands],
          moduleDigestsByPath: currentDigests,
          previous,
          diff,
        },
      };
    }

    function buildPermissionConsentModel(permission: PermissionId): ConsentDialogModel {
      const permissions = currentPermissions();
      return {
        mode: "permission",
        provenance: provenanceForApp(),
        permission,
        rationale: permissionRationale(permissions, permission),
        ...(permission === "location" ? { locationLevel: locationManifestLevel(permissions) } : {}),
      };
    }

    async function evaluateRoomPermission(permission: PermissionId) {
      return evaluatePermission({
        userId: user.id,
        appKey,
        permission,
        permissions: currentPermissions(),
        moduleDigestsByPath: permissionDigests(),
      });
    }

    function consumeUserGesture(): true {
      if (
        gestureConsumed ||
        lastGestureAt <= 0 ||
        performance.now() - lastGestureAt > 5000 ||
        document.visibilityState !== "visible"
      ) {
        throw codedError("USER_GESTURE_REQUIRED", "需要最近 5 秒内的用户手势", {
          status: 403,
          retryable: false,
        });
      }
      gestureConsumed = true;
      return true;
    }

    function emitPrivacyIndicators() {
      hostRef.current.onPrivacyIndicatorsChange?.({
        micActive: mediaIndicators.micActive,
        cameraActive: mediaIndicators.cameraActive,
        screenActive: mediaIndicators.screenActive,
        audioPlaying: foregroundAudioPlaying && foregroundAudioAllowed,
        audioMuted: foregroundAudioMuted || !foregroundAudioAllowed,
      });
    }

    async function promptForPermission(
      permission: PermissionId,
      evaluation: Awaited<ReturnType<typeof evaluatePermission>>,
      options: {
        desiredPrecision?: LocationPermissionLevel;
        gestureAlreadyConsumed?: boolean;
        throwOnDenial?: boolean;
      } = {},
    ): Promise<{ status: PermissionStatusDto; granted: boolean }> {
      if (options.gestureAlreadyConsumed !== true) consumeUserGesture();
      const permissions = currentPermissions();
      const digests = permissionDigests();
      const policyKind: PolicyConsentKind | null =
        permission === "net.egress" ? "net" : permission === "compute.commands" ? "commands" : null;
      const model: ConsentDialogModel = policyKind
        ? buildPolicyConsentModel(policyKind, evaluation.record?.policySnapshot ?? null)
        : buildPermissionConsentModel(permission);
      const requestConsent = hostRef.current.requestConsent;
      if (!requestConsent) {
        throw codedError("CONSENT_REQUIRED", "宿主授权对话框不可用", {
          status: 403,
          retryable: false,
        });
      }
      let result: ConsentDecisionResult;
      try {
        result = await requestConsent(model);
      } catch {
        result = "denied";
      }
      const rawDecision = typeof result === "string" ? result : result.decision;
      const resultPrecision =
        typeof result === "string" ? undefined : (result.precision ?? undefined);
      const decision: ConsentDecision =
        rawDecision === "granted" ||
        rawDecision === "granted_once" ||
        rawDecision === "denied" ||
        rawDecision === "revoked"
          ? rawDecision
          : "denied";
      const manifestLevel = locationManifestLevel(permissions);
      const chosenPrecision =
        permission === "location"
          ? minLocationPrecision(
              manifestLevel,
              resultPrecision ?? options.desiredPrecision ?? manifestLevel,
              "precise",
            )
          : undefined;
      if (decision === "granted" || decision === "granted_once") {
        const status = await applyPermissionDecision({
          userId: user.id,
          appKey,
          permission,
          decision,
          ...(chosenPrecision !== undefined ? { precision: chosenPrecision } : {}),
          ...(policyKind ? { policySnapshot: buildPolicySnapshot(policyKind) } : {}),
          permissions,
          moduleDigestsByPath: digests,
        });
        permissionStatuses[permission] = status;
        if (policyKind === "net") {
          netConsentEpoch++;
          destroyBroker();
        } else if (policyKind === "commands") {
          commandsConsentEpoch++;
          terminateSupervisor("permission_revoked");
        }
        pendingHostApproval = true;
        recordAudit({
          id: randomUuid(),
          permission,
          action: "consent",
          outcome: decision,
          detail: chosenPrecision ?? null,
          createdAt: new Date().toISOString(),
        });
        notifyPermissions();
        return { status, granted: true };
      }
      const deniedStatus = await applyPermissionDecision({
        userId: user.id,
        appKey,
        permission,
        decision: "denied",
        ...(chosenPrecision !== undefined ? { precision: chosenPrecision } : {}),
        ...(policyKind ? { policySnapshot: buildPolicySnapshot(policyKind) } : {}),
        permissions,
        moduleDigestsByPath: digests,
      });
      permissionStatuses[permission] = deniedStatus;
      if (policyKind === "net") {
        netConsentEpoch++;
        destroyBroker();
      } else if (policyKind === "commands") {
        commandsConsentEpoch++;
        terminateSupervisor("permission_revoked");
      }
      if (deniedStatus.state === "denied_permanently") {
        hostRef.current.onStrikeBanner?.({
          permission,
          label: permissionLabel(permission),
        });
      }
      recordAudit({
        id: randomUuid(),
        permission,
        action: "consent",
        outcome: deniedStatus.state,
        detail: null,
        createdAt: new Date().toISOString(),
      });
      notifyPermissions();
      if (options.throwOnDenial === false) {
        return { status: deniedStatus, granted: false };
      }
      throw codedError(
        deniedStatus.state === "denied_permanently"
          ? "PERMISSION_DENIED_PERMANENTLY"
          : "PERMISSION_DENIED_ONCE",
        deniedStatus.state === "denied_permanently" ? "权限已被永久拒绝" : "权限请求已被拒绝",
        { status: 403, retryable: false },
      );
    }

    async function ensureL3Permission(
      permission: PermissionId,
      options: {
        desiredPrecision?: LocationPermissionLevel;
        throwOnDenial?: boolean;
        gestureAlreadyConsumed?: boolean;
      } = {},
    ): Promise<{ status: PermissionStatusDto; granted: boolean }> {
      const evaluation = await evaluateRoomPermission(permission);
      const status = evaluation.status;
      permissionStatuses[permission] = status;
      if (status.state === "not_declared") {
        throw codedError("CAPABILITY_NOT_DECLARED", "当前小程序未声明所需能力", {
          status: 403,
          retryable: false,
        });
      }
      if (status.state === "disabled") {
        throw codedError("PERMISSION_DENIED_BY_USER", "该权限已在设置中禁用", {
          status: 403,
          retryable: false,
        });
      }
      if (status.state === "denied_permanently") {
        hostRef.current.onStrikeBanner?.({
          permission,
          label: permissionLabel(permission),
        });
        if (options.throwOnDenial === false) return { status, granted: false };
        throw codedError("PERMISSION_DENIED_PERMANENTLY", "权限已被永久拒绝", {
          status: 403,
          retryable: false,
        });
      }
      if (status.granted) {
        // A guest accuracy request cannot change the user’s saved precision.
        notifyPermissions();
        return { status, granted: true };
      }
      return promptForPermission(permission, evaluation, {
        ...(options.desiredPrecision !== undefined
          ? { desiredPrecision: options.desiredPrecision }
          : {}),
        ...(options.throwOnDenial !== undefined ? { throwOnDenial: options.throwOnDenial } : {}),
        ...(options.gestureAlreadyConsumed ? { gestureAlreadyConsumed: true } : {}),
      });
    }

    async function assertL1Permission(permission: PermissionId): Promise<void> {
      const evaluated = await evaluateRoomPermission(permission);
      permissionStatuses[permission] = evaluated.status;
      if (evaluated.status.state === "not_declared") {
        throw codedError("PERMISSION_DENIED", "当前小程序未声明所需能力", { status: 403 });
      }
      if (!evaluated.status.granted) {
        throw codedError("PERMISSION_DENIED_BY_USER", "该权限已在设置中禁用", {
          status: 403,
          retryable: false,
        });
      }
    }

    async function handlePermissionsQuery(permission: PermissionId): Promise<PermissionStatusDto> {
      const evaluated = await evaluateRoomPermission(permission);
      permissionStatuses[permission] = evaluated.status;
      notifyPermissions();
      return evaluated.status;
    }

    async function handlePermissionsQueryAll(): Promise<PermissionStatusDto[]> {
      const statuses = await queryAllPermissions(user.id, appKey, {
        permissions: currentPermissions(),
        moduleDigestsByPath: permissionDigests(),
      });
      const next: Partial<Record<PermissionId, PermissionStatusDto>> = {};
      for (const status of statuses) next[status.permission] = status;
      permissionStatuses = next;
      notifyPermissions();
      return statuses;
    }

    async function handlePermissionsRequest(
      permission: PermissionId,
      desiredPrecision?: LocationPermissionLevel,
    ): Promise<PermissionStatusDto> {
      consumeUserGesture();
      const evaluated = await evaluateRoomPermission(permission);
      const status = evaluated.status;
      permissionStatuses[permission] = status;
      if (status.state === "not_declared") {
        notifyPermissions();
        return status;
      }
      if (status.state === "disabled") {
        notifyPermissions();
        throw codedError("PERMISSION_DENIED_BY_USER", "该权限已在设置中禁用", {
          status: 403,
          retryable: false,
        });
      }
      if (status.state === "denied_permanently") {
        hostRef.current.onStrikeBanner?.({
          permission,
          label: permissionLabel(permission),
        });
        notifyPermissions();
        throw codedError("PERMISSION_DENIED_PERMANENTLY", "权限已被永久拒绝", {
          status: 403,
          retryable: false,
        });
      }
      if (status.granted) {
        // A guest accuracy request cannot change the user’s saved precision.
        notifyPermissions();
        return status;
      }
      const result = await promptForPermission(permission, evaluated, {
        ...(desiredPrecision !== undefined ? { desiredPrecision } : {}),
        gestureAlreadyConsumed: true,
      });
      return result.status;
    }

    function handlePermissionChange(permission: PermissionId, status: PermissionStatusDto) {
      if (permission === "audio.playback") {
        foregroundAudioAllowed = status.granted;
        if (status.granted) {
          foregroundAudioMuted = false;
        } else {
          foregroundAudioPlaying = false;
          foregroundAudioMuted = true;
          postToGuest({ type: "audioControl", muted: true, action: "pause" });
        }
        emitPrivacyIndicators();
        if (status.granted) return;
      }
      if (status.granted) return;
      switch (permission) {
        case "net.egress":
          netConsentEpoch++;
          destroyBroker();
          break;
        case "compute.commands":
          commandsConsentEpoch++;
          terminateSupervisor("permission_revoked");
          break;
        case "media.microphone":
        case "media.camera":
          mediaBroker.revokePermission(permission);
          break;
        case "display.wakeLock":
          void releaseWakeLock(user.id, appKey).catch(() => {});
          break;
        case "collections":
          for (const subscription of subscriptions.values()) stopSubscription(subscription);
          subscriptions.clear();
          break;
        case "audio.background":
          stopBackgroundAudioForApp(user.id, appKey, "permission_revoked");
          break;
        default:
          break;
      }
    }

    function teardownAllRoomPermissions() {
      netConsentEpoch++;
      commandsConsentEpoch++;
      destroyBroker();
      terminateSupervisor("permission_revoked");
      mediaBroker.revokeAll("permission_revoked");
      foregroundAudioPlaying = false;
      foregroundAudioAllowed = false;
      foregroundAudioMuted = true;
      postToGuest({ type: "audioControl", muted: true, action: "stop" });
      emitPrivacyIndicators();
      void releaseWakeLock(user.id, appKey).catch(() => {});
      stopBackgroundAudioForApp(user.id, appKey, "permission_revoked");
    }

    async function broadcastPermissionStatuses() {
      try {
        const statuses = await queryAllPermissions(user.id, appKey, {
          permissions: currentPermissions(),
          moduleDigestsByPath: permissionDigests(),
        });
        const next: Partial<Record<PermissionId, PermissionStatusDto>> = {};
        for (const status of statuses) next[status.permission] = status;
        permissionStatuses = next;
        notifyPermissions();
        for (const status of statuses) {
          postToGuest({
            type: "permissionChanged",
            permission: status.permission,
            status,
            epoch: getPermissionEpoch(user.id, appKey, status.permission),
          });
        }
      } catch {
        /* Status broadcast is best-effort. */
      }
    }

    function destroyBroker() {
      if (netBroker) {
        netBroker.destroy();
        netBroker = null;
      }
      brokerHash = null;
    }

    function terminateSupervisor(
      reason: "permission_revoked" | "room_closed" | "instance_switched",
    ) {
      if (supervisor) {
        supervisor.terminate(reason);
        supervisor = null;
      }
    }

    function ensureBroker(hash: string): EgressBrokerFrame {
      if (!meta?.permissions.net) {
        throw codedError("NET_NOT_DECLARED", "应用未声明网络出口权限");
      }
      if (netBroker && brokerHash === hash && !netBroker.destroyed) return netBroker;
      destroyBroker();
      if (!nativeHost() && !forbiddenOrigins) {
        throw codedError("NET_UNAVAILABLE", "网络出口尚未就绪，请稍后重试");
      }
      const forbidden = forbiddenOrigins;
      const origins: string[] = [];
      for (const endpoint of meta.permissions.net.endpoints) {
        let origin: string;
        try {
          origin = validateEgressOrigin(endpoint.origin, forbidden ?? undefined);
        } catch {
          throw codedError("NET_BLOCKED", "端点来源无效或属于受限实例源");
        }
        if (!origins.includes(origin)) origins.push(origin);
      }
      netBroker = new EgressBrokerFrame(item.slug, origins, forbidden ? Array.from(forbidden) : []);
      brokerHash = hash;
      return netBroker;
    }

    function revokeConsent(kind: PolicyConsentKind) {
      const permission = kind === "net" ? "net.egress" : "compute.commands";
      void setPermissionFromSettings({
        userId: user.id,
        appKey,
        permission,
        state: "denied_permanently",
        permissions: currentPermissions(),
        moduleDigestsByPath: permissionDigests(),
      }).catch(() => {});
      if (kind === "net") {
        netConsentEpoch++;
        destroyBroker();
      } else {
        commandsConsentEpoch++;
        terminateSupervisor("permission_revoked");
      }
      notifyPermissions();
    }

    function cleanupRoomResources() {
      if (roomCleaned) return;
      roomCleaned = true;
      foregroundAudioPlaying = false;
      foregroundAudioAllowed = false;
      foregroundAudioMuted = true;
      try {
        mediaBroker.destroy();
      } catch {
        /* Ignore room teardown failures. */
      }
      emitPrivacyIndicators();
      void releaseWakeLock(user.id, appKey).catch(() => {});
      try {
        if (hasOnceGrant(user.id, appKey, "audio.background")) {
          stopBackgroundAudioForApp(user.id, appKey, "granted_once");
        }
      } catch {
        /* Ignore background audio checks during teardown. */
      }
      clearRoomOnceGrants(user.id, appKey);
      if (unsubscribePermission) {
        unsubscribePermission();
        unsubscribePermission = null;
      }
      if (unsubscribeBackgroundAudio) {
        unsubscribeBackgroundAudio();
        unsubscribeBackgroundAudio = null;
      }
    }

    unsubscribePermission = subscribePermissionChanges((event) => {
      if (event.userId !== user.id || event.appKey !== appKey) return;
      if (!valid()) return;
      if (
        event.kind === "updated" &&
        event.permission !== undefined &&
        event.status !== undefined
      ) {
        permissionStatuses[event.permission] = event.status;
        postToGuest({
          type: "permissionChanged",
          permission: event.permission,
          status: event.status,
          epoch: event.epoch,
        });
        handlePermissionChange(event.permission, event.status);
        syncAuditFromLedger();
      } else if (event.kind === "reset" || event.kind === "sandbox_wiped") {
        teardownAllRoomPermissions();
        syncAuditFromLedger();
        void broadcastPermissionStatuses();
      }
    });

    unsubscribeBackgroundAudio = subscribeBackgroundAudioState((event) => {
      if (event.userId !== user.id || event.appKey !== appKey) return;
      if (!valid() || !active) return;
      const message: Record<string, unknown> = {
        type: "backgroundAudioState",
        active: event.active,
        playing: event.playing,
        positionSec: event.positionSec,
        durationSec: event.durationSec,
        title: event.title,
      };
      if (event.ended === true) message.ended = true;
      if (event.stoppedReason) message.stoppedReason = event.stoppedReason.slice(0, 128);
      postToGuest(message);
    });

    function clearHandles() {
      handles.clear();
      handleBytes = 0;
    }

    function ensureHandleBudget(addHandles: number, addBytes: number) {
      if (handles.size + addHandles > limits.maxHandles) {
        throw codedError("INSUFFICIENT_STORAGE", "文件句柄数量已达上限", { status: 507 });
      }
      if (handleBytes + addBytes > limits.maxHandleBytes) {
        throw codedError("PAYLOAD_TOO_LARGE", "文件缓冲总量超出上限", {
          status: 413,
          details: { maxBytes: limits.maxHandleBytes },
        });
      }
    }

    function storeHandle(input: {
      id?: string;
      name: string;
      mimeType: string;
      lastModified: number;
      bytes: Uint8Array;
    }): StoredHandle {
      const id =
        typeof input.id === "string" && input.id.length > 0 && !handles.has(input.id)
          ? input.id
          : randomUuid();
      ensureHandleBudget(1, input.bytes.byteLength);
      const stored: StoredHandle = {
        id,
        name: input.name || "file",
        mimeType: input.mimeType || "application/octet-stream",
        sizeBytes: input.bytes.byteLength,
        lastModified: input.lastModified,
        bytes: input.bytes,
      };
      handles.set(id, stored);
      handleBytes += input.bytes.byteLength;
      return stored;
    }

    function getHandle(handleId: string): StoredHandle {
      const handle = handles.get(handleId);
      if (!handle) {
        throw codedError("RESOURCE_NOT_FOUND", "文件句柄不存在或已失效", { status: 404 });
      }
      return handle;
    }

    async function performHostAction(payload: HostActionPayload): Promise<HostActionResult> {
      const requestHostAction = hostRef.current.requestHostAction;
      if (!requestHostAction) {
        throw codedError("USER_GESTURE_REQUIRED", "需要宿主用户操作", { status: 403 });
      }
      const actionAbort = new AbortController();
      let timeout = 0;
      const request = {
        ...payload,
        signal: actionAbort.signal,
      } as HostActionRequest;
      try {
        const result = await new Promise<HostActionResult | null>((resolve, reject) => {
          timeout = window.setTimeout(() => {
            actionAbort.abort();
            reject(codedError("USER_GESTURE_REQUIRED", "等待用户操作超时", { status: 403 }));
          }, 28000);
          requestHostAction(request).then(
            (value) => {
              clearTimeout(timeout);
              resolve(value);
            },
            (cause: unknown) => {
              clearTimeout(timeout);
              reject(
                cause instanceof Error
                  ? cause
                  : codedError("USER_GESTURE_REQUIRED", "宿主操作失败"),
              );
            },
          );
        });
        if (!result) throw codedError("PERMISSION_DENIED_BY_USER", "用户已取消宿主操作");
        return result;
      } finally {
        clearTimeout(timeout);
      }
    }

    async function pickFiles(args: PickArgs): Promise<{ files: PickedFile[] }> {
      const result = await performHostAction({
        kind: "pick",
        ...(args.accept ? { accept: args.accept } : {}),
        multiple: args.multiple,
        maxBytes: args.maxBytes,
      });
      if (result.kind !== "pick") throw codedError("INTERNAL_ERROR", "宿主文件选择结果无效");
      const selected = (args.multiple ? result.files : result.files.slice(0, 1)).slice(0, 8);
      if (selected.length === 0) throw codedError("PERMISSION_DENIED_BY_USER", "用户未选择文件");
      const prepared: Array<{
        name: string;
        mimeType: string;
        lastModified: number;
        bytes: Uint8Array;
        maxBytes: number;
      }> = [];
      let totalBytes = 0;
      for (const file of selected) {
        if (file.size > args.maxBytes) {
          throw codedError("PAYLOAD_TOO_LARGE", "文件超出大小限制", {
            status: 413,
            details: { maxBytes: args.maxBytes },
          });
        }
        const bytes = await readBlobBytes(file);
        if (bytes.byteLength > args.maxBytes) {
          throw codedError("PAYLOAD_TOO_LARGE", "文件超出大小限制", {
            status: 413,
            details: { maxBytes: args.maxBytes },
          });
        }
        totalBytes += bytes.byteLength;
        const lastModified = Number.isFinite(file.lastModified)
          ? Math.max(0, Math.floor(file.lastModified))
          : Date.now();
        prepared.push({
          name: file.name.slice(0, 255) || "file",
          mimeType: (file.type || "application/octet-stream").slice(0, 128),
          lastModified,
          bytes,
          maxBytes: args.maxBytes,
        });
      }
      ensureHandleBudget(prepared.length, totalBytes);
      const files: PickedFile[] = prepared.map((entry) => {
        const stored = storeHandle({
          name: entry.name,
          mimeType: entry.mimeType,
          lastModified: entry.lastModified,
          bytes: entry.bytes,
        });
        return {
          handleId: stored.id,
          name: stored.name,
          mimeType: stored.mimeType,
          sizeBytes: stored.sizeBytes,
          lastModified: stored.lastModified,
          maxBytes: entry.maxBytes,
        };
      });
      return { files };
    }

    async function uploadBytes(
      bytes: Uint8Array,
      name: string,
      mimeType: string,
      requestSignal: AbortSignal,
    ): Promise<UploadedFileDto> {
      if (bytes.byteLength > limits.maxUploadBytes) {
        throw codedError("PAYLOAD_TOO_LARGE", "文件超出上传限制", {
          status: 413,
          details: { maxBytes: limits.maxUploadBytes },
        });
      }
      const body = new FormData();
      const blob = new Blob([toArrayBuffer(bytes)], { type: mimeType });
      body.append("file", blob, name);
      body.append("appSlug", slug);
      return apiFetch<UploadedFileDto>("/api/v1/files/upload", {
        method: "POST",
        headers: scopeHeaders(scope),
        signal: requestSignal,
        body,
      });
    }

    function acquireNetSlot(): () => void {
      const now = Date.now();
      while (netTimestamps.length > 0 && now - (netTimestamps[0] ?? now) >= 60000) {
        netTimestamps.shift();
      }
      if (netInflight >= limits.maxNetConcurrency) {
        throw codedError("RATE_LIMITED", "网络并发请求超出上限", {
          status: 429,
          retryAfterSeconds: 1,
        });
      }
      const oldest = netTimestamps[0];
      if (netTimestamps.length >= limits.maxNetRatePerMin && oldest !== undefined) {
        const waitSeconds = Math.max(1, Math.ceil((60000 - (now - oldest)) / 1000));
        throw codedError("RATE_LIMITED", "网络请求频率超出上限", {
          status: 429,
          retryAfterSeconds: waitSeconds,
        });
      }
      netTimestamps.push(now);
      netInflight++;
      let released = false;
      return () => {
        if (!released) {
          released = true;
          netInflight = Math.max(0, netInflight - 1);
        }
      };
    }

    function buildNetResponse(
      status: number,
      statusText: string,
      rawHeaders: Record<string, string>,
      bytes: Uint8Array,
    ): Record<string, unknown> {
      if (!Number.isInteger(status) || status < 100 || status > 599) {
        throw codedError("NET_UPSTREAM_ERROR", "网络出口响应状态无效");
      }
      if (bytes.byteLength > limits.maxNetResponseBytes) {
        throw codedError("NET_RESPONSE_TOO_LARGE", "响应体超出大小上限", {
          status: 413,
          details: { maxBytes: limits.maxNetResponseBytes },
        });
      }
      const headers: Record<string, string> = {};
      for (const [name, value] of Object.entries(rawHeaders)) {
        if (typeof value === "string" && isAllowedEgressResponseHeader(name)) {
          headers[name.toLowerCase()] = value;
        }
      }
      const contentType = headers["content-type"];
      const response: Record<string, unknown> = {
        status,
        statusText: statusText.slice(0, 128),
        headers,
        bodyType: "binary",
        body: toOwnedArrayBuffer(bytes),
        bytes: bytes.byteLength,
      };
      if (contentType) response.contentType = contentType;
      return response;
    }

    async function handleNetStatus(): Promise<Record<string, unknown>> {
      const evaluation = await evaluateRoomPermission("net.egress");
      permissionStatuses["net.egress"] = evaluation.status;
      await ensureNetHash();
      const endpoints = currentPermissions().net?.endpoints ?? [];
      const decision = mapConsentDecision(evaluation.status);
      notifyPermissions();
      return {
        available: endpoints.length > 0,
        enabled: endpoints.length > 0,
        granted: evaluation.status.granted,
        consent: decision,
        decision,
        endpoints: endpoints.map((endpoint) => endpoint.id),
        maxRequestBytes: limits.maxNetRequestBytes,
        maxResponseBytes: limits.maxNetResponseBytes,
        maxTimeoutMs: limits.maxNetTimeoutMs,
        maxConcurrency: limits.maxNetConcurrency,
        maxRatePerMin: limits.maxNetRatePerMin,
      };
    }

    async function requestNetAccess(): Promise<Record<string, unknown>> {
      const net = currentPermissions().net;
      if (!net || net.endpoints.length === 0) {
        throw codedError("NET_NOT_DECLARED", "应用未声明网络出口", {
          status: 403,
          retryable: false,
        });
      }
      requireCapability("net.egress");
      const result = await ensureL3Permission("net.egress", { throwOnDenial: false });
      return {
        decision: result.granted ? "granted" : "revoked",
        granted: result.granted,
        consent: result.granted ? "granted" : "revoked",
      };
    }

    async function handleNetRequest(
      args: NetRequestArgs,
      requestSignal: AbortSignal,
    ): Promise<Record<string, unknown>> {
      const permissions = currentPermissions();
      const net = permissions.net;
      if (!net || net.endpoints.length === 0) {
        throw codedError("NET_NOT_DECLARED", "应用未声明网络出口", {
          status: 403,
          retryable: false,
        });
      }
      requireCapability("net.egress");
      const endpoint = net.endpoints.find((candidate) => candidate.id === args.endpointId);
      if (!endpoint) throw codedError("NET_NOT_DECLARED", "端点未在清单中声明");
      const method = args.method.toUpperCase();
      let rawUrl = `${endpoint.origin}${args.path}`;
      if (args.query && Object.keys(args.query).length > 0) {
        const query = new URLSearchParams();
        for (const [key, value] of Object.entries(args.query)) query.set(key, value);
        rawUrl += `?${query.toString()}`;
      }
      const bridge = nativeHost();
      let forbidden: Set<string> | undefined;
      if (!bridge) {
        try {
          forbidden = await loadForbiddenOrigins();
        } catch {
          throw codedError("NET_UNAVAILABLE", "网络出口尚未就绪，请稍后重试");
        }
        if (requestSignal.aborted) throw codedError("INTERNAL_ERROR", "请求已取消");
      }
      let matched: NetEndpointDeclaration | undefined;
      try {
        matched = matchDeclaredEndpoint(rawUrl, method, net.endpoints, forbidden);
      } catch (error) {
        const code =
          isPlainRecord(error) && error.code === "NET_NOT_DECLARED"
            ? "NET_NOT_DECLARED"
            : "NET_BLOCKED";
        throw codedError(code, error instanceof Error ? error.message : "网络出口请求被策略拦截");
      }
      if (!matched) throw codedError("NET_BLOCKED", "网络出口请求被策略拦截");
      const headers: Record<string, string> = {};
      if (args.headers) {
        for (const [name, value] of Object.entries(args.headers)) {
          if (
            typeof value !== "string" ||
            value.length > 512 ||
            CONTROL_RE.test(value) ||
            !isAllowedEgressRequestHeader(name)
          ) {
            throw codedError("NET_BLOCKED", "请求头不在允许范围内");
          }
          headers[name.toLowerCase()] = value;
        }
      }
      if (args.contentType !== undefined) {
        if (
          typeof args.contentType !== "string" ||
          args.contentType.length > 128 ||
          CONTROL_RE.test(args.contentType)
        ) {
          throw codedError("VALIDATION_FAILED", "请求内容类型无效");
        }
        if (!headers["content-type"]) headers["content-type"] = args.contentType;
      }
      let bodyBytes: Uint8Array | null = null;
      if (args.bodyBase64 !== undefined) {
        let decoded: Uint8Array = new Uint8Array(0);
        try {
          decoded = decodeBase64(args.bodyBase64, limits.maxNetRequestBytes);
        } catch (error) {
          if (error instanceof Error && error.message === "BASE64_TOO_LARGE") {
            throw codedError("PAYLOAD_TOO_LARGE", "请求体超出上限", {
              status: 413,
              details: { maxBytes: limits.maxNetRequestBytes },
            });
          }
          throw codedError("VALIDATION_FAILED", "请求体编码无效");
        }
        if (decoded.byteLength > limits.maxNetRequestBytes) {
          throw codedError("PAYLOAD_TOO_LARGE", "请求体超出上限", {
            status: 413,
            details: { maxBytes: limits.maxNetRequestBytes },
          });
        }
        bodyBytes = decoded;
      } else if (args.body !== undefined) {
        let text: string | undefined;
        if (typeof args.body === "string") {
          text = args.body;
        } else {
          try {
            text = JSON.stringify(args.body);
          } catch {
            throw codedError("VALIDATION_FAILED", "请求体无法序列化");
          }
          if (typeof text !== "string") {
            throw codedError("VALIDATION_FAILED", "请求体无法序列化");
          }
          if (!headers["content-type"]) headers["content-type"] = "application/json";
        }
        const encoded = new TextEncoder().encode(text);
        if (encoded.byteLength > limits.maxNetRequestBytes) {
          throw codedError("PAYLOAD_TOO_LARGE", "请求体超出上限", {
            status: 413,
            details: { maxBytes: limits.maxNetRequestBytes },
          });
        }
        bodyBytes = encoded;
      }
      const timeoutMs = Math.min(
        limits.maxNetTimeoutMs,
        Math.max(100, Math.floor(args.timeoutMs ?? 10000)),
      );
      await ensureL3Permission("net.egress");
      if (requestSignal.aborted) throw codedError("INTERNAL_ERROR", "请求已取消");
      const epoch = netConsentEpoch;
      const release = acquireNetSlot();
      const startedAt = performance.now();
      const requestBytes = bodyBytes?.byteLength ?? 0;
      const parsedOrigin = new URL(rawUrl).origin;
      try {
        if (epoch !== netConsentEpoch) {
          throw codedError("PERMISSION_DENIED_BY_USER", "网络授权已撤销");
        }
        let status = 0;
        let statusText = "";
        let responseHeaders: Record<string, string> = {};
        let responseBytes: Uint8Array = new Uint8Array(0);
        if (bridge) {
          const native = bridge;
          let snapshot: { connectionGeneration: number };
          try {
            snapshot = await native.getConnectionSnapshot();
          } catch {
            throw codedError("NET_UNAVAILABLE", "原生出口通道不可用");
          }
          const result = await new Promise<{
            ok: boolean;
            status?: number;
            headers?: Record<string, string>;
            bodyBase64?: string;
            code?: string;
            message?: string;
          }>((resolve, reject) => {
            let settled = false;
            const nativeTimer = window.setTimeout(() => {
              if (settled) return;
              settled = true;
              reject(codedError("NET_TIMEOUT", "目标接口请求超时"));
            }, timeoutMs);
            native
              .miniappEgressRequest({
                expectedGeneration: snapshot.connectionGeneration,
                appSlug: slug,
                appKey,
                url: rawUrl,
                method,
                headers,
                ...(bodyBytes && bodyBytes.byteLength > 0
                  ? { bodyBase64: encodeBase64(bodyBytes) }
                  : {}),
                timeoutMs,
                endpoints: net.endpoints.map((itemEndpoint) => ({
                  id: itemEndpoint.id,
                  origin: itemEndpoint.origin,
                  paths: [...itemEndpoint.paths],
                  methods: [...itemEndpoint.methods],
                })),
              })
              .then(
                (value) => {
                  if (settled) return;
                  settled = true;
                  clearTimeout(nativeTimer);
                  resolve(
                    value as unknown as {
                      ok: boolean;
                      status?: number;
                      headers?: Record<string, string>;
                      bodyBase64?: string;
                      code?: string;
                      message?: string;
                    },
                  );
                },
                (cause: unknown) => {
                  if (settled) return;
                  settled = true;
                  clearTimeout(nativeTimer);
                  reject(
                    cause instanceof Error
                      ? cause
                      : codedError("NET_UPSTREAM_ERROR", "网络出口请求失败"),
                  );
                },
              );
          });
          if (epoch !== netConsentEpoch) {
            throw codedError("PERMISSION_DENIED_BY_USER", "网络授权已撤销");
          }
          if (!result.ok) {
            throw codedError(
              typeof result.code === "string" ? result.code : "NET_UPSTREAM_ERROR",
              typeof result.message === "string" && result.message.length > 0
                ? result.message
                : "网络出口请求失败",
            );
          }
          let decoded: Uint8Array;
          try {
            decoded = decodeBase64(result.bodyBase64 ?? "", limits.maxNetResponseBytes);
          } catch (error) {
            if (error instanceof Error && error.message === "BASE64_TOO_LARGE") {
              throw codedError("NET_RESPONSE_TOO_LARGE", "响应体超出大小上限", {
                status: 413,
                details: { maxBytes: limits.maxNetResponseBytes },
              });
            }
            throw codedError("NET_UPSTREAM_ERROR", "网络出口响应编码无效");
          }
          status = typeof result.status === "number" ? result.status : 0;
          responseHeaders = result.headers ?? {};
          responseBytes = decoded;
        } else {
          const broker = ensureBroker((await ensureNetHash()) ?? "");
          const response = await broker.request({
            url: rawUrl,
            method,
            headers,
            ...(bodyBytes ? { body: bodyBytes } : {}),
            timeoutMs,
            signal: requestSignal,
          });
          if (epoch !== netConsentEpoch) {
            throw codedError("PERMISSION_DENIED_BY_USER", "网络授权已撤销");
          }
          status = response.status;
          statusText = response.statusText;
          responseHeaders = response.headers;
          responseBytes = response.body;
        }
        if (epoch !== netConsentEpoch || requestSignal.aborted) {
          throw codedError("PERMISSION_DENIED_BY_USER", "网络授权已撤销");
        }
        const guestResponse = buildNetResponse(status, statusText, responseHeaders, responseBytes);
        recordAudit({
          id: randomUuid(),
          permission: "net.egress",
          action: matched.id,
          endpointId: matched.id,
          origin: parsedOrigin,
          method,
          path: args.path,
          statusCode: status,
          reqBytes: requestBytes,
          resBytes: responseBytes.byteLength,
          durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
          outcome: status >= 400 ? "http_error" : "ok",
          createdAt: new Date().toISOString(),
        });
        return guestResponse;
      } catch (cause) {
        const thrown =
          epoch !== netConsentEpoch
            ? codedError("PERMISSION_DENIED_BY_USER", "网络授权已撤销")
            : cause;
        const failureCode =
          isPlainRecord(thrown) && typeof thrown.code === "string" && thrown.code.length > 0
            ? thrown.code
            : "NET_UPSTREAM_ERROR";
        const outcome = /^[A-Za-z]/.test(failureCode)
          ? failureCode.replace(/[^A-Za-z0-9_.:-]/g, "_").slice(0, 32)
          : "error";
        recordAudit({
          id: randomUuid(),
          permission: "net.egress",
          action: matched.id,
          endpointId: matched.id,
          origin: parsedOrigin,
          method,
          path: args.path,
          statusCode: null,
          reqBytes: requestBytes,
          resBytes: 0,
          durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
          outcome,
          createdAt: new Date().toISOString(),
        });
        throw thrown;
      } finally {
        release();
      }
    }

    function getOrCreateSupervisor(
      wasiVersion: "0.2" | "preview1",
      modules: Map<string, { bytes: Uint8Array; sha256: string; wasmMaxPages: number }>,
      runtimeMeta?: RuntimeMeta | null,
    ): WasiSupervisorFrame {
      if (supervisor && !supervisor.isRevoked()) return supervisor;
      if (supervisor) {
        supervisor.terminate("room_closed");
        supervisor = null;
      }
      const caps = new Set(allowedCaps);
      const emptySet: ReadonlySet<string> = new Set();
      const emptyPolicy = [emptySet, emptySet, emptySet, emptySet] as const;
      const evalPolicy = (): readonly [
        ReadonlySet<string>,
        ReadonlySet<string>,
        ReadonlySet<string>,
        ReadonlySet<string>,
      ] => {
        if (permissionStatuses["compute.commands"]?.granted === false) {
          return emptyPolicy;
        }
        const allowedSets = runtimeMeta?.allowed?.();
        if (allowedSets) {
          const intersect = (source: ReadonlySet<string>) =>
            new Set([...source].filter((capability) => caps.has(capability)));
          return [
            intersect(allowedSets[0]),
            intersect(allowedSets[1]),
            intersect(allowedSets[2]),
            intersect(allowedSets[3]),
          ] as const;
        }
        const set = new Set(caps);
        return [set, set, set, set] as const;
      };
      const appUuid = item.summaryItem?.localAppUuid;
      supervisor = new WasiSupervisorFrame(
        typeof appUuid === "string" ? appUuid : "00000000-0000-4000-8000-000000000000",
        wasiVersion,
        {
          modules,
          subscribeRevocation: (check) =>
            subscribePermissionChanges((event) => {
              if (event.userId !== user.id || event.appKey !== appKey) return;
              if (
                event.kind === "reset" ||
                event.kind === "sandbox_wiped" ||
                (event.permission === "compute.commands" && event.status?.granted === false)
              ) {
                if (event.permission === "compute.commands" && event.status) {
                  permissionStatuses["compute.commands"] = event.status;
                }
                check();
              }
            }),
        },
        evalPolicy,
        undefined,
        limits,
      );
      return supervisor;
    }

    async function handleComputeStatus(): Promise<Record<string, unknown>> {
      const evaluation = await evaluateRoomPermission("compute.commands");
      permissionStatuses["compute.commands"] = evaluation.status;
      await ensureCommandsHash();
      const commands = currentPermissions().commands ?? [];
      const decision = mapConsentDecision(evaluation.status);
      notifyPermissions();
      return {
        available: commands.length > 0,
        enabled: commands.length > 0,
        granted: evaluation.status.granted,
        consent: decision,
        decision,
        wasiVersion: meta?.wasiVersion ?? item.wasiVersion ?? "none",
        commands: commands.map((command) => command.id),
        maxTimeoutMs: limits.maxCommandTimeoutMs,
        maxConcurrency: limits.maxConcurrentCommands,
        maxOutputBytes: limits.maxCommandOutputBytes,
      };
    }

    async function requestComputeAccess(): Promise<Record<string, unknown>> {
      requireCapability("compute.commands");
      const result = await ensureL3Permission("compute.commands", { throwOnDenial: false });
      return {
        decision: result.granted ? "granted" : "revoked",
        granted: result.granted,
        consent: result.granted ? "granted" : "revoked",
      };
    }

    async function handleComputeRun(
      args: ComputeRunArgs,
      requestSignal: AbortSignal,
    ): Promise<Record<string, unknown>> {
      requireCapability("compute.commands");
      const runtimeMeta = meta;
      if (!runtimeMeta) throw codedError("INTERNAL_ERROR", "应用尚未完成加载");
      const commands = runtimeMeta.permissions.commands ?? [];
      const declaration = commands.find((command) => command.id === args.commandId);
      if (!declaration) throw codedError("COMMAND_NOT_FOUND", "未找到声明的计算命令");
      let invocation: ReturnType<typeof buildCommandInvocation> | undefined;
      try {
        invocation = buildCommandInvocation(declaration, args.args);
      } catch (cause) {
        throw codedError(
          "INVALID_COMMAND_ARGS",
          cause instanceof Error ? cause.message : "命令参数无效",
        );
      }
      if (!invocation) throw codedError("INVALID_COMMAND_ARGS", "命令参数无效");
      await ensureL3Permission("compute.commands");
      if (requestSignal.aborted) throw codedError("INTERNAL_ERROR", "请求已取消");
      const epoch = commandsConsentEpoch;
      let stdinBytes = new Uint8Array(0);
      if (args.stdinBase64 !== undefined) {
        try {
          stdinBytes = new Uint8Array(decodeBase64(args.stdinBase64));
        } catch {
          throw codedError("INVALID_COMMAND_ARGS", "标准输入编码无效");
        }
      } else if (args.stdinText !== undefined) {
        stdinBytes = new TextEncoder().encode(args.stdinText);
      } else if (args.stdin !== undefined) {
        if (typeof args.stdin === "string") {
          stdinBytes = new TextEncoder().encode(args.stdin);
        } else {
          stdinBytes = new TextEncoder().encode(JSON.stringify(args.stdin) ?? "null");
        }
      }
      if (stdinBytes.byteLength > limits.maxCommandStdinBytes) {
        throw codedError("PAYLOAD_TOO_LARGE", "标准输入超出上限", {
          status: 413,
          details: { maxBytes: limits.maxCommandStdinBytes },
        });
      }
      const readFiles: WasiCommandFileInput[] = invocation.readFiles.map((file) => {
        const handle = getHandle(file.handleId);
        if (handle.bytes.byteLength > file.maxBytes) {
          throw codedError("PAYLOAD_TOO_LARGE", "输入文件超出命令限制", {
            status: 413,
            details: { maxBytes: file.maxBytes },
          });
        }
        return {
          name: file.name,
          virtualPath: file.virtualPath,
          handleId: file.handleId,
          maxBytes: file.maxBytes,
          bytes: handle.bytes,
        };
      });
      const writeFiles = invocation.writeFiles.map((file) => ({
        name: file.name,
        virtualPath: file.virtualPath,
        maxBytes: file.maxBytes,
      }));
      if (runtimeMeta.wasiVersion === "none" || runtimeMeta.wasmModules.size === 0) {
        throw codedError("CAPABILITY_UNAVAILABLE", "应用未包含可执行的 WASI 模块");
      }
      if (!runtimeMeta.wasmModules.has(declaration.module)) {
        throw codedError("COMMAND_NOT_FOUND", "命令所用模块尚未加载");
      }
      const wasi = getOrCreateSupervisor(
        runtimeMeta.wasiVersion,
        runtimeMeta.wasmModules,
        runtimeMeta,
      );
      const callId = randomUuid();
      const slotId = args.slotId ?? randomUuid();
      const timeoutMs = Math.min(
        limits.maxCommandTimeoutMs,
        declaration.limits.timeoutMs,
        args.timeoutMs ?? declaration.limits.timeoutMs,
      );
      const startedAt = performance.now();
      let result: WasiCommandRunResult | undefined;
      try {
        result = await wasi.runCommand({
          commandId: declaration.id,
          argv: invocation.argv,
          modulePath: declaration.module,
          entrypoint: declaration.entrypoint ?? "_start",
          stdinBytes,
          timeoutMs,
          slotId,
          callId,
          readFiles,
          writeFiles,
          onProgress: (event) => {
            if (!valid() || !active || epoch !== commandsConsentEpoch) return;
            postToGuest({
              type: "computeProgress",
              callId,
              slotId,
              commandId: declaration.id,
              phase: "progress",
              progress: event.progress ?? { percent: event.percent, message: event.message },
              ...(event.percent !== undefined ? { percent: event.percent } : {}),
              ...(event.message !== undefined ? { message: event.message } : {}),
              ...(event.stdoutBytes !== undefined ? { stdoutBytes: event.stdoutBytes } : {}),
              ...(event.stderrText !== undefined ? { stderrText: event.stderrText } : {}),
              ...(event.elapsedMs !== undefined ? { elapsedMs: event.elapsedMs } : {}),
              timeoutMs,
            });
          },
        });
      } catch (cause) {
        const revoked = epoch !== commandsConsentEpoch;
        recordAudit({
          id: randomUuid(),
          permission: "compute.commands",
          action: declaration.id,
          outcome: revoked ? "permission_revoked" : "error",
          detail:
            !revoked && isPlainRecord(cause) && typeof cause.code === "string"
              ? cause.code.slice(0, 64)
              : null,
          createdAt: new Date().toISOString(),
        });
        if (revoked) {
          throw codedError("PERMISSION_DENIED_BY_USER", "计算授权已撤销");
        }
        throw cause;
      }
      if (epoch !== commandsConsentEpoch || requestSignal.aborted) {
        throw codedError("PERMISSION_DENIED_BY_USER", "计算授权已撤销");
      }
      if (!result) throw codedError("INTERNAL_ERROR", "计算命令未返回结果");
      const resultObject = result as unknown as Record<string, unknown>;
      const resultOutputMap =
        resultObject.outputData instanceof Map
          ? (resultObject.outputData as Map<string, Uint8Array>)
          : null;
      const storedIds: string[] = [];
      const storedBytes: number[] = [];
      let storedOutputs: Array<{
        name: string;
        virtualPath: string;
        handleId: string;
        bytes: number;
      }> = [];
      try {
        storedOutputs = result.outputs.slice(0, 16).map((output) => {
          const nonEnumerable = output as unknown as { data?: unknown };
          const data =
            nonEnumerable.data instanceof Uint8Array
              ? nonEnumerable.data
              : (resultOutputMap?.get(output.name) ?? new Uint8Array(0));
          const stored = storeHandle({
            id: output.handleId,
            name: output.name || "output",
            mimeType: guessMimeType(output.name || "output"),
            lastModified: Date.now(),
            bytes: data,
          });
          storedIds.push(stored.id);
          storedBytes.push(stored.sizeBytes);
          return {
            name: output.name,
            virtualPath: output.virtualPath,
            handleId: stored.id,
            bytes: data.byteLength,
          };
        });
      } catch (cause) {
        for (const id of storedIds) handles.delete(id);
        for (const size of storedBytes) handleBytes = Math.max(0, handleBytes - size);
        throw cause;
      }
      const nonEnumerableResult = result as unknown as {
        stdoutText?: unknown;
        stdoutData?: unknown;
      };
      let stdoutText =
        typeof nonEnumerableResult.stdoutText === "string" ? nonEnumerableResult.stdoutText : "";
      if (!stdoutText && nonEnumerableResult.stdoutData instanceof Uint8Array) {
        stdoutText = new TextDecoder().decode(nonEnumerableResult.stdoutData);
      }
      const clippedStdout = stdoutText.slice(0, 1048576);
      const exitCode = Math.max(0, Math.min(255, Math.floor(result.exitCode)));
      recordAudit({
        id: randomUuid(),
        permission: "compute.commands",
        action: declaration.id,
        outcome: "ok",
        detail: `exit:${exitCode}`,
        createdAt: new Date().toISOString(),
      });
      return {
        exitCode,
        stdout: clippedStdout,
        stdoutText: clippedStdout,
        stdoutBytes: Math.max(0, Math.floor(result.stdoutBytes)),
        stderrText: result.stderrText.slice(0, 65536),
        outputs: storedOutputs,
        commandId: declaration.id,
        callId,
        slotId,
        timeoutMs,
        durationMs: Math.min(30000, Math.max(0, Math.round(performance.now() - startedAt))),
      };
    }

    async function handleComputeCancel(args: ComputeCancelArgs): Promise<{ cancelled: boolean }> {
      if (!supervisor) return { cancelled: false };
      const cancelled = supervisor.cancel({
        ...(args.callId !== undefined ? { callId: args.callId } : {}),
        ...(args.runId !== undefined ? { callId: args.runId } : {}),
        ...(args.slotId !== undefined ? { slotId: args.slotId } : {}),
        ...(args.jobId !== undefined ? { slotId: args.jobId } : {}),
      });
      return { cancelled };
    }

    function stopSubscription(subscription: CollectionSubscription) {
      subscription.refs = 0;
      subscription.poller?.stop();
      subscription.poller = undefined;
      if (!subscription.controller.signal.aborted) subscription.controller.abort();
      if (subscription.reader) {
        void subscription.reader.cancel().catch(() => {});
      }
    }

    function postCollectionEvent(subscription: CollectionSubscription, event: CollectionEvent) {
      postToGuest({
        type: "collectionEvent",
        subscriptionId: subscription.id,
        collection: subscription.collection,
        event,
      });
    }

    function startPolling(subscription: CollectionSubscription) {
      if (subscription.polling || subscription.controller.signal.aborted) return;
      subscription.polling = true;
      const pollOnce = async () => {
        if (subscription.controller.signal.aborted) return;
        const url = `/api/v1/storage/${encodeURIComponent(slug)}/collections/${encodeURIComponent(subscription.collection)}/changes?since=${encodeURIComponent(subscription.since)}`;
        const payload = await apiFetchPaginated<{
          recordId: string;
          version: number;
          updatedAt: string;
        }>(url, {
          headers: scopeHeaders(scope),
          signal: subscription.controller.signal,
        });
        let latest = subscription.since;
        for (const row of payload.data) {
          if (!isPlainRecord(row)) continue;
          if (
            typeof row.recordId !== "string" ||
            typeof row.version !== "number" ||
            typeof row.updatedAt !== "string"
          ) {
            continue;
          }
          const candidate: CollectionEvent = {
            type: "updated",
            recordId: row.recordId,
            version: row.version,
            updatedAt: row.updatedAt,
          };
          const parsed = CollectionEventSchema.safeParse(candidate);
          if (parsed.success) postCollectionEvent(subscription, parsed.data);
          if (row.updatedAt > latest) latest = row.updatedAt;
        }
        const serverTime = (payload.meta as { serverTime?: unknown } | undefined)?.serverTime;
        if (typeof serverTime === "string" && Number.isFinite(Date.parse(serverTime))) {
          latest = serverTime;
        }
        subscription.since = latest;
      };
      subscription.poller = createVisibilityPoller({
        intervalMs: 3000,
        immediate: true,
        signal: subscription.controller.signal,
        onTick: pollOnce,
      });
      subscription.poller.start();
    }

    async function startSse(subscription: CollectionSubscription) {
      const url = `/api/v1/storage/${encodeURIComponent(slug)}/collections/${encodeURIComponent(subscription.collection)}/events`;
      try {
        const response = await fetch(resolveApiUrl(url), {
          method: "GET",
          headers: {
            ...scopeHeaders(scope),
            Accept: "text/event-stream",
          },
          credentials: "include",
          cache: "no-store",
          signal: subscription.controller.signal,
        });
        const streamContentType = (response.headers.get("content-type") ?? "").toLowerCase();
        if (
          !response.ok ||
          !response.body ||
          (streamContentType.length > 0 && !streamContentType.includes("text/event-stream"))
        ) {
          startPolling(subscription);
          return;
        }
        const reader = response.body.getReader();
        subscription.reader = reader;
        const decoder = new TextDecoder();
        let buffer = "";
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            for (;;) {
              const boundary = buffer.search(/\r?\n\r?\n/);
              if (boundary < 0) break;
              const block = buffer.slice(0, boundary);
              const consumed = boundary + (buffer[boundary] === "\r" ? 4 : 2);
              buffer = buffer.slice(consumed);
              const dataLines: string[] = [];
              for (const line of block.split(/\r?\n/)) {
                if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
              }
              if (dataLines.length === 0) continue;
              try {
                const parsedJson: unknown = JSON.parse(dataLines.join("\n"));
                const parsedEvent = CollectionEventSchema.safeParse(parsedJson);
                if (parsedEvent.success) {
                  postCollectionEvent(subscription, parsedEvent.data);
                }
              } catch {
                /* Ignore malformed event frames. */
              }
            }
          }
        } catch {
          /* Stream error falls back to polling below. */
        } finally {
          if (subscription.reader === reader) subscription.reader = undefined;
        }
        if (!subscription.controller.signal.aborted) startPolling(subscription);
      } catch {
        if (!subscription.controller.signal.aborted) startPolling(subscription);
      }
    }

    function subscribeCollection(collection: string) {
      const existing = subscriptions.get(collection);
      if (existing) {
        existing.refs++;
        return { subscribed: true };
      }
      const subscription: CollectionSubscription = {
        id: randomUuid(),
        collection,
        controller: new AbortController(),
        refs: 1,
        polling: false,
        since: new Date().toISOString(),
      };
      subscriptions.set(collection, subscription);
      if (nativeHost()) startPolling(subscription);
      else void startSse(subscription);
      return { subscribed: true };
    }

    function unsubscribeCollection(collection: string) {
      const existing = subscriptions.get(collection);
      if (!existing) return { subscribed: false };
      existing.refs = Math.max(0, existing.refs - 1);
      if (existing.refs === 0) {
        stopSubscription(existing);
        subscriptions.delete(collection);
      }
      return { subscribed: existing.refs > 0 };
    }

    function storageBase(): string {
      return `/api/v1/storage/${encodeURIComponent(slug)}`;
    }

    function applyQueryLimits(query: URLSearchParams) {
      for (const key of [
        "maxFilterBytes",
        "maxFilterKeys",
        "maxFilterInItems",
        "maxCursorLength",
      ] as const) {
        if (limits[key] < defaultLimits[key]) query.set(key, String(limits[key]));
      }
    }
    function storageHeaders() {
      return scopeHeaders(scope);
    }

    function storageJson(
      path: string,
      method = "GET",
      body?: unknown,
      requestSignal?: AbortSignal,
    ) {
      return apiFetch(
        method === "POST" && path.includes("/collections/")
          ? `${path}?maxRecords=${limits.maxCollectionRecords}`
          : path,
        {
          method,
          headers: storageHeaders(),
          signal: requestSignal,
          body: body === undefined ? undefined : JSON.stringify(body),
        },
      );
    }

    async function dispatchStorage(
      req: GuestRequest,
      requestSignal: AbortSignal,
    ): Promise<unknown> {
      switch (req.op) {
        case "data.list":
        case "data.put": {
          const binding = item.summaryItem;
          if (
            partition ||
            !binding?.localAppUuid ||
            slug !== item.slug ||
            !binding.packageManifestDigest
          )
            throw codedError("FORBIDDEN_ROLE", "需要正式签名包");
          return storageJson(
            `${storageBase()}/managed`,
            "POST",
            {
              op: req.op,
              args: req.args,
              appId: binding.localAppUuid,
              packageDigest: binding.packageManifestDigest,
            },
            requestSignal,
          );
        }
        case "members.list":
          return storageJson("/api/v1/members", "GET", undefined, requestSignal);
        case "kv.get":
          return storageJson(
            `${storageBase()}/kv/${encodeURIComponent(req.args.key)}?scope=${encodeURIComponent(req.args.scope)}`,
            "GET",
            undefined,
            requestSignal,
          );
        case "kv.set":
          if (
            new TextEncoder().encode(JSON.stringify(req.args.body.value)).length > limits.maxKvBytes
          )
            throw codedError("PAYLOAD_TOO_LARGE", "键值超出上限");
          return storageJson(
            `${storageBase()}/kv/${encodeURIComponent(req.args.key)}`,
            "PUT",
            req.args.body,
            requestSignal,
          );
        case "kv.delete":
          return storageJson(
            `${storageBase()}/kv/${encodeURIComponent(req.args.key)}?scope=${encodeURIComponent(req.args.scope)}`,
            "DELETE",
            undefined,
            requestSignal,
          );
        case "kv.list": {
          const query = new URLSearchParams({
            scope: req.args.scope,
            limit: String(req.args.limit),
          });
          if (req.args.prefix !== undefined) query.set("prefix", req.args.prefix);
          if (req.args.cursor !== undefined) query.set("cursor", req.args.cursor);
          return apiFetchPaginated(`${storageBase()}/kv?${query.toString()}`, {
            headers: storageHeaders(),
            signal: requestSignal,
          });
        }
        case "collection.list": {
          const query = new URLSearchParams({
            limit: String(req.args.limit),
            order: req.args.order,
            orderBy: req.args.orderBy,
            sortType: req.args.sortType,
            mineOnly: String(req.args.mineOnly),
          });
          applyQueryLimits(query);
          if (req.args.filter !== undefined) {
            query.set(
              "filter",
              typeof req.args.filter === "string"
                ? req.args.filter
                : (JSON.stringify(req.args.filter) ?? "null"),
            );
          }
          if (req.args.cursor) query.set("cursor", req.args.cursor);
          const { data, meta: pageMeta } = await apiFetchPaginated(
            `${storageBase()}/collections/${encodeURIComponent(req.args.collection)}?${query.toString()}`,
            { headers: storageHeaders(), signal: requestSignal },
          );
          return { data, meta: pageMeta };
        }
        case "collection.get":
          return storageJson(
            `${storageBase()}/collections/${encodeURIComponent(req.args.collection)}/${encodeURIComponent(req.args.id)}`,
            "GET",
            undefined,
            requestSignal,
          );
        case "collection.count": {
          const query = new URLSearchParams({ mineOnly: String(req.args.mineOnly) });
          applyQueryLimits(query);
          if (req.args.filter !== undefined) {
            query.set(
              "filter",
              typeof req.args.filter === "string"
                ? req.args.filter
                : (JSON.stringify(req.args.filter) ?? "null"),
            );
          }
          return storageJson(
            `${storageBase()}/collections/${encodeURIComponent(req.args.collection)}/count?${query.toString()}`,
            "GET",
            undefined,
            requestSignal,
          );
        }
        case "collection.create":
          return storageJson(
            `${storageBase()}/collections/${encodeURIComponent(req.args.collection)}`,
            "POST",
            req.args.body,
            requestSignal,
          );
        case "collection.update":
          return storageJson(
            `${storageBase()}/collections/${encodeURIComponent(req.args.collection)}/${encodeURIComponent(req.args.id)}`,
            "PATCH",
            req.args.body,
            requestSignal,
          );
        case "collection.delete":
          return storageJson(
            `${storageBase()}/collections/${encodeURIComponent(req.args.collection)}/${encodeURIComponent(req.args.id)}`,
            "DELETE",
            undefined,
            requestSignal,
          );
        case "collection.batch":
          return storageJson(
            `${storageBase()}/collections/${encodeURIComponent(req.args.collection)}/batch`,
            "POST",
            req.args.body,
            requestSignal,
          );
        default:
          throw codedError("VALIDATION_FAILED", "不支持的存储请求");
      }
    }

    async function handleRequest(req: GuestRequest, requestSignal: AbortSignal): Promise<unknown> {
      switch (req.op) {
        case "members.list":
          requireCapability("members");
          await assertL1Permission("members");
          return dispatchStorage(req, requestSignal);
        case "kv.get":
        case "kv.set":
        case "kv.delete":
        case "kv.list":
          requireCapability("kv.storage");
          await assertL1Permission("kv.storage");
          return dispatchStorage(req, requestSignal);
        case "data.list":
        case "data.put":
        case "collection.list":
        case "collection.get":
        case "collection.count":
        case "collection.create":
        case "collection.update":
        case "collection.delete":
        case "collection.batch":
          requireCapability("collections");
          await assertL1Permission("collections");
          return dispatchStorage(req, requestSignal);
        case "collection.subscribe":
          requireCapability("collections");
          await assertL1Permission("collections");
          return subscribeCollection(req.args.collection);
        case "collection.unsubscribe":
          requireCapability("collections");
          await assertL1Permission("collections");
          return unsubscribeCollection(req.args.collection);
        case "files.upload": {
          requireCapability("files.upload");
          await assertL1Permission("files.upload");
          if (req.args.file.size > limits.maxUploadBytes) {
            throw codedError("PAYLOAD_TOO_LARGE", "文件超出上传限制", {
              status: 413,
              details: { maxBytes: limits.maxUploadBytes },
            });
          }
          const body = new FormData();
          body.append("file", req.args.file);
          body.append("appSlug", slug);
          return apiFetch<UploadedFileDto>("/api/v1/files/upload", {
            method: "POST",
            headers: storageHeaders(),
            signal: requestSignal,
            body,
          });
        }
        case "files.asset": {
          requireCapability("files.upload");
          await assertL1Permission("files.upload");
          return authenticatedBlob(`/api/v1/files/${encodeURIComponent(req.args.fileId)}`, {
            ...scope,
            signal: requestSignal,
          });
        }
        case "files.pick":
          consumeUserGesture();
          return pickFiles(req.args);
        case "files.readHandle": {
          const handle = getHandle(req.args.handleId);
          return new Blob([toArrayBuffer(handle.bytes)], { type: handle.mimeType });
        }
        case "files.saveHandle":
          consumeUserGesture();
          return saveHandle(req.args);
        case "files.uploadHandle": {
          requireCapability("files.upload");
          await assertL1Permission("files.upload");
          const handle = getHandle(req.args.handleId);
          if (handle.bytes.byteLength > limits.maxUploadBytes) {
            throw codedError("PAYLOAD_TOO_LARGE", "文件超出上传限制", {
              status: 413,
              details: { maxBytes: limits.maxUploadBytes },
            });
          }
          return uploadBytes(handle.bytes, handle.name, handle.mimeType, requestSignal);
        }
        case "social.requestShareCard": {
          if (partition || bundle || !item.summaryItem) {
            return { ok: false, code: "SHARE_FORBIDDEN_UNPUBLISHED" };
          }
          consumeUserGesture();
          const published = z.object({ localAppUuid: z.string().uuid() }).parse(item.summaryItem);
          const { confirmShare } = await import("../chat/share.js");
          if (!valid()) return { ok: false, code: "CONNECTION_CHANGED" };
          return confirmShare(published.localAppUuid, buildShareCardArgs(req.args), requestSignal);
        }
        case "social.announce": {
          requireCapability("social.announce");
          await assertL1Permission("social.announce");
          return storageJson(
            "/api/v1/social/feed/announce",
            "POST",
            { ...req.args, appSlug: slug },
            requestSignal,
          );
        }
        case "host.setTitle": {
          const rawTitle = (req.args as { title?: unknown }).title;
          if (rawTitle === null) {
            hostRef.current.onTitleChange?.(null);
            return true;
          }
          if (typeof rawTitle !== "string") {
            throw codedError("VALIDATION_FAILED", "标题无效", { status: 400 });
          }
          const title = rawTitle.trim();
          if (
            title.length === 0 ||
            title.length > 48 ||
            EMOJI_RE.test(title) ||
            CONTROL_RE.test(title)
          ) {
            throw codedError("VALIDATION_FAILED", "标题需为 48 字符以内且不含 Emoji", {
              status: 400,
            });
          }
          hostRef.current.onTitleChange?.(title);
          return true;
        }
        case "host.setCapsule": {
          const capsule = { ...req.args } as HostCapsuleState;
          hostRef.current.onCapsuleChange?.(capsule);
          return true;
        }
        case "host.confirm": {
          const requestConfirm = hostRef.current.requestConfirm;
          if (!requestConfirm) {
            throw codedError("NOT_IMPLEMENTED", "宿主确认对话框不可用");
          }
          const title =
            typeof req.args.title === "string" && req.args.title.trim().length > 0
              ? req.args.title.trim()
              : "请确认";
          const body =
            typeof req.args.body === "string"
              ? req.args.body.trim()
              : typeof req.args.message === "string"
                ? req.args.message.trim()
                : "";
          if (body.length === 0) {
            throw codedError("VALIDATION_FAILED", "确认内容不能为空", { status: 400 });
          }
          const confirmLabel = req.args.confirmLabel ?? req.args.confirmText ?? "确认";
          const cancelLabel = req.args.cancelLabel ?? req.args.cancelText ?? "取消";
          const confirmed = await requestConfirm({
            title,
            body,
            confirmLabel,
            cancelLabel,
            destructive: req.args.destructive === true,
          });
          return { confirmed };
        }
        case "host.openExternal": {
          const rawUrl = req.args.url;
          if (
            typeof rawUrl !== "string" ||
            rawUrl.length === 0 ||
            rawUrl.length > 2048 ||
            CONTROL_RE.test(rawUrl)
          ) {
            throw codedError("VALIDATION_FAILED", "外部链接无效", { status: 400 });
          }
          let parsed: URL;
          try {
            parsed = new URL(rawUrl);
          } catch {
            throw codedError("VALIDATION_FAILED", "外部链接无效", { status: 400 });
          }
          if (
            parsed.protocol !== "https:" ||
            parsed.username !== "" ||
            parsed.password !== "" ||
            !parsed.hostname
          ) {
            throw codedError("VALIDATION_FAILED", "仅支持无凭据的 HTTPS 链接", { status: 400 });
          }
          consumeUserGesture();
          const requestOpenExternal = hostRef.current.requestOpenExternal;
          if (!requestOpenExternal) {
            throw codedError("NOT_IMPLEMENTED", "宿主外部链接确认不可用");
          }
          const opened = await requestOpenExternal(rawUrl, parsed.hostname);
          if (!opened) throw codedError("PERMISSION_DENIED_BY_USER", "用户已取消打开外部链接");
          return true;
        }
        case "host.clipboardWrite": {
          requireCapability("clipboard.write");
          await assertL1Permission("clipboard.write");
          if (typeof req.args.text !== "string") {
            throw codedError("VALIDATION_FAILED", "剪贴板内容无效", { status: 400 });
          }
          if (new TextEncoder().encode(req.args.text).byteLength > 65536) {
            throw codedError("PAYLOAD_TOO_LARGE", "剪贴板内容超出上限", {
              status: 413,
              details: { maxBytes: 65536 },
            });
          }
          await performHostAction({ kind: "clipboardWrite", text: req.args.text });
          return true;
        }
        case "host.close": {
          const close = hostRef.current.onClose;
          if (close) {
            window.setTimeout(() => close(), 0);
          }
          return true;
        }
        case "net.status":
          return handleNetStatus();
        case "net.requestAccess":
          return requestNetAccess();
        case "net.request":
          return handleNetRequest(req.args, requestSignal);
        case "compute.status":
          return handleComputeStatus();
        case "compute.requestAccess":
          return requestComputeAccess();
        case "compute.run":
          return handleComputeRun(req.args, requestSignal);
        case "compute.cancel":
          requireCapability("compute.commands");
          return handleComputeCancel(req.args);
        case "permissions.query":
          return handlePermissionsQuery(req.args.permission);
        case "permissions.queryAll":
          return handlePermissionsQueryAll();
        case "permissions.request":
          return handlePermissionsRequest(req.args.permission, req.args.desiredPrecision);
        case "permissions.openSettings": {
          consumeUserGesture();
          const permission = req.args.permission;
          try {
            hostRef.current.onOpenPermissionsSettings?.(permission);
          } catch {
            /* Host settings navigation must not break the RPC reply. */
          }
          return true;
        }
        case "vault.get": {
          await ensureL3Permission("storage.vault");
          return vaultBroker.get(req.args.key, {
            ...(req.args.tier !== undefined ? { tier: req.args.tier } : {}),
          });
        }
        case "vault.set": {
          await ensureL3Permission("storage.vault");
          return vaultBroker.set(req.args.key, req.args.value, {
            tier: req.args.tier,
            ...(req.args.expectedVersion !== undefined
              ? { expectedVersion: req.args.expectedVersion }
              : {}),
            ...(req.args.ifAbsent !== undefined ? { ifAbsent: req.args.ifAbsent } : {}),
            ...(req.args.ttlMs !== undefined ? { ttlMs: req.args.ttlMs } : {}),
          });
        }
        case "vault.delete": {
          await ensureL3Permission("storage.vault");
          return vaultBroker.delete(req.args.key, {
            ...(req.args.tier !== undefined ? { tier: req.args.tier } : {}),
            ...(req.args.expectedVersion !== undefined
              ? { expectedVersion: req.args.expectedVersion }
              : {}),
          });
        }
        case "vault.list": {
          await ensureL3Permission("storage.vault");
          return vaultBroker.list({
            ...(req.args.prefix !== undefined ? { prefix: req.args.prefix } : {}),
            ...(req.args.tier !== undefined ? { tier: req.args.tier } : {}),
            limit: req.args.limit,
            ...(req.args.cursor !== undefined ? { cursor: req.args.cursor } : {}),
          });
        }
        case "vault.stats": {
          await ensureL3Permission("storage.vault");
          return vaultBroker.stats();
        }
        case "vault.lockProtected": {
          await ensureL3Permission("storage.vault");
          await vaultBroker.lockProtected();
          return true;
        }
        case "vault.clear": {
          consumeUserGesture();
          await ensureL3Permission("storage.vault", { gestureAlreadyConsumed: true });
          const result = await vaultBroker.clear({ gestureVerified: true });
          recordAudit({
            id: randomUuid(),
            permission: "storage.vault",
            action: "clear",
            outcome: "cleared",
            detail: `epoch:${result.vaultEpoch}`,
            createdAt: new Date().toISOString(),
          });
          return result;
        }
        case "media.capturePhoto": {
          consumeUserGesture();
          const requestMediaCapture = hostRef.current.requestMediaCapture;
          if (!requestMediaCapture) {
            throw codedError("NOT_IMPLEMENTED", "宿主拍摄能力不可用");
          }
          let captured: MediaCaptureResult | null = null;
          try {
            captured = await requestMediaCapture({
              kind: "photo",
              options: {
                facingMode: req.args.facingMode,
                maxDimension: req.args.maxDimension,
                quality: req.args.quality,
                mimeType: req.args.mimeType,
              },
            });
          } catch (cause) {
            if (isPlainRecord(cause) && typeof cause.code === "string") throw cause;
            throw codedError("MEDIA_HARDWARE_UNAVAILABLE", "拍摄失败", {
              status: 503,
              retryable: false,
            });
          }
          if (!captured) {
            throw codedError("PERMISSION_DENIED_BY_USER", "用户已取消拍摄", {
              status: 403,
              retryable: false,
            });
          }
          const bytes = new Uint8Array(captured.bytes);
          if (bytes.byteLength <= 0) {
            throw codedError("VALIDATION_FAILED", "拍摄结果为空", { status: 400 });
          }
          const stored = storeHandle({
            name: captured.name || "capture.webp",
            mimeType: captured.mimeType || req.args.mimeType,
            lastModified: Date.now(),
            bytes,
          });
          return {
            handleId: stored.id,
            width: Math.max(1, Math.floor(captured.width ?? req.args.maxDimension)),
            height: Math.max(
              1,
              Math.floor(captured.height ?? Math.max(1, Math.round(req.args.maxDimension * 0.75))),
            ),
            sizeBytes: stored.sizeBytes,
            mimeType: stored.mimeType,
          };
        }
        case "media.recordAudioClip": {
          consumeUserGesture();
          const requestMediaCapture = hostRef.current.requestMediaCapture;
          if (!requestMediaCapture) {
            throw codedError("NOT_IMPLEMENTED", "宿主录音能力不可用");
          }
          let captured: MediaCaptureResult | null = null;
          try {
            captured = await requestMediaCapture({
              kind: "audio",
              options: { maxDurationSec: req.args.maxDurationSec },
            });
          } catch (cause) {
            if (isPlainRecord(cause) && typeof cause.code === "string") throw cause;
            throw codedError("MEDIA_HARDWARE_UNAVAILABLE", "录音失败", {
              status: 503,
              retryable: false,
            });
          }
          if (!captured) {
            throw codedError("PERMISSION_DENIED_BY_USER", "用户已取消录音", {
              status: 403,
              retryable: false,
            });
          }
          const bytes = new Uint8Array(captured.bytes);
          if (bytes.byteLength <= 0) {
            throw codedError("VALIDATION_FAILED", "录音结果为空", { status: 400 });
          }
          const stored = storeHandle({
            name: captured.name || "clip.webm",
            mimeType: captured.mimeType || "audio/webm",
            lastModified: Date.now(),
            bytes,
          });
          return {
            handleId: stored.id,
            durationMs: Math.max(0, Math.floor(captured.durationMs ?? 0)),
            sizeBytes: stored.sizeBytes,
            mimeType: stored.mimeType,
          };
        }
        case "media.captureScreen": {
          consumeUserGesture();
          return mediaBroker.captureScreen({
            ...(req.args.maxWidth !== undefined ? { maxWidth: req.args.maxWidth } : {}),
            ...(req.args.maxFps !== undefined ? { maxFps: req.args.maxFps } : {}),
          });
        }
        case "media.openStream": {
          const permission = req.args.kind === "microphone" ? "media.microphone" : "media.camera";
          await ensureL3Permission(permission);
          return mediaBroker.openStream({
            kind: req.args.kind,
            ...(req.args.sampleRate !== undefined ? { sampleRate: req.args.sampleRate } : {}),
            ...(req.args.facingMode !== undefined ? { facingMode: req.args.facingMode } : {}),
            ...(req.args.maxWidth !== undefined ? { maxWidth: req.args.maxWidth } : {}),
            ...(req.args.maxHeight !== undefined ? { maxHeight: req.args.maxHeight } : {}),
            ...(req.args.maxFps !== undefined ? { maxFps: req.args.maxFps } : {}),
          });
        }
        case "media.closeStream": {
          return mediaBroker.closeStream(req.args.streamId);
        }
        case "audio.setState": {
          requireCapability("audio.playback");
          await assertL1Permission("audio.playback");
          foregroundAudioPlaying = req.args.playing === true;
          foregroundAudioAllowed = true;
          emitPrivacyIndicators();
          return {
            muted: foregroundAudioMuted,
            allowed: foregroundAudioAllowed,
          };
        }
        case "audio.backgroundSetSource": {
          await ensureL3Permission("audio.background");
          if (req.args.sourceType === "handle") {
            const handle = getHandle(req.args.handleId);
            return setBackgroundAudioSource({
              sourceType: "handle",
              userId: user.id,
              appKey,
              appSlug: item.slug,
              appName: item.name,
              sandbox,
              bytes: new Uint8Array(handle.bytes),
              mimeType: handle.mimeType,
              fileName: handle.name,
              title: req.args.title,
              subtitle: req.args.subtitle ?? null,
              autoplay: req.args.autoplay,
              loop: req.args.loop,
            });
          }
          return setBackgroundAudioSource({
            sourceType: "blob",
            userId: user.id,
            appKey,
            appSlug: item.slug,
            appName: item.name,
            sandbox,
            blob: req.args.blob,
            mimeType: req.args.mimeType,
            title: req.args.title,
            subtitle: req.args.subtitle ?? null,
            autoplay: req.args.autoplay,
            loop: req.args.loop,
          });
        }
        case "audio.backgroundControl": {
          await ensureL3Permission("audio.background");
          return controlBackgroundAudio({
            userId: user.id,
            appKey,
            action: req.args.action,
            ...(req.args.positionSec !== undefined ? { positionSec: req.args.positionSec } : {}),
          });
        }
        case "audio.backgroundStatus": {
          const evaluation = await evaluateRoomPermission("audio.background");
          permissionStatuses["audio.background"] = evaluation.status;
          if (evaluation.status.state === "not_declared") {
            throw codedError("CAPABILITY_NOT_DECLARED", "当前小程序未声明所需能力", {
              status: 403,
              retryable: false,
            });
          }
          if (!evaluation.status.granted) {
            return {
              active: false,
              playing: false,
              durationSec: 0,
              positionSec: 0,
              title: null,
              subtitle: null,
            };
          }
          return getBackgroundAudioStatus(user.id, appKey);
        }
        case "clipboard.read": {
          const evaluation = await evaluateRoomPermission("clipboard.read");
          permissionStatuses["clipboard.read"] = evaluation.status;
          if (evaluation.status.state === "not_declared") {
            throw codedError("CAPABILITY_NOT_DECLARED", "当前小程序未声明所需能力", {
              status: 403,
              retryable: false,
            });
          }
          if (evaluation.status.state === "disabled") {
            throw codedError("PERMISSION_DENIED_BY_USER", "该权限已在设置中禁用", {
              status: 403,
              retryable: false,
            });
          }
          if (evaluation.status.state === "denied_permanently") {
            hostRef.current.onStrikeBanner?.({
              permission: "clipboard.read",
              label: permissionLabel("clipboard.read"),
            });
            throw codedError("PERMISSION_DENIED_PERMANENTLY", "权限已被永久拒绝", {
              status: 403,
              retryable: false,
            });
          }
          if (evaluation.status.granted) {
            consumeUserGesture();
          } else {
            await ensureL3Permission("clipboard.read");
          }
          const result = await readClipboardText({
            userId: user.id,
            appKey,
            appName: item.name,
            requestHostAction: async (payload) => {
              const actionResult = await performHostAction(payload as HostActionPayload);
              if (actionResult.kind !== "clipboardRead") return null;
              return { kind: "clipboardRead", text: actionResult.text };
            },
          });
          syncAuditFromLedger();
          return result;
        }
        case "notifications.send": {
          await ensureL3Permission("notifications");
          const result = await sendNotification({
            userId: user.id,
            appKey,
            appName: item.name,
            title: req.args.title,
            body: req.args.body,
            ...(req.args.tag !== undefined ? { tag: req.args.tag } : {}),
          });
          syncAuditFromLedger();
          return result;
        }
        case "notifications.schedule": {
          await ensureL3Permission("notifications");
          const result = await scheduleNotification({
            userId: user.id,
            appKey,
            appName: item.name,
            title: req.args.title,
            body: req.args.body,
            delayMs: req.args.delayMs,
            ...(req.args.tag !== undefined ? { tag: req.args.tag } : {}),
          });
          syncAuditFromLedger();
          return result;
        }
        case "notifications.cancel": {
          await ensureL3Permission("notifications");
          return cancelNotification({
            userId: user.id,
            appKey,
            ...(req.args.id !== undefined ? { id: req.args.id } : {}),
            ...(req.args.all !== undefined ? { all: req.args.all } : {}),
          });
        }
        case "notifications.listScheduled": {
          await ensureL3Permission("notifications");
          return listScheduledNotifications(user.id, appKey);
        }
        case "location.getCurrentPosition": {
          if (typeof document !== "undefined" && document.visibilityState === "hidden") {
            throw codedError("MEDIA_SUSPENDED_BACKGROUND", "后台不可获取定位", {
              status: 403,
              retryable: false,
            });
          }
          const evaluation = await evaluateRoomPermission("location");
          let status = evaluation.status;
          permissionStatuses.location = status;
          if (status.state === "not_declared") {
            throw codedError("CAPABILITY_NOT_DECLARED", "当前小程序未声明所需能力", {
              status: 403,
              retryable: false,
            });
          }
          if (!status.granted) {
            const ensured = await ensureL3Permission("location", {
              desiredPrecision: req.args.desiredAccuracy,
            });
            status = ensured.status;
          }
          const manifestLevel = locationManifestLevel(currentPermissions());
          const position = await getCurrentPosition({
            userId: user.id,
            appKey,
            manifestLevel,
            grantedPrecision: status.precision ?? manifestLevel,
            desiredAccuracy: req.args.desiredAccuracy,
            timeoutMs: req.args.timeoutMs,
          });
          syncAuditFromLedger();
          return position;
        }
        case "display.requestWakeLock": {
          requireCapability("display.wakeLock");
          await assertL1Permission("display.wakeLock");
          const result = await requestWakeLock({ userId: user.id, appKey });
          syncAuditFromLedger();
          return result;
        }
        case "display.releaseWakeLock":
          return releaseWakeLock(user.id, appKey);
        case "haptics.trigger": {
          requireCapability("device.haptics");
          await assertL1Permission("device.haptics");
          await triggerHaptic({
            userId: user.id,
            appKey,
            kind: req.args.kind,
          });
          syncAuditFromLedger();
          return true;
        }
      }
      throw codedError("VALIDATION_FAILED", "不支持的小程序请求");
    }

    async function saveHandle(args: unknown): Promise<PickedFile> {
      const record = isPlainRecord(args) ? args : {};
      if (typeof record.handleId === "string" && record.handleId.length > 0) {
        if (!z.string().uuid().safeParse(record.handleId).success) {
          throw codedError("VALIDATION_FAILED", "文件句柄无效", { status: 400 });
        }
        const handle = getHandle(record.handleId);
        const rawName = typeof record.name === "string" ? record.name.trim() : handle.name;
        if (rawName.length === 0 || rawName.length > 255) {
          throw codedError("VALIDATION_FAILED", "文件名无效", { status: 400 });
        }
        const name = rawName;
        const result = await performHostAction({
          kind: "saveHandle",
          name,
          mimeType: handle.mimeType,
          bytes: handle.bytes,
        });
        if (result.kind !== "saveHandle" || !result.confirmed) {
          throw codedError("PERMISSION_DENIED_BY_USER", "用户已取消保存文件");
        }
        return {
          handleId: handle.id,
          name,
          mimeType: handle.mimeType,
          sizeBytes: handle.sizeBytes,
          lastModified: handle.lastModified,
        };
      }
      const blob = record.blob;
      if (typeof Blob !== "undefined" && blob instanceof Blob) {
        const name =
          (typeof record.name === "string" ? record.name.trim().slice(0, 255) : "") || "file";
        const mimeType = (
          typeof record.mimeType === "string" && record.mimeType.length > 0
            ? record.mimeType
            : blob.type || "application/octet-stream"
        ).slice(0, 128);
        if (blob.size > 25 * 1048576) {
          throw codedError("PAYLOAD_TOO_LARGE", "文件超出大小上限", {
            status: 413,
            details: { maxBytes: 25 * 1048576 },
          });
        }
        const bytes = await readBlobBytes(blob);
        const result = await performHostAction({
          kind: "saveHandle",
          name,
          mimeType,
          bytes,
        });
        if (result.kind !== "saveHandle" || !result.confirmed) {
          throw codedError("PERMISSION_DENIED_BY_USER", "用户已取消保存文件");
        }
        const stored = storeHandle({
          name,
          mimeType,
          lastModified: Date.now(),
          bytes,
        });
        return {
          handleId: stored.id,
          name: stored.name,
          mimeType: stored.mimeType,
          sizeBytes: stored.sizeBytes,
          lastModified: stored.lastModified,
        };
      }
      throw codedError("VALIDATION_FAILED", "保存文件参数无效", { status: 400 });
    }

    function requestTimeoutMs(req: GuestRequest): number {
      if (req.op === "files.upload" || req.op === "files.uploadHandle") return 60000;
      if (req.op === "compute.run") {
        const declaration = (meta?.permissions.commands ?? []).find(
          (command) => command.id === req.args.commandId,
        );
        const declaredTimeout = declaration
          ? Math.min(
              limits.maxCommandTimeoutMs,
              declaration.limits.timeoutMs,
              req.args.timeoutMs ?? declaration.limits.timeoutMs,
            )
          : Math.min(limits.maxCommandTimeoutMs, req.args.timeoutMs ?? limits.maxCommandTimeoutMs);
        return declaredTimeout + 2000;
      }
      return 30000;
    }

    function stopNow(failed = true) {
      if (finished) return;
      finished = true;
      unmounting = false;
      active = false;
      clearTimeout(timer);
      clearTimeout(unmountTimer);
      timer = 0;
      unmountTimer = 0;
      if (!aborter.signal.aborted) aborter.abort();
      if (!mountAbort.signal.aborted) mountAbort.abort();
      if (handshakeListener) window.removeEventListener("message", handshakeListener);
      if (resizeObserver) {
        resizeObserver.disconnect();
        resizeObserver = null;
      }
      window.removeEventListener("resize", sendEnv);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      cancelAsset();
      cancelTheme();
      cancelReset();
      cleanupRoomResources();
      for (const subscription of subscriptions.values()) stopSubscription(subscription);
      subscriptions.clear();
      clearHandles();
      terminateSupervisor("room_closed");
      destroyBroker();
      mountAbort.abort();
      port.onmessage = null;
      port.onmessageerror = null;
      port.close();
      channel.port2.close();
      frame.remove();
      if (controllerRef && controllerRef.current === controller) controllerRef.current = null;
      rejectInit?.(Error("INITIALIZATION_ABORTED"));
      rejectInit = undefined;
      if (failed) setError(true);
    }

    function startGracefulUnmount() {
      if (finished || unmounting) return;
      if (!active || signal.aborted) {
        stopNow(false);
        return;
      }
      unmounting = true;
      cleanupRoomResources();
      terminateSupervisor("room_closed");
      destroyBroker();
      try {
        port.postMessage({ type: "beforeUnmount", reason: "unmount", timeoutMs: 300 });
      } catch {
        stopNow(false);
        return;
      }
      unmountTimer = window.setTimeout(() => stopNow(false), 300);
    }

    function sendEnv() {
      if (!valid() || !active) return;
      postToGuest({ type: "env", env: buildEnvSnapshot() });
    }

    function onVisibilityChange() {
      if (!valid() || !active) return;
      const visible = document.visibilityState !== "hidden";
      if (!visible) {
        lastGestureAt = 0;
        gestureConsumed = true;
        if (foregroundAudioPlaying) {
          foregroundAudioPlaying = false;
          postToGuest({
            type: "audioControl",
            muted: foregroundAudioMuted,
            action: "pause",
          });
          emitPrivacyIndicators();
        }
      }
      postToGuest({
        type: "visibility",
        visible,
        state: visible ? "visible" : "hidden",
      });
    }

    const cancelAsset = onAssetInvalidated((fileId) => {
      if (valid() && active) postToGuest({ type: "invalidate", fileId });
    });
    const cancelTheme = useShellStore.subscribe(({ theme }, old) => {
      if (valid() && active && theme !== old.theme) {
        postToGuest({ type: "theme", theme: guestTheme(theme) });
      }
    });
    const cancelReset = onSessionReset(() => stopNow(false));
    document.addEventListener("visibilitychange", onVisibilityChange);
    window.addEventListener("resize", sendEnv);
    if (typeof ResizeObserver === "function") {
      resizeObserver = new ResizeObserver(sendEnv);
      resizeObserver.observe(container);
    }
    if (item.permissions?.net) void loadForbiddenOrigins().catch(() => {});

    function buildInitMessage(payload: { code: string; css: string }) {
      const appUuid = item.summaryItem?.localAppUuid;
      const app: Record<string, unknown> = {
        slug: item.slug,
        name: item.name,
        version: item.version,
        displayMode: item.displayMode ?? "standard",
        accentPreset: item.accentPreset ?? "slate",
        category: item.category ?? "应用",
        permissions: currentPermissions(),
      };
      if (typeof appUuid === "string" && z.string().uuid().safeParse(appUuid).success) {
        app.localAppUuid = appUuid;
      }
      return {
        type: "init" as const,
        protocol: 3 as const,
        sdkVersion: "3.1.0",
        app,
        user: normalizeUser(user),
        env: buildEnvSnapshot(),
        launch: normalizeLaunchState(hostRef.current.launchState),
        capabilities: [...allowedCaps],
        limits,
        code: payload.code,
        css: payload.css,
        theme: guestTheme(useShellStore.getState().theme),
      };
    }

    async function handleHostMessage(message: unknown): Promise<void> {
      if (!isPlainRecord(message)) return stopNow(true);
      if (message.type !== "request") {
        try {
          checkMessage(message, 16384);
        } catch {
          return stopNow(true);
        }
      }
      if (unmounting && message.type === "unmountAck") {
        stopNow(false);
        return;
      }
      if (!valid()) return;
      if (message.type === "userGesture") {
        if (active && !unmounting && document.visibilityState === "visible") {
          lastGestureAt = performance.now();
          gestureConsumed = false;
        }
        return;
      }
      if (!active) {
        if (!consumed || performance.now() > deadline || !readySchema.safeParse(message).success) {
          return stopNow(true);
        }
        active = true;
        clearTimeout(timer);
        timer = 0;
        retry.used = false;
        const initMessage = buildInitMessage({
          code: pendingPayload?.code ?? "",
          css: pendingPayload?.css ?? "",
        });
        checkMessage(initMessage, 5 * 1048576);
        port.postMessage(initMessage);
        timer = window.setTimeout(() => stopNow(true), 5000);
        return;
      }
      if (message.type === "mounted") {
        if (!mounted) {
          mounted = true;
          clearTimeout(timer);
          timer = 0;
          resolveInit?.();
          resolveInit = undefined;
          rejectInit = undefined;
        }
        return;
      }
      if (message.type === "runtimeError") {
        const text =
          typeof message.message === "string" && message.message.length > 0
            ? message.message.slice(0, 512)
            : "小程序运行出错";
        hostRef.current.onRuntimeError?.(text);
        return;
      }
      if (message.type === "fatal") return;
      if (message.type !== "request") return stopNow(true);
      const rawId = message.id;
      const requestId =
        typeof rawId === "number" && Number.isSafeInteger(rawId) && rawId > 0 ? rawId : null;
      if (requestId === null || requestId <= last) return stopNow(true);
      const opName = typeof message.op === "string" ? message.op : "";
      const opMaxBytes =
        opName === "vault.set"
          ? 5 * 1048576
          : opName === "audio.backgroundSetSource"
            ? 16 * 1048576 + 327680
            : opName === "compute.run"
              ? 6 * 1048576
              : opName === "net.request"
                ? 2 * 1048576
                : opName === "files.upload" || opName === "files.saveHandle"
                  ? 25 * 1048576 + 327680
                  : 327680;
      let req: GuestRequest;
      try {
        checkMessage(message, Math.min(opMaxBytes, limits.maxRequestBytes, limits.maxMessageBytes));
        req = GuestRequestSchema.parse(message);
      } catch (parseErr) {
        const errorRecord = isPlainRecord(parseErr) ? parseErr : null;
        const errorCodeValue = errorRecord ? errorRecord.code : undefined;
        const rawCode = typeof errorCodeValue === "string" ? errorCodeValue : null;
        if (rawCode === "PAYLOAD_TOO_LARGE" || rawCode === "PROTOCOL_ERROR") {
          last = requestId;
          const errorMessage =
            parseErr instanceof Error && parseErr.message.length > 0 ? parseErr.message : rawCode;
          const payload = toGuestErrorPayload(
            codedError(rawCode, errorMessage, {
              status: rawCode === "PAYLOAD_TOO_LARGE" ? 413 : 400,
              retryable: false,
            }),
          );
          postToGuest({
            type: "error",
            id: requestId,
            error: payload,
            ...(payload.conflict !== undefined ? { conflict: payload.conflict } : {}),
          });
          return;
        }
        const topIssues: Array<Record<string, unknown>> =
          parseErr instanceof z.ZodError && Array.isArray(parseErr.issues)
            ? (parseErr.issues as unknown[]).filter(isPlainRecord)
            : errorRecord && Array.isArray(errorRecord.issues)
              ? (errorRecord.issues as unknown[]).filter(isPlainRecord)
              : [];
        const allIssues = [...topIssues];
        for (let index = 0; index < allIssues.length; index += 1) {
          const issue = allIssues[index];
          if (!issue || !Array.isArray(issue.unionErrors)) continue;
          for (const nested of issue.unionErrors) {
            if (isPlainRecord(nested) && Array.isArray(nested.issues)) {
              for (const child of nested.issues) {
                if (isPlainRecord(child)) allIssues.push(child);
              }
            }
          }
        }
        const zodFailure = parseErr instanceof z.ZodError || allIssues.length > 0;
        const argsRecord = isPlainRecord(message.args) ? message.args : null;
        const binaryInput =
          argsRecord && (opName === "files.upload" || opName === "files.saveHandle")
            ? opName === "files.upload"
              ? argsRecord.file
              : argsRecord.blob
            : null;
        const oversizedBinary =
          typeof Blob !== "undefined" &&
          binaryInput instanceof Blob &&
          binaryInput.size > 25 * 1048576;
        const tooLarge =
          oversizedBinary ||
          allIssues.some((issue, index) => {
            const issueMessage = typeof issue.message === "string" ? issue.message : "";
            if (issueMessage.includes("超出")) return true;
            return index < topIssues.length && issue.code === "too_big";
          });
        const knownOp = Object.prototype.hasOwnProperty.call(guestResults, opName);
        const envelopeInvalid = allIssues.some((issue) => {
          const path = Array.isArray(issue.path) ? issue.path : [];
          return path[0] !== "args";
        });
        const code: GuestErrorCode = tooLarge
          ? "PAYLOAD_TOO_LARGE"
          : zodFailure && knownOp && !envelopeInvalid
            ? "VALIDATION_FAILED"
            : "PROTOCOL_ERROR";
        const errorMessage = tooLarge
          ? "请求载荷超出大小上限"
          : code === "VALIDATION_FAILED"
            ? "请求参数无效"
            : "请求结构非法";
        last = requestId;
        const payload = toGuestErrorPayload(
          codedError(code, errorMessage, {
            status: code === "PAYLOAD_TOO_LARGE" ? 413 : 400,
            retryable: false,
          }),
        );
        postToGuest({
          type: "error",
          id: requestId,
          error: payload,
          ...(payload.conflict !== undefined ? { conflict: payload.conflict } : {}),
        });
        return;
      }
      if (req.id <= last) return stopNow(true);
      last = req.id;
      if (inflight.size >= 32) {
        const payload = toGuestErrorPayload(
          codedError("RATE_LIMITED", "请求过多", { status: 429, retryAfterSeconds: 1 }),
        );
        postToGuest({
          type: "error",
          id: req.id,
          error: payload,
          ...(payload.conflict !== undefined ? { conflict: payload.conflict } : {}),
        });
        return;
      }
      inflight.add(req.id);
      pendingHostApproval = false;
      const requestAbort = new AbortController();
      const abortOnMount = () => requestAbort.abort();
      mountAbort.signal.addEventListener("abort", abortOnMount, { once: true });
      let timedOut = false;
      const requestTimer = window.setTimeout(() => {
        timedOut = true;
        requestAbort.abort();
      }, requestTimeoutMs(req));
      void (async () => {
        try {
          const value = await new Promise<unknown>((resolve, reject) => {
            let settled = false;
            function cleanup() {
              requestAbort.signal.removeEventListener("abort", onAbort);
            }
            function onAbort() {
              if (settled) return;
              settled = true;
              cleanup();
              reject(
                timedOut
                  ? codedError("TIMEOUT", "请求超时", { status: 504, retryable: true })
                  : codedError("ABORTED", "请求已取消", { retryable: false }),
              );
            }
            if (requestAbort.signal.aborted) {
              onAbort();
              return;
            }
            requestAbort.signal.addEventListener("abort", onAbort, { once: true });
            handleRequest(req, requestAbort.signal).then(
              (resolved) => {
                if (settled) return;
                settled = true;
                cleanup();
                resolve(resolved);
              },
              (cause: unknown) => {
                if (settled) return;
                settled = true;
                cleanup();
                reject(cause);
              },
            );
          });
          if (!valid()) return;
          const result = guestResults[req.op].parse(value);
          checkMessage(result, Math.min(56 * 1048576, limits.maxResponseBytes));
          const bodyCandidate =
            req.op === "net.request" && isPlainRecord(result)
              ? (result as Record<string, unknown>).body
              : undefined;
          const transfer = isArrayBufferLike(bodyCandidate) ? [bodyCandidate] : undefined;
          postToGuest({ type: "result", id: req.id, data: result }, transfer);
        } catch (cause) {
          if (!valid()) return;
          const mapped = timedOut
            ? codedError("TIMEOUT", "请求超时", { status: 504, retryable: true })
            : requestAbort.signal.aborted
              ? codedError("ABORTED", "请求已取消", { retryable: false })
              : cause;
          const payload = toGuestErrorPayload(mapped);
          try {
            syncAuditFromLedger();
          } catch {
            /* Audit refresh must not block the error reply. */
          }
          postToGuest({
            type: "error",
            id: req.id,
            error: payload,
            ...(payload.conflict !== undefined ? { conflict: payload.conflict } : {}),
          });
        } finally {
          clearTimeout(requestTimer);
          mountAbort.signal.removeEventListener("abort", abortOnMount);
          inflight.delete(req.id);
        }
      })();
    }

    function initialize(payload: { code: string; css: string }, nextMeta: RuntimeMeta) {
      pendingPayload = payload;
      return new Promise<void>((resolve, reject) => {
        if ([...nextMeta.wasmModules.values()].some((m) => m.wasmMaxPages > limits.maxWasmPages))
          throw Error("MEMORY_LIMIT");
        meta = nextMeta;
        allowedCaps = new Set(deriveCapabilities(nextMeta.permissions).required);
        ensureBothHashes();
        notifyPermissions();
        void rememberKnownApp(user.id, {
          appKey,
          slug: item.slug,
          name: item.name,
          sandbox,
          permissions: nextMeta.permissions,
          updatedAt: new Date().toISOString(),
        }).catch(() => {});
        void refreshAudit();
        void refreshPermissions();
        if (nextMeta.permissions.net) void loadForbiddenOrigins().catch(() => {});
        rejectInit = reject;
        resolveInit = resolve;
        const onAbort = () => reject(Error("INITIALIZATION_ABORTED"));
        signal.addEventListener("abort", onAbort, { once: true });
        if (signal.aborted || session !== currentSession()) {
          return reject(Error("INITIALIZATION_ABORTED"));
        }
        const handshake = (event: MessageEvent) => {
          if (event.source !== frame.contentWindow) return;
          const parsed = boot.safeParse(event.data);
          if (
            consumed ||
            !valid() ||
            performance.now() > deadline ||
            event.origin !== "null" ||
            !parsed.success ||
            parsed.data.bootNonce !== nonce ||
            event.ports.length > 0
          ) {
            return stopNow(true);
          }
          consumed = true;
          window.removeEventListener("message", handshake);
          handshakeListener = undefined;
          frame.contentWindow?.postMessage(nonce, "*", [channel.port2]);
        };
        handshakeListener = handshake;
        port.onmessage = (event: MessageEvent) => {
          if (event.ports?.length) return stopNow(true);
          void handleHostMessage(event.data).catch(() => stopNow(true));
        };
        port.onmessageerror = () => stopNow(true);
        frame.setAttribute("sandbox", "allow-scripts");
        frame.title = item.name;
        frame.className = "block h-full w-full border-0";
        frame.onload = () => {
          if (++loads > 1) stopNow(true);
        };
        frame.srcdoc = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'none'; media-src blob: data:; form-action 'none'; frame-src 'none'; child-src 'none'; worker-src 'none'; object-src 'none'; base-uri 'none'; script-src 'unsafe-inline' blob:; style-src 'unsafe-inline'; img-src blob: data:"></head><body><div id="canvas"></div><script data-boot="${nonce}">${runtimeSource.replace(/<\/script/gi, "<\\/script")}<\/script></body></html>`;
        window.addEventListener("message", handshake);
        deadline = performance.now() + 5000;
        timer = window.setTimeout(() => stopNow(true), 5000);
        container.append(frame);
      });
    }

    async function start() {
      const { default: runtime } = await import("../guest-runtime.txt?raw");
      runtimeSource = runtime;
      if (signal.aborted) return;
      let signed: Awaited<ReturnType<typeof loadSignedBundle>> | undefined;
      if (partition && bundle) {
        const verified = await verifyBundle(item, bundle);
        await applyPolicy();
        pendingPayload = { code: verified.code, css: verified.css };
        const localMeta = await prepareLocalMeta(item, verified);
        return initialize({ code: verified.code, css: verified.css }, localMeta);
      }
      const load = (candidate: PluginFrameProps["item"]) =>
        loadSignedBundle(candidate, signal, async (prepared) => {
          signed = prepared;
          await applyPolicy(prepared.requirements);
          const preparedMeta: RuntimeMeta = {
            permissions: prepared.permissions,
            wasiVersion: prepared.wasiVersion,
            wasmModules: prepared.wasmModules,
            allowed: prepared.allowed,
            ...(prepared.sourceCommitSha !== undefined
              ? { sourceCommitSha: prepared.sourceCommitSha }
              : {}),
            signed: true,
          };
          await initialize(prepared.payload, preparedMeta);
        });
      try {
        await load(item);
      } catch (cause) {
        if (partition || signal.aborted || retry.used || signed) throw cause;
        retry.used = true;
        const registry = await loadRegistry(signal);
        if (signal.aborted) return;
        const next = registry.plugins.find((plugin) => plugin.slug === item.slug);
        client.setQueryData(["registry", session], registry);
        if (next?.bundleSha256 === item.bundleSha256) await load(next);
      }
    }

    void start().catch(() => stopNow(true));

    return () => {
      if (finished) return;
      if (!active) {
        stopNow(false);
      } else {
        startGracefulUnmount();
      }
    };
  }, [client, item, partition, bundle, user, retry, launchKey]);

  return error ? (
    <div role="alert" className="space-y-3 p-6 text-sm">
      {limitError || "房间加载失败或完整性校验未通过。"}
      <Button onClick={reload}>重新加载</Button>
    </div>
  ) : (
    <div className="flex h-full min-h-0 w-full flex-col">
      {degraded && (
        <output className="bg-secondary px-3 py-1 text-sm text-secondary-foreground">
          已按可用资源启动 · {degraded}
        </output>
      )}
      <div className="min-h-0 w-full flex-1" ref={mount} />
    </div>
  );
}
