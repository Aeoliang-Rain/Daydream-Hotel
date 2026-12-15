import type {
  ActivityEventDto,
  AuthorBadge,
  CollectionAccessPolicy,
  CollectionEvent,
  CollectionOrder,
  CollectionOrderBy,
  CollectionRecordDto,
  CollectionSortType,
  ConsentDecision,
  CurrentUserDto,
  GuestApp,
  GuestCapabilities,
  GuestControlMessage,
  GuestEnv,
  GuestLaunch,
  GuestLimits,
  GuestTheme,
  MemberSummary,
  PickedFile,
  ShareCardRpcInput,
  ShareCardRpcResult,
  UploadedFileDto,
} from "@daydream/contracts";
import { isAllowedEgressRequestHeader, isAllowedEgressResponseHeader } from "@daydream/contracts";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { type ReactElement, type ReactNode, useEffect, useRef } from "react";
import { decodeBase64, encodeBase64, toArrayBuffer, toUint8Array } from "./bytes.js";
import { DaydreamError } from "./errors.js";
import {
  type DeclaredEndpoint,
  type GuestAppInfo,
  type GuestEnvSnapshot,
  type GuestRuntimeInit,
  type GuestSafeArea,
  dispatchGuestControl,
  installGuestRuntime,
} from "./runtime.js";

export interface MockKvStoredValue {
  value: unknown;
  version: number;
  updatedAt: string;
}

export interface MockKvEntry extends MockKvStoredValue {
  scope: "user" | "shared" | "app";
  key: string;
}

export interface MockKvController {
  readonly store: Map<string, Map<string, MockKvStoredValue>>;
  getStored(scope: "user" | "shared" | "app", key: string): MockKvStoredValue | null;
  setStored(
    scope: "user" | "shared" | "app",
    key: string,
    value: unknown,
    version?: number,
  ): MockKvStoredValue;
  removeStored(scope: "user" | "shared" | "app", key: string): boolean;
  entries(scope?: "user" | "shared" | "app"): MockKvEntry[];
  clear(): void;
}

export interface MockCollectionRecord {
  id: string;
  appSlug: string;
  collection: string;
  data: Record<string, unknown>;
  accessPolicy: CollectionAccessPolicy;
  createdBy: string;
  updatedBy: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  idempotencyKey?: string;
  idempotencyHash?: string;
}

export interface MockCollectionSeed {
  data: Record<string, unknown>;
  id?: string;
  access?: CollectionAccessPolicy;
  accessPolicy?: CollectionAccessPolicy;
  createdBy?: string;
  updatedBy?: string;
  version?: number;
  createdAt?: string;
  updatedAt?: string;
  idempotencyKey?: string;
}

export interface MockCollectionsController {
  readonly store: Map<string, MockCollectionRecord[]>;
  readonly subscribed: Map<string, number>;
  records(collection: string): CollectionRecordDto[];
  seed(
    collection: string,
    data: Record<string, unknown>,
    options?: Omit<MockCollectionSeed, "data">,
  ): CollectionRecordDto;
  seedMany(
    collection: string,
    items: readonly (MockCollectionSeed | Record<string, unknown>)[],
  ): CollectionRecordDto[];
  clear(collection?: string): void;
}

export interface MockPickInput {
  name?: string;
  mimeType?: string;
  sizeBytes?: number;
  bytes?: Uint8Array | ArrayBuffer | string;
  text?: string;
  blob?: Blob;
  lastModified?: number;
}

export interface MockFileHandle {
  handleId: string;
  name: string;
  mimeType: string;
  sizeBytes: number;
  lastModified: number;
  blob: Blob;
}

export type MockPickSource =
  | readonly (MockPickInput | Blob)[]
  | ((
      options: Record<string, unknown>,
    ) => readonly (MockPickInput | Blob)[] | Promise<readonly (MockPickInput | Blob)[]>);

export interface MockFilesController {
  readonly handles: Map<string, MockFileHandle>;
  readonly assets: Map<string, Blob>;
  readonly uploads: UploadedFileDto[];
  readonly saved: PickedFile[];
  readonly pickCalls: Array<Record<string, unknown>>;
  readonly maxHandles: number;
  readonly maxTotalBytes: number;
  readonly maxUploadBytes: number;
  pickResult: MockPickSource | undefined;
  setPickResult(value: MockPickSource | undefined): void;
  addHandle(input: MockPickInput | Blob): PickedFile;
  addAsset(fileId: string, content: Blob | Uint8Array | ArrayBuffer | string): void;
  clearHandles(): void;
  clear(): void;
}

export interface MockNetRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: Uint8Array | null;
  bodyText: string | null;
  query?: Record<string, string>;
  timeoutMs?: number;
  endpointId?: string;
  path?: string;
  text(): Promise<string>;
  json<T = unknown>(): Promise<T>;
}

export interface MockNetResponse {
  status?: number;
  statusText?: string;
  headers?: Record<string, string>;
  body?: unknown;
  json?: unknown;
  text?: string;
  base64?: string;
  bodyBase64?: string;
  bytes?: number;
}

export type MockNetHandlerResult =
  | MockNetResponse
  | Response
  | Blob
  | string
  | Uint8Array
  | ArrayBuffer
  | Record<string, unknown>
  | undefined;

export type MockNetHandler = (
  request: MockNetRequest,
  init?: MockNetRequest,
) => MockNetHandlerResult | Promise<MockNetHandlerResult> | undefined;

export interface MockNetConfig {
  consent?: ConsentDecision | "required" | "unset" | "denied" | null;
  handler?: MockNetHandler;
  fetch?: MockNetHandler;
  respond?: MockNetHandler;
  onRequest?: MockNetHandler;
  request?: MockNetHandler;
  approve?:
    | boolean
    | ConsentDecision
    | (() => boolean | ConsentDecision | Promise<boolean | ConsentDecision>);
  decision?: ConsentDecision;
  endpoints?: readonly DeclaredEndpoint[];
  available?: boolean;
}

export interface MockNetController {
  consent: ConsentDecision | null;
  handler: MockNetHandler | undefined;
  readonly available: boolean;
  readonly endpoints: readonly DeclaredEndpoint[];
  readonly requests: MockNetRequest[];
  setConsent(decision: ConsentDecision | null): void;
  grant(): void;
  revoke(): void;
  grantConsent(): void;
  revokeConsent(): void;
  reset(): void;
  setHandler(handler: MockNetHandler | undefined): void;
}

export interface MockComputeStdIn {
  text: string | null;
  bytes: Uint8Array | null;
}

export interface MockComputeHandlerContext {
  commandId: string;
  args: Record<string, unknown>;
  stdin: MockComputeStdIn;
  callId: string;
  slotId: string;
  signal: AbortSignal;
  report(progress: unknown): void;
  progress(progress: unknown): void;
  emitProgress(progress: unknown): void;
  onProgress(progress: unknown): void;
}

export interface MockComputeStaticResult {
  exitCode?: number;
  stdout?: unknown;
  stdoutText?: string;
  stderrText?: string;
  outputs?: unknown[];
  ok?: boolean;
  degraded?: boolean;
  code?: string;
  [key: string]: unknown;
}

export type MockComputeHandlerResult = MockComputeStaticResult | string | number | undefined;

export type MockComputeHandler = (
  commandId: string & Record<string, unknown> & MockComputeHandlerContext,
  args: Record<string, unknown> & MockComputeHandlerContext,
  context: MockComputeHandlerContext & Record<string, unknown>,
) => MockComputeHandlerResult | Promise<MockComputeHandlerResult> | undefined;

export interface MockComputeCommandConfig extends MockComputeStaticResult {
  handler?: MockComputeHandler;
}

export interface MockComputeRunRecord {
  callId: string;
  slotId: string;
  commandId: string;
  args: Record<string, unknown>;
  status: "running" | "completed" | "failed" | "cancelled";
  startedAt: string;
  finishedAt?: string;
}

export interface MockComputeConfig {
  consent?: ConsentDecision | "required" | "unset" | "denied" | null;
  approve?:
    | boolean
    | ConsentDecision
    | (() => boolean | ConsentDecision | Promise<boolean | ConsentDecision>);
  decision?: ConsentDecision;
  available?: boolean;
  wasiVersion?: "none" | "0.2" | "preview1";
  commands?: Record<string, MockComputeHandler | MockComputeCommandConfig> | readonly string[];
  handlers?: Record<string, MockComputeHandler | MockComputeCommandConfig>;
  handler?: MockComputeHandler;
  commandHandler?: MockComputeHandler;
  execute?: MockComputeHandler;
  maxTimeoutMs?: number;
  maxConcurrency?: number;
  maxOutputBytes?: number;
}

export interface MockComputeController {
  consent: ConsentDecision | null;
  handler: MockComputeHandler | undefined;
  readonly available: boolean;
  readonly runs: MockComputeRunRecord[];
  readonly cancelRequests: Array<Record<string, unknown>>;
  setConsent(decision: ConsentDecision | null): void;
  grant(): void;
  revoke(): void;
  grantConsent(): void;
  revokeConsent(): void;
  reset(): void;
  setHandler(handler: MockComputeHandler | undefined): void;
  emitProgress(progress: Record<string, unknown>): Promise<void>;
}

export interface MockHostCallRecord {
  op: string;
  args: unknown;
}

export interface MockHostRecorder {
  title: string | null;
  titles: Array<string | null>;
  capsule: Record<string, unknown> | null;
  capsules: Array<Record<string, unknown>>;
  confirmations: Array<Record<string, unknown>>;
  confirmResult: boolean;
  setConfirmResult(
    value: boolean | ((args: Record<string, unknown>) => boolean | Promise<boolean>),
  ): void;
  openedExternal: string[];
  external: string[];
  externalLinks: string[];
  clipboardText: string | null;
  clipboard: string[];
  clipboardWrites: string[];
  closed: boolean;
  closeCount: number;
  calls: MockHostCallRecord[];
  history: MockHostCallRecord[];
  reset(): void;
}

export interface MockFilesConfig {
  pick?: MockPickSource;
  pickResult?: MockPickSource;
  assets?: Record<string, Blob | Uint8Array | ArrayBuffer | string>;
  handles?: readonly (MockPickInput | Blob)[];
  maxUploadBytes?: number;
}

export interface MockKvSeed {
  user?: Record<string, unknown>;
  shared?: Record<string, unknown>;
  app?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface MockHostConfig {
  app?: Partial<GuestApp>;
  user?: Partial<CurrentUserDto>;
  members?: readonly Partial<MemberSummary>[];
  env?: Partial<GuestEnv> & { safeArea?: Partial<GuestSafeArea> };
  launch?: GuestLaunch;
  capabilities?: GuestCapabilities;
  limits?: Partial<GuestLimits>;
  theme?: GuestTheme;
  endpoints?: readonly DeclaredEndpoint[];
  kv?: MockKvSeed | Record<string, unknown>;
  collections?: Record<string, readonly (MockCollectionSeed | Record<string, unknown>)[]>;
  files?: MockFilesConfig;
  net?: MockNetConfig;
  compute?: MockComputeConfig;
  host?: {
    confirm?: boolean | ((args: Record<string, unknown>) => boolean | Promise<boolean>);
    confirmResult?: boolean;
  };
  confirm?: boolean | ((args: Record<string, unknown>) => boolean | Promise<boolean>);
  confirmResult?: boolean | ((args: Record<string, unknown>) => boolean | Promise<boolean>);
  social?: {
    shareCard?: (input: ShareCardRpcInput) => ShareCardRpcResult | Promise<ShareCardRpcResult>;
    announce?: (args: Record<string, unknown>) => ActivityEventDto | Promise<ActivityEventDto>;
  };
  now?: () => number | Date | string;
  id?: () => string;
}

export interface MockHost {
  app: GuestAppInfo;
  user: CurrentUserDto;
  members: MemberSummary[];
  readonly env: GuestEnvSnapshot;
  readonly theme: GuestTheme;
  readonly kv: MockKvController;
  readonly collections: MockCollectionsController;
  readonly files: MockFilesController;
  readonly net: MockNetController;
  readonly compute: MockComputeController;
  readonly host: MockHostRecorder;
  readonly social: {
    requests: ShareCardRpcInput[];
    announcements: ActivityEventDto[];
    events: ActivityEventDto[];
  };
  readonly controls: GuestControlMessage[];
  readonly requests: MockHostCallRecord[];
  readonly collectionEvents: Array<{ collection: string; event: CollectionEvent }>;
  readonly endpoints: readonly DeclaredEndpoint[];
  readonly limits: GuestLimits;
  readonly capabilities: readonly string[];
  rpc(op: string, args?: unknown): Promise<unknown>;
  emitControl(message: GuestControlMessage | Record<string, unknown>): Promise<void>;
  dispatchControl(message: GuestControlMessage | Record<string, unknown>): Promise<void>;
  setVisibility(visible: boolean): Promise<void>;
  setVisible(visible: boolean): Promise<void>;
  emitVisibility(visible: boolean): Promise<void>;
  setTheme(theme: GuestTheme): Promise<void>;
  emitTheme(theme: GuestTheme): Promise<void>;
  setEnv(env: Partial<GuestEnv>): Promise<void>;
  emitEnv(env: Partial<GuestEnv>): Promise<void>;
  triggerBeforeUnmount(reason?: string): Promise<void>;
  beforeUnmount(reason?: string): Promise<void>;
  emitCollectionEvent(collection: string, event: CollectionEvent): Promise<void>;
  emitComputeProgress(progress: Record<string, unknown>): Promise<void>;
  emitInvalidate(fileId?: string): Promise<void>;
  attachControlSink(sink: (message: GuestControlMessage) => void | Promise<void>): () => void;
  runtimeInit(): GuestRuntimeInit;
  connect(): () => void;
  reset(): void;
}

const DEFAULT_APP: GuestAppInfo = {
  slug: "mock-app",
  name: "Mock App",
  version: "1.0.0",
  displayMode: "standard",
  accentPreset: "indigo",
  category: "test",
};

const DEFAULT_THEME: GuestTheme = {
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

const DEFAULT_LIMITS: GuestLimits = {
  maxUploadBytes: 15 * 1048576,
  maxRequestBytes: 4 * 1048576,
  maxMessageBytes: 4 * 1048576,
  maxResponseBytes: 8 * 1048576,
  maxNetRequestBytes: 1048576,
  maxNetResponseBytes: 8388608,
  maxNetTimeoutMs: 15000,
  maxNetConcurrency: 4,
  maxNetRatePerMin: 60,
  maxCommandTimeoutMs: 30000,
  maxConcurrentCommands: 4,
  maxKvBytes: 262144,
  maxCollectionRecords: 1000000,
};

const DEFAULT_CAPABILITIES: readonly string[] = [
  "members",
  "kv.storage",
  "collections",
  "files.upload",
  "files.pick",
  "social.share",
  "social.announce",
  "clipboard.write",
  "external.links",
  "net.egress",
  "compute.commands",
  "wasi.compute",
];

const DEFAULT_SAFE_AREA: GuestSafeArea = {
  top: "env(safe-area-inset-top, 0px)",
  right: "env(safe-area-inset-right, 0px)",
  bottom: "env(safe-area-inset-bottom, 0px)",
  left: "env(safe-area-inset-left, 0px)",
};

const KV_KEY = /^[a-zA-Z0-9_:.-]{1,128}$/;
const COLLECTION_NAME = /^[a-zA-Z0-9_-]{1,64}$/;
const FILTER_SEGMENT = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const DATA_ORDER_BY = /^data\.[A-Za-z_][A-Za-z0-9_]{0,63}(?:\.[A-Za-z_][A-Za-z0-9_]{0,63}){0,2}$/;
const COMMAND_ID = /^[a-z][a-z0-9_-]{0,63}$/;
const IDEMPOTENCY_KEY = /^[A-Za-z0-9_.:-]{1,128}$/;
const EGRESS_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];
const MAX_FILTER_BYTES = 8 * 1024;
const MAX_FILTER_KEYS = 16;
const MAX_FILTER_IN_ITEMS = 50;
const MAX_HANDLES = 32;
const MAX_HANDLE_BYTES = 64 * 1024 * 1024;

function validationError(message: string): DaydreamError {
  return new DaydreamError("VALIDATION_FAILED", message, { status: 400 });
}

function notFoundError(message = "Resource not found"): DaydreamError {
  return new DaydreamError("RESOURCE_NOT_FOUND", message, { status: 404 });
}

function forbiddenError(message = "Permission denied"): DaydreamError {
  return new DaydreamError("FORBIDDEN_ROLE", message, { status: 403 });
}

function conflictVersion(currentVersion: number, expectedVersion: number): DaydreamError {
  return new DaydreamError("CONFLICT_VERSION", "Version conflict", {
    status: 409,
    details: { currentVersion, expectedVersion },
  });
}

function cloneData<T>(value: T): T {
  if (value === undefined || value === null) return value;
  if (typeof structuredClone === "function") {
    try {
      return structuredClone(value);
    } catch {
      // Fall back to JSON cloning for values structuredClone cannot copy.
    }
  }
  try {
    return JSON.parse(JSON.stringify(value) ?? "null") as T;
  } catch {
    return value;
  }
}

function stableStringify(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "null";
    return Object.is(value, -0) ? "0" : (JSON.stringify(value) ?? "null");
  }
  if (typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`)
    .join(",")}}`;
}

function assertJsonSize(value: unknown, maxBytes = 262144): void {
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(value);
  } catch {
    throw validationError("Value is not JSON serializable");
  }
  if (serialized === undefined) throw validationError("Value is not JSON serializable");
  if (new TextEncoder().encode(serialized).length > maxBytes) {
    throw new DaydreamError("PAYLOAD_TOO_LARGE", "Payload exceeds the size limit", {
      status: 413,
    });
  }
}

function requirePlainObject(value: unknown, message: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw validationError(message);
  }
  return value as Record<string, unknown>;
}

function requireKvKey(value: unknown): string {
  if (typeof value !== "string" || !KV_KEY.test(value) || value === "." || value === "..") {
    throw validationError("Invalid kv key");
  }
  return value;
}

function requireScope(value: unknown): "user" | "shared" | "app" {
  if (value === undefined) return "user";
  if (value === "user" || value === "shared" || value === "app") return value;
  throw validationError("Invalid kv scope");
}

function requireCollectionName(value: unknown): string {
  if (typeof value !== "string" || !COLLECTION_NAME.test(value)) {
    throw validationError("Invalid collection name");
  }
  return value;
}

function requireAccessPolicy(
  value: unknown,
  fallback: CollectionAccessPolicy = "members_read",
): CollectionAccessPolicy {
  if (value === undefined) return fallback;
  if (value === "private" || value === "members_read" || value === "members_write") {
    return value;
  }
  throw validationError("Invalid collection access policy");
}

function normalizeAppConfig(app: Partial<GuestApp> | undefined): GuestAppInfo {
  const merged = { ...DEFAULT_APP, ...(app ?? {}) };
  return {
    ...merged,
    slug:
      typeof merged.slug === "string" && merged.slug.length > 0 ? merged.slug : DEFAULT_APP.slug,
  };
}

function normalizeMockUser(
  input: Partial<CurrentUserDto> | undefined,
  id: string,
  nowIso: string,
): CurrentUserDto {
  const base: CurrentUserDto = {
    id,
    username: "mockuser",
    displayName: "Mock User",
    avatarUrl: null,
    role: "member",
    avatarFileId: null,
    createdAt: nowIso,
    passkeys: [],
  };
  const merged = { ...base, ...(input ?? {}) };
  return {
    ...merged,
    id: typeof merged.id === "string" && merged.id.length > 0 ? merged.id : base.id,
    username:
      typeof merged.username === "string" && merged.username.length > 0
        ? merged.username
        : base.username,
    displayName:
      typeof merged.displayName === "string" && merged.displayName.length > 0
        ? merged.displayName
        : base.displayName,
    avatarUrl: typeof merged.avatarUrl === "string" ? merged.avatarUrl : null,
    role: merged.role === "admin" ? "admin" : "member",
    avatarFileId: typeof merged.avatarFileId === "string" ? merged.avatarFileId : null,
    createdAt:
      typeof merged.createdAt === "string" && merged.createdAt.length > 0
        ? merged.createdAt
        : base.createdAt,
    passkeys: Array.isArray(merged.passkeys) ? merged.passkeys : [],
  };
}

function normalizeMembersConfig(
  input: readonly Partial<MemberSummary>[] | undefined,
  user: CurrentUserDto,
  idFactory: () => string,
): MemberSummary[] {
  if (!Array.isArray(input)) {
    return [
      {
        id: user.id,
        username: user.username,
        displayName: user.displayName,
        avatarUrl: user.avatarUrl,
        role: user.role,
      },
    ];
  }
  return input.map((item) => {
    const source = item ?? {};
    return {
      ...source,
      id: typeof source.id === "string" && source.id.length > 0 ? source.id : idFactory(),
      username:
        typeof source.username === "string" && source.username.length > 0
          ? source.username
          : "member",
      displayName:
        typeof source.displayName === "string" && source.displayName.length > 0
          ? source.displayName
          : "Member",
      avatarUrl: typeof source.avatarUrl === "string" ? source.avatarUrl : null,
      role: source.role === "admin" ? "admin" : "member",
    };
  });
}

function normalizeCapabilitiesConfig(input: GuestCapabilities | undefined): readonly string[] {
  if (!input) return [...DEFAULT_CAPABILITIES];
  const values: string[] = [];
  const add = (value: unknown): void => {
    if (typeof value === "string" && value.length > 0 && !values.includes(value)) {
      values.push(value);
    }
  };
  if (Array.isArray(input)) {
    for (const value of input) add(value);
  } else {
    for (const value of input.required ?? []) add(value);
    for (const value of input.optional ?? []) add(value);
  }
  return Object.freeze(values);
}

function normalizeEndpointsConfig(
  input: readonly DeclaredEndpoint[] | undefined,
): readonly DeclaredEndpoint[] {
  if (!Array.isArray(input)) return [];
  return Object.freeze(
    input.map((endpoint) => ({
      id: endpoint.id,
      origin: endpoint.origin,
      paths: [...endpoint.paths],
      methods: [...endpoint.methods],
    })),
  );
}

function makeBlobFromContent(content: unknown): Blob {
  if (typeof Blob !== "undefined" && content instanceof Blob) return content;
  const bytes = toUint8Array(content);
  if (bytes) return new Blob([toArrayBuffer(bytes)]);
  if (typeof content === "string") return new Blob([content]);
  return new Blob([]);
}

function blobFromPickInput(input: MockPickInput | Blob): {
  blob: Blob;
  name: string;
  mimeType: string;
  lastModified: number;
} {
  if (typeof Blob !== "undefined" && input instanceof Blob) {
    const file = input as Blob & { name?: string; lastModified?: number };
    return {
      blob: input,
      name: typeof file.name === "string" && file.name.length > 0 ? file.name : "file",
      mimeType: input.type.length > 0 ? input.type : "application/octet-stream",
      lastModified: typeof file.lastModified === "number" ? file.lastModified : Date.now(),
    };
  }
  const source = input as MockPickInput;
  const name = typeof source.name === "string" && source.name.length > 0 ? source.name : "file";
  const mimeType =
    typeof source.mimeType === "string" && source.mimeType.length > 0
      ? source.mimeType
      : typeof source.blob === "object" && source.blob.type.length > 0
        ? source.blob.type
        : "application/octet-stream";
  if (source.blob instanceof Blob) {
    return {
      blob: source.blob,
      name,
      mimeType,
      lastModified: typeof source.lastModified === "number" ? source.lastModified : Date.now(),
    };
  }
  if (source.bytes !== undefined) {
    if (typeof source.bytes === "string") {
      return {
        blob: new Blob([source.bytes], { type: mimeType }),
        name,
        mimeType,
        lastModified: typeof source.lastModified === "number" ? source.lastModified : Date.now(),
      };
    }
    const bytes = toUint8Array(source.bytes);
    return {
      blob: new Blob([toArrayBuffer(bytes ?? new Uint8Array())], { type: mimeType }),
      name,
      mimeType,
      lastModified: typeof source.lastModified === "number" ? source.lastModified : Date.now(),
    };
  }
  if (typeof source.text === "string") {
    return {
      blob: new Blob([source.text], { type: mimeType }),
      name,
      mimeType,
      lastModified: typeof source.lastModified === "number" ? source.lastModified : Date.now(),
    };
  }
  if (typeof source.sizeBytes === "number") {
    if (source.sizeBytes > MAX_HANDLE_BYTES) {
      throw new DaydreamError("PAYLOAD_TOO_LARGE", "File handle exceeds storage limit", {
        status: 413,
      });
    }
    return {
      blob: new Blob([new Uint8Array(Math.max(0, Math.floor(source.sizeBytes)))], {
        type: mimeType,
      }),
      name,
      mimeType,
      lastModified: typeof source.lastModified === "number" ? source.lastModified : Date.now(),
    };
  }
  return {
    blob: new Blob([], { type: mimeType }),
    name,
    mimeType,
    lastModified: typeof source.lastModified === "number" ? source.lastModified : Date.now(),
  };
}

function encodeBase64Url(text: string): string {
  return encodeBase64(new TextEncoder().encode(text))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function decodeBase64Url(text: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(text)) throw validationError("Invalid cursor");
  const padded =
    text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  try {
    return new TextDecoder().decode(decodeBase64(padded));
  } catch {
    throw validationError("Invalid cursor");
  }
}

function jsonEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null) return false;
  if (typeof a !== typeof b) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) {
      return false;
    }
    return a.every((item, index) => jsonEqual(item, b[index]));
  }
  if (typeof a === "object" && typeof b === "object") {
    const left = a as Record<string, unknown>;
    const right = b as Record<string, unknown>;
    const keys = Object.keys(left);
    if (keys.length !== Object.keys(right).length) return false;
    return keys.every(
      (key) => Object.prototype.hasOwnProperty.call(right, key) && jsonEqual(left[key], right[key]),
    );
  }
  return false;
}

function extractPath(
  data: Record<string, unknown>,
  segments: readonly string[],
): { found: boolean; value: unknown } {
  let current: unknown = data;
  for (const segment of segments) {
    if (!current || typeof current !== "object" || Array.isArray(current)) {
      return { found: false, value: undefined };
    }
    if (!Object.prototype.hasOwnProperty.call(current, segment)) {
      return { found: false, value: undefined };
    }
    current = (current as Record<string, unknown>)[segment];
  }
  return { found: true, value: current };
}

function parseFilterValue(raw: unknown): Record<string, unknown> | null {
  if (raw === undefined) return null;
  let value: unknown = raw;
  if (typeof raw === "string") {
    if (new TextEncoder().encode(raw).length > MAX_FILTER_BYTES) {
      throw validationError("Filter exceeds the size limit");
    }
    try {
      value = JSON.parse(raw);
    } catch {
      throw validationError("Filter must be valid JSON");
    }
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw validationError("Filter must be an object");
  }
  const record = value as Record<string, unknown>;
  const entries = Object.entries(record);
  if (entries.length > MAX_FILTER_KEYS) {
    throw validationError("Filter has too many keys");
  }
  for (const [path] of entries) {
    const segments = path.split(".");
    if (
      segments.length === 0 ||
      segments.length > 3 ||
      segments.some((segment) => !FILTER_SEGMENT.test(segment))
    ) {
      throw validationError("Invalid filter path");
    }
  }
  return record;
}

function matchesFilter(data: Record<string, unknown>, filter: Record<string, unknown>): boolean {
  for (const [path, condition] of Object.entries(filter)) {
    const segments = path.split(".");
    const extracted = extractPath(data, segments);
    if (condition === null || typeof condition !== "object" || Array.isArray(condition)) {
      if (!extracted.found || !jsonEqual(extracted.value, condition)) return false;
      continue;
    }
    const keys = Object.keys(condition);
    if (!keys.some((key) => key.startsWith("$"))) {
      if (!extracted.found || !jsonEqual(extracted.value, condition)) return false;
      continue;
    }
    if (keys.some((key) => !key.startsWith("$"))) {
      throw validationError("Invalid filter operator object");
    }
    const operatorObject = condition as Record<string, unknown>;
    for (const [operator, operand] of Object.entries(operatorObject)) {
      switch (operator) {
        case "$eq":
          if (!extracted.found || !jsonEqual(extracted.value, operand)) return false;
          break;
        case "$ne":
          if (!extracted.found || jsonEqual(extracted.value, operand)) return false;
          break;
        case "$in": {
          if (!Array.isArray(operand)) {
            throw validationError("$in operand must be an array");
          }
          if (operand.length > MAX_FILTER_IN_ITEMS) {
            throw validationError("$in operand is too large");
          }
          if (!extracted.found || !operand.some((item) => jsonEqual(extracted.value, item))) {
            return false;
          }
          break;
        }
        case "$gt":
        case "$gte":
        case "$lt":
        case "$lte": {
          if (typeof operand !== "number" && typeof operand !== "string") {
            throw validationError("Comparison operand must be a number or string");
          }
          if (!extracted.found) return false;
          if (typeof operand === "number") {
            if (typeof extracted.value !== "number" || !Number.isFinite(extracted.value)) {
              return false;
            }
            if (operator === "$gt" && !(extracted.value > operand)) return false;
            if (operator === "$gte" && !(extracted.value >= operand)) return false;
            if (operator === "$lt" && !(extracted.value < operand)) return false;
            if (operator === "$lte" && !(extracted.value <= operand)) return false;
          } else {
            if (typeof extracted.value !== "string") return false;
            if (operator === "$gt" && !(extracted.value > operand)) return false;
            if (operator === "$gte" && !(extracted.value >= operand)) return false;
            if (operator === "$lt" && !(extracted.value < operand)) return false;
            if (operator === "$lte" && !(extracted.value <= operand)) return false;
          }
          break;
        }
        case "$exists": {
          if (typeof operand !== "boolean") {
            throw validationError("$exists operand must be a boolean");
          }
          const exists =
            extracted.found && extracted.value !== null && extracted.value !== undefined;
          if (exists !== operand) return false;
          break;
        }
        default:
          throw validationError("Unsupported filter operator");
      }
    }
  }
  return true;
}

function normalizeOrderBy(value: unknown): CollectionOrderBy {
  if (value === undefined) return "createdAt";
  if (value === "createdAt" || value === "updatedAt") return value;
  if (typeof value === "string" && DATA_ORDER_BY.test(value)) {
    return value as CollectionOrderBy;
  }
  throw validationError("Invalid orderBy field");
}

function normalizeOrder(value: unknown): CollectionOrder {
  if (value === undefined) return "desc";
  if (value === "asc" || value === "desc") return value;
  throw validationError("Invalid order direction");
}

function normalizeSortType(value: unknown): CollectionSortType {
  if (value === undefined) return "string";
  if (value === "string" || value === "number") return value;
  throw validationError("Invalid sort type");
}

function sortValue(
  record: MockCollectionRecord,
  orderBy: CollectionOrderBy,
  sortType: CollectionSortType,
): string | number | null {
  if (orderBy === "createdAt") return record.createdAt;
  if (orderBy === "updatedAt") return record.updatedAt;
  const segments = orderBy.slice("data.".length).split(".");
  const extracted = extractPath(record.data, segments);
  if (!extracted.found) return null;
  if (sortType === "number") {
    return typeof extracted.value === "number" && Number.isFinite(extracted.value)
      ? extracted.value
      : null;
  }
  return typeof extracted.value === "string" ? extracted.value : null;
}

function compareSortValues(
  left: string | number | null,
  right: string | number | null,
  order: CollectionOrder,
): number {
  if (left === null && right === null) return 0;
  if (left === null) return 1;
  if (right === null) return -1;
  let comparison = 0;
  if (typeof left === "number" && typeof right === "number") {
    comparison = left < right ? -1 : left > right ? 1 : 0;
  } else {
    const a = String(left);
    const b = String(right);
    comparison = a < b ? -1 : a > b ? 1 : 0;
  }
  return order === "desc" ? -comparison : comparison;
}

function compareRecords(
  left: MockCollectionRecord,
  right: MockCollectionRecord,
  orderBy: CollectionOrderBy,
  sortType: CollectionSortType,
  order: CollectionOrder,
): number {
  const comparison = compareSortValues(
    sortValue(left, orderBy, sortType),
    sortValue(right, orderBy, sortType),
    order,
  );
  if (comparison !== 0) return comparison;
  if (left.id === right.id) return 0;
  const idComparison = left.id < right.id ? -1 : 1;
  return order === "desc" ? -idComparison : idComparison;
}

interface CollectionCursor {
  v: 2;
  orderBy: string;
  sortType: string;
  order: string;
  val: unknown;
  isNull: boolean;
  id: string;
}

function encodeCollectionCursor(cursor: CollectionCursor): string {
  return encodeBase64Url(JSON.stringify(cursor) ?? "null");
}

function decodeCollectionCursor(
  raw: unknown,
  expected: {
    orderBy: CollectionOrderBy;
    sortType: CollectionSortType;
    order: CollectionOrder;
  },
): CollectionCursor {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 2048) {
    throw validationError("Invalid collection cursor");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decodeBase64Url(raw));
  } catch {
    throw validationError("Invalid collection cursor");
  }
  const record = requirePlainObject(parsed, "Invalid collection cursor");
  if (
    record.v !== 2 ||
    record.orderBy !== expected.orderBy ||
    record.sortType !== expected.sortType ||
    record.order !== expected.order ||
    typeof record.id !== "string" ||
    typeof record.isNull !== "boolean"
  ) {
    throw validationError("Collection cursor does not match the query");
  }
  if (!record.isNull) {
    if (typeof record.val !== "string" && typeof record.val !== "number") {
      throw validationError("Invalid collection cursor value");
    }
  }
  return {
    v: 2,
    orderBy: expected.orderBy,
    sortType: expected.sortType,
    order: expected.order,
    val: record.val,
    isNull: record.isNull,
    id: record.id,
  };
}

function compareRecordToCursor(
  record: MockCollectionRecord,
  cursor: CollectionCursor,
  expected: {
    orderBy: CollectionOrderBy;
    sortType: CollectionSortType;
    order: CollectionOrder;
  },
): number {
  const cursorValue = cursor.isNull ? null : (cursor.val as string | number | null);
  const comparison = compareSortValues(
    sortValue(record, expected.orderBy, expected.sortType),
    cursorValue,
    expected.order,
  );
  if (comparison !== 0) return comparison;
  if (record.id === cursor.id) return 0;
  const idComparison = record.id < cursor.id ? -1 : 1;
  return expected.order === "desc" ? -idComparison : idComparison;
}

function normalizeOutputs(raw: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(raw)) return [];
  return raw.slice(0, 16).map((item) => {
    const source =
      item && typeof item === "object" && !Array.isArray(item)
        ? (item as Record<string, unknown>)
        : {};
    const output: Record<string, unknown> = {};
    if (typeof source.name === "string") output.name = source.name;
    if (typeof source.virtualPath === "string") output.virtualPath = source.virtualPath;
    if (typeof source.handleId === "string") output.handleId = source.handleId;
    if (typeof source.bytes === "number") output.bytes = source.bytes;
    if (typeof source.sizeBytes === "number") output.sizeBytes = source.sizeBytes;
    if (typeof source.size === "number") output.size = source.size;
    if (typeof source.mimeType === "string") output.mimeType = source.mimeType;
    return output;
  });
}

function normalizeNetProtocolResponse(result: MockNetHandlerResult): Record<string, unknown> {
  if (typeof Response !== "undefined" && result instanceof Response) {
    const headers: Record<string, string> = {};
    result.headers.forEach((value, key) => {
      if (isAllowedEgressResponseHeader(key)) headers[key.toLowerCase()] = value;
    });
    return {
      status: result.status,
      statusText: result.statusText,
      headers,
      base64: "",
      bytes: 0,
    };
  }
  if (result === undefined) {
    return { status: 200, headers: {}, base64: "", bytes: 0 };
  }
  if (typeof Blob !== "undefined" && result instanceof Blob) {
    return {
      status: 200,
      headers: result.type.length > 0 ? { "content-type": result.type } : {},
      ...(result.type.length > 0 ? { contentType: result.type } : {}),
      bodyType: "binary",
      base64: "",
      bytes: 0,
    };
  }
  if (typeof result === "string") {
    return {
      status: 200,
      headers: { "content-type": "text/plain; charset=utf-8" },
      contentType: "text/plain; charset=utf-8",
      bodyType: "text",
      text: result,
      bytes: new TextEncoder().encode(result).length,
    };
  }
  const bytes = toUint8Array(result);
  if (bytes) {
    return {
      status: 200,
      headers: { "content-type": "application/octet-stream" },
      contentType: "application/octet-stream",
      bodyType: "binary",
      base64: encodeBase64(bytes),
      bytes: bytes.length,
    };
  }
  if (result && typeof result === "object" && !Array.isArray(result)) {
    const source = result as Record<string, unknown>;
    const responseKeys = [
      "status",
      "statusText",
      "headers",
      "body",
      "json",
      "text",
      "base64",
      "bodyBase64",
      "contentType",
      "bytes",
    ];
    if (!responseKeys.some((key) => key in source)) {
      return normalizeNetProtocolResponse({ status: 200, json: source });
    }
    const status =
      typeof source.status === "number" && Number.isInteger(source.status) ? source.status : 200;
    const rawHeaders =
      source.headers && typeof source.headers === "object" && !Array.isArray(source.headers)
        ? (source.headers as Record<string, unknown>)
        : {};
    const headers: Record<string, string> = {};
    for (const [name, value] of Object.entries(rawHeaders)) {
      if (typeof value === "string" && isAllowedEgressResponseHeader(name)) {
        headers[name.toLowerCase()] = value;
      }
    }
    const declaredContentType =
      typeof source.contentType === "string" && source.contentType.length > 0
        ? source.contentType
        : undefined;
    if (declaredContentType !== undefined && headers["content-type"] === undefined) {
      headers["content-type"] = declaredContentType;
    }
    const response: Record<string, unknown> = {
      status,
      headers,
    };
    if (typeof source.statusText === "string") response.statusText = source.statusText;
    const contentType = headers["content-type"];
    if (contentType !== undefined) response.contentType = contentType;
    if (typeof source.base64 === "string") {
      const decoded = decodeBase64(source.base64);
      response.bodyType = "binary";
      response.base64 = source.base64;
      response.bytes = decoded.length;
      return response;
    }
    if (typeof source.bodyBase64 === "string") {
      const decoded = decodeBase64(source.bodyBase64);
      response.bodyType = "binary";
      response.base64 = source.bodyBase64;
      response.bytes = decoded.length;
      return response;
    }
    if (typeof source.text === "string") {
      response.bodyType = "text";
      response.text = source.text;
      response.bytes = new TextEncoder().encode(source.text).length;
      return response;
    }
    if (source.json !== undefined) {
      const serialized = JSON.stringify(source.json) ?? "null";
      response.bodyType = "json";
      response.json = source.json;
      response.bytes = new TextEncoder().encode(serialized).length;
      return response;
    }
    if (source.body !== undefined) {
      if (typeof source.body === "string") {
        response.bodyType = "text";
        response.text = source.body;
        response.bytes = new TextEncoder().encode(source.body).length;
        return response;
      }
      if (typeof Blob !== "undefined" && source.body instanceof Blob) {
        const blobBody = source.body as Blob;
        response.bodyType = "binary";
        response.base64 = "";
        response.bytes = blobBody.size;
        return response;
      }
      const bodyBytes = toUint8Array(source.body);
      if (bodyBytes) {
        response.bodyType = "binary";
        response.base64 = encodeBase64(bodyBytes);
        response.bytes = bodyBytes.length;
        return response;
      }
      const serialized = JSON.stringify(source.body) ?? "null";
      response.bodyType = "json";
      response.json = source.body;
      response.bytes = new TextEncoder().encode(serialized).length;
      return response;
    }
    return { ...response, base64: "", bytes: 0 };
  }
  return { status: 200, headers: {}, base64: "", bytes: 0 };
}

async function normalizeNetProtocolResponseAsync(
  result: MockNetHandlerResult,
): Promise<Record<string, unknown>> {
  if (typeof Response !== "undefined" && result instanceof Response) {
    const bytes = new Uint8Array(await result.arrayBuffer());
    const headers: Record<string, string> = {};
    result.headers.forEach((value, key) => {
      if (isAllowedEgressResponseHeader(key)) headers[key.toLowerCase()] = value;
    });
    const response: Record<string, unknown> = {
      status: result.status,
      headers,
      base64: encodeBase64(bytes),
      bytes: bytes.length,
    };
    if (result.statusText) response.statusText = result.statusText;
    const contentType = headers["content-type"];
    if (contentType) response.contentType = contentType;
    return response;
  }
  if (typeof Blob !== "undefined" && result instanceof Blob) {
    const bytes = new Uint8Array(await result.arrayBuffer());
    const response: Record<string, unknown> = {
      status: 200,
      headers: {},
      base64: encodeBase64(bytes),
      bytes: bytes.length,
    };
    if (result.type.length > 0) {
      response.headers = { "content-type": result.type };
      response.contentType = result.type;
    }
    return response;
  }
  if (result && typeof result === "object" && !Array.isArray(result)) {
    const source = result as Record<string, unknown>;
    const bodyBlob =
      typeof Blob !== "undefined" && source.body instanceof Blob ? (source.body as Blob) : null;
    if (bodyBlob) {
      const bytes = new Uint8Array(await bodyBlob.arrayBuffer());
      const copy: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(source)) {
        if (key !== "body") copy[key] = value;
      }
      copy.base64 = encodeBase64(bytes);
      if (typeof copy.contentType !== "string" && bodyBlob.type.length > 0) {
        copy.contentType = bodyBlob.type;
      }
      return normalizeNetProtocolResponse(copy);
    }
  }
  return normalizeNetProtocolResponse(result);
}

function normalizeComputeHandlerResult(
  result: MockComputeHandlerResult,
  commandId: string,
  callId: string,
  slotId: string,
): Record<string, unknown> {
  if (result === undefined) {
    return {
      exitCode: 0,
      stdoutText: "",
      stderrText: "",
      stdoutBytes: 0,
      outputs: [],
      commandId,
      callId,
      slotId,
      execGeneration: 1,
    };
  }
  if (typeof result === "string") {
    return {
      exitCode: 0,
      stdoutText: result,
      stderrText: "",
      stdoutBytes: new TextEncoder().encode(result).length,
      outputs: [],
      commandId,
      callId,
      slotId,
      execGeneration: 1,
    };
  }
  if (typeof result === "number") {
    return {
      exitCode: Math.min(255, Math.max(0, Math.trunc(result))),
      stdoutText: "",
      stderrText: "",
      stdoutBytes: 0,
      outputs: [],
      commandId,
      callId,
      slotId,
      execGeneration: 1,
    };
  }
  const exitCode =
    typeof result.exitCode === "number" && Number.isFinite(result.exitCode)
      ? Math.min(255, Math.max(0, Math.trunc(result.exitCode)))
      : 0;
  let stdoutText = "";
  if (typeof result.stdoutText === "string") {
    stdoutText = result.stdoutText;
  } else if (typeof result.stdout === "string") {
    stdoutText = result.stdout;
  } else if (result.stdout !== undefined) {
    stdoutText = JSON.stringify(result.stdout) ?? "";
  }
  const stderrText = typeof result.stderrText === "string" ? result.stderrText : "";
  const response: Record<string, unknown> = {
    exitCode,
    stdoutText,
    stderrText,
    stdoutBytes: new TextEncoder().encode(stdoutText).length,
    outputs: normalizeOutputs(result.outputs),
    commandId,
    callId,
    slotId,
    execGeneration: 1,
  };
  if (typeof result.ok === "boolean") response.ok = result.ok;
  if (typeof result.degraded === "boolean") response.degraded = result.degraded;
  if (typeof result.code === "string") response.code = result.code;
  return response;
}

function requireId(value: unknown, message: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 128) {
    throw validationError(message);
  }
  return value;
}

interface PendingRun {
  callId: string;
  slotId: string;
  commandId: string;
  controller: AbortController;
  rejectCancelled: (error: DaydreamError) => void;
}

async function callComputeHandler(
  handler: MockComputeHandler,
  commandId: string,
  args: Record<string, unknown>,
  context: MockComputeHandlerContext,
): Promise<MockComputeHandlerResult> {
  const arity = handler.length;
  let result: MockComputeHandlerResult | undefined;
  if (arity >= 3) {
    const threeArg = handler as unknown as (
      commandId: string,
      args: Record<string, unknown>,
      context: MockComputeHandlerContext,
    ) => MockComputeHandlerResult | Promise<MockComputeHandlerResult> | undefined;
    result = await threeArg(commandId, args, context);
  } else if (arity === 2) {
    const twoArg = handler as unknown as (
      args: Record<string, unknown>,
      context: MockComputeHandlerContext,
    ) => MockComputeHandlerResult | Promise<MockComputeHandlerResult> | undefined;
    result = await twoArg(args, context);
  } else if (arity === 1) {
    const oneArg = handler as unknown as (
      input: Record<string, unknown>,
    ) => MockComputeHandlerResult | Promise<MockComputeHandlerResult> | undefined;
    result = await oneArg({ ...args, ...context });
  } else {
    const zeroArg = handler as unknown as () =>
      | MockComputeHandlerResult
      | Promise<MockComputeHandlerResult>
      | undefined;
    result = await zeroArg();
  }
  return result as unknown as MockComputeHandlerResult;
}

async function callNetHandler(
  handler: MockNetHandler,
  request: MockNetRequest,
): Promise<MockNetHandlerResult> {
  let result: MockNetHandlerResult | undefined;
  if (handler.length >= 2) {
    const twoArg = handler as unknown as (
      request: MockNetRequest,
      init: MockNetRequest,
    ) => MockNetHandlerResult | Promise<MockNetHandlerResult> | undefined;
    result = await twoArg(request, request);
  } else {
    const oneArg = handler as unknown as (
      request: MockNetRequest,
    ) => MockNetHandlerResult | Promise<MockNetHandlerResult> | undefined;
    result = await oneArg(request);
  }
  return result as unknown as MockNetHandlerResult;
}

function createMockHostImpl(config: MockHostConfig = {}): MockHost {
  const nowValue = (): string => {
    if (config.now) {
      const value = config.now();
      if (typeof value === "string") return value;
      if (value instanceof Date) return value.toISOString();
      return new Date(value).toISOString();
    }
    return new Date().toISOString();
  };
  const idFactory = (): string => {
    if (config.id) return config.id();
    const cryptoObj = globalThis.crypto;
    if (cryptoObj && typeof cryptoObj.randomUUID === "function") {
      return cryptoObj.randomUUID();
    }
    const bytes = new Uint8Array(16);
    if (cryptoObj && typeof cryptoObj.getRandomValues === "function") {
      cryptoObj.getRandomValues(bytes);
    } else {
      for (let index = 0; index < bytes.length; index += 1) {
        bytes[index] = Math.floor(Math.random() * 256);
      }
    }
    bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
    bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
    const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  };

  const mock = {} as MockHost;
  const initialNow = nowValue();
  const app = normalizeAppConfig(config.app);
  const user = normalizeMockUser(config.user, idFactory(), initialNow);
  const members = normalizeMembersConfig(config.members, user, idFactory);
  const limits: GuestLimits = { ...DEFAULT_LIMITS, ...(config.limits ?? {}) };
  const capabilities = normalizeCapabilitiesConfig(config.capabilities);
  const endpoints = normalizeEndpointsConfig(config.endpoints ?? config.net?.endpoints);
  const envRaw: Record<string, unknown> = {
    formFactor: "desktop",
    ...(config.env ?? {}),
  };
  if (
    envRaw.formFactor !== "mobile" &&
    envRaw.formFactor !== "tablet" &&
    envRaw.formFactor !== "desktop"
  ) {
    envRaw.formFactor = "desktop";
  }
  const safeArea: GuestSafeArea = {
    ...DEFAULT_SAFE_AREA,
    ...(config.env?.safeArea ?? {}),
  } as unknown as GuestSafeArea;
  const envConfigRecord = config.env as unknown as Record<string, unknown> | undefined;
  const initialVisible = envConfigRecord?.visible;
  let visibleState = typeof initialVisible === "boolean" ? initialVisible : true;
  let themeState: GuestTheme = config.theme ?? DEFAULT_THEME;

  const controlSinks = new Set<(message: GuestControlMessage) => void | Promise<void>>();
  const controls: GuestControlMessage[] = [];
  const requests: MockHostCallRecord[] = [];
  const collectionEvents: Array<{ collection: string; event: CollectionEvent }> = [];

  const buildEnvSnapshot = (): GuestEnvSnapshot => ({
    ...envRaw,
    formFactor: envRaw.formFactor as "mobile" | "tablet" | "desktop",
    theme: themeState,
    visible: visibleState,
    safeArea,
  });

  Object.defineProperty(mock, "app", { value: app, writable: true, enumerable: true });
  Object.defineProperty(mock, "user", { value: user, writable: true, enumerable: true });
  Object.defineProperty(mock, "members", {
    value: members,
    writable: true,
    enumerable: true,
  });
  Object.defineProperty(mock, "env", {
    get: buildEnvSnapshot,
    enumerable: true,
  });
  Object.defineProperty(mock, "theme", {
    get: () => themeState,
    enumerable: true,
  });
  Object.defineProperty(mock, "limits", { value: limits, enumerable: true });
  Object.defineProperty(mock, "capabilities", {
    value: capabilities,
    enumerable: true,
  });
  Object.defineProperty(mock, "endpoints", { value: endpoints, enumerable: true });
  Object.defineProperty(mock, "controls", { value: controls, enumerable: true });
  Object.defineProperty(mock, "requests", { value: requests, enumerable: true });
  Object.defineProperty(mock, "collectionEvents", {
    value: collectionEvents,
    enumerable: true,
  });

  const emitControl = async (
    message: GuestControlMessage | Record<string, unknown>,
  ): Promise<void> => {
    const record = { ...(message as Record<string, unknown>) };
    if (record.type === "theme" && record.theme) {
      themeState = record.theme as GuestTheme;
    } else if (record.type === "visibility") {
      if (typeof record.visible === "boolean") visibleState = record.visible;
      else if (record.state === "visible") visibleState = true;
      else if (record.state === "hidden") visibleState = false;
      envRaw.visible = visibleState;
    } else if (record.type === "env") {
      const incoming =
        record.env && typeof record.env === "object" && !Array.isArray(record.env)
          ? (record.env as Record<string, unknown>)
          : undefined;
      if (incoming) {
        Object.assign(envRaw, incoming);
        if (incoming.safeArea && typeof incoming.safeArea === "object") {
          Object.assign(safeArea, incoming.safeArea as Record<string, unknown>);
        }
      }
      if (
        record.formFactor === "mobile" ||
        record.formFactor === "tablet" ||
        record.formFactor === "desktop"
      ) {
        envRaw.formFactor = record.formFactor;
      }
    }
    controls.push(record as unknown as GuestControlMessage);
    const outcomes = Array.from(controlSinks).map((sink) => {
      try {
        return Promise.resolve(sink(record as unknown as GuestControlMessage));
      } catch (error) {
        return Promise.reject(error);
      }
    });
    await Promise.allSettled(outcomes);
  };

  const emitComputeProgress = async (progress: Record<string, unknown>): Promise<void> => {
    await emitControl({ ...progress, type: "computeProgress" });
  };

  // KV controller.
  const kvStore = new Map<string, Map<string, MockKvStoredValue>>();
  const kvScopeOwner = (scope: "user" | "shared" | "app"): string =>
    scope === "user" ? mock.user.id : "global";
  const kvScopeSlot = (scope: "user" | "shared" | "app"): string =>
    `${scope}:${kvScopeOwner(scope)}`;
  const kvBucket = (scope: "user" | "shared" | "app"): Map<string, MockKvStoredValue> => {
    const slot = kvScopeSlot(scope);
    let bucket = kvStore.get(slot);
    if (!bucket) {
      bucket = new Map();
      kvStore.set(slot, bucket);
    }
    return bucket;
  };
  const kvEntries = (scope?: "user" | "shared" | "app"): MockKvEntry[] => {
    const result: MockKvEntry[] = [];
    const scopes: ReadonlyArray<"user" | "shared" | "app"> = scope
      ? [scope]
      : ["user", "shared", "app"];
    for (const currentScope of scopes) {
      const slot = kvScopeSlot(currentScope);
      const bucket = kvStore.get(slot);
      if (!bucket) continue;
      for (const [key, stored] of bucket) {
        result.push({
          scope: currentScope,
          key,
          value: cloneData(stored.value),
          version: stored.version,
          updatedAt: stored.updatedAt,
        });
      }
    }
    return result;
  };
  const kvController: MockKvController = {
    store: kvStore,
    getStored(scope, key) {
      const stored = kvBucket(scope).get(key);
      return stored ? { ...stored, value: cloneData(stored.value) } : null;
    },
    setStored(scope, key, value, version) {
      const stored: MockKvStoredValue = {
        value: cloneData(value),
        version: version ?? 1,
        updatedAt: nowValue(),
      };
      kvBucket(scope).set(key, stored);
      return { ...stored, value: cloneData(stored.value) };
    },
    removeStored(scope, key) {
      return kvBucket(scope).delete(key);
    },
    entries: kvEntries,
    clear() {
      kvStore.clear();
    },
  };

  // Collections controller.
  const collectionStore = new Map<string, MockCollectionRecord[]>();
  const collectionSubscriptions = new Map<string, number>();
  const collectionBucket = (name: string): MockCollectionRecord[] => {
    let bucket = collectionStore.get(name);
    if (!bucket) {
      bucket = [];
      collectionStore.set(name, bucket);
    }
    return bucket;
  };
  const authorBadge = (userId: string): AuthorBadge => {
    const source =
      userId === mock.user.id ? mock.user : mock.members.find((member) => member.id === userId);
    return {
      id: userId,
      displayName: source?.displayName ?? "Unknown member",
      avatarUrl: source?.avatarUrl ?? null,
    };
  };
  const recordToDto = (record: MockCollectionRecord): CollectionRecordDto => ({
    id: record.id,
    appSlug: record.appSlug,
    collection: record.collection,
    data: cloneData(record.data),
    accessPolicy: record.accessPolicy,
    createdBy: authorBadge(record.createdBy),
    updatedBy: authorBadge(record.updatedBy),
    version: record.version,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  });
  const canReadRecord = (record: MockCollectionRecord): boolean =>
    mock.user.role === "admin" ||
    record.accessPolicy !== "private" ||
    record.createdBy === mock.user.id;
  const isManager = (record: MockCollectionRecord): boolean =>
    mock.user.role === "admin" || record.createdBy === mock.user.id;
  const publishCollectionEvent = (collection: string, event: CollectionEvent): void => {
    collectionEvents.push({ collection, event });
    if ((collectionSubscriptions.get(collection) ?? 0) > 0) {
      void emitControl({ type: "collectionEvent", collection, event });
    }
  };
  const collectionsController: MockCollectionsController = {
    store: collectionStore,
    subscribed: collectionSubscriptions,
    records(collection) {
      requireCollectionName(collection);
      return collectionBucket(collection).map(recordToDto);
    },
    seed(collection, data, options = {}) {
      requireCollectionName(collection);
      requirePlainObject(data, "Invalid collection record data");
      assertJsonSize(data);
      const bucket = collectionBucket(collection);
      const id = options.id ?? idFactory();
      const createdAt = options.createdAt ?? nowValue();
      const updatedAt = options.updatedAt ?? createdAt;
      const createdBy = options.createdBy ?? mock.user.id;
      const record: MockCollectionRecord = {
        id,
        appSlug: mock.app.slug,
        collection,
        data: cloneData(data),
        accessPolicy: requireAccessPolicy(options.access ?? options.accessPolicy),
        createdBy,
        updatedBy: options.updatedBy ?? createdBy,
        version: options.version ?? 1,
        createdAt,
        updatedAt,
      };
      if (options.idempotencyKey !== undefined) {
        record.idempotencyKey = options.idempotencyKey;
        record.idempotencyHash = stableStringify([record.data, record.accessPolicy]);
      }
      bucket.push(record);
      return recordToDto(record);
    },
    seedMany(collection, items) {
      requireCollectionName(collection);
      return items.map((item) => {
        const seedKeys = new Set([
          "data",
          "id",
          "access",
          "accessPolicy",
          "createdBy",
          "updatedBy",
          "version",
          "createdAt",
          "updatedAt",
          "idempotencyKey",
        ]);
        const keys = Object.keys(item ?? {});
        if (
          item &&
          typeof item === "object" &&
          !Array.isArray(item) &&
          "data" in item &&
          item.data &&
          typeof item.data === "object" &&
          !Array.isArray(item.data) &&
          keys.every((key) => seedKeys.has(key))
        ) {
          const seed = item as MockCollectionSeed;
          return collectionsController.seed(collection, seed.data, {
            id: seed.id,
            access: seed.access ?? seed.accessPolicy,
            createdBy: seed.createdBy,
            updatedBy: seed.updatedBy,
            version: seed.version,
            createdAt: seed.createdAt,
            updatedAt: seed.updatedAt,
            idempotencyKey: seed.idempotencyKey,
          });
        }
        return collectionsController.seed(collection, item as Record<string, unknown>);
      });
    },
    clear(collection) {
      if (collection === undefined) collectionStore.clear();
      else collectionStore.delete(collection);
    },
  };

  // Files controller.
  const handles = new Map<string, MockFileHandle>();
  const assets = new Map<string, Blob>();
  const uploads: UploadedFileDto[] = [];
  const saved: PickedFile[] = [];
  const pickCalls: Array<Record<string, unknown>> = [];
  let totalHandleBytes = 0;
  let pickResult: MockPickSource | undefined = config.files?.pick ?? config.files?.pickResult;
  const maxUploadBytes = config.files?.maxUploadBytes ?? limits.maxUploadBytes ?? 15 * 1048576;
  limits.maxUploadBytes = maxUploadBytes;
  const handleDescriptor = (handle: MockFileHandle): PickedFile => ({
    handleId: handle.handleId,
    name: handle.name,
    mimeType: handle.mimeType,
    sizeBytes: handle.sizeBytes,
    lastModified: handle.lastModified,
  });
  const ensureHandleCapacity = (size: number): void => {
    if (handles.size >= MAX_HANDLES) {
      throw new DaydreamError("PAYLOAD_TOO_LARGE", "File handle limit reached", {
        status: 413,
      });
    }
    if (totalHandleBytes + size > MAX_HANDLE_BYTES) {
      throw new DaydreamError("PAYLOAD_TOO_LARGE", "File handle storage limit reached", {
        status: 413,
      });
    }
  };
  const createHandle = (input: MockPickInput | Blob): MockFileHandle => {
    const normalized = blobFromPickInput(input);
    ensureHandleCapacity(normalized.blob.size);
    const handle: MockFileHandle = {
      handleId: idFactory(),
      name: normalized.name,
      mimeType: normalized.mimeType,
      sizeBytes: normalized.blob.size,
      lastModified: normalized.lastModified,
      blob: normalized.blob,
    };
    handles.set(handle.handleId, handle);
    totalHandleBytes += handle.sizeBytes;
    return handle;
  };
  const filesController: MockFilesController = {
    handles,
    assets,
    uploads,
    saved,
    pickCalls,
    maxHandles: MAX_HANDLES,
    maxTotalBytes: MAX_HANDLE_BYTES,
    maxUploadBytes,
    get pickResult(): MockPickSource | undefined {
      return pickResult;
    },
    set pickResult(value: MockPickSource | undefined) {
      pickResult = value;
    },
    setPickResult(value) {
      pickResult = value;
    },
    addHandle(input) {
      return handleDescriptor(createHandle(input));
    },
    addAsset(fileId, content) {
      if (typeof fileId !== "string" || fileId.length === 0) {
        throw validationError("Invalid file id");
      }
      assets.set(fileId, makeBlobFromContent(content));
    },
    clearHandles() {
      handles.clear();
      totalHandleBytes = 0;
    },
    clear() {
      handles.clear();
      assets.clear();
      uploads.length = 0;
      saved.length = 0;
      pickCalls.length = 0;
      totalHandleBytes = 0;
    },
  };

  // Net controller.
  const netConfig = config.net ?? {};
  let netConsent: ConsentDecision | null =
    netConfig.consent === "granted" || netConfig.consent === "revoked" ? netConfig.consent : null;
  let netHandler: MockNetHandler | undefined =
    netConfig.handler ??
    netConfig.fetch ??
    netConfig.respond ??
    netConfig.onRequest ??
    netConfig.request;
  const netAvailable = netConfig.available ?? true;
  const netEndpoints = normalizeEndpointsConfig(netConfig.endpoints ?? endpoints);
  const netRequests: MockNetRequest[] = [];
  const resolveApproval = async (
    approve:
      | boolean
      | ConsentDecision
      | (() => boolean | ConsentDecision | Promise<boolean | ConsentDecision>)
      | undefined,
    decision: ConsentDecision | undefined,
  ): Promise<boolean> => {
    if (typeof approve === "function") {
      const result = await approve();
      return result === true || result === "granted";
    }
    if (approve !== undefined) return approve === true || approve === "granted";
    if (decision !== undefined) return decision === "granted";
    return true;
  };
  const netController: MockNetController = {
    get consent(): ConsentDecision | null {
      return netConsent;
    },
    set consent(value: ConsentDecision | null) {
      netConsent = value === "granted" || value === "revoked" ? value : null;
    },
    get handler(): MockNetHandler | undefined {
      return netHandler;
    },
    set handler(value: MockNetHandler | undefined) {
      netHandler = value;
    },
    available: netAvailable,
    endpoints: netEndpoints,
    requests: netRequests,
    setConsent(decision) {
      netConsent = decision === "granted" || decision === "revoked" ? decision : null;
    },
    grant() {
      netConsent = "granted";
    },
    revoke() {
      netConsent = "revoked";
    },
    grantConsent() {
      netConsent = "granted";
    },
    revokeConsent() {
      netConsent = "revoked";
    },
    reset() {
      netConsent = null;
    },
    setHandler(next) {
      netHandler = next;
    },
  };

  // Compute controller.
  const computeConfig = config.compute ?? {};
  let computeConsent: ConsentDecision | null =
    computeConfig.consent === "granted" || computeConfig.consent === "revoked"
      ? computeConfig.consent
      : null;
  let computeGlobalHandler =
    computeConfig.handler ?? computeConfig.commandHandler ?? computeConfig.execute;
  const computeAvailable = computeConfig.available ?? true;
  const computeRuns: MockComputeRunRecord[] = [];
  const computeCancelRequests: Array<Record<string, unknown>> = [];
  const pendingRuns = new Map<string, PendingRun>();
  const computeCommandNames = (): string[] => {
    const commands = computeConfig.commands ?? computeConfig.handlers;
    if (!commands) return [];
    if (Array.isArray(commands)) {
      const list = commands as readonly (string | { id?: unknown })[];
      return list
        .map((item) =>
          typeof item === "string"
            ? item
            : item && typeof item === "object" && typeof item.id === "string"
              ? item.id
              : "",
        )
        .filter((id) => id.length > 0);
    }
    const commandMap = commands as Record<string, unknown>;
    return Object.keys(commandMap);
  };
  const computeController: MockComputeController = {
    get consent(): ConsentDecision | null {
      return computeConsent;
    },
    set consent(value: ConsentDecision | null) {
      computeConsent = value === "granted" || value === "revoked" ? value : null;
    },
    get handler(): MockComputeHandler | undefined {
      return computeGlobalHandler;
    },
    set handler(value: MockComputeHandler | undefined) {
      computeGlobalHandler = value;
    },
    available: computeAvailable,
    runs: computeRuns,
    cancelRequests: computeCancelRequests,
    setConsent(decision) {
      computeConsent = decision === "granted" || decision === "revoked" ? decision : null;
    },
    grant() {
      computeConsent = "granted";
    },
    revoke() {
      computeConsent = "revoked";
    },
    grantConsent() {
      computeConsent = "granted";
    },
    revokeConsent() {
      computeConsent = "revoked";
    },
    reset() {
      computeConsent = null;
    },
    setHandler(handler) {
      computeGlobalHandler = handler;
    },
    emitProgress: emitComputeProgress,
  };

  // Host recorder.
  const hostCalls: MockHostCallRecord[] = [];
  let confirmResult: boolean | ((args: Record<string, unknown>) => boolean | Promise<boolean>) =
    config.host?.confirm ??
    config.confirm ??
    config.confirmResult ??
    config.host?.confirmResult ??
    true;
  const recorder: MockHostRecorder = {
    title: null,
    titles: [],
    capsule: null,
    capsules: [],
    confirmations: [],
    confirmResult: true,
    setConfirmResult(value) {
      confirmResult = value;
      recorder.confirmResult = typeof value === "boolean" ? value : true;
    },
    openedExternal: [],
    get external(): string[] {
      return recorder.openedExternal;
    },
    set external(value: string[]) {
      recorder.openedExternal.length = 0;
      recorder.openedExternal.push(...value);
    },
    externalLinks: [],
    clipboardText: null,
    clipboard: [],
    clipboardWrites: [],
    closed: false,
    closeCount: 0,
    calls: hostCalls,
    history: hostCalls,
    reset() {
      recorder.title = null;
      recorder.titles.length = 0;
      recorder.capsule = null;
      recorder.capsules.length = 0;
      recorder.confirmations.length = 0;
      recorder.openedExternal.length = 0;
      recorder.externalLinks.length = 0;
      recorder.clipboardText = null;
      recorder.clipboard.length = 0;
      recorder.clipboardWrites.length = 0;
      recorder.closed = false;
      recorder.closeCount = 0;
      hostCalls.length = 0;
    },
  };
  if (typeof confirmResult === "boolean") recorder.confirmResult = confirmResult;
  else recorder.confirmResult = true;

  const socialRequests: ShareCardRpcInput[] = [];
  const socialAnnouncements: ActivityEventDto[] = [];
  let eventSequence = 1;

  // Seed config storage.
  if (config.kv) {
    const source = config.kv as Record<string, unknown>;
    const hasScopes =
      ("user" in source && typeof source.user === "object" && source.user !== null) ||
      ("shared" in source && typeof source.shared === "object" && source.shared !== null) ||
      ("app" in source && typeof source.app === "object" && source.app !== null);
    if (hasScopes) {
      for (const scope of ["user", "shared", "app"] as const) {
        const values = source[scope];
        if (!values || typeof values !== "object" || Array.isArray(values)) continue;
        for (const [key, value] of Object.entries(values as Record<string, unknown>)) {
          kvController.setStored(scope, key, value, 1);
        }
      }
    } else {
      for (const [key, value] of Object.entries(source)) {
        kvController.setStored("user", key, value, 1);
      }
    }
  }
  if (config.files?.assets) {
    for (const [fileId, content] of Object.entries(config.files.assets)) {
      filesController.addAsset(fileId, content);
    }
  }
  if (config.files?.handles) {
    for (const input of config.files.handles) {
      filesController.addHandle(input);
    }
  }
  if (config.collections) {
    for (const [collection, items] of Object.entries(config.collections)) {
      collectionsController.seedMany(collection, items);
    }
  }

  const handleKvSet = (args: Record<string, unknown>): Record<string, unknown> => {
    const key = requireKvKey(args.key);
    const body =
      args.body && typeof args.body === "object" && !Array.isArray(args.body)
        ? (args.body as Record<string, unknown>)
        : {
            scope: args.scope,
            value: args.value,
            expectedVersion: args.expectedVersion,
            ifAbsent: args.ifAbsent,
          };
    const scope = requireScope(body.scope);
    if (body.value === undefined) throw validationError("KV value is required");
    if (
      body.ifAbsent === true &&
      body.expectedVersion !== undefined &&
      body.expectedVersion !== 0
    ) {
      throw validationError("ifAbsent cannot be combined with expectedVersion");
    }
    if (
      body.expectedVersion !== undefined &&
      (typeof body.expectedVersion !== "number" ||
        !Number.isInteger(body.expectedVersion) ||
        body.expectedVersion < 0)
    ) {
      throw validationError("Invalid expected version");
    }
    assertJsonSize(body.value);
    const bucket = kvBucket(scope);
    const existing = bucket.get(key);
    const value = cloneData(body.value);
    const expected = body.ifAbsent === true ? 0 : body.expectedVersion;
    let stored: MockKvStoredValue;
    if (expected === 0) {
      if (existing) throw conflictVersion(existing.version, 0);
      stored = { value, version: 1, updatedAt: nowValue() };
    } else if (typeof expected === "number" && expected > 0) {
      if (!existing) throw conflictVersion(0, expected);
      if (existing.version !== expected) {
        throw conflictVersion(existing.version, expected);
      }
      stored = {
        value,
        version: existing.version + 1,
        updatedAt: nowValue(),
      };
    } else {
      stored = {
        value,
        version: existing ? existing.version + 1 : 1,
        updatedAt: nowValue(),
      };
    }
    bucket.set(key, stored);
    return {
      value: cloneData(stored.value),
      version: stored.version,
      updatedAt: stored.updatedAt,
    };
  };

  const handleCollectionCreate = (
    collection: string,
    bucket: MockCollectionRecord[],
    args: Record<string, unknown>,
    emitEvents: boolean,
  ): { record: MockCollectionRecord; created: boolean; event: CollectionEvent | null } => {
    const body = requirePlainObject(args.body, "Invalid create body");
    const data = requirePlainObject(body.data, "Invalid record data");
    assertJsonSize(data);
    const access = requireAccessPolicy(body.access);
    let idempotencyKey: string | undefined;
    if (body.idempotencyKey !== undefined) {
      if (typeof body.idempotencyKey !== "string" || !IDEMPOTENCY_KEY.test(body.idempotencyKey)) {
        throw validationError("Invalid idempotency key");
      }
      idempotencyKey = body.idempotencyKey as string;
    }
    const hash = stableStringify([data, access]);
    if (idempotencyKey) {
      const existing = bucket.find(
        (record) => record.createdBy === mock.user.id && record.idempotencyKey === idempotencyKey,
      );
      if (existing) {
        if (existing.idempotencyHash !== hash) {
          throw new DaydreamError(
            "IDEMPOTENCY_CONFLICT",
            "Idempotency key was used with different data",
            { status: 409 },
          );
        }
        return { record: existing, created: false, event: null };
      }
    }
    if (bucket.length >= (limits.maxCollectionRecords ?? 10000)) {
      throw new DaydreamError("RECORD_QUOTA_EXCEEDED", "Collection quota exceeded", {
        status: 507,
      });
    }
    const timestamp = nowValue();
    const record: MockCollectionRecord = {
      id: idFactory(),
      appSlug: mock.app.slug,
      collection,
      data: cloneData(data),
      accessPolicy: access,
      createdBy: mock.user.id,
      updatedBy: mock.user.id,
      version: 1,
      createdAt: timestamp,
      updatedAt: timestamp,
    };
    if (idempotencyKey) {
      record.idempotencyKey = idempotencyKey;
      record.idempotencyHash = hash;
    }
    bucket.push(record);
    const event: CollectionEvent | null = emitEvents
      ? {
          type: "created",
          recordId: record.id,
          version: record.version,
          updatedAt: record.updatedAt,
        }
      : null;
    return { record, created: true, event };
  };

  const handleCollectionUpdate = (
    bucket: MockCollectionRecord[],
    id: string,
    args: Record<string, unknown>,
    emitEvents: boolean,
  ): { record: MockCollectionRecord; event: CollectionEvent | null } => {
    const record = bucket.find((item) => item.id === id);
    if (!record) throw notFoundError("Collection record not found");
    const body = requirePlainObject(args.body, "Invalid update body");
    const patchProvided = body.patch !== undefined;
    const accessProvided = body.access !== undefined;
    if (!patchProvided && !accessProvided) {
      throw validationError("Patch or access policy is required");
    }
    const manager = isManager(record);
    if (record.accessPolicy === "private") {
      if (!manager) throw notFoundError("Collection record not found");
    } else if (record.accessPolicy === "members_read") {
      if (!manager) throw forbiddenError();
    } else if (accessProvided && !manager) {
      throw forbiddenError();
    }
    if (body.mode !== undefined && body.mode !== "shallow_merge" && body.mode !== "replace") {
      throw validationError("Invalid patch mode");
    }
    const mode: "shallow_merge" | "replace" = body.mode === "replace" ? "replace" : "shallow_merge";
    const expectedVersion =
      typeof body.expectedVersion === "number" ? body.expectedVersion : undefined;
    if (
      body.expectedVersion !== undefined &&
      (typeof body.expectedVersion !== "number" ||
        !Number.isInteger(body.expectedVersion) ||
        body.expectedVersion < 1)
    ) {
      throw validationError("Invalid expected version");
    }
    if (expectedVersion !== undefined && expectedVersion !== record.version) {
      throw conflictVersion(record.version, expectedVersion);
    }
    let nextData: Record<string, unknown>;
    if (!patchProvided) {
      nextData = cloneData(record.data);
    } else {
      const patch = requirePlainObject(body.patch, "Invalid patch data");
      if (mode === "replace") {
        nextData = cloneData(patch);
      } else {
        nextData = { ...cloneData(record.data), ...cloneData(patch) };
      }
    }
    assertJsonSize(nextData);
    const nextAccess = accessProvided
      ? requireAccessPolicy(body.access, record.accessPolicy)
      : record.accessPolicy;
    record.data = nextData;
    record.accessPolicy = nextAccess;
    record.updatedBy = mock.user.id;
    record.version += 1;
    record.updatedAt = nowValue();
    const event: CollectionEvent | null = emitEvents
      ? {
          type: "updated",
          recordId: record.id,
          version: record.version,
          updatedAt: record.updatedAt,
        }
      : null;
    return { record, event };
  };

  const handleCollectionDelete = (
    bucket: MockCollectionRecord[],
    id: string,
    expectedVersion: unknown,
    emitEvents: boolean,
  ): CollectionEvent | null => {
    const index = bucket.findIndex((item) => item.id === id);
    if (index < 0) throw notFoundError("Collection record not found");
    const record = bucket[index]!;
    const manager = isManager(record);
    if (record.accessPolicy === "private") {
      if (!manager) throw notFoundError("Collection record not found");
    } else if (!manager) {
      throw forbiddenError();
    }
    if (expectedVersion !== undefined) {
      if (
        typeof expectedVersion !== "number" ||
        !Number.isInteger(expectedVersion) ||
        expectedVersion < 1
      ) {
        throw validationError("Invalid expected version");
      }
      if (expectedVersion !== record.version) {
        throw conflictVersion(record.version, expectedVersion);
      }
    }
    bucket.splice(index, 1);
    return emitEvents
      ? {
          type: "deleted",
          recordId: record.id,
          version: record.version,
          updatedAt: nowValue(),
        }
      : null;
  };

  const handleCollectionList = (
    collection: string,
    args: Record<string, unknown>,
  ): Record<string, unknown> => {
    const orderBy = normalizeOrderBy(args.orderBy);
    const sortType = normalizeSortType(args.sortType);
    const order = normalizeOrder(args.order);
    const limitRaw = args.limit ?? 50;
    if (
      typeof limitRaw !== "number" ||
      !Number.isInteger(limitRaw) ||
      limitRaw < 1 ||
      limitRaw > 200
    ) {
      throw validationError("Invalid collection limit");
    }
    const limit = limitRaw;
    const rawFilter = parseFilterValue(args.filter);
    const mineOnly = args.mineOnly === true;
    let records = collectionBucket(collection).filter(canReadRecord);
    if (mineOnly) {
      records = records.filter((record) => record.createdBy === mock.user.id);
    }
    if (rawFilter) {
      records = records.filter((record) => matchesFilter(record.data, rawFilter));
    }
    records.sort((left, right) => compareRecords(left, right, orderBy, sortType, order));
    const cursorValue = args.cursor;
    if (cursorValue !== undefined && cursorValue !== null) {
      const cursor = decodeCollectionCursor(cursorValue, {
        orderBy,
        sortType,
        order,
      });
      records = records.filter(
        (record) => compareRecordToCursor(record, cursor, { orderBy, sortType, order }) > 0,
      );
    }
    const hasMore = records.length > limit;
    const page = records.slice(0, limit);
    const last = page[page.length - 1];
    const nextCursor =
      hasMore && last
        ? encodeCollectionCursor({
            v: 2,
            orderBy,
            sortType,
            order,
            val: sortValue(last, orderBy, sortType),
            isNull: sortValue(last, orderBy, sortType) === null,
            id: last.id,
          })
        : null;
    return {
      data: page.map(recordToDto),
      meta: { hasMore, nextCursor },
    };
  };

  const handleNetRequest = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    if (netConsent === "revoked") {
      throw new DaydreamError("NET_CONSENT_REVOKED", "Network consent was revoked", {
        status: 403,
      });
    }
    if (netConsent !== "granted") {
      throw new DaydreamError("NET_CONSENT_REQUIRED", "Network consent is required", {
        status: 403,
      });
    }
    if (!netAvailable) {
      throw new DaydreamError("NET_BLOCKED", "Network access is unavailable");
    }
    const method = typeof args.method === "string" ? args.method.toUpperCase() : "GET";
    if (!EGRESS_METHODS.includes(method)) {
      throw new DaydreamError("NET_BLOCKED", "Unsupported HTTP method");
    }
    const parseHttpUrl = (raw: string): URL => {
      try {
        return new URL(raw);
      } catch {
        throw new DaydreamError("NET_BLOCKED", "Invalid egress URL");
      }
    };
    const path = typeof args.path === "string" ? args.path : "/";
    let endpointId: string | undefined =
      typeof args.endpointId === "string" ? args.endpointId : undefined;
    let url: URL;
    if (typeof args.url === "string") {
      url = parseHttpUrl(args.url);
    } else {
      const endpoint = netEndpoints.find((item) => item.id === endpointId);
      if (!endpoint) {
        throw new DaydreamError("NET_NOT_DECLARED", "Egress endpoint is not declared");
      }
      if (
        !endpoint.methods.some((item) => item.toUpperCase() === method) ||
        !endpoint.paths.some((declared) => {
          if (declared === "/") return path.startsWith("/");
          if (path === declared) return true;
          const prefix = declared.endsWith("/") ? declared : `${declared}/`;
          return path.startsWith(prefix);
        })
      ) {
        throw new DaydreamError("NET_NOT_DECLARED", "Egress endpoint is not declared");
      }
      url = parseHttpUrl(`${endpoint.origin}${path}`);
      endpointId = endpoint.id;
    }
    if (url.protocol !== "https:" || url.username || url.password || url.hash) {
      throw new DaydreamError("NET_BLOCKED", "Unsafe egress URL");
    }
    if (url.port !== "") {
      throw new DaydreamError("NET_BLOCKED", "Explicit ports are not allowed");
    }
    if (
      endpointId !== undefined &&
      netEndpoints.length > 0 &&
      !netEndpoints.some((endpoint) => endpoint.id === endpointId)
    ) {
      endpointId = undefined;
    }
    const query: Record<string, string> = {};
    if (args.query && typeof args.query === "object" && !Array.isArray(args.query)) {
      for (const [key, value] of Object.entries(args.query as Record<string, unknown>)) {
        if (typeof value === "string") query[key] = value;
      }
    }
    for (const [key, value] of Object.entries(query)) {
      url.searchParams.set(key, value);
    }
    const headers: Record<string, string> = {};
    if (args.headers && typeof args.headers === "object" && !Array.isArray(args.headers)) {
      for (const [name, value] of Object.entries(args.headers as Record<string, unknown>)) {
        if (typeof value !== "string") continue;
        if (!isAllowedEgressRequestHeader(name)) {
          throw new DaydreamError("NET_BLOCKED", "Request header is not allowed");
        }
        headers[name.toLowerCase()] = value;
      }
    }
    const contentType = typeof args.contentType === "string" ? args.contentType : undefined;
    if (contentType !== undefined && headers["content-type"] === undefined) {
      headers["content-type"] = contentType;
    }
    let body: Uint8Array | null = null;
    if (typeof args.bodyBase64 === "string") {
      try {
        body = decodeBase64(args.bodyBase64);
      } catch {
        throw new DaydreamError("NET_BLOCKED", "Invalid request body encoding");
      }
    } else if (typeof args.body === "string") {
      body = new TextEncoder().encode(args.body);
    } else if (args.body !== undefined && args.body !== null) {
      body = new TextEncoder().encode(JSON.stringify(args.body) ?? "null");
    }
    const bodyText = body ? new TextDecoder().decode(body) : null;
    const request: MockNetRequest = {
      url: url.toString(),
      method,
      headers,
      body,
      bodyText,
      query: Object.keys(query).length > 0 ? query : undefined,
      timeoutMs: typeof args.timeoutMs === "number" ? args.timeoutMs : undefined,
      endpointId,
      path: url.pathname,
      async text(): Promise<string> {
        return bodyText ?? "";
      },
      async json<T = unknown>(): Promise<T> {
        return JSON.parse(bodyText ?? "null") as T;
      },
    };
    netRequests.push(request);
    const activeHandler = netHandler;
    if (!activeHandler) {
      return { status: 200, headers: {}, base64: "", bytes: 0 };
    }
    try {
      const result = await callNetHandler(activeHandler, request);
      const response = await normalizeNetProtocolResponseAsync(result);
      const maxResponseBytes = limits.maxNetResponseBytes ?? 8388608;
      if (typeof response.bytes === "number" && response.bytes > maxResponseBytes) {
        throw new DaydreamError("NET_RESPONSE_TOO_LARGE", "Response exceeds the size limit", {
          status: 413,
        });
      }
      return response;
    } catch (error) {
      if (error instanceof DaydreamError) throw error;
      throw new DaydreamError("NET_UPSTREAM_ERROR", "Net handler failed", {
        status: 502,
        cause: error,
      });
    }
  };

  const handleComputeRun = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    if (computeConsent === "revoked") {
      throw new DaydreamError("COMMAND_CONSENT_REVOKED", "Compute consent was revoked", {
        status: 403,
      });
    }
    if (computeConsent !== "granted") {
      throw new DaydreamError("COMMAND_CONSENT_REQUIRED", "Compute consent is required", {
        status: 403,
      });
    }
    if (!computeAvailable) {
      throw new DaydreamError("COMMAND_FAILED", "Compute is unavailable");
    }
    const commandId = typeof args.commandId === "string" ? args.commandId : "";
    if (!COMMAND_ID.test(commandId)) {
      throw new DaydreamError("INVALID_COMMAND_ARGS", "Invalid command id");
    }
    const commandArgs =
      args.args && typeof args.args === "object" && !Array.isArray(args.args)
        ? (args.args as Record<string, unknown>)
        : {};
    const slotId =
      typeof args.slotId === "string" && args.slotId.length > 0 && args.slotId.length <= 64
        ? args.slotId
        : idFactory();
    const callId = idFactory();
    let handler: MockComputeHandler | undefined = computeGlobalHandler;
    const commands = computeConfig.commands ?? computeConfig.handlers;
    if (Array.isArray(commands)) {
      const names = computeCommandNames();
      if (!names.includes(commandId)) {
        throw new DaydreamError("COMMAND_NOT_FOUND", "Command not found", {
          status: 404,
        });
      }
    } else if (commands) {
      const commandMap = commands as Record<string, MockComputeHandler | MockComputeCommandConfig>;
      const configured = commandMap[commandId];
      if (configured === undefined) {
        throw new DaydreamError("COMMAND_NOT_FOUND", "Command not found", {
          status: 404,
        });
      }
      if (typeof configured === "function") {
        handler = configured;
      } else if (configured && typeof configured === "object") {
        if (typeof configured.handler === "function") {
          handler = configured.handler;
        } else if (!handler) {
          const staticResult: MockComputeStaticResult = configured;
          handler = () => staticResult;
        }
      }
    }
    let stdinText: string | null = null;
    let stdinBytes: Uint8Array | null = null;
    if (typeof args.stdinText === "string") {
      stdinText = args.stdinText;
      stdinBytes = new TextEncoder().encode(args.stdinText);
    } else if (typeof args.stdinBase64 === "string") {
      try {
        stdinBytes = decodeBase64(args.stdinBase64);
        stdinText = new TextDecoder().decode(stdinBytes);
      } catch {
        throw new DaydreamError("INVALID_COMMAND_ARGS", "Invalid stdin encoding");
      }
    } else if (args.stdin !== undefined) {
      if (typeof args.stdin === "string") {
        stdinText = args.stdin;
        stdinBytes = new TextEncoder().encode(args.stdin);
      } else if (args.stdin !== null) {
        stdinText = JSON.stringify(args.stdin) ?? "null";
        stdinBytes = new TextEncoder().encode(stdinText);
      }
    }
    const startedAt = nowValue();
    const runRecord: MockComputeRunRecord = {
      callId,
      slotId,
      commandId,
      args: cloneData(commandArgs),
      status: "running",
      startedAt,
    };
    computeRuns.push(runRecord);
    const controller = new AbortController();
    let rejectCancelled: (error: DaydreamError) => void = () => {};
    const cancellation = new Promise<never>((_, reject) => {
      rejectCancelled = reject;
    });
    const pending: PendingRun = {
      callId,
      slotId,
      commandId,
      controller,
      rejectCancelled,
    };
    pendingRuns.set(callId, pending);
    pendingRuns.set(slotId, pending);
    const reportProgress = (progress: unknown): void => {
      void emitComputeProgress({
        callId,
        execGeneration: 1,
        slotId,
        commandId,
        phase: "running",
        progress,
      });
    };
    const context: MockComputeHandlerContext = {
      commandId,
      args: cloneData(commandArgs),
      stdin: { text: stdinText, bytes: stdinBytes },
      callId,
      slotId,
      signal: controller.signal,
      report: reportProgress,
      progress: reportProgress,
      emitProgress: reportProgress,
      onProgress: reportProgress,
    };
    let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
    try {
      const timeoutMs =
        typeof args.timeoutMs === "number" && Number.isFinite(args.timeoutMs)
          ? Math.max(100, Math.min(30000, Math.trunc(args.timeoutMs)))
          : undefined;
      const execution = Promise.resolve().then(() =>
        handler ? callComputeHandler(handler, commandId, context.args, context) : undefined,
      );
      const timeout =
        timeoutMs === undefined
          ? null
          : new Promise<never>((_, reject) => {
              timeoutHandle = setTimeout(() => {
                reject(
                  new DaydreamError("COMMAND_TIMEOUT", "Command timed out", {
                    status: 504,
                  }),
                );
              }, timeoutMs);
            });
      const result = (await Promise.race([
        execution,
        cancellation,
        ...(timeout ? [timeout] : []),
      ])) as unknown as MockComputeHandlerResult;
      const normalized = normalizeComputeHandlerResult(result, commandId, callId, slotId);
      runRecord.status = "completed";
      runRecord.finishedAt = nowValue();
      return normalized;
    } catch (error) {
      if (controller.signal.aborted) {
        runRecord.status = "cancelled";
      } else {
        runRecord.status = "failed";
      }
      runRecord.finishedAt = nowValue();
      if (error instanceof DaydreamError) throw error;
      throw new DaydreamError("COMMAND_FAILED", "Command failed", {
        status: 500,
        cause: error,
      });
    } finally {
      if (timeoutHandle !== undefined) clearTimeout(timeoutHandle);
      if (pendingRuns.get(callId) === pending) pendingRuns.delete(callId);
      if (pendingRuns.get(slotId) === pending) pendingRuns.delete(slotId);
    }
  };

  const rpc = async (op: string, rawArgs: unknown = {}): Promise<unknown> => {
    const args =
      rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)
        ? (rawArgs as Record<string, unknown>)
        : {};
    requests.push({ op, args: cloneData(args) });
    let result: unknown = undefined;
    switch (op) {
      case "members.list":
        result = mock.members.map((member) => ({ ...member }));
        break;
      case "kv.get": {
        const key = requireKvKey(args.key);
        const scope = requireScope(args.scope);
        const stored = kvBucket(scope).get(key);
        result = stored
          ? {
              value: cloneData(stored.value),
              version: stored.version,
              updatedAt: stored.updatedAt,
            }
          : { value: null, version: 0 };
        break;
      }
      case "kv.set":
        result = handleKvSet(args);
        break;
      case "kv.delete": {
        const key = requireKvKey(args.key);
        const scope = requireScope(args.scope);
        result = { deleted: kvBucket(scope).delete(key) };
        break;
      }
      case "kv.list": {
        const scope = requireScope(args.scope);
        const prefix = typeof args.prefix === "string" ? args.prefix : undefined;
        const limitRaw = args.limit ?? 50;
        if (
          typeof limitRaw !== "number" ||
          !Number.isInteger(limitRaw) ||
          limitRaw < 1 ||
          limitRaw > 100
        ) {
          throw validationError("Invalid kv list limit");
        }
        const cursor = typeof args.cursor === "string" ? requireKvKey(args.cursor) : undefined;
        const entries = Array.from(kvBucket(scope).entries())
          .filter(([key]) => (prefix ? key.startsWith(prefix) : true))
          .filter(([key]) => (cursor ? key > cursor : true))
          .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
        const hasMore = entries.length > limitRaw;
        const page = entries.slice(0, limitRaw);
        const last = page[page.length - 1];
        result = {
          data: page.map(([key, stored]) => ({
            key,
            version: stored.version,
            updatedAt: stored.updatedAt,
          })),
          meta: {
            hasMore,
            nextCursor: hasMore && last ? last[0] : null,
          },
        };
        break;
      }
      case "collection.list": {
        const collection = requireCollectionName(args.collection);
        result = handleCollectionList(collection, args);
        break;
      }
      case "collection.get": {
        const collection = requireCollectionName(args.collection);
        const id = requireId(args.id, "Invalid collection record id");
        const record = collectionBucket(collection).find((item) => item.id === id);
        if (!record || !canReadRecord(record)) {
          throw notFoundError("Collection record not found");
        }
        result = recordToDto(record);
        break;
      }
      case "collection.count": {
        const collection = requireCollectionName(args.collection);
        const filter = parseFilterValue(args.filter);
        const mineOnly = args.mineOnly === true;
        let records = collectionBucket(collection).filter(canReadRecord);
        if (mineOnly) {
          records = records.filter((record) => record.createdBy === mock.user.id);
        }
        if (filter) {
          records = records.filter((record) => matchesFilter(record.data, filter));
        }
        result = { count: records.length };
        break;
      }
      case "collection.create": {
        const collection = requireCollectionName(args.collection);
        const bucket = collectionBucket(collection);
        const outcome = handleCollectionCreate(collection, bucket, args, true);
        if (outcome.event) publishCollectionEvent(collection, outcome.event);
        result = recordToDto(outcome.record);
        break;
      }
      case "collection.update": {
        const collection = requireCollectionName(args.collection);
        const id = requireId(args.id, "Invalid collection record id");
        const bucket = collectionBucket(collection);
        const outcome = handleCollectionUpdate(bucket, id, args, true);
        if (outcome.event) publishCollectionEvent(collection, outcome.event);
        result = recordToDto(outcome.record);
        break;
      }
      case "collection.delete": {
        const collection = requireCollectionName(args.collection);
        const id = requireId(args.id, "Invalid collection record id");
        const bucket = collectionBucket(collection);
        const event = handleCollectionDelete(bucket, id, args.expectedVersion, true);
        if (event) publishCollectionEvent(collection, event);
        result = { deleted: true };
        break;
      }
      case "collection.batch": {
        const collection = requireCollectionName(args.collection);
        const body = requirePlainObject(args.body, "Invalid batch body");
        const operations = body.operations;
        if (!Array.isArray(operations) || operations.length === 0 || operations.length > 50) {
          throw validationError("Invalid batch operations");
        }
        const working = collectionBucket(collection).map((record) => cloneData(record));
        const events: CollectionEvent[] = [];
        const rawResults: Array<Record<string, unknown>> = [];
        for (const rawOperation of operations) {
          const operation = requirePlainObject(rawOperation, "Invalid batch operation");
          if (operation.op === "create") {
            const outcome = handleCollectionCreate(collection, working, { body: operation }, true);
            if (outcome.event) events.push(outcome.event);
            rawResults.push({
              op: "create",
              record: outcome.record,
              created: outcome.created,
            });
          } else if (operation.op === "update") {
            const id = requireId(operation.id, "Invalid collection record id");
            const outcome = handleCollectionUpdate(working, id, { body: operation }, true);
            if (outcome.event) events.push(outcome.event);
            rawResults.push({ op: "update", record: outcome.record });
          } else if (operation.op === "delete") {
            const id = requireId(operation.id, "Invalid collection record id");
            const event = handleCollectionDelete(working, id, operation.expectedVersion, true);
            if (event) events.push(event);
            rawResults.push({ op: "delete", id, deleted: true });
          } else {
            throw validationError("Invalid batch operation");
          }
        }
        collectionStore.set(collection, working);
        for (const event of events) publishCollectionEvent(collection, event);
        result = {
          results: rawResults.map((item) => {
            if (item.op === "delete") return item;
            const record = item.record as MockCollectionRecord;
            return { ...item, record: recordToDto(record) };
          }),
        };
        break;
      }
      case "collection.subscribe": {
        const collection = requireCollectionName(args.collection);
        collectionSubscriptions.set(collection, (collectionSubscriptions.get(collection) ?? 0) + 1);
        result = { subscribed: true };
        break;
      }
      case "collection.unsubscribe": {
        const collection = requireCollectionName(args.collection);
        const count = collectionSubscriptions.get(collection) ?? 0;
        if (count <= 1) collectionSubscriptions.delete(collection);
        else collectionSubscriptions.set(collection, count - 1);
        result = { subscribed: true };
        break;
      }
      case "files.upload": {
        const file = args.file;
        if (typeof Blob === "undefined" || !(file instanceof Blob)) {
          throw validationError("A file is required");
        }
        const fileRecord = file as Blob & { name?: string };
        if (fileRecord.size > maxUploadBytes) {
          throw new DaydreamError("PAYLOAD_TOO_LARGE", "File exceeds upload limit", {
            status: 413,
          });
        }
        const id = idFactory();
        const dto: UploadedFileDto = {
          id,
          url: `/api/v1/files/${id}`,
          originalName:
            typeof fileRecord.name === "string" && fileRecord.name.length > 0
              ? fileRecord.name
              : "file",
          mimeType: fileRecord.type.length > 0 ? fileRecord.type : "application/octet-stream",
          sizeBytes: fileRecord.size,
          width: null,
          height: null,
          createdAt: nowValue(),
        };
        assets.set(id, fileRecord);
        uploads.push(dto);
        result = { ...dto };
        break;
      }
      case "files.asset": {
        const fileId = requireId(args.fileId, "Invalid file id");
        const blob = assets.get(fileId);
        if (!blob) throw notFoundError("File not found");
        result = blob;
        break;
      }
      case "files.pick": {
        pickCalls.push(cloneData(args));
        const multiple = args.multiple === true;
        const maxBytes =
          typeof args.maxBytes === "number" && args.maxBytes > 0 ? args.maxBytes : 25 * 1048576;
        const configured =
          typeof pickResult === "function" ? await pickResult(args) : (pickResult ?? []);
        const selected = multiple ? configured.slice(0, 8) : configured.slice(0, 1);
        const prepared = selected.map((input) => ({
          input,
          normalized: blobFromPickInput(input),
        }));
        let selectedBytes = 0;
        for (const item of prepared) {
          if (item.normalized.blob.size > maxBytes) {
            throw new DaydreamError("PAYLOAD_TOO_LARGE", "Picked file exceeds size limit", {
              status: 413,
            });
          }
          selectedBytes += item.normalized.blob.size;
        }
        if (handles.size + prepared.length > MAX_HANDLES) {
          throw new DaydreamError("PAYLOAD_TOO_LARGE", "File handle limit reached", {
            status: 413,
          });
        }
        if (totalHandleBytes + selectedBytes > MAX_HANDLE_BYTES) {
          throw new DaydreamError("PAYLOAD_TOO_LARGE", "File handle storage limit reached", {
            status: 413,
          });
        }
        const picked = prepared.map((item) => handleDescriptor(createHandle(item.input)));
        result = { files: picked };
        break;
      }
      case "files.readHandle": {
        const handleId = requireId(args.handleId, "Invalid file handle id");
        const handle = handles.get(handleId);
        if (!handle) throw notFoundError("File handle not found");
        result = handle.blob;
        break;
      }
      case "files.saveHandle": {
        if (typeof args.handleId === "string") {
          const handle = handles.get(args.handleId);
          if (!handle) throw notFoundError("File handle not found");
          if (typeof args.name === "string") {
            const name = args.name.trim();
            if (name.length === 0 || name.length > 255) {
              throw validationError("Invalid file name");
            }
            handle.name = name;
          }
          const descriptor = handleDescriptor(handle);
          saved.push(descriptor);
          result = descriptor;
        } else {
          const savedBlob = args.blob;
          if (typeof Blob === "undefined" || !(savedBlob instanceof Blob)) {
            throw validationError("Invalid save handle request");
          }
          const blob = savedBlob as Blob;
          const name =
            typeof args.name === "string" && args.name.trim().length > 0
              ? args.name.trim()
              : "file";
          const handle = createHandle({
            name,
            mimeType:
              typeof args.mimeType === "string"
                ? args.mimeType
                : blob.type || "application/octet-stream",
            blob,
          });
          const descriptor = handleDescriptor(handle);
          saved.push(descriptor);
          result = descriptor;
        }
        break;
      }
      case "files.uploadHandle": {
        const handleId = requireId(args.handleId, "Invalid file handle id");
        const handle = handles.get(handleId);
        if (!handle) throw notFoundError("File handle not found");
        if (handle.sizeBytes > maxUploadBytes) {
          throw new DaydreamError("PAYLOAD_TOO_LARGE", "File exceeds upload limit", {
            status: 413,
          });
        }
        const id = idFactory();
        const dto: UploadedFileDto = {
          id,
          url: `/api/v1/files/${id}`,
          originalName: handle.name,
          mimeType: handle.mimeType,
          sizeBytes: handle.sizeBytes,
          width: null,
          height: null,
          createdAt: nowValue(),
        };
        assets.set(id, handle.blob);
        uploads.push(dto);
        result = { ...dto };
        break;
      }
      case "social.requestShareCard": {
        if (
          typeof args.title !== "string" ||
          args.title.trim().length === 0 ||
          args.title.length > 128 ||
          typeof args.summary !== "string" ||
          args.summary.length > 512
        ) {
          throw validationError("Invalid share card input");
        }
        if (
          args.deepLinkState !== undefined &&
          (typeof args.deepLinkState !== "object" ||
            args.deepLinkState === null ||
            Array.isArray(args.deepLinkState))
        ) {
          throw validationError("Invalid share card state");
        }
        const title = args.title as string;
        const summary = args.summary as string;
        const deepLinkState =
          args.deepLinkState === undefined
            ? undefined
            : (args.deepLinkState as Record<string, unknown>);
        const input: ShareCardRpcInput = {
          title,
          summary,
          ...(deepLinkState !== undefined ? { deepLinkState } : {}),
        };
        socialRequests.push(input);
        if (config.social?.shareCard) {
          result = await config.social.shareCard(input);
        } else {
          result = {
            ok: true,
            messageId: idFactory(),
            eventSeq: String(eventSequence++),
          };
        }
        break;
      }
      case "social.announce": {
        if (
          typeof args.summary !== "string" ||
          args.summary.trim().length === 0 ||
          args.summary.length > 280
        ) {
          throw validationError("Invalid announcement summary");
        }
        if (
          args.eventType !== undefined &&
          args.eventType !== "milestone" &&
          args.eventType !== "app_updated"
        ) {
          throw validationError("Invalid announcement type");
        }
        if (
          args.payload !== undefined &&
          (!args.payload || typeof args.payload !== "object" || Array.isArray(args.payload))
        ) {
          throw validationError("Invalid announcement payload");
        }
        const summary = args.summary as string;
        const eventType: "app_updated" | "milestone" =
          args.eventType === "app_updated" ? "app_updated" : "milestone";
        const payload =
          args.payload && typeof args.payload === "object" && !Array.isArray(args.payload)
            ? (args.payload as Record<string, unknown>)
            : null;
        if (config.social?.announce) {
          result = await config.social.announce({
            summary,
            eventType,
            ...(payload ? { payload } : {}),
          });
        } else {
          const event: ActivityEventDto = {
            id: idFactory(),
            actor: authorBadge(mock.user.id),
            appSlug: mock.app.slug,
            eventType,
            summary,
            payload,
            createdAt: nowValue(),
          };
          socialAnnouncements.push(event);
          result = event;
        }
        break;
      }
      case "host.setTitle": {
        const title = args.title;
        if (
          title !== null &&
          (typeof title !== "string" || title.trim().length === 0 || title.length > 80)
        ) {
          throw validationError("Invalid host title");
        }
        const normalizedTitle = title === null ? null : (title as string);
        recorder.title = normalizedTitle;
        recorder.titles.push(normalizedTitle);
        result = true;
        break;
      }
      case "host.setCapsule": {
        const toneInput = args.tone;
        if (toneInput !== "auto" && toneInput !== "light" && toneInput !== "dark") {
          throw validationError("Invalid capsule tone");
        }
        const tone = toneInput as "auto" | "light" | "dark";
        const capsule = { ...args, tone };
        recorder.capsule = capsule;
        recorder.capsules.push({ ...capsule });
        result = true;
        break;
      }
      case "host.confirm": {
        recorder.confirmations.push(cloneData(args));
        let confirmed: boolean;
        if (typeof confirmResult === "function") {
          confirmed = await confirmResult(args);
        } else {
          confirmed = recorder.confirmResult;
        }
        result = { confirmed };
        break;
      }
      case "host.openExternal": {
        const urlInput = args.url;
        if (typeof urlInput !== "string" || urlInput.length > 2048) {
          throw validationError("Invalid external URL");
        }
        const externalUrl = urlInput as string;
        const parsed = ((): URL => {
          try {
            return new URL(externalUrl);
          } catch {
            throw validationError("Invalid external URL");
          }
        })();
        if (parsed.protocol !== "https:") {
          throw validationError("Only HTTPS links are allowed");
        }
        recorder.openedExternal.push(externalUrl);
        recorder.externalLinks.push(externalUrl);
        result = true;
        break;
      }
      case "host.clipboardWrite": {
        const text = args.text;
        if (typeof text !== "string" || text.length > 8192) {
          throw validationError("Invalid clipboard text");
        }
        recorder.clipboardText = text;
        recorder.clipboard.push(text);
        recorder.clipboardWrites.push(text);
        result = true;
        break;
      }
      case "host.close": {
        recorder.closed = true;
        recorder.closeCount += 1;
        result = true;
        break;
      }
      case "net.status":
        result = {
          available: netAvailable,
          granted: netConsent === "granted",
          consent: netConsent,
          endpoints: netEndpoints.map((endpoint) => endpoint.id),
          maxRequestBytes: limits.maxNetRequestBytes ?? 1048576,
          maxResponseBytes: limits.maxNetResponseBytes ?? 8388608,
          maxTimeoutMs: limits.maxNetTimeoutMs ?? 15000,
          maxConcurrency: limits.maxNetConcurrency ?? 4,
          maxRatePerMin: limits.maxNetRatePerMin ?? 60,
        };
        break;
      case "net.requestAccess": {
        const granted = await resolveApproval(netConfig.approve, netConfig.decision);
        netConsent = granted ? "granted" : "revoked";
        result = {
          decision: netConsent,
          granted,
          consent: netConsent,
        };
        break;
      }
      case "net.request":
        result = await handleNetRequest(args);
        break;
      case "compute.status":
        result = {
          available: computeAvailable,
          granted: computeConsent === "granted",
          consent: computeConsent,
          wasiVersion: computeConfig.wasiVersion ?? "preview1",
          commands: computeCommandNames(),
          maxTimeoutMs: computeConfig.maxTimeoutMs ?? limits.maxCommandTimeoutMs ?? 30000,
          maxConcurrency: computeConfig.maxConcurrency ?? 4,
          maxOutputBytes: computeConfig.maxOutputBytes ?? 8388608,
        };
        break;
      case "compute.requestAccess": {
        const granted = await resolveApproval(computeConfig.approve, computeConfig.decision);
        computeConsent = granted ? "granted" : "revoked";
        result = {
          decision: computeConsent,
          granted,
          consent: computeConsent,
        };
        break;
      }
      case "compute.run":
        result = await handleComputeRun(args);
        break;
      case "compute.cancel": {
        computeCancelRequests.push(cloneData(args));
        const keyCandidates = [args.callId, args.runId, args.jobId, args.slotId];
        let pending: PendingRun | undefined;
        for (const candidate of keyCandidates) {
          if (typeof candidate === "string" && pendingRuns.has(candidate)) {
            pending = pendingRuns.get(candidate);
            break;
          }
        }
        if (!pending) {
          result = { cancelled: false };
        } else {
          pendingRuns.delete(pending.callId);
          pendingRuns.delete(pending.slotId);
          pending.controller.abort();
          pending.rejectCancelled(
            new DaydreamError("COMMAND_CANCELLED", "Command was cancelled", {
              status: 409,
            }),
          );
          result = { cancelled: true };
        }
        break;
      }
      default:
        throw new DaydreamError("NOT_IMPLEMENTED", `Unsupported mock host operation: ${op}`);
    }
    return result;
  };

  const setVisibility = async (visible: boolean): Promise<void> => {
    visibleState = visible;
    envRaw.visible = visible;
    await emitControl({ type: "visibility", visible });
  };
  const setTheme = async (theme: GuestTheme): Promise<void> => {
    themeState = theme;
    await emitControl({ type: "theme", theme });
  };
  const setEnv = async (env: Partial<GuestEnv>): Promise<void> => {
    Object.assign(envRaw, env);
    if (
      envRaw.formFactor !== "mobile" &&
      envRaw.formFactor !== "tablet" &&
      envRaw.formFactor !== "desktop"
    ) {
      envRaw.formFactor = "desktop";
    }
    if (env.safeArea && typeof env.safeArea === "object") {
      Object.assign(safeArea, env.safeArea as Partial<GuestSafeArea>);
    }
    await emitControl({
      type: "env",
      env: { ...envRaw },
      formFactor: envRaw.formFactor,
    });
  };
  const triggerBeforeUnmount = async (reason?: string): Promise<void> => {
    await emitControl({
      type: "beforeUnmount",
      ...(reason ? { reason } : {}),
    });
  };
  const emitCollectionEvent = async (collection: string, event: CollectionEvent): Promise<void> => {
    await emitControl({ type: "collectionEvent", collection, event });
  };
  const emitInvalidate = async (fileId?: string): Promise<void> => {
    await emitControl({
      type: "invalidate",
      ...(fileId ? { fileId } : {}),
    });
  };
  Object.assign(mock, {
    rpc,
    emitControl,
    dispatchControl: emitControl,
    setVisibility,
    setVisible: setVisibility,
    emitVisibility: setVisibility,
    setTheme,
    emitTheme: setTheme,
    setEnv,
    emitEnv: setEnv,
    triggerBeforeUnmount,
    beforeUnmount: triggerBeforeUnmount,
    emitCollectionEvent,
    emitComputeProgress,
    emitInvalidate,
    attachControlSink(sink: (message: GuestControlMessage) => void | Promise<void>): () => void {
      controlSinks.add(sink);
      return () => {
        controlSinks.delete(sink);
      };
    },
    runtimeInit(): GuestRuntimeInit {
      return {
        app: mock.app,
        user: mock.user,
        env: { ...envRaw, formFactor: envRaw.formFactor } as unknown as GuestEnv,
        launch: config.launch ?? {},
        capabilities: [...capabilities],
        limits,
        theme: themeState,
        endpoints,
      };
    },
    connect(): () => void {
      return connectMockHost(mock).restore;
    },
    reset(): void {
      controls.length = 0;
      requests.length = 0;
      collectionEvents.length = 0;
      kvController.clear();
      collectionsController.clear();
      filesController.clear();
      netRequests.length = 0;
      netController.reset();
      computeRuns.length = 0;
      computeCancelRequests.length = 0;
      computeController.reset();
      recorder.reset();
    },
  });
  Object.defineProperty(mock, "kv", { value: kvController, enumerable: true });
  Object.defineProperty(mock, "collections", {
    value: collectionsController,
    enumerable: true,
  });
  Object.defineProperty(mock, "files", {
    value: filesController,
    enumerable: true,
  });
  Object.defineProperty(mock, "net", {
    value: netController,
    enumerable: true,
  });
  Object.defineProperty(mock, "compute", {
    value: computeController,
    enumerable: true,
  });
  Object.defineProperty(mock, "host", { value: recorder, enumerable: true });
  Object.defineProperty(mock, "social", {
    value: {
      requests: socialRequests,
      announcements: socialAnnouncements,
      events: socialAnnouncements,
    },
    enumerable: true,
  });
  return mock;
}

function connectMockHost(host: MockHost): { restore: () => void } {
  const detach = host.attachControlSink((message) => dispatchGuestControl(message));
  const installed = installGuestRuntime(host.runtimeInit(), {
    invoke: (op, args) => host.rpc(op, args),
    endpoints: host.endpoints,
  });
  let restored = false;
  return {
    restore() {
      if (restored) return;
      restored = true;
      detach();
      installed.restore();
    },
  };
}

/** Creates a full in-memory Protocol v2 mock host for tests. */
export function createMockHost(config: MockHostConfig = {}): MockHost {
  return createMockHostImpl(config);
}

export interface MockHostProviderProps {
  host: MockHost;
  children: ReactNode;
  client?: QueryClient;
}

/** Provides a QueryClient and connects the SDK guest runtime to a mock host. */
export function MockHostProvider({ host, children, client }: MockHostProviderProps): ReactElement {
  const clientRef = useRef<QueryClient | null>(null);
  const existing = clientRef.current;
  const queryClient =
    existing ??
    client ??
    new QueryClient({
      defaultOptions: {
        queries: { retry: false, refetchOnWindowFocus: false },
      },
    });
  if (!existing) clientRef.current = queryClient;
  const connectionRef = useRef<{ restore: () => void } | null>(null);
  if (!connectionRef.current) {
    connectionRef.current = connectMockHost(host);
  }
  useEffect(() => {
    if (!connectionRef.current) {
      connectionRef.current = connectMockHost(host);
    }
    return () => {
      connectionRef.current?.restore();
      connectionRef.current = null;
    };
  }, [host]);
  return <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>;
}

export type {
  ActivityEventDto,
  CollectionEvent,
  CurrentUserDto,
  GuestTheme,
  MemberSummary,
  PickedFile,
};
