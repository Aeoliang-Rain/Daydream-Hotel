import {
  DataItem,
  DataListArgs,
  DataPage,
  type DataPageResult,
  DataPutArgs,
  type DataQuery,
  type DataWrite,
  defaultLimits,
} from "@daydream/contracts";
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
  LocationPermissionLevel,
  MemberSummary,
  PermissionGrantState,
  PermissionId,
  PermissionStatusDto,
  PickedFile,
  ShareCardRpcInput,
  ShareCardRpcResult,
  UploadedFileDto,
} from "@daydream/contracts";
import {
  V3_CAPABILITY_TOKENS,
  isAllowedEgressRequestHeader,
  isAllowedEgressResponseHeader,
} from "@daydream/contracts";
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

export type MockPermissionPromptDecision =
  | "granted"
  | "granted_once"
  | "denied"
  | "denied_once"
  | "denied_permanently"
  | boolean
  | undefined
  | null;

export interface MockPermissionPromptContext {
  permission: PermissionId;
  tier: "L1" | "L2" | "L3";
  desiredPrecision?: LocationPermissionLevel;
}

export type MockPermissionPromptHandler = (
  permission: PermissionId,
  context?: MockPermissionPromptContext,
) => MockPermissionPromptDecision | Promise<MockPermissionPromptDecision>;

export interface MockPermissionAuditEntry {
  id: string;
  permission: string;
  action: string;
  outcome: string;
  detail?: string;
  createdAt: string;
}

export interface MockPermissionGrantOptions {
  precision?: LocationPermissionLevel;
  desiredPrecision?: LocationPermissionLevel;
  state?: PermissionGrantState;
}

export interface MockPermissionsController {
  readonly epoch: number;
  readonly enforceGesture: boolean;
  readonly openedSettings: Array<PermissionId | null>;
  readonly audit: MockPermissionAuditEntry[];
  readonly promptHandler: MockPermissionPromptHandler | undefined;
  status(permission: PermissionId): PermissionStatusDto;
  triggerUserGesture(): void;
  grant(permission: PermissionId, options?: MockPermissionGrantOptions): Promise<void>;
  grantOnce(permission: PermissionId, options?: MockPermissionGrantOptions): Promise<void>;
  revoke(permission: PermissionId): Promise<void>;
  deny(permission: PermissionId): Promise<void>;
  setPolicyChanged(permission: PermissionId): Promise<void>;
  setDisabled(permission: PermissionId, disabled: boolean): Promise<void>;
  setEnforceGesture(enabled: boolean): void;
  setPromptHandler(handler: MockPermissionPromptHandler | undefined): void;
  reset(): void;
}

export interface MockPermissionsConfig {
  requireGesture?: boolean;
  enforceGesture?: boolean;
  declared?: readonly PermissionId[];
  granted?: readonly PermissionId[];
  grantOnce?: readonly PermissionId[];
  grantedOnce?: readonly PermissionId[];
  disabled?: readonly PermissionId[];
  denied?: readonly PermissionId[];
  deniedPermanently?: readonly PermissionId[];
  states?: Partial<Record<PermissionId, PermissionGrantState>>;
  promptHandler?: MockPermissionPromptHandler;
  locationLevel?: LocationPermissionLevel;
  locationPrecision?: LocationPermissionLevel;
  declaredPrecision?: LocationPermissionLevel;
  location?:
    | LocationPermissionLevel
    | { level?: LocationPermissionLevel; rationale?: string }
    | boolean;
  precisions?: Partial<Record<PermissionId, LocationPermissionLevel>>;
  precision?: Partial<Record<PermissionId, LocationPermissionLevel>>;
  [key: string]: unknown;
}

export interface MockVaultConfig {
  unlockHandler?: boolean | ((context: { appSlug: string }) => boolean | Promise<boolean>);
  [key: string]: unknown;
}

export interface MockVaultEntry {
  key: string;
  tier: "standard" | "protected";
  version: number;
  plaintextBytes: number;
  updatedAt: string;
  expiresAt: number | null;
  value: unknown;
}

export interface MockVaultController {
  readonly store: Map<string, MockVaultEntry>;
  readonly entries: Map<string, MockVaultEntry>;
  readonly vaultEpoch: number;
  readonly protectedUnlocked: boolean;
  readonly protectedUnlockUntil: number | null;
  shred(): { cleared: true; vaultEpoch: number };
  lockProtected(): void;
  reset(): void;
}

export type MockMediaStreamKind = "microphone" | "camera" | "screen";
export type MockMediaStreamState = "active" | "suspended" | "ended" | "revoked";

export interface MockMediaStreamInfo {
  streamId: string;
  kind: MockMediaStreamKind;
  state: MockMediaStreamState;
  sampleRate?: number;
  width?: number;
  height?: number;
}

export interface MockVideoFrameOptions {
  width?: number;
  height?: number;
  mimeType?: "image/jpeg" | "image/webp";
}

export interface MockMediaController {
  readonly streams: Map<string, MockMediaStreamInfo>;
  readonly audioFrames: Array<{
    streamId: string;
    sampleRate: number;
    samples: number;
    seq: number;
  }>;
  readonly videoFrames: Array<{
    streamId: string;
    mimeType: string;
    width: number;
    height: number;
    bytes: number;
    seq: number;
  }>;
  pushAudioFrame(
    streamId: string,
    pcm: Float32Array | readonly number[],
    sampleRate?: number,
  ): Promise<void>;
  pushVideoFrame(
    streamId: string,
    frame: Uint8Array | ArrayBuffer | readonly number[],
    options?: MockVideoFrameOptions,
  ): Promise<void>;
  reset(): void;
}

export interface MockBackgroundAudioSnapshot {
  active: boolean;
  playing: boolean;
  durationSec: number;
  positionSec: number;
  title: string | null;
  subtitle: string | null;
  stoppedReason: string | undefined;
  sourceMimeType: string | null;
  sourceBytes: Uint8Array | null;
}

export interface MockBackgroundAudioController {
  readonly active: boolean;
  readonly playing: boolean;
  readonly durationSec: number;
  readonly positionSec: number;
  readonly title: string | null;
  readonly subtitle: string | null;
  readonly stoppedReason: string | undefined;
  readonly sourceMimeType: string | null;
  readonly sourceBytes: Uint8Array | null;
  snapshot(): MockBackgroundAudioSnapshot;
  finish(): Promise<void>;
}

export interface MockAudioControlInput {
  muted: boolean;
  action?: "pause" | "resume" | "stop";
}

export interface MockAudioController {
  readonly background: MockBackgroundAudioController;
  readonly backgroundPlayback: MockBackgroundAudioController;
  readonly muted: boolean;
  readonly allowed: boolean;
  readonly playing: boolean;
  readonly title: string | null;
  setMuted(muted: boolean, action?: "pause" | "resume" | "stop"): Promise<void>;
  setAllowed(allowed: boolean): void;
  sendControl(event: MockAudioControlInput): Promise<void>;
  reset(): void;
}

export interface MockNotificationRecord {
  id: string;
  title: string;
  body: string;
  tag: string | null;
  deliveredVia: "system" | "in_app";
  createdAt: string;
}

export interface MockScheduledNotification {
  id: string;
  title: string;
  body: string;
  fireAt: string;
  tag: string | null;
  delayMs: number;
  createdAt: string;
}

export interface MockNotificationsController {
  readonly sent: MockNotificationRecord[];
  readonly delivered: MockNotificationRecord[];
  readonly deliveries: MockNotificationRecord[];
  readonly history: MockNotificationRecord[];
  readonly scheduled: Map<string, MockScheduledNotification>;
  readonly timers: Map<string, ReturnType<typeof setTimeout>>;
  reset(): void;
}

export interface MockClipboardController {
  text: string;
  readCount: number;
  readonly reads: number;
  reset(): void;
}

export interface MockDisplayController {
  readonly active: boolean;
  reset(): void;
}

export interface MockLocationRequestRecord {
  desiredAccuracy: LocationPermissionLevel;
  timeoutMs: number;
  effectivePrecision: LocationPermissionLevel;
}

export interface MockLocationController {
  latitude: number;
  longitude: number;
  accuracyMeters: number;
  readonly requests: MockLocationRequestRecord[];
  reset(): void;
}

export type MockHapticKind = "light" | "medium" | "heavy" | "success" | "warning" | "error";

export interface MockHapticsController {
  readonly triggers: MockHapticKind[];
  reset(): void;
}

export interface MockHostConfig {
  managedData?: {
    list: (args: DataQuery) => Promise<DataPageResult> | DataPageResult;
    put: (
      args: DataWrite,
    ) => Promise<DataPageResult["items"][number]> | DataPageResult["items"][number];
  };
  app?: Partial<GuestApp>;
  user?: Partial<CurrentUserDto>;
  members?: readonly Partial<MemberSummary>[];
  env?: Partial<GuestEnv> & { safeArea?: Partial<GuestSafeArea> };
  launch?: GuestLaunch;
  capabilities?: GuestCapabilities;
  permissions?: MockPermissionsConfig;
  limits?: Partial<GuestLimits>;
  theme?: GuestTheme;
  endpoints?: readonly DeclaredEndpoint[];
  kv?: MockKvSeed | Record<string, unknown>;
  collections?: Record<string, readonly (MockCollectionSeed | Record<string, unknown>)[]>;
  files?: MockFilesConfig;
  net?: MockNetConfig;
  compute?: MockComputeConfig;
  vault?: MockVaultConfig;
  location?: {
    latitude?: number;
    longitude?: number;
    accuracyMeters?: number;
    [key: string]: unknown;
  };
  clipboard?: { text?: string; [key: string]: unknown };
  audio?: { muted?: boolean; allowed?: boolean; [key: string]: unknown };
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
  [key: string]: unknown;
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
  readonly permissions: MockPermissionsController;
  readonly vault: MockVaultController;
  readonly media: MockMediaController;
  readonly audio: MockAudioController;
  readonly notifications: MockNotificationsController;
  readonly clipboard: MockClipboardController;
  readonly display: MockDisplayController;
  readonly location: MockLocationController;
  readonly haptics: MockHapticsController;
  triggerUserGesture(): void;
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

const DEFAULT_LIMITS: GuestLimits = { ...defaultLimits };

const DEFAULT_CAPABILITIES: readonly string[] = V3_CAPABILITY_TOKENS;

const AUDIO_KEYS = { bg: "background" as const };

const PERMISSION_ID_LIST: readonly PermissionId[] = [
  "members",
  "kv.storage",
  "collections",
  "files.upload",
  "social.announce",
  "display.wakeLock",
  "device.haptics",
  "audio.playback",
  "audio.background",
  "clipboard.write",
  "clipboard.read",
  "media.microphone",
  "media.camera",
  "storage.vault",
  "notifications",
  "location",
  "net.egress",
  "compute.commands",
];
const PERMISSION_ID_SET = new Set<string>(PERMISSION_ID_LIST);
const PERMISSION_TIER: Record<PermissionId, "L1" | "L2" | "L3"> = {
  members: "L1",
  "kv.storage": "L1",
  collections: "L1",
  "files.upload": "L1",
  "social.announce": "L1",
  "display.wakeLock": "L1",
  "device.haptics": "L1",
  "audio.playback": "L1",
  "audio.background": "L3",
  "clipboard.write": "L1",
  "clipboard.read": "L3",
  "media.microphone": "L3",
  "media.camera": "L3",
  "storage.vault": "L3",
  notifications: "L3",
  location: "L3",
  "net.egress": "L3",
  "compute.commands": "L3",
};
const PERMISSION_STATES: readonly PermissionGrantState[] = [
  "granted",
  "granted_once",
  "prompt",
  "denied_once",
  "denied_permanently",
  "needs_reconsent",
  "not_declared",
  "disabled",
];
const PROTECTED_UNLOCK_LEASE_MS = 5 * 60 * 1000;
const GESTURE_WINDOW_MS = 5000;
const MAX_AUDIO_SOURCE_BYTES = 16 * 1048576;
const AUDIO_MIMES: readonly string[] = [
  "audio/mpeg",
  "audio/ogg",
  "audio/wav",
  "audio/webm",
  "audio/mp4",
  "audio/aac",
];
const NOTIFICATION_RATE_LIMIT = 5;
const NOTIFICATION_RATE_WINDOW_MS = 10 * 60 * 1000;
const MAX_SCHEDULED_NOTIFICATIONS = 8;
const DISPLAY_EMOJI_PATTERN =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u;
const CONTROL_CHAR_PATTERN = /[\p{Cc}]/u;
const NOTIFICATION_TAG_PATTERN = /^[A-Za-z0-9_-]{1,32}$/;
const UUID_PATTERN =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const HAPTIC_KINDS: readonly MockHapticKind[] = [
  "light",
  "medium",
  "heavy",
  "success",
  "warning",
  "error",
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
  const nowMs = (): number => {
    if (config.now) {
      const value = config.now();
      if (typeof value === "number") return value;
      if (value instanceof Date) return value.getTime();
      const parsed = Date.parse(value);
      return Number.isFinite(parsed) ? parsed : Date.now();
    }
    return Date.now();
  };
  const nowMsInt = (): number => Math.trunc(nowMs());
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
  const MAX_VAULT_TOTAL_BYTES = Number(
    limits.maxVaultTotalBytes ?? defaultLimits.maxVaultTotalBytes,
  );
  const MAX_VAULT_ENTRY_BYTES = Number(
    limits.maxVaultEntryBytes ?? defaultLimits.maxVaultEntryBytes,
  );
  const MAX_VAULT_KEYS = Number(limits.maxVaultKeys ?? defaultLimits.maxVaultKeys);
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

  // Permission ledger.
  type PermissionEntry = {
    permission: PermissionId;
    tier: "L1" | "L2" | "L3";
    declared: boolean;
    state: PermissionGrantState;
    strikeCount: number;
    precision: LocationPermissionLevel | null;
    policyHash: string | null;
    updatedAt: string | null;
    manualPrompt: boolean;
    disabledPrevious: PermissionGrantState | null;
  };
  const isPermissionIdValue = (value: unknown): value is PermissionId =>
    typeof value === "string" && PERMISSION_ID_SET.has(value);
  const requirePermissionIdValue = (value: unknown): PermissionId => {
    if (!isPermissionIdValue(value)) throw validationError("Invalid permission id");
    return value;
  };
  const readPermissionList = (value: unknown): PermissionId[] =>
    Array.isArray(value) ? value.filter(isPermissionIdValue) : [];
  const asConfigRecord = (value: unknown): Record<string, unknown> | null =>
    value && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  const readLocationLevelValue = (value: unknown): LocationPermissionLevel | undefined =>
    value === "coarse" || value === "precise" ? value : undefined;
  const minLocationPrecision = (
    left: LocationPermissionLevel,
    right: LocationPermissionLevel,
  ): LocationPermissionLevel => (left === "coarse" || right === "coarse" ? "coarse" : "precise");

  const permissionConfig: Record<string, unknown> = asConfigRecord(config.permissions) ?? {};
  const manifestDeclared = new Set<PermissionId>();
  let manifestDetected = false;
  const manifestPermissionKeys = [
    "members",
    "kv",
    "collections",
    "files",
    "social",
    "wakeLock",
    "haptics",
    "audio",
    "clipboard",
    "microphone",
    "camera",
    "vault",
    "notifications",
    "location",
    "net",
    "commands",
  ];
  if (
    manifestPermissionKeys.some(
      (key) => key in permissionConfig && permissionConfig[key] !== undefined,
    )
  ) {
    manifestDetected = true;
    const addManifest = (permission: PermissionId): void => {
      manifestDeclared.add(permission);
    };
    if (permissionConfig.members === true) addManifest("members");
    if (permissionConfig.kv === true) addManifest("kv.storage");
    if (permissionConfig.collections === true) addManifest("collections");
    const filesManifest = permissionConfig.files;
    if (filesManifest === true) addManifest("files.upload");
    else if (asConfigRecord(filesManifest)?.upload === true) addManifest("files.upload");
    const socialManifest = permissionConfig.social;
    if (socialManifest === true) addManifest("social.announce");
    else if (asConfigRecord(socialManifest)?.announce === true) addManifest("social.announce");
    if (permissionConfig.wakeLock === true) addManifest("display.wakeLock");
    if (permissionConfig.haptics === true) addManifest("device.haptics");
    const audioManifest = permissionConfig.audio;
    if (audioManifest === true) addManifest("audio.playback");
    else {
      const audioRecord = asConfigRecord(audioManifest);
      if (audioRecord) {
        const backgroundConfig = audioRecord.background ?? audioRecord.backgroundPlayback;
        if (
          audioRecord.playback === true ||
          (backgroundConfig !== undefined && audioRecord.playback !== false)
        ) {
          addManifest("audio.playback");
        }
        if (backgroundConfig !== undefined) addManifest("audio.background");
      }
    }
    const clipboardManifest = permissionConfig.clipboard;
    if (clipboardManifest === true) addManifest("clipboard.write");
    else {
      const clipboardRecord = asConfigRecord(clipboardManifest);
      if (clipboardRecord) {
        if (clipboardRecord.write === true) addManifest("clipboard.write");
        if (clipboardRecord.read !== undefined && clipboardRecord.read !== false) {
          addManifest("clipboard.read");
        }
      }
    }
    if (permissionConfig.microphone) addManifest("media.microphone");
    if (permissionConfig.camera) addManifest("media.camera");
    if (permissionConfig.vault) addManifest("storage.vault");
    if (permissionConfig.notifications) addManifest("notifications");
    const locationManifest = permissionConfig.location;
    if (
      locationManifest === true ||
      typeof locationManifest === "string" ||
      asConfigRecord(locationManifest) !== null
    ) {
      addManifest("location");
    }
    const netManifest = permissionConfig.net;
    if (netManifest === true) addManifest("net.egress");
    else {
      const netRecord = asConfigRecord(netManifest);
      if (netRecord && Array.isArray(netRecord.endpoints) && netRecord.endpoints.length > 0) {
        addManifest("net.egress");
      }
    }
    if (Array.isArray(permissionConfig.commands) && permissionConfig.commands.length > 0) {
      addManifest("compute.commands");
    }
  }
  const configuredDeclared = readPermissionList(permissionConfig.declared);
  let declaredPermissions: Set<PermissionId>;
  if (configuredDeclared.length > 0) {
    declaredPermissions = new Set(configuredDeclared);
  } else if (manifestDetected) {
    declaredPermissions = new Set(manifestDeclared);
  } else if (config.capabilities) {
    declaredPermissions = new Set(
      PERMISSION_ID_LIST.filter((permission) => capabilities.includes(permission)),
    );
  } else {
    declaredPermissions = new Set(PERMISSION_ID_LIST);
  }
  const configuredLocationLevel =
    readLocationLevelValue(permissionConfig.locationLevel) ??
    readLocationLevelValue(permissionConfig.locationPrecision) ??
    readLocationLevelValue(permissionConfig.declaredPrecision) ??
    readLocationLevelValue(permissionConfig.location) ??
    readLocationLevelValue(asConfigRecord(permissionConfig.location)?.level) ??
    "precise";
  const configuredLocationGrantPrecision =
    readLocationLevelValue(permissionConfig.locationPrecision) ??
    readLocationLevelValue(asConfigRecord(permissionConfig.precisions)?.location) ??
    readLocationLevelValue(asConfigRecord(permissionConfig.precision)?.location) ??
    configuredLocationLevel;
  const configuredGrantedPermissions = readPermissionList(permissionConfig.granted);
  const configuredGrantOncePermissions = [
    ...readPermissionList(permissionConfig.grantOnce),
    ...readPermissionList(permissionConfig.grantedOnce),
  ];
  const configuredDisabledPermissions = readPermissionList(permissionConfig.disabled);
  const configuredDeniedPermissions = readPermissionList(permissionConfig.denied);
  const configuredDeniedPermanently = readPermissionList(permissionConfig.deniedPermanently);
  const configuredPermissionStates = asConfigRecord(permissionConfig.states);
  const configuredPromptHandler =
    typeof permissionConfig.promptHandler === "function"
      ? (permissionConfig.promptHandler as MockPermissionPromptHandler)
      : undefined;
  const configuredEnforceGesture =
    permissionConfig.enforceGesture === true || permissionConfig.requireGesture === true;

  const permissionEntries = new Map<PermissionId, PermissionEntry>();
  let permissionEpoch = 0;
  let permissionEnforceGesture = configuredEnforceGesture;
  let permissionPromptHandler: MockPermissionPromptHandler | undefined = configuredPromptHandler;
  let lastGestureAt: number | null = null;
  const openedSettings: Array<PermissionId | null> = [];
  const permissionAudit: MockPermissionAuditEntry[] = [];

  const applyConfiguredPermissionState = (
    entry: PermissionEntry,
    state: PermissionGrantState,
  ): void => {
    entry.state = state;
    entry.strikeCount = state === "denied_permanently" ? 2 : state === "denied_once" ? 1 : 0;
    entry.manualPrompt = false;
    entry.disabledPrevious = null;
    if (entry.permission === "location") {
      entry.precision = configuredLocationGrantPrecision;
    }
  };
  const initializePermissionLedger = (): void => {
    permissionEntries.clear();
    permissionEpoch = 0;
    permissionEnforceGesture = configuredEnforceGesture;
    permissionPromptHandler = configuredPromptHandler;
    lastGestureAt = null;
    openedSettings.length = 0;
    permissionAudit.length = 0;
    const initialTime = nowValue();
    for (const permission of PERMISSION_ID_LIST) {
      const tier: "L1" | "L2" | "L3" = PERMISSION_TIER[permission] ?? "L3";
      const declared = declaredPermissions.has(permission);
      let state: PermissionGrantState;
      if (!declared) state = "not_declared";
      else state = tier === "L1" ? "granted" : "prompt";
      permissionEntries.set(permission, {
        permission,
        tier,
        declared,
        state,
        strikeCount: 0,
        precision: permission === "location" ? configuredLocationGrantPrecision : null,
        policyHash: null,
        updatedAt: initialTime,
        manualPrompt: false,
        disabledPrevious: null,
      });
    }
    if (configuredPermissionStates) {
      for (const [rawPermission, rawState] of Object.entries(configuredPermissionStates)) {
        if (!isPermissionIdValue(rawPermission)) continue;
        if (typeof rawState !== "string") continue;
        if (!PERMISSION_STATES.includes(rawState as PermissionGrantState)) continue;
        const entry = permissionEntries.get(rawPermission);
        if (entry) applyConfiguredPermissionState(entry, rawState as PermissionGrantState);
      }
    }
    for (const permission of configuredGrantedPermissions) {
      const entry = permissionEntries.get(permission);
      if (entry) applyConfiguredPermissionState(entry, "granted");
    }
    for (const permission of configuredGrantOncePermissions) {
      const entry = permissionEntries.get(permission);
      if (entry) applyConfiguredPermissionState(entry, "granted_once");
    }
    for (const permission of configuredDisabledPermissions) {
      const entry = permissionEntries.get(permission);
      if (entry) applyConfiguredPermissionState(entry, "disabled");
    }
    for (const permission of configuredDeniedPermissions) {
      const entry = permissionEntries.get(permission);
      if (entry) applyConfiguredPermissionState(entry, "denied_once");
    }
    for (const permission of configuredDeniedPermanently) {
      const entry = permissionEntries.get(permission);
      if (entry) applyConfiguredPermissionState(entry, "denied_permanently");
    }
  };
  initializePermissionLedger();

  const permissionSnapshot = (entry: PermissionEntry): PermissionStatusDto => ({
    permission: entry.permission,
    tier: entry.tier,
    declared: entry.declared,
    state: entry.state,
    granted: entry.state === "granted" || entry.state === "granted_once",
    strikeCount: entry.strikeCount,
    precision: entry.precision,
    policyHash: entry.policyHash,
    updatedAt: entry.updatedAt,
  });
  const getPermissionDto = (permission: PermissionId): PermissionStatusDto => {
    const entry = permissionEntries.get(permission);
    if (!entry) throw validationError("Invalid permission id");
    return permissionSnapshot(entry);
  };
  const recordPermissionAudit = (
    permission: string,
    action: string,
    outcome: string,
    detail?: string,
  ): void => {
    const auditEntry: MockPermissionAuditEntry = {
      id: idFactory(),
      permission,
      action,
      outcome,
      createdAt: nowValue(),
    };
    if (detail !== undefined) auditEntry.detail = detail;
    permissionAudit.push(auditEntry);
  };
  const emitPermissionChanged = (permission: PermissionId): Promise<void> => {
    const entry = permissionEntries.get(permission);
    if (!entry) return Promise.resolve();
    return emitControl({
      type: "permissionChanged",
      permission,
      status: permissionSnapshot(entry),
      epoch: permissionEpoch,
    });
  };
  const consumeGestureWindow = (): boolean => {
    if (!permissionEnforceGesture) return true;
    if (lastGestureAt === null) return false;
    const current = nowMs();
    if (current - lastGestureAt > GESTURE_WINDOW_MS) {
      lastGestureAt = null;
      return false;
    }
    lastGestureAt = null;
    return true;
  };
  const ensureGesture = (permission?: string): void => {
    if (!permissionEnforceGesture) return;
    if (consumeGestureWindow()) return;
    if (permission) recordPermissionAudit(permission, "gesture", "required");
    throw new DaydreamError("USER_GESTURE_REQUIRED", "A recent user gesture is required", {
      status: 403,
    });
  };
  const triggerUserGesture = (): void => {
    lastGestureAt = nowMs();
  };

  type PromptOutcome = "granted" | "granted_once" | "denied" | "denied_once" | "denied_permanently";
  const promptPermission = async (
    permission: PermissionId,
    desiredPrecision?: LocationPermissionLevel,
  ): Promise<PromptOutcome> => {
    const entry = permissionEntries.get(permission);
    if (!entry) throw validationError("Invalid permission id");
    const handler = permissionPromptHandler;
    if (!handler) {
      if (entry.manualPrompt) {
        recordPermissionAudit(permission, "prompt", "manual");
        throw new DaydreamError(
          "PERMISSION_DENIED_BY_USER",
          "Permission requires an explicit grant",
          {
            status: 403,
          },
        );
      }
      return "granted";
    }
    let decision: MockPermissionPromptDecision;
    try {
      decision = await handler(permission, {
        permission,
        tier: entry.tier,
        desiredPrecision,
      });
    } catch (cause) {
      recordPermissionAudit(permission, "prompt", "error");
      if (cause instanceof DaydreamError) throw cause;
      throw new DaydreamError("INTERNAL_ERROR", "Permission prompt failed", {
        status: 500,
        cause,
      });
    }
    if (decision === true || decision === "granted") return "granted";
    if (decision === "granted_once") return "granted_once";
    if (decision === "denied_permanently") return "denied_permanently";
    if (decision === "denied_once") return "denied_once";
    return "denied";
  };
  const applyPromptOutcome = async (
    entry: PermissionEntry,
    outcome: PromptOutcome,
    desiredPrecision: LocationPermissionLevel | undefined,
    consumeOnce: boolean,
  ): Promise<void> => {
    if (outcome === "granted" || outcome === "granted_once") {
      entry.state = outcome;
      entry.strikeCount = 0;
      entry.manualPrompt = false;
      entry.disabledPrevious = null;
      if (entry.permission === "location" && desiredPrecision !== undefined) {
        entry.precision = minLocationPrecision(
          configuredLocationGrantPrecision,
          minLocationPrecision(configuredLocationLevel, desiredPrecision),
        );
      }
      entry.updatedAt = nowValue();
      permissionEpoch += 1;
      recordPermissionAudit(entry.permission, "prompt", outcome);
      const pending: Promise<void>[] = [emitPermissionChanged(entry.permission)];
      if (consumeOnce && outcome === "granted_once") {
        entry.state = "prompt";
        entry.manualPrompt = true;
        entry.updatedAt = nowValue();
        permissionEpoch += 1;
        recordPermissionAudit(entry.permission, "consume", "prompt");
        pending.push(emitPermissionChanged(entry.permission));
      }
      await Promise.all(pending);
      return;
    }
    let nextStrike: number;
    if (outcome === "denied_permanently") nextStrike = 2;
    else if (outcome === "denied_once")
      nextStrike = Math.max(1, Math.min(2, entry.strikeCount + 1));
    else nextStrike = Math.min(2, entry.strikeCount + 1);
    entry.strikeCount = nextStrike;
    entry.state = nextStrike >= 2 ? "denied_permanently" : "denied_once";
    entry.manualPrompt = false;
    entry.updatedAt = nowValue();
    permissionEpoch += 1;
    recordPermissionAudit(entry.permission, "prompt", entry.state);
    const pending: Promise<void>[] = [emitPermissionChanged(entry.permission)];
    pending.push(...applyPermissionResourceLockout(entry.permission));
    await Promise.all(pending);
    throw new DaydreamError(
      entry.state === "denied_permanently"
        ? "PERMISSION_DENIED_PERMANENTLY"
        : "PERMISSION_DENIED_ONCE",
      entry.state === "denied_permanently"
        ? "Permission is permanently denied"
        : "Permission was denied once",
      { status: 403 },
    );
  };
  const authorizePermission = async (
    permission: PermissionId,
    options: { consumeOnce?: boolean; desiredPrecision?: LocationPermissionLevel } = {},
  ): Promise<void> => {
    const entry = permissionEntries.get(permission);
    if (!entry) throw validationError("Invalid permission id");
    const consumeOnce = options.consumeOnce !== false;
    if (entry.state === "granted") return;
    if (entry.state === "granted_once") {
      if (consumeOnce) {
        entry.state = "prompt";
        entry.manualPrompt = true;
        entry.updatedAt = nowValue();
        permissionEpoch += 1;
        recordPermissionAudit(permission, "consume", "prompt");
        await emitPermissionChanged(permission);
      }
      return;
    }
    if (!entry.declared && entry.state === "not_declared") {
      recordPermissionAudit(permission, "use", "not_declared");
      throw new DaydreamError("CAPABILITY_NOT_DECLARED", "Permission is not declared", {
        status: 403,
      });
    }
    if (entry.state === "not_declared") {
      recordPermissionAudit(permission, "use", "not_declared");
      throw new DaydreamError("CAPABILITY_NOT_DECLARED", "Permission is not declared", {
        status: 403,
      });
    }
    if (entry.state === "disabled") {
      recordPermissionAudit(permission, "use", "disabled");
      throw new DaydreamError("PERMISSION_DENIED_BY_USER", "Permission is disabled", {
        status: 403,
      });
    }
    if (entry.state === "denied_permanently") {
      recordPermissionAudit(permission, "use", "denied_permanently");
      throw new DaydreamError("PERMISSION_DENIED_PERMANENTLY", "Permission is permanently denied", {
        status: 403,
      });
    }
    if (entry.state === "denied_once") {
      recordPermissionAudit(permission, "use", "denied_once");
      throw new DaydreamError("PERMISSION_DENIED_ONCE", "Permission was denied once", {
        status: 403,
      });
    }
    if (entry.state === "needs_reconsent") {
      recordPermissionAudit(permission, "use", "needs_reconsent");
      throw new DaydreamError("NEEDS_RECONSENT", "Permission requires re-consent", {
        status: 403,
      });
    }
    ensureGesture(permission);
    const outcome = await promptPermission(permission, options.desiredPrecision);
    await applyPromptOutcome(entry, outcome, options.desiredPrecision, consumeOnce);
  };
  const applyPermissionState = async (
    entry: PermissionEntry,
    nextState: PermissionGrantState,
    action: string,
    options: {
      strikeCount?: number;
      precision?: LocationPermissionLevel | null;
      policyHash?: string | null;
      manualPrompt?: boolean;
      disabledPrevious?: PermissionGrantState | null;
      sideEffects?: boolean;
    } = {},
  ): Promise<void> => {
    entry.state = nextState;
    if (options.strikeCount !== undefined) entry.strikeCount = options.strikeCount;
    if (options.precision !== undefined) entry.precision = options.precision;
    if (options.policyHash !== undefined) entry.policyHash = options.policyHash;
    if (options.manualPrompt !== undefined) entry.manualPrompt = options.manualPrompt;
    if (options.disabledPrevious !== undefined) {
      entry.disabledPrevious = options.disabledPrevious;
    }
    entry.updatedAt = nowValue();
    permissionEpoch += 1;
    recordPermissionAudit(entry.permission, action, nextState);
    const pending: Promise<void>[] = [emitPermissionChanged(entry.permission)];
    if (options.sideEffects !== false) {
      pending.push(...applyPermissionResourceLockout(entry.permission));
    }
    await Promise.all(pending);
  };

  const grantPermissionProgrammatically = async (
    permission: PermissionId,
    action: string,
  ): Promise<void> => {
    const entry = permissionEntries.get(permission);
    if (!entry) return;
    if (entry.state === "granted") return;
    await applyPermissionState(entry, "granted", action, {
      strikeCount: 0,
      manualPrompt: false,
      sideEffects: false,
    });
  };

  const permissionsController: MockPermissionsController = {
    get epoch(): number {
      return permissionEpoch;
    },
    get enforceGesture(): boolean {
      return permissionEnforceGesture;
    },
    openedSettings,
    audit: permissionAudit,
    get promptHandler(): MockPermissionPromptHandler | undefined {
      return permissionPromptHandler;
    },
    status(permission: PermissionId): PermissionStatusDto {
      return getPermissionDto(requirePermissionIdValue(permission));
    },
    triggerUserGesture,
    async grant(permission, options) {
      const id = requirePermissionIdValue(permission);
      const entry = permissionEntries.get(id);
      if (!entry) throw validationError("Invalid permission id");
      const opts: MockPermissionGrantOptions =
        options && typeof options === "object" ? options : {};
      const requestedPrecision =
        opts.precision ?? opts.desiredPrecision ?? enabledLocationPrecision(entry);
      await applyPermissionState(entry, "granted", "grant", {
        strikeCount: 0,
        precision: id === "location" ? requestedPrecision : undefined,
        manualPrompt: false,
        disabledPrevious: null,
        sideEffects: false,
      });
    },
    async grantOnce(permission, options) {
      const id = requirePermissionIdValue(permission);
      const entry = permissionEntries.get(id);
      if (!entry) throw validationError("Invalid permission id");
      const opts: MockPermissionGrantOptions =
        options && typeof options === "object" ? options : {};
      const requestedPrecision =
        opts.precision ?? opts.desiredPrecision ?? enabledLocationPrecision(entry);
      await applyPermissionState(entry, "granted_once", "grantOnce", {
        strikeCount: 0,
        precision: id === "location" ? requestedPrecision : undefined,
        manualPrompt: false,
        disabledPrevious: null,
        sideEffects: false,
      });
    },
    async revoke(permission) {
      const id = requirePermissionIdValue(permission);
      const entry = permissionEntries.get(id);
      if (!entry) throw validationError("Invalid permission id");
      const nextState: PermissionGrantState = entry.tier === "L1" ? "disabled" : "prompt";
      await applyPermissionState(entry, nextState, "revoke", {
        strikeCount: 0,
        manualPrompt: entry.tier !== "L1",
        disabledPrevious: entry.tier === "L1" ? "granted" : null,
        sideEffects: true,
      });
    },
    async deny(permission) {
      const id = requirePermissionIdValue(permission);
      const entry = permissionEntries.get(id);
      if (!entry) throw validationError("Invalid permission id");
      const nextStrike = Math.min(2, Math.max(0, entry.strikeCount) + 1);
      await applyPermissionState(
        entry,
        nextStrike >= 2 ? "denied_permanently" : "denied_once",
        "deny",
        {
          strikeCount: nextStrike,
          manualPrompt: false,
          sideEffects: true,
        },
      );
    },
    async setPolicyChanged(permission) {
      const id = requirePermissionIdValue(permission);
      const entry = permissionEntries.get(id);
      if (!entry) throw validationError("Invalid permission id");
      await applyPermissionState(entry, "needs_reconsent", "policyChanged", {
        strikeCount: 0,
        policyHash: `mock-policy-${permissionEpoch + 1}`,
        manualPrompt: false,
        sideEffects: true,
      });
    },
    async setDisabled(permission, disabled) {
      const id = requirePermissionIdValue(permission);
      if (typeof disabled !== "boolean") throw validationError("Invalid disabled flag");
      const entry = permissionEntries.get(id);
      if (!entry) throw validationError("Invalid permission id");
      if (disabled) {
        const previous = entry.state;
        await applyPermissionState(entry, "disabled", "disable", {
          manualPrompt: false,
          disabledPrevious: previous === "disabled" ? entry.disabledPrevious : previous,
          sideEffects: true,
        });
      } else if (entry.state === "disabled") {
        const restored =
          entry.disabledPrevious && entry.disabledPrevious !== "disabled"
            ? entry.disabledPrevious
            : entry.tier === "L1"
              ? "granted"
              : "prompt";
        await applyPermissionState(entry, restored, "disable", {
          manualPrompt: restored === "prompt" ? false : entry.manualPrompt,
          disabledPrevious: null,
          sideEffects: false,
        });
      }
    },
    setEnforceGesture(enabled: boolean): void {
      if (typeof enabled !== "boolean") throw validationError("Invalid gesture flag");
      permissionEnforceGesture = enabled;
      if (!enabled) lastGestureAt = null;
    },
    setPromptHandler(handler: MockPermissionPromptHandler | undefined): void {
      permissionPromptHandler = typeof handler === "function" ? handler : undefined;
    },
    reset(): void {
      initializePermissionLedger();
    },
  };
  function enabledLocationPrecision(entry: PermissionEntry): LocationPermissionLevel {
    return entry.precision ?? configuredLocationGrantPrecision;
  }

  // Vault state.
  let vaultEpoch = 1;
  let vaultProtectedUntil: number | null = null;
  const vaultEntries = new Map<string, MockVaultEntry>();
  let vaultTotalBytes = 0;
  const isProtectedVaultUnlocked = (): boolean => {
    if (vaultProtectedUntil === null) return false;
    if (nowMs() >= vaultProtectedUntil) {
      vaultProtectedUntil = null;
      return false;
    }
    return true;
  };
  const purgeExpiredVaultEntries = (): void => {
    const current = nowMs();
    for (const [key, entry] of Array.from(vaultEntries.entries())) {
      if (entry.expiresAt !== null && entry.expiresAt <= current) {
        vaultEntries.delete(key);
        vaultTotalBytes = Math.max(0, vaultTotalBytes - entry.plaintextBytes);
      }
    }
  };
  const ensureProtectedVaultUnlocked = async (): Promise<void> => {
    if (isProtectedVaultUnlocked()) {
      if (vaultProtectedUntil !== null) {
        vaultProtectedUntil = nowMs() + PROTECTED_UNLOCK_LEASE_MS;
      }
      return;
    }
    vaultProtectedUntil = null;
    if (!consumeGestureWindow() && permissionEnforceGesture) {
      throw new DaydreamError("VAULT_LOCKED", "Protected vault is locked", { status: 423 });
    }
    const handlerConfig = config.vault?.unlockHandler;
    let allowed = true;
    if (typeof handlerConfig === "function") {
      try {
        const result = await handlerConfig({ appSlug: mock.app.slug });
        allowed = result === true;
      } catch (cause) {
        throw new DaydreamError(
          "VAULT_VERIFICATION_FAILED",
          "Protected vault verification failed",
          { status: 403, cause },
        );
      }
    } else if (typeof handlerConfig === "boolean") {
      allowed = handlerConfig;
    }
    if (!allowed) {
      throw new DaydreamError("VAULT_VERIFICATION_FAILED", "Protected vault verification failed", {
        status: 403,
      });
    }
    vaultProtectedUntil = nowMs() + PROTECTED_UNLOCK_LEASE_MS;
  };
  const vaultController: MockVaultController = {
    store: vaultEntries,
    entries: vaultEntries,
    get vaultEpoch(): number {
      return vaultEpoch;
    },
    get protectedUnlocked(): boolean {
      return isProtectedVaultUnlocked();
    },
    get protectedUnlockUntil(): number | null {
      return isProtectedVaultUnlocked() ? vaultProtectedUntil : null;
    },
    shred(): { cleared: true; vaultEpoch: number } {
      vaultEntries.clear();
      vaultTotalBytes = 0;
      vaultEpoch += 1;
      vaultProtectedUntil = null;
      return { cleared: true as const, vaultEpoch };
    },
    lockProtected(): void {
      vaultProtectedUntil = null;
    },
    reset(): void {
      vaultEntries.clear();
      vaultTotalBytes = 0;
      vaultEpoch = 1;
      vaultProtectedUntil = null;
    },
  };

  // Media state.
  const mediaStreams = new Map<string, MockMediaStreamInfo>();
  const mediaSequence = new Map<string, { audio: number; video: number }>();
  const mediaAudioFrames: MockMediaController["audioFrames"] = [];
  const mediaVideoFrames: MockMediaController["videoFrames"] = [];
  const mediaController: MockMediaController = {
    streams: mediaStreams,
    audioFrames: mediaAudioFrames,
    videoFrames: mediaVideoFrames,
    async pushAudioFrame(streamId, pcm, sampleRate) {
      const stream = mediaStreams.get(streamId);
      if (!stream) throw notFoundError("Media stream not found");
      if (stream.kind !== "microphone") {
        throw validationError("Media stream is not a microphone");
      }
      const samples = pcm instanceof Float32Array ? new Float32Array(pcm) : Float32Array.from(pcm);
      const rate = sampleRate ?? stream.sampleRate ?? 16000;
      if (typeof rate !== "number" || !Number.isInteger(rate) || rate < 8000 || rate > 48000) {
        throw validationError("Invalid microphone sample rate");
      }
      const sequence = mediaSequence.get(streamId) ?? { audio: 0, video: 0 };
      const seq = sequence.audio;
      sequence.audio += 1;
      mediaSequence.set(streamId, sequence);
      mediaAudioFrames.push({
        streamId,
        sampleRate: rate,
        samples: samples.length,
        seq,
      });
      await emitControl({
        type: "mediaAudioFrame",
        streamId,
        sampleRate: rate,
        channels: 1,
        pcm: samples,
        seq,
      });
    },
    async pushVideoFrame(streamId, frame, options) {
      const stream = mediaStreams.get(streamId);
      if (!stream) throw notFoundError("Media stream not found");
      if (stream.kind === "microphone") {
        throw validationError("Media stream is not a video source");
      }
      const bytes =
        frame instanceof Uint8Array
          ? new Uint8Array(frame)
          : frame instanceof ArrayBuffer
            ? new Uint8Array(frame)
            : Uint8Array.from(frame);
      const width = options?.width ?? stream.width ?? 640;
      const height = options?.height ?? stream.height ?? 480;
      if (
        !Number.isInteger(width) ||
        width < 1 ||
        width > 1920 ||
        !Number.isInteger(height) ||
        height < 1 ||
        height > 1920
      ) {
        throw validationError("Invalid video frame dimensions");
      }
      const mimeType = options?.mimeType ?? "image/jpeg";
      if (mimeType !== "image/jpeg" && mimeType !== "image/webp") {
        throw validationError("Invalid video frame mimeType");
      }
      const sequence = mediaSequence.get(streamId) ?? { audio: 0, video: 0 };
      const seq = sequence.video;
      sequence.video += 1;
      mediaSequence.set(streamId, sequence);
      mediaVideoFrames.push({
        streamId,
        mimeType,
        width,
        height,
        bytes: bytes.byteLength,
        seq,
      });
      await emitControl({
        type: "mediaVideoFrame",
        streamId,
        mimeType,
        width,
        height,
        frame: bytes,
        seq,
      });
    },
    reset(): void {
      mediaStreams.clear();
      mediaSequence.clear();
      mediaAudioFrames.length = 0;
      mediaVideoFrames.length = 0;
    },
  };

  // Audio state.
  let foregroundAudioMuted = config.audio?.muted === true;
  let foregroundAudioAllowed = config.audio?.allowed !== false;
  let foregroundAudioPlaying = false;
  let foregroundAudioTitle: string | null = null;
  let backgroundAudioActive = false;
  let backgroundAudioPlaying = false;
  let backgroundAudioPositionSec = 0;
  let backgroundAudioDurationSec = 0;
  let backgroundAudioTitle: string | null = null;
  let backgroundAudioSubtitle: string | null = null;
  let backgroundAudioStoppedReason: string | undefined;
  let backgroundAudioSourceMime: string | null = null;
  let backgroundAudioSourceBytes: Uint8Array | null = null;
  let backgroundAudioLoop = false;
  const backgroundAudioSnapshot = (): MockBackgroundAudioSnapshot => ({
    active: backgroundAudioActive,
    playing: backgroundAudioPlaying,
    durationSec: backgroundAudioDurationSec,
    positionSec: backgroundAudioPositionSec,
    title: backgroundAudioTitle,
    subtitle: backgroundAudioSubtitle,
    stoppedReason: backgroundAudioStoppedReason,
    sourceMimeType: backgroundAudioSourceMime,
    sourceBytes: backgroundAudioSourceBytes,
  });
  const emitBackgroundAudioState = (extra?: {
    ended?: boolean;
    stoppedReason?: string;
  }): Promise<void> => {
    const event: Record<string, unknown> = {
      type: "backgroundAudioState",
      active: backgroundAudioActive,
      playing: backgroundAudioPlaying,
      positionSec: backgroundAudioPositionSec,
      durationSec: backgroundAudioDurationSec,
      title: backgroundAudioTitle,
    };
    if (extra?.ended === true) event.ended = true;
    const stoppedReason = extra?.stoppedReason ?? backgroundAudioStoppedReason;
    if (stoppedReason !== undefined) event.stoppedReason = stoppedReason;
    return emitControl(event);
  };
  const backgroundAudioController: MockBackgroundAudioController = {
    get active(): boolean {
      return backgroundAudioActive;
    },
    get playing(): boolean {
      return backgroundAudioPlaying;
    },
    get durationSec(): number {
      return backgroundAudioDurationSec;
    },
    get positionSec(): number {
      return backgroundAudioPositionSec;
    },
    get title(): string | null {
      return backgroundAudioTitle;
    },
    get subtitle(): string | null {
      return backgroundAudioSubtitle;
    },
    get stoppedReason(): string | undefined {
      return backgroundAudioStoppedReason;
    },
    get sourceMimeType(): string | null {
      return backgroundAudioSourceMime;
    },
    get sourceBytes(): Uint8Array | null {
      return backgroundAudioSourceBytes;
    },
    snapshot: backgroundAudioSnapshot,
    async finish(): Promise<void> {
      backgroundAudioPlaying = false;
      backgroundAudioActive = false;
      backgroundAudioPositionSec = backgroundAudioDurationSec;
      await emitBackgroundAudioState({ ended: true });
    },
  };
  const audioController: MockAudioController = {
    [AUDIO_KEYS.bg]: backgroundAudioController,
    backgroundPlayback: backgroundAudioController,
    get muted(): boolean {
      return foregroundAudioMuted;
    },
    get allowed(): boolean {
      return foregroundAudioAllowed;
    },
    get playing(): boolean {
      return foregroundAudioPlaying;
    },
    get title(): string | null {
      return foregroundAudioTitle;
    },
    async setMuted(muted: boolean, action?: "pause" | "resume" | "stop"): Promise<void> {
      foregroundAudioMuted = muted;
      if (action === "pause" || action === "stop") foregroundAudioPlaying = false;
      else if (action === "resume") foregroundAudioPlaying = true;
      const event: Record<string, unknown> = { type: "audioControl", muted };
      if (action !== undefined) event.action = action;
      await emitControl(event);
    },
    setAllowed(allowed: boolean): void {
      foregroundAudioAllowed = allowed;
    },
    async sendControl(event: MockAudioControlInput): Promise<void> {
      foregroundAudioMuted = event.muted;
      if (event.action === "pause" || event.action === "stop") foregroundAudioPlaying = false;
      else if (event.action === "resume") foregroundAudioPlaying = true;
      const payload: Record<string, unknown> = { type: "audioControl", muted: event.muted };
      if (event.action !== undefined) payload.action = event.action;
      await emitControl(payload);
    },
    reset(): void {
      foregroundAudioMuted = config.audio?.muted === true;
      foregroundAudioAllowed = config.audio?.allowed !== false;
      foregroundAudioPlaying = false;
      foregroundAudioTitle = null;
      backgroundAudioActive = false;
      backgroundAudioPlaying = false;
      backgroundAudioPositionSec = 0;
      backgroundAudioDurationSec = 0;
      backgroundAudioTitle = null;
      backgroundAudioSubtitle = null;
      backgroundAudioStoppedReason = undefined;
      backgroundAudioSourceMime = null;
      backgroundAudioSourceBytes = null;
      backgroundAudioLoop = false;
    },
  };

  // Notifications state.
  const notificationSent: MockNotificationRecord[] = [];
  const scheduledNotifications = new Map<string, MockScheduledNotification>();
  const notificationTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const notificationRateTimestamps: number[] = [];
  function clearNotificationTimers(): void {
    for (const timer of notificationTimers.values()) clearTimeout(timer);
    notificationTimers.clear();
    scheduledNotifications.clear();
  }
  const notificationsController: MockNotificationsController = {
    sent: notificationSent,
    delivered: notificationSent,
    deliveries: notificationSent,
    history: notificationSent,
    scheduled: scheduledNotifications,
    timers: notificationTimers,
    reset(): void {
      clearNotificationTimers();
      notificationSent.length = 0;
      notificationRateTimestamps.length = 0;
    },
  };

  // Clipboard, display, location and haptics state.
  let clipboardTextValue = config.clipboard?.text ?? "";
  let clipboardReadCount = 0;
  const clipboardController: MockClipboardController = {
    get text(): string {
      return clipboardTextValue;
    },
    set text(value: string) {
      clipboardTextValue = value;
    },
    get readCount(): number {
      return clipboardReadCount;
    },
    set readCount(value: number) {
      clipboardReadCount = value;
    },
    get reads(): number {
      return clipboardReadCount;
    },
    reset(): void {
      clipboardTextValue = "";
      clipboardReadCount = 0;
    },
  };
  let displayActive = false;
  const displayController: MockDisplayController = {
    get active(): boolean {
      return displayActive;
    },
    reset(): void {
      displayActive = false;
    },
  };
  const defaultLocationLatitude =
    typeof config.location?.latitude === "number" ? config.location.latitude : 31.2304;
  const defaultLocationLongitude =
    typeof config.location?.longitude === "number" ? config.location.longitude : 121.4737;
  const defaultLocationAccuracy =
    typeof config.location?.accuracyMeters === "number" ? config.location.accuracyMeters : 12;
  const locationState = {
    latitude: defaultLocationLatitude,
    longitude: defaultLocationLongitude,
    accuracyMeters: defaultLocationAccuracy,
  };
  const locationRequests: MockLocationRequestRecord[] = [];
  const locationController: MockLocationController = {
    get latitude(): number {
      return locationState.latitude;
    },
    set latitude(value: number) {
      locationState.latitude = value;
    },
    get longitude(): number {
      return locationState.longitude;
    },
    set longitude(value: number) {
      locationState.longitude = value;
    },
    get accuracyMeters(): number {
      return locationState.accuracyMeters;
    },
    set accuracyMeters(value: number) {
      locationState.accuracyMeters = value;
    },
    requests: locationRequests,
    reset(): void {
      locationRequests.length = 0;
      locationState.latitude = defaultLocationLatitude;
      locationState.longitude = defaultLocationLongitude;
      locationState.accuracyMeters = defaultLocationAccuracy;
    },
  };
  const hapticTriggers: MockHapticKind[] = [];
  const hapticTimestamps: number[] = [];
  const hapticsController: MockHapticsController = {
    triggers: hapticTriggers,
    reset(): void {
      hapticTriggers.length = 0;
      hapticTimestamps.length = 0;
    },
  };

  function applyPermissionResourceLockout(permission: PermissionId): Promise<void>[] {
    const pending: Promise<void>[] = [];
    if (permission === "media.microphone" || permission === "media.camera") {
      const kinds: readonly MockMediaStreamKind[] =
        permission === "media.microphone" ? ["microphone"] : ["camera", "screen"];
      for (const stream of mediaStreams.values()) {
        if (!kinds.includes(stream.kind)) continue;
        if (stream.state === "ended" || stream.state === "revoked") continue;
        stream.state = "revoked";
        pending.push(
          emitControl({
            type: "mediaStreamState",
            streamId: stream.streamId,
            kind: stream.kind,
            state: "revoked",
          }),
        );
      }
    }
    if (permission === "audio.background") {
      if (backgroundAudioActive || backgroundAudioPlaying) {
        backgroundAudioActive = false;
        backgroundAudioPlaying = false;
        backgroundAudioStoppedReason = "permission_revoked";
        pending.push(emitBackgroundAudioState({ stoppedReason: "permission_revoked" }));
      }
    }
    if (permission === "notifications") {
      clearNotificationTimers();
    }
    if (permission === "storage.vault") {
      vaultProtectedUntil = null;
    }
    if (permission === "display.wakeLock") {
      displayActive = false;
    }
    return pending;
  }

  const requireMockDisplayText = (value: unknown, maxLength: number, label: string): string => {
    if (typeof value !== "string") throw validationError(`Invalid ${label}`);
    if (CONTROL_CHAR_PATTERN.test(value)) throw validationError(`Invalid ${label}`);
    const trimmed = value.trim();
    if (trimmed.length < 1 || trimmed.length > maxLength) {
      throw validationError(`Invalid ${label}`);
    }
    if (DISPLAY_EMOJI_PATTERN.test(trimmed)) throw validationError(`Invalid ${label}`);
    return trimmed;
  };
  const truncateClipboardText = (text: string, maxBytes: number): string => {
    const encoder = new TextEncoder();
    if (encoder.encode(text).byteLength <= maxBytes) return text;
    let result = "";
    let total = 0;
    for (const character of text) {
      const size = encoder.encode(character).byteLength;
      if (total + size > maxBytes) break;
      result += character;
      total += size;
    }
    return result;
  };

  // Vault RPC helpers.
  const VAULT_KEY_PATTERN = /^[A-Za-z0-9_:.-]{1,128}$/;
  const requireVaultKeyArg = (value: unknown): string => {
    if (
      typeof value !== "string" ||
      !VAULT_KEY_PATTERN.test(value) ||
      value === "." ||
      value === ".."
    ) {
      throw validationError("Invalid vault key");
    }
    return value;
  };
  const parseVaultTierArg = (value: unknown): "standard" | "protected" | undefined => {
    if (value === undefined) return undefined;
    if (value === "standard" || value === "protected") return value;
    throw validationError("Invalid vault tier");
  };
  const vaultQuotaError = (message = "Vault quota exceeded"): DaydreamError =>
    new DaydreamError("VAULT_QUOTA_EXCEEDED", message, { status: 413, retryable: false });
  const handleVaultGet = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const key = requireVaultKeyArg(args.key);
    const requestedTier = parseVaultTierArg(args.tier);
    await authorizePermission("storage.vault");
    purgeExpiredVaultEntries();
    const existing = vaultEntries.get(key);
    if (requestedTier === "protected" || existing?.tier === "protected") {
      await ensureProtectedVaultUnlocked();
    }
    if (!existing) {
      return { value: null, version: 0, tier: null, updatedAt: null, expiresAt: null };
    }
    return {
      value: cloneData(existing.value),
      version: existing.version,
      tier: existing.tier,
      updatedAt: existing.updatedAt,
      expiresAt: existing.expiresAt,
    };
  };
  const handleVaultSet = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const key = requireVaultKeyArg(args.key);
    const tier = parseVaultTierArg(args.tier) ?? "standard";
    if (args.ifAbsent !== undefined && typeof args.ifAbsent !== "boolean") {
      throw validationError("Invalid ifAbsent flag");
    }
    const ifAbsent = args.ifAbsent === true;
    let expectedVersion: number | undefined;
    if (args.expectedVersion !== undefined) {
      if (
        typeof args.expectedVersion !== "number" ||
        !Number.isInteger(args.expectedVersion) ||
        args.expectedVersion < 0
      ) {
        throw validationError("Invalid expected version");
      }
      expectedVersion = args.expectedVersion;
    }
    if (ifAbsent && expectedVersion !== undefined) {
      throw validationError("ifAbsent cannot be combined with expectedVersion");
    }
    let ttlMs: number | undefined;
    if (args.ttlMs !== undefined) {
      if (
        typeof args.ttlMs !== "number" ||
        !Number.isInteger(args.ttlMs) ||
        args.ttlMs < 1000 ||
        args.ttlMs > 315360000000
      ) {
        throw validationError("Invalid vault TTL");
      }
      ttlMs = args.ttlMs;
    }
    const value = args.value;
    let serialized: string | undefined;
    try {
      serialized = JSON.stringify(value);
    } catch {
      throw validationError("Vault value is not JSON serializable");
    }
    if (serialized === undefined) throw validationError("Vault value is not JSON serializable");
    const plaintextBytes = new TextEncoder().encode(serialized).byteLength;
    if (plaintextBytes > MAX_VAULT_ENTRY_BYTES) {
      throw vaultQuotaError("Vault entry exceeds the size limit");
    }
    await authorizePermission("storage.vault");
    purgeExpiredVaultEntries();
    const existing = vaultEntries.get(key);
    if (tier === "protected" || existing?.tier === "protected") {
      await ensureProtectedVaultUnlocked();
    }
    if (ifAbsent && existing) throw conflictVersion(existing.version, 0);
    const currentVersion = existing?.version ?? 0;
    if (expectedVersion !== undefined && currentVersion !== expectedVersion) {
      throw conflictVersion(currentVersion, expectedVersion);
    }
    if (!existing && vaultEntries.size >= MAX_VAULT_KEYS) {
      throw vaultQuotaError("Vault key quota exceeded");
    }
    const nextTotal = vaultTotalBytes - (existing?.plaintextBytes ?? 0) + plaintextBytes;
    if (nextTotal > MAX_VAULT_TOTAL_BYTES) {
      throw vaultQuotaError("Vault storage quota exceeded");
    }
    const version = currentVersion + 1;
    const updatedAt = nowValue();
    const expiresAt = ttlMs !== undefined ? nowMsInt() + ttlMs : null;
    vaultEntries.set(key, {
      key,
      tier,
      version,
      plaintextBytes,
      updatedAt,
      expiresAt,
      value: cloneData(value),
    });
    vaultTotalBytes = nextTotal;
    return { key, version, tier, plaintextBytes, updatedAt, expiresAt };
  };
  const handleVaultDelete = async (
    args: Record<string, unknown>,
  ): Promise<{ deleted: boolean }> => {
    const key = requireVaultKeyArg(args.key);
    parseVaultTierArg(args.tier);
    let expectedVersion: number | undefined;
    if (args.expectedVersion !== undefined) {
      if (
        typeof args.expectedVersion !== "number" ||
        !Number.isInteger(args.expectedVersion) ||
        args.expectedVersion < 1
      ) {
        throw validationError("Invalid expected version");
      }
      expectedVersion = args.expectedVersion;
    }
    await authorizePermission("storage.vault");
    purgeExpiredVaultEntries();
    const existing = vaultEntries.get(key);
    if (existing?.tier === "protected") {
      await ensureProtectedVaultUnlocked();
    }
    if (!existing) {
      if (expectedVersion !== undefined) throw conflictVersion(0, expectedVersion);
      return { deleted: false };
    }
    if (expectedVersion !== undefined && existing.version !== expectedVersion) {
      throw conflictVersion(existing.version, expectedVersion);
    }
    vaultEntries.delete(key);
    vaultTotalBytes = Math.max(0, vaultTotalBytes - existing.plaintextBytes);
    return { deleted: true };
  };
  const handleVaultList = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    let prefix = "";
    const rawPrefix = args.prefix;
    if (rawPrefix !== undefined) {
      if (typeof rawPrefix !== "string" || rawPrefix.length > 128) {
        throw validationError("Invalid vault prefix");
      }
      prefix = rawPrefix;
    }
    const tier = parseVaultTierArg(args.tier);
    let limit = 100;
    if (args.limit !== undefined) {
      if (
        typeof args.limit !== "number" ||
        !Number.isInteger(args.limit) ||
        args.limit < 1 ||
        args.limit > 200
      ) {
        throw validationError("Invalid vault list limit");
      }
      limit = args.limit;
    }
    let afterKey: string | undefined;
    const rawCursor = args.cursor;
    if (rawCursor !== undefined) {
      if (typeof rawCursor !== "string" || rawCursor.length > 256) {
        throw validationError("Invalid vault cursor");
      }
      const decoded = decodeBase64Url(rawCursor);
      requireVaultKeyArg(decoded);
      afterKey = decoded;
    }
    await authorizePermission("storage.vault");
    purgeExpiredVaultEntries();
    const filtered = Array.from(vaultEntries.values())
      .filter((entry) => (prefix ? entry.key.startsWith(prefix) : true))
      .filter((entry) => (tier ? entry.tier === tier : true))
      .filter((entry) => (afterKey ? entry.key > afterKey : true))
      .sort((left, right) => (left.key < right.key ? -1 : left.key > right.key ? 1 : 0));
    const page = filtered.slice(0, limit);
    const hasMore = filtered.length > limit;
    const last = page[page.length - 1];
    return {
      items: page.map((entry) => ({
        key: entry.key,
        tier: entry.tier,
        version: entry.version,
        plaintextBytes: entry.plaintextBytes,
        updatedAt: entry.updatedAt,
        expiresAt: entry.expiresAt,
      })),
      hasMore,
      nextCursor: hasMore && last ? encodeBase64Url(last.key) : null,
    };
  };
  const handleVaultStats = async (): Promise<Record<string, unknown>> => {
    await authorizePermission("storage.vault");
    purgeExpiredVaultEntries();
    return {
      keyCount: vaultEntries.size,
      totalPlaintextBytes: vaultTotalBytes,
      maxKeys: MAX_VAULT_KEYS,
      maxTotalBytes: MAX_VAULT_TOTAL_BYTES,
      maxEntryBytes: MAX_VAULT_ENTRY_BYTES,
      protectedUnlocked: isProtectedVaultUnlocked(),
      vaultEpoch,
    };
  };

  // Media RPC helpers.
  const handleMediaCapturePhoto = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const facingMode = args.facingMode === undefined ? "user" : args.facingMode;
    if (facingMode !== "user" && facingMode !== "environment") {
      throw validationError("Invalid facing mode");
    }
    const maxDimension = args.maxDimension === undefined ? 1280 : args.maxDimension;
    if (
      typeof maxDimension !== "number" ||
      !Number.isInteger(maxDimension) ||
      maxDimension < 320 ||
      maxDimension > 2560
    ) {
      throw validationError("Invalid photo maxDimension");
    }
    const quality = args.quality === undefined ? 0.86 : args.quality;
    if (
      typeof quality !== "number" ||
      !Number.isFinite(quality) ||
      quality < 0.5 ||
      quality > 0.95
    ) {
      throw validationError("Invalid photo quality");
    }
    let mimeType: "image/webp" | "image/jpeg" = "image/webp";
    const rawPhotoMime = args.mimeType;
    if (rawPhotoMime === "image/jpeg") mimeType = "image/jpeg";
    else if (rawPhotoMime !== undefined && rawPhotoMime !== "image/webp") {
      throw validationError("Invalid photo mimeType");
    }
    ensureGesture("media.capturePhoto");
    const width = maxDimension;
    const height = Math.max(1, Math.round(maxDimension * 0.75));
    const bytes = new Uint8Array(256);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = (index * 31 + maxDimension) & 0xff;
    }
    const handle = createHandle({
      name: mimeType === "image/jpeg" ? "capture.jpg" : "capture.webp",
      mimeType,
      blob: new Blob([toArrayBuffer(bytes)], { type: mimeType }),
      lastModified: nowMsInt(),
    });
    return {
      handleId: handle.handleId,
      width,
      height,
      sizeBytes: handle.sizeBytes,
      mimeType,
    };
  };
  const handleMediaRecordAudioClip = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const maxDurationSec = args.maxDurationSec === undefined ? 30 : args.maxDurationSec;
    if (
      typeof maxDurationSec !== "number" ||
      !Number.isInteger(maxDurationSec) ||
      maxDurationSec < 5 ||
      maxDurationSec > 120
    ) {
      throw validationError("Invalid audio clip duration");
    }
    ensureGesture("media.recordAudioClip");
    const durationMs = maxDurationSec * 1000;
    const byteCount = Math.max(512, Math.min(65536, maxDurationSec * 64));
    const bytes = new Uint8Array(byteCount);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = (index * 13 + maxDurationSec) & 0xff;
    }
    const handle = createHandle({
      name: "clip.webm",
      mimeType: "audio/webm",
      blob: new Blob([toArrayBuffer(bytes)], { type: "audio/webm" }),
      lastModified: nowMsInt(),
    });
    return {
      handleId: handle.handleId,
      durationMs,
      sizeBytes: handle.sizeBytes,
      mimeType: "audio/webm",
    };
  };
  const handleMediaCaptureScreen = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const maxWidth = args.maxWidth === undefined ? 1280 : args.maxWidth;
    if (
      typeof maxWidth !== "number" ||
      !Number.isInteger(maxWidth) ||
      maxWidth < 640 ||
      maxWidth > 1920
    ) {
      throw validationError("Invalid screen capture width");
    }
    const maxFps = args.maxFps === undefined ? 5 : args.maxFps;
    if (typeof maxFps !== "number" || !Number.isInteger(maxFps) || maxFps < 1 || maxFps > 15) {
      throw validationError("Invalid screen capture fps");
    }
    ensureGesture("media.captureScreen");
    const streamId = idFactory();
    const width = maxWidth;
    const height = Math.max(1, Math.round(maxWidth * 0.5625));
    mediaStreams.set(streamId, { streamId, kind: "screen", state: "active", width, height });
    mediaSequence.set(streamId, { audio: 0, video: 0 });
    return { streamId, width, height };
  };
  const handleMediaOpenStream = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const kind = args.kind;
    if (kind !== "microphone" && kind !== "camera") {
      throw validationError("Invalid media stream kind");
    }
    if (
      args.sampleRate !== undefined &&
      args.sampleRate !== 8000 &&
      args.sampleRate !== 16000 &&
      args.sampleRate !== 24000 &&
      args.sampleRate !== 48000
    ) {
      throw validationError("Invalid microphone sample rate");
    }
    if (
      args.facingMode !== undefined &&
      args.facingMode !== "user" &&
      args.facingMode !== "environment"
    ) {
      throw validationError("Invalid camera facing mode");
    }
    if (
      args.maxWidth !== undefined &&
      (typeof args.maxWidth !== "number" ||
        !Number.isInteger(args.maxWidth) ||
        args.maxWidth < 160 ||
        args.maxWidth > 1280)
    ) {
      throw validationError("Invalid camera width");
    }
    if (
      args.maxHeight !== undefined &&
      (typeof args.maxHeight !== "number" ||
        !Number.isInteger(args.maxHeight) ||
        args.maxHeight < 120 ||
        args.maxHeight > 720)
    ) {
      throw validationError("Invalid camera height");
    }
    if (
      args.maxFps !== undefined &&
      (typeof args.maxFps !== "number" ||
        !Number.isInteger(args.maxFps) ||
        args.maxFps < 1 ||
        args.maxFps > 30)
    ) {
      throw validationError("Invalid camera fps");
    }
    const streamId = idFactory();
    if (kind === "microphone") {
      await authorizePermission("media.microphone");
      const sampleRate = typeof args.sampleRate === "number" ? args.sampleRate : 16000;
      mediaStreams.set(streamId, {
        streamId,
        kind: "microphone",
        state: "active",
        sampleRate,
      });
      mediaSequence.set(streamId, { audio: 0, video: 0 });
      return { streamId, kind: "microphone", sampleRate };
    }
    await authorizePermission("media.camera");
    const width = typeof args.maxWidth === "number" ? args.maxWidth : 640;
    const height = typeof args.maxHeight === "number" ? args.maxHeight : 480;
    mediaStreams.set(streamId, {
      streamId,
      kind: "camera",
      state: "active",
      width,
      height,
    });
    mediaSequence.set(streamId, { audio: 0, video: 0 });
    return { streamId, kind: "camera", width, height };
  };
  const handleMediaCloseStream = async (args: Record<string, unknown>): Promise<boolean> => {
    const streamId = args.streamId;
    if (typeof streamId !== "string" || streamId.length === 0) {
      throw validationError("Invalid media stream id");
    }
    const stream = mediaStreams.get(streamId);
    if (!stream) throw notFoundError("Media stream not found");
    if (stream.state !== "ended") {
      stream.state = "ended";
      await emitControl({
        type: "mediaStreamState",
        streamId,
        kind: stream.kind,
        state: "ended",
      });
    }
    return true;
  };

  // Audio RPC helpers.
  const handleAudioSetState = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const playing = args.playing;
    if (typeof playing !== "boolean") throw validationError("Invalid playing flag");
    const titleInput = args.title;
    if (titleInput !== undefined && (typeof titleInput !== "string" || titleInput.length > 80)) {
      throw validationError("Invalid audio title");
    }
    await authorizePermission("audio.playback");
    foregroundAudioPlaying = playing;
    if (typeof titleInput === "string") foregroundAudioTitle = titleInput;
    return { muted: foregroundAudioMuted, allowed: foregroundAudioAllowed };
  };
  const handleAudioBackgroundSetSource = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const sourceType = args.sourceType;
    const title = requireMockDisplayText(args.title, 80, "audio title");
    const subtitle =
      args.subtitle === undefined
        ? null
        : requireMockDisplayText(args.subtitle, 120, "audio subtitle");
    if (args.autoplay !== undefined && typeof args.autoplay !== "boolean") {
      throw validationError("Invalid audio autoplay flag");
    }
    if (args.loop !== undefined && typeof args.loop !== "boolean") {
      throw validationError("Invalid audio loop flag");
    }
    const autoplay = args.autoplay !== false;
    const loop = args.loop === true;
    let bytes: Uint8Array = new Uint8Array(0);
    let mimeType = "";
    if (sourceType === "handle") {
      const handleId = args.handleId;
      if (typeof handleId !== "string") throw validationError("Invalid audio handle");
      const handle = handles.get(handleId);
      if (!handle) throw notFoundError("Audio handle not found");
      if (handle.sizeBytes <= 0 || handle.sizeBytes > MAX_AUDIO_SOURCE_BYTES) {
        throw validationError("Invalid audio handle size");
      }
      await authorizePermission("audio.background");
      bytes = new Uint8Array(await handle.blob.arrayBuffer());
      mimeType = handle.mimeType;
    } else if (sourceType === "blob") {
      const rawBlob = args.blob;
      if (typeof Blob === "undefined" || !(rawBlob instanceof Blob)) {
        throw validationError("Invalid audio blob");
      }
      const blob = rawBlob as Blob;
      if (blob.size <= 0 || blob.size > MAX_AUDIO_SOURCE_BYTES) {
        throw validationError("Invalid audio blob size");
      }
      const mimeInput = args.mimeType;
      if (typeof mimeInput !== "string" || !AUDIO_MIMES.includes(mimeInput)) {
        throw validationError("Invalid audio mimeType");
      }
      await authorizePermission("audio.background");
      bytes = new Uint8Array(await blob.arrayBuffer());
      mimeType = mimeInput;
    } else {
      throw validationError("Invalid audio source type");
    }
    backgroundAudioActive = true;
    backgroundAudioPlaying = autoplay;
    backgroundAudioPositionSec = 0;
    backgroundAudioTitle = title;
    backgroundAudioSubtitle = subtitle;
    backgroundAudioStoppedReason = undefined;
    backgroundAudioSourceMime = mimeType;
    backgroundAudioSourceBytes = bytes;
    backgroundAudioLoop = loop;
    backgroundAudioDurationSec = Math.max(1, Math.ceil(bytes.byteLength / 16000));
    await emitBackgroundAudioState();
    return {
      playing: backgroundAudioPlaying,
      durationSec: backgroundAudioDurationSec,
      positionSec: backgroundAudioPositionSec,
      title,
    };
  };
  const handleAudioBackgroundControl = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const action = args.action;
    if (action !== "play" && action !== "pause" && action !== "stop" && action !== "seek") {
      throw validationError("Invalid background audio action");
    }
    let positionSec: number | undefined;
    const rawPosition = args.positionSec;
    if (rawPosition !== undefined) {
      if (
        typeof rawPosition !== "number" ||
        !Number.isFinite(rawPosition) ||
        rawPosition < 0 ||
        rawPosition > 86400
      ) {
        throw validationError("Invalid background audio position");
      }
      positionSec = rawPosition;
    }
    if (action === "seek" && positionSec === undefined) {
      throw validationError("Background audio position is required");
    }
    await authorizePermission("audio.background");
    if (action === "play") {
      if (!backgroundAudioSourceBytes) {
        throw validationError("No background audio source is loaded");
      }
      backgroundAudioActive = true;
      backgroundAudioPlaying = true;
      backgroundAudioStoppedReason = undefined;
    } else if (action === "pause") {
      backgroundAudioPlaying = false;
    } else if (action === "stop") {
      backgroundAudioPlaying = false;
      backgroundAudioActive = false;
      backgroundAudioPositionSec = 0;
      backgroundAudioStoppedReason = undefined;
    } else {
      if (!backgroundAudioSourceBytes) {
        throw validationError("No background audio source is loaded");
      }
      backgroundAudioPositionSec = positionSec ?? 0;
    }
    if (
      backgroundAudioLoop &&
      action === "play" &&
      backgroundAudioPositionSec >= backgroundAudioDurationSec
    ) {
      backgroundAudioPositionSec = 0;
    }
    await emitBackgroundAudioState();
    return {
      playing: backgroundAudioPlaying,
      durationSec: backgroundAudioDurationSec,
      positionSec: backgroundAudioPositionSec,
      active: backgroundAudioActive,
    };
  };
  const handleAudioBackgroundStatus = async (): Promise<Record<string, unknown>> => {
    await authorizePermission("audio.background");
    return {
      active: backgroundAudioActive,
      playing: backgroundAudioPlaying,
      durationSec: backgroundAudioDurationSec,
      positionSec: backgroundAudioPositionSec,
      title: backgroundAudioTitle,
      subtitle: backgroundAudioSubtitle,
    };
  };

  // Notifications RPC helpers.
  const prefixNotificationTitle = (title: string): string => {
    const appName =
      typeof mock.app.name === "string" && mock.app.name.length > 0 ? mock.app.name : mock.app.slug;
    return `[${appName}] ${title}`;
  };
  const enforceNotificationRate = (): void => {
    const current = nowMs();
    while (
      notificationRateTimestamps.length > 0 &&
      current - (notificationRateTimestamps[0] ?? 0) >= NOTIFICATION_RATE_WINDOW_MS
    ) {
      notificationRateTimestamps.shift();
    }
    if (notificationRateTimestamps.length >= NOTIFICATION_RATE_LIMIT) {
      const oldest = notificationRateTimestamps[0] ?? current;
      const retryAfterMs = Math.max(1, oldest + NOTIFICATION_RATE_WINDOW_MS - current);
      throw new DaydreamError("NOTIFICATION_RATE_LIMITED", "Notification rate limit exceeded", {
        status: 429,
        retryAfterMs,
      });
    }
  };
  const requireNotificationTag = (value: unknown): string | null => {
    if (value === undefined) return null;
    if (typeof value !== "string" || !NOTIFICATION_TAG_PATTERN.test(value)) {
      throw validationError("Invalid notification tag");
    }
    return value;
  };
  function fireScheduledNotification(id: string): void {
    const item = scheduledNotifications.get(id);
    if (!item) return;
    const timer = notificationTimers.get(id);
    if (timer !== undefined) clearTimeout(timer);
    notificationTimers.delete(id);
    scheduledNotifications.delete(id);
    const deliveredVia: "system" | "in_app" = visibleState ? "in_app" : "system";
    notificationSent.push({
      id: item.id,
      title: item.title,
      body: item.body,
      tag: item.tag,
      deliveredVia,
      createdAt: nowValue(),
    });
  }
  const handleNotificationsSend = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const title = requireMockDisplayText(args.title, 80, "notification title");
    const body = requireMockDisplayText(args.body, 200, "notification body");
    const tag = requireNotificationTag(args.tag);
    await authorizePermission("notifications");
    enforceNotificationRate();
    const id = idFactory();
    const deliveredVia: "system" | "in_app" = visibleState ? "in_app" : "system";
    notificationSent.push({
      id,
      title: prefixNotificationTitle(title),
      body,
      tag,
      deliveredVia,
      createdAt: nowValue(),
    });
    notificationRateTimestamps.push(nowMs());
    return { id, deliveredVia };
  };
  const handleNotificationsSchedule = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    const title = requireMockDisplayText(args.title, 80, "notification title");
    const body = requireMockDisplayText(args.body, 200, "notification body");
    const tag = requireNotificationTag(args.tag);
    const delayMs = args.delayMs;
    if (
      typeof delayMs !== "number" ||
      !Number.isInteger(delayMs) ||
      delayMs < 1000 ||
      delayMs > 86400000
    ) {
      throw validationError("Invalid notification delay");
    }
    await authorizePermission("notifications");
    if (scheduledNotifications.size >= MAX_SCHEDULED_NOTIFICATIONS) {
      throw new DaydreamError("NOTIFICATION_RATE_LIMITED", "Scheduled notification limit reached", {
        status: 429,
      });
    }
    const id = idFactory();
    const fireAt = new Date(nowMsInt() + delayMs).toISOString();
    const createdAt = nowValue();
    const item: MockScheduledNotification = {
      id,
      title: prefixNotificationTitle(title),
      body,
      fireAt,
      tag,
      delayMs,
      createdAt,
    };
    scheduledNotifications.set(id, item);
    const timer = setTimeout(() => {
      fireScheduledNotification(id);
    }, delayMs);
    const unrefable = timer as unknown as { unref?: () => void };
    if (typeof unrefable.unref === "function") unrefable.unref();
    notificationTimers.set(id, timer);
    return { id, fireAt };
  };
  const handleNotificationsCancel = async (
    args: Record<string, unknown>,
  ): Promise<{ cancelledCount: number }> => {
    if (args.all !== undefined && typeof args.all !== "boolean") {
      throw validationError("Invalid cancel all flag");
    }
    const cancelId = args.id;
    if (cancelId !== undefined) {
      if (typeof cancelId !== "string" || !UUID_PATTERN.test(cancelId)) {
        throw validationError("Invalid notification id");
      }
    }
    await authorizePermission("notifications");
    if (args.all === true) {
      const count = scheduledNotifications.size;
      clearNotificationTimers();
      return { cancelledCount: count };
    }
    if (typeof cancelId === "string") {
      const exists = scheduledNotifications.has(cancelId);
      if (exists) {
        const timer = notificationTimers.get(cancelId);
        if (timer !== undefined) clearTimeout(timer);
        notificationTimers.delete(cancelId);
        scheduledNotifications.delete(cancelId);
      }
      return { cancelledCount: exists ? 1 : 0 };
    }
    return { cancelledCount: 0 };
  };
  const handleNotificationsListScheduled = async (): Promise<Record<string, unknown>[]> => {
    await authorizePermission("notifications");
    return Array.from(scheduledNotifications.values())
      .slice()
      .sort((left, right) => (left.fireAt < right.fireAt ? -1 : left.fireAt > right.fireAt ? 1 : 0))
      .map((item) => ({
        id: item.id,
        title: item.title,
        body: item.body,
        fireAt: item.fireAt,
        tag: item.tag,
      }));
  };

  // Extensions RPC helpers.
  const handleClipboardRead = async (): Promise<{ text: string }> => {
    await authorizePermission("clipboard.read");
    clipboardController.readCount += 1;
    return { text: truncateClipboardText(clipboardController.text, 65536) };
  };
  const handleLocationGetCurrentPosition = async (
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    let desiredAccuracy: LocationPermissionLevel = "coarse";
    const rawAccuracy = args.desiredAccuracy;
    if (rawAccuracy === "precise") desiredAccuracy = "precise";
    else if (rawAccuracy !== undefined && rawAccuracy !== "coarse") {
      throw validationError("Invalid location accuracy");
    }
    const timeoutMs = args.timeoutMs === undefined ? 10000 : args.timeoutMs;
    if (
      typeof timeoutMs !== "number" ||
      !Number.isInteger(timeoutMs) ||
      timeoutMs < 1000 ||
      timeoutMs > 15000
    ) {
      throw validationError("Invalid location timeout");
    }
    await authorizePermission("location");
    if (!visibleState) {
      throw new DaydreamError(
        "MEDIA_SUSPENDED_BACKGROUND",
        "Location is unavailable while in background",
        { status: 403 },
      );
    }
    const permissionEntry = permissionEntries.get("location");
    const grantedPrecision = permissionEntry?.precision ?? configuredLocationLevel;
    const effectivePrecision = minLocationPrecision(
      minLocationPrecision(configuredLocationLevel, grantedPrecision),
      desiredAccuracy,
    );
    const baseLatitude = locationController.latitude;
    const baseLongitude = locationController.longitude;
    let latitude = baseLatitude;
    let longitude = baseLongitude;
    let accuracyMeters = locationController.accuracyMeters;
    if (effectivePrecision === "coarse") {
      const stepLat = 0.03;
      const radians = (baseLatitude * Math.PI) / 180;
      const stepLng = 0.03 / Math.max(0.2, Math.cos(radians));
      const seed = `${mock.app.slug}:${mock.app.version ?? ""}:${mock.user.id}`;
      const offsetFraction = (salt: string): number => {
        let hash = 2166136261;
        const input = `${seed}:${salt}`;
        for (let index = 0; index < input.length; index += 1) {
          hash ^= input.charCodeAt(index);
          hash = Math.imul(hash, 16777619);
        }
        return ((hash >>> 0) / 4294967295) * 2 - 1;
      };
      const gridLat = Math.round(baseLatitude / stepLat) * stepLat;
      const gridLng = Math.round(baseLongitude / stepLng) * stepLng;
      latitude = gridLat + offsetFraction("lat") * 0.35 * stepLat;
      longitude = gridLng + offsetFraction("lng") * 0.35 * stepLng;
      latitude = Math.max(-90, Math.min(90, latitude));
      longitude = Math.max(-180, Math.min(180, longitude));
      accuracyMeters = 3000;
    }
    locationRequests.push({ desiredAccuracy, timeoutMs, effectivePrecision });
    return {
      latitude,
      longitude,
      accuracyMeters,
      precision: effectivePrecision,
      timestamp: nowMsInt(),
    };
  };
  const handleDisplayRequestWakeLock = async (): Promise<{ active: boolean }> => {
    await authorizePermission("display.wakeLock");
    if (!visibleState) {
      throw new DaydreamError(
        "MEDIA_SUSPENDED_BACKGROUND",
        "Wake lock is unavailable while in background",
        { status: 403 },
      );
    }
    displayActive = true;
    return { active: true };
  };
  const handleDisplayReleaseWakeLock = async (): Promise<{ active: false }> => {
    displayActive = false;
    return { active: false };
  };
  const handleHapticsTrigger = async (args: Record<string, unknown>): Promise<boolean> => {
    const kind = args.kind;
    if (typeof kind !== "string" || !HAPTIC_KINDS.includes(kind as MockHapticKind)) {
      throw validationError("Invalid haptic kind");
    }
    await authorizePermission("device.haptics");
    const current = nowMs();
    while (hapticTimestamps.length > 0 && current - (hapticTimestamps[0] ?? 0) >= 1000) {
      hapticTimestamps.shift();
    }
    if (hapticTimestamps.length >= 4) {
      const oldest = hapticTimestamps[0] ?? current;
      throw new DaydreamError("RATE_LIMITED", "Haptic rate limit exceeded", {
        status: 429,
        retryAfterMs: Math.max(1, oldest + 1000 - current),
      });
    }
    hapticTimestamps.push(current);
    hapticTriggers.push(kind as MockHapticKind);
    return true;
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
    await authorizePermission("net.egress");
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
    await authorizePermission("compute.commands");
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
        await authorizePermission("members");
        result = mock.members.map((member) => ({ ...member }));
        break;
      case "data.list":
      case "data.put": {
        await authorizePermission("collections");
        if (!config.managedData)
          throw validationError(
            "Managed data requires a published contract or a migration fixture",
          );
        result =
          op === "data.list"
            ? DataPage.parse(await config.managedData.list(DataListArgs.parse(args)))
            : DataItem.parse(await config.managedData.put(DataPutArgs.parse(args)));
        break;
      }
      case "kv.get": {
        const key = requireKvKey(args.key);
        const scope = requireScope(args.scope);
        await authorizePermission("kv.storage");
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
      case "kv.set": {
        await authorizePermission("kv.storage");
        result = handleKvSet(args);
        break;
      }
      case "kv.delete": {
        const key = requireKvKey(args.key);
        const scope = requireScope(args.scope);
        await authorizePermission("kv.storage");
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
        await authorizePermission("kv.storage");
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
        await authorizePermission("collections");
        result = handleCollectionList(collection, args);
        break;
      }
      case "collection.get": {
        const collection = requireCollectionName(args.collection);
        await authorizePermission("collections");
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
        await authorizePermission("collections");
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
        await authorizePermission("collections");
        const bucket = collectionBucket(collection);
        const outcome = handleCollectionCreate(collection, bucket, args, true);
        if (outcome.event) publishCollectionEvent(collection, outcome.event);
        result = recordToDto(outcome.record);
        break;
      }
      case "collection.update": {
        const collection = requireCollectionName(args.collection);
        await authorizePermission("collections");
        const id = requireId(args.id, "Invalid collection record id");
        const bucket = collectionBucket(collection);
        const outcome = handleCollectionUpdate(bucket, id, args, true);
        if (outcome.event) publishCollectionEvent(collection, outcome.event);
        result = recordToDto(outcome.record);
        break;
      }
      case "collection.delete": {
        const collection = requireCollectionName(args.collection);
        await authorizePermission("collections");
        const id = requireId(args.id, "Invalid collection record id");
        const bucket = collectionBucket(collection);
        const event = handleCollectionDelete(bucket, id, args.expectedVersion, true);
        if (event) publishCollectionEvent(collection, event);
        result = { deleted: true };
        break;
      }
      case "collection.batch": {
        const collection = requireCollectionName(args.collection);
        await authorizePermission("collections");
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
        await authorizePermission("collections");
        collectionSubscriptions.set(collection, (collectionSubscriptions.get(collection) ?? 0) + 1);
        result = { subscribed: true };
        break;
      }
      case "collection.unsubscribe": {
        const collection = requireCollectionName(args.collection);
        await authorizePermission("collections");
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
        await authorizePermission("files.upload");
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
        await authorizePermission("files.upload");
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
        await authorizePermission("social.announce");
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
        if (title !== null) {
          if (typeof title !== "string") {
            throw validationError("Invalid host title");
          }
          const trimmed = title.trim();
          if (trimmed.length === 0 || trimmed.length > 48) {
            throw validationError("Invalid host title");
          }
        }
        const normalizedTitle = title === null ? null : (title as string).trim();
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
        if (typeof text !== "string" || new TextEncoder().encode(text).byteLength > 65536) {
          throw validationError("Invalid clipboard text");
        }
        await authorizePermission("clipboard.write");
        recorder.clipboardText = text;
        recorder.clipboard.push(text);
        recorder.clipboardWrites.push(text);
        clipboardController.text = text;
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
        if (granted) await grantPermissionProgrammatically("net.egress", "netAccess");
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
        if (granted) await grantPermissionProgrammatically("compute.commands", "computeAccess");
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
      case "permissions.query": {
        const permission = requirePermissionIdValue(args.permission);
        result = getPermissionDto(permission);
        break;
      }
      case "permissions.queryAll":
        result = PERMISSION_ID_LIST.map((permission) => getPermissionDto(permission));
        break;
      case "permissions.request": {
        const permission = requirePermissionIdValue(args.permission);
        let desiredPrecision: LocationPermissionLevel | undefined;
        if (args.desiredPrecision !== undefined) {
          desiredPrecision = readLocationLevelValue(args.desiredPrecision);
          if (desiredPrecision === undefined) {
            throw validationError("Invalid location precision");
          }
        }
        ensureGesture("permissions.request");
        recordPermissionAudit(permission, "request", "requested");
        const entry = permissionEntries.get(permission);
        if (!entry) throw validationError("Invalid permission id");
        if (entry.state === "disabled") {
          recordPermissionAudit(permission, "request", "disabled");
          throw new DaydreamError("PERMISSION_DENIED_BY_USER", "Permission is disabled", {
            status: 403,
          });
        }
        if (entry.state === "denied_permanently") {
          recordPermissionAudit(permission, "request", "denied_permanently");
          throw new DaydreamError(
            "PERMISSION_DENIED_PERMANENTLY",
            "Permission is permanently denied",
            {
              status: 403,
            },
          );
        }
        if (entry.state === "not_declared") {
          recordPermissionAudit(permission, "request", "not_declared");
          result = getPermissionDto(permission);
          break;
        }
        if (entry.state === "granted" || entry.state === "granted_once") {
          recordPermissionAudit(permission, "request", entry.state);
          result = getPermissionDto(permission);
          break;
        }
        if (
          entry.state === "prompt" ||
          entry.state === "denied_once" ||
          entry.state === "needs_reconsent"
        ) {
          const outcome = await promptPermission(permission, desiredPrecision);
          await applyPromptOutcome(entry, outcome, desiredPrecision, false);
        }
        result = getPermissionDto(permission);
        break;
      }
      case "permissions.openSettings": {
        let permission: PermissionId | null = null;
        if (args.permission !== undefined) {
          permission = requirePermissionIdValue(args.permission);
        }
        ensureGesture(permission ?? "settings");
        openedSettings.push(permission);
        recordPermissionAudit(permission ?? "settings", "openSettings", "opened");
        result = true;
        break;
      }
      case "vault.get":
        result = await handleVaultGet(args);
        break;
      case "vault.set":
        result = await handleVaultSet(args);
        break;
      case "vault.delete":
        result = await handleVaultDelete(args);
        break;
      case "vault.list":
        result = await handleVaultList(args);
        break;
      case "vault.stats":
        result = await handleVaultStats();
        break;
      case "vault.lockProtected": {
        await authorizePermission("storage.vault");
        vaultProtectedUntil = null;
        result = true;
        break;
      }
      case "vault.clear": {
        await authorizePermission("storage.vault");
        result = vaultController.shred();
        break;
      }
      case "media.capturePhoto":
        result = await handleMediaCapturePhoto(args);
        break;
      case "media.recordAudioClip":
        result = await handleMediaRecordAudioClip(args);
        break;
      case "media.captureScreen":
        result = await handleMediaCaptureScreen(args);
        break;
      case "media.openStream":
        result = await handleMediaOpenStream(args);
        break;
      case "media.closeStream":
        result = await handleMediaCloseStream(args);
        break;
      case "audio.setState":
        result = await handleAudioSetState(args);
        break;
      case "audio.backgroundSetSource":
        result = await handleAudioBackgroundSetSource(args);
        break;
      case "audio.backgroundControl":
        result = await handleAudioBackgroundControl(args);
        break;
      case "audio.backgroundStatus":
        result = await handleAudioBackgroundStatus();
        break;
      case "clipboard.read":
        result = await handleClipboardRead();
        break;
      case "notifications.send":
        result = await handleNotificationsSend(args);
        break;
      case "notifications.schedule":
        result = await handleNotificationsSchedule(args);
        break;
      case "notifications.cancel":
        result = await handleNotificationsCancel(args);
        break;
      case "notifications.listScheduled":
        result = await handleNotificationsListScheduled();
        break;
      case "location.getCurrentPosition":
        result = await handleLocationGetCurrentPosition(args);
        break;
      case "display.requestWakeLock":
        result = await handleDisplayRequestWakeLock();
        break;
      case "display.releaseWakeLock":
        result = await handleDisplayReleaseWakeLock();
        break;
      case "haptics.trigger":
        result = await handleHapticsTrigger(args);
        break;
      default:
        throw new DaydreamError("NOT_IMPLEMENTED", `Unsupported mock host operation: ${op}`);
    }
    return result;
  };

  const setVisibility = async (visible: boolean): Promise<void> => {
    visibleState = visible;
    envRaw.visible = visible;
    if (!visible) {
      vaultProtectedUntil = null;
      displayActive = false;
    }
    const pending: Promise<void>[] = [emitControl({ type: "visibility", visible })];
    if (!visible) {
      for (const stream of mediaStreams.values()) {
        if (stream.state !== "active") continue;
        stream.state = "suspended";
        pending.push(
          emitControl({
            type: "mediaStreamState",
            streamId: stream.streamId,
            kind: stream.kind,
            state: "suspended",
          }),
        );
      }
    }
    await Promise.all(pending);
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
    triggerUserGesture,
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
        protocol: 3,
        sdkVersion: "3.1.0",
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
      permissionsController.reset();
      vaultController.reset();
      mediaController.reset();
      audioController.reset();
      notificationsController.reset();
      clipboardController.reset();
      displayController.reset();
      locationController.reset();
      hapticsController.reset();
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
  Object.defineProperty(mock, "permissions", {
    value: permissionsController,
    enumerable: true,
  });
  Object.defineProperty(mock, "vault", {
    value: vaultController,
    enumerable: true,
  });
  Object.defineProperty(mock, "media", {
    value: mediaController,
    enumerable: true,
  });
  Object.defineProperty(mock, "audio", {
    value: audioController,
    enumerable: true,
  });
  Object.defineProperty(mock, "notifications", {
    value: notificationsController,
    enumerable: true,
  });
  Object.defineProperty(mock, "clipboard", {
    value: clipboardController,
    enumerable: true,
  });
  Object.defineProperty(mock, "display", {
    value: displayController,
    enumerable: true,
  });
  Object.defineProperty(mock, "location", {
    value: locationController,
    enumerable: true,
  });
  Object.defineProperty(mock, "haptics", {
    value: hapticsController,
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

/** Creates a full in-memory Protocol v3 mock host for tests. */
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
    const connection = connectionRef.current ?? connectMockHost(host);
    connectionRef.current = connection;
    return () => {
      if (connectionRef.current === connection) connectionRef.current = null;
      queueMicrotask(() => {
        connection.restore();
      });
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
