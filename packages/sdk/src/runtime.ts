import type {
  CollectionEvent,
  CurrentUserDto,
  GuestApp,
  GuestControlMessage,
  GuestEnv,
  GuestInit,
  GuestLaunch,
  GuestLimits,
  GuestTheme,
  LocationPermissionLevel,
  PermissionId,
  PermissionStatusDto,
} from "@daydream/contracts";
import {
  DaydreamError,
  type DaydreamErrorOptions,
  type GuestErrorCode,
  errorFromReply,
} from "./errors.js";
import { tryNormalizeFileUrl } from "./file-url.js";

export type FormFactor = "mobile" | "tablet" | "desktop";

export interface GuestSafeArea {
  top: string;
  right: string;
  bottom: string;
  left: string;
}

export type GuestAppInfo = GuestApp;
export type GuestLaunchContext = GuestLaunch;

export interface GuestEnvSnapshot {
  formFactor: FormFactor;
  theme: GuestTheme;
  visible: boolean;
  safeArea: GuestSafeArea;
  [key: string]: unknown;
}

export interface DeclaredEndpoint {
  id: string;
  origin: string;
  paths: string[];
  methods: string[];
}

export interface ComputeProgressEvent {
  type?: "computeProgress";
  callId?: string;
  execGeneration?: number;
  slotId?: string;
  commandId?: string;
  phase?: string;
  progress?: unknown;
  exitCode?: number;
  stdoutBytes?: number;
  stderrText?: string;
  elapsedMs?: number;
  timeoutMs?: number;
  [key: string]: unknown;
}

export type RuntimeLocationPrecision = LocationPermissionLevel;

export interface PermissionChangedEvent {
  type: "permissionChanged";
  permission: PermissionId;
  status: PermissionStatusDto;
  epoch: number;
}

export interface MediaAudioFrameEvent {
  type: "mediaAudioFrame";
  streamId: string;
  sampleRate: number;
  channels: 1;
  pcm: Float32Array;
  seq: number;
}

export interface MediaVideoFrameEvent {
  type: "mediaVideoFrame";
  streamId: string;
  mimeType: "image/jpeg" | "image/webp";
  width: number;
  height: number;
  frame: Uint8Array;
  seq: number;
}

export type MediaStreamKind = "microphone" | "camera" | "screen";
export type MediaStreamLifecycleState = "active" | "suspended" | "ended" | "revoked";

export interface MediaStreamStateEvent {
  type: "mediaStreamState";
  streamId: string;
  kind: MediaStreamKind;
  state: MediaStreamLifecycleState;
  reason?: string;
}

export interface AudioControlEvent {
  type: "audioControl";
  muted: boolean;
  action?: "pause" | "resume" | "stop";
}

export interface BackgroundAudioStateEvent {
  type: "backgroundAudioState";
  active: boolean;
  playing: boolean;
  positionSec: number;
  durationSec: number;
  title?: string | null;
  ended?: boolean;
  stoppedReason?: string;
}

export interface GuestRuntimeInit
  extends Omit<GuestInit, "type" | "protocol" | "sdkVersion" | "code" | "css"> {
  type?: "init";
  protocol?: number;
  sdkVersion?: string;
  code?: string;
  css?: string;
  endpoints?: readonly DeclaredEndpoint[];
  permissions?: {
    net?: {
      endpoints?: readonly DeclaredEndpoint[];
    };
  };
}

export type GuestRuntimeInvoke = (op: string, args: unknown) => Promise<unknown>;

export type GuestRuntimeRequestCall = (request: never) => Promise<unknown>;

export type GuestRuntimeCall = GuestRuntimeInvoke | GuestRuntimeRequestCall;

export interface GuestRuntimeConnectOptions {
  invoke?: GuestRuntimeCall;
  call?: GuestRuntimeCall;
  request?: GuestRuntimeCall;
  endpoints?: readonly DeclaredEndpoint[];
}

export interface GuestRuntimeHandle {
  (): void;
  disconnect(): void;
}

export interface RuntimeState {
  protocol: number;
  sdkVersion: string;
  app: GuestAppInfo;
  user: CurrentUserDto;
  envRaw: GuestEnv;
  launch: GuestLaunchContext;
  capabilities: readonly string[];
  limits: GuestLimits;
  endpoints: readonly DeclaredEndpoint[];
  theme: GuestTheme;
  visible: boolean;
  safeArea: GuestSafeArea;
  snapshot: GuestEnvSnapshot;
  invoke: GuestRuntimeInvoke | null;
  connected: boolean;
  envListeners: Set<(snapshot: GuestEnvSnapshot) => void>;
  visibilityListeners: Set<(visible: boolean) => void>;
  beforeUnmountListeners: Set<() => void | Promise<void>>;
  collectionListeners: Map<string, Set<(event: CollectionEvent) => void>>;
  progressListeners: Set<(event: ComputeProgressEvent) => void>;
  permissionListeners: Set<(event: PermissionChangedEvent) => void>;
  audioFrameListeners: Map<string, Set<(event: MediaAudioFrameEvent) => void>>;
  videoFrameListeners: Map<string, Set<(event: MediaVideoFrameEvent) => void>>;
  streamStateListeners: Map<string, Set<(event: MediaStreamStateEvent) => void>>;
  audioControlListeners: Set<(event: AudioControlEvent) => void>;
  backgroundAudioListeners: Set<(event: BackgroundAudioStateEvent) => void>;
  assetDisposers: Map<string, Set<() => void>>;
}

export interface RuntimeInstallOptions {
  invoke?: GuestRuntimeInvoke;
  endpoints?: readonly DeclaredEndpoint[];
}

export interface InstalledRuntime {
  state: RuntimeState;
  restore(): void;
}

const DEFAULT_SAFE_AREA: GuestSafeArea = {
  top: "env(safe-area-inset-top, 0px)",
  right: "env(safe-area-inset-right, 0px)",
  bottom: "env(safe-area-inset-bottom, 0px)",
  left: "env(safe-area-inset-left, 0px)",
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

const DEFAULT_USER: CurrentUserDto = {
  id: "00000000-0000-4000-8000-000000000000",
  username: "guest",
  displayName: "Guest",
  avatarUrl: null,
  role: "member",
  avatarFileId: null,
  createdAt: "1970-01-01T00:00:00.000Z",
  passkeys: [],
};

function defaultTheme(): GuestTheme {
  return {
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
}

function normalizeFormFactor(value: unknown): FormFactor {
  return value === "mobile" || value === "tablet" || value === "desktop" ? value : "desktop";
}

function normalizeSafeArea(value: unknown): GuestSafeArea {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return { ...DEFAULT_SAFE_AREA };
  }
  const source = value as Record<string, unknown>;
  const side = (key: keyof GuestSafeArea): string => {
    const raw = source[key];
    if (typeof raw === "string") return raw;
    if (typeof raw === "number" && Number.isFinite(raw)) return `${raw}px`;
    return DEFAULT_SAFE_AREA[key];
  };
  return { top: side("top"), right: side("right"), bottom: side("bottom"), left: side("left") };
}

function normalizeApp(app: unknown): GuestAppInfo {
  const source =
    app && typeof app === "object" && !Array.isArray(app) ? (app as Partial<GuestAppInfo>) : {};
  const slug = typeof source.slug === "string" && source.slug.length > 0 ? source.slug : "app";
  return { ...source, slug };
}

function normalizeUser(user: unknown): CurrentUserDto {
  const source =
    user && typeof user === "object" && !Array.isArray(user)
      ? (user as Partial<CurrentUserDto>)
      : {};
  return {
    ...DEFAULT_USER,
    ...source,
    id: typeof source.id === "string" && source.id.length > 0 ? source.id : DEFAULT_USER.id,
    username:
      typeof source.username === "string" && source.username.length > 0
        ? source.username
        : DEFAULT_USER.username,
    displayName:
      typeof source.displayName === "string" && source.displayName.length > 0
        ? source.displayName
        : DEFAULT_USER.displayName,
    role: source.role === "admin" ? "admin" : "member",
    avatarUrl: tryNormalizeFileUrl(typeof source.avatarUrl === "string" ? source.avatarUrl : null),
    avatarFileId: typeof source.avatarFileId === "string" ? source.avatarFileId : null,
    createdAt:
      typeof source.createdAt === "string" && source.createdAt.length > 0
        ? source.createdAt
        : DEFAULT_USER.createdAt,
    passkeys: Array.isArray(source.passkeys) ? source.passkeys : [],
  };
}

function normalizeEnv(env: unknown): {
  env: GuestEnv;
  formFactor: FormFactor;
  safeArea: GuestSafeArea;
} {
  const source =
    env && typeof env === "object" && !Array.isArray(env) ? (env as Record<string, unknown>) : {};
  const formFactor = normalizeFormFactor(source.formFactor);
  const safeArea = normalizeSafeArea(source.safeArea);
  return {
    env: { ...source, formFactor } as GuestEnv,
    formFactor,
    safeArea,
  };
}

function normalizeLaunch(launch: unknown): GuestLaunchContext {
  if (typeof launch === "string") return launch;
  if (launch && typeof launch === "object" && !Array.isArray(launch)) {
    return { ...(launch as Record<string, unknown>) };
  }
  return {};
}

function normalizeCapabilities(raw: unknown): readonly string[] {
  const values: string[] = [];
  const add = (value: unknown): void => {
    if (typeof value === "string" && value.length > 0 && !values.includes(value)) {
      values.push(value);
    }
  };
  if (Array.isArray(raw)) {
    for (const value of raw) add(value);
  } else if (raw && typeof raw === "object") {
    const record = raw as Record<string, unknown>;
    if (Array.isArray(record.required)) for (const value of record.required) add(value);
    if (Array.isArray(record.optional)) for (const value of record.optional) add(value);
  }
  return Object.freeze(values);
}

function normalizeLimits(raw: unknown): GuestLimits {
  const source =
    raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Partial<GuestLimits>) : {};
  const merged = { ...DEFAULT_LIMITS, ...source } as GuestLimits;
  if (
    typeof merged.maxUploadBytes !== "number" ||
    !Number.isFinite(merged.maxUploadBytes) ||
    merged.maxUploadBytes <= 0
  ) {
    merged.maxUploadBytes = DEFAULT_LIMITS.maxUploadBytes;
  }
  return merged;
}

function normalizeEndpoints(value: unknown): readonly DeclaredEndpoint[] {
  if (!Array.isArray(value)) return [];
  const endpoints: DeclaredEndpoint[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const record = item as Record<string, unknown>;
    if (typeof record.id !== "string" || typeof record.origin !== "string") continue;
    if (!Array.isArray(record.paths) || !Array.isArray(record.methods)) continue;
    endpoints.push({
      id: record.id,
      origin: record.origin,
      paths: record.paths.filter((path): path is string => typeof path === "string"),
      methods: record.methods.filter((method): method is string => typeof method === "string"),
    });
  }
  return Object.freeze(endpoints);
}

function endpointsFromInit(
  init: GuestRuntimeInit,
  override?: readonly DeclaredEndpoint[],
): readonly DeclaredEndpoint[] {
  if (override && override.length > 0) return normalizeEndpoints(override);
  if (init.endpoints) return normalizeEndpoints(init.endpoints);
  if (init.permissions?.net?.endpoints) {
    return normalizeEndpoints(init.permissions.net.endpoints);
  }
  const appPermissions = (init.app as unknown as Record<string, unknown> | undefined)?.permissions;
  if (appPermissions && typeof appPermissions === "object") {
    const net = (appPermissions as Record<string, unknown>).net;
    if (net && typeof net === "object") {
      return normalizeEndpoints((net as Record<string, unknown>).endpoints);
    }
  }
  return [];
}

function buildSnapshot(state: RuntimeState): GuestEnvSnapshot {
  return {
    ...state.envRaw,
    formFactor: normalizeFormFactor(state.envRaw.formFactor),
    theme: state.theme,
    visible: state.visible,
    safeArea: state.safeArea,
  };
}

function defaultInit(): GuestRuntimeInit {
  return {
    app: { slug: "app" },
    user: DEFAULT_USER,
    env: { formFactor: "desktop" },
    launch: {},
    capabilities: [],
    limits: {},
  };
}

function createState(init: GuestRuntimeInit, options: RuntimeInstallOptions = {}): RuntimeState {
  const app = normalizeApp(init.app);
  const user = normalizeUser(init.user);
  const normalizedEnv = normalizeEnv(init.env);
  const theme = init.theme && typeof init.theme === "object" ? init.theme : defaultTheme();
  const launch = normalizeLaunch(init.launch);
  const capabilities = normalizeCapabilities(init.capabilities);
  const limits = normalizeLimits(init.limits);
  const endpoints = endpointsFromInit(init, options.endpoints);
  const initialVisible =
    typeof (normalizedEnv.env as Record<string, unknown>).visible === "boolean"
      ? ((normalizedEnv.env as Record<string, unknown>).visible as boolean)
      : true;
  const state: RuntimeState = {
    protocol: typeof init.protocol === "number" ? init.protocol : 3,
    sdkVersion: typeof init.sdkVersion === "string" ? init.sdkVersion : "3.0.0",
    app,
    user,
    envRaw: normalizedEnv.env,
    launch,
    capabilities,
    limits,
    endpoints,
    theme,
    visible: initialVisible,
    safeArea: normalizedEnv.safeArea,
    snapshot: null as unknown as GuestEnvSnapshot,
    invoke: options.invoke ?? null,
    connected: Boolean(options.invoke),
    envListeners: new Set(),
    visibilityListeners: new Set(),
    beforeUnmountListeners: new Set(),
    collectionListeners: new Map(),
    progressListeners: new Set(),
    permissionListeners: new Set(),
    audioFrameListeners: new Map(),
    videoFrameListeners: new Map(),
    streamStateListeners: new Map(),
    audioControlListeners: new Set(),
    backgroundAudioListeners: new Set(),
    assetDisposers: new Map(),
  };
  state.snapshot = buildSnapshot(state);
  return state;
}

let currentState: RuntimeState = createState(defaultInit());
let requestSequence = 0;

/** Returns a snapshot of the active runtime state for internal SDK modules. */
export function getRuntimeState(): RuntimeState {
  return currentState;
}

/** Reads the current environment snapshot. */
export function getEnvSnapshot(): GuestEnvSnapshot {
  return currentState.snapshot;
}

/** Subscribes to environment snapshot changes. */
export function subscribeEnv(listener: (snapshot: GuestEnvSnapshot) => void): () => void {
  const state = currentState;
  state.envListeners.add(listener);
  return () => {
    state.envListeners.delete(listener);
  };
}

/** Subscribes to visibility changes. */
export function subscribeVisibility(listener: (visible: boolean) => void): () => void {
  const state = currentState;
  state.visibilityListeners.add(listener);
  return () => {
    state.visibilityListeners.delete(listener);
  };
}

/** Registers a callback invoked when the host announces beforeUnmount. */
export function registerBeforeUnmount(callback: () => void | Promise<void>): () => void {
  const state = currentState;
  state.beforeUnmountListeners.add(callback);
  return () => {
    state.beforeUnmountListeners.delete(callback);
  };
}

function refreshEnv(state: RuntimeState, visibilityChanged = false): void {
  state.snapshot = buildSnapshot(state);
  for (const listener of Array.from(state.envListeners)) {
    try {
      listener(state.snapshot);
    } catch {
      // A broken listener must not prevent other subscribers from observing updates.
    }
  }
  if (visibilityChanged) {
    for (const listener of Array.from(state.visibilityListeners)) {
      try {
        listener(state.visible);
      } catch {
        // A broken listener must not prevent other subscribers from observing updates.
      }
    }
  }
}

/** Invokes a protocol request through the active host transport. */
export async function rpc<T = unknown>(op: string, args: unknown = {}): Promise<T> {
  const state = currentState;
  const invoke = state.invoke;
  if (!invoke) {
    throw new DaydreamError("NOT_IMPLEMENTED", "Daydream guest runtime is not connected to a host");
  }
  try {
    return (await invoke(op, args)) as T;
  } catch (error) {
    throw toRuntimeError(error);
  }
}

function toRuntimeError(error: unknown): DaydreamError {
  if (error instanceof DaydreamError) return error;
  if (error && typeof error === "object") {
    const record = error as Record<string, unknown>;
    if (record.type === "error" && "error" in record) {
      const converted = errorFromReply(record);
      if (converted) return converted;
    }
    if (typeof record.code === "string" || "error" in record) {
      const converted = errorFromReply(record) ?? errorFromReply({ ok: false, error: record });
      if (converted) return converted;
    }
    if (error instanceof Error) {
      return new DaydreamError("INTERNAL_ERROR", error.message || "Internal error", {
        cause: error,
      });
    }
  }
  if (typeof error === "string" && error.length > 0) {
    return new DaydreamError("INTERNAL_ERROR", error);
  }
  return new DaydreamError("INTERNAL_ERROR", "Internal error", { cause: error });
}

/** Creates an error with the given code and message. */
export function createError(
  code: GuestErrorCode,
  message: string,
  options?: DaydreamErrorOptions,
): DaydreamError {
  return new DaydreamError(code, message, options);
}

function declaredParameters(call: (...args: never[]) => unknown): string[] {
  const source = Function.prototype.toString.call(call);
  const start = source.indexOf("(");
  if (start === -1) {
    const arrow = /^\s*(?:async\s*)?([A-Za-z_$][\w$]*)\s*=>/.exec(source);
    return arrow?.[1] ? [arrow[1]] : [];
  }
  let depth = 0;
  let end = -1;
  for (let index = start; index < source.length; index += 1) {
    const character = source[index];
    if (character === "(") depth += 1;
    else if (character === ")") {
      depth -= 1;
      if (depth === 0) {
        end = index;
        break;
      }
    }
  }
  if (end === -1) return [];
  const inner = source.slice(start + 1, end);
  const parameters: string[] = [];
  let current = "";
  let nesting = 0;
  for (const character of inner) {
    if (character === "(" || character === "[" || character === "{" || character === "<") {
      nesting += 1;
    } else if (character === ")" || character === "]" || character === "}" || character === ">") {
      nesting -= 1;
    }
    if (character === "," && nesting === 0) {
      parameters.push(current);
      current = "";
    } else {
      current += character ?? "";
    }
  }
  if (current.trim().length > 0 || parameters.length > 0) parameters.push(current);
  return parameters.map((parameter) => parameter.trim()).filter(Boolean);
}

function normalizeCall(call: GuestRuntimeCall): GuestRuntimeInvoke {
  const parameters = declaredParameters(call as unknown as (...args: never[]) => unknown);
  const firstParameter = parameters[0] ?? "";
  const opStyle =
    parameters.length >= 2 ||
    /^(?:op|method|command|name)$/i.test(firstParameter.replace(/^\.\.\./, ""));
  if (opStyle) {
    const invoke = call as unknown as GuestRuntimeInvoke;
    return async (op, args) => {
      const reply = await invoke(op, args);
      const error = errorFromReply(reply);
      if (error) throw error;
      if (
        reply &&
        typeof reply === "object" &&
        "type" in reply &&
        (reply as { type?: unknown }).type === "result"
      ) {
        return (reply as { data?: unknown }).data;
      }
      return reply;
    };
  }
  const requestCall = call as unknown as (request: {
    type: "request";
    id: number;
    op: string;
    args: unknown;
  }) => Promise<unknown>;
  return async (op, args) => {
    const request = {
      type: "request" as const,
      id: ++requestSequence,
      op,
      args,
    };
    const reply = await requestCall(request);
    const error = errorFromReply(reply);
    if (error) throw error;
    if (
      reply &&
      typeof reply === "object" &&
      "type" in reply &&
      (reply as { type?: unknown }).type === "result"
    ) {
      return (reply as { data?: unknown }).data;
    }
    return reply;
  };
}

/** Installs a runtime state for the duration of a host connection. */
export function installGuestRuntime(
  init: GuestRuntimeInit,
  options: RuntimeInstallOptions = {},
): InstalledRuntime {
  const next = createState(init, options);
  const previous = currentState;
  currentState = next;
  let restored = false;
  return {
    state: next,
    restore: () => {
      if (restored) return;
      restored = true;
      disposeStateAssets(next);
      if (currentState === next) currentState = previous;
    },
  };
}

export interface ConnectOptionsInput extends GuestRuntimeConnectOptions {
  init: GuestRuntimeInit;
}

function isConnectOptionsInput(value: unknown): value is ConnectOptionsInput {
  return (
    Boolean(value) &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    "init" in (value as Record<string, unknown>) &&
    Boolean((value as Record<string, unknown>).init) &&
    typeof (value as Record<string, unknown>).init === "object"
  );
}

/** Connects the SDK guest runtime to a protocol v3 host transport. */
export function connectGuestRuntime(
  init: GuestRuntimeInit,
  call?: GuestRuntimeCall | GuestRuntimeConnectOptions,
): GuestRuntimeHandle;
export function connectGuestRuntime(options: ConnectOptionsInput): GuestRuntimeHandle;
export function connectGuestRuntime(
  initOrOptions: GuestRuntimeInit | ConnectOptionsInput,
  callOrOptions?: GuestRuntimeCall | GuestRuntimeConnectOptions,
): GuestRuntimeHandle {
  let init: GuestRuntimeInit;
  let call: GuestRuntimeCall | undefined;
  let options: GuestRuntimeConnectOptions = {};
  if (isConnectOptionsInput(initOrOptions)) {
    init = initOrOptions.init;
    call = initOrOptions.call ?? initOrOptions.invoke ?? initOrOptions.request;
    options = { endpoints: initOrOptions.endpoints };
  } else {
    init = initOrOptions;
    if (typeof callOrOptions === "function") {
      call = callOrOptions;
    } else if (callOrOptions && typeof callOrOptions === "object") {
      options = callOrOptions;
    }
    call = call ?? options.call ?? options.invoke ?? options.request;
  }
  const invoke = call ? normalizeCall(call) : undefined;
  const installed = installGuestRuntime(init, {
    invoke,
    endpoints: options.endpoints,
  });
  let disconnected = false;
  const disconnect = (): void => {
    if (disconnected) return;
    disconnected = true;
    installed.restore();
  };
  return Object.assign(disconnect, { disconnect }) as GuestRuntimeHandle;
}

function disposeStateAssets(state: RuntimeState, id?: string): void {
  const target = typeof id === "string" ? id.toLowerCase() : undefined;
  for (const [key, disposers] of Array.from(state.assetDisposers.entries())) {
    if (target !== undefined && key !== target) continue;
    state.assetDisposers.delete(key);
    for (const dispose of Array.from(disposers)) {
      try {
        dispose();
      } catch {
        // Disposal must continue even when a single hook cleanup fails.
      }
    }
  }
}

/** Drops one or all cached authenticated assets, revoking their object URLs. */
export function dropGuestAssets(id?: string): void {
  disposeStateAssets(currentState, id);
}

/** Registers an asset disposer for a controlled file id. */
export function registerAssetDisposer(fileId: string, dispose: () => void): () => void {
  const state = currentState;
  const key = fileId.toLowerCase();
  let disposers = state.assetDisposers.get(key);
  if (!disposers) {
    disposers = new Set();
    state.assetDisposers.set(key, disposers);
  }
  disposers.add(dispose);
  return () => {
    const set = state.assetDisposers.get(key);
    if (!set) return;
    set.delete(dispose);
    if (set.size === 0) state.assetDisposers.delete(key);
  };
}

/** Registers a per-collection event listener fed by collectionEvent controls. */
export function registerCollectionListener(
  collection: string,
  listener: (event: CollectionEvent) => void,
): () => void {
  const state = currentState;
  let listeners = state.collectionListeners.get(collection);
  if (!listeners) {
    listeners = new Set();
    state.collectionListeners.set(collection, listeners);
  }
  listeners.add(listener);
  return () => {
    const set = state.collectionListeners.get(collection);
    if (!set) return;
    set.delete(listener);
    if (set.size === 0) state.collectionListeners.delete(collection);
  };
}

/** Registers a listener for computeProgress controls. */
export function onComputeProgress(listener: (event: ComputeProgressEvent) => void): () => void {
  const state = currentState;
  state.progressListeners.add(listener);
  return () => {
    state.progressListeners.delete(listener);
  };
}

/** Registers a listener for permissionChanged controls. */
export function onPermissionChanged(listener: (event: PermissionChangedEvent) => void): () => void {
  const state = currentState;
  state.permissionListeners.add(listener);
  return () => {
    state.permissionListeners.delete(listener);
  };
}

function addStreamListener<T>(
  registry: Map<string, Set<(event: T) => void>>,
  streamId: string,
  listener: (event: T) => void,
): () => void {
  let listeners = registry.get(streamId);
  if (!listeners) {
    listeners = new Set();
    registry.set(streamId, listeners);
  }
  listeners.add(listener);
  return () => {
    const set = registry.get(streamId);
    if (!set) return;
    set.delete(listener);
    if (set.size === 0) registry.delete(streamId);
  };
}

/** Registers a listener for microphone audio frames of a stream. */
export function onMediaAudioFrame(
  streamId: string,
  listener: (event: MediaAudioFrameEvent) => void,
): () => void {
  return addStreamListener(currentState.audioFrameListeners, streamId, listener);
}

/** Registers a listener for video frames of a stream. */
export function onMediaVideoFrame(
  streamId: string,
  listener: (event: MediaVideoFrameEvent) => void,
): () => void {
  return addStreamListener(currentState.videoFrameListeners, streamId, listener);
}

/** Registers a listener for lifecycle state changes of a stream. */
export function onMediaStreamState(
  streamId: string,
  listener: (event: MediaStreamStateEvent) => void,
): () => void {
  return addStreamListener(currentState.streamStateListeners, streamId, listener);
}

/** Registers a listener for foreground audio control events. */
export function onAudioControl(listener: (event: AudioControlEvent) => void): () => void {
  const state = currentState;
  state.audioControlListeners.add(listener);
  return () => {
    state.audioControlListeners.delete(listener);
  };
}

/** Registers a listener for background audio state events. */
export function onBackgroundAudioState(
  listener: (event: BackgroundAudioStateEvent) => void,
): () => void {
  const state = currentState;
  state.backgroundAudioListeners.add(listener);
  return () => {
    state.backgroundAudioListeners.delete(listener);
  };
}

function notifySafely<T>(listeners: Iterable<(event: T) => void>, event: T): void {
  for (const listener of Array.from(listeners)) {
    try {
      listener(event);
    } catch {
      // A broken subscriber must not block other subscribers.
    }
  }
}

function parseCollectionEvent(message: Record<string, unknown>): CollectionEvent | null {
  const nested =
    message.event && typeof message.event === "object" && !Array.isArray(message.event)
      ? (message.event as Record<string, unknown>)
      : message;
  const type = nested.type ?? nested.eventType ?? message.eventType ?? "updated";
  if (type !== "created" && type !== "updated" && type !== "deleted") return null;
  const recordId =
    typeof nested.recordId === "string"
      ? nested.recordId
      : typeof message.recordId === "string"
        ? message.recordId
        : "";
  if (!recordId) return null;
  const version =
    typeof nested.version === "number" && Number.isInteger(nested.version) && nested.version > 0
      ? nested.version
      : 1;
  const updatedAt =
    typeof nested.updatedAt === "string"
      ? nested.updatedAt
      : typeof message.updatedAt === "string"
        ? message.updatedAt
        : new Date().toISOString();
  return { type, recordId, version, updatedAt };
}

/** Dispatches a protocol v3 host control message into the active guest runtime. */
export async function dispatchGuestControl(message: unknown): Promise<void> {
  if (!message || typeof message !== "object") return;
  const control = message as Record<string, unknown>;
  if (
    control.type === "control" &&
    control.control &&
    typeof control.control === "object" &&
    !Array.isArray(control.control)
  ) {
    return dispatchGuestControl(control.control);
  }
  const state = currentState;
  switch (control.type) {
    case "theme": {
      const theme = control.theme;
      if (theme && typeof theme === "object" && !Array.isArray(theme)) {
        state.theme = theme as unknown as GuestTheme;
        refreshEnv(state);
      }
      return;
    }
    case "env": {
      const incoming =
        control.env && typeof control.env === "object" && !Array.isArray(control.env)
          ? (control.env as Record<string, unknown>)
          : undefined;
      if (incoming) {
        state.envRaw = { ...state.envRaw, ...incoming } as unknown as GuestEnv;
        if (incoming.formFactor !== undefined) {
          state.envRaw.formFactor = normalizeFormFactor(incoming.formFactor);
        }
        if (incoming.safeArea !== undefined) {
          state.safeArea = normalizeSafeArea(incoming.safeArea);
        }
      }
      if (control.formFactor !== undefined) {
        state.envRaw.formFactor = normalizeFormFactor(control.formFactor);
      }
      refreshEnv(state);
      return;
    }
    case "visibility": {
      let visible = state.visible;
      if (typeof control.visible === "boolean") visible = control.visible;
      else if (control.state === "visible") visible = true;
      else if (control.state === "hidden") visible = false;
      state.visible = visible;
      refreshEnv(state, true);
      return;
    }
    case "beforeUnmount": {
      const callbacks = Array.from(state.beforeUnmountListeners);
      await Promise.allSettled(
        callbacks.map((callback) => Promise.resolve().then(() => callback())),
      );
      return;
    }
    case "collectionEvent": {
      const collection = control.collection;
      if (typeof collection !== "string") return;
      const event = parseCollectionEvent(control);
      if (!event) return;
      const listeners = state.collectionListeners.get(collection);
      if (!listeners) return;
      for (const listener of Array.from(listeners)) {
        try {
          listener(event);
        } catch {
          // A broken subscriber must not block other subscribers.
        }
      }
      return;
    }
    case "computeProgress": {
      const event: ComputeProgressEvent = {
        ...control,
        type: "computeProgress",
      };
      const progress = control.progress;
      if (progress && typeof progress === "object" && !Array.isArray(progress)) {
        for (const [key, value] of Object.entries(progress)) {
          if (!(key in event)) event[key] = value;
        }
      }
      for (const listener of Array.from(state.progressListeners)) {
        try {
          listener(event);
        } catch {
          // A broken progress listener must not block other listeners.
        }
      }
      return;
    }
    case "permissionChanged": {
      const permission = control.permission;
      const status = control.status;
      if (typeof permission !== "string") return;
      if (!status || typeof status !== "object" || Array.isArray(status)) return;
      const event: PermissionChangedEvent = {
        type: "permissionChanged",
        permission: permission as PermissionId,
        status: status as PermissionStatusDto,
        epoch: typeof control.epoch === "number" ? control.epoch : 0,
      };
      notifySafely(state.permissionListeners, event);
      return;
    }
    case "mediaAudioFrame": {
      if (typeof control.streamId !== "string") return;
      const listeners = state.audioFrameListeners.get(control.streamId);
      if (!listeners) return;
      const event: MediaAudioFrameEvent = {
        type: "mediaAudioFrame",
        streamId: control.streamId,
        sampleRate: typeof control.sampleRate === "number" ? control.sampleRate : 16000,
        channels: 1,
        pcm: control.pcm as Float32Array,
        seq: typeof control.seq === "number" ? control.seq : 0,
      };
      notifySafely(listeners, event);
      return;
    }
    case "mediaVideoFrame": {
      if (typeof control.streamId !== "string") return;
      const listeners = state.videoFrameListeners.get(control.streamId);
      if (!listeners) return;
      const event: MediaVideoFrameEvent = {
        type: "mediaVideoFrame",
        streamId: control.streamId,
        mimeType: control.mimeType === "image/webp" ? "image/webp" : "image/jpeg",
        width: typeof control.width === "number" ? control.width : 1,
        height: typeof control.height === "number" ? control.height : 1,
        frame: control.frame as Uint8Array,
        seq: typeof control.seq === "number" ? control.seq : 0,
      };
      notifySafely(listeners, event);
      return;
    }
    case "mediaStreamState": {
      if (typeof control.streamId !== "string") return;
      const kindValue = control.kind;
      const stateValue = control.state;
      if (kindValue !== "microphone" && kindValue !== "camera" && kindValue !== "screen") {
        return;
      }
      if (
        stateValue !== "active" &&
        stateValue !== "suspended" &&
        stateValue !== "ended" &&
        stateValue !== "revoked"
      ) {
        return;
      }
      const event: MediaStreamStateEvent = {
        type: "mediaStreamState",
        streamId: control.streamId,
        kind: kindValue as MediaStreamKind,
        state: stateValue as MediaStreamLifecycleState,
      };
      if (typeof control.reason === "string") event.reason = control.reason;
      const listeners = state.streamStateListeners.get(control.streamId);
      if (listeners) notifySafely(listeners, event);
      return;
    }
    case "audioControl": {
      const event: AudioControlEvent = {
        type: "audioControl",
        muted: control.muted === true,
      };
      const action = control.action;
      if (action === "pause" || action === "resume" || action === "stop") {
        event.action = action as "pause" | "resume" | "stop";
      }
      notifySafely(state.audioControlListeners, event);
      return;
    }
    case "backgroundAudioState": {
      const event: BackgroundAudioStateEvent = {
        type: "backgroundAudioState",
        active: control.active === true,
        playing: control.playing === true,
        positionSec: typeof control.positionSec === "number" ? control.positionSec : 0,
        durationSec: typeof control.durationSec === "number" ? control.durationSec : 0,
      };
      const title = control.title;
      if (title === null || typeof title === "string") {
        event.title = title as string | null;
      }
      if (typeof control.ended === "boolean") event.ended = control.ended;
      if (typeof control.stoppedReason === "string") event.stoppedReason = control.stoppedReason;
      notifySafely(state.backgroundAudioListeners, event);
      return;
    }
    case "invalidate": {
      if (typeof control.fileId === "string") {
        dropGuestAssets(control.fileId);
      } else {
        dropGuestAssets();
      }
      return;
    }
    default:
      return;
  }
}

/** Resets the guest runtime and revokes any cached assets. */
export function resetGuestRuntime(): void {
  const previous = currentState;
  for (const callback of Array.from(previous.beforeUnmountListeners)) {
    try {
      const result = callback();
      if (result && typeof (result as Promise<void>).catch === "function") {
        void (result as Promise<void>).catch(() => {});
      }
    } catch {
      // Reset must finish even when a cleanup callback throws.
    }
  }
  disposeStateAssets(previous);
  currentState = createState(defaultInit());
}

/** Legacy compatibility shim used by older iframe bootstrap code. */
export function setGuestRpc(
  invoke: (op: string, args: unknown) => Promise<unknown>,
  limit: number,
): void {
  const state = currentState;
  state.invoke = async (op, args) => invoke(op, args);
  state.connected = true;
  if (typeof limit === "number" && Number.isFinite(limit) && limit > 0) {
    state.limits = { ...state.limits, maxUploadBytes: limit };
  }
}

/** Legacy alias used by host bootstrap code. */
export function setGuestLimit(limit: number): void {
  const state = currentState;
  if (typeof limit === "number" && Number.isFinite(limit) && limit > 0) {
    state.limits = { ...state.limits, maxUploadBytes: limit };
  }
}

/** Returns the active protocol version. */
export function runtimeProtocol(): number {
  return currentState.protocol;
}

/** Validates that a control message is a supported control variant. */
export function isControlMessage(value: unknown): value is GuestControlMessage {
  return (
    Boolean(value) &&
    typeof value === "object" &&
    typeof (value as { type?: unknown }).type === "string"
  );
}
