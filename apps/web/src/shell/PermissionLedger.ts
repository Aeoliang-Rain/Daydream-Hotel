import {
  type ConsentDecisionV3,
  type LocationPermissionLevel,
  type MiniAppPermissions,
  type PermissionId,
  PermissionIdSchema,
  type PermissionState,
  type PermissionStatusDto,
  computeCommandsPolicyHash,
  computeNetPolicyHash,
  computePermissionsPolicyHash,
} from "@daydream/contracts";
import { type NativeAdapter, nativeHost, onSessionReset, resolveApiUrl } from "@daydream/sdk/host";

const AUDIT_DB_NAME = "daydream_host_security_v3";
const AUDIT_DB_VERSION = 1;
const MAX_AUDIT_ENTRIES = 200;
const MAX_AUDIT_BUCKETS = 256;
const MAX_SANITIZED_STRING = 128;
const CONTROL_CHARS = /[\p{Cc}]/gu;
const EMOJI_PATTERN =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u;

export const L1_PERMISSIONS: readonly PermissionId[] = [
  "members",
  "kv.storage",
  "collections",
  "files.upload",
  "social.announce",
  "display.wakeLock",
  "device.haptics",
  "audio.playback",
  "clipboard.write",
];

export const L3_PERMISSIONS: readonly PermissionId[] = [
  "audio.background",
  "clipboard.read",
  "media.microphone",
  "media.camera",
  "storage.vault",
  "notifications",
  "location",
  "net.egress",
  "compute.commands",
];

export const ALL_PERMISSION_IDS: readonly PermissionId[] = [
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

const L1_SET = new Set<string>(L1_PERMISSIONS);
const L3_SET = new Set<string>(L3_PERMISSIONS);
const PERMISSION_LABELS: Record<PermissionId, string> = {
  members: "成员名录",
  "kv.storage": "键值存储",
  collections: "集合存储",
  "files.upload": "上传文件",
  "social.announce": "公屏动态",
  "display.wakeLock": "屏幕常亮",
  "device.haptics": "触觉反馈",
  "audio.playback": "音频播放",
  "audio.background": "后台播放",
  "clipboard.write": "写入剪贴板",
  "clipboard.read": "读取剪贴板",
  "media.microphone": "麦克风",
  "media.camera": "摄像头",
  "storage.vault": "本地加密储存仓",
  notifications: "通知",
  location: "定位",
  "net.egress": "网络访问",
  "compute.commands": "计算命令",
};

const POLICY_HASH_CACHE = new Map<string, Promise<string | null>>();

export interface HostAppKeyInput {
  sandbox?: boolean | null;
  partitionKey?: string | null;
  localAppUuid?: string | null;
  slug: string;
}

export interface HostPermissionRecord {
  appKey: string;
  permission: PermissionId;
  state: PermissionState;
  strikeCount: number;
  precision: LocationPermissionLevel | null;
  policyHash: string | null;
  policySnapshot: unknown | null;
  updatedAt: string;
}

interface OnceGrant {
  userId: string;
  appKey: string;
  permission: PermissionId;
  precision: LocationPermissionLevel | null;
  policyHash: string | null;
  updatedAt: string;
}

export interface KnownHostApp {
  appKey: string;
  slug: string;
  name: string;
  sandbox: boolean;
  permissions: MiniAppPermissions;
  updatedAt: string;
}

export interface KnownHostAppInput {
  appKey: string;
  slug: string;
  name: string;
  sandbox?: boolean;
  permissions?: MiniAppPermissions;
  updatedAt?: string;
}

export interface PermissionChangeEvent {
  userId: string;
  appKey: string;
  permission?: PermissionId;
  status?: PermissionStatusDto;
  epoch: number;
  kind: "updated" | "reset" | "sandbox_wiped";
}

export interface PermissionAuditEntry {
  id: string;
  permission?: PermissionId;
  action?: string;
  outcome: string;
  detail?: string | null;
  createdAt: string;
  endpointId?: string;
  origin?: string;
  method?: string;
  path?: string;
  statusCode?: number | null;
  reqBytes?: number;
  resBytes?: number;
  durationMs?: number;
}

export interface PermissionEvaluationInput {
  userId: string;
  appKey: string;
  permission: PermissionId;
  permissions?: MiniAppPermissions;
  manifestPermissions?: MiniAppPermissions;
  moduleDigestsByPath?: Record<string, string>;
  policyHash?: string | null;
}

export interface PermissionEvaluationResult {
  status: PermissionStatusDto;
  record: HostPermissionRecord | null;
}

export interface PermissionDecisionInput {
  userId: string;
  appKey: string;
  permission: PermissionId;
  decision: ConsentDecisionV3;
  precision?: LocationPermissionLevel | null;
  policyHash?: string | null;
  policySnapshot?: unknown;
  permissions?: MiniAppPermissions;
  manifestPermissions?: MiniAppPermissions;
  moduleDigestsByPath?: Record<string, string>;
}

export type SettingsPermissionState =
  | PermissionState
  | "prompt"
  | "denied"
  | "revoked"
  | "granted_once";

export interface SettingsPermissionInput {
  userId: string;
  appKey: string;
  permission: PermissionId;
  state: SettingsPermissionState;
  precision?: LocationPermissionLevel | null;
  policyHash?: string | null;
  policySnapshot?: unknown;
  permissions?: MiniAppPermissions;
  manifestPermissions?: MiniAppPermissions;
  moduleDigestsByPath?: Record<string, string>;
}

interface StoredPermissionBucket {
  appKey: string;
  entries: Record<string, HostPermissionRecord>;
  updatedAt: string;
}

interface StoredAuditBucket {
  appKey: string;
  entries: PermissionAuditEntry[];
  updatedAt: number;
}

interface StoredAppRecord extends KnownHostApp {
  userId: string;
}

type CodedError = Error & {
  code?: string;
  status?: number;
  retryAfterSeconds?: number;
  retryable?: boolean;
  details?: Record<string, unknown>;
};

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
  if (options.retryAfterSeconds !== undefined) error.retryAfterSeconds = options.retryAfterSeconds;
  if (options.retryable !== undefined) error.retryable = options.retryable;
  if (options.details !== undefined) error.details = options.details;
  return error;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function isPermissionId(value: unknown): value is PermissionId {
  return typeof value === "string" && PermissionIdSchema.safeParse(value).success;
}

function isLocationLevel(value: unknown): value is LocationPermissionLevel {
  return value === "coarse" || value === "precise";
}

export function hostInstanceId(): string {
  try {
    const origin =
      typeof window !== "undefined" && window.location?.origin && window.location.origin !== "null"
        ? window.location.origin
        : "http://localhost";
    return new URL(resolveApiUrl("/api/v1"), origin).origin;
  } catch {
    return "null";
  }
}

export function deriveHostAppKey(input: HostAppKeyInput): string {
  const slug = typeof input.slug === "string" ? input.slug : "";
  if (input.sandbox || input.partitionKey) {
    const partitionKey =
      typeof input.partitionKey === "string" && input.partitionKey.length > 0
        ? input.partitionKey
        : slug;
    return `sandbox:${partitionKey}`;
  }
  if (typeof input.localAppUuid === "string" && input.localAppUuid.length > 0) {
    return `app:${input.localAppUuid.toLowerCase()}`;
  }
  return `slug:${slug}`;
}

export function permissionTier(permission: PermissionId): "L1" | "L2" | "L3" {
  if (L1_SET.has(permission)) return "L1";
  if (L3_SET.has(permission)) return "L3";
  return "L2";
}

export function permissionLabel(permission: PermissionId): string {
  return PERMISSION_LABELS[permission] ?? permission;
}

export function isPermissionDeclared(
  permissions: MiniAppPermissions | undefined | null,
  permission: PermissionId,
): boolean {
  if (!permissions || typeof permissions !== "object") return false;
  const files = permissions.files;
  const social = permissions.social;
  const audio = permissions.audio;
  const clipboard = permissions.clipboard;
  const audioRecord = isPlainRecord(audio) ? audio : null;
  const clipboardRecord = isPlainRecord(clipboard) ? clipboard : null;
  switch (permission) {
    case "members":
      return permissions.members === true;
    case "kv.storage":
      return permissions.kv === true;
    case "collections":
      return permissions.collections === true;
    case "files.upload":
      return (
        files === true ||
        (isPlainRecord(files) && (files as Record<string, unknown>).upload === true)
      );
    case "social.announce":
      return (
        social === true ||
        (isPlainRecord(social) && (social as Record<string, unknown>).announce === true)
      );
    case "display.wakeLock":
      return permissions.wakeLock === true;
    case "device.haptics":
      return permissions.haptics === true;
    case "audio.playback": {
      if (audio === true) return true;
      if (!audioRecord) return false;
      const background = audioRecord.background ?? audioRecord.backgroundPlayback;
      return (
        audioRecord.playback === true ||
        (background !== undefined && audioRecord.playback !== false)
      );
    }
    case "audio.background": {
      if (audio === true) return false;
      if (!audioRecord) return false;
      return (audioRecord.background ?? audioRecord.backgroundPlayback) !== undefined;
    }
    case "clipboard.write":
      return clipboard === true || (clipboardRecord !== null && clipboardRecord.write === true);
    case "clipboard.read":
      return clipboardRecord !== null && isPlainRecord(clipboardRecord.read);
    case "media.microphone":
      return permissions.microphone !== undefined;
    case "media.camera":
      return permissions.camera !== undefined;
    case "storage.vault":
      return permissions.vault !== undefined;
    case "notifications":
      return permissions.notifications !== undefined;
    case "location":
      return permissions.location !== undefined;
    case "net.egress":
      return (
        !!permissions.net &&
        Array.isArray(permissions.net.endpoints) &&
        permissions.net.endpoints.length > 0
      );
    case "compute.commands":
      return Array.isArray(permissions.commands) && permissions.commands.length > 0;
    default:
      return false;
  }
}

export function declaredPermissions(
  permissions: MiniAppPermissions | undefined | null,
): PermissionId[] {
  return ALL_PERMISSION_IDS.filter((permission) => isPermissionDeclared(permissions, permission));
}

export function locationManifestLevel(
  permissions: MiniAppPermissions | undefined | null,
): LocationPermissionLevel {
  const location = permissions?.location;
  if (location && (location.level === "coarse" || location.level === "precise"))
    return location.level;
  return "coarse";
}

export function permissionRationale(
  permissions: MiniAppPermissions | undefined | null,
  permission: PermissionId,
): string | null {
  if (!permissions) return null;
  const rationaleOf = (value: unknown): string | null => {
    if (!isPlainRecord(value)) return null;
    const rationale = value.rationale;
    return typeof rationale === "string" && rationale.length > 0 ? rationale : null;
  };
  switch (permission) {
    case "audio.background": {
      const audio = isPlainRecord(permissions.audio) ? permissions.audio : null;
      return rationaleOf(audio?.background ?? audio?.backgroundPlayback);
    }
    case "clipboard.read": {
      const clipboard = isPlainRecord(permissions.clipboard) ? permissions.clipboard : null;
      return rationaleOf(clipboard?.read);
    }
    case "media.microphone":
      return rationaleOf(permissions.microphone);
    case "media.camera":
      return rationaleOf(permissions.camera);
    case "storage.vault":
      return rationaleOf(permissions.vault);
    case "notifications":
      return rationaleOf(permissions.notifications);
    case "location":
      return permissions.location?.rationale ?? null;
    case "net.egress":
      return permissions.net?.rationale ?? null;
    case "compute.commands":
      return permissions.commands?.[0]?.purpose ?? null;
    default:
      return null;
  }
}

export async function computePermissionPolicyHash(
  permission: PermissionId,
  permissions: MiniAppPermissions,
  moduleDigestsByPath: Record<string, string> = {},
): Promise<string | null> {
  if (!isPermissionDeclared(permissions, permission)) return null;
  let cacheKey: string;
  try {
    const sortedDigests: Record<string, string> = {};
    for (const path of Object.keys(moduleDigestsByPath).sort()) {
      const digest = moduleDigestsByPath[path];
      if (typeof digest === "string") sortedDigests[path] = digest;
    }
    cacheKey = `${permission}\0${JSON.stringify(permissions)}\0${JSON.stringify(sortedDigests)}`;
  } catch {
    cacheKey = "";
  }
  if (cacheKey && POLICY_HASH_CACHE.has(cacheKey)) {
    return POLICY_HASH_CACHE.get(cacheKey) ?? null;
  }
  const task = (async (): Promise<string | null> => {
    try {
      if (permission === "net.egress") {
        return permissions.net ? await computeNetPolicyHash(permissions.net) : null;
      }
      if (permission === "compute.commands") {
        return permissions.commands && permissions.commands.length > 0
          ? await computeCommandsPolicyHash(permissions.commands, moduleDigestsByPath)
          : null;
      }
      return await computePermissionsPolicyHash(permissions, moduleDigestsByPath);
    } catch {
      return null;
    }
  })();
  if (cacheKey) {
    if (POLICY_HASH_CACHE.size > 128) POLICY_HASH_CACHE.clear();
    POLICY_HASH_CACHE.set(cacheKey, task);
  }
  return task;
}

export function defaultPolicySnapshot(
  permission: PermissionId,
  permissions: MiniAppPermissions,
  moduleDigestsByPath: Record<string, string> = {},
): unknown | null {
  if (permission === "net.egress") {
    const net = permissions.net;
    if (!net) return null;
    return {
      ...(net.rationale !== undefined ? { rationale: net.rationale } : {}),
      endpoints: net.endpoints.map((endpoint) => ({ ...endpoint })),
    };
  }
  if (permission === "compute.commands") {
    return {
      commands: [...(permissions.commands ?? [])],
      moduleDigestsByPath: { ...moduleDigestsByPath },
    };
  }
  return null;
}

// ---------------------------------------------------------------------------
// In-memory state
// ---------------------------------------------------------------------------

const onceGrants = new Map<string, OnceGrant>();
const webPermissions = new Map<string, Map<PermissionId, HostPermissionRecord>>();
const nativePermissions = new Map<string, Map<PermissionId, HostPermissionRecord>>();
const nativeLoaded = new Set<string>();
const auditBuckets = new Map<string, StoredAuditBucket>();
const clearedNativeAuditBuckets = new Set<string>();
const knownApps = new Map<string, StoredAppRecord>();
const permissionEpochs = new Map<string, number>();
const permissionListeners = new Set<(event: PermissionChangeEvent) => void>();
let epochCounter = 0;
let auditStamp = 0;
let securityDbPromise: Promise<IDBDatabase | null> | null = null;

function nativePermissionsHost(): NativeAdapter | null {
  const host = nativeHost();
  if (!host) return null;
  if (
    typeof host.listDevicePermissions === "function" ||
    typeof host.setDevicePermission === "function" ||
    typeof host.resetAppPermissions === "function" ||
    typeof host.appendDevicePermissionAudit === "function" ||
    typeof host.listDevicePermissionAudit === "function"
  ) {
    return host;
  }
  return null;
}

function bucketId(userId: string, appKey: string): string {
  return `${hostInstanceId()}\0${userId}\0${appKey}`;
}

function parseBucketId(key: string): { userId: string; appKey: string } | null {
  const parts = key.split("\0");
  if (parts.length < 3) return null;
  const userId = parts[1] ?? "";
  const appKey = parts.slice(2).join("\0");
  if (userId.length === 0 || appKey.length === 0) return null;
  return { userId, appKey };
}

function onceKey(userId: string, appKey: string, permission: PermissionId): string {
  return `${bucketId(userId, appKey)}\0${permission}`;
}

function epochKey(userId: string, appKey: string, permission: PermissionId | "*"): string {
  return `${bucketId(userId, appKey)}\0${permission}`;
}

function bumpEpoch(userId: string, appKey: string, permission: PermissionId | "*"): number {
  const key = epochKey(userId, appKey, permission);
  epochCounter += 1;
  permissionEpochs.set(key, epochCounter);
  return epochCounter;
}

export function getPermissionEpoch(
  userId: string,
  appKey: string,
  permission?: PermissionId,
): number {
  if (permission) return permissionEpochs.get(epochKey(userId, appKey, permission)) ?? 0;
  return permissionEpochs.get(epochKey(userId, appKey, "*")) ?? 0;
}

export function subscribePermissionChanges(
  listener: (event: PermissionChangeEvent) => void,
): () => void {
  permissionListeners.add(listener);
  return () => {
    permissionListeners.delete(listener);
  };
}

function emitPermissionChange(event: PermissionChangeEvent): void {
  const payload: PermissionChangeEvent = {
    userId: event.userId,
    appKey: event.appKey,
    epoch: event.epoch,
    kind: event.kind,
  };
  if (event.permission !== undefined) payload.permission = event.permission;
  if (event.status !== undefined) payload.status = event.status;
  for (const listener of Array.from(permissionListeners)) {
    try {
      listener(payload);
    } catch {
      // A broken subscriber must not prevent other subscribers from observing changes.
    }
  }
}

// ---------------------------------------------------------------------------
// IndexedDB helpers with graceful in-memory fallback
// ---------------------------------------------------------------------------

function openSecurityDb(): Promise<IDBDatabase | null> {
  if (typeof indexedDB === "undefined") return Promise.resolve(null);
  if (securityDbPromise) return securityDbPromise;
  securityDbPromise = new Promise<IDBDatabase | null>((resolve) => {
    let settled = false;
    const finish = (db: IDBDatabase | null) => {
      if (settled) return;
      settled = true;
      resolve(db);
    };
    try {
      const request = indexedDB.open(AUDIT_DB_NAME, AUDIT_DB_VERSION);
      request.onupgradeneeded = () => {
        try {
          const db = request.result;
          if (!db.objectStoreNames.contains("permissions")) db.createObjectStore("permissions");
          if (!db.objectStoreNames.contains("audit")) db.createObjectStore("audit");
          if (!db.objectStoreNames.contains("apps")) db.createObjectStore("apps");
        } catch {
          /* Ignore upgrade failures; memory fallback remains active. */
        }
      };
      request.onsuccess = () => finish(request.result);
      request.onerror = () => finish(null);
      request.onblocked = () => finish(null);
    } catch {
      finish(null);
    }
  });
  return securityDbPromise;
}

function idbGet<T>(db: IDBDatabase, store: string, key: string): Promise<T | undefined> {
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(store, "readonly");
      const request = tx.objectStore(store).get(key);
      request.onsuccess = () => resolve(request.result as T | undefined);
      request.onerror = () => resolve(undefined);
      tx.onerror = () => resolve(undefined);
      tx.onabort = () => resolve(undefined);
    } catch {
      resolve(undefined);
    }
  });
}

function idbPut(db: IDBDatabase, store: string, key: string, value: unknown): Promise<boolean> {
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(store, "readwrite");
      tx.objectStore(store).put(value, key);
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => resolve(false);
      tx.onabort = () => resolve(false);
    } catch {
      resolve(false);
    }
  });
}

function idbDelete(db: IDBDatabase, store: string, key: string): Promise<boolean> {
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(store, "readwrite");
      tx.objectStore(store).delete(key);
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => resolve(false);
      tx.onabort = () => resolve(false);
    } catch {
      resolve(false);
    }
  });
}

function idbGetAll<T>(
  db: IDBDatabase,
  store: string,
): Promise<Array<{ key: IDBValidKey; value: T }>> {
  return new Promise((resolve) => {
    const rows: Array<{ key: IDBValidKey; value: T }> = [];
    try {
      const tx = db.transaction(store, "readonly");
      const request = tx.objectStore(store).openCursor();
      request.onsuccess = () => {
        const cursor = request.result;
        if (!cursor) {
          resolve(rows);
          return;
        }
        rows.push({ key: cursor.key, value: cursor.value as T });
        cursor.continue();
      };
      request.onerror = () => resolve(rows);
      tx.onerror = () => resolve(rows);
      tx.onabort = () => resolve(rows);
    } catch {
      resolve(rows);
    }
  });
}

// ---------------------------------------------------------------------------
// Permission persistence
// ---------------------------------------------------------------------------

function normalizeStoredRecord(
  permission: PermissionId,
  raw: Record<string, unknown>,
  appKey: string,
): HostPermissionRecord {
  const rawState = raw.state;
  const validStates: readonly PermissionState[] = [
    "granted",
    "granted_once",
    "prompt",
    "denied_once",
    "denied_permanently",
    "needs_reconsent",
    "not_declared",
    "disabled",
  ];
  const state: PermissionState =
    typeof rawState === "string" && (validStates as readonly string[]).includes(rawState)
      ? (rawState as PermissionState)
      : "prompt";
  const strikeRaw = typeof raw.strikeCount === "number" ? Math.trunc(raw.strikeCount) : 0;
  const strikeCount = Math.max(0, Math.min(2, strikeRaw));
  const updatedAt =
    typeof raw.updatedAt === "string" && raw.updatedAt.length > 0
      ? raw.updatedAt
      : new Date().toISOString();
  return {
    appKey,
    permission,
    state,
    strikeCount,
    precision: isLocationLevel(raw.precision) ? raw.precision : null,
    policyHash: typeof raw.policyHash === "string" ? raw.policyHash : null,
    policySnapshot: raw.policySnapshot === undefined ? null : raw.policySnapshot,
    updatedAt,
  };
}

async function expectedGenerationFor(bridge: NativeAdapter): Promise<number> {
  const snapshot = await bridge.getConnectionSnapshot();
  return snapshot.connectionGeneration;
}

async function readPermissionBucket(
  userId: string,
  appKey: string,
): Promise<Map<PermissionId, HostPermissionRecord>> {
  const key = bucketId(userId, appKey);
  const bridge = nativePermissionsHost();
  if (bridge) {
    if (!nativeLoaded.has(key)) {
      nativeLoaded.add(key);
      const map = new Map<PermissionId, HostPermissionRecord>();
      if (typeof bridge.listDevicePermissions === "function") {
        try {
          const expectedGeneration = await expectedGenerationFor(bridge);
          const entries = await bridge.listDevicePermissions({ expectedGeneration, appKey });
          if (Array.isArray(entries)) {
            for (const entry of entries) {
              if (!isPlainRecord(entry)) continue;
              const permission = entry.permission;
              if (!isPermissionId(permission)) continue;
              map.set(permission, normalizeStoredRecord(permission, entry, appKey));
            }
          }
        } catch {
          /* Fall back to an empty native cache so the host remains usable. */
        }
      }
      nativePermissions.set(key, map);
    }
    let map = nativePermissions.get(key);
    if (!map) {
      map = new Map();
      nativePermissions.set(key, map);
    }
    return map;
  }
  const cached = webPermissions.get(key);
  if (cached) return cached;
  const loaded = new Map<PermissionId, HostPermissionRecord>();
  const db = await openSecurityDb();
  if (db) {
    const stored = await idbGet<StoredPermissionBucket>(db, "permissions", key);
    if (isPlainRecord(stored) && isPlainRecord(stored.entries)) {
      for (const [permission, raw] of Object.entries(stored.entries)) {
        if (!isPermissionId(permission) || !isPlainRecord(raw)) continue;
        loaded.set(permission, normalizeStoredRecord(permission, raw, appKey));
      }
    }
  }
  webPermissions.set(key, loaded);
  return loaded;
}

async function persistWebPermissionBucket(
  userId: string,
  appKey: string,
  map: Map<PermissionId, HostPermissionRecord>,
): Promise<void> {
  const db = await openSecurityDb();
  if (!db) return;
  const entries: Record<string, HostPermissionRecord> = {};
  for (const [permission, record] of map) entries[permission] = record;
  await idbPut(db, "permissions", bucketId(userId, appKey), {
    appKey,
    entries,
    updatedAt: new Date().toISOString(),
  } satisfies StoredPermissionBucket);
}

async function writePermissionRecord(
  userId: string,
  appKey: string,
  record: HostPermissionRecord,
): Promise<void> {
  const key = bucketId(userId, appKey);
  const bridge = nativePermissionsHost();
  if (bridge) {
    let map = nativePermissions.get(key);
    if (!map) {
      map = new Map();
      nativePermissions.set(key, map);
    }
    map.set(record.permission, record);
    nativeLoaded.add(key);
    if (typeof bridge.setDevicePermission === "function") {
      try {
        const expectedGeneration = await expectedGenerationFor(bridge);
        const result = await bridge.setDevicePermission({
          expectedGeneration,
          appKey,
          permission: record.permission,
          state: record.state,
          strikeCount: record.strikeCount,
          precision: record.precision,
          policyHash: record.policyHash,
          policySnapshot: record.policySnapshot,
        });
        if (isPlainRecord(result)) {
          const returnedPermission = result.permission;
          if (isPermissionId(returnedPermission)) {
            map.set(returnedPermission, normalizeStoredRecord(returnedPermission, result, appKey));
          }
        }
      } catch {
        /* Local cache keeps the last known state if the native store is unavailable. */
      }
    }
    return;
  }
  const map = await readPermissionBucket(userId, appKey);
  map.set(record.permission, record);
  await persistWebPermissionBucket(userId, appKey, map);
}

async function deletePermissionRecord(
  userId: string,
  appKey: string,
  permission: PermissionId,
): Promise<void> {
  const key = bucketId(userId, appKey);
  const bridge = nativePermissionsHost();
  if (bridge) {
    const map = await readPermissionBucket(userId, appKey);
    map.delete(permission);
    if (typeof bridge.setDevicePermission === "function") {
      try {
        const expectedGeneration = await expectedGenerationFor(bridge);
        const result = await bridge.setDevicePermission({
          expectedGeneration,
          appKey,
          permission,
          state: "prompt",
          strikeCount: 0,
          precision: null,
          policyHash: null,
          policySnapshot: null,
        });
        if (isPlainRecord(result)) {
          const returnedPermission = result.permission;
          if (isPermissionId(returnedPermission)) {
            map.set(returnedPermission, normalizeStoredRecord(returnedPermission, result, appKey));
          }
        }
      } catch {
        /* Local cache already reflects the reset. */
      }
    }
    return;
  }
  const map = await readPermissionBucket(userId, appKey);
  map.delete(permission);
  await persistWebPermissionBucket(userId, appKey, map);
}

async function clearPermissionRecords(userId: string, appKey: string): Promise<void> {
  const key = bucketId(userId, appKey);
  const bridge = nativePermissionsHost();
  if (bridge) {
    nativePermissions.set(key, new Map());
    nativeLoaded.add(key);
    if (typeof bridge.resetAppPermissions === "function") {
      try {
        const expectedGeneration = await expectedGenerationFor(bridge);
        await bridge.resetAppPermissions({ expectedGeneration, appKey });
      } catch {
        /* Local cache is already cleared. */
      }
    }
    return;
  }
  webPermissions.set(key, new Map());
  await persistWebPermissionBucket(userId, appKey, new Map());
}

function clearOnceGrantsFor(
  userId: string,
  appKey: string,
  permission?: PermissionId,
): PermissionId[] {
  const removed: PermissionId[] = [];
  for (const [entryKey, entry] of Array.from(onceGrants.entries())) {
    if (entry.userId !== userId || entry.appKey !== appKey) continue;
    if (permission !== undefined && entry.permission !== permission) continue;
    onceGrants.delete(entryKey);
    removed.push(entry.permission);
  }
  return removed;
}

export function clearRoomOnceGrants(userId: string, appKey: string): void {
  clearOnceGrantsFor(userId, appKey);
}

export function hasOnceGrant(userId: string, appKey: string, permission: PermissionId): boolean {
  return onceGrants.has(onceKey(userId, appKey, permission));
}

function findOnceGrant(
  userId: string,
  appKey: string,
  permission: PermissionId,
): OnceGrant | undefined {
  return onceGrants.get(onceKey(userId, appKey, permission));
}

export function setOnceGrant(
  userId: string,
  appKey: string,
  permission: PermissionId,
  options: {
    precision?: LocationPermissionLevel | null;
    policyHash?: string | null;
    updatedAt?: string;
  } = {},
): void {
  onceGrants.set(onceKey(userId, appKey, permission), {
    userId,
    appKey,
    permission,
    precision: isLocationLevel(options.precision) ? options.precision : null,
    policyHash: typeof options.policyHash === "string" ? options.policyHash : null,
    updatedAt: options.updatedAt ?? new Date().toISOString(),
  });
}

// ---------------------------------------------------------------------------
// Permission evaluation
// ---------------------------------------------------------------------------

function makeStatus(
  permission: PermissionId,
  declared: boolean,
  state: PermissionState,
  granted: boolean,
  options: {
    strikeCount?: number;
    precision?: LocationPermissionLevel | null;
    policyHash?: string | null;
    updatedAt?: string | null;
  } = {},
): PermissionStatusDto {
  return {
    permission,
    tier: permissionTier(permission),
    declared,
    state,
    granted,
    strikeCount: Math.max(0, Math.min(2, Math.trunc(options.strikeCount ?? 0))),
    precision: permission === "location" ? (options.precision ?? null) : null,
    policyHash: options.policyHash ?? null,
    updatedAt: options.updatedAt ?? null,
  };
}

async function resolveEvaluationPermissions(
  input: PermissionEvaluationInput,
): Promise<MiniAppPermissions> {
  if (input.permissions) return input.permissions;
  if (input.manifestPermissions) return input.manifestPermissions;
  const known = await getKnownAppMetadata(input.userId, input.appKey);
  return known?.permissions ?? {};
}

export async function evaluatePermission(
  input: PermissionEvaluationInput,
): Promise<PermissionEvaluationResult> {
  const permission = input.permission;
  const permissions = await resolveEvaluationPermissions(input);
  const declared = isPermissionDeclared(permissions, permission);
  const tier = permissionTier(permission);
  const digests = input.moduleDigestsByPath ?? {};
  let currentHash: string | null;
  if (input.policyHash !== undefined) {
    currentHash = input.policyHash;
  } else {
    currentHash =
      declared && tier === "L3"
        ? await computePermissionPolicyHash(permission, permissions, digests)
        : null;
  }
  const bucket = await readPermissionBucket(input.userId, input.appKey);
  const record = bucket.get(permission) ?? null;
  if (!declared) {
    return {
      status: makeStatus(permission, false, "not_declared", false, {
        policyHash: currentHash,
        updatedAt: record?.updatedAt ?? null,
        precision: permission === "location" ? locationManifestLevel(permissions) : null,
      }),
      record: null,
    };
  }
  if (tier === "L1") {
    if (record?.state === "disabled") {
      return {
        status: makeStatus(permission, true, "disabled", false, {
          strikeCount: record.strikeCount,
          policyHash: currentHash,
          updatedAt: record.updatedAt,
        }),
        record,
      };
    }
    return {
      status: makeStatus(permission, true, "granted", true, {
        strikeCount: 0,
        policyHash: currentHash,
        updatedAt: record?.updatedAt ?? null,
      }),
      record,
    };
  }
  // L3 permissions evaluate the memory-only granted_once map first.
  const once = findOnceGrant(input.userId, input.appKey, permission);
  if (once) {
    const policyBound = permission === "net.egress" || permission === "compute.commands";
    const hashMatches = !policyBound || currentHash === null || once.policyHash === currentHash;
    if (hashMatches) {
      const precision =
        permission === "location" ? (once.precision ?? locationManifestLevel(permissions)) : null;
      return {
        status: makeStatus(permission, true, "granted_once", true, {
          strikeCount: 0,
          precision,
          policyHash: currentHash,
          updatedAt: once.updatedAt,
        }),
        record,
      };
    }
    onceGrants.delete(onceKey(input.userId, input.appKey, permission));
  }
  if (!record || record.state === "prompt") {
    return {
      status: makeStatus(permission, true, "prompt", false, {
        strikeCount: 0,
        precision: permission === "location" ? locationManifestLevel(permissions) : null,
        policyHash: currentHash,
        updatedAt: record?.updatedAt ?? null,
      }),
      record,
    };
  }
  if (record.state === "granted") {
    const policyChanged =
      currentHash !== null &&
      record.policyHash !== currentHash &&
      (permission === "net.egress" ||
        permission === "compute.commands" ||
        record.policyHash !== null);
    if (policyChanged) {
      return {
        status: makeStatus(permission, true, "needs_reconsent", false, {
          strikeCount: record.strikeCount,
          precision:
            permission === "location"
              ? (record.precision ?? locationManifestLevel(permissions))
              : null,
          policyHash: currentHash,
          updatedAt: record.updatedAt,
        }),
        record,
      };
    }
    return {
      status: makeStatus(permission, true, "granted", true, {
        strikeCount: record.strikeCount,
        precision:
          permission === "location"
            ? (record.precision ?? locationManifestLevel(permissions))
            : null,
        policyHash: record.policyHash ?? currentHash,
        updatedAt: record.updatedAt,
      }),
      record,
    };
  }
  if (record.state === "denied_once") {
    return {
      status: makeStatus(permission, true, "denied_once", false, {
        strikeCount: record.strikeCount,
        precision: permission === "location" ? record.precision : null,
        policyHash: currentHash,
        updatedAt: record.updatedAt,
      }),
      record,
    };
  }
  if (record.state === "denied_permanently") {
    return {
      status: makeStatus(permission, true, "denied_permanently", false, {
        strikeCount: record.strikeCount,
        precision: permission === "location" ? record.precision : null,
        policyHash: currentHash,
        updatedAt: record.updatedAt,
      }),
      record,
    };
  }
  if (record.state === "disabled") {
    return {
      status: makeStatus(permission, true, "disabled", false, {
        strikeCount: record.strikeCount,
        precision: permission === "location" ? record.precision : null,
        policyHash: currentHash,
        updatedAt: record.updatedAt,
      }),
      record,
    };
  }
  return {
    status: makeStatus(permission, true, "prompt", false, {
      strikeCount: record.strikeCount,
      precision: permission === "location" ? locationManifestLevel(permissions) : null,
      policyHash: currentHash,
      updatedAt: record.updatedAt,
    }),
    record,
  };
}

export async function getPermissionStatus(
  input: PermissionEvaluationInput,
): Promise<PermissionStatusDto> {
  return (await evaluatePermission(input)).status;
}

export async function queryPermission(
  userId: string,
  appKey: string,
  permission: PermissionId,
  options: {
    permissions?: MiniAppPermissions;
    manifestPermissions?: MiniAppPermissions;
    moduleDigestsByPath?: Record<string, string>;
  } = {},
): Promise<PermissionStatusDto> {
  return getPermissionStatus({ userId, appKey, permission, ...options });
}

export async function queryAllPermissions(
  userId: string,
  appKey: string,
  options: {
    permissions?: MiniAppPermissions;
    manifestPermissions?: MiniAppPermissions;
    moduleDigestsByPath?: Record<string, string>;
  } = {},
): Promise<PermissionStatusDto[]> {
  const permissions = options.permissions ?? options.manifestPermissions;
  const results: PermissionStatusDto[] = [];
  for (const permission of ALL_PERMISSION_IDS) {
    results.push(
      await getPermissionStatus({
        userId,
        appKey,
        permission,
        ...(permissions ? { permissions } : {}),
        ...(options.moduleDigestsByPath
          ? { moduleDigestsByPath: options.moduleDigestsByPath }
          : {}),
      }),
    );
  }
  return results;
}

function emitUpdated(userId: string, appKey: string, status: PermissionStatusDto): void {
  const epoch = bumpEpoch(userId, appKey, status.permission);
  emitPermissionChange({
    userId,
    appKey,
    permission: status.permission,
    status,
    epoch,
    kind: "updated",
  });
}

export async function applyPermissionDecision(
  input: PermissionDecisionInput,
): Promise<PermissionStatusDto> {
  const { userId, appKey, permission } = input;
  const permissions = await resolveEvaluationPermissions({
    userId,
    appKey,
    permission,
    ...(input.permissions ? { permissions: input.permissions } : {}),
    ...(input.manifestPermissions ? { manifestPermissions: input.manifestPermissions } : {}),
  });
  const digests = input.moduleDigestsByPath ?? {};
  const declared = isPermissionDeclared(permissions, permission);
  if (!declared) {
    throw codedError("CAPABILITY_NOT_DECLARED", "当前小程序未声明所需能力", {
      status: 403,
      retryable: false,
    });
  }
  const currentHash =
    permissionTier(permission) === "L3"
      ? input.policyHash !== undefined
        ? input.policyHash
        : await computePermissionPolicyHash(permission, permissions, digests)
      : null;
  const bucket = await readPermissionBucket(userId, appKey);
  const previous = bucket.get(permission) ?? null;
  const now = new Date().toISOString();
  const manifestLevel = locationManifestLevel(permissions);
  const decision = input.decision;
  if (decision === "granted_once") {
    const precision =
      permission === "location" ? (input.precision ?? previous?.precision ?? manifestLevel) : null;
    setOnceGrant(userId, appKey, permission, {
      precision,
      policyHash: currentHash,
      updatedAt: now,
    });
    const evaluated = await evaluatePermission({
      userId,
      appKey,
      permission,
      permissions,
      moduleDigestsByPath: digests,
      policyHash: currentHash,
    });
    emitUpdated(userId, appKey, evaluated.status);
    return evaluated.status;
  }
  if (decision === "granted") {
    clearOnceGrantsFor(userId, appKey, permission);
    const policySnapshot =
      input.policySnapshot !== undefined
        ? input.policySnapshot
        : (previous?.policySnapshot ?? defaultPolicySnapshot(permission, permissions, digests));
    const record: HostPermissionRecord = {
      appKey,
      permission,
      state: "granted",
      strikeCount: 0,
      precision:
        permission === "location"
          ? (input.precision ?? previous?.precision ?? manifestLevel)
          : null,
      policyHash: currentHash,
      policySnapshot,
      updatedAt: now,
    };
    await writePermissionRecord(userId, appKey, record);
    const status = makeStatus(permission, true, "granted", true, {
      strikeCount: 0,
      precision: record.precision,
      policyHash: currentHash,
      updatedAt: now,
    });
    emitUpdated(userId, appKey, status);
    return status;
  }
  // "denied" and "revoked" advance the two-strike state machine.
  const previousStrike =
    previous && (previous.state === "denied_once" || previous.state === "denied_permanently")
      ? previous.strikeCount
      : 0;
  const nextStrike = previousStrike >= 1 ? 2 : 1;
  const nextState: PermissionState = nextStrike >= 2 ? "denied_permanently" : "denied_once";
  const policySnapshot =
    input.policySnapshot !== undefined
      ? input.policySnapshot
      : (previous?.policySnapshot ?? defaultPolicySnapshot(permission, permissions, digests));
  const record: HostPermissionRecord = {
    appKey,
    permission,
    state: nextState,
    strikeCount: nextStrike,
    precision:
      permission === "location" ? (previous?.precision ?? input.precision ?? manifestLevel) : null,
    policyHash: currentHash,
    policySnapshot,
    updatedAt: now,
  };
  await writePermissionRecord(userId, appKey, record);
  const status = makeStatus(permission, true, nextState, false, {
    strikeCount: nextStrike,
    precision: record.precision,
    policyHash: currentHash,
    updatedAt: now,
  });
  emitUpdated(userId, appKey, status);
  return status;
}

export async function updateLocationPrecision(
  userId: string,
  appKey: string,
  precision: LocationPermissionLevel,
  options: {
    permissions?: MiniAppPermissions;
    manifestPermissions?: MiniAppPermissions;
    moduleDigestsByPath?: Record<string, string>;
  } = {},
): Promise<PermissionStatusDto> {
  const permissions = await resolveEvaluationPermissions({
    userId,
    appKey,
    permission: "location",
    ...(options.permissions ? { permissions: options.permissions } : {}),
    ...(options.manifestPermissions ? { manifestPermissions: options.manifestPermissions } : {}),
  });
  if (!isPermissionDeclared(permissions, "location")) {
    return getPermissionStatus({
      userId,
      appKey,
      permission: "location",
      permissions,
    });
  }
  const once = findOnceGrant(userId, appKey, "location");
  if (once) {
    onceGrants.set(onceKey(userId, appKey, "location"), { ...once, precision });
    const evaluated = await evaluatePermission({
      userId,
      appKey,
      permission: "location",
      permissions,
      ...(options.moduleDigestsByPath ? { moduleDigestsByPath: options.moduleDigestsByPath } : {}),
    });
    emitUpdated(userId, appKey, evaluated.status);
    return evaluated.status;
  }
  const bucket = await readPermissionBucket(userId, appKey);
  const record = bucket.get("location");
  if (record?.state === "granted") {
    const next: HostPermissionRecord = {
      ...record,
      precision,
      updatedAt: new Date().toISOString(),
    };
    await writePermissionRecord(userId, appKey, next);
    const evaluated = await evaluatePermission({
      userId,
      appKey,
      permission: "location",
      permissions,
      ...(options.moduleDigestsByPath ? { moduleDigestsByPath: options.moduleDigestsByPath } : {}),
    });
    emitUpdated(userId, appKey, evaluated.status);
    return evaluated.status;
  }
  return evaluatePermission({
    userId,
    appKey,
    permission: "location",
    permissions,
    ...(options.moduleDigestsByPath ? { moduleDigestsByPath: options.moduleDigestsByPath } : {}),
  }).then((result) => result.status);
}

function normalizeSettingsState(target: SettingsPermissionState): PermissionState | "delete" {
  switch (target) {
    case "granted":
      return "granted";
    case "granted_once":
      return "granted_once";
    case "disabled":
      return "disabled";
    case "denied":
    case "denied_permanently":
    case "revoked":
      return "denied_permanently";
    case "denied_once":
      return "denied_once";
    case "prompt":
      return "delete";
    default:
      return "prompt";
  }
}

export async function setPermissionFromSettings(
  input: SettingsPermissionInput,
): Promise<PermissionStatusDto>;
export async function setPermissionFromSettings(
  userId: string,
  appKey: string,
  permission: PermissionId,
  state: SettingsPermissionState,
  options?: Omit<SettingsPermissionInput, "userId" | "appKey" | "permission" | "state">,
): Promise<PermissionStatusDto>;
export async function setPermissionFromSettings(
  inputOrUserId: SettingsPermissionInput | string,
  appKeyArg?: string,
  permissionArg?: PermissionId,
  stateArg?: SettingsPermissionState,
  optionsArg?: Omit<SettingsPermissionInput, "userId" | "appKey" | "permission" | "state">,
): Promise<PermissionStatusDto> {
  const input: SettingsPermissionInput =
    typeof inputOrUserId === "string"
      ? {
          userId: inputOrUserId,
          appKey: appKeyArg ?? "",
          permission: permissionArg ?? "members",
          state: stateArg ?? "prompt",
          ...(optionsArg ?? {}),
        }
      : inputOrUserId;
  const { userId, appKey, permission } = input;
  if (!isPermissionId(permission)) {
    throw codedError("VALIDATION_FAILED", "权限标识无效", { status: 400, retryable: false });
  }
  const permissions = await resolveEvaluationPermissions({
    userId,
    appKey,
    permission,
    ...(input.permissions ? { permissions: input.permissions } : {}),
    ...(input.manifestPermissions ? { manifestPermissions: input.manifestPermissions } : {}),
  });
  const digests = input.moduleDigestsByPath ?? {};
  const declared = isPermissionDeclared(permissions, permission);
  const currentHash =
    declared && permissionTier(permission) === "L3"
      ? input.policyHash !== undefined
        ? input.policyHash
        : await computePermissionPolicyHash(permission, permissions, digests)
      : null;
  // Manual changes always reset the strike counter.
  clearOnceGrantsFor(userId, appKey, permission);
  const target = normalizeSettingsState(input.state);
  const now = new Date().toISOString();
  const manifestLevel = locationManifestLevel(permissions);
  const bucket = await readPermissionBucket(userId, appKey);
  const existing = bucket.get(permission) ?? null;
  const recordSettingsAudit = (outcome: string, detail?: string | null) => {
    void appendAudit(userId, appKey, {
      permission,
      action: "settings",
      outcome,
      detail: detail ?? null,
      createdAt: new Date().toISOString(),
    }).catch(() => {});
  };
  if (target === "granted_once") {
    setOnceGrant(userId, appKey, permission, {
      precision:
        permission === "location"
          ? (input.precision ?? existing?.precision ?? manifestLevel)
          : null,
      policyHash: currentHash,
      updatedAt: now,
    });
    const evaluated = await evaluatePermission({
      userId,
      appKey,
      permission,
      permissions,
      moduleDigestsByPath: digests,
      policyHash: currentHash,
    });
    recordSettingsAudit("granted_once", evaluated.status.precision ?? null);
    emitUpdated(userId, appKey, evaluated.status);
    return evaluated.status;
  }
  if (target === "delete") {
    await deletePermissionRecord(userId, appKey, permission);
    const evaluated = await evaluatePermission({
      userId,
      appKey,
      permission,
      permissions,
      moduleDigestsByPath: digests,
      policyHash: currentHash,
    });
    const status = declared
      ? evaluated.status
      : makeStatus(permission, false, "not_declared", false, {
          policyHash: null,
          updatedAt: null,
          precision: permission === "location" ? manifestLevel : null,
        });
    recordSettingsAudit("prompt", status.precision ?? null);
    emitUpdated(userId, appKey, status);
    return status;
  }
  const record: HostPermissionRecord = {
    appKey,
    permission,
    state: target,
    strikeCount: 0,
    precision:
      permission === "location" ? (input.precision ?? existing?.precision ?? manifestLevel) : null,
    policyHash: currentHash,
    policySnapshot:
      input.policySnapshot !== undefined
        ? input.policySnapshot
        : (existing?.policySnapshot ?? defaultPolicySnapshot(permission, permissions, digests)),
    updatedAt: now,
  };
  await writePermissionRecord(userId, appKey, record);
  const status = declared
    ? makeStatus(permission, true, target, target === "granted", {
        strikeCount: 0,
        precision: record.precision,
        policyHash: currentHash,
        updatedAt: now,
      })
    : makeStatus(permission, false, "not_declared", false, {
        policyHash: null,
        updatedAt: null,
        precision: permission === "location" ? manifestLevel : null,
      });
  recordSettingsAudit(target, status.precision ?? null);
  emitUpdated(userId, appKey, status);
  return status;
}

export async function resetAppPermissions(userId: string, appKey: string): Promise<void> {
  clearOnceGrantsFor(userId, appKey);
  await clearPermissionRecords(userId, appKey);
  const appEpoch = bumpEpoch(userId, appKey, "*");
  for (const permission of ALL_PERMISSION_IDS) bumpEpoch(userId, appKey, permission);
  emitPermissionChange({
    userId,
    appKey,
    epoch: appEpoch,
    kind: "reset",
  });
}

export async function resetAllPermissions(userId?: string): Promise<void> {
  const targets = new Map<string, { userId: string; appKey: string }>();
  const remember = (record: { userId: string; appKey: string }) => {
    if (userId !== undefined && record.userId !== userId) return;
    targets.set(`${record.userId}\0${record.appKey}`, {
      userId: record.userId,
      appKey: record.appKey,
    });
  };
  for (const bucket of knownApps.values()) remember(bucket);
  for (const key of [...webPermissions.keys(), ...nativePermissions.keys()]) {
    const parts = key.split("\0");
    if (parts.length >= 3) {
      const u = parts[1] ?? "";
      const a = parts.slice(2).join("\0");
      if (u && a) remember({ userId: u, appKey: a });
    }
  }
  for (const once of onceGrants.values()) remember(once);
  for (const target of targets.values()) {
    await resetAppPermissions(target.userId, target.appKey);
  }
}

// ---------------------------------------------------------------------------
// Known app metadata directory
// ---------------------------------------------------------------------------

function sanitizeShortText(value: unknown, limit: number): string {
  if (typeof value !== "string") return "";
  return value.replace(CONTROL_CHARS, "").trim().slice(0, limit);
}

function sanitizePermissions(value: unknown): MiniAppPermissions {
  if (!isPlainRecord(value)) return {};
  try {
    const serialized = JSON.stringify(value);
    if (!serialized || new TextEncoder().encode(serialized).byteLength > 32768) return {};
    const parsed: unknown = JSON.parse(serialized);
    return isPlainRecord(parsed) ? (parsed as MiniAppPermissions) : {};
  } catch {
    return {};
  }
}

export async function rememberKnownApp(
  userId: string,
  app: KnownHostAppInput,
): Promise<KnownHostApp> {
  const metadata: KnownHostApp = {
    appKey: sanitizeShortText(app.appKey, 160),
    slug: sanitizeShortText(app.slug, 64),
    name: sanitizeShortText(app.name, 64),
    sandbox: app.sandbox === true,
    permissions: sanitizePermissions(app.permissions),
    updatedAt:
      typeof app.updatedAt === "string" && app.updatedAt.length > 0
        ? app.updatedAt
        : new Date().toISOString(),
  };
  const record: StoredAppRecord = { userId, ...metadata };
  const key = bucketId(userId, metadata.appKey);
  knownApps.set(key, record);
  const db = await openSecurityDb();
  if (db) {
    await idbPut(db, "apps", key, record);
  }
  return metadata;
}

export async function listKnownApps(userId: string): Promise<KnownHostApp[]> {
  const db = await openSecurityDb();
  if (db) {
    const rows = await idbGetAll<StoredAppRecord>(db, "apps");
    for (const row of rows) {
      if (!isPlainRecord(row.value) || typeof row.value.appKey !== "string") continue;
      if (row.value.userId !== userId) continue;
      const key = bucketId(userId, row.value.appKey);
      if (!knownApps.has(key)) {
        knownApps.set(key, {
          userId,
          appKey: row.value.appKey,
          slug: sanitizeShortText(row.value.slug, 64),
          name: sanitizeShortText(row.value.name, 64),
          sandbox: row.value.sandbox === true,
          permissions: sanitizePermissions(row.value.permissions),
          updatedAt:
            typeof row.value.updatedAt === "string"
              ? row.value.updatedAt
              : new Date().toISOString(),
        });
      }
    }
  }
  const addSyntheticApp = (appKey: string) => {
    const key = bucketId(userId, appKey);
    if (knownApps.has(key)) return;
    const slug = (appKey.replace(/^(?:app|slug|sandbox):/, "") || appKey).slice(0, 64);
    knownApps.set(key, {
      userId,
      appKey: appKey.slice(0, 160),
      slug,
      name: slug,
      sandbox: appKey.startsWith("sandbox:"),
      permissions: {},
      updatedAt: new Date().toISOString(),
    });
  };
  for (const key of [
    ...webPermissions.keys(),
    ...nativePermissions.keys(),
    ...auditBuckets.keys(),
  ]) {
    const parsed = parseBucketId(key);
    if (parsed && parsed.userId === userId) addSyntheticApp(parsed.appKey);
  }
  const result: KnownHostApp[] = [];
  for (const record of knownApps.values()) {
    if (record.userId !== userId) continue;
    result.push({
      appKey: record.appKey,
      slug: record.slug,
      name: record.name,
      sandbox: record.sandbox,
      permissions: record.permissions,
      updatedAt: record.updatedAt,
    });
  }
  result.sort((left, right) =>
    left.updatedAt < right.updatedAt ? 1 : left.updatedAt > right.updatedAt ? -1 : 0,
  );
  return result;
}

export function listKnownAppsSync(userId?: string): KnownHostApp[] {
  const result: KnownHostApp[] = [];
  for (const record of knownApps.values()) {
    if (userId !== undefined && record.userId !== userId) continue;
    result.push({
      appKey: record.appKey,
      slug: record.slug,
      name: record.name,
      sandbox: record.sandbox,
      permissions: record.permissions,
      updatedAt: record.updatedAt,
    });
  }
  return result;
}

async function getKnownAppMetadata(userId: string, appKey: string): Promise<KnownHostApp | null> {
  const key = bucketId(userId, appKey);
  const cached = knownApps.get(key);
  if (cached) {
    return {
      appKey: cached.appKey,
      slug: cached.slug,
      name: cached.name,
      sandbox: cached.sandbox,
      permissions: cached.permissions,
      updatedAt: cached.updatedAt,
    };
  }
  const db = await openSecurityDb();
  if (!db) return null;
  const stored = await idbGet<StoredAppRecord>(db, "apps", key);
  if (!isPlainRecord(stored) || typeof stored.appKey !== "string") return null;
  const metadata: KnownHostApp = {
    appKey: stored.appKey,
    slug: sanitizeShortText(stored.slug, 64),
    name: sanitizeShortText(stored.name, 64),
    sandbox: stored.sandbox === true,
    permissions: sanitizePermissions(stored.permissions),
    updatedAt: typeof stored.updatedAt === "string" ? stored.updatedAt : new Date().toISOString(),
  };
  knownApps.set(key, { userId, ...metadata });
  return metadata;
}

export async function getKnownApp(userId: string, appKey: string): Promise<KnownHostApp | null> {
  return getKnownAppMetadata(userId, appKey);
}

// ---------------------------------------------------------------------------
// Audit ring
// ---------------------------------------------------------------------------

function randomId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  }
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function stripQueryStrings(value: string): string {
  return value.replace(/\?[^\s]*/g, "");
}

function sanitizeAuditString(value: unknown): string {
  if (typeof value !== "string") return "";
  return value.replace(CONTROL_CHARS, "").trim().slice(0, MAX_SANITIZED_STRING);
}

function sanitizeAuditOrigin(value: unknown): string {
  const text = sanitizeAuditString(value);
  if (!text) return "";
  try {
    const parsed = new URL(text);
    return parsed.origin.slice(0, MAX_SANITIZED_STRING);
  } catch {
    return stripQueryStrings(text.split(/[?#]/)[0] ?? "").slice(0, MAX_SANITIZED_STRING);
  }
}

function sanitizeAuditPath(value: unknown): string {
  const text = sanitizeAuditString(value).split(/[?#]/)[0] ?? "";
  return stripQueryStrings(text).slice(0, MAX_SANITIZED_STRING);
}

function sanitizeAuditDetail(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  const text = stripQueryStrings(sanitizeAuditString(value));
  return text.length > 0 ? text.slice(0, MAX_SANITIZED_STRING) : null;
}

function normalizeAuditNumber(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? Math.max(0, Math.floor(value)) : 0;
}

export function sanitizeAuditEntry(entry: unknown): PermissionAuditEntry {
  const record = isPlainRecord(entry) ? entry : {};
  const createdAtRaw = typeof record.createdAt === "string" ? record.createdAt : "";
  const createdAtParsed = Date.parse(createdAtRaw);
  const createdAt = Number.isFinite(createdAtParsed)
    ? new Date(createdAtParsed).toISOString()
    : new Date().toISOString();
  const sanitized: PermissionAuditEntry = {
    id: sanitizeAuditString(record.id) || randomId(),
    outcome: sanitizeAuditString(record.outcome) || "ok",
    detail: sanitizeAuditDetail(record.detail),
    createdAt,
  };
  if (isPermissionId(record.permission)) sanitized.permission = record.permission;
  const action = sanitizeAuditString(record.action);
  if (action) sanitized.action = action;
  const endpointId = sanitizeAuditString(record.endpointId);
  if (endpointId) sanitized.endpointId = endpointId;
  const origin = sanitizeAuditOrigin(record.origin);
  if (origin) sanitized.origin = origin;
  const method = sanitizeAuditString(record.method);
  if (method) sanitized.method = method;
  const path = sanitizeAuditPath(record.path);
  if (path) sanitized.path = path;
  if (record.statusCode === null || typeof record.statusCode === "number") {
    sanitized.statusCode =
      typeof record.statusCode === "number" && Number.isFinite(record.statusCode)
        ? Math.trunc(record.statusCode)
        : null;
  }
  if (record.reqBytes !== undefined) sanitized.reqBytes = normalizeAuditNumber(record.reqBytes);
  if (record.resBytes !== undefined) sanitized.resBytes = normalizeAuditNumber(record.resBytes);
  if (record.durationMs !== undefined) {
    sanitized.durationMs = normalizeAuditNumber(record.durationMs);
  }
  return sanitized;
}

function nextAuditStamp(): number {
  const now = Date.now();
  auditStamp = Math.max(now, auditStamp + 1);
  return auditStamp;
}

function evictMemoryAuditBuckets(protectedKey?: string): void {
  while (auditBuckets.size > MAX_AUDIT_BUCKETS) {
    let oldestKey: string | null = null;
    let oldestStamp = Number.POSITIVE_INFINITY;
    for (const [key, bucket] of auditBuckets) {
      if (key === protectedKey) continue;
      if (bucket.updatedAt < oldestStamp) {
        oldestStamp = bucket.updatedAt;
        oldestKey = key;
      }
    }
    if (!oldestKey) break;
    auditBuckets.delete(oldestKey);
  }
}

async function evictIndexedDbAuditBuckets(db: IDBDatabase, protectedKey: string): Promise<void> {
  const rows = await idbGetAll<StoredAuditBucket>(db, "audit");
  if (rows.length <= MAX_AUDIT_BUCKETS) return;
  const ordered = rows
    .map((row) => ({
      key: row.key,
      updatedAt:
        isPlainRecord(row.value) &&
        typeof (row.value as Record<string, unknown>).updatedAt === "number"
          ? ((row.value as Record<string, unknown>).updatedAt as number)
          : 0,
    }))
    .filter((row) => row.key !== protectedKey)
    .sort((left, right) => left.updatedAt - right.updatedAt);
  let excess = rows.length - MAX_AUDIT_BUCKETS;
  for (const row of ordered) {
    if (excess <= 0) break;
    if (typeof row.key === "string") {
      await idbDelete(db, "audit", row.key);
      excess -= 1;
    }
  }
}

function mergeAuditEntries(
  primary: readonly PermissionAuditEntry[],
  secondary: readonly PermissionAuditEntry[],
): PermissionAuditEntry[] {
  const seen = new Set<string>();
  const merged: PermissionAuditEntry[] = [];
  for (const entry of [...primary, ...secondary]) {
    if (seen.has(entry.id)) continue;
    seen.add(entry.id);
    merged.push(entry);
  }
  merged.sort((left, right) => {
    if (left.createdAt === right.createdAt) return 0;
    return left.createdAt < right.createdAt ? 1 : -1;
  });
  return merged.slice(0, MAX_AUDIT_ENTRIES);
}

function mapNativeAuditEntry(raw: unknown): PermissionAuditEntry | null {
  if (!isPlainRecord(raw)) return null;
  const candidate: Record<string, unknown> = {
    id: raw.id,
    permission: raw.permission,
    action: raw.action,
    outcome: raw.outcome,
    detail: raw.detail,
    createdAt: raw.createdAt,
  };
  if (!isPermissionId(candidate.permission)) candidate.permission = undefined;
  return sanitizeAuditEntry(candidate);
}

function getAuditBucketSync(userId: string, appKey: string): StoredAuditBucket | undefined {
  return auditBuckets.get(bucketId(userId, appKey));
}

export function getCachedAuditEntries(
  userId: string,
  appKey: string,
  limit = MAX_AUDIT_ENTRIES,
): PermissionAuditEntry[] {
  const bucket = getAuditBucketSync(userId, appKey);
  if (!bucket) return [];
  return bucket.entries.slice(0, Math.max(0, Math.min(MAX_AUDIT_ENTRIES, limit)));
}

export function appendAudit(
  userId: string,
  appKey: string,
  entry: unknown,
): Promise<PermissionAuditEntry> {
  const sanitized = sanitizeAuditEntry(entry);
  const key = bucketId(userId, appKey);
  const existing = auditBuckets.get(key);
  const nextBucket: StoredAuditBucket = {
    appKey,
    entries: [sanitized, ...(existing?.entries ?? [])].slice(0, MAX_AUDIT_ENTRIES),
    updatedAt: nextAuditStamp(),
  };
  auditBuckets.set(key, nextBucket);
  evictMemoryAuditBuckets(key);
  const persist = async (): Promise<PermissionAuditEntry> => {
    const bridge = nativePermissionsHost();
    if (bridge) {
      if (typeof bridge.appendDevicePermissionAudit === "function") {
        try {
          const expectedGeneration = await expectedGenerationFor(bridge);
          await bridge.appendDevicePermissionAudit({
            expectedGeneration,
            appKey,
            permission: sanitized.permission ?? "net.egress",
            action: sanitized.action ?? sanitized.endpointId ?? sanitized.method ?? "audit",
            outcome: sanitized.outcome,
            detail: sanitized.detail ?? null,
          });
        } catch {
          /* Local ring keeps the sanitized entry even if native persistence fails. */
        }
      }
      return sanitized;
    }
    const db = await openSecurityDb();
    if (db) {
      await idbPut(db, "audit", key, nextBucket);
      await evictIndexedDbAuditBuckets(db, key);
    }
    return sanitized;
  };
  const pending = persist();
  return Object.assign(pending, sanitized);
}

export async function loadAuditEntries(
  userId: string,
  appKey: string,
  limit = MAX_AUDIT_ENTRIES,
): Promise<PermissionAuditEntry[]> {
  const key = bucketId(userId, appKey);
  const bridge = nativePermissionsHost();
  if (bridge) {
    if (
      !clearedNativeAuditBuckets.has(key) &&
      typeof bridge.listDevicePermissionAudit === "function"
    ) {
      try {
        const expectedGeneration = await expectedGenerationFor(bridge);
        const rows = await bridge.listDevicePermissionAudit({
          expectedGeneration,
          appKey,
          limit: Math.max(1, Math.min(MAX_AUDIT_ENTRIES, limit)),
        });
        const remote = Array.isArray(rows)
          ? rows
              .map((row) => mapNativeAuditEntry(row))
              .filter((row): row is PermissionAuditEntry => row !== null)
          : [];
        const merged = mergeAuditEntries(remote, auditBuckets.get(key)?.entries ?? []);
        if (merged.length > 0 || !auditBuckets.has(key)) {
          auditBuckets.set(key, { appKey, entries: merged, updatedAt: nextAuditStamp() });
          evictMemoryAuditBuckets(key);
        }
        return merged.slice(0, Math.max(0, Math.min(MAX_AUDIT_ENTRIES, limit)));
      } catch {
        /* Fall through to the local ring. */
      }
    }
    const local = auditBuckets.get(key)?.entries ?? [];
    return local.slice(0, Math.max(0, Math.min(MAX_AUDIT_ENTRIES, limit)));
  }
  let bucket = auditBuckets.get(key);
  if (!bucket) {
    const db = await openSecurityDb();
    if (db) {
      const stored = await idbGet<StoredAuditBucket>(db, "audit", key);
      if (isPlainRecord(stored) && Array.isArray(stored.entries)) {
        const entries = stored.entries
          .map((raw) => sanitizeAuditEntry(raw))
          .slice(0, MAX_AUDIT_ENTRIES);
        bucket = {
          appKey,
          entries,
          updatedAt: typeof stored.updatedAt === "number" ? stored.updatedAt : nextAuditStamp(),
        };
        auditBuckets.set(key, bucket);
        evictMemoryAuditBuckets(key);
      }
    }
  }
  if (!bucket) return [];
  return bucket.entries.slice(0, Math.max(0, Math.min(MAX_AUDIT_ENTRIES, limit)));
}

export const listAuditEntries = loadAuditEntries;

export async function listAudit(
  userId: string,
  appKey: string,
  limit = MAX_AUDIT_ENTRIES,
): Promise<PermissionAuditEntry[]> {
  return loadAuditEntries(userId, appKey, limit);
}

export async function clearAudit(userId: string, appKey: string): Promise<void> {
  const key = bucketId(userId, appKey);
  auditBuckets.delete(key);
  clearedNativeAuditBuckets.add(key);
  const db = await openSecurityDb();
  if (db) await idbDelete(db, "audit", key);
}

// ---------------------------------------------------------------------------
// Unified sandbox wipe
// ---------------------------------------------------------------------------

export async function wipeSandboxAppState(userId: string, sandboxAppKey: string): Promise<void> {
  clearOnceGrantsFor(userId, sandboxAppKey);
  await clearPermissionRecords(userId, sandboxAppKey);
  await clearAudit(userId, sandboxAppKey);
  const appEpoch = bumpEpoch(userId, sandboxAppKey, "*");
  for (const permission of ALL_PERMISSION_IDS) bumpEpoch(userId, sandboxAppKey, permission);
  emitPermissionChange({
    userId,
    appKey: sandboxAppKey,
    epoch: appEpoch,
    kind: "sandbox_wiped",
  });
  try {
    const audio = await import("./BackgroundAudioEngine.js");
    audio.stopBackgroundAudioForApp(userId, sandboxAppKey, "sandbox_wiped");
  } catch {
    /* Background audio teardown is best-effort. */
  }
  try {
    const extensions = await import("./ExtensionBrokers.js");
    extensions.clearScheduledNotificationsForApp(userId, sandboxAppKey);
    extensions.clearNotificationRateForApp(userId, sandboxAppKey);
    extensions.clearLocationSessionForApp(userId, sandboxAppKey);
    await extensions.releaseWakeLock(userId, sandboxAppKey);
  } catch {
    /* Extension teardown is best-effort. */
  }
  // Keep the sandbox available for retry until key rotation succeeds.
  const vault = await import("./VaultBroker.js");
  await vault.clearAppVault(userId, sandboxAppKey);
}

// ---------------------------------------------------------------------------
// Compatibility aliases
// ---------------------------------------------------------------------------

export const registerKnownApp = rememberKnownApp;
export const upsertKnownApp = rememberKnownApp;
export const recordKnownApp = rememberKnownApp;
export const saveKnownApp = rememberKnownApp;
export const getKnownApps = listKnownApps;
export const listKnownHostApps = listKnownApps;
export const recordPermissionDecision = applyPermissionDecision;

// ---------------------------------------------------------------------------
// Session lifecycle
// ---------------------------------------------------------------------------

onSessionReset(() => {
  onceGrants.clear();
  nativePermissions.clear();
  nativeLoaded.clear();
  clearedNativeAuditBuckets.clear();
});
