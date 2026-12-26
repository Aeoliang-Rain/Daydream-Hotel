import { canonicalPolicyJcs } from "@daydream/contracts";
import { type NativeAdapter, nativeHost, onSessionReset } from "@daydream/sdk/host";
import { hostInstanceId, subscribePermissionChanges } from "./PermissionLedger.js";

const VAULT_DB_NAME = "daydream_host_vault_v3";
const VAULT_DB_VERSION = 1;
const CONTEXT_CHARS = /[\p{Cc}]/gu;
const VAULT_KEY_PATTERN = /^[A-Za-z0-9_:.-]{1,128}$/;

export const MAX_VAULT_KEYS = 1000;
export const MAX_VAULT_ENTRY_BYTES = 4 * 1048576;
export const MAX_VAULT_TOTAL_BYTES = 64 * 1048576;
export const PROTECTED_UNLOCK_LEASE_MS = 300_000;
const MAX_TTL_MS = 315360000000;
const MIN_TTL_MS = 1000;

export type VaultTier = "standard" | "protected";

export interface VaultGetResult {
  value: unknown;
  version: number;
  tier?: VaultTier | null;
  updatedAt?: string | null;
  expiresAt?: number | null;
}

export interface VaultSetResult {
  key: string;
  version: number;
  tier: VaultTier;
  plaintextBytes: number;
  updatedAt: string;
  expiresAt: number | null;
}

export interface VaultDeleteResult {
  deleted: boolean;
}

export interface VaultEntrySummary {
  key: string;
  tier: VaultTier;
  version: number;
  plaintextBytes: number;
  updatedAt: string;
  expiresAt: number | null;
}

export interface VaultListResult {
  items: VaultEntrySummary[];
  hasMore: boolean;
  nextCursor: string | null;
}

export interface VaultStatsResult {
  keyCount: number;
  totalPlaintextBytes: number;
  maxKeys: number;
  maxTotalBytes: number;
  maxEntryBytes: number;
  protectedUnlocked: boolean;
  vaultEpoch: number;
}

export interface VaultClearOptions {
  gestureVerified?: boolean;
}

export interface VaultClearResult {
  cleared: true;
  vaultEpoch: number;
}

export interface VaultGetOptions {
  tier?: VaultTier;
}

export interface VaultSetOptions {
  tier?: VaultTier;
  expectedVersion?: number;
  ifAbsent?: boolean;
  ttlMs?: number;
}

export interface VaultDeleteOptions {
  tier?: VaultTier;
  expectedVersion?: number;
}

export interface VaultListOptions {
  prefix?: string;
  tier?: VaultTier;
  limit?: number;
  cursor?: string;
}

export interface ProtectedUnlockConfirmation {
  appName: string;
  sandbox: boolean;
  operation: string;
}

export interface VaultHostHooks {
  requireUserGesture?: () => boolean | undefined | Promise<boolean | undefined>;
  consumeUserGesture?: () => boolean | undefined | Promise<boolean | undefined>;
  confirmProtectedUnlock?: (info: ProtectedUnlockConfirmation) => Promise<boolean>;
}

export interface VaultBrokerOptions extends VaultHostHooks {
  policy?: () => Readonly<import("@daydream/contracts").EffectiveLimits>;
  userId: string;
  appKey: string;
  appName?: string;
  sandbox?: boolean;
  hooks?: VaultHostHooks;
}

export interface StoredVaultPasskey {
  credentialId: Uint8Array;
  publicKeySpkiOrCose: JsonWebKey | ArrayBuffer;
  createdAt?: string;
  rpId?: string;
}

interface VaultPartition {
  partitionId: string;
  instanceId: string;
  userId: string;
  appKey: string;
}

interface WrappedDek {
  iv: Uint8Array;
  ct: Uint8Array;
}

interface VaultEntryMetaRecord {
  tier: VaultTier;
  version: number;
  plaintextBytes: number;
  updatedAt: string;
  expiresAt: number | null;
}

interface VaultMetaRecord {
  vaultEpoch: number;
  wrappedDekStandard: WrappedDek;
  wrappedDekProtected: WrappedDek;
  totalPlaintextBytes: number;
  entries: Record<string, VaultEntryMetaRecord>;
}

interface StoredEntryCipher {
  iv: Uint8Array;
  ciphertext: Uint8Array;
}

interface CodedError extends Error {
  code?: string;
  status?: number;
  retryAfterSeconds?: number;
  retryable?: boolean;
  details?: Record<string, unknown>;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function codedVaultError(
  code: string,
  message: string,
  status: number,
  retryable = false,
  details?: Record<string, unknown>,
): CodedError {
  const error = Error(message) as CodedError;
  error.code = code;
  error.status = status;
  error.retryable = retryable;
  if (details !== undefined) error.details = details;
  return error;
}

function statusForCode(code: string): number {
  switch (code) {
    case "VAULT_LOCKED":
      return 423;
    case "VAULT_VERIFICATION_FAILED":
    case "USER_GESTURE_REQUIRED":
      return 403;
    case "VAULT_QUOTA_EXCEEDED":
      return 413;
    case "VAULT_INTEGRITY_ERROR":
    case "CONFLICT_VERSION":
      return 409;
    case "VALIDATION_FAILED":
      return 400;
    case "RESOURCE_NOT_FOUND":
      return 404;
    case "NOT_IMPLEMENTED":
      return 501;
    default:
      return 500;
  }
}

function errorCodeOf(error: unknown): string | undefined {
  if (isPlainRecord(error) && typeof error.code === "string") return error.code;
  if (error instanceof Error) {
    const candidate = (error as CodedError).code;
    if (typeof candidate === "string") return candidate;
    if (/^[A-Z][A-Z0-9_]+$/.test(error.message)) return error.message;
  }
  return undefined;
}

function normalizeVaultError(cause: unknown): CodedError {
  const code = errorCodeOf(cause);
  if (code) {
    const record = isPlainRecord(cause) ? cause : {};
    const status = typeof record.status === "number" ? record.status : statusForCode(code);
    const retryable = typeof record.retryable === "boolean" ? record.retryable : false;
    const message =
      cause instanceof Error && cause.message.length > 0
        ? cause.message
        : typeof record.message === "string" && record.message.length > 0
          ? record.message
          : code;
    const details = isPlainRecord(record.details) ? record.details : undefined;
    return codedVaultError(code, message, status, retryable, details);
  }
  return codedVaultError(
    "VAULT_INTEGRITY_ERROR",
    cause instanceof Error && cause.message.length > 0 ? cause.message : "加密储存仓操作失败",
    409,
    false,
  );
}

function bufferOf(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecode(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw Error("INVALID_BASE64URL");
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function normalizeChallengeValue(value: string): string {
  return value.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function toBytes(value: unknown): Uint8Array | null {
  if (typeof value === "string") return new TextEncoder().encode(value);
  if (value instanceof Uint8Array) return new Uint8Array(value);
  if (value instanceof ArrayBuffer) return new Uint8Array(value.slice(0));
  if (ArrayBuffer.isView(value)) {
    const view = value as ArrayBufferView;
    return new Uint8Array(view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength));
  }
  return null;
}

function sanitizeAppName(value: unknown): string {
  if (typeof value !== "string") return "小程序";
  const cleaned = value.replace(CONTEXT_CHARS, "").trim().slice(0, 64);
  return cleaned.length > 0 ? cleaned : "小程序";
}

function requireVaultKey(value: unknown): string {
  if (
    typeof value !== "string" ||
    !VAULT_KEY_PATTERN.test(value) ||
    value === "." ||
    value === ".."
  ) {
    throw codedVaultError("VALIDATION_FAILED", "加密储存仓键无效", 400);
  }
  return value;
}

function parseTier(value: unknown): VaultTier | undefined {
  if (value === undefined) return undefined;
  if (value === "standard" || value === "protected") return value;
  throw codedVaultError("VALIDATION_FAILED", "加密储存仓档位无效", 400);
}

function parseIntegerOption(
  value: unknown,
  min: number,
  max: number,
  message: string,
): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw codedVaultError("VALIDATION_FAILED", message, 400);
  }
  return value;
}

function partitionFor(userId: string, appKey: string): VaultPartition {
  const instanceId = hostInstanceId();
  return {
    partitionId: `${instanceId}\0${userId}\0${appKey}`,
    instanceId,
    userId,
    appKey,
  };
}

function entryStorageKey(partitionId: string, key: string): string {
  return `${partitionId}\0${key}`;
}

function wrapAad(partition: VaultPartition, vaultEpoch: number, tier: VaultTier): Uint8Array {
  return new TextEncoder().encode(
    canonicalPolicyJcs({
      v: 3,
      instanceId: partition.instanceId,
      userId: partition.userId,
      appKey: partition.appKey,
      vaultEpoch,
      tier,
    }),
  );
}

function entryAad(
  partition: VaultPartition,
  vaultEpoch: number,
  key: string,
  tier: VaultTier,
  version: number,
  expiresAt: number | null,
): Uint8Array {
  return new TextEncoder().encode(
    canonicalPolicyJcs({
      v: 3,
      instanceId: partition.instanceId,
      userId: partition.userId,
      appKey: partition.appKey,
      vaultEpoch,
      key,
      tier,
      version,
      expiresAt,
    }),
  );
}

// ---------------------------------------------------------------------------
// IndexedDB helpers and memory fallback
// ---------------------------------------------------------------------------

let vaultDbPromise: Promise<IDBDatabase | null> | null = null;
const memoryWrapKey: { key: CryptoKey | null } = { key: null };
const memoryMetas = new Map<string, VaultMetaRecord>();
const memoryEntries = new Map<string, StoredEntryCipher>();
let memoryPasskey: StoredVaultPasskey | null = null;
let memoryPasskeyLoaded = false;
const protectedUnlocks = new Map<string, number>();
const partitionQueues = new Map<string, Promise<unknown>>();
const revocationEpochs = new Map<string, number>();
let sessionRevocationSeq = 0;

function revocationToken(partitionId: string): string {
  return `${sessionRevocationSeq}:${revocationEpochs.get(partitionId) ?? 0}`;
}

function bumpRevocation(partitionId: string): void {
  revocationEpochs.set(partitionId, (revocationEpochs.get(partitionId) ?? 0) + 1);
}

function openVaultDb(): Promise<IDBDatabase | null> {
  if (typeof indexedDB === "undefined") return Promise.resolve(null);
  if (vaultDbPromise) return vaultDbPromise;
  vaultDbPromise = new Promise<IDBDatabase | null>((resolve) => {
    let settled = false;
    const finish = (db: IDBDatabase | null) => {
      if (settled) return;
      settled = true;
      resolve(db);
    };
    try {
      const request = indexedDB.open(VAULT_DB_NAME, VAULT_DB_VERSION);
      request.onupgradeneeded = () => {
        try {
          const db = request.result;
          if (!db.objectStoreNames.contains("master")) db.createObjectStore("master");
          if (!db.objectStoreNames.contains("meta")) db.createObjectStore("meta");
          if (!db.objectStoreNames.contains("entries")) db.createObjectStore("entries");
        } catch {
          /* Fall back to memory storage when the database cannot be upgraded. */
        }
      };
      request.onsuccess = () => finish(request.result);
      request.onerror = () => finish(null);
      request.onblocked = () => finish(null);
    } catch {
      finish(null);
    }
  });
  return vaultDbPromise;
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

function idbGetAllKeys(db: IDBDatabase, store: string): Promise<string[]> {
  return new Promise((resolve) => {
    const keys: string[] = [];
    try {
      const tx = db.transaction(store, "readonly");
      const request = tx.objectStore(store).getAllKeys();
      request.onsuccess = () => {
        for (const key of request.result ?? []) {
          if (typeof key === "string") keys.push(key);
        }
        resolve(keys);
      };
      request.onerror = () => resolve(keys);
      tx.onerror = () => resolve(keys);
      tx.onabort = () => resolve(keys);
    } catch {
      resolve(keys);
    }
  });
}

function serializePartition<T>(partitionId: string, task: () => Promise<T>): Promise<T> {
  const previous = partitionQueues.get(partitionId) ?? Promise.resolve();
  const next = previous.then(task, task);
  partitionQueues.set(
    partitionId,
    next.catch(() => undefined),
  );
  return next;
}

// ---------------------------------------------------------------------------
// Crypto helpers
// ---------------------------------------------------------------------------

async function generateWrapKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]) as unknown as Promise<CryptoKey>;
}

async function getWrapKey(): Promise<CryptoKey> {
  if (memoryWrapKey.key) return memoryWrapKey.key;
  const db = await openVaultDb();
  if (db) {
    const stored = await idbGet<CryptoKey>(db, "master", "wrapKey");
    if (stored && typeof stored === "object") {
      memoryWrapKey.key = stored;
      return stored;
    }
  }
  if (typeof crypto === "undefined" || !crypto.subtle) {
    throw codedVaultError("VAULT_INTEGRITY_ERROR", "当前环境不支持加密储存仓", 409);
  }
  const key = await generateWrapKey();
  memoryWrapKey.key = key;
  if (db) await idbPut(db, "master", "wrapKey", key);
  return key;
}

async function wrapDek(
  wrapKey: CryptoKey,
  rawDek: Uint8Array,
  aad: Uint8Array,
): Promise<WrappedDek> {
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: bufferOf(iv), additionalData: bufferOf(aad) },
    wrapKey,
    bufferOf(rawDek),
  );
  return { iv, ct: new Uint8Array(ciphertext) };
}

async function unwrapDek(
  wrapKey: CryptoKey,
  wrapped: WrappedDek,
  aad: Uint8Array,
): Promise<Uint8Array> {
  try {
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: bufferOf(wrapped.iv), additionalData: bufferOf(aad) },
      wrapKey,
      bufferOf(wrapped.ct),
    );
    return new Uint8Array(plaintext);
  } catch {
    throw codedVaultError("VAULT_INTEGRITY_ERROR", "加密储存仓密钥校验失败", 409);
  }
}

async function importDek(raw: Uint8Array): Promise<CryptoKey> {
  if (raw.byteLength !== 32) {
    throw codedVaultError("VAULT_INTEGRITY_ERROR", "加密储存仓密钥长度无效", 409);
  }
  try {
    return await crypto.subtle.importKey(
      "raw",
      bufferOf(raw),
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } catch {
    throw codedVaultError("VAULT_INTEGRITY_ERROR", "加密储存仓密钥无效", 409);
  }
}

async function unwrapTierDek(
  partition: VaultPartition,
  meta: VaultMetaRecord,
  tier: VaultTier,
): Promise<CryptoKey> {
  const wrapKey = await getWrapKey();
  const wrapped = tier === "protected" ? meta.wrappedDekProtected : meta.wrappedDekStandard;
  const raw = await unwrapDek(wrapKey, wrapped, wrapAad(partition, meta.vaultEpoch, tier));
  return importDek(raw);
}

async function encryptEntry(
  dek: CryptoKey,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Promise<StoredEntryCipher> {
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: bufferOf(iv), additionalData: bufferOf(aad) },
    dek,
    bufferOf(plaintext),
  );
  return { iv, ciphertext: new Uint8Array(ciphertext) };
}

async function decryptEntry(
  dek: CryptoKey,
  aad: Uint8Array,
  stored: StoredEntryCipher,
): Promise<Uint8Array> {
  try {
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: bufferOf(stored.iv), additionalData: bufferOf(aad) },
      dek,
      bufferOf(stored.ciphertext),
    );
    return new Uint8Array(plaintext);
  } catch {
    throw codedVaultError("VAULT_INTEGRITY_ERROR", "加密储存仓条目校验失败", 409);
  }
}

function normalizeWrappedDek(value: unknown): WrappedDek | null {
  if (!isPlainRecord(value)) return null;
  const iv = toBytes(value.iv);
  const ct = toBytes(value.ct);
  if (!iv || !ct) return null;
  return { iv, ct };
}

function normalizeEntryMeta(value: unknown): VaultEntryMetaRecord | null {
  if (!isPlainRecord(value)) return null;
  const tier =
    value.tier === "protected" ? "protected" : value.tier === "standard" ? "standard" : null;
  if (!tier) return null;
  const version =
    typeof value.version === "number" && Number.isInteger(value.version) && value.version >= 1
      ? value.version
      : 1;
  const plaintextBytes =
    typeof value.plaintextBytes === "number" &&
    Number.isFinite(value.plaintextBytes) &&
    value.plaintextBytes >= 0
      ? Math.floor(value.plaintextBytes)
      : 0;
  const updatedAt =
    typeof value.updatedAt === "string" && value.updatedAt.length > 0
      ? value.updatedAt
      : new Date().toISOString();
  const expiresAt =
    typeof value.expiresAt === "number" && Number.isFinite(value.expiresAt)
      ? Math.floor(value.expiresAt)
      : null;
  return { tier, version, plaintextBytes, updatedAt, expiresAt };
}

function normalizeMetaRecord(raw: unknown): VaultMetaRecord | null {
  if (!isPlainRecord(raw)) return null;
  if (
    typeof raw.vaultEpoch !== "number" ||
    !Number.isInteger(raw.vaultEpoch) ||
    raw.vaultEpoch < 1
  ) {
    return null;
  }
  const wrappedDekStandard = normalizeWrappedDek(raw.wrappedDekStandard);
  const wrappedDekProtected = normalizeWrappedDek(raw.wrappedDekProtected);
  if (!wrappedDekStandard || !wrappedDekProtected) return null;
  const entries = Object.create(null) as Record<string, VaultEntryMetaRecord>;
  if (isPlainRecord(raw.entries)) {
    for (const [key, value] of Object.entries(raw.entries)) {
      const meta = normalizeEntryMeta(value);
      if (meta) entries[key] = meta;
    }
  }
  const totalPlaintextBytes =
    typeof raw.totalPlaintextBytes === "number" &&
    Number.isFinite(raw.totalPlaintextBytes) &&
    raw.totalPlaintextBytes >= 0
      ? Math.floor(raw.totalPlaintextBytes)
      : 0;
  return {
    vaultEpoch: raw.vaultEpoch,
    wrappedDekStandard,
    wrappedDekProtected,
    totalPlaintextBytes,
    entries,
  };
}

async function createEmptyMeta(
  partition: VaultPartition,
  vaultEpoch: number,
): Promise<VaultMetaRecord> {
  const wrapKey = await getWrapKey();
  const standardRaw = randomBytes(32);
  const protectedRaw = randomBytes(32);
  const wrappedDekStandard = await wrapDek(
    wrapKey,
    standardRaw,
    wrapAad(partition, vaultEpoch, "standard"),
  );
  const wrappedDekProtected = await wrapDek(
    wrapKey,
    protectedRaw,
    wrapAad(partition, vaultEpoch, "protected"),
  );
  return {
    vaultEpoch,
    wrappedDekStandard,
    wrappedDekProtected,
    totalPlaintextBytes: 0,
    entries: Object.create(null) as Record<string, VaultEntryMetaRecord>,
  };
}

async function loadMeta(partitionId: string): Promise<VaultMetaRecord | null> {
  const cached = memoryMetas.get(partitionId);
  if (cached) return cached;
  const db = await openVaultDb();
  if (!db) return null;
  const stored = await idbGet<unknown>(db, "meta", partitionId);
  if (stored === undefined) return null;
  const normalized = normalizeMetaRecord(stored);
  if (!normalized) {
    throw codedVaultError("VAULT_INTEGRITY_ERROR", "加密储存仓元数据损坏", 409);
  }
  memoryMetas.set(partitionId, normalized);
  return normalized;
}

async function saveMeta(partitionId: string, meta: VaultMetaRecord): Promise<void> {
  memoryMetas.set(partitionId, meta);
  const db = await openVaultDb();
  if (db) await idbPut(db, "meta", partitionId, meta);
}

async function ensureMeta(partition: VaultPartition): Promise<VaultMetaRecord> {
  const existing = await loadMeta(partition.partitionId);
  if (existing) return existing;
  const created = await createEmptyMeta(partition, 1);
  await saveMeta(partition.partitionId, created);
  return created;
}

async function writeEntryCipher(
  partitionId: string,
  key: string,
  value: StoredEntryCipher,
): Promise<void> {
  const storageKey = entryStorageKey(partitionId, key);
  memoryEntries.set(storageKey, value);
  const db = await openVaultDb();
  if (db) await idbPut(db, "entries", storageKey, value);
}

async function readEntryCipher(
  partitionId: string,
  key: string,
): Promise<StoredEntryCipher | null> {
  const storageKey = entryStorageKey(partitionId, key);
  const db = await openVaultDb();
  if (db) {
    const stored = await idbGet<unknown>(db, "entries", storageKey);
    if (stored !== undefined) {
      if (!isPlainRecord(stored)) return null;
      const iv = toBytes(stored.iv);
      const ciphertext = toBytes(stored.ciphertext);
      if (!iv || !ciphertext) return null;
      return { iv, ciphertext };
    }
  }
  return memoryEntries.get(storageKey) ?? null;
}

async function deleteEntryCipher(partitionId: string, key: string): Promise<void> {
  const storageKey = entryStorageKey(partitionId, key);
  memoryEntries.delete(storageKey);
  const db = await openVaultDb();
  if (db) await idbDelete(db, "entries", storageKey);
}

async function deletePartitionEntryCiphers(
  partitionId: string,
  knownKeys: readonly string[],
): Promise<void> {
  const prefix = `${partitionId}\0`;
  for (const key of knownKeys) {
    memoryEntries.delete(entryStorageKey(partitionId, key));
  }
  for (const storageKey of Array.from(memoryEntries.keys())) {
    if (storageKey.startsWith(prefix)) memoryEntries.delete(storageKey);
  }
  const db = await openVaultDb();
  if (!db) return;
  const keys = await idbGetAllKeys(db, "entries");
  const targets = new Set<string>();
  for (const key of knownKeys) targets.add(entryStorageKey(partitionId, key));
  for (const key of keys) if (key.startsWith(prefix)) targets.add(key);
  for (const target of targets) await idbDelete(db, "entries", target);
}

function clearLease(partitionId: string): void {
  protectedUnlocks.delete(partitionId);
}

function lockNativePartition(partitionId: string): void {
  const parts = partitionId.split("\0");
  const appKey = parts.length >= 3 ? parts.slice(2).join("\0") : "";
  if (!appKey) return;
  const host = nativeHost();
  if (!host || typeof host.vaultLockProtected !== "function") return;
  void (async () => {
    try {
      const snapshot = await host.getConnectionSnapshot();
      await host.vaultLockProtected({
        expectedGeneration: snapshot.connectionGeneration,
        appKey,
      });
    } catch {
      /* The native lease is best-effort locked after local teardown. */
    }
  })();
}

function clearAllProtectedLeases(): void {
  const partitions = Array.from(protectedUnlocks.keys());
  protectedUnlocks.clear();
  for (const partitionId of partitions) lockNativePartition(partitionId);
}

function leaseActive(partitionId: string): boolean {
  const expiry = protectedUnlocks.get(partitionId);
  if (expiry === undefined) return false;
  if (Date.now() >= expiry) {
    protectedUnlocks.delete(partitionId);
    return false;
  }
  return true;
}

function refreshLease(partitionId: string): void {
  protectedUnlocks.set(partitionId, Date.now() + PROTECTED_UNLOCK_LEASE_MS);
}

if (typeof document !== "undefined") {
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") clearAllProtectedLeases();
  });
}

subscribePermissionChanges((event) => {
  if (event.kind === "updated") {
    if (event.permission !== "storage.vault") return;
    if (event.status?.granted === true) return;
  } else if (event.kind !== "reset" && event.kind !== "sandbox_wiped") {
    return;
  }
  const eventPartitionId = `${hostInstanceId()}\0${event.userId}\0${event.appKey}`;
  bumpRevocation(eventPartitionId);
  for (const partitionId of Array.from(protectedUnlocks.keys())) {
    const parts = partitionId.split("\0");
    const userId = parts[1] ?? "";
    const appKey = parts.length >= 3 ? parts.slice(2).join("\0") : "";
    if (userId === event.userId && appKey === event.appKey) {
      protectedUnlocks.delete(partitionId);
      lockNativePartition(partitionId);
    }
  }
});

onSessionReset(() => {
  sessionRevocationSeq += 1;
  clearAllProtectedLeases();
});

// ---------------------------------------------------------------------------
// Native bridge helpers
// ---------------------------------------------------------------------------

function nativeVaultBridge(): NativeAdapter | null {
  const host = nativeHost();
  if (!host) return null;
  if (
    typeof host.vaultGet === "function" ||
    typeof host.vaultSet === "function" ||
    typeof host.vaultDelete === "function" ||
    typeof host.vaultList === "function" ||
    typeof host.vaultStats === "function" ||
    typeof host.vaultClear === "function" ||
    typeof host.vaultUnlockProtected === "function" ||
    typeof host.vaultLockProtected === "function"
  ) {
    return host;
  }
  return null;
}

async function nativeExpectedGeneration(bridge: NativeAdapter): Promise<number> {
  const snapshot = await bridge.getConnectionSnapshot();
  return snapshot.connectionGeneration;
}

function normalizeGetResult(raw: unknown): VaultGetResult {
  const record = isPlainRecord(raw) ? raw : {};
  const version =
    typeof record.version === "number" && Number.isFinite(record.version) && record.version >= 0
      ? Math.floor(record.version)
      : 0;
  const rawTier = record.tier;
  const tier: VaultTier | null = rawTier === "standard" || rawTier === "protected" ? rawTier : null;
  const result: VaultGetResult = {
    value: record.value === undefined ? null : record.value,
    version,
    tier,
    updatedAt: typeof record.updatedAt === "string" ? record.updatedAt : null,
    expiresAt:
      typeof record.expiresAt === "number" && Number.isFinite(record.expiresAt)
        ? Math.floor(record.expiresAt)
        : null,
  };
  return result;
}

function normalizeSetResult(raw: unknown, fallbackKey: string): VaultSetResult {
  const record = isPlainRecord(raw) ? raw : {};
  const tier: VaultTier = record.tier === "protected" ? "protected" : "standard";
  const version =
    typeof record.version === "number" && Number.isFinite(record.version) && record.version >= 1
      ? Math.floor(record.version)
      : 1;
  const plaintextBytes =
    typeof record.plaintextBytes === "number" &&
    Number.isFinite(record.plaintextBytes) &&
    record.plaintextBytes >= 0
      ? Math.floor(record.plaintextBytes)
      : 0;
  return {
    key: typeof record.key === "string" && record.key.length > 0 ? record.key : fallbackKey,
    version,
    tier,
    plaintextBytes,
    updatedAt:
      typeof record.updatedAt === "string" && record.updatedAt.length > 0
        ? record.updatedAt
        : new Date().toISOString(),
    expiresAt:
      typeof record.expiresAt === "number" && Number.isFinite(record.expiresAt)
        ? Math.floor(record.expiresAt)
        : null,
  };
}

function normalizeListResult(raw: unknown): VaultListResult {
  const record = isPlainRecord(raw) ? raw : {};
  const items = Array.isArray(record.items)
    ? record.items.flatMap((item): VaultEntrySummary[] => {
        if (!isPlainRecord(item) || typeof item.key !== "string") return [];
        const meta = normalizeEntryMeta(item);
        if (!meta) return [];
        return [{ key: item.key, ...meta }];
      })
    : [];
  return {
    items,
    hasMore: record.hasMore === true,
    nextCursor: typeof record.nextCursor === "string" ? record.nextCursor : null,
  };
}

function normalizeStatsResult(raw: unknown): VaultStatsResult {
  const record = isPlainRecord(raw) ? raw : {};
  const numberOr = (value: unknown, fallback: number): number =>
    typeof value === "number" && Number.isFinite(value) && value >= 0
      ? Math.floor(value)
      : fallback;
  return {
    keyCount: numberOr(record.keyCount, 0),
    totalPlaintextBytes: numberOr(record.totalPlaintextBytes, 0),
    maxKeys: numberOr(record.maxKeys, MAX_VAULT_KEYS),
    maxTotalBytes: numberOr(record.maxTotalBytes, MAX_VAULT_TOTAL_BYTES),
    maxEntryBytes: numberOr(record.maxEntryBytes, MAX_VAULT_ENTRY_BYTES),
    protectedUnlocked: record.protectedUnlocked === true,
    vaultEpoch:
      typeof record.vaultEpoch === "number" &&
      Number.isFinite(record.vaultEpoch) &&
      record.vaultEpoch >= 1
        ? Math.floor(record.vaultEpoch)
        : 1,
  };
}

// ---------------------------------------------------------------------------
// WebAuthn P-256 verification
// ---------------------------------------------------------------------------

export interface WebAuthnAssertionLike {
  response?: {
    authenticatorData?: ArrayBuffer | Uint8Array;
    clientDataJSON?: ArrayBuffer | Uint8Array;
    signature?: ArrayBuffer | Uint8Array;
  };
  authenticatorData?: ArrayBuffer | Uint8Array;
  clientDataJSON?: ArrayBuffer | Uint8Array;
  signature?: ArrayBuffer | Uint8Array;
}

export interface VerifyP256AssertionInput {
  assertion?: WebAuthnAssertionLike | null;
  authenticatorData?: ArrayBuffer | Uint8Array;
  clientDataJSON?: ArrayBuffer | Uint8Array;
  signature?: ArrayBuffer | Uint8Array;
  expectedChallenge: string | ArrayBuffer | Uint8Array;
  publicKeySpkiOrCose: JsonWebKey | ArrayBuffer | Uint8Array;
  expectedOrigin?: string;
}

export function derEcdsaToP1363(signature: Uint8Array): Uint8Array | null {
  if (signature.length < 8 || signature[0] !== 0x30) return null;
  let offset = 1;
  const readLength = (): number | null => {
    if (offset >= signature.length) return null;
    const first = signature[offset]!;
    offset += 1;
    if (first < 0x80) return first;
    const count = first & 0x7f;
    if (count === 0 || count > 2 || offset + count > signature.length) return null;
    let length = 0;
    for (let index = 0; index < count; index += 1) {
      length = (length << 8) | signature[offset + index]!;
    }
    offset += count;
    return length;
  };
  const sequenceLength = readLength();
  if (sequenceLength === null || offset + sequenceLength > signature.length) return null;
  const sequenceEnd = offset + sequenceLength;
  const readInteger = (): Uint8Array | null => {
    if (offset >= sequenceEnd || signature[offset] !== 0x02) return null;
    offset += 1;
    const length = readLength();
    if (length === null || length === 0 || offset + length > sequenceEnd) return null;
    let start = offset;
    const end = offset + length;
    while (start < end - 1 && signature[start] === 0) start += 1;
    const value = signature.slice(start, end);
    if (value.length === 0 || value.length > 32) return null;
    offset = end;
    const padded = new Uint8Array(32);
    padded.set(value, 32 - value.length);
    return padded;
  };
  const r = readInteger();
  const s = readInteger();
  if (!r || !s) return null;
  const out = new Uint8Array(64);
  out.set(r, 0);
  out.set(s, 32);
  return out;
}

async function importP256PublicKey(key: JsonWebKey | ArrayBuffer | Uint8Array): Promise<CryptoKey> {
  try {
    if (key instanceof ArrayBuffer || ArrayBuffer.isView(key)) {
      const bytes = toBytes(key);
      if (!bytes) throw Error("INVALID_KEY");
      if ((bytes[0] ?? 0) >= 0xa0 && (bytes[0] ?? 0) <= 0xbf) {
        try {
          const jwk = coseKeyToJwk(bytes);
          return await crypto.subtle.importKey(
            "jwk",
            jwk,
            { name: "ECDSA", namedCurve: "P-256" },
            false,
            ["verify"],
          );
        } catch {
          /* Fall through to SPKI/raw key parsing. */
        }
      }
      try {
        return await crypto.subtle.importKey(
          "spki",
          bufferOf(bytes),
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"],
        );
      } catch {
        /* Try raw uncompressed/raw P-256 point encodings below. */
      }
      if (bytes.byteLength === 65 && bytes[0] === 0x04) {
        return await crypto.subtle.importKey(
          "raw",
          bufferOf(bytes),
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"],
        );
      }
      if (bytes.byteLength === 64) {
        const raw = new Uint8Array(65);
        raw[0] = 0x04;
        raw.set(bytes, 1);
        return await crypto.subtle.importKey(
          "raw",
          bufferOf(raw),
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"],
        );
      }
      throw Error("INVALID_KEY");
    }
    if (isPlainRecord(key)) {
      return await crypto.subtle.importKey(
        "jwk",
        key as JsonWebKey,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
    }
    throw Error("INVALID_KEY");
  } catch {
    throw codedVaultError("VAULT_VERIFICATION_FAILED", "通行密钥公钥无效", 403);
  }
}

export async function verifyWebAuthnP256Assertion(
  input: VerifyP256AssertionInput,
): Promise<boolean>;
export async function verifyWebAuthnP256Assertion(
  assertion: WebAuthnAssertionLike | null | undefined,
  expectedChallenge: string | ArrayBuffer | Uint8Array,
  publicKeySpkiOrCose: JsonWebKey | ArrayBuffer | Uint8Array,
  expectedOrigin?: string,
): Promise<boolean>;
export async function verifyWebAuthnP256Assertion(
  first: VerifyP256AssertionInput | WebAuthnAssertionLike | null | undefined,
  expectedChallengeArg?: string | ArrayBuffer | Uint8Array,
  publicKeyArg?: JsonWebKey | ArrayBuffer | Uint8Array,
  expectedOriginArg?: string,
): Promise<boolean> {
  try {
    let assertion: WebAuthnAssertionLike | null | undefined;
    let authenticatorDataRaw: unknown;
    let clientDataRaw: unknown;
    let signatureRaw: unknown;
    let expectedChallenge: string | ArrayBuffer | Uint8Array;
    let publicKey: JsonWebKey | ArrayBuffer | Uint8Array;
    let expectedOrigin: string | undefined;
    if (isPlainRecord(first) && "expectedChallenge" in first) {
      const options = first as unknown as VerifyP256AssertionInput;
      assertion = options.assertion;
      authenticatorDataRaw = options.authenticatorData;
      clientDataRaw = options.clientDataJSON;
      signatureRaw = options.signature;
      expectedChallenge = options.expectedChallenge;
      publicKey = options.publicKeySpkiOrCose;
      expectedOrigin = options.expectedOrigin;
    } else {
      assertion = first as WebAuthnAssertionLike | null | undefined;
      if (expectedChallengeArg === undefined || publicKeyArg === undefined) return false;
      expectedChallenge = expectedChallengeArg;
      publicKey = publicKeyArg;
      expectedOrigin = expectedOriginArg;
    }
    const response = assertion?.response;
    const authenticatorData = toBytes(
      authenticatorDataRaw ?? response?.authenticatorData ?? assertion?.authenticatorData,
    );
    const clientDataJSON = toBytes(
      clientDataRaw ?? response?.clientDataJSON ?? assertion?.clientDataJSON,
    );
    const signature = toBytes(signatureRaw ?? response?.signature ?? assertion?.signature);
    if (!authenticatorData || !clientDataJSON || !signature) return false;
    if (authenticatorData.length < 37) return false;
    const flags = authenticatorData[32]!;
    if ((flags & 0x05) !== 0x05) return false;
    const clientDataText = new TextDecoder().decode(clientDataJSON);
    const clientData: unknown = JSON.parse(clientDataText);
    if (!isPlainRecord(clientData)) return false;
    if (clientData.type !== "webauthn.get") return false;
    const origin = expectedOrigin ?? (typeof window !== "undefined" ? window.location.origin : "");
    if (typeof clientData.origin !== "string" || clientData.origin !== origin) return false;
    if (typeof clientData.challenge !== "string") return false;
    const expectedChallengeText =
      typeof expectedChallenge === "string"
        ? normalizeChallengeValue(expectedChallenge)
        : base64UrlEncode(toBytes(expectedChallenge) ?? new Uint8Array(0));
    if (normalizeChallengeValue(clientData.challenge) !== expectedChallengeText) return false;
    const p1363 = signature.length === 64 ? signature : derEcdsaToP1363(signature);
    if (!p1363) return false;
    const clientHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", bufferOf(clientDataJSON)),
    );
    const signedData = new Uint8Array(authenticatorData.length + clientHash.length);
    signedData.set(authenticatorData, 0);
    signedData.set(clientHash, authenticatorData.length);
    const key = await importP256PublicKey(publicKey);
    const verified = await crypto.subtle.verify(
      { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" } as unknown as EcdsaParams,
      key,
      bufferOf(p1363),
      bufferOf(signedData),
    );
    return verified === true;
  } catch {
    return false;
  }
}

interface PublicKeyCredentialLike {
  rawId?: ArrayBuffer | Uint8Array;
  id?: string;
  response?: {
    attestationObject?: ArrayBuffer | Uint8Array;
    clientDataJSON?: ArrayBuffer | Uint8Array;
    authenticatorData?: ArrayBuffer | Uint8Array;
    signature?: ArrayBuffer | Uint8Array;
    getPublicKey?: () => ArrayBuffer | null;
  };
  authenticatorData?: ArrayBuffer | Uint8Array;
  clientDataJSON?: ArrayBuffer | Uint8Array;
  signature?: ArrayBuffer | Uint8Array;
}

function decodeCbor(bytes: Uint8Array): unknown {
  const state = { offset: 0 };
  const readUint = (count: number): number => {
    if (state.offset + count > bytes.length) throw Error("CBOR_TRUNCATED");
    let value = 0;
    for (let index = 0; index < count; index += 1) {
      value = value * 256 + bytes[state.offset + index]!;
    }
    state.offset += count;
    return value;
  };
  const readLength = (additional: number): number => {
    if (additional < 24) return additional;
    if (additional === 24) return readUint(1);
    if (additional === 25) return readUint(2);
    if (additional === 26) return readUint(4);
    if (additional === 27) {
      const high = readUint(4);
      const low = readUint(4);
      const length = high * 4294967296 + low;
      if (!Number.isSafeInteger(length)) throw Error("CBOR_LENGTH");
      return length;
    }
    throw Error("CBOR_INDEFINITE");
  };
  const decodeItem = (): unknown => {
    if (state.offset >= bytes.length) throw Error("CBOR_TRUNCATED");
    const initial = bytes[state.offset]!;
    state.offset += 1;
    const major = initial >> 5;
    const additional = initial & 0x1f;
    if (major === 0) return readLength(additional);
    if (major === 1) return -1 - readLength(additional);
    if (major === 2) {
      const length = readLength(additional);
      if (state.offset + length > bytes.length) throw Error("CBOR_TRUNCATED");
      const value = bytes.slice(state.offset, state.offset + length);
      state.offset += length;
      return value;
    }
    if (major === 3) {
      const length = readLength(additional);
      if (state.offset + length > bytes.length) throw Error("CBOR_TRUNCATED");
      const value = new TextDecoder().decode(bytes.slice(state.offset, state.offset + length));
      state.offset += length;
      return value;
    }
    if (major === 4) {
      const length = readLength(additional);
      if (length > bytes.length) throw Error("CBOR_LENGTH");
      const value: unknown[] = [];
      for (let index = 0; index < length; index += 1) value.push(decodeItem());
      return value;
    }
    if (major === 5) {
      const length = readLength(additional);
      if (length > bytes.length) throw Error("CBOR_LENGTH");
      const value = new Map<unknown, unknown>();
      for (let index = 0; index < length; index += 1) {
        const key = decodeItem();
        const item = decodeItem();
        value.set(key, item);
      }
      return value;
    }
    if (major === 6) {
      readLength(additional);
      return decodeItem();
    }
    if (major === 7) {
      if (additional === 20) return false;
      if (additional === 21) return true;
      if (additional === 22) return null;
      if (additional === 23) return undefined;
      if (additional === 24) return readUint(1);
      if (additional === 25) {
        readUint(2);
        return 0;
      }
      if (additional === 26) {
        const view = new DataView(bytes.buffer, bytes.byteOffset + state.offset, 4);
        state.offset += 4;
        return view.getFloat32(0, false);
      }
      if (additional === 27) {
        const view = new DataView(bytes.buffer, bytes.byteOffset + state.offset, 8);
        state.offset += 8;
        return view.getFloat64(0, false);
      }
      throw Error("CBOR_SIMPLE");
    }
    throw Error("CBOR_MAJOR");
  };
  return decodeItem();
}

function coseKeyToJwk(coseBytes: Uint8Array): JsonWebKey {
  const decoded = decodeCbor(coseBytes);
  if (!(decoded instanceof Map)) throw Error("COSE_INVALID");
  const get = (key: number): unknown => decoded.get(key) ?? decoded.get(String(key));
  if (get(1) !== 2 || get(3) !== -7 || get(-1) !== 1) throw Error("COSE_UNSUPPORTED");
  const x = toBytes(get(-2));
  const y = toBytes(get(-3));
  if (!x || !y || x.length !== 32 || y.length !== 32) throw Error("COSE_INVALID");
  return {
    kty: "EC",
    crv: "P-256",
    x: base64UrlEncode(x),
    y: base64UrlEncode(y),
    ext: true,
  };
}

function parseAttestationPublicKey(attestationObject: Uint8Array): JsonWebKey {
  const decoded = decodeCbor(attestationObject);
  if (!(decoded instanceof Map)) throw Error("ATTESTATION_INVALID");
  const authDataRaw = decoded.get("authData");
  const authData = toBytes(authDataRaw);
  if (!authData || authData.length < 55) throw Error("ATTESTATION_INVALID");
  const flags = authData[32]!;
  if ((flags & 0x40) === 0) throw Error("ATTESTATION_NO_CREDENTIAL");
  const credentialIdLength = (authData[53]! << 8) | authData[54]!;
  const coseOffset = 55 + credentialIdLength;
  if (coseOffset >= authData.length) throw Error("ATTESTATION_INVALID");
  return coseKeyToJwk(authData.slice(coseOffset));
}

async function readPasskeyRecord(): Promise<StoredVaultPasskey | null> {
  if (memoryPasskeyLoaded) return memoryPasskey;
  const db = await openVaultDb();
  if (db) {
    const stored = await idbGet<unknown>(db, "master", "webauthn");
    if (isPlainRecord(stored)) {
      const credentialId = toBytes(stored.credentialId);
      const publicKey = stored.publicKeySpkiOrCose;
      if (credentialId && publicKey) {
        memoryPasskey = {
          credentialId,
          publicKeySpkiOrCose: publicKey as JsonWebKey | ArrayBuffer,
          ...(typeof stored.createdAt === "string" ? { createdAt: stored.createdAt } : {}),
          ...(typeof stored.rpId === "string" ? { rpId: stored.rpId } : {}),
        };
      }
    }
  }
  memoryPasskeyLoaded = true;
  return memoryPasskey;
}

async function writePasskeyRecord(record: StoredVaultPasskey | null): Promise<void> {
  memoryPasskey = record;
  memoryPasskeyLoaded = true;
  const db = await openVaultDb();
  if (!db) return;
  if (record) await idbPut(db, "master", "webauthn", record);
  else await idbDelete(db, "master", "webauthn");
}

export async function hasLocalVaultPasskey(): Promise<boolean> {
  return (await readPasskeyRecord()) !== null;
}

export async function clearLocalVaultPasskey(): Promise<void> {
  await writePasskeyRecord(null);
}

export async function registerLocalVaultPasskey(): Promise<StoredVaultPasskey> {
  const credentials = typeof navigator !== "undefined" ? navigator.credentials : undefined;
  if (!credentials || typeof credentials.create !== "function") {
    throw codedVaultError("NOT_IMPLEMENTED", "当前环境不支持本机通行密钥", 501);
  }
  try {
    const publicKey: PublicKeyCredentialCreationOptions = {
      challenge: bufferOf(randomBytes(32)),
      rp: { name: "Daydream Hotel" },
      user: {
        id: bufferOf(randomBytes(16)),
        name: "vault-user",
        displayName: "Vault User",
      },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: {
        authenticatorAttachment: "platform",
        userVerification: "required",
        residentKey: "preferred",
      },
      timeout: 60000,
      attestation: "none",
    };
    const credential = (await credentials.create({
      publicKey,
    })) as unknown as PublicKeyCredentialLike | null;
    if (!credential) {
      throw codedVaultError("VAULT_VERIFICATION_FAILED", "未创建本机通行密钥", 403);
    }
    let credentialId = toBytes(credential.rawId);
    if (!credentialId && typeof credential.id === "string") {
      try {
        credentialId = base64UrlDecode(credential.id);
      } catch {
        credentialId = null;
      }
    }
    if (!credentialId || credentialId.length === 0) {
      throw codedVaultError("VAULT_VERIFICATION_FAILED", "通行密钥凭据无效", 403);
    }
    const response = credential.response;
    let publicKeyValue: JsonWebKey | ArrayBuffer | null = null;
    if (response && typeof response.getPublicKey === "function") {
      try {
        const spkiBytes = toBytes(response.getPublicKey());
        if (spkiBytes && spkiBytes.byteLength > 0) publicKeyValue = bufferOf(spkiBytes);
      } catch {
        publicKeyValue = null;
      }
    }
    if (!publicKeyValue && response?.attestationObject) {
      const attestation = toBytes(response.attestationObject);
      if (attestation) publicKeyValue = parseAttestationPublicKey(attestation);
    }
    if (!publicKeyValue) {
      throw codedVaultError("VAULT_VERIFICATION_FAILED", "无法读取通行密钥公钥", 403);
    }
    const record: StoredVaultPasskey = {
      credentialId,
      publicKeySpkiOrCose: publicKeyValue,
      createdAt: new Date().toISOString(),
      ...(typeof window !== "undefined" ? { rpId: window.location.hostname } : {}),
    };
    await writePasskeyRecord(record);
    return record;
  } catch (cause) {
    const code = errorCodeOf(cause);
    if (code) throw normalizeVaultError(cause);
    throw codedVaultError("VAULT_VERIFICATION_FAILED", "本机通行密钥注册失败", 403);
  }
}

async function verifyWithLocalPasskey(passkey: StoredVaultPasskey): Promise<boolean> {
  const credentials = typeof navigator !== "undefined" ? navigator.credentials : undefined;
  if (!credentials || typeof credentials.get !== "function") return false;
  try {
    const challenge = randomBytes(32);
    const expectedChallenge = base64UrlEncode(challenge);
    const publicKey: PublicKeyCredentialRequestOptions = {
      challenge: bufferOf(challenge),
      allowCredentials: [{ id: bufferOf(passkey.credentialId), type: "public-key" }],
      userVerification: "required",
      timeout: 60000,
      ...(passkey.rpId ? { rpId: passkey.rpId } : {}),
    };
    const assertion = (await credentials.get({
      publicKey,
    })) as unknown as PublicKeyCredentialLike | null;
    if (!assertion) return false;
    return await verifyWebAuthnP256Assertion({
      assertion,
      expectedChallenge,
      publicKeySpkiOrCose: passkey.publicKeySpkiOrCose,
      expectedOrigin: typeof window !== "undefined" ? window.location.origin : undefined,
    });
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// VaultBroker
// ---------------------------------------------------------------------------

export class VaultBroker {
  readonly options: VaultBrokerOptions;
  readonly partition: VaultPartition;
  private readonly appName: string;
  private readonly sandbox: boolean;

  constructor(options: VaultBrokerOptions) {
    this.options = options;
    this.partition = partitionFor(options.userId, options.appKey);
    this.appName = sanitizeAppName(options.appName);
    this.sandbox = options.sandbox === true;
  }

  private requireUserGesture():
    | (() => boolean | undefined | Promise<boolean | undefined>)
    | undefined {
    return (
      this.options.requireUserGesture ??
      this.options.consumeUserGesture ??
      this.options.hooks?.requireUserGesture ??
      this.options.hooks?.consumeUserGesture
    );
  }

  private confirmProtectedUnlock():
    | ((info: ProtectedUnlockConfirmation) => Promise<boolean>)
    | undefined {
    return this.options.confirmProtectedUnlock ?? this.options.hooks?.confirmProtectedUnlock;
  }

  private async requireGestureOrThrow(): Promise<boolean> {
    const gesture = this.requireUserGesture();
    if (!gesture) return false;
    let result: boolean | undefined;
    try {
      result = await gesture();
    } catch (cause) {
      const code = errorCodeOf(cause);
      if (code) throw normalizeVaultError(cause);
      throw codedVaultError("USER_GESTURE_REQUIRED", "需要最近的宿主用户手势", 403);
    }
    if (result === false) {
      throw codedVaultError("USER_GESTURE_REQUIRED", "需要最近的宿主用户手势", 403);
    }
    return true;
  }

  private async unlockNativeProtected(
    bridge: NativeAdapter,
    operation: string,
    options: { gestureVerified?: boolean } = {},
  ): Promise<void> {
    void operation;
    const token = revocationToken(this.partition.partitionId);
    const hasGestureHook = options.gestureVerified ? true : await this.requireGestureOrThrow();
    if (typeof bridge.vaultUnlockProtected !== "function") {
      if (!hasGestureHook) {
        throw codedVaultError("VAULT_LOCKED", "高敏加密储存仓已锁定", 423);
      }
      throw codedVaultError("NOT_IMPLEMENTED", "原生高敏确认不可用", 501);
    }
    try {
      const expectedGeneration = await nativeExpectedGeneration(bridge);
      const result = await bridge.vaultUnlockProtected({
        expectedGeneration,
        appKey: this.partition.appKey,
        appName: this.appName,
      });
      const record: Record<string, unknown> = isPlainRecord(result)
        ? (result as unknown as Record<string, unknown>)
        : {};
      const expiresInMs =
        typeof record.expiresInMs === "number" &&
        Number.isFinite(record.expiresInMs) &&
        record.expiresInMs > 0
          ? record.expiresInMs
          : PROTECTED_UNLOCK_LEASE_MS;
      if (revocationToken(this.partition.partitionId) !== token) {
        throw codedVaultError("PERMISSION_DENIED_BY_USER", "加密储存仓授权已撤销", 403);
      }
      protectedUnlocks.set(
        this.partition.partitionId,
        Date.now() + Math.max(1000, Math.floor(expiresInMs)),
      );
    } catch (cause) {
      throw normalizeVaultError(cause);
    }
  }

  private async unlockWebProtected(
    operation: string,
    options: { gestureVerified?: boolean } = {},
  ): Promise<void> {
    if (leaseActive(this.partition.partitionId)) {
      refreshLease(this.partition.partitionId);
      return;
    }
    clearLease(this.partition.partitionId);
    const token = revocationToken(this.partition.partitionId);
    const hasGestureHook = options.gestureVerified ? true : await this.requireGestureOrThrow();
    const passkey = await readPasskeyRecord();
    if (passkey) {
      const verified = await verifyWithLocalPasskey(passkey);
      if (!verified) {
        throw codedVaultError("VAULT_VERIFICATION_FAILED", "高敏加密储存仓验证未通过", 403);
      }
    } else {
      const confirmUnlock = this.confirmProtectedUnlock();
      if (!confirmUnlock) {
        if (!hasGestureHook) {
          throw codedVaultError("VAULT_LOCKED", "高敏加密储存仓已锁定", 423);
        }
        throw codedVaultError("VAULT_VERIFICATION_FAILED", "宿主高敏确认不可用", 403);
      }
      let approved = false;
      try {
        approved =
          (await confirmUnlock({
            appName: this.appName,
            sandbox: this.sandbox,
            operation,
          })) === true;
      } catch {
        approved = false;
      }
      if (!approved) {
        throw codedVaultError("VAULT_VERIFICATION_FAILED", "高敏加密储存仓验证未通过", 403);
      }
    }
    if (revocationToken(this.partition.partitionId) !== token) {
      throw codedVaultError("PERMISSION_DENIED_BY_USER", "加密储存仓授权已撤销", 403);
    }
    refreshLease(this.partition.partitionId);
  }

  private async nativeOperation<T>(
    operation: string,
    bridge: NativeAdapter,
    call: (currentBridge: NativeAdapter, expectedGeneration: number) => Promise<T>,
    options: { gestureVerified?: boolean } = {},
  ): Promise<T> {
    let expectedGeneration: number;
    try {
      expectedGeneration = await nativeExpectedGeneration(bridge);
    } catch (cause) {
      throw normalizeVaultError(cause);
    }
    try {
      return await call(bridge, expectedGeneration);
    } catch (cause) {
      const error = normalizeVaultError(cause);
      if (error.code !== "VAULT_LOCKED") throw error;
      clearLease(this.partition.partitionId);
      await this.unlockNativeProtected(bridge, operation, options);
      try {
        const nextGeneration = await nativeExpectedGeneration(bridge);
        return await call(bridge, nextGeneration);
      } catch (retryCause) {
        throw normalizeVaultError(retryCause);
      }
    }
  }

  async unlockProtected(operation = "read"): Promise<void> {
    if (leaseActive(this.partition.partitionId)) {
      refreshLease(this.partition.partitionId);
      return;
    }
    const bridge = nativeVaultBridge();
    if (bridge && typeof bridge.vaultUnlockProtected === "function") {
      await this.unlockNativeProtected(bridge, operation);
      return;
    }
    await this.unlockWebProtected(operation);
  }

  private assertNotRevoked(token: string): void {
    if (revocationToken(this.partition.partitionId) !== token) {
      throw codedVaultError("PERMISSION_DENIED_BY_USER", "加密储存仓授权已撤销", 403);
    }
  }

  async get(keyInput: string, options: VaultGetOptions = {}): Promise<VaultGetResult> {
    const key = requireVaultKey(keyInput);
    const requestedTier = parseTier(options.tier);
    const token = revocationToken(this.partition.partitionId);
    const bridge = nativeVaultBridge();
    if (bridge && typeof bridge.vaultGet === "function") {
      const result = await this.nativeOperation(
        "read",
        bridge,
        async (current, expectedGeneration) => {
          const raw = await current.vaultGet({
            expectedGeneration,
            appKey: this.partition.appKey,
            key,
            ...(requestedTier !== undefined ? { tier: requestedTier } : {}),
          });
          return normalizeGetResult(raw);
        },
      );
      this.assertNotRevoked(token);
      return result;
    }
    return serializePartition(this.partition.partitionId, async () => {
      const meta = await ensureMeta(this.partition);
      const changed = await this.purgeExpiredEntries(meta);
      if (changed) await saveMeta(this.partition.partitionId, meta);
      this.assertNotRevoked(token);
      const entry = meta.entries[key];
      if (requestedTier === "protected" || entry?.tier === "protected") {
        await this.unlockWebProtected("read");
        this.assertNotRevoked(token);
      }
      if (!entry) {
        return { value: null, version: 0, tier: null, updatedAt: null, expiresAt: null };
      }
      const stored = await readEntryCipher(this.partition.partitionId, key);
      if (!stored) {
        throw codedVaultError("VAULT_INTEGRITY_ERROR", "加密储存仓条目缺失", 409);
      }
      const dek = await unwrapTierDek(this.partition, meta, entry.tier);
      const aad = entryAad(
        this.partition,
        meta.vaultEpoch,
        key,
        entry.tier,
        entry.version,
        entry.expiresAt,
      );
      const plaintext = await decryptEntry(dek, aad, stored);
      let value: unknown;
      try {
        value = JSON.parse(new TextDecoder().decode(plaintext));
      } catch {
        throw codedVaultError("VAULT_INTEGRITY_ERROR", "加密储存仓条目内容无效", 409);
      }
      this.assertNotRevoked(token);
      return {
        value,
        version: entry.version,
        tier: entry.tier,
        updatedAt: entry.updatedAt,
        expiresAt: entry.expiresAt,
      };
    });
  }

  async set(
    keyInput: string,
    value: unknown,
    options: VaultSetOptions = {},
  ): Promise<VaultSetResult> {
    const key = requireVaultKey(keyInput);
    const tier = parseTier(options.tier) ?? "standard";
    if (options.ifAbsent !== undefined && typeof options.ifAbsent !== "boolean") {
      throw codedVaultError("VALIDATION_FAILED", "ifAbsent 参数无效", 400);
    }
    const ifAbsent = options.ifAbsent === true;
    const expectedVersion = parseIntegerOption(
      options.expectedVersion,
      0,
      Number.MAX_SAFE_INTEGER,
      "expectedVersion 参数无效",
    );
    if (ifAbsent && expectedVersion !== undefined) {
      throw codedVaultError("VALIDATION_FAILED", "ifAbsent 不能与 expectedVersion 同时使用", 400);
    }
    const ttlMs = parseIntegerOption(options.ttlMs, MIN_TTL_MS, MAX_TTL_MS, "TTL 参数无效");
    let serialized: string | undefined;
    try {
      serialized = JSON.stringify(value);
    } catch {
      throw codedVaultError("VALIDATION_FAILED", "加密储存仓内容无法序列化", 400);
    }
    if (serialized === undefined) {
      throw codedVaultError("VALIDATION_FAILED", "加密储存仓内容无法序列化", 400);
    }
    const plaintext = new TextEncoder().encode(serialized);
    const plaintextBytes = plaintext.byteLength;
    if (plaintextBytes > (this.options.policy?.().maxVaultEntryBytes ?? MAX_VAULT_ENTRY_BYTES)) {
      throw codedVaultError("VAULT_QUOTA_EXCEEDED", "单键内容超出加密储存仓上限", 413);
    }
    const token = revocationToken(this.partition.partitionId);
    const bridge = nativeVaultBridge();
    if (bridge && typeof bridge.vaultSet === "function") {
      const result = await this.nativeOperation(
        "write",
        bridge,
        async (current, expectedGeneration) => {
          const cap = this.options.policy?.();
          const raw = await current.vaultSet({
            ...(cap
              ? {
                  maxKeys: cap.maxVaultKeys,
                  maxTotalBytes: cap.maxVaultTotalBytes,
                  maxEntryBytes: cap.maxVaultEntryBytes,
                }
              : {}),
            expectedGeneration,
            appKey: this.partition.appKey,
            key,
            value,
            tier,
            ...(expectedVersion !== undefined ? { expectedVersion } : {}),
            ...(ifAbsent ? { ifAbsent: true } : {}),
            ...(ttlMs !== undefined ? { ttlMs } : {}),
          });
          return normalizeSetResult(raw, key);
        },
      );
      this.assertNotRevoked(token);
      return result;
    }
    return serializePartition(this.partition.partitionId, async () => {
      const meta = await ensureMeta(this.partition);
      const changed = await this.purgeExpiredEntries(meta);
      if (changed) await saveMeta(this.partition.partitionId, meta);
      this.assertNotRevoked(token);
      const existing = meta.entries[key];
      if (tier === "protected" || existing?.tier === "protected") {
        await this.unlockWebProtected("write");
        this.assertNotRevoked(token);
      }
      if (ifAbsent && existing) {
        throw codedVaultError("CONFLICT_VERSION", "加密储存仓版本冲突", 409, false, {
          currentVersion: existing.version,
          expectedVersion: 0,
        });
      }
      const currentVersion = existing?.version ?? 0;
      if (expectedVersion !== undefined && currentVersion !== expectedVersion) {
        throw codedVaultError("CONFLICT_VERSION", "加密储存仓版本冲突", 409, false, {
          currentVersion,
          expectedVersion,
        });
      }
      if (
        !existing &&
        Object.keys(meta.entries).length >= (this.options.policy?.().maxVaultKeys ?? MAX_VAULT_KEYS)
      ) {
        throw codedVaultError("VAULT_QUOTA_EXCEEDED", "加密储存仓键数量已达上限", 413);
      }
      const nextTotal = meta.totalPlaintextBytes - (existing?.plaintextBytes ?? 0) + plaintextBytes;
      if (nextTotal > (this.options.policy?.().maxVaultTotalBytes ?? MAX_VAULT_TOTAL_BYTES)) {
        throw codedVaultError("VAULT_QUOTA_EXCEEDED", "加密储存仓总容量已达上限", 413);
      }
      const version = currentVersion + 1;
      const updatedAt = new Date().toISOString();
      const expiresAt = ttlMs !== undefined ? Date.now() + ttlMs : null;
      const dek = await unwrapTierDek(this.partition, meta, tier);
      const aad = entryAad(this.partition, meta.vaultEpoch, key, tier, version, expiresAt);
      const cipher = await encryptEntry(dek, aad, plaintext);
      this.assertNotRevoked(token);
      await writeEntryCipher(this.partition.partitionId, key, cipher);
      meta.entries[key] = {
        tier,
        version,
        plaintextBytes,
        updatedAt,
        expiresAt,
      };
      meta.totalPlaintextBytes = nextTotal;
      await saveMeta(this.partition.partitionId, meta);
      this.assertNotRevoked(token);
      return {
        key,
        version,
        tier,
        plaintextBytes,
        updatedAt,
        expiresAt,
      };
    });
  }

  async delete(keyInput: string, options: VaultDeleteOptions = {}): Promise<VaultDeleteResult> {
    const key = requireVaultKey(keyInput);
    parseTier(options.tier);
    const expectedVersion = parseIntegerOption(
      options.expectedVersion,
      1,
      Number.MAX_SAFE_INTEGER,
      "expectedVersion 参数无效",
    );
    const token = revocationToken(this.partition.partitionId);
    const bridge = nativeVaultBridge();
    if (bridge && typeof bridge.vaultDelete === "function") {
      const result = await this.nativeOperation(
        "delete",
        bridge,
        async (current, expectedGeneration) => {
          const raw = await current.vaultDelete({
            expectedGeneration,
            appKey: this.partition.appKey,
            key,
            ...(options.tier !== undefined ? { tier: options.tier } : {}),
            ...(expectedVersion !== undefined ? { expectedVersion } : {}),
          });
          return { deleted: isPlainRecord(raw) ? raw.deleted === true : false };
        },
      );
      this.assertNotRevoked(token);
      return result;
    }
    return serializePartition(this.partition.partitionId, async () => {
      const meta = await loadMeta(this.partition.partitionId);
      if (!meta) {
        if (expectedVersion !== undefined) {
          throw codedVaultError("CONFLICT_VERSION", "加密储存仓版本冲突", 409, false, {
            currentVersion: 0,
            expectedVersion,
          });
        }
        return { deleted: false };
      }
      const changed = await this.purgeExpiredEntries(meta);
      if (changed) await saveMeta(this.partition.partitionId, meta);
      this.assertNotRevoked(token);
      const existing = meta.entries[key];
      if (!existing) {
        if (expectedVersion !== undefined) {
          throw codedVaultError("CONFLICT_VERSION", "加密储存仓版本冲突", 409, false, {
            currentVersion: 0,
            expectedVersion,
          });
        }
        return { deleted: false };
      }
      if (existing.tier === "protected") {
        await this.unlockWebProtected("delete");
        this.assertNotRevoked(token);
      }
      if (expectedVersion !== undefined && existing.version !== expectedVersion) {
        throw codedVaultError("CONFLICT_VERSION", "加密储存仓版本冲突", 409, false, {
          currentVersion: existing.version,
          expectedVersion,
        });
      }
      this.assertNotRevoked(token);
      Reflect.deleteProperty(meta.entries, key);
      meta.totalPlaintextBytes = Math.max(0, meta.totalPlaintextBytes - existing.plaintextBytes);
      await saveMeta(this.partition.partitionId, meta);
      await deleteEntryCipher(this.partition.partitionId, key);
      this.assertNotRevoked(token);
      return { deleted: true };
    });
  }

  async list(options: VaultListOptions = {}): Promise<VaultListResult> {
    let prefix = "";
    if (options.prefix !== undefined) {
      if (typeof options.prefix !== "string" || options.prefix.length > 128) {
        throw codedVaultError("VALIDATION_FAILED", "前缀参数无效", 400);
      }
      prefix = options.prefix;
    }
    const tier = parseTier(options.tier);
    const limit = parseIntegerOption(options.limit, 1, 200, "分页上限无效") ?? 100;
    let afterKey: string | undefined;
    if (options.cursor !== undefined) {
      if (typeof options.cursor !== "string" || options.cursor.length > 256) {
        throw codedVaultError("VALIDATION_FAILED", "游标参数无效", 400);
      }
      try {
        const decoded = new TextDecoder().decode(base64UrlDecode(options.cursor));
        afterKey = requireVaultKey(decoded);
      } catch {
        throw codedVaultError("VALIDATION_FAILED", "游标参数无效", 400);
      }
    }
    const token = revocationToken(this.partition.partitionId);
    const bridge = nativeVaultBridge();
    if (bridge && typeof bridge.vaultList === "function") {
      const result = await this.nativeOperation(
        "list",
        bridge,
        async (current, expectedGeneration) => {
          const raw = await current.vaultList({
            expectedGeneration,
            appKey: this.partition.appKey,
            ...(prefix.length > 0 ? { prefix } : {}),
            ...(tier !== undefined ? { tier } : {}),
            limit,
            ...(options.cursor !== undefined ? { cursor: options.cursor } : {}),
          });
          return normalizeListResult(raw);
        },
      );
      this.assertNotRevoked(token);
      return result;
    }
    return serializePartition(this.partition.partitionId, async () => {
      const meta = await loadMeta(this.partition.partitionId);
      if (!meta) return { items: [], hasMore: false, nextCursor: null };
      const changed = await this.purgeExpiredEntries(meta);
      if (changed) await saveMeta(this.partition.partitionId, meta);
      this.assertNotRevoked(token);
      const keys = Object.keys(meta.entries)
        .filter((key) => (prefix ? key.startsWith(prefix) : true))
        .filter((key) => (tier ? meta.entries[key]?.tier === tier : true))
        .filter((key) => (afterKey ? key > afterKey : true))
        .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
      const page = keys.slice(0, limit);
      const hasMore = keys.length > limit;
      const lastKey = page[page.length - 1];
      const items = page.flatMap((key): VaultEntrySummary[] => {
        const entry = meta.entries[key];
        if (!entry) return [];
        return [
          {
            key,
            tier: entry.tier,
            version: entry.version,
            plaintextBytes: entry.plaintextBytes,
            updatedAt: entry.updatedAt,
            expiresAt: entry.expiresAt,
          },
        ];
      });
      return {
        items,
        hasMore,
        nextCursor:
          hasMore && lastKey !== undefined
            ? base64UrlEncode(new TextEncoder().encode(lastKey))
            : null,
      };
    });
  }

  async stats(): Promise<VaultStatsResult> {
    const token = revocationToken(this.partition.partitionId);
    const bridge = nativeVaultBridge();
    if (bridge && typeof bridge.vaultStats === "function") {
      const result = await this.nativeOperation(
        "stats",
        bridge,
        async (current, expectedGeneration) => {
          const raw = await current.vaultStats({
            expectedGeneration,
            appKey: this.partition.appKey,
          });
          const stats = normalizeStatsResult(raw);
          const cap = this.options.policy?.();
          return !cap
            ? stats
            : {
                ...stats,
                maxKeys: Math.min(stats.maxKeys, cap.maxVaultKeys),
                maxTotalBytes: Math.min(stats.maxTotalBytes, cap.maxVaultTotalBytes),
                maxEntryBytes: Math.min(stats.maxEntryBytes, cap.maxVaultEntryBytes),
              };
        },
      );
      this.assertNotRevoked(token);
      return result;
    }
    return serializePartition(this.partition.partitionId, async () => {
      const meta = await loadMeta(this.partition.partitionId);
      if (!meta) {
        return {
          keyCount: 0,
          totalPlaintextBytes: 0,
          maxKeys: this.options.policy?.().maxVaultKeys ?? MAX_VAULT_KEYS,
          maxTotalBytes: this.options.policy?.().maxVaultTotalBytes ?? MAX_VAULT_TOTAL_BYTES,
          maxEntryBytes: this.options.policy?.().maxVaultEntryBytes ?? MAX_VAULT_ENTRY_BYTES,
          protectedUnlocked: leaseActive(this.partition.partitionId),
          vaultEpoch: 1,
        };
      }
      const changed = await this.purgeExpiredEntries(meta);
      if (changed) await saveMeta(this.partition.partitionId, meta);
      this.assertNotRevoked(token);
      const keyCount = Object.keys(meta.entries).length;
      let total = 0;
      for (const entry of Object.values(meta.entries)) total += entry.plaintextBytes;
      return {
        keyCount,
        totalPlaintextBytes: total,
        maxKeys: this.options.policy?.().maxVaultKeys ?? MAX_VAULT_KEYS,
        maxTotalBytes: this.options.policy?.().maxVaultTotalBytes ?? MAX_VAULT_TOTAL_BYTES,
        maxEntryBytes: this.options.policy?.().maxVaultEntryBytes ?? MAX_VAULT_ENTRY_BYTES,
        protectedUnlocked: leaseActive(this.partition.partitionId),
        vaultEpoch: meta.vaultEpoch,
      };
    });
  }

  async lockProtected(): Promise<void> {
    clearLease(this.partition.partitionId);
    const bridge = nativeVaultBridge();
    if (!bridge || typeof bridge.vaultLockProtected !== "function") return;
    try {
      const expectedGeneration = await nativeExpectedGeneration(bridge);
      await bridge.vaultLockProtected({
        expectedGeneration,
        appKey: this.partition.appKey,
      });
    } catch (cause) {
      throw normalizeVaultError(cause);
    }
  }

  async clear(options: VaultClearOptions = {}): Promise<VaultClearResult> {
    const token = revocationToken(this.partition.partitionId);
    const bridge = nativeVaultBridge();
    if (bridge && typeof bridge.vaultClear === "function") {
      const result = await this.nativeOperation(
        "delete",
        bridge,
        async (current, expectedGeneration) => {
          const raw = await current.vaultClear({
            expectedGeneration,
            appKey: this.partition.appKey,
          });
          clearLease(this.partition.partitionId);
          const record: Record<string, unknown> = isPlainRecord(raw)
            ? (raw as unknown as Record<string, unknown>)
            : {};
          const vaultEpoch =
            typeof record.vaultEpoch === "number" &&
            Number.isFinite(record.vaultEpoch) &&
            record.vaultEpoch >= 1
              ? Math.floor(record.vaultEpoch)
              : 1;
          return { cleared: true as const, vaultEpoch };
        },
        options,
      );
      this.assertNotRevoked(token);
      return result;
    }
    return serializePartition(this.partition.partitionId, async () => {
      const existing = await loadMeta(this.partition.partitionId);
      if (existing) {
        const changed = await this.purgeExpiredEntries(existing);
        if (changed) await saveMeta(this.partition.partitionId, existing);
        this.assertNotRevoked(token);
        const hasProtected = Object.values(existing.entries).some(
          (entry) => entry.tier === "protected",
        );
        if (hasProtected) {
          await this.unlockWebProtected("delete", options);
          this.assertNotRevoked(token);
        }
      }
      this.assertNotRevoked(token);
      const nextEpoch = existing ? existing.vaultEpoch + 1 : 2;
      const oldKeys = existing ? Object.keys(existing.entries) : [];
      const fresh = await createEmptyMeta(this.partition, nextEpoch);
      await saveMeta(this.partition.partitionId, fresh);
      await deletePartitionEntryCiphers(this.partition.partitionId, oldKeys);
      clearLease(this.partition.partitionId);
      return { cleared: true, vaultEpoch: nextEpoch };
    });
  }

  private async purgeExpiredEntries(meta: VaultMetaRecord): Promise<boolean> {
    const now = Date.now();
    let changed = false;
    for (const [key, entry] of Object.entries(meta.entries)) {
      if (entry.expiresAt !== null && now >= entry.expiresAt) {
        Reflect.deleteProperty(meta.entries, key);
        meta.totalPlaintextBytes = Math.max(0, meta.totalPlaintextBytes - entry.plaintextBytes);
        await deleteEntryCipher(this.partition.partitionId, key);
        changed = true;
      }
    }
    return changed;
  }
}

// ---------------------------------------------------------------------------
// Standalone helpers
// ---------------------------------------------------------------------------

export async function clearAppVault(userId: string, appKey: string): Promise<VaultClearResult> {
  const partition = partitionFor(userId, appKey);
  const bridge = nativeVaultBridge();
  if (bridge && typeof bridge.vaultClear === "function") {
    try {
      const expectedGeneration = await nativeExpectedGeneration(bridge);
      const raw = await bridge.vaultClear({ expectedGeneration, appKey });
      clearLease(partition.partitionId);
      const record: Record<string, unknown> = isPlainRecord(raw)
        ? (raw as unknown as Record<string, unknown>)
        : {};
      const vaultEpoch =
        typeof record.vaultEpoch === "number" &&
        Number.isFinite(record.vaultEpoch) &&
        record.vaultEpoch >= 1
          ? Math.floor(record.vaultEpoch)
          : 1;
      return { cleared: true, vaultEpoch };
    } catch (cause) {
      throw normalizeVaultError(cause);
    }
  }
  return serializePartition(partition.partitionId, async () => {
    const existing = await loadMeta(partition.partitionId);
    const nextEpoch = existing ? existing.vaultEpoch + 1 : 2;
    const oldKeys = existing ? Object.keys(existing.entries) : [];
    const fresh = await createEmptyMeta(partition, nextEpoch);
    await saveMeta(partition.partitionId, fresh);
    await deletePartitionEntryCiphers(partition.partitionId, oldKeys);
    clearLease(partition.partitionId);
    return { cleared: true, vaultEpoch: nextEpoch };
  });
}

export async function vaultLockProtected(userId: string, appKey: string): Promise<void> {
  const partition = partitionFor(userId, appKey);
  clearLease(partition.partitionId);
  const bridge = nativeVaultBridge();
  if (!bridge || typeof bridge.vaultLockProtected !== "function") return;
  try {
    const expectedGeneration = await nativeExpectedGeneration(bridge);
    await bridge.vaultLockProtected({ expectedGeneration, appKey });
  } catch (cause) {
    throw normalizeVaultError(cause);
  }
}

export async function getVaultEntry(
  userId: string,
  appKey: string,
  key: string,
  options: VaultGetOptions & Omit<VaultBrokerOptions, "userId" | "appKey"> = {},
): Promise<VaultGetResult> {
  const { tier, ...brokerOptions } = options;
  return new VaultBroker({ ...brokerOptions, userId, appKey }).get(key, { tier });
}

export async function setVaultEntry(
  userId: string,
  appKey: string,
  key: string,
  value: unknown,
  options: VaultSetOptions & Omit<VaultBrokerOptions, "userId" | "appKey"> = {},
): Promise<VaultSetResult> {
  const { tier, expectedVersion, ifAbsent, ttlMs, ...brokerOptions } = options;
  return new VaultBroker({ ...brokerOptions, userId, appKey }).set(key, value, {
    ...(tier !== undefined ? { tier } : {}),
    ...(expectedVersion !== undefined ? { expectedVersion } : {}),
    ...(ifAbsent !== undefined ? { ifAbsent } : {}),
    ...(ttlMs !== undefined ? { ttlMs } : {}),
  });
}

export async function deleteVaultEntry(
  userId: string,
  appKey: string,
  key: string,
  options: VaultDeleteOptions & Omit<VaultBrokerOptions, "userId" | "appKey"> = {},
): Promise<VaultDeleteResult> {
  const { tier, expectedVersion, ...brokerOptions } = options;
  return new VaultBroker({ ...brokerOptions, userId, appKey }).delete(key, {
    ...(tier !== undefined ? { tier } : {}),
    ...(expectedVersion !== undefined ? { expectedVersion } : {}),
  });
}

export async function listVaultEntries(
  userId: string,
  appKey: string,
  options: VaultListOptions & Omit<VaultBrokerOptions, "userId" | "appKey"> = {},
): Promise<VaultListResult> {
  const { prefix, tier, limit, cursor, ...brokerOptions } = options;
  return new VaultBroker({ ...brokerOptions, userId, appKey }).list({
    ...(prefix !== undefined ? { prefix } : {}),
    ...(tier !== undefined ? { tier } : {}),
    ...(limit !== undefined ? { limit } : {}),
    ...(cursor !== undefined ? { cursor } : {}),
  });
}

export async function getVaultStats(
  userId: string,
  appKey: string,
  options: Omit<VaultBrokerOptions, "userId" | "appKey"> = {},
): Promise<VaultStatsResult> {
  return new VaultBroker({ ...options, userId, appKey }).stats();
}
