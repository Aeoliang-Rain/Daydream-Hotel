import { DaydreamError } from "./errors.js";
import { rpc } from "./runtime.js";

export type VaultTier = "standard" | "protected";

export interface VaultEntryMeta {
  key: string;
  tier: VaultTier;
  version: number;
  plaintextBytes: number;
  updatedAt: string;
  expiresAt: number | null;
}

export interface VaultValue<T = unknown> {
  value: T | null;
  version: number;
  tier?: VaultTier | null;
  updatedAt?: string | null;
  expiresAt?: number | null;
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

export interface VaultListResult {
  items: VaultEntryMeta[];
  hasMore: boolean;
  nextCursor: string | null;
}

export interface VaultStats {
  keyCount: number;
  totalPlaintextBytes: number;
  maxKeys: number;
  maxTotalBytes: number;
  maxEntryBytes: number;
  protectedUnlocked: boolean;
  vaultEpoch: number;
}

export interface VaultClearResult {
  cleared: true;
  vaultEpoch: number;
}

export interface VaultApi {
  get<T = unknown>(key: string, options?: VaultGetOptions): Promise<VaultValue<T>>;
  set<T = unknown>(key: string, value: T, options?: VaultSetOptions): Promise<VaultEntryMeta>;
  delete(key: string, options?: VaultDeleteOptions): Promise<{ deleted: boolean }>;
  list(options?: VaultListOptions): Promise<VaultListResult>;
  stats(): Promise<VaultStats>;
  lockProtected(): Promise<void>;
  clear(): Promise<VaultClearResult>;
}

const VAULT_KEY = /^[A-Za-z0-9_:.-]{1,128}$/;
const MAX_ENTRY_BYTES = 4 * 1048576;
const MIN_TTL_MS = 1000;
const MAX_TTL_MS = 315360000000;
const MAX_LIST_LIMIT = 200;
const DEFAULT_LIST_LIMIT = 100;
const MAX_PREFIX_LENGTH = 128;
const MAX_CURSOR_LENGTH = 256;
const TIERS: readonly VaultTier[] = ["standard", "protected"];

function validationError(message: string): DaydreamError {
  return new DaydreamError("VALIDATION_FAILED", message, { status: 400 });
}

function requireVaultKey(value: unknown): string {
  if (typeof value !== "string" || !VAULT_KEY.test(value) || value === "." || value === "..") {
    throw validationError("Invalid vault key");
  }
  return value;
}

function requireTier(value: unknown): VaultTier {
  if (value === "standard" || value === "protected") return value;
  throw validationError("Invalid vault tier");
}

function isTier(value: unknown): value is VaultTier {
  return typeof value === "string" && TIERS.includes(value as VaultTier);
}

function requireIntegerInRange(value: unknown, min: number, max: number, message: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw validationError(message);
  }
  return value;
}

function requirePlainOptions(
  options: unknown,
  message: string,
): Record<string, unknown> | undefined {
  if (options === undefined) return undefined;
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw validationError(message);
  }
  return options as Record<string, unknown>;
}

function measureEntryBytes(value: unknown): number {
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(value);
  } catch {
    throw validationError("Vault value is not JSON serializable");
  }
  if (serialized === undefined) {
    throw validationError("Vault value is not JSON serializable");
  }
  return new TextEncoder().encode(serialized).byteLength;
}

function normalizeEntryMeta(raw: unknown): VaultEntryMeta {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw validationError("Invalid vault entry");
  }
  const record = raw as Record<string, unknown>;
  const tier = record.tier === "protected" ? "protected" : "standard";
  return {
    key: typeof record.key === "string" ? record.key : "",
    tier,
    version: typeof record.version === "number" ? record.version : 1,
    plaintextBytes: typeof record.plaintextBytes === "number" ? record.plaintextBytes : 0,
    updatedAt: typeof record.updatedAt === "string" ? record.updatedAt : "",
    expiresAt:
      typeof record.expiresAt === "number" && Number.isFinite(record.expiresAt)
        ? record.expiresAt
        : null,
  };
}

function normalizeGetValue<T>(raw: unknown): VaultValue<T> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw validationError("Invalid vault response");
  }
  const record = raw as Record<string, unknown>;
  const result: VaultValue<T> = {
    value: (record.value ?? null) as T | null,
    version: typeof record.version === "number" ? record.version : 0,
  };
  if (record.tier === null || isTier(record.tier)) {
    result.tier = record.tier as VaultTier | null;
  }
  if (record.updatedAt === null || typeof record.updatedAt === "string") {
    result.updatedAt = record.updatedAt as string | null;
  }
  if (
    record.expiresAt === null ||
    (typeof record.expiresAt === "number" && Number.isFinite(record.expiresAt))
  ) {
    result.expiresAt = record.expiresAt as number | null;
  }
  return result;
}

/** Dual-tier encrypted storage helpers. */
export const vault: VaultApi = {
  async get<T = unknown>(key: string, options?: VaultGetOptions): Promise<VaultValue<T>> {
    const vaultKey = requireVaultKey(key);
    const parsed: Record<string, unknown> =
      requirePlainOptions(options, "Invalid vault get options") ?? {};
    const args: Record<string, unknown> = { key: vaultKey };
    const tierInput = parsed.tier;
    if (tierInput !== undefined) args.tier = requireTier(tierInput);
    const response = await rpc<unknown>("vault.get", args);
    return normalizeGetValue<T>(response);
  },

  async set<T = unknown>(
    key: string,
    value: T,
    options?: VaultSetOptions,
  ): Promise<VaultEntryMeta> {
    const vaultKey = requireVaultKey(key);
    const parsed: Record<string, unknown> =
      requirePlainOptions(options, "Invalid vault set options") ?? {};
    const tierInput = parsed.tier;
    const tier = tierInput !== undefined ? requireTier(tierInput) : "standard";
    const ifAbsentInput = parsed.ifAbsent;
    if (ifAbsentInput !== undefined && typeof ifAbsentInput !== "boolean") {
      throw validationError("Invalid ifAbsent option");
    }
    const ifAbsent = ifAbsentInput === true;
    const expectedInput = parsed.expectedVersion;
    let expectedVersion: number | undefined;
    if (expectedInput !== undefined) {
      expectedVersion = requireIntegerInRange(
        expectedInput,
        0,
        Number.MAX_SAFE_INTEGER,
        "Invalid expected version",
      );
    }
    if (ifAbsent && expectedVersion !== undefined) {
      throw validationError("ifAbsent cannot be combined with expectedVersion");
    }
    const ttlInput = parsed.ttlMs;
    const ttlMs =
      ttlInput === undefined
        ? undefined
        : requireIntegerInRange(ttlInput, MIN_TTL_MS, MAX_TTL_MS, "Invalid vault TTL");
    const sizeBytes = measureEntryBytes(value);
    if (sizeBytes > MAX_ENTRY_BYTES) {
      throw new DaydreamError("VAULT_QUOTA_EXCEEDED", "Vault entry exceeds the size limit", {
        status: 413,
        retryable: false,
      });
    }
    const args: Record<string, unknown> = { key: vaultKey, value, tier };
    if (expectedVersion !== undefined) args.expectedVersion = expectedVersion;
    if (ifAbsent) args.ifAbsent = true;
    if (ttlMs !== undefined) args.ttlMs = ttlMs;
    const response = await rpc<unknown>("vault.set", args);
    return normalizeEntryMeta(response);
  },

  async delete(key: string, options?: VaultDeleteOptions): Promise<{ deleted: boolean }> {
    const vaultKey = requireVaultKey(key);
    const parsed: Record<string, unknown> =
      requirePlainOptions(options, "Invalid vault delete options") ?? {};
    const args: Record<string, unknown> = { key: vaultKey };
    const tierInput = parsed.tier;
    if (tierInput !== undefined) args.tier = requireTier(tierInput);
    const expectedInput = parsed.expectedVersion;
    if (expectedInput !== undefined) {
      args.expectedVersion = requireIntegerInRange(
        expectedInput,
        1,
        Number.MAX_SAFE_INTEGER,
        "Invalid expected version",
      );
    }
    const response = await rpc<{ deleted?: unknown }>("vault.delete", args);
    return { deleted: response?.deleted === true };
  },

  async list(options?: VaultListOptions): Promise<VaultListResult> {
    const parsed: Record<string, unknown> =
      requirePlainOptions(options, "Invalid vault list options") ?? {};
    const args: Record<string, unknown> = {
      limit: DEFAULT_LIST_LIMIT,
    };
    const prefixInput = parsed.prefix;
    if (prefixInput !== undefined) {
      if (typeof prefixInput !== "string" || prefixInput.length > MAX_PREFIX_LENGTH) {
        throw validationError("Invalid vault list prefix");
      }
      args.prefix = prefixInput;
    }
    const tierInput = parsed.tier;
    if (tierInput !== undefined) args.tier = requireTier(tierInput);
    const limitInput = parsed.limit;
    if (limitInput !== undefined) {
      args.limit = requireIntegerInRange(limitInput, 1, MAX_LIST_LIMIT, "Invalid vault list limit");
    }
    const cursorInput = parsed.cursor;
    if (cursorInput !== undefined) {
      if (typeof cursorInput !== "string" || cursorInput.length > MAX_CURSOR_LENGTH) {
        throw validationError("Invalid vault list cursor");
      }
      args.cursor = cursorInput;
    }
    const response = await rpc<unknown>("vault.list", args);
    if (!response || typeof response !== "object" || Array.isArray(response)) {
      throw validationError("Invalid vault list response");
    }
    const record = response as Record<string, unknown>;
    const items = record.items;
    if (!Array.isArray(items)) {
      throw validationError("Invalid vault list response");
    }
    return {
      items: items.map(normalizeEntryMeta),
      hasMore: record.hasMore === true,
      nextCursor: typeof record.nextCursor === "string" ? record.nextCursor : null,
    };
  },

  async stats(): Promise<VaultStats> {
    const response = await rpc<unknown>("vault.stats", {});
    if (!response || typeof response !== "object" || Array.isArray(response)) {
      throw validationError("Invalid vault stats response");
    }
    const record = response as Record<string, unknown>;
    return {
      keyCount: typeof record.keyCount === "number" ? record.keyCount : 0,
      totalPlaintextBytes:
        typeof record.totalPlaintextBytes === "number" ? record.totalPlaintextBytes : 0,
      maxKeys: typeof record.maxKeys === "number" ? record.maxKeys : 1000,
      maxTotalBytes: typeof record.maxTotalBytes === "number" ? record.maxTotalBytes : 64 * 1048576,
      maxEntryBytes:
        typeof record.maxEntryBytes === "number" ? record.maxEntryBytes : MAX_ENTRY_BYTES,
      protectedUnlocked: record.protectedUnlocked === true,
      vaultEpoch: typeof record.vaultEpoch === "number" ? record.vaultEpoch : 1,
    };
  },

  async lockProtected(): Promise<void> {
    await rpc<unknown>("vault.lockProtected", {});
  },

  async clear(): Promise<VaultClearResult> {
    const response = await rpc<unknown>("vault.clear", {});
    if (!response || typeof response !== "object" || Array.isArray(response)) {
      throw validationError("Invalid vault clear response");
    }
    const record = response as Record<string, unknown>;
    return {
      cleared: true,
      vaultEpoch: typeof record.vaultEpoch === "number" ? record.vaultEpoch : 1,
    };
  },
};
