import type { DataPageResult, DataQuery, DataWrite } from "@daydream/contracts";
import type { CursorPaginationMeta, KvListItem, KvScope, KvValueDto } from "@daydream/contracts";
import { DaydreamError } from "./errors.js";
import { rpc } from "./runtime.js";

export interface KvValue<T = unknown> {
  value: T | null;
  version: number;
  updatedAt?: string;
}

export interface KvGetOptions {
  scope?: KvScope;
}

export interface KvSetOptions {
  scope?: KvScope;
  expectedVersion?: number;
  ifAbsent?: boolean;
}

export interface KvDeleteOptions {
  scope?: KvScope;
}

export interface KvListOptions {
  scope?: KvScope;
  prefix?: string;
  limit?: number;
  cursor?: string;
}

export interface KvListResult {
  data: KvListItem[];
  meta: CursorPaginationMeta;
}

function normalizeKvValue<T>(raw: unknown): KvValue<T> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid kv response");
  }
  const value = raw as Partial<KvValueDto>;
  const result: KvValue<T> = {
    value: (value.value ?? null) as T | null,
    version: typeof value.version === "number" ? value.version : 0,
  };
  if (typeof value.updatedAt === "string") result.updatedAt = value.updatedAt;
  return result;
}

/** Key-value storage with user, shared and app scopes. */
export const kv = {
  /** Reads a stored value and its version. */
  async get<T = unknown>(key: string, options: KvGetOptions = {}): Promise<KvValue<T>> {
    const response = await rpc<unknown>("kv.get", {
      key,
      scope: options.scope ?? "user",
    });
    return normalizeKvValue<T>(response);
  },
  /** Writes a value with optional CAS and ifAbsent protection. */
  async set<T = unknown>(key: string, value: T, options: KvSetOptions = {}): Promise<KvValue<T>> {
    const body: Record<string, unknown> = {
      scope: options.scope ?? "user",
      value,
    };
    if (options.expectedVersion !== undefined) {
      body.expectedVersion = options.expectedVersion;
    }
    if (options.ifAbsent !== undefined) {
      body.ifAbsent = options.ifAbsent;
    }
    const response = await rpc<unknown>("kv.set", { key, body });
    return normalizeKvValue<T>(response);
  },
  /** Deletes a stored value. */
  async delete(key: string, options: KvDeleteOptions = {}): Promise<{ deleted: boolean }> {
    const response = await rpc<{ deleted?: unknown }>("kv.delete", {
      key,
      scope: options.scope ?? "user",
    });
    return { deleted: response?.deleted === true };
  },
  /** Lists keys and versions with cursor pagination. */
  async list(options: KvListOptions = {}): Promise<KvListResult> {
    const args: Record<string, unknown> = {
      scope: options.scope ?? "user",
    };
    if (options.prefix !== undefined) args.prefix = options.prefix;
    if (options.limit !== undefined) args.limit = options.limit;
    if (options.cursor !== undefined) args.cursor = options.cursor;
    const response = await rpc<unknown>("kv.list", args);
    if (!response || typeof response !== "object" || Array.isArray(response)) {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid kv list response");
    }
    const record = response as {
      data?: unknown;
      meta?: Partial<CursorPaginationMeta>;
    };
    if (!Array.isArray(record.data)) {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid kv list response");
    }
    const meta = record.meta ?? {};
    return {
      data: record.data as KvListItem[],
      meta: {
        hasMore: meta.hasMore === true,
        nextCursor: typeof meta.nextCursor === "string" ? meta.nextCursor : null,
      },
    };
  },
};

/** Declared datasets are read-only. Private rows use the epoch returned by list and compare-and-set revisions. */
export const managedData = {
  list: (input: DataQuery) => rpc<DataPageResult>("data.list", input),
  put: (input: DataWrite) => rpc<DataPageResult["items"][number]>("data.put", input),
};
