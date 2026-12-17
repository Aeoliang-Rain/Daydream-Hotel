import type {
  AuthorBadge,
  CollectionAccessPolicy,
  CollectionBatchOperation,
  CollectionEvent,
  CollectionOrder,
  CollectionOrderBy,
  CollectionPatchMode,
  CollectionRecordDto,
  CollectionSortType,
  CursorPaginationMeta,
} from "@daydream/contracts";
import { DaydreamError } from "./errors.js";
import { tryNormalizeFileUrl } from "./file-url.js";
import { registerCollectionListener, rpc } from "./runtime.js";

export type CollectionFilter = string | Record<string, unknown>;

export interface CollectionRecord<T extends Record<string, unknown> = Record<string, unknown>>
  extends Omit<CollectionRecordDto, "data"> {
  data: T;
}

export type CollectionListRecords<T extends Record<string, unknown>> = CollectionRecord<T>[] & {
  readonly data: CollectionRecord<T>[];
  readonly items: CollectionRecord<T>[];
  readonly records: CollectionRecord<T>[];
  readonly meta: CursorPaginationMeta;
};

export interface CollectionListOptions {
  filter?: CollectionFilter;
  orderBy?: CollectionOrderBy;
  sortType?: CollectionSortType;
  order?: CollectionOrder;
  mineOnly?: boolean;
  limit?: number;
  cursor?: string;
  fetchAll?: boolean;
}

export interface CollectionCountOptions {
  filter?: CollectionFilter;
  mineOnly?: boolean;
}

export interface CollectionCreateOptions {
  access?: CollectionAccessPolicy;
  idempotencyKey?: string;
}

export interface CollectionUpdateOptions<T extends Record<string, unknown>> {
  patch?: Partial<T>;
  mode?: CollectionPatchMode;
  access?: CollectionAccessPolicy;
  expectedVersion?: number;
}

export type CollectionBatchResultItem<T extends Record<string, unknown>> =
  | { op: "create"; record: CollectionRecord<T>; created: boolean }
  | { op: "update"; record: CollectionRecord<T> }
  | { op: "delete"; id: string; deleted: true };

export interface CollectionBatchResult<T extends Record<string, unknown>> {
  results: CollectionBatchResultItem<T>[];
}

export interface CollectionHandle<T extends Record<string, unknown>> {
  list(options?: CollectionListOptions): Promise<CollectionListRecords<T>>;
  get(id: string): Promise<CollectionRecord<T>>;
  count(options?: CollectionCountOptions): Promise<number>;
  create(data: T, options?: CollectionCreateOptions): Promise<CollectionRecord<T>>;
  update(id: string, options: CollectionUpdateOptions<T>): Promise<CollectionRecord<T>>;
  delete(id: string): Promise<{ deleted: boolean }>;
  batch(operations: CollectionBatchOperation[]): Promise<CollectionBatchResult<T>>;
  subscribe(onEvent: (event: CollectionEvent) => void): () => void;
}

const COLLECTION_NAME = /^[a-zA-Z0-9_-]{1,64}$/;

function requireCollectionName(name: string): void {
  if (typeof name !== "string" || !COLLECTION_NAME.test(name)) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid collection name");
  }
}

function requireRecordId(id: string): void {
  if (typeof id !== "string" || id.length === 0 || id.length > 128) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid collection record id");
  }
}

function normalizeAccessPolicy(value: unknown): CollectionAccessPolicy {
  return value === "private" || value === "members_read" || value === "members_write"
    ? value
    : "members_read";
}

function normalizeBadge(raw: unknown): AuthorBadge {
  const source =
    raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
  return {
    id: typeof source.id === "string" ? source.id : "",
    displayName: typeof source.displayName === "string" ? source.displayName : "",
    avatarUrl: tryNormalizeFileUrl(typeof source.avatarUrl === "string" ? source.avatarUrl : null),
  };
}

function normalizeRecord<T extends Record<string, unknown>>(raw: unknown): CollectionRecord<T> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid collection record");
  }
  const record = raw as Record<string, unknown>;
  const normalized: CollectionRecord<T> = {
    id: typeof record.id === "string" ? record.id : "",
    appSlug: typeof record.appSlug === "string" ? record.appSlug : "",
    collection: typeof record.collection === "string" ? record.collection : "",
    data: (record.data && typeof record.data === "object" && !Array.isArray(record.data)
      ? record.data
      : {}) as T,
    accessPolicy: normalizeAccessPolicy(record.accessPolicy),
    createdBy: normalizeBadge(record.createdBy),
    version: typeof record.version === "number" ? record.version : 1,
    createdAt: typeof record.createdAt === "string" ? record.createdAt : "",
    updatedAt: typeof record.updatedAt === "string" ? record.updatedAt : "",
  };
  if (record.updatedBy !== undefined && record.updatedBy !== null) {
    normalized.updatedBy = normalizeBadge(record.updatedBy);
  }
  return normalized;
}

function normalizePage<T extends Record<string, unknown>>(
  raw: unknown,
): {
  data: CollectionRecord<T>[];
  meta: CursorPaginationMeta;
} {
  if (Array.isArray(raw)) {
    return {
      data: raw.map((item) => normalizeRecord<T>(item)),
      meta: { hasMore: false, nextCursor: null },
    };
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid collection list response");
  }
  const record = raw as Record<string, unknown>;
  if (!Array.isArray(record.data)) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid collection list response");
  }
  const rawMeta =
    record.meta && typeof record.meta === "object" && !Array.isArray(record.meta)
      ? (record.meta as Record<string, unknown>)
      : {};
  return {
    data: record.data.map((item) => normalizeRecord<T>(item)),
    meta: {
      hasMore: rawMeta.hasMore === true,
      nextCursor: typeof rawMeta.nextCursor === "string" ? rawMeta.nextCursor : null,
    },
  };
}

function withPage<T extends Record<string, unknown>>(
  records: CollectionRecord<T>[],
  meta: CursorPaginationMeta,
): CollectionListRecords<T> {
  const result = records as CollectionListRecords<T>;
  Object.defineProperty(result, "data", {
    value: result,
    enumerable: false,
    configurable: true,
  });
  Object.defineProperty(result, "items", {
    value: result,
    enumerable: false,
    configurable: true,
  });
  Object.defineProperty(result, "records", {
    value: result,
    enumerable: false,
    configurable: true,
  });
  Object.defineProperty(result, "meta", {
    value: meta,
    enumerable: false,
    configurable: true,
  });
  return result;
}

function normalizeBatchResult<T extends Record<string, unknown>>(
  raw: unknown,
): CollectionBatchResultItem<T> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid batch result");
  }
  const record = raw as Record<string, unknown>;
  if (record.op === "create") {
    return {
      op: "create",
      record: normalizeRecord<T>(record.record),
      created: record.created === true,
    };
  }
  if (record.op === "update") {
    return {
      op: "update",
      record: normalizeRecord<T>(record.record),
    };
  }
  if (record.op === "delete") {
    if (typeof record.id !== "string") {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid batch delete result");
    }
    return { op: "delete", id: record.id, deleted: true };
  }
  throw new DaydreamError("VALIDATION_FAILED", "Invalid batch result");
}

/** Creates a typed handle for a shared structured collection. */
export function collection<T extends Record<string, unknown>>(name: string): CollectionHandle<T> {
  requireCollectionName(name);
  return {
    async list(options: CollectionListOptions = {}): Promise<CollectionListRecords<T>> {
      const args: Record<string, unknown> = {
        collection: name,
        limit: options.limit ?? 50,
        order: options.order ?? "desc",
        orderBy: options.orderBy ?? "createdAt",
        sortType: options.sortType ?? "string",
        mineOnly: options.mineOnly ?? false,
      };
      if (options.filter !== undefined) args.filter = options.filter;
      const fetchAll = options.fetchAll ?? true;
      const records: CollectionRecord<T>[] = [];
      const seen = new Set<string>();
      let cursor = options.cursor;
      if (cursor !== undefined) seen.add(cursor);
      let lastMeta: CursorPaginationMeta = { hasMore: false, nextCursor: null };
      for (;;) {
        const pageArgs = { ...args };
        if (cursor !== undefined) pageArgs.cursor = cursor;
        const page = normalizePage<T>(await rpc<unknown>("collection.list", pageArgs));
        records.push(...page.data);
        lastMeta = page.meta;
        if (!fetchAll || !page.meta.hasMore) break;
        const next = page.meta.nextCursor;
        if (typeof next !== "string" || next.length === 0 || seen.has(next)) {
          throw new DaydreamError(
            "VALIDATION_FAILED",
            "Invalid collection pagination cursor: 集合分页游标无效",
          );
        }
        seen.add(next);
        cursor = next;
      }
      return withPage(records, fetchAll ? { hasMore: false, nextCursor: null } : lastMeta);
    },

    async get(id: string): Promise<CollectionRecord<T>> {
      requireRecordId(id);
      const response = await rpc<unknown>("collection.get", {
        collection: name,
        id,
      });
      return normalizeRecord<T>(response);
    },

    async count(options: CollectionCountOptions = {}): Promise<number> {
      const args: Record<string, unknown> = {
        collection: name,
        mineOnly: options.mineOnly ?? false,
      };
      if (options.filter !== undefined) args.filter = options.filter;
      const response = await rpc<unknown>("collection.count", args);
      if (
        !response ||
        typeof response !== "object" ||
        Array.isArray(response) ||
        typeof (response as { count?: unknown }).count !== "number"
      ) {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid collection count response");
      }
      return (response as { count: number }).count;
    },

    async create(data: T, options: CollectionCreateOptions = {}): Promise<CollectionRecord<T>> {
      if (!data || typeof data !== "object" || Array.isArray(data)) {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid collection record data");
      }
      const body: Record<string, unknown> = { data };
      if (options.access !== undefined) body.access = options.access;
      if (options.idempotencyKey !== undefined) {
        body.idempotencyKey = options.idempotencyKey;
      }
      const response = await rpc<unknown>("collection.create", {
        collection: name,
        body,
      });
      return normalizeRecord<T>(response);
    },

    async update(id: string, options: CollectionUpdateOptions<T>): Promise<CollectionRecord<T>> {
      requireRecordId(id);
      if (!options || typeof options !== "object") {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid update options");
      }
      if (options.patch === undefined && options.access === undefined) {
        throw new DaydreamError("VALIDATION_FAILED", "Patch or access policy is required");
      }
      const body: Record<string, unknown> = {
        mode: options.mode ?? "shallow_merge",
      };
      if (options.patch !== undefined) body.patch = options.patch;
      if (options.access !== undefined) body.access = options.access;
      if (options.expectedVersion !== undefined) {
        body.expectedVersion = options.expectedVersion;
      }
      const response = await rpc<unknown>("collection.update", {
        collection: name,
        id,
        body,
      });
      return normalizeRecord<T>(response);
    },

    async delete(id: string): Promise<{ deleted: boolean }> {
      requireRecordId(id);
      const response = await rpc<{ deleted?: unknown }>("collection.delete", {
        collection: name,
        id,
      });
      return { deleted: response?.deleted === true };
    },

    async batch(operations: CollectionBatchOperation[]): Promise<CollectionBatchResult<T>> {
      if (!Array.isArray(operations) || operations.length === 0 || operations.length > 50) {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid batch operations");
      }
      const response = await rpc<unknown>("collection.batch", {
        collection: name,
        body: { operations },
      });
      const rawResults: unknown[] | null = Array.isArray(response)
        ? response
        : response &&
            typeof response === "object" &&
            !Array.isArray(response) &&
            Array.isArray((response as { results?: unknown }).results)
          ? (response as { results: unknown[] }).results
          : null;
      if (!rawResults) {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid batch response");
      }
      return {
        results: rawResults.map((item) => normalizeBatchResult<T>(item)),
      };
    },

    subscribe(onEvent: (event: CollectionEvent) => void): () => void {
      if (typeof onEvent !== "function") {
        throw new DaydreamError("VALIDATION_FAILED", "A subscription callback is required");
      }
      const unregister = registerCollectionListener(name, onEvent);
      void rpc<unknown>("collection.subscribe", { collection: name }).catch(() => {
        // A missing host transport leaves the local listener inert until cleanup.
      });
      let active = true;
      return () => {
        if (!active) return;
        active = false;
        unregister();
        void rpc<unknown>("collection.unsubscribe", { collection: name }).catch(() => {
          // Subscription cleanup is best effort after transport teardown.
        });
      };
    },
  };
}
