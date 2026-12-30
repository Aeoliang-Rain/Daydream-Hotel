import type { Transport } from "./host.js";

export type TableMode = "strict" | "mixed" | "free";
/** A table permission is independent of value validation and file consent. */
export type TablePermission = "own" | "members" | "readOnly" | "admin";
export type TableDescription = { mode: TableMode; permission: TablePermission };
export type PublishedTables = Record<string, Record<string, TableDescription>>;
export type RecordSchema = {
  version: number;
  kv?: boolean;
  tables?: Record<
    string,
    {
      mode?: TableMode;
      permission?: TablePermission;
      overwrite?: boolean;
      columns?: Record<
        string,
        {
          type: "text" | "boolean" | "integer" | "number" | "uuid" | "json";
          required?: boolean;
        }
      >;
    }
  >;
  queries?: Record<string, { version: number; sql: string }>;
};
export interface RecordContext {
  /** Supplied by the connected hotel backend for this operation only. */
  readonly dreamCall?: string;
  dream: string;
  version: string;
  digest: string;
  epoch: number;
  hostSdkVersion: string;
}
export interface ManagedRow {
  id: string;
  revision: string;
  owner: string;
  values: Record<string, unknown>;
}
type Filter = Record<string, string | number | boolean>;
export interface RecordSelection {
  table: string;
  filter?: Filter;
  id?: string;
}
type Expected = { revision: string; overwrite?: false } | { overwrite: true; revision?: never };
export type RecordChange =
  | { kind: "create"; table: string; values: ManagedRow["values"] }
  | ({ kind: "update"; table: string; id: string; values: ManagedRow["values"] } & Expected)
  | { kind: "delete"; table: string; id: string; revision: string }
  | { kind: "kvSet"; key: string; value: unknown; revision?: string; overwrite?: boolean }
  | { kind: "kvDelete"; key: string; revision: string };
export type RecordResult = { changes: { id: string; revision: string }[]; replay: boolean };
export type RecordPage = { rows: ManagedRow[]; after?: string };
export type RecordDelta = {
  cursor: string;
  intervalMs: number;
  reset: boolean;
  rows: ManagedRow[];
  removed: string[];
};
export interface RecordWatchOptions {
  /** Reconnect attempts after an interrupted notification or cursor gap. Default 4. */
  retries?: number;
  /** Invalidate the active view before retry or terminal failure. */
  onInvalidate?: (event: { reason: "reset" | "offline" | "closed"; retry: boolean }) => void;
}
function lostConnection(error: unknown) {
  if (!(error instanceof Error)) return false;
  return (
    [
      "OFFLINE",
      "NETWORK",
      "NETWORK_ERROR",
      "GATEWAY_UNAVAILABLE",
      "ECONNRESET",
      "ETIMEDOUT",
    ].includes(error.message) ||
    (error instanceof TypeError &&
      /failed to fetch|fetch failed|networkerror|load failed/i.test(error.message))
  );
}
function pause(interval: number, signal: AbortSignal) {
  if (signal.aborted) return;
  return new Promise<void>((resolve) => {
    const finish = () => {
      clearTimeout(timeout);
      signal.removeEventListener("abort", finish);
      resolve();
    };
    const timeout = setTimeout(finish, interval);
    signal.addEventListener("abort", finish, { once: true });
  });
}
export type RecordLimits = {
  subscriptions: number;
  intervalMs: number;
  perMinute: number;
  pageSize: number;
  recordBytes: number;
};
export interface RecordPolicy {
  revision: number;
  modes: TableMode[];
  subscriptions: number;
  intervalMs: number;
  perMinute: number;
}
export function recordAdministration(call: Transport) {
  return {
    settings: () => call<RecordPolicy>("recordPolicy"),
    draft: (draft: RecordSchema, privateData = false) =>
      call<{ revision: number; tables: Record<string, TableDescription> }>("recordPolicy", {
        draft,
        private: privateData,
      }),
    preview: (modes: TableMode[], offset = 0) =>
      call<
        RecordPolicy & {
          affected: number;
          databases: {
            dream: string;
            resource: string;
            modes: TableMode[];
            tables: Record<string, TableDescription>;
          }[];
        }
      >("recordPolicy", { modes, offset }),
    save: (policy: RecordPolicy, confirmAffected?: number) =>
      call<RecordPolicy>("setRecordPolicy", { ...policy, confirmAffected }),
  };
}

/** The host supplies this transport only to a verified program. Guest
 * arguments cannot overwrite the bound package or data generation. */
export function cloudRecords(
  call: Transport,
  context: RecordContext,
  resource: string,
  authorized?: <T>(operation: unknown) => Promise<T>,
) {
  const { dream, digest, version, epoch, hostSdkVersion } = context;
  const fixed = {
    dream,
    digest,
    version,
    epoch,
    hostSdkVersion,
    resource,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
  };
  const invoke = <T>(operation: unknown) =>
    authorized
      ? authorized<T>(operation)
      : call<T>("records", {
          ...fixed,
          ...(context.dreamCall ? { dreamCall: context.dreamCall } : {}),
          operation,
        });
  const commit = (actions: RecordChange[], request = crypto.randomUUID() as string) =>
    invoke<RecordResult>({ kind: "commit", request, actions });
  const subscribe = (selection: RecordSelection) =>
    invoke<RecordDelta>({ kind: "subscribe", selection });
  const poll = (selection: RecordSelection, cursor: string) =>
    invoke<RecordDelta>({ kind: "poll", selection, cursor });
  const unsubscribe = (cursor: string) =>
    invoke<{ closed: boolean }>({ kind: "unsubscribe", cursor });
  return {
    authority: "hotel" as const,
    limits: () => invoke<RecordLimits>({ kind: "limits" }),
    kv: {
      get: <T = unknown>(key: string) =>
        invoke<{ value: T | null; revision?: string }>({ kind: "kvGet", key }),
      list: (after?: string) =>
        invoke<{ keys: string[]; after?: string }>({ kind: "kvList", after }),
      set: (
        key: string,
        value: unknown,
        options: { revision?: string; overwrite?: boolean } = {},
        request?: string,
      ) =>
        commit(
          [{ kind: "kvSet", key, value, revision: options.revision, overwrite: options.overwrite }],
          request,
        ),
      remove: (key: string, revision: string, request?: string) =>
        commit([{ kind: "kvDelete", key, revision }], request),
    },
    commit,
    list: (selection: RecordSelection, after?: string) =>
      invoke<RecordPage>({ kind: "list", selection, after }),
    get: async (table: string, id: string) =>
      (await invoke<RecordPage>({ kind: "list", selection: { table, id } })).rows[0] ?? null,
    count: (selection: RecordSelection) => invoke<{ count: number }>({ kind: "count", selection }),
    query: (name: string, version: number, parameters: Filter, after?: string) =>
      invoke<RecordPage | { count: number }>({ kind: "query", name, version, parameters, after }),
    subscribe,
    poll,
    unsubscribe,
    /** Retry only notification reads. A lost packet causes a fresh authorized
     * snapshot under the same stream id, never a replay of queued data.
     * Writes, changed generations and authorization failures are terminal. */
    async *watch(
      spec: RecordSelection,
      signal: AbortSignal,
      options: RecordWatchOptions = {},
    ): AsyncGenerator<RecordDelta> {
      const selection = structuredClone(spec);
      const stream = crypto.randomUUID();
      const retries = options.retries ?? 4;
      if (!Number.isInteger(retries) || retries < 0 || retries > 10)
        throw Error("INVALID_WATCH_OPTIONS");
      let cursor: string | undefined;
      let interval = 500;
      let failures = 0;
      let started = false;
      try {
        while (!signal.aborted) {
          let event: RecordDelta;
          try {
            started = true;
            event = cursor
              ? await invoke<RecordDelta>({ kind: "poll", selection, stream, cursor })
              : await invoke<RecordDelta>({ kind: "subscribe", selection, stream });
          } catch (error) {
            if (signal.aborted) break;
            const reason = error instanceof Error ? error.message : String(error);
            const interrupted = reason === "SUBSCRIPTION_RESET" || lostConnection(error);
            const retry = interrupted && failures < retries;
            // A view can immediately clear its current rows, including when
            // access is lost while the operating system is offline.
            options.onInvalidate?.({
              reason: interrupted
                ? reason === "SUBSCRIPTION_RESET"
                  ? "reset"
                  : "offline"
                : "closed",
              retry,
            });
            if (!retry) throw error;
            cursor = undefined;
            await pause(Math.min(30000, interval * 2 ** failures++), signal);
            continue;
          }
          if (signal.aborted) break;
          cursor = event.cursor;
          interval = Math.max(250, event.intervalMs);
          failures = 0;
          yield event;
          await pause(interval, signal);
        }
      } finally {
        if (started) await invoke({ kind: "unsubscribe", stream }).catch(() => undefined);
      }
    },
  };
}
