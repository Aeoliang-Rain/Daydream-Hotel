import type { Transport } from "./host.js";

export type TableMode = "strict" | "mixed" | "free";
export type RecordSchema = {
  version: number;
  kv?: boolean;
  tables?: Record<
    string,
    {
      mode?: TableMode;
      share?: "personal" | "read" | "write";
      overwrite?: boolean;
      columns?: Record<
        string,
        {
          type: "text" | "boolean" | "integer" | "number" | "uuid" | "json";
          required?: boolean;
          ownerOnly?: boolean;
        }
      >;
    }
  >;
  queries?: Record<string, { version: number; sql: string }>;
};
export interface RecordContext {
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
  readers?: string[];
  writers?: string[];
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
  | {
      kind: "share";
      table: string;
      id: string;
      revision: string;
      readers: string[];
      writers: string[];
    }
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
    preview: (modes: TableMode[]) =>
      call<
        RecordPolicy & {
          affected: number;
          databases: {
            dream: string;
            resource: string;
            modes: TableMode[];
            tables: Record<string, TableMode>;
          }[];
        }
      >("recordPolicy", { modes }),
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
    authorized ? authorized<T>(operation) : call<T>("records", { ...fixed, operation });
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
    /** Each request rechecks access. On a stale cursor or a generation
     * conflict this generator stops. The caller decides whether to resync. */
    async *watch(spec: RecordSelection, signal: AbortSignal): AsyncGenerator<RecordDelta> {
      const selection = structuredClone(spec);
      let cursor: string | undefined;
      try {
        while (!signal.aborted) {
          const event: RecordDelta = cursor
            ? await poll(selection, cursor)
            : await subscribe(selection);
          cursor = event.cursor;
          if (signal.aborted) break;
          yield event;
          if (signal.aborted) break;
          await new Promise<void>((resolve) => {
            const finish = () => {
              clearTimeout(timeout);
              signal.removeEventListener("abort", finish);
              resolve();
            };
            const timeout = setTimeout(finish, event.intervalMs);
            signal.addEventListener("abort", finish, { once: true });
          });
        }
      } finally {
        if (cursor) await unsubscribe(cursor).catch(() => {});
      }
    },
  };
}
