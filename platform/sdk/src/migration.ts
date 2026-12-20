import type { Transport } from "./host.js";

/** Creator operations are scoped by the authenticated hotel, account and live
 * project. Never pass this transport or an export secret to a dream module. */
export type DataPermission =
  | "read"
  | "import"
  | "export"
  | "migrate"
  | "publish"
  | "policy"
  | "quota";
export type DataProject = {
  dream: string;
  title: string;
  owner: boolean;
  permissions: DataPermission[];
  expires?: string;
};
export type DataTask = {
  id: string;
  kind: "import" | "export" | "migrate";
  state: "upload" | "ready" | "paused" | "done" | "cancelled";
  created: string;
  expires: string;
  progress: number;
  total: number;
  batch: string;
  sha256: string;
  source?: string | null;
};
export type StudioData = DataProject & {
  revision: number;
  schema: number;
  currentDigest: string | null;
  records: number;
  files: number;
  bytes: number;
  delegates: { actor: string; permissions: DataPermission[]; expires: string }[];
  tasks: DataTask[];
  recent: { action: string; at: string; task?: string }[];
  enabled: boolean;
  source: string | null;
  authority: number;
  exportable?: { records: number; files: number; bytes: number; fields: string[] } | null;
};
export type MigrationStep =
  | { op: "rename" | "booleanState" | "stateBoolean"; field: string; target: string }
  | { op: "default"; field: string; value: string | number | boolean };
export type DataPlan = {
  plan: string;
  added: number;
  changed: number;
  unchanged: number;
  conflicts: number;
  unmapped: number;
  deleted: number;
  bytes: number;
  schema: number;
  revision: number;
  source: string;
  baseline: number;
  blocked: boolean;
  expiresIn: number;
  warnings: string[];
  package?: string | null;
  steps?: Array<{ op: MigrationStep["op"]; field: string; target?: string }>;
};
export type DataReceipt = {
  revision: number;
  schema: number;
  guard: string | null;
  epoch: number;
  applied: number;
};
export type DataRequest =
  | {
      kind: "import";
      bytes: number;
      sha256: string;
      source: string;
      secret?: string;
      package?: string;
    }
  | { kind: "export"; secret: string }
  | {
      kind: "migrate";
      rules: { from: number; to: number; steps: MigrationStep[]; package?: string };
    };
export type DataChunk = { chunk: string; sha256: string; offset: number; total: number };

export function studioProjects(call: Transport) {
  return call<DataProject[]>("studioData", { op: "projects" });
}
export function studioData(call: Transport, dream: string) {
  const request = <T>(op: string, data: Record<string, unknown> = {}) =>
    call<T>("studioData", { ...data, dream, op });
  return {
    status: () => request<StudioData>("status"),
    grant: (authority: number, maintainer: string, permissions: DataPermission[], hours: number) =>
      request<StudioData>("grant", { authority, maintainer, permissions, hours }),
    begin: (batch: string, params: DataRequest) => request<DataTask>("begin", { ...params, batch }),
    upload: (task: string, offset: number, chunk: string, sha256: string) =>
      request<DataTask>("upload", { task, offset, chunk, sha256 }),
    download: (task: string, offset: number) => request<DataChunk>("download", { task, offset }),
    control: (op: "pause" | "resume" | "cancel", task: string) => request<DataTask>(op, { task }),
    preview: (task: string) => request<DataPlan>("preview", { task }),
    activate: (task: string, confirm: string) =>
      request<DataReceipt>("activate", { task, confirm, confirmDream: dream }),
  };
}
