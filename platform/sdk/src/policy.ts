import type { Transport } from "./host.js";
export type Action =
  | "open"
  | "cloudCompute"
  | "localCompute"
  | "mediaPlayback"
  | "localState"
  | "fileRead"
  | "fileUpload"
  | "fileDelete"
  | "e2eeView"
  | "e2eeSend"
  | "e2eeRead"
  | "e2eeExport"
  | "read"
  | "write"
  | "favorites"
  | "review"
  | "create"
  | "queue"
  | "publish";
export type Mode = "open" | "disabled" | "specified" | "approval";
export type Subject = "Everyone" | { Person: string } | { Role: string } | { Group: string };
export type Rule = { who: Subject; effect: "Allow" | "Deny" | "Block" };
export type Entity = { id: string; name?: string; used: number };
export type Level = "person" | "dream" | "member";
export type Quota = { scope: Level; target: string | null; bytes: number; item: number };
export type Decision = "approved" | "specified" | "rejected" | "revoked";
export type Settings = {
  revision: number;
  readers?: {
    dream: string;
    name: string;
    version: string;
    source: string;
    digest: string;
    current: boolean;
    approved: boolean;
  }[];
  self: string;
  modes: { cap: Action; mode: Mode }[];
  access: {
    cap: Action;
    target: string;
    status: Decision | "pending";
    reason: string;
    changed: string;
  }[];
  people?: Entity[];
  dreams?: Entity[];
  policies?: { cap: Action; rules: Rule[] }[];
  memberships?: { person: string; roles: string[]; groups: string[] }[];
  quotas?: Quota[];
};
export function manage(call: Transport, dream?: string) {
  const change = (command: string, revision: number, data: object) =>
    call<{ revision: number }>(command, { ...data, revision, dream });
  return {
    get: () => call<Settings>("sdkPolicy", { dream }),
    set: (revision: number, cap: Action, mode: Mode, rules: Rule[]) =>
      change("setSdkPolicy", revision, { cap, mode, rules }),
    trustReader: (revision: number, target: string, digest: string, trusted: boolean) =>
      change("trustReader", revision, { target, cap: "e2eeRead", digest, trusted }),
    request: (revision: number, cap: Action, reason: string) =>
      change("requestAccess", revision, { cap, reason }),
    decide: (revision: number, cap: Action, target: string, status: Decision) =>
      change("decideAccess", revision, { cap, target, status }),
    membership: (revision: number, person: string, roles: string[], groups: string[]) =>
      change("setMembership", revision, { person, roles, groups }),
    quota: (
      revision: number,
      data: Quota | { scope: Level; target: string | null; inherit: true },
    ) => change("setQuota", revision, data),
  };
}
