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
  | "e2eeSend"
  | "e2eeRead"
  | "e2eeExport"
  | "automationAction"
  | "automationOpen"
  | "automationRead"
  | "automationControl"
  | "automationVisual"
  | "automationPoint"
  | "dreamInvoke"
  | "backgroundMedia"
  | "backgroundTask"
  | "backgroundLong"
  | "netPublic"
  | "netLan"
  | "netLocal"
  | "netPlain"
  | "netRequest"
  | "netStream"
  | "netSse"
  | "netSocket"
  | "notifyInstant"
  | "notifyScheduled"
  | "notifyRemote"
  | "captureMicrophone"
  | "captureCamera"
  | "captureScreen"
  | "captureBackgroundMicrophone"
  | "captureBackgroundCamera"
  | "captureBackgroundScreen"
  | "locationOnce"
  | "locationForeground"
  | "locationBackground"
  | "locationCoarse"
  | "locationPrecise"
  | "memberProfile"
  | "memberSelect"
  | "memberDirectory"
  | "clipboardRead"
  | "clipboardWrite"
  | "clipboardReadText"
  | "clipboardReadRich"
  | "clipboardReadImage"
  | "clipboardReadFile"
  | "clipboardWriteText"
  | "clipboardWriteRich"
  | "clipboardWriteImage"
  | "clipboardWriteFile"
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
export type Entity = { id: string; name?: string; used?: number; reserved?: number };
/** An instance quota has a null target and is shared across all accounts
 * and dreams. A null person or dream target sets a per-entity default. */
export type Level = "instance" | "person" | "dream" | "member";
export type Quota = { scope: Level; target: string | null; bytes: number; item: number };
export type Decision = "approved" | "specified" | "rejected" | "revoked";
export type DirectoryEntry = { id: string; kind: "role" | "group"; label: string; roles: string[] };
export type RuntimeBudget = {
  subscriptions?: number | null;
  intervalMs?: number | null;
  backgroundSeconds?: number | null;
  backgroundIntervalMs?: number | null;
  computeSlots?: number | null;
  computeMemoryMiB?: number | null;
  computeBuffer?: number | null;
  computeTimeMs?: number | null;
  computeIdleMs?: number | null;
  computeInput?: number | null;
  computeOutput?: number | null;
  recordsPerMinute?: number | null;
  functionsPerMinute?: number | null;
  connectorCallsPerMinute?: number | null;
  connectorCostPerDay?: number | null;
  uploadBytes?: number | null;
  locationIntervalMs?: number | null;
  clipboardBytes?: number | null;
  connections?: number | null;
  streams?: number | null;
  traffic?: number | null;
};
/** Result of env.getLimits. This snapshot grants no authority and reserves
 * nothing. Present values already reflect the tightest applicable scope. */
export type EffectiveLimits = Readonly<
  Partial<Record<keyof RuntimeBudget, number>> & {
    recordBytes: number;
    storageBytes?: number;
    remainingBytes?: number;
    remainingSubscriptions: number;
    remainingRecordUnits: number;
    remainingFunctions: number;
    remainingConnections: number;
    remainingStreams: number;
    remainingTraffic: number;
    remainingConnectorCalls: number;
    remainingConnectorCost?: number;
  }
>;
export interface PermissionDecision {
  allowed: boolean;
  mode: Mode;
  admission: boolean;
  reason: string | null;
  otherAllowed: boolean | null;
  layer: {
    allowed: boolean;
    level: "forced" | "person" | "membership" | "everyone" | "default";
    conflict: boolean;
    matched: {
      rule: Rule;
      status: "applied" | "forced" | "blocked" | "sameLevelDeny" | "broader";
    }[];
  };
}
export type PermissionView = {
  revision: number;
  current: PermissionDecision;
  proposed?: PermissionDecision;
};
export type Settings = {
  management?: { policy: boolean; quota: boolean; owner: boolean };
  directory?: DirectoryEntry[];
  budgets?: { scope: Level; target: string | null; runtime: RuntimeBudget }[];
  targets?: { cap: Action; dream: string; rules: Rule[] }[];
  audit?: {
    at: string;
    action: string;
    cap: Action | "";
    revision: number;
    change: Record<string, unknown>;
  }[];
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
  /** Only returned to instance administrators. Used includes reserved. */
  instanceUsage?: { used: number; reserved: number };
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
    preview: (
      person: string,
      cap: Action,
      target?: string,
      draft?: { mode: Mode; rules: Rule[]; targeted: boolean },
    ) => call<PermissionView>("sdkPolicy", { dream, preview: { person, cap, target, draft } }),
    batch: (
      revision: number,
      cap: Action,
      caps: Action[],
      mode: Mode,
      rules: Rule[],
      forDream?: string,
    ) => change("setSdkPolicy", revision, { cap, caps, mode, rules, forDream }),
    directory: (revision: number, directory: DirectoryEntry) =>
      change("setMembership", revision, { directory }),
    memberships: (revision: number, people: string[], roles: string[], groups: string[]) =>
      change("setMembership", revision, { people, roles, groups }),
    runtime: (
      revision: number,
      scope: Level,
      target: string | null,
      runtime: RuntimeBudget | null,
    ) => change("setQuota", revision, { scope, target, runtime }),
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
