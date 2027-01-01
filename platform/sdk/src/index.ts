import { type SecureRequest, encryption } from "./e2ee.js";
export {
  createMlsClient,
  type MlsAccepted,
  type MlsCommit,
  type MlsCommitBundle,
  type MlsCommitDriver,
  type MlsCommitPage,
  type MlsEpochConflict,
  type MlsGroupStatus,
  type MlsGroupSummary,
  type MlsHistoryMode,
  type MlsMemberIdentity,
  type MlsPrepared,
  type MlsSubmit,
  type MlsWelcome,
} from "./e2ee.js";
export type { MlsDelivery, MlsDeliveryReceipt, MlsHistoryTarget } from "./mls-delivery.js";
export type { Access, Session, Summary, DeviceState, Completion, Change } from "./e2ee.js";
export { transferQueue, type Attachment, type UploadOptions } from "./files.js";
export {
  type Program,
  type Layer,
  type Action,
  type VerificationRule,
  type Resource,
  type Fields,
  type ViewModel,
  type Invocation,
  type Transition,
  checkFields,
  appUpdates,
  limitsRequest,
  supportsProgram,
  verifyProgram,
} from "./program.js";
export * from "./compute.js";
export * from "./background.js";
export * from "./records.js";
export * from "./network.js";
export type { EffectiveLimits } from "./policy.js";
export * from "./push.js";
export * from "./clipboard.js";
export type { ModuleService } from "./module-services.js";
export * from "./members.js";
export * from "./attachment-access.js";
export * from "./location.js";
export * from "./capture.js";
export * from "./peer.js";
export * from "./content.js";
export * from "./privacy.js";
export { mls } from "./mls-guest.js";
export { sync } from "./sync-guest.js";
export * from "./windows.js";
export * from "./functions.js";
export const sdkVersion = "0.7.0";
export const protocolVersion = 5;
export const manifestVersion = 1;
export const defaultProtocols = Object.freeze([protocolVersion]);
export type Layout = "phone" | "tablet" | "desktop";
export type Mode = "fullscreen" | "split" | "window";
export type Input = "touch" | "pointer" | "pen";
export type Rect = { x: number; y: number; width: number; height: number };
export interface Environment {
  backend?: "native" | "browser" | "remote";
  capabilities?: string[];
  deviceOnline?: boolean;
  hotelReachable?: boolean;
  platform: "web" | "windows" | "android";
  device: Layout;
  layout: Layout;
  mode: Mode;
  input: Input[];
  density: "touch" | "compact";
  orientation: "portrait" | "landscape";
  width: number;
  height: number;
  safeArea: { top: number; right: number; bottom: number; left: number };
  capsule: Rect | null;
  visible: boolean;
  stage: "live" | "debug" | "simulation";
}
export interface Snapshot {
  actualEnvironment: Environment;
  effectiveEnvironment: Environment;
}
export type Capabilities = {
  available: string[];
  limits: Record<string, number>;
  runtime?: Record<string, number>;
  revision?: number;
  denied?: Record<string, string>;
};
export interface Constraint {
  platforms?: Environment["platform"][];
  devices?: Layout[];
  modes?: Mode[];
  inputs?: Input[][];
  orientation?: Environment["orientation"];
  minWidth?: number;
  minHeight?: number;
  recommended?: { width: number; height: number; mode: Mode };
  required?: string[];
  optional?: string[];
  performance?: Record<string, number>;
}
export function evaluate(rules: Constraint[], env: Environment, caps: Capabilities) {
  const failures = new Set<string>();
  const limits = { ...caps.limits, ...caps.runtime };
  for (const r of rules.length ? rules : [{} as Constraint]) {
    const reasons: string[] = [];
    if (r.platforms && !r.platforms.includes(env.platform)) reasons.push("PLATFORM");
    if (r.devices && !r.devices.includes(env.device)) reasons.push("DEVICE");
    if (r.modes && !r.modes.includes(env.mode)) reasons.push("MODE");
    if (r.orientation && r.orientation !== env.orientation) reasons.push("ORIENTATION");
    if (r.inputs && !r.inputs.some((g) => g.every((i) => env.input.includes(i))))
      reasons.push("INPUT");
    if (env.width < (r.minWidth ?? 0) || env.height < (r.minHeight ?? 0)) reasons.push("SIZE");
    for (const c of r.required ?? [])
      if (!caps.available.includes(c)) reasons.push(`CAPABILITY:${c}`);
    for (const [k, n] of Object.entries(r.performance ?? {}))
      if (
        !Object.hasOwn(limits, k) ||
        !(k === "intervalMs" ? Number(limits[k]) <= n : Number(limits[k]) >= n)
      )
        reasons.push(`LIMIT:${k}`);
    if (!reasons.length) return { compatible: true, reasons: [], preference: r.recommended };
    for (const reason of reasons) failures.add(reason);
  }
  return { compatible: false, reasons: [...failures] };
}
export interface Update {
  dream?: string;
  digest?: string;
  version?: string;
  targetVersion?: string;
  state: "CURRENT" | "UPDATE_AVAILABLE" | "UPDATE_REQUIRED" | "VERSION_REVOKED";
  target: string;
  epoch: number;
  deadline: number | null;
}
export interface Bridge {
  secure?: SecureRequest;
  getEnvSnapshot(): Snapshot;
  subscribeEnv(handler: (snapshot: Snapshot) => void): () => void;
  capabilities(): Promise<Capabilities>;
  subscribeUpdates(handler: (value: Update) => void): () => void;
  request<T>(command: "check", payload: unknown): Promise<T>;
  restart(): Promise<void>;
}
export function dream(b: Bridge) {
  return {
    getEnvSnapshot: () => b.getEnvSnapshot(),
    subscribeEnv: (listener: (s: Snapshot) => void) => b.subscribeEnv(listener),
    capabilities: () => b.capabilities(),
    env: {
      getLimits: async () => {
        const caps = await b.capabilities();
        return { ...caps.limits, ...caps.runtime };
      },
    },
    app: {
      checkUpdate: () => b.request<Update>("check", {}),
      restart: () => b.restart(),
      onUpdateRequired: (fn: (v: Update) => void) =>
        b.subscribeUpdates((v) => {
          if (v.state === "UPDATE_REQUIRED") fn(v);
        }),
      onUpdateAvailable: (fn: (v: Update) => void) =>
        b.subscribeUpdates((v) => {
          if (v.state === "UPDATE_AVAILABLE") fn(v);
        }),
    },
    e2ee: encryption(b),
  };
}
