import type { Invocation } from "./program.js";
export type ComputeAction = Pick<Invocation, "name" | "version" | "input">;
export type ComputeTask = {
  id: string;
  module: string;
  mode: "session" | "stream";
  steps: number;
  revision: number;
  fuelUsed: number;
  elapsedMicros: number;
  paused: boolean;
  ready: boolean;
  bytes: number;
};
export type ModuleAccess =
  | { state: "UNSUPPORTED_HOST" | "UNDECLARED" | "UNKNOWN" }
  | {
      state: "POLICY_DISABLED";
      capability: string;
      reason: "APPROVAL_REQUIRED" | "POLICY_DENIED" | "CAPABILITY_DISABLED";
    }
  | { state: "CONSENT_REQUIRED"; capability?: string };

export type ComputeStatus = {
  module: string | null;
  digest: string | null;
  modules: Array<{
    module: string;
    digest: string;
    services: import("./module-services.js").ModuleService[];
  }>;
  available: boolean;
  active: number;
  bytes: number;
  limits: Record<
    | "slots"
    | "memoryMiB"
    | "bufferBytes"
    | "timeMs"
    | "idleMs"
    | "inputBytes"
    | "outputBytes"
    | "fuel"
    | "stepLimit",
    number
  >;
};

function request(name: string, input: Record<string, unknown>): Invocation {
  return { name: `compute.${name}`, version: 1, input };
}
function position(step: number) {
  if (!Number.isSafeInteger(step) || step < 0) throw Error("STEP_CONFLICT");
  return step;
}
function action(a: ComputeAction) {
  // Carry only declared parameters. Session/channel fields belong to the host.
  return { name: a.name, version: a.version, input: a.input };
}
/** Cooperative protocol 5 computation. Streaming producers must wait for
 * compute.read before sending another step. Idle expiry also applies during pause. */
export const compute = {
  /** Read only. A status is never a reusable grant. See ModuleAccess. */
  access: (module: string, action: string, operation: string, scope = "") =>
    request("access", { module, action, operation, scope }),
  status: (id?: string) => request("status", id === undefined ? {} : { id }),
  run: (call: ComputeAction) => request("run", action(call)),
  load: (mode: ComputeTask["mode"], module?: string) =>
    request("load", module === undefined ? { mode } : { mode, module }),
  step: (id: string, step: number, call: ComputeAction) =>
    request("step", { id, step: position(step), ...action(call) }),
  read: (id: string, step: number) => request("read", { id, step: position(step) }),
  pause: (id: string) => request("pause", { id }),
  resume: (id: string) => request("resume", { id }),
  cancel: (id: string) => request("cancel", { id }),
  release: (id: string) => request("release", { id }),
};
