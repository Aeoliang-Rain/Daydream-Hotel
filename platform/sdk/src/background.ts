import type { Invocation, Program } from "./program.js";

export type BackgroundMode = "limited" | "long";
export interface BackgroundDeclaration {
  source: string;
  module: string;
  action: string;
  version: number;
  mode: BackgroundMode;
  purpose: string;
}
export type BackgroundTarget = Pick<
  BackgroundDeclaration,
  "module" | "action" | "version" | "mode"
>;
export type LifecycleEvent = "background" | "foreground" | "pause" | "resume" | "terminating";
export interface BackgroundLimits {
  intervalMs: number;
  seconds: number | null;
  platform: "windows" | "android" | "web";
  requiresConnection: true;
  survivesHostExit: false;
  survivesWindowClose: boolean;
}
export interface BackgroundActivity {
  phase: "running" | "stopped" | "inactive";
  steps: number;
  value?: unknown;
  reason?: string;
}
function invokeBackground(method: string, input: Record<string, unknown>): Invocation {
  return { name: `background.${method}`, version: 1, input };
}
/** Constructors only; the host validates signed declarations and consent.
 * The opaque execution receipt never leaves the host. */
export { backgroundRequests as background };
const backgroundRequests = {
  limits: (target: BackgroundTarget) => invokeBackground("limits", { ...target }),
  start: (target: BackgroundTarget, input: Record<string, unknown> = {}) =>
    invokeBackground("start", { ...target, input }),
  status: () => invokeBackground("status", {}),
  stop: () => invokeBackground("stop", {}),
  lifecycle: (subscribe = true) => invokeBackground("lifecycle", { subscribe }),
};
export function validBackground(m: Program) {
  if (m.background === undefined) return true;
  if (
    !Array.isArray(m.background) ||
    m.background.length > 16 ||
    (m.background.length > 0 && typeof m.requirements?.localState === "string")
  )
    return false;
  const seen = new Set<string>();
  return m.background.every((spec) => {
    if (
      !spec ||
      typeof spec !== "object" ||
      Object.keys(spec).sort().join(",") !== "action,mode,module,purpose,source,version" ||
      typeof spec.action !== "string" ||
      typeof spec.source !== "string" ||
      typeof spec.module !== "string" ||
      typeof spec.purpose !== "string" ||
      !spec.purpose.trim() ||
      [...spec.purpose].length > 120 ||
      /\p{Cc}|[\u202a-\u202e\u2066-\u2069]/u.test(spec.purpose) ||
      !["limited", "long"].includes(spec.mode)
    )
      return false;
    const key = JSON.stringify([spec.source, spec.action, spec.version, spec.mode]);
    if (seen.has(key)) return false;
    seen.add(key);
    const local = m.layers[spec.module];
    return (
      m.layers[spec.source]?.role === "frontend" &&
      m.layers[spec.source]?.allow?.includes(spec.action) &&
      local?.role === "local" &&
      !local.services?.some((s) => s.action === spec.action) &&
      !m.capture?.some((c) => c.processor?.layer === spec.module) &&
      m.actions.some(
        (a) =>
          a.layer === spec.module &&
          a.name === spec.action &&
          a.version === spec.version &&
          a.permission === "compute",
      )
    );
  });
}
