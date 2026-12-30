import type { Action, Program } from "./program.js";

/** Shared presentation filter. Reachability does not attest an invocation or grant consent. */
export function uiActions(program: Program, source?: string): Action[] {
  const front = source && program.layers[source];
  if (!front || front.role !== "frontend") return [];
  return program.actions.filter((action) => {
    if (!front.allow?.includes(action.name) || !action.audience.includes("ui")) return false;
    const target = program.layers[action.layer];
    if (!target || !Number.isSafeInteger(target.interface) || target.interface < 1) return false;
    if (target.role === "local") return front.requires[action.layer] === target.interface;
    if (target.role !== "cloud") return false;
    const operation = action.cloud?.operation;
    if (
      !operation ||
      !["daily", "readOwn", "compute", "merge", "record", "connector"].includes(operation) ||
      (operation === "connector" &&
        action.sideEffect !== "payment" &&
        !(
          action.sideEffect === "external" &&
          action.cloud?.operation === "connector" &&
          action.cloud.ceiling === 0 &&
          Array.isArray(action.cloud.payers) &&
          action.cloud.payers.length === 0 &&
          action.audience.length === 1 &&
          action.risk === "high" &&
          action.idempotent === true &&
          action.cancelable === false
        ))
    )
      return false;
    return Object.entries(front.requires).some(([id, version]) => {
      const local = program.layers[id];
      return (
        local?.role === "local" &&
        local.interface === version &&
        local.requires[action.layer] === target.interface
      );
    });
  });
}
