import type { BusinessDispatch, EventFields } from "../../../platform/sdk/src/local-business";
import type { Action, Invocation, Layer, Program } from "../../../platform/sdk/src/program";

export type LocalLayerEntry = readonly [id: string, layer: Layer];

export type LocalProxyDecision =
  | { allowed: true; call: Invocation; module?: string; ticket?: string; events?: EventFields }
  | { allowed: false; error: string };

export type BusinessDispatcher = (intent: Invocation) => Promise<BusinessDispatch>;

export function findRequiredLocalLayers(
  program: Program,
  selected: string | undefined,
): LocalLayerEntry[] {
  if (!selected) return [];
  const frontend = program.layers[selected];
  if (!frontend || frontend.role !== "frontend") return [];
  const entries: LocalLayerEntry[] = [];
  for (const [id, iface] of Object.entries(frontend.requires ?? {})) {
    const target = program.layers[id];
    if (target && target.role === "local" && target.interface === iface) {
      entries.push([id, target]);
    }
  }
  return entries;
}

export function isPrivilegedCall(
  name: string,
  program: Program,
  selected: string | undefined,
): boolean {
  if (name === "app.checkUpdate" || name === "app.restart") {
    return false;
  }
  const isDeclaredNavigate =
    !!selected &&
    program.actions.some(
      (action) =>
        action.name === name &&
        action.layer === selected &&
        action.permission === "navigate" &&
        action.sideEffect === "none",
    );
  return !isDeclaredNavigate;
}

function isValidInvocation(value: unknown): value is Invocation {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.name === "string" &&
    candidate.name.length > 0 &&
    candidate.name.length <= 128 &&
    typeof candidate.version === "number" &&
    Number.isSafeInteger(candidate.version) &&
    candidate.version >= 1 &&
    !!candidate.input &&
    typeof candidate.input === "object" &&
    !Array.isArray(candidate.input)
  );
}

/** Scheduling only. Neither selecting a module nor finding a dependency edge
 * issues a request. The hotel backend authenticates the running module and
 * validates the resulting command again when the operation is consumed. */
export async function resolveLocalProxyCall(
  program: Program,
  selected: string | undefined,
  call: Invocation,
  eligible: readonly Action[],
  dispatch?: BusinessDispatcher,
): Promise<LocalProxyDecision> {
  const denied = { allowed: false, error: "OPERATION_DENIED" } as const;
  if (!isValidInvocation(call)) return denied;
  if (!isPrivilegedCall(call.name, program, selected)) return { allowed: true, call };
  const locals = findRequiredLocalLayers(program, selected);
  const missing = { allowed: false, error: "LOCAL_BACKEND_REQUIRED" } as const;
  if (!locals.length || !selected) return missing;
  const wasm = new Set(locals.filter(([, layer]) => layer.kind === "wasm").map(([id]) => id));
  const front = program.layers[selected];
  const visible = (a: Action) =>
    wasm.has(a.layer) && a.audience.includes("ui") && !!front?.allow?.includes(a.name);
  const compute = (a: Action) => a.permission === "compute" && visible(a);
  if (call.name.startsWith("compute.")) {
    if (!wasm.size || call.temporaryFile || call.version !== 1) return denied;
    const { module, name, version } = call.input;
    if (call.name === "compute.access")
      return typeof module === "string" && wasm.has(module) ? { allowed: true, call } : denied;
    if (call.name === "compute.load") {
      const modules = new Set(program.actions.filter(compute).map((a) => a.layer));
      return (
        module === undefined
          ? modules.size === 1
          : typeof module === "string" && modules.has(module)
      )
        ? { allowed: true, call }
        : denied;
    }
    if (call.name === "compute.run" || call.name === "compute.step") {
      return program.actions.some((a) => a.name === name && a.version === version && compute(a))
        ? { allowed: true, call }
        : denied;
    }
    // Controls resolve via the runtime-owned task and its channel.
    return [
      "compute.status",
      "compute.read",
      "compute.pause",
      "compute.resume",
      "compute.release",
      "compute.cancel",
    ].includes(call.name)
      ? { allowed: true, call }
      : denied;
  }
  // A declared local action goes to the WASM VM. It cannot call a service
  // directly. The VM's service challenge is authorized independently.
  if (program.actions.some((a) => a.name === call.name && a.version === call.version && visible(a)))
    return { allowed: true, call };
  if (
    call.temporaryFile ||
    call.version !== 1 ||
    eligible.some((a) => a.name === call.name) ||
    program.actions.some((a) => a.name === call.name) ||
    /^(?:app|background|capture|clipboard|compute|content|dream|env|location|members|net|notifications|records|secure)\./.test(
      call.name,
    )
  )
    return denied;
  if (!dispatch) return missing;
  let issued: BusinessDispatch;
  try {
    issued = await dispatch({ name: call.name, version: call.version, input: call.input });
  } catch (error) {
    if (
      error instanceof Error &&
      ["OPERATION_DENIED", "MODULE_UNDECLARED", "LOCAL_BACKEND_REQUIRED"].includes(error.message)
    )
      return denied;
    throw error;
  }
  if (
    !issued ||
    !isValidInvocation(issued.call) ||
    issued.call.temporaryFile ||
    !locals.some(([id]) => id === issued.module) ||
    typeof issued.ticket !== "string" ||
    !issued.ticket
  )
    return denied;
  return {
    allowed: true,
    call: issued.call,
    module: issued.module,
    ticket: issued.ticket,
    ...(issued.events === undefined ? {} : { events: issued.events }),
  };
}
