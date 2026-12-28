import type { Action, Invocation, Layer, Program } from "../../../platform/sdk/src/program";

export type LocalLayerEntry = readonly [id: string, layer: Layer];

export type LocalProxyDecision =
  | { allowed: true; call: Invocation; viaLayer?: string }
  | { allowed: false; error: string };

export type JsLocalInvoker = (layerId: string, call: Invocation) => Promise<unknown>;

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

function normalizeError(code: unknown, fallback: string): string {
  return typeof code === "string" && /^[A-Z][A-Z0-9_]{1,63}$/.test(code) ? code : fallback;
}

export async function resolveLocalProxyCall(
  program: Program,
  selected: string | undefined,
  call: Invocation,
  eligible: readonly Action[],
  invokeJsLocal?: JsLocalInvoker,
): Promise<LocalProxyDecision> {
  if (!isPrivilegedCall(call.name, program, selected)) {
    return { allowed: true, call };
  }
  const locals = findRequiredLocalLayers(program, selected);
  if (!locals.length) {
    return { allowed: false, error: "LOCAL_BACKEND_REQUIRED" };
  }
  const jsLocal = locals.find(([, layer]) => layer.kind === "js");
  if (!jsLocal) {
    // WASM local layers cannot act as a pass-through for arbitrary frontend host/cloud calls.
    // Permit only calls mediated by a required WASM local layer: compute.*, declared
    // local-layer actions, declared one-hop cloud actions via the local layer, or
    // declared processor-backed capture/background flows.
    const localIds = new Set(locals.map(([id]) => id));
    const frontend = selected ? program.layers[selected] : undefined;
    const denied = { allowed: false, error: "OPERATION_DENIED" } as const;
    const route = (module: unknown): LocalProxyDecision =>
      typeof module === "string" && localIds.has(module)
        ? { allowed: true, call, viaLayer: module }
        : denied;
    const input = call.input;
    if (call.name.startsWith("compute.")) {
      if (call.name === "compute.access") return route(input?.module);
      const visibleAction = (a: Action) =>
        a.permission === "compute" &&
        localIds.has(a.layer) &&
        a.audience.includes("ui") &&
        !!frontend?.allow?.includes(a.name);
      if (call.name === "compute.load") {
        const modules = new Set(program.actions.filter(visibleAction).map((a) => a.layer));
        if (input?.module !== undefined) {
          return typeof input.module === "string" && modules.has(input.module)
            ? route(input.module)
            : denied;
        }
        return modules.size === 1 ? route(modules.values().next().value) : denied;
      }
      if (call.name === "compute.run" || call.name === "compute.step") {
        const action = program.actions.find(
          (a) => a.name === input?.name && a.version === input?.version && visibleAction(a),
        );
        return route(action?.layer);
      }
      // Status and session controls resolve through the existing task ID, not
      // the first layer in the manifest. The host owns that binding.
      return { allowed: true, call };
    }
    if (call.name.startsWith("background.")) {
      const declarations = program.background?.filter(
        (d) => d.source === selected && localIds.has(d.module),
      );
      if (!declarations?.length) return denied;
      if (call.name === "background.start" || call.name === "background.limits") {
        const match = declarations.find(
          (d) =>
            d.module === input?.module &&
            d.action === input?.action &&
            d.mode === input?.mode &&
            d.version === input?.version,
        );
        return route(match?.module);
      }
      return { allowed: true, call };
    }
    if (
      call.name === "capture.process" ||
      call.name === "capture.stop" ||
      call.name === "capture.status"
    ) {
      const processors = program.capture?.filter(
        (c) => c.layer === selected && !!c.processor && localIds.has(c.processor.layer),
      );
      if (!processors?.length) return denied;
      if (call.name === "capture.stop") return { allowed: true, call };
      const cap = processors.find((c) => c.device === input?.device);
      return route(cap?.processor?.layer);
    }
    const localAction = program.actions.find(
      (a) =>
        a.name === call.name &&
        a.version === call.version &&
        a.audience.includes("ui") &&
        localIds.has(a.layer) &&
        !!frontend?.allow?.includes(a.name),
    );
    if (localAction) {
      return { allowed: true, call, viaLayer: localAction.layer };
    }
    const cloudAction = eligible.find(
      (a) =>
        a.name === call.name &&
        a.version === call.version &&
        a.audience.includes("ui") &&
        !!frontend?.allow?.includes(a.name),
    );
    if (cloudAction) {
      const cloudLayer = program.layers[cloudAction.layer];
      // A cloud action names its target, not a compute module. As in package
      // validation, any declared one-hop edge to that exact interface suffices.
      const mediator =
        cloudLayer?.role === "cloud"
          ? locals.find(([, l]) => l.requires?.[cloudAction.layer] === cloudLayer.interface)
          : undefined;
      if (mediator) return route(mediator[0]);
    }
    return { allowed: false, error: "OPERATION_DENIED" };
  }
  const [layerId] = jsLocal;
  if (!invokeJsLocal) {
    return { allowed: false, error: "LOCAL_BACKEND_REQUIRED" };
  }
  let reply: unknown;
  try {
    reply = await invokeJsLocal(layerId, {
      name: call.name,
      version: call.version,
      input: call.input,
      ...(call.temporaryFile ? { temporaryFile: true } : {}),
    });
  } catch (err) {
    return {
      allowed: false,
      error: normalizeError(err instanceof Error ? err.message : undefined, "OPERATION_DENIED"),
    };
  }
  if (!reply || typeof reply !== "object" || Array.isArray(reply)) {
    return { allowed: false, error: "OPERATION_DENIED" };
  }
  const decision = reply as { allow?: unknown; call?: unknown; error?: unknown };
  if (decision.allow !== true || !isValidInvocation(decision.call)) {
    return { allowed: false, error: normalizeError(decision.error, "OPERATION_DENIED") };
  }
  const forwarded: Invocation = {
    name: decision.call.name,
    version: decision.call.version,
    input: decision.call.input,
    ...(call.temporaryFile === true && decision.call.temporaryFile === true
      ? { temporaryFile: true }
      : {}),
  };
  return { allowed: true, call: forwarded, viaLayer: layerId };
}
