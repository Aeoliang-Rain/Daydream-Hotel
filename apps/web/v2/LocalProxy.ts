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
  const firstLocal = locals[0];
  if (!firstLocal) {
    return { allowed: false, error: "LOCAL_BACKEND_REQUIRED" };
  }
  const jsLocal = locals.find(([, layer]) => layer.kind === "js");
  if (!jsLocal) {
    // WASM local layers cannot act as a pass-through for arbitrary frontend host/cloud calls.
    // Permit only calls mediated by a required WASM local layer: compute.*, declared
    // local-layer actions, declared one-hop cloud actions via the local layer, or
    // declared processor-backed capture/background flows.
    if (call.name.startsWith("compute.")) {
      return { allowed: true, call, viaLayer: firstLocal[0] };
    }
    const localIds = new Set(locals.map(([id]) => id));
    const frontend = selected ? program.layers[selected] : undefined;
    if (call.name.startsWith("background.")) {
      const bg = program.background?.find((d) => d.source === selected && localIds.has(d.module));
      if (bg) return { allowed: true, call, viaLayer: bg.module };
      return { allowed: false, error: "OPERATION_DENIED" };
    }
    if (
      call.name === "capture.process" ||
      call.name === "capture.stop" ||
      call.name === "capture.status"
    ) {
      const cap = program.capture?.find(
        (c) => c.layer === selected && !!c.processor && localIds.has(c.processor.layer),
      );
      if (cap?.processor) return { allowed: true, call, viaLayer: cap.processor.layer };
      return { allowed: false, error: "OPERATION_DENIED" };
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
      const mediator =
        cloudLayer?.role === "cloud"
          ? locals.find(([, l]) => l.requires?.[cloudAction.layer] === cloudLayer.interface)
          : undefined;
      if (mediator) {
        return { allowed: true, call, viaLayer: mediator[0] };
      }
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
