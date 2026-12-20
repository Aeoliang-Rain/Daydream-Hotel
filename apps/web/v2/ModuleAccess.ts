import type { CaptureDeclaration } from "../../../platform/sdk/src/capture";
import type { ModuleAccess } from "../../../platform/sdk/src/compute";
import type { Program } from "../../../platform/sdk/src/program";

type Support = {
  installed: boolean;
  capture: (item: CaptureDeclaration) => boolean;
  location: () => boolean;
  policy: () => Promise<{ available: string[]; denied: Record<string, string> }>;
};

// A readiness check has no gesture and never starts a job, inspects a
// record, negotiates a target or returns an authorization receipt.
export async function moduleAccess(
  program: Program,
  source: string,
  input: Record<string, unknown>,
  host: Support,
): Promise<ModuleAccess> {
  const { module, action, operation, scope } = input;
  if (
    typeof module !== "string" ||
    typeof action !== "string" ||
    typeof operation !== "string" ||
    typeof scope !== "string" ||
    Object.keys(input).length !== 4
  )
    throw Error("INVALID_INPUT");
  const layer = Object.hasOwn(program.layers, module) && program.layers[module];
  if (!layer || layer.role !== "local") return { state: "UNDECLARED" };
  const media =
    operation === "capture.process" &&
    program.capture?.find(
      (c) =>
        c.layer === source &&
        c.device === scope &&
        c.processor?.layer === module &&
        c.processor.action === action,
    );
  if (
    !media &&
    !layer.services?.some(
      (s) =>
        s.source === source &&
        s.action === action &&
        s.operation === operation &&
        s.scope === scope,
    )
  )
    return { state: "UNDECLARED" };
  if (
    !host.installed ||
    (media && !host.capture(media)) ||
    (operation.startsWith("location.") && !host.location())
  )
    return { state: "UNSUPPORTED_HOST" };

  // Only list prerequisites common to every call covered by this scope.
  // Dynamic target, record, room, precision and OS checks still happen at use.
  const checks = ["open", "localCompute"];
  if (media) checks.push(`capture${scope.charAt(0).toUpperCase()}${scope.slice(1)}`);
  else if (operation.startsWith("net.")) {
    const service = program.connections?.find((s) => s.id === scope);
    if (service)
      checks.push(
        { request: "netRequest", stream: "netStream", sse: "netSse", socket: "netSocket" }[
          service.protocol
        ],
      );
  } else if (operation.startsWith("location.")) checks.push("locationOnce");
  else if (operation === "members.pick") checks.push("memberSelect");
  else if (operation === "members.list") checks.push("memberDirectory");
  else if (operation.startsWith("dream.")) checks.push("dreamInvoke");
  else if (operation === "notifications.send") checks.push("notifyInstant");
  else if (operation.startsWith("notifications.") && operation !== "notifications.status")
    checks.push("notifyScheduled");
  else if (operation === "clipboard.read" || operation === "clipboard.write") {
    const cap = operation === "clipboard.read" ? "clipboardRead" : "clipboardWrite";
    checks.push(cap, cap + (scope === "text" ? "Text" : "Rich"));
  } else if (operation === "secure.sessions.open")
    checks.push(scope === "send" ? "e2eeSend" : "e2eeRead");
  else if (operation.startsWith("secure.messages."))
    checks.push(
      ["secure.messages.read", "secure.messages.list"].includes(operation)
        ? "e2eeRead"
        : "e2eeSend",
    );
  else if (
    operation === "records.request" &&
    program.resources.some((r) => r.id === scope && r.location === "local")
  )
    checks.push("localState");

  const { available, denied } = await host.policy();
  for (const name of checks) {
    const reason = denied[name];
    if (
      reason === "APPROVAL_REQUIRED" ||
      reason === "POLICY_DENIED" ||
      reason === "CAPABILITY_DISABLED"
    )
      return { state: "POLICY_DISABLED", capability: name, reason };
  }
  for (const name of checks) {
    if (available.includes(name)) continue;
    const reason = denied[name];
    if (
      ![
        "CONSENT_REQUIRED",
        "FOREGROUND_GESTURE_REQUIRED",
        "NETWORK_TARGET_CONSENT_REQUIRED",
      ].includes(reason ?? "")
    )
      return { state: "UNKNOWN" };
    return { state: "CONSENT_REQUIRED", capability: name };
  }
  // Service challenges are single use. Even an authorized parent frontend
  // cannot produce an advance grant for this module.
  return { state: "CONSENT_REQUIRED" };
}
