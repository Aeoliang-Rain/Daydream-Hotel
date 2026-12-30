import type { ModuleService } from "../../../platform/sdk/src/module-services";
import type { Invocation, Program } from "../../../platform/sdk/src/program";

export type Access = {
  id: string;
  ticket: string;
  module: string;
  digest: string;
  declaration: ModuleService;
  call: Invocation;
};
type Invoke = (operation: string, input: Record<string, unknown>) => Promise<unknown>;
type Options = {
  program: Program;
  source: string;
  installed: boolean;
  gesture: boolean;
  valid: () => boolean;
  invoke: Invoke;
  ask: (request: Access) => Promise<boolean>;
  execute: (call: Invocation, module: string, dreamCall: string) => Promise<unknown>;
};
const deny = (reason = "OPERATION_DENIED"): never => {
  throw Error(reason);
};

// Challenges are consumed only by this shell. The worker receives the
// original action result, never the authorization token or service reply.
export async function processStep(call: Invocation, options: Options) {
  const { program, source, invoke, valid } = options;
  if (
    ![
      "compute.status",
      "compute.run",
      "compute.load",
      "compute.step",
      "compute.pause",
      "compute.resume",
      "compute.read",
      "compute.cancel",
      "compute.release",
    ].includes(call.name)
  )
    return deny();
  const result = await invoke(call.name, call.input);
  if (!result || typeof result !== "object" || !("access" in result)) return result;
  const q = result.access as Access;
  if (call.name !== "compute.step" || !q || typeof q.id !== "string" || q.id !== call.input.id)
    return deny();
  try {
    if (!options.installed) return deny("NATIVE_REQUIRED");
    if (!options.gesture || !valid()) return deny("FOREGROUND_REQUIRED");
    const layer = program.layers[q.module];
    const r = q.declaration;
    if (
      !r ||
      layer?.role !== "local" ||
      q.digest !== layer.sha256 ||
      !q.ticket ||
      q.call?.version !== 1 ||
      q.call.name !== r.operation ||
      r.action !== call.input.name ||
      r.source !== source ||
      !layer.services?.some(
        (s) =>
          s.source === source &&
          s.operation === r.operation &&
          s.action === r.action &&
          s.scope === r.scope &&
          s.purpose === r.purpose,
      ) ||
      !program.actions.some(
        (a) => a.name === r.action && a.layer === q.module && a.version === call.input.version,
      )
    )
      return deny("MODULE_UNDECLARED");
    if (!(await options.ask(q))) return deny("ACCESS_DECLINED");
    if (!valid()) return deny("SESSION_CLOSED");
    const { ticket, dreamCall } = (await invoke("compute.authorize", {
      id: q.id,
      ticket: q.ticket,
    })) as {
      ticket: string;
      dreamCall: string;
    };
    if (!valid() || !dreamCall || !ticket || ticket === q.ticket) return deny("SESSION_CLOSED");
    const response = await options.execute(q.call, q.module, dreamCall);
    if (!valid()) return deny("SESSION_CLOSED");
    const final = await invoke("compute.reply", { id: q.id, ticket, response: response ?? null });
    if (!valid() || (final && typeof final === "object" && "access" in final))
      return deny("SESSION_CLOSED");
    return final;
  } catch (e) {
    await invoke("compute.cancel", { id: q.id }).catch(() => {});
    throw e;
  }
}
