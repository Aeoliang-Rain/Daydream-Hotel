import type { Action, Invocation, Program } from "../../../platform/sdk/src/program";

// Selection is always explicit and belongs to one real guest operation. Do not
// give an action a host path, a file handle or reusable directory permission.
export async function withTemporaryFile(
  program: Program,
  action: Pick<Action, "layer" | "permission" | "input" | "audience">,
  call: Invocation,
  gesture: boolean,
  current: () => boolean,
  policy: () => Promise<{ available: string[] }>,
  select: () => Promise<string>,
) {
  const valid = () => {
    if (!current()) throw Error("OPERATION_DENIED");
  };
  if (
    !gesture ||
    program.requirements.localState ||
    !program.requirements.required.includes("fileRead") ||
    program.layers[action.layer]?.role !== "local" ||
    action.permission !== "compute" ||
    !action.audience.includes("ui") ||
    action.input.file !== "string" ||
    call.input.file !== ""
  )
    throw Error("OPERATION_DENIED");
  async function authorize() {
    valid();
    const { available } = await policy();
    valid();
    if (!available.includes("open") || !available.includes("fileRead"))
      throw Error("CAPABILITY_DISABLED");
  }
  await authorize();
  const file = await select();
  await authorize();
  if (!/^[a-zA-Z0-9_-]{2,10923}$/.test(file) || file.length % 4 === 1) throw Error("INVALID_INPUT");
  return { ...call.input, file };
}
