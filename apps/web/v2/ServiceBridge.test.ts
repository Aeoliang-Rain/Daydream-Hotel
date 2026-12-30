import { describe, expect, it, vi } from "vitest";
import type { Invocation, Program } from "../../../platform/sdk/src/program";
import { processStep } from "./ServiceBridge";
const action = "check.capacity";
const declaration = {
  source: "main",
  action,
  operation: "env.getLimits",
  scope: "",
  purpose: "核对授权额度",
};
const call: Invocation = {
  name: "compute.step",
  version: 1,
  input: { name: action, version: 1, id: "job", step: 0, input: {} },
};
function setup() {
  const access = {
    id: "job",
    ticket: "once",
    module: "check",
    digest: "hash",
    declaration: { ...declaration },
    call: { name: declaration.operation, version: 1, input: {} },
  };
  const lease = vi.fn(() => true);
  const ask = vi.fn(async () => true);
  const execute = vi.fn(async () => ({ privateResult: 3 }));
  const invoke = vi.fn(async (op: string, _data: Record<string, unknown>) => {
    if (op === "compute.step") return { access };
    if (op === "compute.authorize") return { ticket: "second", dreamCall: "approved" };
    return { result: { value: { ok: true } } };
  });
  const program = {
    layers: { check: { role: "local", sha256: "hash", services: [declaration] } },
    actions: [{ name: action, version: 1, layer: "check" }],
  } as unknown as Program;
  const options = {
    installed: true,
    gesture: true,
    valid: lease,
    ask,
    execute,
    invoke,
    source: "main",
    program,
  };
  return { options, access, lease, ask, execute, invoke };
}
describe("module service handoff", () => {
  it("checks before IO and returns only module output", async () => {
    const { options, ask, execute, invoke } = setup();
    expect(await processStep(call, options)).toEqual({ result: { value: { ok: true } } });
    expect(ask).toHaveBeenCalledTimes(1);
    expect(execute).toHaveBeenCalledTimes(1);
    expect(invoke.mock.calls).toEqual([
      ["compute.step", call.input],
      ["compute.authorize", { id: "job", ticket: "once" }],
      ["compute.reply", { id: "job", ticket: "second", response: { privateResult: 3 } }],
    ]);
  });
  it.each([
    "declined",
    "hidden",
    "stale",
    "digest",
    "layer",
    "action",
    "purpose",
    "web",
    "noGesture",
    "revoked",
  ])("blocks %s and releases the abandoned task", async (reason) => {
    const { options, ask, execute, invoke, access, lease } = setup();
    switch (reason) {
      case "declined":
        ask.mockResolvedValue(false);
        break;
      case "hidden":
        lease.mockReturnValue(false);
        break;
      case "stale":
        lease.mockReturnValueOnce(true).mockReturnValue(false);
        break;
      case "digest":
        access.digest = "old";
        break;
      case "layer":
        access.module = "other";
        break;
      case "action":
        access.call.name = "admin";
        break;
      case "purpose":
        access.declaration.purpose = "其他用途";
        break;
      case "web":
        options.installed = false;
        break;
      case "noGesture":
        options.gesture = false;
        break;
      case "revoked":
        invoke
          .mockImplementationOnce(async () => ({ access }))
          .mockRejectedValueOnce(Error("REVOKED"));
        break;
    }
    await expect(processStep(call, options)).rejects.toThrow();
    expect(execute).not.toHaveBeenCalled();
    expect(invoke.mock.calls.at(-1)).toEqual(["compute.cancel", { id: "job" }]);
  });
  it("never hands results to a retired channel or admits a guest reply", async () => {
    const { options, execute, invoke, lease } = setup();
    for (const name of ["compute.authorize", "compute.reply"])
      await expect(processStep({ ...call, name }, options)).rejects.toThrow("OPERATION_DENIED");
    expect(invoke).not.toHaveBeenCalled();
    execute.mockImplementationOnce(async () => {
      lease.mockReturnValue(false);
      return { privateResult: 5 };
    });
    await expect(processStep(call, options)).rejects.toThrow("SESSION_CLOSED");
    expect(invoke.mock.calls.map(([op]) => op)).toEqual([
      "compute.step",
      "compute.authorize",
      "compute.cancel",
    ]);
  });
});
