import { describe, expect, it, vi } from "vitest";
import { compute } from "../../../platform/sdk/src/compute";
import type { Program } from "../../../platform/sdk/src/program";
import { moduleAccess } from "./ModuleAccess";

function setup() {
  const rule = {
    action: "load",
    operation: "net.request",
    scope: "sky",
    source: "main",
    purpose: "查询天气情况",
  };
  const program = {
    layers: { compass: { role: "local", services: [rule] }, spare: { role: "local" } },
    capture: [
      { layer: "main", device: "camera", processor: { action: "inspect", layer: "compass" } },
    ],
    connections: [{ id: "sky", protocol: "request" }],
  } as unknown as Program;
  const info = {
    available: ["open", "localCompute"],
    denied: { netRequest: "NETWORK_TARGET_CONSENT_REQUIRED" } as Record<string, string>,
  };
  const host = {
    installed: true,
    location: vi.fn(() => false),
    capture: vi.fn(() => false),
    policy: vi.fn(async () => info),
  };
  const query = compute.access("compass", "load", "net.request", "sky");
  const run = (overrides = {}, source = "main") =>
    moduleAccess(program, source, { ...query.input, ...overrides }, host);
  return { host, info, run, query };
}
describe("compute.access", () => {
  it("binds declaration to module, source, action and exact scope", async () => {
    const { host, run, query } = setup();
    expect(query.name).toBe("compute.access");
    for (const field of ["module", "action", "operation", "scope"])
      expect(await run({ [field]: "spare" })).toEqual({ state: "UNDECLARED" });
    expect(await run({}, "spare")).toEqual({ state: "UNDECLARED" });
    await expect(run({ approved: true })).rejects.toThrow("INVALID_INPUT");
    expect(host.policy).not.toHaveBeenCalled();
  });
  it("does not infer grants from an enabled parent and checks fresh policy on every call", async () => {
    const { run, info, host } = setup();
    expect(await run()).toEqual({ state: "CONSENT_REQUIRED", capability: "netRequest" });
    info.denied.netRequest = "CAPABILITY_DISABLED";
    expect(await run()).toEqual({
      state: "POLICY_DISABLED",
      reason: "CAPABILITY_DISABLED",
      capability: "netRequest",
    });
    info.available.push("netRequest");
    info.denied = {};
    expect(await run()).toEqual({ state: "CONSENT_REQUIRED" });
    info.denied.localCompute = "POLICY_DENIED";
    expect(await run()).toMatchObject({ state: "POLICY_DISABLED", capability: "localCompute" });
    host.policy.mockRejectedValueOnce(Error("ACCOUNT_CHANGED"));
    await expect(run()).rejects.toThrow("ACCOUNT_CHANGED");
    expect(host.policy).toHaveBeenCalledTimes(5);
  });
  it("uses the actual driver even in a simulated layout, and never requests a camera", async () => {
    const { run, host, info } = setup();
    const camera = { action: "inspect", operation: "capture.process", scope: "camera" };
    expect(await run(camera)).toEqual({ state: "UNSUPPORTED_HOST" });
    host.capture.mockReturnValue(true);
    info.denied.captureCamera = "APPROVAL_REQUIRED";
    expect(await run(camera)).toMatchObject({
      state: "POLICY_DISABLED",
      capability: "captureCamera",
    });
    host.installed = false;
    expect(await run()).toEqual({ state: "UNSUPPORTED_HOST" });
    expect(host.policy).toHaveBeenCalledTimes(1);
  });
  it("does not fabricate support when the response is missing a capability", async () => {
    const { run, info } = setup();
    info.denied = {};
    expect(await run()).toEqual({ state: "UNKNOWN" });
  });
});
