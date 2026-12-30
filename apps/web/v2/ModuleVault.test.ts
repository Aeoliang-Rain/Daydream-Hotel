import { describe, expect, it, vi } from "vitest";
import type { Invocation, Program } from "../../../platform/sdk/src/program";
import { moduleAccess } from "./ModuleAccess";
import { resourceAccess } from "./PrivacyPanel";
import { processStep } from "./ServiceBridge";
const host = vi.hoisted(() => ({ native: true, rpc: vi.fn() }));
vi.mock("./connection", () => host);

function fixture(
  authorization: { ticket: string; dreamCall?: string } = {
    ticket: "fresh",
    dreamCall: "approved-call",
  },
) {
  const object = "22222222-2222-4222-8222-222222222222";
  const declaration = {
    action: "journal.read",
    scope: "vault",
    source: "main",
    operation: "records.request",
    purpose: "读取一条个人日记",
  };
  const challenge = {
    id: "a",
    module: "recorder",
    digest: "layer",
    ticket: "one",
    declaration,
    call: {
      name: "records.request",
      version: 1,
      input: { resource: "vault", userActivation: true, operation: { kind: "get", object } },
    },
  };
  const program = {
    requirements: {},
    layers: {
      main: { role: "frontend" },
      recorder: { role: "local", sha256: "layer", services: [declaration] },
      other: { role: "local" },
    },
    actions: [{ name: "journal.read", version: 1, layer: "recorder" }],
    resources: [
      {
        id: "vault",
        kind: "database",
        location: "local",
        access: "owner",
        encrypted: true,
        verification: { mode: "timed" },
      },
    ],
  } as unknown as Program;
  const storage = { open: vi.fn(async () => 42) };
  const local = vi.fn(async () => ({ value: { cipher: "packet" }, revision: object }));
  const data = resourceAccess(
    {} as Parameters<typeof resourceAccess>[0],
    program,
    "main",
    storage as unknown as Parameters<typeof resourceAccess>[3],
    local,
    vi.fn(),
  );
  const invoke = vi.fn(async (op: string, _d: Record<string, unknown>) => {
    if (op === "compute.step") return { access: challenge };
    if (op === "compute.authorize") return authorization;
    if (op === "compute.reply") return { result: { value: "done" } };
  });
  const ask = vi.fn(async () => true);
  const execute = vi.fn((call: Invocation, id: string) => {
    expect(id).toBe("recorder");
    return data.read(call.input, true);
  });
  const valid = vi.fn(() => true);
  const options = {
    program,
    source: "main",
    installed: true,
    gesture: true,
    invoke,
    ask,
    execute,
    valid,
  };
  const call = {
    name: "compute.step",
    version: 1,
    input: { name: "journal.read", version: 1, step: 0, id: "a" },
  };
  const run = () => processStep(call, options);
  return { local, challenge, storage, run, ask, valid, invoke, execute, options, data, program };
}
describe("protected records behind a module approval", () => {
  it("separates access discovery from unlock, even when local storage is available", async () => {
    const { local, storage, program, ask } = fixture();
    const policy = vi.fn(async () => ({
      available: ["open", "localCompute", "localState"],
      denied: {},
    }));
    const query = (module = "recorder") =>
      moduleAccess(
        program,
        "main",
        { module, scope: "vault", action: "journal.read", operation: "records.request" },
        { installed: true, policy, location: () => false, capture: () => false },
      );
    expect(await query("other")).toEqual({ state: "UNDECLARED" });
    expect(await query()).toEqual({ state: "CONSENT_REQUIRED" });
    policy.mockResolvedValueOnce({
      available: ["open", "localCompute"],
      denied: { localState: "POLICY_DENIED" },
    });
    expect(await query()).toMatchObject({ state: "POLICY_DISABLED", capability: "localState" });
    expect(local).not.toHaveBeenCalled();
    expect(storage.open).not.toHaveBeenCalled();
    expect(ask).not.toHaveBeenCalled();
  });
  it("requires a fresh foreground approval on every step, independent of guest fields", async () => {
    const { local, storage, challenge, data, run, ask, options, invoke, execute, valid } =
      fixture();
    await expect(data.read(challenge.call.input)).rejects.toThrow("VAULT_LOCKED");
    options.gesture = false;
    await expect(run()).rejects.toThrow("FOREGROUND_REQUIRED");
    expect(ask).not.toHaveBeenCalled();
    options.gesture = true;
    ask.mockResolvedValueOnce(false);
    await expect(run()).rejects.toThrow("ACCESS_DECLINED");
    valid.mockReturnValueOnce(true).mockReturnValueOnce(false);
    await expect(run()).rejects.toThrow("SESSION_CLOSED");
    expect(local).not.toHaveBeenCalled();
    expect(storage.open).not.toHaveBeenCalled();
    expect(await run()).toEqual({ result: { value: "done" } });
    expect(execute).toHaveBeenCalledTimes(1);
    expect(execute).toHaveBeenCalledWith(challenge.call, "recorder", "approved-call");
    expect(local).toHaveBeenCalledWith("vault", challenge.call.input.operation, true);
    expect(local).toHaveBeenCalledTimes(1);
    expect(storage.open).toHaveBeenCalledTimes(1);
    expect(invoke).toHaveBeenLastCalledWith(
      "compute.reply",
      expect.objectContaining({
        ticket: "fresh",
        response: expect.objectContaining({ value: 42 }),
      }),
    );
    options.gesture = false;
    await expect(run()).rejects.toThrow("FOREGROUND_REQUIRED");
    expect(local).toHaveBeenCalledTimes(1);
    expect(storage.open).toHaveBeenCalledTimes(1);
  });
  it.each([{ ticket: "fresh" }, { ticket: "one", dreamCall: "approved-call" }])(
    "cancels incomplete or stale authorization %j before vault access",
    async (approval) => {
      const { run, invoke, execute, local, storage } = fixture(approval);
      await expect(run()).rejects.toThrow("SESSION_CLOSED");
      expect(invoke.mock.calls.map(([op]) => op)).toEqual([
        "compute.step",
        "compute.authorize",
        "compute.cancel",
      ]);
      expect(execute).not.toHaveBeenCalled();
      expect(local).not.toHaveBeenCalled();
      expect(storage.open).not.toHaveBeenCalled();
    },
  );
  it("drops a read on revocation during decryption", async () => {
    const { data, storage, run, invoke } = fixture();
    storage.open.mockImplementationOnce(async () => {
      data.close();
      return 42;
    });
    await expect(run()).rejects.toThrow("SESSION_CLOSED");
    expect(storage.open).toHaveBeenCalledTimes(1);
    expect(invoke.mock.calls.at(-1)).toEqual(["compute.cancel", { id: "a" }]);
    expect(invoke.mock.calls.some(([op]) => op === "compute.reply")).toBe(false);
  });
  it("does not treat a module consent as a replacement for OS verification", async () => {
    const { local, storage, run, invoke } = fixture();
    local.mockRejectedValueOnce(new Error("VAULT_LOCKED"));
    await expect(run()).rejects.toThrow("VAULT_LOCKED");
    expect(local).toHaveBeenCalledTimes(1);
    expect(storage.open).not.toHaveBeenCalled();
    expect(invoke.mock.calls.at(-1)).toEqual(["compute.cancel", { id: "a" }]);
  });
});
