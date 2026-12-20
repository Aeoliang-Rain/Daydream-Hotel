import { describe, expect, it, vi } from "vitest";
import type { Program } from "../../../platform/sdk/src/program";
import { resourceAccess } from "./PrivacyPanel";
const env = vi.hoisted(() => ({ native: true, rpc: vi.fn() }));
vi.mock("./connection", () => env);
const object = "22222222-2222-4222-8222-222222222222";
const request = { resource: "journal", operation: { object, kind: "get" }, userActivation: true };
function setup() {
  const store = { open: vi.fn(async () => 42), seal: vi.fn(async () => ({ packet: 1 })) };
  const local = vi.fn(async () => ({ revision: object, value: { packet: 1 } }));
  const app = {
    requirements: {},
    layers: { main: { role: "frontend" } },
    resources: [
      {
        id: "journal",
        location: "local",
        kind: "database",
        access: "owner",
        encrypted: true,
        verification: { mode: "timed" },
      },
    ],
  } as unknown as Program;
  const api = resourceAccess(
    {} as Parameters<typeof resourceAccess>[0],
    app,
    "main",
    store as unknown as Parameters<typeof resourceAccess>[3],
    local,
    vi.fn(),
  );
  return { api, store, local };
}
describe("verified local resources", () => {
  it("never accepts userActivation from the dream or an automatic request", async () => {
    const { api, local, store } = setup();
    await expect(api.read(request)).rejects.toThrow("VAULT_LOCKED");
    expect(local).not.toHaveBeenCalled();
    expect(store.open).not.toHaveBeenCalled();
    await expect(api.read(request, true)).resolves.toEqual({ revision: object, value: 42 });
    expect(local).toHaveBeenCalledWith(
      "journal",
      expect.objectContaining({ kind: "get", object }),
      true,
    );
    await expect(
      api.read({ ...request, operation: { kind: "put", object, value: 42 } }, true),
    ).resolves.toHaveProperty("revision");
    expect(local).toHaveBeenLastCalledWith(
      "journal",
      expect.objectContaining({ value: { packet: 1 } }),
      true,
    );
    expect(env.rpc).not.toHaveBeenCalled();
  });
  it("does not fall back to browser storage or cloud", async () => {
    const { api, local, store } = setup();
    env.native = false;
    try {
      await expect(api.read(request, true)).rejects.toThrow("VAULT_UNAVAILABLE");
      expect(local).not.toHaveBeenCalled();
      expect(store.open).not.toHaveBeenCalled();
      expect(env.rpc).not.toHaveBeenCalled();
    } finally {
      env.native = true;
    }
  });
  it("discards results on close during decryption and never writes after closure", async () => {
    const a = setup();
    a.store.open.mockImplementationOnce(async () => {
      a.api.close();
      return 42;
    });
    await expect(a.api.read(request, true)).rejects.toThrow("SESSION_CLOSED");
    const b = setup();
    b.store.seal.mockImplementationOnce(async () => {
      b.api.close();
      return { packet: 1 };
    });
    await expect(
      b.api.read({ ...request, operation: { kind: "put", value: 42, object } }, true),
    ).rejects.toThrow("SESSION_CLOSED");
    expect(b.local).not.toHaveBeenCalled();
  });
});
