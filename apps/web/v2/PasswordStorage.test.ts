import { describe, expect, it, vi } from "vitest";
import type { Resource } from "../../../platform/sdk/src/program";
import { storageHost } from "../../../platform/sdk/src/storage-host";

const account = {
  instance: "11111111-1111-4111-8111-111111111111",
  id: "22222222-2222-4222-8222-222222222222",
};
const identity = {
  dream: "33333333-3333-4333-8333-333333333333",
  digest: "a".repeat(64),
  version: "0.1.0",
  epoch: 1,
  hostSdkVersion: "0.5.0",
};
const device = {
  instanceId: account.instance,
  userId: account.id,
  deviceId: "44444444-4444-4444-8444-444444444444",
};
const pwResource: Resource = {
  id: "secret-diary",
  kind: "database",
  label: "密码日记",
  location: "local",
  classification: "ordinary",
  access: "owner",
  encrypted: true,
  encryption: "server_password_wrapped",
};

describe("V44 storageHost password-wrapped formal SDK path", () => {
  it("routes server_password_wrapped through native isolated password prompt and aborts write on cancel", async () => {
    const ops: string[] = [];
    const sealedEnvelope = {
      format: "daydream.pwstorage/1",
      wrappedKey: { format: "daydream.pwdwrap/1", mCostKib: 65536, tCost: 3, pCost: 1 },
      nonceB64: "AAAAAAAAAAAAAAAA",
      ciphertextB64: "ZW5jcnlwdGVk",
    };
    let cancelNext = true;
    let savedOuter: unknown = null;

    const store = storageHost(account, identity, {
      check: () => {},
      current: async () => ({ device, generation: device.deviceId }),
      resized: async () => new Blob(),
      nativePasswordPrompt: true,
      operation: async <T>(op: string, _gen: string, args: unknown): Promise<T> => {
        ops.push(op);
        if (op === "passwordSealPayloadPrompt") {
          const a = args as Record<string, unknown>;
          expect(a.password).toBeUndefined();
          expect(a.passwordB64).toBeUndefined();
          expect(a.location).toBe("local");
          if (cancelNext) throw Error("PASSWORD_CANCELLED");
          return sealedEnvelope as T;
        }
        if (op === "storageSeal") {
          const a = args as { context: Record<string, unknown>; text: string };
          expect(a.text).not.toContain("v44-diary-plaintext");
          expect(JSON.parse(a.text).format).toBe("daydream.pwstorage/1");
          savedOuter = {
            body: { scope: a.context, author: device.deviceId },
            grants: [
              { recipient: device.deviceId, issuer: device.deviceId, admission: device.deviceId },
            ],
            sealedText: a.text,
          };
          return savedOuter as T;
        }
        if (op === "storageOpen") {
          return (savedOuter as { sealedText: string }).sealedText as T;
        }
        if (op === "passwordOpenPayloadPrompt") {
          const a = args as Record<string, unknown>;
          expect(a.password).toBeUndefined();
          expect((a.sealed as { format: string }).format).toBe("daydream.pwstorage/1");
          return { text: JSON.stringify({ title: "Day 1", note: "v44-diary-plaintext" }) } as T;
        }
        throw Error(`unexpected op ${op}`);
      },
    });

    // 1. Cancel during create aborts BEFORE storageSeal (zero write!).
    await expect(
      store.seal(pwResource, "entry-1", { title: "Day 1", note: "v44-diary-plaintext" }),
    ).rejects.toThrow("PASSWORD_CANCELLED");
    expect(savedOuter).toBeNull();
    expect(ops).toEqual(["passwordSealPayloadPrompt"]);

    // 2. Confirmed create wraps payload with passwordSealPayloadPrompt then seals via storageSeal.
    cancelNext = false;
    const packet = await store.seal(pwResource, "entry-1", {
      title: "Day 1",
      note: "v44-diary-plaintext",
    });
    expect(packet).toBeTruthy();
    expect(ops).toEqual(["passwordSealPayloadPrompt", "passwordSealPayloadPrompt", "storageSeal"]);

    // 3. Read after restart invokes storageOpen then passwordOpenPayloadPrompt.
    const opened = await store.open(pwResource, "entry-1", packet);
    expect(opened).toEqual({ title: "Day 1", note: "v44-diary-plaintext" });
    expect(ops.slice(-2)).toEqual(["storageOpen", "passwordOpenPayloadPrompt"]);
  });

  it("prompts trusted Web modal on standalone Web and zeroes password buffer after use", async () => {
    const pwBytes = new TextEncoder().encode("web-pass-44");
    const promptFn = vi.fn(async () => pwBytes);
    const ops: string[] = [];
    let outerText = "";

    const store = storageHost(account, identity, {
      check: () => {},
      current: async () => ({ device, generation: device.deviceId }),
      resized: async () => new Blob(),
      nativePasswordPrompt: false,
      passwordPrompt: promptFn,
      operation: async <T>(op: string, _gen: string, args: unknown): Promise<T> => {
        ops.push(op);
        if (op === "passwordSealPayload") {
          return {
            format: "daydream.pwstorage/1",
            wrappedKey: { format: "daydream.pwdwrap/1" },
            nonceB64: "AAAAAAAAAAAAAAAA",
            ciphertextB64: "ZW5jcnlwdGVk",
          } as T;
        }
        if (op === "storageSeal") {
          const a = args as { context: Record<string, unknown>; text: string };
          outerText = a.text;
          return {
            body: { scope: a.context, author: device.deviceId },
            grants: [
              { recipient: device.deviceId, issuer: device.deviceId, admission: device.deviceId },
            ],
          } as T;
        }
        if (op === "storageOpen") return outerText as T;
        if (op === "passwordOpenPayload") {
          return new TextEncoder().encode(JSON.stringify({ ok: true })) as T;
        }
        throw Error(`unexpected op ${op}`);
      },
    });

    const packet = await store.seal(pwResource, "entry-w", { ok: true });
    expect(promptFn).toHaveBeenCalledWith("create", pwResource);
    // Secret buffer must be zeroed immediately after seal!
    expect(Array.from(pwBytes).every((b) => b === 0)).toBe(true);
    expect(ops).toEqual(["passwordSealPayload", "storageSeal"]);

    // Subsequent open prompts unlock
    promptFn.mockResolvedValueOnce(new TextEncoder().encode("web-pass-44"));
    const value = await store.open(pwResource, "entry-w", packet);
    expect(value).toEqual({ ok: true });
    expect(ops.slice(-2)).toEqual(["storageOpen", "passwordOpenPayload"]);
  });
});
