// @vitest-environment node
// No browser or device clipboard. Pass an in-memory Blob to the simulated prompt.
import { afterEach, expect, it, vi } from "vitest";
import { type ClipboardReference, clipboard } from "../../../platform/sdk/src/clipboard";
import type { Program } from "../../../platform/sdk/src/program";
import { type Intent, clipboardBridge } from "./ClipboardBridge";
import { rpc } from "./connection";
vi.mock("./connection", () => ({ rpc: vi.fn() }));
afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});
it.each(["image", "file"] as const)(
  "requires explicit upload for a pasted %s and consumes its handle",
  async (format) => {
    vi.stubGlobal("ClipboardEvent", class {});
    const ctx = { dream: "test", digest: "x", version: "1.0.0", epoch: 1, hostSdkVersion: "0.5.1" };
    const program = {
      clipboard: [{ layer: "main", read: [format], write: [] }],
      resources: [{ id: "files", kind: "folder", location: "cloud", access: "owner" }],
    } as unknown as Program;
    const blob = new Blob(["synthetic paste"], {
      type: format === "image" ? "image/png" : "application/pdf",
    });
    const ask = vi.fn(async (i: Intent): Promise<true | Blob> => {
      expect(rpc).not.toHaveBeenCalled();
      if (i.kind === "read") return blob;
      expect(i.kind).toBe("upload");
      expect(i.folder).toBe("files");
      expect(i.content).toBe(blob);
      return true;
    });
    const operations: Record<string, unknown>[] = [];
    const data = {
      read: vi.fn(async ({ resource, operation }: Record<string, unknown>) => {
        expect(rpc).toHaveBeenCalledWith(
          "consentUpload",
          expect.objectContaining({
            dream: "test",
            folder: "files",
            bytes: blob.size,
            request: expect.any(String),
            checksum: expect.stringMatching(/^[0-9a-f]{64}$/),
          }),
          expect.any(AbortSignal),
        );
        expect(resource).toBe("files");
        operations.push(operation as Record<string, unknown>);
        return { id: "stored", received: [], committed: false };
      }),
    };
    const probe = vi.fn(async (_name: string, _input: Record<string, unknown>) => ({
      result: { allowed: true, clipboardBytes: 8388608, revision: "1" },
    }));
    const bridge = clipboardBridge(ctx, program, "main", ask, vi.fn(), () => true, data, probe);
    const ref = (await bridge.invoke(clipboard.read(format), true)) as ClipboardReference;
    const upload = clipboard.upload(format, ref.handle, "files");
    expect(data.read).not.toHaveBeenCalled();
    expect(rpc).not.toHaveBeenCalled();
    await expect(
      bridge.invoke(clipboard.upload(format, ref.handle, "other"), true),
    ).rejects.toThrow("UNDECLARED_OPERATION");
    expect(await bridge.invoke(upload, true)).toEqual({ id: "stored", format, bytes: blob.size });
    expect(operations.map((op) => op.command)).toEqual(["fileBegin", "filePart", "fileCommit"]);
    expect(operations[0]?.name).toBe(`clipboard-${format}`);
    expect(operations[1]?.data).toBe(btoa("synthetic paste"));
    expect(new Set(operations.map((op) => op.request)).size).toBe(1);
    expect(JSON.stringify(probe.mock.calls)).not.toContain(btoa("synthetic paste"));
    await expect(bridge.invoke(upload, true)).rejects.toThrow("CLIPBOARD_HANDLE_EXPIRED");
    expect(rpc).toHaveBeenCalledTimes(1);
    expect(ask).toHaveBeenCalledTimes(2);
    bridge.dispose();
  },
);
