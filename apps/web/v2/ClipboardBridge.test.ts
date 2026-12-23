// Entirely synthetic clipboard and transport. No system clipboard APIs.
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { type ClipboardReference, clipboard } from "../../../platform/sdk/src/clipboard";
import type { Program } from "../../../platform/sdk/src/program";
import { type Intent, clipboardBridge } from "./ClipboardBridge";
import { References, checked, lifetime, pasted, textPart } from "./ClipboardData";
import { rpc } from "./connection";
vi.mock("./connection", () => ({ rpc: vi.fn() }));
const ctx = { dream: "test", digest: "x", version: "1.0.0", epoch: 1, hostSdkVersion: "0.5.1" };
const program = {
  clipboard: [
    {
      layer: "main",
      read: ["text", "rich", "image", "file"],
      write: ["text", "rich", "image", "file"],
    },
  ],
  resources: [{ id: "album", kind: "folder", location: "cloud", access: "owner" }],
} as unknown as Program;
beforeEach(() => {
  vi.stubGlobal("ClipboardEvent", class {});
  vi.stubGlobal("ClipboardItem", {
    supports: (type: string) => type !== "application/octet-stream",
  });
  vi.stubGlobal("navigator", { clipboard: { writeText: vi.fn(), write: vi.fn() } });
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});
function exercise() {
  const flags = { revision: "1", visible: true, max: 2000, allowed: true };
  const ask = vi.fn(async (i: Intent): Promise<string | Blob | true> => {
    if (i.kind === "read") return "temporary";
    await i.recheck?.();
    return true;
  });
  const check = vi.fn(async (_command: string, _input: unknown) => ({
    result: { revision: flags.revision, allowed: flags.allowed, clipboardBytes: flags.max },
  }));
  const folder = { read: vi.fn() };
  const bridge = clipboardBridge(
    ctx,
    program,
    "main",
    ask,
    vi.fn(),
    () => flags.visible,
    folder,
    check,
  );
  return { flags, ask, check, bridge, folder };
}
it("reads exactly one allowed representation and drops executable rich content", () => {
  const getData = vi.fn((type: string) =>
    type === "text/plain"
      ? "hello"
      : '<p onclick="fail()"><b>safe</b><img src="file:///x"><script>hidden()</script><a href="javascript:alert(1)">link</a></p>',
  );
  const target = { getData } as unknown as DataTransfer;
  expect(pasted(target, "text", 128)).toBe("hello");
  expect(getData.mock.calls).toEqual([["text/plain"]]);
  expect(pasted(target, "rich", 1024)).toBe("<p><b>safe</b>link</p>");
  expect(() => textPart("旅者", "text", 5)).toThrow("CLIPBOARD_LIMIT");
  expect(checked("旅者", 6)).toBe(6);
});
it.each(["image", "file"] as const)(
  "binds an expiring %s handle to one run, never a filesystem path",
  (format) => {
    vi.useFakeTimers();
    const type = format === "image" ? "image/png" : "application/pdf";
    const data = {
      items: [
        { kind: "file", type, getAsFile: () => new File(["dummy"], "not-visible.pdf", { type }) },
      ],
    } as unknown as DataTransfer;
    const file = pasted(data, format, 64) as Blob;
    expect("name" in file).toBe(false);
    const held = new References();
    const ref = held.hold(file, format);
    expect(Object.keys(ref).sort()).toEqual(["bytes", "expires", "format", "handle"]);
    expect(() => new References().require(ref.handle, format)).toThrow("CLIPBOARD_HANDLE_EXPIRED");
    expect(() => held.require(ref.handle, format === "image" ? "file" : "image")).toThrow();
    vi.advanceTimersByTime(lifetime);
    expect(() => held.require(ref.handle, format)).toThrow();
  },
);
it("does not request clipboard data from an inactive or automated interaction", async () => {
  const { bridge, flags, ask, check } = exercise();
  await expect(bridge.invoke(clipboard.read("text"), false)).rejects.toThrow("FOREGROUND_REQUIRED");
  flags.visible = false;
  await expect(bridge.invoke(clipboard.read("text"), true)).rejects.toThrow("FOREGROUND_REQUIRED");
  expect(check).not.toHaveBeenCalled();
  expect(ask).not.toHaveBeenCalled();
});
it("asks for each paste independently and sends only policy metadata", async () => {
  const { bridge, ask, check } = exercise();
  expect(await bridge.invoke(clipboard.read("text"), true)).toMatchObject({ text: "temporary" });
  ask.mockRejectedValueOnce(Error("CLIPBOARD_DECLINED"));
  await expect(bridge.invoke(clipboard.read("text"), true)).rejects.toThrow("CLIPBOARD_DECLINED");
  expect(ask).toHaveBeenCalledTimes(2);
  expect(JSON.stringify(check.mock.calls)).not.toContain("temporary");
  expect(rpc).not.toHaveBeenCalled();
});
it("copy-only does not authorize reading and unsupported file writes fail", async () => {
  const { bridge, ask, flags } = exercise();
  await bridge.invoke(clipboard.write("text", "示例"), true);
  expect(ask).toHaveBeenCalledTimes(1);
  flags.allowed = false;
  await expect(bridge.invoke(clipboard.read("text"), true)).rejects.toThrow("CLIPBOARD_DENIED");
  flags.allowed = true;
  await expect(bridge.invoke(clipboard.copy("file", "missing"), true)).rejects.toThrow(
    "DEVICE_UNSUPPORTED",
  );
  expect(ask).toHaveBeenCalledTimes(1);
});
it("rechecks scope after a paste or before writing when a quota shrinks", async () => {
  const { bridge, ask, flags } = exercise();
  ask.mockImplementationOnce(async () => {
    flags.max = 2;
    return "hello";
  });
  await expect(bridge.invoke(clipboard.read("text"), true)).rejects.toThrow("CLIPBOARD_LIMIT");
  flags.max = 99;
  ask.mockImplementationOnce(async (i) => {
    flags.max = 1;
    await i.recheck?.();
    return true;
  });
  await expect(bridge.invoke(clipboard.write("text", "hello"), true)).rejects.toThrow(
    "CLIPBOARD_LIMIT",
  );
});
it("a file paste cannot upload without a second authorization", async () => {
  const { bridge, ask, folder } = exercise();
  ask.mockResolvedValueOnce(new Blob(["never sent"]));
  const ref = (await bridge.invoke(clipboard.read("file"), true)) as ClipboardReference;
  expect(rpc).not.toHaveBeenCalled();
  ask.mockRejectedValueOnce(Error("CLIPBOARD_DECLINED"));
  await expect(bridge.invoke(clipboard.upload("file", ref.handle, "album"), true)).rejects.toThrow(
    "CLIPBOARD_DECLINED",
  );
  expect(rpc).not.toHaveBeenCalled();
  expect(folder.read).not.toHaveBeenCalled();
  bridge.dispose();
  await expect(bridge.invoke(clipboard.read("file"), true)).rejects.toThrow("FOREGROUND_REQUIRED");
});

it.each(["text", "rich", "image", "file"] as const)(
  "requires foreground approval and reports unavailable %s paste",
  async (format) => {
    const { bridge, ask } = exercise();
    ask.mockRejectedValueOnce(Error("CLIPBOARD_DECLINED"));
    await expect(bridge.invoke(clipboard.read(format), true)).rejects.toThrow("CLIPBOARD_DECLINED");
    vi.stubGlobal("ClipboardEvent", undefined);
    expect(await bridge.invoke(clipboard.status("read", format), true)).toMatchObject({
      available: false,
    });
    await expect(bridge.invoke(clipboard.read(format), true)).rejects.toThrow("DEVICE_UNSUPPORTED");
    expect(ask).toHaveBeenCalledTimes(1);
  },
);
it("honors a zero ceiling without opening a prompt", async () => {
  const { bridge, flags, ask } = exercise();
  flags.max = 0;
  expect(await bridge.invoke(clipboard.status("read", "text"), true)).toMatchObject({
    maximum: 0,
    available: false,
  });
  await expect(bridge.invoke(clipboard.read("text"), true)).rejects.toThrow("CLIPBOARD_LIMIT");
  expect(ask).not.toHaveBeenCalled();
});
it("invalidates stale handles and pending decisions across policy changes", async () => {
  const { bridge, flags, ask } = exercise();
  ask.mockResolvedValueOnce(new Blob(["never sent"]));
  const ref = (await bridge.invoke(clipboard.read("file"), true)) as ClipboardReference;
  flags.revision = "3";
  await expect(bridge.invoke(clipboard.upload("file", ref.handle, "album"), true)).rejects.toThrow(
    "CLIPBOARD_HANDLE_EXPIRED",
  );
  expect(ask).toHaveBeenCalledTimes(1);
  ask.mockImplementationOnce(async () => {
    flags.revision = "4";
    return "new policy";
  });
  await expect(bridge.invoke(clipboard.read("text"), true)).rejects.toThrow(
    "CLIPBOARD_POLICY_CHANGED",
  );
  expect(rpc).not.toHaveBeenCalled();
});
