// @vitest-environment jsdom
// Exercise React's actual event path with synthetic events. All clipboard
// objects and transport functions are test doubles, never a device clipboard.
import { type ReactNode, act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { useClipboard } from "./ClipboardBridge";
vi.mock("./connection", () => ({ rpc: vi.fn() }));
vi.mock("@fluentui/react-components", () => {
  const Wrap = ({ children }: { children: ReactNode }) => <div>{children}</div>;
  return {
    Dialog: Wrap,
    DialogActions: Wrap,
    DialogBody: Wrap,
    DialogContent: Wrap,
    DialogSurface: Wrap,
    DialogTitle: Wrap,
    Button: "button",
    Textarea: "textarea",
  };
});
const container = document.createElement("div");
const clipboard = { read: vi.fn(), readText: vi.fn(), write: vi.fn(), writeText: vi.fn() };
let prompt: ReturnType<typeof useClipboard>;
let root: ReturnType<typeof createRoot>;
function TestPrompt() {
  prompt = useClipboard("合成事件测试");
  return prompt.dialog;
}
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("navigator", { clipboard });
  document.body.appendChild(container);
  root = createRoot(container);
  act(() => {
    root.render(<TestPrompt />);
  });
});
afterEach(() => {
  act(() => {
    prompt.cancel();
    root.unmount();
  });
  container.remove();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});
it("does not inspect data or finish the task for a synthetic paste", async () => {
  let result!: ReturnType<typeof prompt.ask>;
  act(() => {
    result = prompt.ask({ kind: "read", active: () => true, maximum: 500, format: "text" });
  });
  const field = container.querySelector("textarea");
  expect(field).toBeTruthy();
  const event = new Event("paste", { bubbles: true, cancelable: true });
  const getData = vi.fn(() => "untrusted");
  Object.defineProperty(event, "clipboardData", { value: { getData } });
  act(() => {
    field?.dispatchEvent(event);
  });
  expect(event.defaultPrevented).toBe(true);
  expect(getData).not.toHaveBeenCalled();
  expect(clipboard.read).not.toHaveBeenCalled();
  expect(clipboard.readText).not.toHaveBeenCalled();
  act(() => {
    prompt.cancel();
  });
  await expect(result).rejects.toThrow("CLIPBOARD_DECLINED");
});
it.each(["write", "upload"] as const)(
  "does not approve a %s from a synthetic confirmation click",
  async (kind) => {
    let result!: ReturnType<typeof prompt.ask>;
    const recheck = vi.fn(async () => {});
    act(() => {
      result = prompt.ask({
        kind,
        active: () => true,
        maximum: 500,
        format: kind === "write" ? "text" : "file",
        content: kind === "write" ? "example" : new Blob(["example"]),
        recheck,
      });
    });
    const confirm = container.querySelectorAll("button")[1];
    expect(confirm).toBeTruthy();
    act(() => {
      confirm?.click();
    });
    expect(recheck).not.toHaveBeenCalled();
    expect(clipboard.writeText).not.toHaveBeenCalled();
    expect(clipboard.write).not.toHaveBeenCalled();
    act(() => {
      prompt.cancel();
    });
    await expect(result).rejects.toThrow("CLIPBOARD_DECLINED");
  },
);
