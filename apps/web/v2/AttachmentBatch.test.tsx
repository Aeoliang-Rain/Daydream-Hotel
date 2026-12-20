// @vitest-environment jsdom
import { File as MemoryFile } from "node:buffer";
import { webcrypto } from "node:crypto";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { attachments } from "../../../platform/sdk/src/files";
import { Attachments } from "./Attachments";
import { rpc } from "./connection";
vi.mock("./connection", () => ({ rpc: vi.fn() }));
vi.mock("./StoragePanel", () => ({ bytes: (count: number) => String(count) }));
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});
function setup() {
  vi.stubGlobal("crypto", webcrypto);
  const permits: Record<string, unknown>[] = [];
  vi.mocked(rpc).mockImplementation(async (command: string, data?: unknown) => {
    if (command === "permissions") return [];
    if (command === "consentUpload") permits.push(data as Record<string, unknown>);
    return {};
  });
  const starts: Record<string, unknown>[] = [];
  const bridge = {
    request: async <T,>(cmd: string, input: unknown): Promise<T> => {
      if (cmd === "fileList") return [] as T;
      if (cmd === "fileBegin") {
        starts.push(input as Record<string, unknown>);
        return { id: "stored", received: [], committed: false } as T;
      }
      return {} as T;
    },
  };
  const files = attachments(bridge);
  const renderApp = (dreamId: string) => <Attachments dreamId={dreamId} files={files} />;
  const app = render(renderApp("first"));
  const pick = (...files: MemoryFile[]) =>
    fireEvent.change(screen.getByLabelText("选择本地文件"), { target: { files } });
  const send = () => fireEvent.click(screen.getByRole("button", { name: "同意并上传" }));
  return { app, renderApp, pick, send, starts, permits };
}
it("one choice covers exactly the listed files, even with duplicate names", async () => {
  const { pick, send, starts, permits } = setup();
  const a = new MemoryFile(["a"], "data.bin");
  const b = new MemoryFile(["b"], "data.bin");
  pick(a, b);
  expect(screen.getAllByText("data.bin")).toHaveLength(2);
  expect(permits).toHaveLength(0);
  send();
  await waitFor(() => expect(starts).toHaveLength(2));
  expect(permits).toEqual(starts.map((file) => ({ ...file, dream: "first" })));
  expect(permits[0]?.request).not.toEqual(permits[1]?.request);
  expect(permits[0]?.checksum).not.toEqual(permits[1]?.checksum);
  pick(a);
  expect(permits).toHaveLength(2);
  send();
  await waitFor(() => expect(starts).toHaveLength(3));
  expect(new Set(permits.map((x) => x.request)).size).toBe(3);
  expect(vi.mocked(rpc).mock.calls.some(([cmd]) => cmd === "grant")).toBe(false);
});
it("clears cancelled and pending selections on dream changes", () => {
  const { app, renderApp, pick, permits } = setup();
  const file = new MemoryFile(["local"], "story.txt");
  pick(file);
  fireEvent.click(screen.getByRole("button", { name: "取消" }));
  expect(screen.queryByText("story.txt")).toBeNull();
  pick(file);
  app.rerender(renderApp("second"));
  expect(screen.queryByText("story.txt")).toBeNull();
  expect(permits).toHaveLength(0);
});
