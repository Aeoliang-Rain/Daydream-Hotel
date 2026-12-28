// @vitest-environment jsdom
import { File as MemoryFile } from "node:buffer";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ListingPanel, Reports } from "./ListingPanel";
import { scaledListingImage } from "./ListingPanelImage";
import { rpc } from "./connection";

vi.mock("./connection", () => ({ rpc: vi.fn() }));
afterEach(() => {
  cleanup();
  vi.resetAllMocks();
  vi.unstubAllGlobals();
});
const run = (fn: () => Promise<unknown>) => {
  void fn();
};
const button = (name: string) => screen.getByRole("button", { name });

// Header fixtures for the guard. These tests stub the browser's actual decoder.
function png(width: number, height: number, type = "image/png") {
  const data = new Uint8Array(33);
  data.set([137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82]);
  const view = new DataView(data.buffer);
  view.setUint32(16, width);
  view.setUint32(20, height);
  return new MemoryFile([data], "sample.png", { type }) as unknown as File;
}

it("checks byte, type, side and total pixel limits before decoding", async () => {
  const bitmap = vi.fn();
  vi.stubGlobal("createImageBitmap", bitmap);
  const signal = new AbortController().signal;
  const large = new MemoryFile([new Uint8Array(6 * 1024 * 1024 + 1)], "sample.png", {
    type: "image/png",
  }) as unknown as File;
  for (const file of [
    large,
    png(20, 20, "image/jpeg"),
    png(20, 20, "image/webp"),
    png(8193, 10),
    png(4096, 4097),
  ]) {
    await expect(scaledListingImage(file, false, signal)).rejects.toThrow("INVALID_LISTING");
  }
  expect(bitmap).not.toHaveBeenCalled();
});

it("checks the decoded size and always releases a rejected bitmap", async () => {
  const close = vi.fn();
  vi.stubGlobal(
    "createImageBitmap",
    vi.fn().mockResolvedValue({ width: 4000, height: 5000, close }),
  );
  await expect(
    scaledListingImage(png(4096, 4096), true, new AbortController().signal),
  ).rejects.toThrow("INVALID_LISTING");
  expect(close).toHaveBeenCalledOnce();
});

it("cancels one shared icon/screenshot job and releases its late bitmap without changing drafts", async () => {
  vi.mocked(rpc).mockResolvedValueOnce({ title: "手册" });
  const close = vi.fn();
  let resolve!: () => void;
  const decode = vi.fn(
    () =>
      new Promise((finish) => {
        resolve = () => finish({ width: 200, height: 100, close });
      }),
  );
  vi.stubGlobal("createImageBitmap", decode);
  render(<ListingPanel dream="manual" run={run} refresh={async () => {}} />);
  fireEvent.click(button("维护大厅详情"));
  const picker = await screen.findByLabelText("添加截图");
  fireEvent.change(picker, { target: { files: [png(200, 100)] } });
  await waitFor(() => expect(decode).toHaveBeenCalledOnce());
  expect(screen.getByLabelText("梦境图标").hasAttribute("disabled")).toBe(true);
  fireEvent.change(screen.getByDisplayValue("手册"), { target: { value: "本地草稿" } });
  fireEvent.click(button("取消图片处理"));
  await act(async () => {
    resolve();
  });
  expect(close).toHaveBeenCalledOnce();
  expect(screen.queryByAltText("待填写说明")).toBeNull();
  expect(screen.getByDisplayValue("本地草稿")).toBeTruthy();
  expect(picker.hasAttribute("disabled")).toBe(false);
});
const feedback = {
  id: "a",
  kind: "appeal",
  review: "mine",
  title: "手册",
  hidden: false,
  canAct: true,
  created: "2026-09-01",
};
it("limits restore to actionable hidden reviews and drops a closed row before refreshing", async () => {
  const api = vi.mocked(rpc);
  const queue = [
    feedback,
    { ...feedback, id: "b", hidden: true },
    { ...feedback, id: "c", canAct: false, hidden: null },
  ];
  let release!: () => void;
  api
    .mockResolvedValueOnce(queue)
    .mockResolvedValueOnce({})
    .mockReturnValueOnce(
      new Promise((done) => {
        release = () => done(queue.slice(1));
      }),
    );
  render(<Reports admin run={run} />);
  fireEvent.click(button("大厅举报与申诉"));
  const rows = await screen.findAllByRole("article");
  const current = within(rows[0]!);
  expect(current.getByText(/评价反馈/)).toBeTruthy();
  expect(current.queryByText("恢复展示")).toBeNull();
  expect(within(rows[1]!).getByText("恢复展示")).toBeTruthy();
  expect(within(rows[2]!).queryByText("恢复展示")).toBeNull();
  fireEvent.change(current.getByRole("textbox"), { target: { value: " 已记录 " } });
  fireEvent.click(current.getByText("维持现状并结案"));
  await screen.findByText(/已结案，处理说明已记录/);
  expect(screen.queryByText(/评价反馈/)).toBeNull();
  expect(api).toHaveBeenCalledWith("moderateListing", {
    id: "a",
    decision: "dismiss",
    resolution: "已记录",
  });
  await act(async () => {
    release();
  });
});
it("refreshes sender history on return and ignores a late pending response", async () => {
  let finish!: () => void;
  vi.mocked(rpc)
    .mockReturnValueOnce(
      new Promise((resolve) => {
        finish = () => resolve([feedback]);
      }),
    )
    .mockResolvedValueOnce([
      {
        id: "a",
        title: "手册",
        kind: "appeal",
        created: "2026-09-01",
        decision: "dismiss",
        resolution: "已记录",
      },
    ]);
  render(<Reports run={run} />);
  fireEvent.focus(window);
  await screen.findByText("已记录");
  await act(async () => {
    finish();
  });
  expect(screen.getByText(/反馈或申诉/)).toBeTruthy();
  expect(screen.getByText("已结案")).toBeTruthy();
  expect(screen.queryByText("待处理")).toBeNull();
});
