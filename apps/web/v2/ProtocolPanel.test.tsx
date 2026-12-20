// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { ProtocolPanel } from "./ProtocolPanel";
import { rpc } from "./connection";
vi.mock("./connection", () => ({ rpc: vi.fn() }));
const service = vi.mocked(rpc);
const active = {
  current: 5,
  revision: 8,
  items: [
    { protocol: 4, status: "default", available: true, pin: null, rolling: true, enabled: true },
  ],
};
const preview = {
  protocol: 4,
  revision: 8,
  from: "default",
  to: "held",
  operation: "hold",
  confirmation: "proof",
  travelers: 1,
  versions: 1,
  items: [
    {
      dream: "a",
      title: "蓝鲸",
      digest: "a".repeat(64),
      current: true,
      version: "0.1.2",
      travelers: 1,
    },
  ],
};
const refresh = vi.fn(async () => {});
const fail = vi.fn();
afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});
async function setup() {
  service.mockResolvedValueOnce(active);
  render(
    <ProtocolPanel
      run={(task) => {
        void task().catch(fail);
      }}
      refresh={refresh}
    />,
  );
  fireEvent.click(screen.getByText("查看协议范围"));
  fireEvent.change(await screen.findByRole("combobox"), { target: { value: "4" } });
}
test("upgrade preview and dismiss do not change the hotel", async () => {
  await setup();
  service.mockResolvedValueOnce({ ...preview, operation: "rollover", to: "disabled" });
  fireEvent.click(screen.getByText("预览下一代升级影响"));
  expect(await screen.findByText(/蓝鲸/)).toBeTruthy();
  expect(screen.queryByText(/确认预览/)).toBeNull();
  fireEvent.click(screen.getByText("关闭"));
  expect(service.mock.calls.map((c) => c[0])).toEqual(["protocolPolicy", "previewProtocol"]);
});
test("an explicit review is required and a held adapter cannot be pinned", async () => {
  await setup();
  service
    .mockResolvedValueOnce(preview)
    .mockResolvedValueOnce({
      current: 5,
      revision: 9,
      items: [{ protocol: 4, status: "held", available: true, enabled: false, pin: null }],
    });
  fireEvent.click(screen.getByText("安全停用"));
  const confirm = await screen.findByText("确认安全停用");
  expect(service).toHaveBeenCalledTimes(2);
  fireEvent.click(confirm);
  await waitFor(() => expect(refresh).toHaveBeenCalledTimes(1));
  expect(service).toHaveBeenLastCalledWith("setProtocol", {
    protocol: 4,
    revision: 8,
    operation: "hold",
    confirmation: "proof",
    confirm: true,
  });
  expect(screen.queryByText("保留此代协议")).toBeNull();
  expect(screen.getByText("解除安全停用")).toBeTruthy();
});
test("a different cohort on page two invalidates the review", async () => {
  await setup();
  service
    .mockResolvedValueOnce({ ...preview, versions: 2 })
    .mockResolvedValueOnce({ ...preview, versions: 2, confirmation: "changed" });
  fireEvent.click(screen.getByText("安全停用"));
  fireEvent.click(await screen.findByText("查看更多版本"));
  await waitFor(() => expect(fail).toHaveBeenCalledWith(Error("PROTOCOL_REVIEW_STALE")));
  expect(screen.queryByText("确认安全停用")).toBeNull();
  expect(screen.getByText("查看协议范围")).toBeTruthy();
  expect(service.mock.calls.map((c) => c[0])).not.toContain("setProtocol");
});
