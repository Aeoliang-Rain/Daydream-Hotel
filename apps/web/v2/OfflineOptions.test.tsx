// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { OfflineDownload } from "./Offline";
import { rpc } from "./connection";

vi.mock("./connection", () => ({ rpc: vi.fn() }));
afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});
it("explains native retention reselection without signing out, granting or opening", async () => {
  vi.mocked(rpc).mockResolvedValue({ reason: "CACHE_DISABLED", installed: false });
  const { unmount } = render(
    <OfflineDownload
      identity={{ dream: "manual" }}
      authorized
      busy={false}
      run={(fn) => {
        void fn();
      }}
    />,
  );
  await screen.findByText(/退出登录后重新登录/);
  expect(
    screen.getByText(/本次登录的本机权限确认.*账号保留方式.*记住账号.*保留本地数据.*保持登录/),
  ).toBeTruthy();
  expect(screen.getByText(/更改本机保留设置无需撤销已有的梦境授权/)).toBeTruthy();
  expect(
    screen.getByText(/如果尚未开启离线所需的保留选项，请先保存未提交的内容，退出登录后重新登录/),
  ).toBeTruthy();
  expect(screen.getByText(/仅在可信设备上/)).toBeTruthy();
  expect(screen.queryByText(/账号管理|在这台设备上|当前登录方式不支持离线下载/)).toBeNull();
  expect(screen.queryByRole("button")).toBeNull();
  unmount();
  expect(vi.mocked(rpc).mock.calls).toEqual([["offlineStatus", { dream: "manual" }]]);
});
