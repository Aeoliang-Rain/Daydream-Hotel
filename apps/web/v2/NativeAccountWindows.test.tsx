// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { NativeAccounts, normal } from "./NativeAccounts";
import { post } from "./connection";

vi.mock("./connection", () => ({ post: vi.fn(), windowsClient: true }));
afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});

function profiles(desktop: boolean, discovered = true) {
  const state = {
    desktop,
    exit: "ask",
    windows: desktop ? { first: "open", second: "background" } : {},
    current: "first",
    issues: [{ service: "business", reason: "CONNECTION_REVIEW_REQUIRED" }],
    profiles: ["first", "second"].map((id, i) => ({
      id,
      user: id,
      entry: "hotel.example",
      instance: "fixture",
      name: i ? "第二位" : "第一位",
      default: !i,
      policy: normal,
      saved: true,
    })),
  };
  vi.mocked(post).mockImplementation(async (_, params) => {
    const { action, target } = params as { action: string; target?: string };
    if (action === "exitSetting") state.exit = target!;
    if (action === "default") for (const row of state.profiles) row.default = row.id === target;
    if (action === "reviewConnection") {
      if (discovered) state.issues = [];
      return { discovered, issues: structuredClone(state.issues) };
    }
    return structuredClone(state);
  });
}

it("opens another account without closing this workspace and supports changing the default", async () => {
  profiles(true);
  render(<NativeAccounts signed={false} manager />);
  expect(await screen.findByText(/第一位.*当前.*默认.*窗口已打开/)).toBeTruthy();
  expect(screen.getByText(/第二位.*后台在线/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "打开" }));
  await waitFor(() =>
    expect(post).toHaveBeenCalledWith("accounts", { action: "window", target: "second" }),
  );
  await waitFor(() =>
    expect((screen.getByRole("button", { name: "设为默认" }) as HTMLButtonElement).disabled).toBe(
      false,
    ),
  );
  fireEvent.click(screen.getByRole("button", { name: "设为默认" }));
  expect(await screen.findByText(/第二位.*默认.*后台在线/)).toBeTruthy();
  expect(post).toHaveBeenCalledWith("accounts", { action: "default", target: "second" });
  fireEvent.click(screen.getByRole("button", { name: "添加账号" }));
  await waitFor(() =>
    expect(post).toHaveBeenCalledWith("accounts", { action: "window", target: undefined }),
  );
});

it("persists each last-window choice and allows resetting it from the manager", async () => {
  profiles(true);
  render(<NativeAccounts signed={false} manager />);
  const choice = (await screen.findByRole("combobox", {
    name: "关闭最后一个窗口时",
  })) as HTMLSelectElement;
  expect(choice.value).toBe("ask");
  for (const target of ["stay", "quit", "ask"]) {
    fireEvent.change(choice, { target: { value: target } });
    await waitFor(() => expect(choice.value).toBe(target));
    expect(post).toHaveBeenCalledWith("accounts", { action: "exitSetting", target });
  }
});

it("does not report fresh discovery when the entry is unavailable", async () => {
  profiles(false, false);
  render(<NativeAccounts signed />);
  fireEvent.click(await screen.findByRole("button", { name: "重新核对连接" }));
  expect(await screen.findByText(/暂时无法核对酒店入口/)).toBeTruthy();
  expect(screen.queryByText("已核对当前账号连接。")).toBeNull();
  expect(screen.getByText(/酒店业务.*等待核对连接变更/)).toBeTruthy();
});

it("keeps tray controls off mobile and requests a separate connection review only on demand", async () => {
  profiles(false);
  render(<NativeAccounts signed />);
  expect(await screen.findByText(/酒店业务.*等待核对连接变更/)).toBeTruthy();
  expect(screen.queryByLabelText("关闭最后一个窗口时")).toBeNull();
  expect(screen.getByRole("button", { name: "切换" })).toBeTruthy();
  expect(post).not.toHaveBeenCalledWith("accounts", {
    action: "reviewConnection",
    target: undefined,
  });
  fireEvent.click(screen.getByRole("button", { name: "重新核对连接" }));
  expect(await screen.findByText("已核对当前账号连接。")).toBeTruthy();
  expect(post).toHaveBeenCalledWith("accounts", { action: "reviewConnection", target: undefined });
  await waitFor(() => expect(screen.queryByText(/等待核对连接变更/)).toBeNull());
});
