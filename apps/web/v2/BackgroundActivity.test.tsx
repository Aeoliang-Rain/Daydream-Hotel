// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import type { Account } from "../../../platform/sdk/src/client";
import { BackgroundIndicators, markBackground } from "./BackgroundActivity";
import { rpc } from "./connection";
vi.mock("./connection", () => ({ rpc: vi.fn(), windowsClient: false }));
afterEach(cleanup);
test("shows metered activity for this account and stops only its own job", async () => {
  const first = { name: "甲", id: "a", context: "qa-1", instance: "i" } as Account;
  const second = { ...first, name: "乙", context: "qa-2" };
  const own = vi.fn();
  const other = vi.fn();
  const dropA = markBackground({
    owner: first,
    id: "a1",
    title: "计时簿",
    dream: "notes",
    stop: own,
  });
  const dropB = markBackground({
    owner: second,
    id: "b1",
    title: "别的窗口",
    dream: "notes",
    stop: other,
  });
  vi.mocked(rpc).mockResolvedValue([
    { id: "a1", mode: "limited", action: "notes.list", steps: 2, seconds: 8, bytes: 76 },
  ]);
  try {
    render(<BackgroundIndicators account={first} />);
    await screen.findByText(/8 秒 · 2 步 · 输入输出 76 字节/);
    expect(screen.getByText("计时簿")).toBeDefined();
    expect(screen.queryByText("别的窗口")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "停止" }));
    expect(own).toHaveBeenCalledTimes(1);
    expect(other).not.toHaveBeenCalled();
    expect(rpc).toHaveBeenCalledWith("backgroundSettings", { op: "list" });
  } finally {
    cleanup();
    dropA();
    dropB();
  }
});
