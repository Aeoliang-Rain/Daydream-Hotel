// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Account, Listing } from "../../../platform/sdk/src/client";
import { rpc } from "./connection";
import { Dreams } from "./shelf";
vi.mock("./connection", () => ({ native: false, rpc: vi.fn() }));
vi.mock("./launch", () => ({ canSave: () => false }));
vi.mock("./MemberSettings", () => ({ MemberSettings: () => null }));
vi.mock("./runtime", () => ({ Permission: () => <div>授权入口</div> }));
afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});
const account: Account = {
  id: "t",
  name: "旅者",
  version: "1",
  channel: "dev",
  revision: 1,
  instance: "device",
  product: "traveler",
  favorites: ["manual"],
};
const dream: Listing = {
  id: "manual",
  slug: "book",
  title: "旅者手册",
  detailsAvailable: true,
  summary: "第一本书",
  category: "书库",
  version: "1",
  digest: "d",
  recommended: false,
  published: "2026-12-10",
  rating: null,
  uses: 0,
  online: 0,
  manifest: {},
};
const run = (fn: () => Promise<unknown>) => {
  void fn();
};
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole("button", { name }));
function shelf(hidden = false) {
  const visit = vi.fn();
  const launcher = { open: vi.fn(), close: vi.fn() };
  const lobbySearch: { current: string | undefined } = { current: undefined };
  vi.mocked(rpc).mockImplementation(async (cmd) => {
    if (cmd === "catalog") return [dream, { ...dream, id: "other", title: "随行笔记" }];
    if (cmd === "listingDetails") return { reviewTools: true };
    if (cmd === "reviews")
      return [{ id: "review1", text: "评价正文", mine: true, score: 4, hidden }];
    return {};
  });
  const view = (lobby = false, disconnected = false) => (
    <Dreams
      key={String(lobby)}
      launcher={launcher}
      account={{ ...account, disconnected }}
      run={run}
      onAccount={vi.fn()}
      lobby={lobby}
      visit={visit}
      lobbySearch={lobbySearch}
    />
  );
  return { view, visit, launcher, lobbySearch };
}

it("labels the saved card as details on both visits and never grants by navigation", async () => {
  const { view, launcher } = shelf();
  render(view());
  for (let i = 0; i < 2; i++) {
    fireEvent.click(await screen.findByRole("button", { name: /旅者手册.*查看详情/ }));
    click("前往权限与打开方式");
    expect(document.activeElement?.contains(screen.getByText("授权入口"))).toBe(true);
    click("返回");
  }
  expect(launcher.open).not.toHaveBeenCalled();
});

it("carries one unmodified search into the lobby and labels the dismiss action", async () => {
  const { view, visit, lobbySearch } = shelf();
  const app = render(view());
  const query = " 随行笔记 ";
  fireEvent.change(screen.getByLabelText("在收藏中搜索"), { target: { value: query } });
  await screen.findByText("收藏中没有找到这个梦境");
  expect(screen.getByLabelText("清除搜索").title).toBe("清除搜索");
  click("在大厅搜索");
  expect(visit).toHaveBeenCalledWith(query);
  lobbySearch.current = query;
  app.rerender(view(true));
  await screen.findByText("随行笔记");
  expect((screen.getByLabelText("在大厅中搜索") as HTMLInputElement).value).toBe(query);
  expect(lobbySearch.current).toBeUndefined();
});

it("does not offer online handoff for a disconnected search", async () => {
  const { view } = shelf();
  render(view(false, true));
  fireEvent.change(screen.getByLabelText("在已下载的梦境中搜索"), { target: { value: "未下载" } });
  await screen.findByText("已下载的梦境中没有匹配项");
  expect(screen.queryByText("在大厅搜索")).toBeNull();
});

it.each([
  [false, "评价反馈"],
  [true, "申诉"],
] as const)(
  "distinguishes hidden=%s while keeping the existing report payload",
  async (hidden, label) => {
    const { view } = shelf(hidden);
    render(view());
    fireEvent.click(await screen.findByText("查看详情"));
    fireEvent.click(await screen.findByRole("button", { name: label }));
    expect(screen.queryByText(hidden ? "评价反馈" : "申诉")).toBeNull();
    const field = screen.getByRole("form", { name: label }).querySelector("textarea")!;
    fireEvent.change(field, { target: { value: " 请核对 " } });
    click(`提交${label}`);
    await screen.findByText(/旅者档案的「举报与申诉」查看处理结果/);
    expect(rpc).toHaveBeenCalledWith("report", {
      dream: "manual",
      kind: "appeal",
      review: "review1",
      reason: "请核对",
    });
  },
);
