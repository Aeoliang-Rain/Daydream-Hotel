// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import {
  type Account,
  type CatalogQuery,
  type Listing,
  client,
} from "../../../platform/sdk/src/client";
import { rpc } from "./connection";
import { canSave, saveShortcut } from "./launch";
import { Dreams } from "./shelf";
vi.mock("./connection", () => ({ native: false, rpc: vi.fn() }));
vi.mock("./launch", () => ({ canSave: vi.fn(), saveShortcut: vi.fn() }));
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

function largeCatalog() {
  const result = shelf();
  let earliest = {
    ...dream,
    title: "最早的作品",
    category: "山林",
    group: "自然",
    uses: 3,
    online: 2,
    rating: 5,
    recommended: true,
    published: "2026-01-01",
  };
  const recent = Array.from({ length: 500 }, (_, i) => ({
    ...dream,
    id: `new-${i}`,
    title: `新作品${i}`,
    category: "城市",
    group: "出游",
    uses: 1,
    online: 1,
    rating: 3,
    published: "2026-10-01",
  }));
  let listed = true;
  const calls: (Omit<CatalogQuery, "order"> & { order?: CatalogQuery["order"] | "directory" })[] =
    [];
  vi.mocked(rpc).mockImplementation(async (cmd, data) => {
    if (cmd === "listingDetails") return { reviewTools: true };
    if (cmd === "reviews") return [];
    if (cmd !== "catalog") return {};
    const query = data as (typeof calls)[number];
    const { order, q, ids, offset = 0, limit = 24, category, group } = query;
    calls.push(query);
    const rows = [...recent, ...(listed ? [earliest] : [])].filter(
      (row) =>
        (!ids || ids.includes(row.id)) &&
        (!q || row.title.includes(q)) &&
        (category === undefined || category === row.category) &&
        (group === undefined || group === row.group) &&
        (order !== "featured" || row.recommended),
    );
    if (order === "directory")
      return [
        { group: "出游", category: "城市", count: 500 },
        { group: "自然", category: "山林", count: 1 },
      ];
    if (order === "uses" || order === "online" || order === "rating") {
      rows.sort((a, b) => b[order] - a[order]);
    }
    return rows.slice(offset, offset + limit);
  });
  return {
    ...result,
    calls,
    rename: (title: string) => {
      earliest = { ...earliest, title };
    },
    withdraw: () => {
      listed = false;
    },
  };
}

it("keeps a 501st publication reachable by favorite, rank, search and detail ID after paging", async () => {
  const { view, calls, withdraw } = largeCatalog();
  const app = render(<main>{view()}</main>);
  const saved = await screen.findByText("最早的作品");
  expect(calls[0]).toEqual({ ids: ["manual"], limit: 1 });
  fireEvent.click(saved);
  await screen.findByText("前往权限与打开方式");
  expect(calls.at(-1)).toEqual({ ids: ["manual"], limit: 1 });
  click("返回");
  app.rerender(<main>{view(true)}</main>);
  await screen.findByText("新作品23");
  expect(screen.getByRole("tabpanel").textContent).toContain("最早的作品");
  click("显示更多");
  await screen.findByText("新作品47");
  expect(calls.at(-1)).toEqual({ order: "recent", limit: 25, offset: 24 });
  fireEvent.click(screen.getByRole("tab", { name: "在线榜" }));
  await waitFor(() => expect(calls.at(-1)?.order).toEqual("online"));
  await screen.findByText("2 人在线");
  expect(screen.getByText("新作品47")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("在大厅中搜索"), { target: { value: "最早的作品" } });
  await screen.findByText("大厅搜索结果", { exact: false });
  expect(calls.at(-1)).toMatchObject({ q: "最早的作品", limit: 25, offset: 0 });
  withdraw();
  fireEvent.click(screen.getByText("最早的作品"));
  await screen.findByText("找不到这个梦境");
  expect(calls.at(-1)).toEqual({ ids: ["manual"], limit: 1 });
  click("返回");
  expect(screen.queryByText("最早的作品")).toBeNull();
  app.rerender(<main>{view()}</main>);
  await screen.findByText("这里等着你的第一个美梦");
  expect(calls.every((row) => row.limit !== undefined && row.limit <= 48)).toBe(true);
});

it("restores the exact directory section, focus and scroll from a category", async () => {
  const { view, calls } = largeCatalog();
  render(<main>{view(true)}</main>);
  await screen.findByText("新作品23");
  click("类型目录");
  const category = await screen.findByText("山林");
  expect(calls.at(-1)?.order).toBe("directory");
  const content = screen.getByRole("main");
  content.scrollTop = 380;
  fireEvent.click(category);
  await screen.findByText("最早的作品");
  expect(calls.at(-1)).toMatchObject({ group: "自然", category: "山林", limit: 25 });
  expect(content.scrollTop).toBe(0);
  click("返回");
  expect(content.scrollTop).toBe(380);
  expect(document.activeElement?.contains(screen.getByText("山林"))).toBe(true);
  expect(screen.getByText("500 个梦境")).toBeTruthy();
});

it("limits consecutive SDK lookups and never substitutes the first row for another ID", async () => {
  const { calls, withdraw } = largeCatalog();
  const api = client(rpc);
  const ids = ["manual", ...Array.from({ length: 100 }, (_, i) => `new-${i}`)];
  expect((await api.listings(ids)).map((row) => row.id)).toEqual(ids);
  expect(calls.map((q) => q.limit)).toEqual([48, 48, 5]);
  expect((await api.catalogPage({ offset: 480 })).next).toBeUndefined();
  expect((await api.catalogPage({ offset: 456 })).next).toBe(480);
  await expect(api.catalogPage({ limit: 48 })).rejects.toThrow("INVALID_CATALOG");
  await expect(api.catalogPage({ offset: -1 })).rejects.toThrow("INVALID_CATALOG");
  await expect(api.listings(Array(501).fill("any"))).rejects.toThrow("INVALID_CATALOG");
  withdraw();
  expect(await api.listing("manual")).toBeUndefined();
  vi.mocked(rpc).mockResolvedValue([{ ...dream, id: "other" }]);
  expect(await api.listing("manual")).toBeUndefined();
});

it("downloads a web shortcut only after checking the current listing by its exact ID", async () => {
  const { view, calls, rename, withdraw } = largeCatalog();
  const downloaded =
    "已请求下载 Windows 网址快捷方式。请保存到桌面，使用已登录此账号的浏览器打开。";
  vi.mocked(canSave).mockReturnValue(true);
  vi.mocked(saveShortcut).mockResolvedValue(downloaded);
  render(view());
  await screen.findByText("最早的作品");
  click("整理");
  const button = await screen.findByRole("button", { name: "创建快捷方式 最早的作品" });
  const lookup = { ids: ["manual"], limit: 1 };
  expect(calls).toEqual([lookup]);
  rename("作品的新标题");
  fireEvent.click(button);
  await screen.findByText(downloaded);
  expect(calls).toEqual([lookup, lookup]);
  expect(saveShortcut).toHaveBeenCalledTimes(1);
  expect(saveShortcut).toHaveBeenCalledWith(
    expect.objectContaining({ id: "manual", title: "作品的新标题" }),
    expect.objectContaining({ id: account.id, instance: account.instance }),
  );
  withdraw();
  fireEvent.click(button);
  await screen.findByText(/已下架或不可用，无法创建快捷方式/);
  expect(calls).toEqual([lookup, lookup, lookup]);
  expect(saveShortcut).toHaveBeenCalledTimes(1);
});
