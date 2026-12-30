import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Account } from "../../../platform/sdk/src/client";
import { AdminView } from "./AdminView";
import { History } from "./RecoveryPanel";

const { rpc, ask } = vi.hoisted(() => ({ rpc: vi.fn(), ask: vi.fn() }));
vi.mock("./connection", () => ({ rpc }));
vi.mock("./Decision", () => ({ useDecision: () => ({ ask, dialog: null }) }));
vi.mock("./TransferPanel", () => ({ TransferPanel: () => null }));
vi.mock("./ListingPanel", () => ({ Reports: () => null }));
vi.mock("./ProtocolPanel", () => ({ ProtocolPanel: () => null }));
vi.mock("./EditionPolicy", () => ({ EditionPolicy: () => null }));
const run = (fn: () => Promise<unknown>) => {
  void fn();
};
const account = { product: "admin", id: "admin" } as Account;
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  rpc.mockReset();
  ask.mockReset();
});

it("puts first-listing tasks and active recommendations before version controls", async () => {
  rpc.mockResolvedValueOnce([]);
  render(<AdminView run={run} account={account} />);
  await screen.findByText(/首个梦境/);
  expect(screen.getByRole("button", { name: "核对认证与条款" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "查看构建方式与能力" })).toBeTruthy();
  expect(rpc.mock.calls.map(([cmd]) => cmd)).toEqual(["catalog"]);
  cleanup();
  rpc.mockResolvedValueOnce([{ id: "demo", title: "手册", recommended: true }]);
  const { container } = render(<AdminView run={run} account={account} />);
  await screen.findByText(/其中 1 个已精选/);
  expect(
    Array.from(container.querySelectorAll("[data-overview-card]"), (el) =>
      el.getAttribute("data-overview-card"),
    ),
  ).toEqual(["featured", "reports", "protocol", "edition"]);
});

it("keeps taps outside the admin switch from becoming recommendation writes", async () => {
  let checked = false;
  rpc.mockImplementation(async (cmd, data) => {
    if (cmd === "catalog") return [{ id: "demo", title: "手册", recommended: checked }];
    if (cmd === "recommend") checked = data.enabled;
  });
  render(<AdminView run={run} account={account} />);
  const input = (await screen.findByRole("switch", { name: "手册" })) as HTMLInputElement;
  const label = screen.getByText("手册");
  const section = input.closest("section") as HTMLElement;
  const original = Object.getOwnPropertyDescriptor(document, "elementFromPoint");
  const hit = vi.fn().mockReturnValue(section);
  Object.defineProperty(document, "elementFromPoint", { configurable: true, value: hit });
  const writes = () => rpc.mock.calls.filter(([cmd]) => cmd === "recommend").length;
  try {
    // The pointer target can already be the input despite the physical point in a gap.
    fireEvent.pointerDown(input);
    fireEvent.click(input, { detail: 1 });
    fireEvent.pointerDown(section);
    fireEvent.click(label, { detail: 1 });
    expect(input.checked).toBe(false);
    expect(writes()).toBe(0);

    fireEvent.pointerDown(section);
    fireEvent.pointerCancel(section);
    await act(async () => fireEvent.click(input, { detail: 1 }));
    expect(writes()).toBe(1);
    await act(async () => fireEvent.click(input, { detail: 0 }));
    expect(writes()).toBe(2);
    hit.mockReturnValue(label);
    fireEvent.pointerDown(label);
    await act(async () => fireEvent.click(label, { detail: 1 }));
    expect(writes()).toBe(3);
    expect(input.checked).toBe(true);
  } finally {
    if (original) Object.defineProperty(document, "elementFromPoint", original);
    else Reflect.deleteProperty(document, "elementFromPoint");
  }
});

it("keeps navigation and retry available after a malformed checkpoint status", async () => {
  let invalid = true;
  rpc.mockImplementation(async (cmd) =>
    cmd !== "checkpointStatus" || invalid
      ? []
      : {
          directoryHealthy: true,
          gaps: [],
          latest: null,
          locked: 0,
          pending: 0,
          failed: 0,
          versionBytes: 0,
          replicaBytes: 0,
          metaBytes: 0,
        },
  );
  render(<AdminView run={run} account={account} />);
  fireEvent.click(screen.getByRole("tab", { name: "备份与迁移" }));
  await screen.findByText(/无法读取恢复点/);
  invalid = false;
  fireEvent.click(screen.getByRole("button", { name: "刷新恢复点" }));
  await screen.findByText(/当前范围没有符合条件的恢复点/);
  expect(screen.queryByText(/无法读取恢复点/)).toBeNull();
  fireEvent.click(screen.getByRole("tab", { name: "梦境与版本" }));
  await screen.findByText(/首个梦境/);
});

it("keeps the recovery selection visible when the tablist narrows without changing panels", async () => {
  rpc.mockImplementation(async (cmd) => (cmd === "checkpointStatus" ? undefined : []));
  render(<AdminView run={run} account={account} />);
  const bar = screen.getByRole("tablist");
  const recovery = screen.getByRole("tab", { name: "备份与迁移" });
  let width = 1366;
  vi.spyOn(bar, "getBoundingClientRect").mockImplementation(() => new DOMRect(0, 0, width, 48));
  vi.spyOn(recovery, "getBoundingClientRect").mockImplementation(
    () => new DOMRect(392 - bar.scrollLeft, 0, 94, 48),
  );
  await act(async () => {
    fireEvent.click(recovery);
  });
  const original = screen.getByRole("tabpanel");
  for (width of [768, 695, 412, 390, 360, 320]) {
    fireEvent(window, new Event("resize"));
    expect(recovery.getBoundingClientRect().right).toBeLessThanOrEqual(width);
    expect(recovery.getBoundingClientRect().left).toBeGreaterThanOrEqual(0);
    expect(screen.getByRole("tabpanel")).toBe(original);
    expect(recovery.getAttribute("aria-selected")).toBe("true");
  }
  expect(rpc.mock.calls.filter(([cmd]) => cmd === "points")).toHaveLength(1);
});

it("separates origin, tier, guard and lock for same-hour records after refresh and cancel", async () => {
  const base = { tier: 0, captured: "2026-12-27T03:12:00Z", locked: true, checked: null };
  const points = [
    { ...base, id: "manual", automatic: false },
    { ...base, id: "auto", automatic: true },
    { ...base, id: "before", guard: true, automatic: false },
    { ...base, id: "legacy" },
  ];
  rpc.mockImplementation(async (cmd) =>
    cmd === "points"
      ? points
      : cmd === "inspect"
        ? {
            conflicts: [],
            changes: 0,
            profiles: 0,
            files: 0,
            protected: 0,
            conflictCount: 0,
            requiresAdmin: false,
          }
        : undefined,
  );
  ask.mockResolvedValue(false);
  render(<History run={run} />);
  await screen.findByText(/自动备份/);
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "刷新恢复点" }));
  });
  expect(screen.getAllByText(/小时档 · 已锁定/)).toHaveLength(4);
  const row = (id: string) => within(screen.getByText(id).closest(".panel") as HTMLElement);
  expect(row("auto").getByText(/自动备份/)).toBeTruthy();
  expect(row("manual").getByText(/手动保护点/)).toBeTruthy();
  expect(row("legacy").getByText(/来源未记录/)).toBeTruthy();
  expect(row("before").getByText(/回档前保护/)).toBeTruthy();
  expect(row("before").queryByRole("button", { name: "解除锁定" })).toBeNull();
  await act(async () => {
    fireEvent.click(row("manual").getByRole("button", { name: "解除锁定" }));
  });
  expect(ask).toHaveBeenCalledWith(expect.stringMatching(/手动保护点.*manual.*自动分档/));
  expect(rpc.mock.calls.some(([cmd]) => cmd === "setPointLock")).toBe(false);
  fireEvent.click(row("auto").getByRole("button", { name: "预演回档" }));
  await waitFor(() =>
    expect(rpc.mock.calls.some(([cmd, data]) => cmd === "inspect" && data.point === "auto")).toBe(
      true,
    ),
  );
});

it("finds older entries and refreshes only the selected catalog page after a recommendation", async () => {
  let recommended = false;
  const first = Array.from({ length: 24 }, (_, i) => ({
    id: String(i),
    title: String(i),
    recommended: false,
  }));
  rpc.mockImplementation(async (cmd, data) => {
    if (cmd === "recommend") {
      recommended = data.enabled;
      return {};
    }
    if (cmd === "catalog") {
      const rows = [...first, { id: "oldest", title: "老项目", recommended }];
      return rows
        .filter((row) => row.title.includes(data.q))
        .slice(data.offset, data.offset + data.limit);
    }
  });
  render(<AdminView run={run} account={account} />);
  fireEvent.click(await screen.findByRole("button", { name: "下一页" }));
  const target = await screen.findByRole("switch", { name: "老项目" });
  fireEvent.click(target, { detail: 0 });
  await waitFor(() => expect((target as HTMLInputElement).checked).toBe(true));
  expect(rpc).toHaveBeenCalledWith("recommend", { dream: "oldest", enabled: true });
  expect(rpc).toHaveBeenLastCalledWith("catalog", { q: "", offset: 24, limit: 25 });
  fireEvent.change(screen.getByLabelText("搜索已上架梦境"), { target: { value: "老项目" } });
  fireEvent.click(screen.getByRole("button", { name: "搜索" }));
  await screen.findByRole("button", { name: "显示全部" });
  expect(rpc).toHaveBeenLastCalledWith("catalog", { q: "老项目", offset: 0, limit: 25 });
  expect(screen.getByRole("switch", { name: "老项目" })).toBe(target);
  fireEvent.click(screen.getByRole("button", { name: "显示全部" }));
  await screen.findByRole("button", { name: "下一页" });
  expect(rpc).toHaveBeenLastCalledWith("catalog", { q: "", offset: 0, limit: 25 });
});
