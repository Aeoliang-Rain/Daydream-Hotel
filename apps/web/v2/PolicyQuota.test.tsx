import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Settings } from "../../../platform/sdk/src/policy";
import { PolicyPanel } from "./PolicyPanel";

const rpc = vi.hoisted(() => vi.fn());
vi.mock("./connection", () => ({ rpc }));
vi.mock("./RecordPolicyPanel", () => ({ RecordPolicyPanel: () => null }));
vi.mock("./VaultPolicyPanel", () => ({ VaultPolicyPanel: () => null }));
vi.mock("./NetworkPanel", () => ({ NetworkPanel: () => null }));

afterEach(() => {
  cleanup();
  rpc.mockReset();
});

async function open(product: "admin" | "studio") {
  const data: Settings = {
    revision: 4,
    modes: [],
    access: [],
    self: "current",
    management: { policy: false, quota: true, owner: false },
    people: [{ id: "person", name: "旅者" }],
    ...(product === "admin" && {
      instanceUsage: { used: 80, reserved: 30 },
      quotas: [{ scope: "instance" as const, target: null, bytes: 100, item: 80 }],
      budgets: [{ scope: "instance" as const, target: null, runtime: { connections: 2 } }],
    }),
  };
  rpc.mockImplementation(async (cmd: string) => (cmd === "sdkPolicy" ? data : { revision: 5 }));
  render(
    <PolicyPanel
      product={product}
      dream={product === "studio" ? "one" : undefined}
      run={(work) => {
        void work();
      }}
    />,
  );
  fireEvent.click(await screen.findByText("运行与存储额度"));
}

it("separates the shared hotel cap from default and individual quotas", async () => {
  await open("admin");
  fireEvent.change(screen.getByLabelText("额度对象"), { target: { value: "person" } });
  fireEvent.change(screen.getByLabelText("额度范围"), { target: { value: "instance" } });
  expect(screen.queryByLabelText("额度对象")).toBeNull();
  expect(screen.getByText(/已用 50 B.*在途预留 30 B.*本层剩余 20 B/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("存储总量（字节）"), { target: { value: "60" } });
  expect(screen.getByText(/调整后本层超出 20 B/)).toBeTruthy();
  fireEvent.click(screen.getByText("保存额度"));
  await waitFor(() =>
    expect(rpc).toHaveBeenCalledWith(
      "setQuota",
      expect.objectContaining({
        scope: "instance",
        target: null,
        bytes: 60,
        item: 80,
        revision: 4,
      }),
    ),
  );
  await screen.findByText("已更新，后续请求按当前策略执行。");
  fireEvent.change(screen.getByLabelText("每分钟云端外联次数（含对账）"), {
    target: { value: "0" },
  });
  fireEvent.change(screen.getByLabelText(/每日外联费用总额/), { target: { value: "45" } });
  fireEvent.click(screen.getByText("保存运行额度"));
  await waitFor(() =>
    expect(rpc).toHaveBeenCalledWith(
      "setQuota",
      expect.objectContaining({
        scope: "instance",
        target: null,
        revision: 4,
        runtime: expect.objectContaining({
          connections: 2,
          connectorCallsPerMinute: 0,
          connectorCostPerDay: 45,
          traffic: null,
        }),
      }),
    ),
  );
});

it("offers only member budgets to delegated dream managers", async () => {
  await open("studio");
  expect(screen.queryByText("全酒店合计")).toBeNull();
  expect(screen.queryByText("保存运行额度")).toBeNull();
  const select = screen.getByText("选择本梦境成员").closest("select");
  expect(select).toBeTruthy();
  fireEvent.change(select!, { target: { value: "person" } });
  fireEvent.click(screen.getByText("保存运行额度"));
  await waitFor(() =>
    expect(rpc).toHaveBeenCalledWith(
      "setQuota",
      expect.objectContaining({
        scope: "member",
        target: "person",
        dream: "one",
      }),
    ),
  );
});
