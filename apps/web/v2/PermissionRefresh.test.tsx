import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Listing } from "../../../platform/sdk/src/client";
import { Permission } from "./runtime";

const test = vi.hoisted(() => ({
  platform: "android",
  browser: false,
  storageStatus: vi.fn(),
  grants: [] as string[],
  canStore: false,
  connected: true,
}));
vi.mock("./browser/connection", () => ({ browserBackend: () => test.browser }));
vi.mock("./connection", () => ({
  get native() {
    return test.platform !== "web";
  },
  windowsClient: false,
  get hostPlatform() {
    return test.platform;
  },
  desktopTarget: "",
  preferences: {},
  hotelReachable: () => true,
  rpc: async (op: string) => {
    if (!test.connected) throw Error("OFFLINE");
    if (op === "permissions") return [...test.grants];
    if (op === "offlineStatus") {
      test.storageStatus();
      return { canStore: test.canStore, installed: false };
    }
    if (op === "revoke") test.grants = [];
    return {};
  },
}));
vi.mock("./LegalView", async () => {
  const { useEffect } = await import("react");
  return {
    AgreementPanel: ({ onReady }: { onReady: (v: boolean) => void }) => {
      useEffect(() => onReady(true), [onReady]);
      return null;
    },
  };
});
const item: Listing = {
  id: "demo",
  slug: "demo",
  title: "便笺",
  category: "工具",
  summary: "本机便笺",
  recommended: false,
  published: "2026-12-24T00:00:00Z",
  rating: null,
  online: 0,
  uses: 0,
  version: "0.1.0",
  digest: "b".repeat(64),
  protocols: [5],
  manifest: {
    format: "daydream.dream/1",
    protocolVersion: 5,
    sdk: 5,
    manifestVersion: 1,
    localObjects: true,
    requirements: { localState: "draft" },
  },
};
afterEach(() => {
  cleanup();
  test.grants = [];
  test.connected = true;
  test.canStore = false;
  test.browser = false;
  test.platform = "android";
  test.storageStatus.mockClear();
});
it("checks retention before granting and reconciles grants on open failure, revocation and reconnection", async () => {
  const errors: unknown[] = [];
  const run = (fn: () => Promise<unknown>) => {
    void fn().catch((e) => errors.push(e));
  };
  const open = vi.fn(async () => {
    test.grants = ["open", "localState"];
    throw Error("LAUNCH_UNAVAILABLE");
  });
  const refresh = () =>
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
  render(<Permission entry={item} run={run} launcher={{ open, close: vi.fn() }} />);
  const authorize = await screen.findByText("授权并打开");
  expect((authorize as HTMLButtonElement).disabled).toBe(true);
  expect(open).not.toHaveBeenCalled();
  test.canStore = true;
  refresh();
  fireEvent.click(await screen.findByText("授权并打开"));
  await screen.findByText("打开梦境");
  expect(open).toHaveBeenCalledOnce();
  expect(errors).toHaveLength(1);
  test.connected = false;
  refresh();
  await screen.findByText("权限待核对");
  expect(screen.queryByText("打开梦境")).toBeNull();
  test.connected = true;
  test.grants = [];
  refresh();
  await screen.findByText("授权并打开");
  test.grants = ["open", "localState"];
  refresh();
  fireEvent.click(await screen.findByText("撤销授权并关闭"));
  expect(test.grants).toEqual(["open", "localState"]);
  fireEvent.click(await screen.findByText("取消"));
  expect(test.grants).toEqual(["open", "localState"]);
  fireEvent.click(await screen.findByText("撤销授权并关闭"));
  fireEvent.click(await screen.findByText("确认撤销"));
  await waitFor(() => expect(test.grants).toEqual([]));
  await screen.findByText("授权并打开");
});

it.each([
  { host: "browser", retain: false, temporary: true, check: false },
  { host: "browser", retain: true, temporary: false, check: true },
  { host: "browser", retain: undefined, temporary: false, check: true },
  { host: "remote", retain: true, temporary: true, check: false },
  { host: "windows", retain: false, temporary: false, check: true },
  { host: "android", retain: false, temporary: false, check: true },
])(
  "checks a declared online journal on $host with retention $retain",
  async ({ host, retain, temporary, check }) => {
    test.platform = host === "browser" || host === "remote" ? "web" : host;
    test.browser = host === "browser";
    const entry = {
      ...item,
      manifest: {
        ...item.manifest,
        localObjects: false,
        requirements: { localState: "ledger", temporaryState: true, offline: "online" },
      },
    };
    const open = vi.fn(async () => {});
    render(
      <Permission
        entry={entry}
        run={(fn) => void fn()}
        launcher={{ open, close: vi.fn(), retainLocalData: retain }}
      />,
    );
    const button = await screen.findByRole<HTMLButtonElement>("button", { name: "授权并打开" });
    expect(test.storageStatus).toHaveBeenCalledTimes(Number(check));
    expect(button.disabled).toBe(!temporary);
    if (temporary) {
      const message = screen.getByText(/长期授权不会延长数据保留时间/);
      expect(message.textContent).toContain(host === "browser" ? "浏览器" : "此站点");
      fireEvent.click(button);
      await waitFor(() => expect(open).toHaveBeenCalledOnce());
    } else {
      expect(screen.queryByText(/长期授权不会延长数据保留时间/)).toBeNull();
      expect(open).not.toHaveBeenCalled();
    }
  },
);

it.each([
  { temporaryState: false, offline: "online", localObjects: false },
  { temporaryState: true, offline: "verified", localObjects: false },
  { temporaryState: true, offline: "online", localObjects: true },
])(
  "does not downgrade a persistent browser store for $offline and local objects $localObjects",
  async ({ temporaryState, offline, localObjects }) => {
    test.platform = "web";
    test.browser = true;
    const entry = {
      ...item,
      manifest: {
        ...item.manifest,
        localObjects,
        requirements: { localState: "ledger", temporaryState, offline },
      },
    };
    const open = vi.fn();
    render(
      <Permission
        entry={entry}
        run={(fn) => void fn()}
        launcher={{ open, close: vi.fn(), retainLocalData: false }}
      />,
    );
    const button = await screen.findByRole<HTMLButtonElement>("button", { name: "授权并打开" });
    expect(test.storageStatus).toHaveBeenCalled();
    expect(button.disabled).toBe(true);
    expect(screen.queryByText(/长期授权不会延长数据保留时间/)).toBeNull();
    expect(open).not.toHaveBeenCalled();
  },
);
