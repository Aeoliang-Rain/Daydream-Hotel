import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Listing } from "../../../platform/sdk/src/client";
import { Permission } from "./runtime";

const test = vi.hoisted(() => ({
  grants: [] as string[],
  canStore: false,
  connected: true,
}));
vi.mock("./connection", () => ({
  native: true,
  windowsClient: false,
  hostPlatform: "android",
  desktopTarget: "",
  preferences: {},
  hotelReachable: () => true,
  rpc: async (op: string) => {
    if (!test.connected) throw Error("OFFLINE");
    if (op === "permissions") return [...test.grants];
    if (op === "offlineStatus") return { canStore: test.canStore, installed: false };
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
afterEach(cleanup);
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
