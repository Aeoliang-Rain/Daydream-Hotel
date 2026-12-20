// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import type { Program } from "../../../platform/sdk/src/program";
import { recordCache } from "../../../platform/sdk/src/record-cache";
import { OfflineDownload } from "./Offline";
import { resourceAccess } from "./PrivacyPanel";
const host = vi.hoisted(() => ({ native: true, hotelReachable: () => false, rpc: vi.fn() }));
vi.mock("./connection", () => host);
afterEach(() => {
  cleanup();
  host.native = true;
  host.rpc.mockReset();
});
test("clearing snapshots offline keeps the verified package installed", async () => {
  const installed = { installed: true, digest: "d" };
  host.rpc
    .mockResolvedValueOnce({ ...installed, hasSnapshot: true })
    .mockResolvedValueOnce(installed);
  render(
    <OfflineDownload
      identity={{ dream: "test", digest: "d" }}
      authorized
      busy={false}
      run={(fn) => {
        void fn();
      }}
    />,
  );
  const clear = await screen.findByRole("button", { name: "清除云端缓存" });
  fireEvent.click(clear);
  await waitFor(() => expect(screen.queryByRole("button", { name: "清除云端缓存" })).toBeNull());
  expect(host.rpc.mock.calls).toEqual([
    ["offlineStatus", { dream: "test" }],
    ["clearCloudSnapshot", { dream: "test" }],
  ]);
  expect(screen.getByText(/当前版本已下载/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "移除离线包" })).toBeTruthy();
});
test("device snapshots never use remote Web storage, local resources or the private prompt path", async () => {
  const id = { dream: "a", digest: "d", epoch: 2, version: "1", hostSdkVersion: "0.5.0" };
  const ordinary = {
    id: "prefs",
    access: "owner",
    kind: "database",
    location: "cloud",
    classification: "ordinary",
    schema: { kv: true },
  };
  const local = vi.fn();
  const read = async (change: object) => {
    const program = {
      layers: { main: { role: "frontend" } },
      resources: [{ ...ordinary, ...change }],
    } as unknown as Program;
    const access = resourceAccess(
      id,
      program,
      "main",
      {} as Parameters<typeof resourceAccess>[3],
      local,
      vi.fn(),
    );
    try {
      return await access.read(recordCache.get("prefs", "theme").input);
    } finally {
      access.close();
    }
  };
  for (const change of [
    { location: "local" },
    { classification: "private" },
    { encrypted: true },
    { kind: "folder" },
    { schema: { kv: false } },
  ])
    await expect(read(change)).rejects.toThrow("CACHE_DENIED");
  host.native = false;
  await expect(read({})).rejects.toThrow("UNSUPPORTED_HOST");
  expect(host.rpc).not.toHaveBeenCalled();
  expect(local).not.toHaveBeenCalled();
  host.native = true;
  host.rpc.mockResolvedValueOnce({ value: "blue" });
  expect(await read({})).toEqual({ value: "blue" });
  expect(host.rpc).toHaveBeenCalledWith("records", {
    ...id,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
    resource: "prefs",
    operation: { kind: "cacheGet", key: "theme" },
  });
});
