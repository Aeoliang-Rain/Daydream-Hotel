// @vitest-environment node
import { afterEach, expect, test, vi } from "vitest";
import {
  type BackgroundTarget,
  background,
  validBackground,
} from "../../../platform/sdk/src/background";
import type { Program } from "../../../platform/sdk/src/program";
import { type Driver, backgroundBridge } from "./BackgroundBridge";
const target: BackgroundTarget = {
  module: "stats",
  action: "notes.list",
  version: 1,
  mode: "limited",
};
import fixture from "../../../platform/fixtures/background-program.json";
const program = fixture as unknown as Program;
afterEach(() => vi.useRealTimers());
function setup(resident?: Driver["resident"]) {
  vi.useFakeTimers();
  const env = { live: true, visible: true };
  const notice = vi.fn();
  const release = vi.fn(async () => {});
  const cancel = vi.fn();
  const approval = vi.fn(async () => true);
  const receipt = { intervalMs: 1000, seconds: 3, review: "receipt", id: "hidden" };
  const query = vi.fn(async (_p: Record<string, unknown>) => receipt);
  const compute = vi.fn(
    async (op: string, _input: Record<string, unknown>): Promise<Record<string, unknown>> => {
      if (op === "compute.load") return { id: "local" };
      if (op === "compute.step") return { result: { value: { count: 12 } } };
      return {};
    },
  );
  const host: Driver = {
    resident,
    platform: "windows",
    live: () => env.live,
    visible: () => env.visible,
    query,
    compute,
    release,
    confirmTask: approval,
    notice,
    register: () => cancel,
  };
  const bridge = backgroundBridge(program, "main", host);
  return { bridge, env, query, compute, release, cancel, approval, notice, receipt };
}
test("validates signed scope and excludes any service with the same action", () => {
  expect(validBackground(program)).toBe(true);
  const altered = structuredClone(program);
  altered.layers.stats!.services = [
    {
      source: "main",
      scope: "files",
      action: "notes.list",
      operation: "records.request",
      purpose: "day",
    },
  ];
  expect(validBackground(altered)).toBe(false);
  const duplicate = structuredClone(program);
  duplicate.background!.push(...program.background!);
  expect(validBackground(duplicate)).toBe(false);
});
test("requires foreground and does not give a module the lease, unrelated scope or long mode", async () => {
  const { bridge, approval, compute, query } = setup();
  const status = await bridge.invoke(background.limits(target), false);
  expect(status).toMatchObject({
    seconds: 3,
    survivesHostExit: false,
    requiresConnection: true,
    platform: "windows",
  });
  expect(status).not.toHaveProperty("id");
  expect(status).not.toHaveProperty("review");
  await expect(bridge.invoke(background.start(target), false)).rejects.toThrow(
    "FOREGROUND_REQUIRED",
  );
  await expect(bridge.invoke(background.start({ ...target, mode: "long" }), true)).rejects.toThrow(
    "UNDECLARED_OPERATION",
  );
  approval.mockResolvedValueOnce(false);
  await expect(bridge.invoke(background.start(target), true)).rejects.toThrow("ACCESS_DECLINED");
  expect(compute).not.toHaveBeenCalled();
  expect(query.mock.calls.map(([op]) => op.op)).toEqual(["limits", "review"]);
});
test("only a previously approved pure module continues while hidden, expiry releases resources", async () => {
  const { bridge, env, release, cancel, query, notice, compute } = setup();
  await bridge.invoke(background.lifecycle(), true);
  const reply = await bridge.invoke(background.start(target, { tag: "not for the hotel" }), true);
  expect(reply).not.toHaveProperty("id");
  env.visible = false;
  bridge.visibility();
  await vi.advanceTimersByTimeAsync(2250);
  expect(await bridge.invoke(background.status(), false)).toEqual({
    phase: "running",
    steps: 3,
    value: { value: { count: 12 } },
  });
  expect(JSON.stringify(query.mock.calls)).not.toContain("not for the hotel");
  await vi.advanceTimersByTimeAsync(7800);
  expect(compute.mock.calls.filter(([op]) => op === "compute.step")).toHaveLength(3);
  expect(compute).toHaveBeenLastCalledWith("compute.cancel", { id: "local" });
  expect(release).toHaveBeenCalledExactlyOnceWith("hidden");
  expect(cancel).toHaveBeenCalledTimes(1);
  env.visible = true;
  bridge.visibility();
  expect(
    notice.mock.calls.filter(([e]) => e.name === "app.lifecycle").map(([e]) => e.value.event),
  ).toEqual(["background", "pause", "foreground", "resume"]);
  expect(bridge.dispose()).toBe(true);
});
test("withdrawal at delivery discards the result and never schedules another step", async () => {
  const { bridge, query, compute, receipt } = setup();
  await bridge.invoke(background.start(target), true);
  query.mockResolvedValueOnce(receipt).mockRejectedValueOnce(Error("CAPABILITY_DISABLED"));
  await vi.advanceTimersByTimeAsync(6000);
  expect(await bridge.invoke(background.status(), false)).toEqual({
    phase: "stopped",
    reason: "BACKGROUND_STOPPED",
    steps: 0,
  });
  expect(compute.mock.calls.filter(([op]) => op === "compute.step")).toHaveLength(1);
});
test("one account stopping or disconnecting does not release another account's job", async () => {
  const a = setup();
  const b = setup();
  await a.bridge.invoke(background.start(target), true);
  await b.bridge.invoke(background.start(target), true);
  await a.bridge.invoke(background.stop(), true);
  await vi.advanceTimersByTimeAsync(50);
  expect(a.release).toHaveBeenCalledTimes(1);
  expect(b.release).not.toHaveBeenCalled();
  b.bridge.lost();
  await vi.advanceTimersByTimeAsync(6000);
  expect(b.compute.mock.calls.filter(([op]) => op === "compute.step")).toHaveLength(1);
  expect(b.release).toHaveBeenCalledTimes(1);
});
test("late approval cannot resume a disposed frontend", async () => {
  const { bridge, approval, compute } = setup();
  approval.mockImplementationOnce(async () => {
    bridge.dispose();
    return true;
  });
  await expect(bridge.invoke(background.start(target), true)).rejects.toThrow("ACCESS_DECLINED");
  expect(compute).not.toHaveBeenCalled();
});
test("shutdown discards an in-flight calculation and leaves no scheduled work", async () => {
  const { bridge, compute, query, notice, release } = setup();
  await bridge.invoke(background.start(target), true);
  compute.mockImplementationOnce(async () => {
    bridge.dispose();
    return { result: { value: { count: 8 } } };
  });
  await vi.advanceTimersByTimeAsync(10000);
  expect(query.mock.calls.map(([item]) => item.op)).toEqual(["review", "start", "step"]);
  expect(release).toHaveBeenCalledTimes(1);
  expect(compute.mock.calls.map(([op]) => op)).toEqual([
    "compute.load",
    "compute.step",
    "compute.cancel",
  ]);
  expect(notice).not.toHaveBeenCalled();
  await expect(bridge.invoke(background.status(), false)).rejects.toThrow("SESSION_CLOSED");
});
test("the Windows host owns continued work only if available and approved", async () => {
  const resident = vi.fn(async () => ({ keep: true, phase: "running" as const, steps: 2 }));
  const { bridge, compute, release, approval } = setup(resident);
  expect(await bridge.invoke(background.limits(target), false)).toMatchObject({
    survivesWindowClose: true,
  });
  await bridge.invoke(background.start(target), true);
  expect(approval).toHaveBeenCalledWith(expect.objectContaining({ keep: true }));
  expect(await bridge.invoke(background.status(), false)).toMatchObject({ steps: 2 });
  bridge.pagehide();
  bridge.dispose(true);
  await vi.advanceTimersByTimeAsync(5000);
  expect(resident).toHaveBeenCalledTimes(4);
  expect(compute).not.toHaveBeenCalled();
  expect(release).not.toHaveBeenCalled();
});
test("a session without host continuation is released on close", async () => {
  const { bridge, release, compute } = setup(async () => ({
    keep: false,
    phase: "inactive",
    steps: 0,
  }));
  await bridge.invoke(background.start(target), true);
  bridge.pagehide();
  bridge.dispose(true);
  expect(release).toHaveBeenCalledTimes(1);
  expect(compute.mock.calls.map(([op]) => op)).toEqual(["compute.load", "compute.cancel"]);
});
