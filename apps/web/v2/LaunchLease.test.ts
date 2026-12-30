// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { rpc } from "../../../platform/sdk/src/client";
import { reserve } from "./launch";

vi.mock("./connection", () => ({ desktopTarget: "", native: false }));
const signal = vi.fn();
class Channel {
  onmessage?: (e: MessageEvent) => void;
  postMessage = signal;
  close = vi.fn();
}

beforeEach(() => {
  vi.stubGlobal("BroadcastChannel", Channel);
  signal.mockReset();
});
afterEach(() => vi.unstubAllGlobals());

it("focuses one lease for each account and dream, even when closing a stale lease", async () => {
  const focus = vi.fn();
  const locks = new Set<string>();
  const request = vi.fn(async (name: string, options, acquire) => {
    expect(options).toEqual({ ifAvailable: true });
    if (locks.has(name)) return acquire(null);
    locks.add(name);
    await acquire({});
    locks.delete(name);
  });
  vi.stubGlobal("navigator", { locks: { request } });
  const first = await reserve("account", "a", focus);
  const other = await reserve("account", "b", vi.fn());
  const second = await reserve("another", "a", vi.fn());
  expect(first && other && second).toBeTruthy();
  expect(await reserve("account", "a", vi.fn())).toBeNull();
  expect(focus).toHaveBeenCalledOnce();
  expect(request).toHaveBeenCalledTimes(3);
  first?.release();
  await Promise.resolve();
  const again = await reserve("account", "a", focus);
  expect(again).toBeTruthy();
  first?.release();
  expect(await reserve("account", "a", vi.fn())).toBeNull();
  expect(focus).toHaveBeenCalledTimes(2);
  for (const lease of [again, other, second]) lease?.release();
  await Promise.resolve();
  expect(locks.size).toBe(0);
});

it("asks an existing document to focus and never starts a replacement on missing locks", async () => {
  vi.stubGlobal("navigator", {
    locks: {
      request: (_key: string, _options: unknown, enter: (lock: null) => void) =>
        Promise.resolve(enter(null)),
    },
  });
  expect(await reserve("scope", "remote", vi.fn())).toBeNull();
  expect(signal).toHaveBeenCalledWith("focus");
  vi.stubGlobal("navigator", {});
  await expect(reserve("scope", "remote", vi.fn())).rejects.toThrow("LOCKS_UNAVAILABLE");
});

it("keeps a small compatibility close request alive on page exit only", async () => {
  const fetcher = vi.fn().mockImplementation(async () => new Response("{}"));
  vi.stubGlobal("fetch", fetcher);
  await rpc("close", { dream: "a", session: "viewer" });
  await rpc("catalog", { limit: 1 });
  expect(fetcher.mock.calls[0]?.[1]).toMatchObject({ keepalive: true });
  expect(fetcher.mock.calls[1]?.[1]?.keepalive).toBeFalsy();
  expect(JSON.parse(fetcher.mock.calls[0]?.[1].body).data.session).toBe("viewer");
});
