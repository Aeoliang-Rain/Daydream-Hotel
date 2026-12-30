// @vitest-environment jsdom
import { cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Listing } from "../../../platform/sdk/src/client";
import type { Environment } from "../../../platform/sdk/src/index";
import { readHostPolicy, useShelfPolicies } from "./ShelfPolicies";

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock("./connection", () => ({ rpc: request }));
afterEach(() => {
  cleanup();
  request.mockReset();
});
const env = { platform: "web", device: "desktop", backend: "browser" } as Environment;
const item = (id: string, required = ["read"]): Listing => ({
  id,
  title: id,
  summary: "测试",
  slug: id,
  category: "旅行",
  published: "2026-01-01",
  online: 0,
  uses: 0,
  recommended: false,
  rating: null,
  version: "1.0.0",
  digest: id,
  manifest: { requirements: { required } },
});

it("loads at most four mandatory checks, aborts obsolete pages and ignores unrelated rerenders", async () => {
  const signals: AbortSignal[] = [];
  request.mockImplementation(
    (_command: string, { dream }: { dream: string }, signal: AbortSignal) => {
      if (dream === "next") return Promise.resolve({ available: ["read"] });
      signals.push(signal);
      return new Promise((resolve) =>
        signal.addEventListener("abort", () => resolve({ available: ["read"] })),
      );
    },
  );
  const previous = ["a", "b", "c", "d", "e", "f"].map((id) => item(id));
  const hook = renderHook((items: Listing[]) => useShelfPolicies(items, env), {
    initialProps: previous,
  });
  await waitFor(() => expect(signals).toHaveLength(4));
  hook.rerender(previous.map((e) => ({ ...e })));
  expect(request).toHaveBeenCalledTimes(4);
  const current = [item("next"), item("optional", [])];
  hook.rerender(current);
  await waitFor(() => expect(hook.result.current.get("next")?.available).toEqual(["read"]));
  expect(signals.every((s) => s.aborted)).toBe(true);
  expect(request).toHaveBeenCalledTimes(5);
  expect([...hook.result.current.keys()]).toEqual(["next"]);
  hook.rerender(current.map((e) => ({ ...e, digest: "changed" })));
  await waitFor(() => expect(request).toHaveBeenCalledTimes(6));
});

it("fails closed on malformed policy data and distinguishes an empty capability list", async () => {
  request.mockResolvedValueOnce({ available: [null] }).mockResolvedValueOnce({ available: [] });
  await expect(readHostPolicy("a")).rejects.toThrow("CAPABILITIES_UNAVAILABLE");
  expect((await readHostPolicy("a")).available).toEqual([]);
});
