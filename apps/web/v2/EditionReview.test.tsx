// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, renderHook, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import type { Listing } from "../../../platform/sdk/src/client";
import { useEditionReview } from "./EditionReview";

afterEach(cleanup);
function listing(id: string) {
  return {
    id,
    summary: "",
    slug: id,
    category: "旅行",
    recommended: false,
    published: "2026-01-01",
    rating: null,
    uses: 0,
    online: 0,
    title: "旅途打卡簿",
    version: "0.3.0",
    digest: "b".repeat(64),
    manifest: { sdk: 5 },
  } satisfies Listing;
}
test("only the reviewed dream and changed permission are accepted", async () => {
  const { result, unmount } = renderHook(useEditionReview);
  let first!: Promise<boolean>;
  let second!: Promise<boolean>;
  act(() => {
    first = result.current.request(listing("one"), ["localCompute"]);
    second = result.current.request(listing("two"), ["localState"]);
  });
  expect(await result.current.request(listing("one"), ["localState"])).toBe(false);
  render(result.current.render("one"));
  expect(screen.getByText("运行新版的本机计算模块")).toBeTruthy();
  expect(screen.queryByText("在这台设备上保存梦境数据")).toBeNull();
  fireEvent.click(screen.getByText("同意并打开新版"));
  expect(await first).toBe(true);
  expect(result.current.render("one")).toBeNull();
  unmount();
  expect(await second).toBe(false);
});
test("a superseded approval cannot answer a newer request", async () => {
  const { result } = renderHook(useEditionReview);
  let original!: Promise<boolean>;
  act(() => {
    original = result.current.request(listing("one"), ["read"]);
  });
  const page = render(result.current.render("one"));
  act(() => result.current.cancel("one"));
  expect(await original).toBe(false);
  let newer!: Promise<boolean>;
  act(() => {
    newer = result.current.request(listing("one"), ["localState"]);
  });
  fireEvent.click(screen.getByText("同意并打开新版"));
  page.rerender(result.current.render("one"));
  fireEvent.click(screen.getByText("暂不授权"));
  expect(await newer).toBe(false);
  expect(await result.current.request(listing("one"), ["unknown"])).toBe(false);
});
