// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, renderHook, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import type { Listing } from "../../../platform/sdk/src/client";
import { useEditionReview } from "./EditionReview";

vi.mock("./LegalView", () => ({
  AgreementPanel: ({
    dream,
    digest,
    onReady,
  }: {
    dream: string;
    digest: string;
    onReady: (accepted: boolean) => void;
  }) => (
    <button type="button" onClick={() => onReady(true)}>
      {dream}@{digest}
    </button>
  ),
}));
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
    version: "0.3.1",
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

test("a cancelled agreement cannot approve later permissions or a replacement package", async () => {
  const { result } = renderHook(useEditionReview);
  const first = listing("trip");
  const next = { ...first, digest: "c".repeat(64) };
  let agreement!: Promise<boolean>;
  act(() => {
    agreement = result.current.terms(first);
  });
  const page = render(result.current.render("trip"));
  expect(screen.queryByText("同意并打开新版")).toBeNull();
  fireEvent.click(screen.getByText("暂不接受"));
  expect(await agreement).toBe(false);
  let current!: Promise<boolean>;
  act(() => {
    current = result.current.terms(next);
  });
  fireEvent.click(screen.getByText(["trip", first.digest].join("@")));
  page.rerender(result.current.render("trip"));
  fireEvent.click(screen.getByText(["trip", next.digest].join("@")));
  expect(await current).toBe(true);
  let grants!: Promise<boolean>;
  act(() => {
    grants = result.current.request(next, ["localCompute"], ["diary"]);
  });
  page.rerender(result.current.render("trip"));
  expect(screen.getByText(/需复核的本机模块.*diary/)).toBeTruthy();
  expect(screen.getByText(/仅在本次运行有效/)).toBeTruthy();
  fireEvent.click(screen.getByText("暂不授权"));
  expect(await grants).toBe(false);
});

test("an independent window opens only in a confirmed gesture on a live review", async () => {
  const { result } = renderHook(useEditionReview);
  const open = vi.fn(() => true);
  let pending!: Promise<boolean>;
  act(() => {
    pending = result.current.openWindow(listing("trip"), open);
  });
  const page = render(result.current.render("trip"));
  act(() => result.current.cancel("trip"));
  fireEvent.click(screen.getByText("打开独立窗口"));
  expect(await pending).toBe(false);
  expect(open).not.toHaveBeenCalled();
  act(() => {
    pending = result.current.openWindow(listing("trip"), open);
  });
  page.rerender(result.current.render("trip"));
  fireEvent.click(screen.getByText("打开独立窗口"));
  expect(await pending).toBe(true);
  expect(open).toHaveBeenCalledOnce();
});
