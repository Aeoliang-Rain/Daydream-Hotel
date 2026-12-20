// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { Background } from "./view";

const { player, sky, defer } = vi.hoisted(() => {
  const player = { play: vi.fn(), dispose: vi.fn(), theme: vi.fn() };
  return {
    player,
    sky: vi.fn((_canvas: HTMLCanvasElement, _night: boolean) => player),
    defer: vi.fn((_mobile: boolean, _start: () => void) => vi.fn()),
  };
});
vi.mock("./connection", () => ({ hostPlatform: "windows" }));
vi.mock("./ArrivalLoad", () => ({ afterFormPaint: defer }));
vi.mock("./scene", () => ({ sky }));

const container = document.createElement("div");
let root: ReturnType<typeof createRoot>;
let reduced: MediaQueryList;
function render(motion: string, night = false) {
  act(() => root.render(<Background night={night} motion={motion} />));
}
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  reduced = Object.assign(new EventTarget(), { matches: false }) as MediaQueryList;
  vi.stubGlobal("matchMedia", () => reduced);
  document.body.appendChild(container);
  root = createRoot(container);
});
afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});
it("uses the latest theme while loading and reuses the live renderer when paused", async () => {
  render("play");
  const canvas = container.querySelector("canvas");
  render("play", true);
  expect(defer).toHaveBeenCalledTimes(1);
  defer.mock.calls[0]?.[1]();
  await vi.waitFor(() => expect(sky).toHaveBeenCalledTimes(1));
  expect(sky.mock.calls[0]?.slice(0, 2)).toEqual([canvas, true]);
  for (let i = 0; i < 10; i++) render("pause", i % 2 === 1);
  expect(player.theme).toHaveBeenLastCalledWith(true);
  expect(player.play).toHaveBeenLastCalledWith(false);
  expect(defer).toHaveBeenCalledTimes(1);
  expect(player.dispose).not.toHaveBeenCalled();
  render("off");
  expect(player.dispose).toHaveBeenCalledExactlyOnceWith(true);
  expect(container.querySelector("canvas")).not.toBe(canvas);
  render("play");
  expect(defer).toHaveBeenCalledTimes(2);
});
it("cancels deferred work and ignores a late callback after motion was disabled", () => {
  render("play");
  render("off");
  expect(defer.mock.results[0]?.value).toHaveBeenCalledOnce();
  defer.mock.calls[0]?.[1]();
  expect(sky).not.toHaveBeenCalled();
});
it("does not schedule a scene while reduced motion is active", () => {
  Object.assign(reduced, { matches: true });
  render("play");
  render("play", true);
  expect(defer).not.toHaveBeenCalled();
  Object.assign(reduced, { matches: false });
  reduced.dispatchEvent(new Event("change"));
  expect(defer).toHaveBeenCalledTimes(1);
});
