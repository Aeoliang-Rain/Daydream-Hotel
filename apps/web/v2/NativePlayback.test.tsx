// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { useNativePlayback } from "./NativePlayback";

const local = vi.hoisted(() => ({
  post: vi.fn(),
  sendPlayback: vi.fn(),
  windowsClient: true,
  visit: undefined as undefined | ((signal: AbortSignal) => Promise<unknown>),
}));
vi.mock("./connection", () => local);
vi.mock("./useVisiblePoll", () => ({
  useVisiblePoll: (visit: typeof local.visit) => {
    local.visit = visit;
  },
}));

let deck: ReturnType<typeof useNativePlayback>;
function Panel() {
  deck = useNativePlayback("dream", true);
  return deck.controls;
}
const choose = () =>
  deck.selectTrack({ size: 4, arrayBuffer: async () => new ArrayBuffer(4) } as File);
async function poll() {
  await act(async () => {
    await local.visit?.(new AbortController().signal);
  });
}
beforeEach(() => {
  local.post.mockResolvedValue({ available: true, playing: false });
  vi.stubGlobal(
    "OfflineAudioContext",
    class {
      async decodeAudioData() {
        return { numberOfChannels: 1, length: 1, getChannelData: () => new Float32Array(1) };
      }
    },
  );
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

it("requires another user selection after one playback, stop, file change or loss of permission", async () => {
  const panel = render(<Panel />);
  choose();
  await poll();
  const once = () => screen.getByRole("checkbox");
  expect((once() as HTMLInputElement).checked).toBe(false);
  expect(await deck.prepare.current()).toBeUndefined();
  fireEvent.click(once());
  await act(async () => {
    const pcm = await deck.prepare.current();
    expect(pcm?.byteLength).toBe(4);
    if (pcm) await deck.transfer.current("dream", "one-output", pcm);
  });
  expect(local.sendPlayback).toHaveBeenCalledTimes(1);
  expect(await deck.prepare.current()).toBeUndefined();
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "停止本机播放" }));
  });
  expect(local.post).toHaveBeenCalledWith("playback", { op: "stop", dream: "dream" });
  expect((once() as HTMLInputElement).checked).toBe(false);
  fireEvent.click(once());
  act(choose);
  panel.rerender(<Panel />);
  expect(await deck.prepare.current()).toBeUndefined();
  fireEvent.click(once());
  local.post.mockResolvedValueOnce({ available: false, playing: false });
  await poll();
  expect(screen.queryByRole("checkbox")).toBeNull();
  expect(await deck.prepare.current()).toBeUndefined();
  expect(local.sendPlayback).toHaveBeenCalledTimes(1);
});
