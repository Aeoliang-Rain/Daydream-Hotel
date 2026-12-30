// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { watchWebVisit } from "./webVisit";

const request = vi.fn<typeof fetch>();
const stops: (() => void)[] = [];
const ok = () => new Response(null, { status: 204 });
const packet = (index: number) => JSON.parse(String(request.mock.calls[index]![1]?.body));

beforeEach(() => {
  vi.useFakeTimers();
  request.mockReset().mockResolvedValue(ok());
  vi.stubGlobal("fetch", request);
});

afterEach(() => {
  for (const stop of stops.splice(0)) stop();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

it("registers each tab separately and sends only its own final page ID", async () => {
  const first = watchWebVisit("current", vi.fn());
  const second = watchWebVisit("current", vi.fn());
  stops.push(first, second);
  const [url, options] = request.mock.calls[0]!;
  expect(url).toBe("./client/accounts");
  expect(options).toMatchObject({
    method: "POST",
    credentials: "same-origin",
    redirect: "error",
    keepalive: false,
    headers: { "X-Daydream": "4", "X-Daydream-Context": "current" },
  });
  expect(packet(0)).toEqual({ action: "presence", page: expect.any(String), closing: false });
  expect(packet(0).page).not.toBe(packet(1).page);
  first();
  first();
  expect(packet(2)).toEqual({ ...packet(0), closing: true });
  expect(request.mock.calls[2]![1]?.keepalive).toBe(true);
  await vi.advanceTimersByTimeAsync(30_000);
  expect(request).toHaveBeenCalledTimes(4);
  expect(packet(3)).toEqual(packet(1));
  second();
  await vi.advanceTimersByTimeAsync(60_000);
  expect(request).toHaveBeenCalledTimes(5);
});

it("ignores a delayed reply for the page replaced on back-forward restoration", async () => {
  let answer!: (value: Response) => void;
  request.mockReturnValueOnce(
    new Promise((resolve) => {
      answer = resolve;
    }),
  );
  const changed = vi.fn();
  stops.push(watchWebVisit("current", changed));
  window.dispatchEvent(new Event("pagehide"));
  window.dispatchEvent(new Event("pageshow"));
  expect(packet(1)).toEqual({ ...packet(0), closing: true });
  expect(packet(2).page).not.toBe(packet(0).page);
  answer(new Response(null, { status: 409 }));
  await vi.advanceTimersByTimeAsync(0);
  expect(changed).not.toHaveBeenCalled();
  window.dispatchEvent(new Event("focus"));
  expect(packet(3)).toEqual(packet(2));
});

it.each([401, 409])(
  "stops the old generation on HTTP %s but retries a network failure",
  async (status) => {
    const changed = vi.fn();
    request
      .mockRejectedValueOnce(Error("offline"))
      .mockResolvedValueOnce(new Response(null, { status }));
    stops.push(watchWebVisit("current", changed));
    await vi.advanceTimersByTimeAsync(0);
    expect(changed).not.toHaveBeenCalled();
    document.dispatchEvent(new Event("visibilitychange"));
    await vi.advanceTimersByTimeAsync(0);
    expect(changed).toHaveBeenCalledOnce();
    await vi.advanceTimersByTimeAsync(180_000);
    expect(request).toHaveBeenCalledTimes(2);
  },
);
