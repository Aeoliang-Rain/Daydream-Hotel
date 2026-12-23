// @vitest-environment jsdom
import { expect, test, vi } from "vitest";
import { watchEdition } from "./EditionStream";

const connection = vi.hoisted(() => ({
  hotelReachable: vi.fn<() => boolean>(),
  rpc: vi.fn<
    (_method: string, _data: unknown, _signal: AbortSignal) => Promise<{ ticket: string }>
  >(),
}));
vi.mock("./connection", () => connection);

test("offline dreams keep their account context and subscribe again only on reconnect", async () => {
  const binding = {
    dream: "56ab6998-1760-4af6-b00b-8f6b73d6bad9",
    version: "0.1.0",
    digest: "a".repeat(64),
    epoch: 1,
    sdk: 5,
    manifestVersion: 1,
    protocolVersion: 5,
    hostSdkVersion: "0.5.1",
  };
  // Hold each ticket request open to exercise the disconnect race.
  connection.rpc.mockImplementation(() => new Promise<never>(() => {}));
  connection.hotelReachable.mockReturnValue(false);
  async function change(online: boolean) {
    connection.hotelReachable.mockReturnValue(online);
    window.dispatchEvent(new Event("hotel-connection"));
    await Promise.resolve();
  }
  const stop = watchEdition(binding, vi.fn());
  try {
    await Promise.resolve();
    expect(connection.rpc).not.toHaveBeenCalled();
    await change(true);
    expect(connection.rpc).toHaveBeenCalledTimes(1);
    const [method, data, signal] = connection.rpc.mock.calls[0]!;
    expect(method).toBe("versionChannel");
    expect(data).toEqual({ bindings: [binding] });
    expect(signal.aborted).toBe(false);
    await change(false);
    expect(signal.aborted).toBe(true);
    expect(connection.rpc).toHaveBeenCalledTimes(1);
    await change(true);
    expect(connection.rpc).toHaveBeenCalledTimes(2);
  } finally {
    stop();
  }
  await change(false);
  await change(true);
  expect(connection.rpc.mock.calls[1]![2].aborted).toBe(true);
  expect(connection.rpc).toHaveBeenCalledTimes(2);
});

test("reconnect discards late sockets and a closed sibling in the same update batch", async () => {
  const sockets: TestSocket[] = [];
  class TestSocket {
    constructor() {
      sockets.push(this);
    }
    onopen?: () => void;
    onclose?: () => void;
    onmessage?: (frame: { data: string }) => void;
    send = vi.fn();
    close = vi.fn(() => this.onclose?.());
  }
  const ticket = "9ce80f22-5fc4-4498-859c-c7b9efa37162";
  const a = {
    dream: "56ab6998-1760-4af6-b00b-8f6b73d6bad9",
    version: "0.2.0",
    digest: "1".repeat(64),
    epoch: 3,
    sdk: 5,
    manifestVersion: 1,
    protocolVersion: 5,
    hostSdkVersion: "0.5.1",
  };
  const b = { ...a, dream: ticket, digest: "2".repeat(64) };
  const message = {
    data: JSON.stringify([
      { ...a, state: "UPDATE_REQUIRED" },
      { ...b, state: "VERSION_REVOKED" },
    ]),
  };
  vi.stubGlobal("WebSocket", TestSocket);
  vi.useFakeTimers();
  connection.hotelReachable.mockReturnValue(true);
  connection.rpc.mockReset().mockResolvedValue({ ticket });
  const first = vi.fn(() => stopB());
  const second = vi.fn();
  const stopA = watchEdition(a, first);
  const stopB = watchEdition(b, second);
  try {
    await vi.advanceTimersByTimeAsync(0);
    expect(sockets).toHaveLength(1);
    const old = sockets[0]!;
    old.onopen?.();
    expect(old.send).toHaveBeenCalledExactlyOnceWith(ticket);
    old.close();
    old.onmessage?.(message);
    expect(first).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1000);
    expect(sockets).toHaveLength(2);
    sockets[1]?.onopen?.();
    sockets[1]?.onmessage?.(message);
    expect(first).toHaveBeenCalledOnce();
    expect(second).not.toHaveBeenCalled();
  } finally {
    stopA();
    stopB();
    await vi.advanceTimersByTimeAsync(0);
    vi.useRealTimers();
    vi.unstubAllGlobals();
  }
});
