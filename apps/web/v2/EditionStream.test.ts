// @vitest-environment jsdom
import { expect, test, vi } from "vitest";
import { listenEditions, watchEdition } from "./EditionStream";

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
    hostSdkVersion: "0.7.0",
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
    hostSdkVersion: "0.7.0",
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

test("temporary edition failures back off with jitter and signed-out sessions stop", async () => {
  const binding = {
    dream: crypto.randomUUID(),
    version: "0.1.0",
    digest: "a".repeat(64),
    epoch: 1,
    sdk: 5,
    manifestVersion: 1,
    protocolVersion: 5,
    hostSdkVersion: "0.7.0",
  };
  vi.useFakeTimers();
  const random = vi.spyOn(Math, "random").mockReturnValue(0.5);
  connection.hotelReachable.mockReturnValue(true);
  connection.rpc
    .mockReset()
    .mockRejectedValueOnce(Error("UPSTREAM_UNAVAILABLE"))
    .mockRejectedValueOnce(Error("REQUEST_TIMEOUT"))
    .mockRejectedValue(Error("SIGNED_OUT"));
  const stop = listenEditions([{ binding, receive: vi.fn() }]);
  try {
    await vi.advanceTimersByTimeAsync(749);
    expect(connection.rpc).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(connection.rpc).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(1499);
    expect(connection.rpc).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(connection.rpc).toHaveBeenCalledTimes(3);
    expect(connection.rpc.mock.calls[2]?.[2].aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(60000);
    expect(connection.rpc).toHaveBeenCalledTimes(3);
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    stop();
    random.mockRestore();
    vi.useRealTimers();
  }
});

test("a denied subscription retires independently and a policy close does not retry", async () => {
  const sockets: TestSocket[] = [];
  class TestSocket {
    constructor() {
      sockets.push(this);
    }
    onclose?: (event: { code: number }) => void;
    onmessage?: (frame: { data: string }) => void;
    close = vi.fn(() => this.onclose?.({ code: 1000 }));
  }
  const first = {
    dream: crypto.randomUUID(),
    version: "0.1.0",
    digest: "b".repeat(64),
    epoch: 1,
    sdk: 5,
    manifestVersion: 1,
    protocolVersion: 5,
    hostSdkVersion: "0.7.0",
  };
  const second = { ...first, dream: crypto.randomUUID(), digest: "c".repeat(64) };
  vi.stubGlobal("WebSocket", TestSocket);
  vi.useFakeTimers();
  connection.hotelReachable.mockReturnValue(true);
  connection.rpc.mockReset().mockResolvedValue({ ticket: crypto.randomUUID() });
  const denied = vi.fn();
  const active = vi.fn();
  const stop1 = watchEdition(first, denied);
  const stop2 = watchEdition(second, active);
  try {
    await vi.advanceTimersByTimeAsync(0);
    const snapshot = {
      data: JSON.stringify([
        { ...first, state: "DENIED", reason: "POLICY_DENIED" },
        { ...second, state: "CURRENT" },
      ]),
    };
    sockets[0]?.onmessage?.(snapshot);
    await vi.advanceTimersByTimeAsync(0);
    expect(denied).toHaveBeenCalledOnce();
    expect(active).toHaveBeenCalledOnce();
    expect(connection.rpc.mock.calls[1]?.[1]).toEqual({ bindings: [second] });
    expect(sockets).toHaveLength(2);
    sockets[1]?.onclose?.({ code: 1008 });
    await vi.advanceTimersByTimeAsync(60000);
    expect(sockets).toHaveLength(2);
  } finally {
    stop1();
    stop2();
    await vi.advanceTimersByTimeAsync(0);
    vi.useRealTimers();
    vi.unstubAllGlobals();
  }
});
