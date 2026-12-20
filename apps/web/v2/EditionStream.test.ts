// @vitest-environment jsdom
import { expect, test, vi } from "vitest";
import { watchEdition } from "./EditionStream";

const connection = vi.hoisted(() => ({
  hotelReachable: vi.fn<() => boolean>(),
  rpc: vi.fn<(_method: string, _data: unknown, _signal: AbortSignal) => Promise<never>>(),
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
    hostSdkVersion: "0.5.0",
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
