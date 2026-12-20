import { afterEach, describe, expect, it, vi } from "vitest";
import { net } from "../../../platform/sdk/src/network";
import { ServerEvents, networkBridge } from "./NetworkIO";

const fake = vi.hoisted(() => ({ call: vi.fn() }));
vi.mock("./connection", () => ({ native: false, rpc: fake.call }));

const identity = {
  dream: "weather",
  version: "0.1.0",
  digest: "digest",
  epoch: 4,
  hostSdkVersion: "0.5.0",
};
const address = "https://203.0.113.12/weather";
const base = {
  provider: "traveler",
  url: address,
  zone: "netPublic",
  method: "GET",
  protocol: "request",
  web: true,
  approval: "verified",
  cleartext: false,
};
function fixture(change: Record<string, unknown> = {}) {
  vi.stubGlobal("location", { origin: "https://hotel.example.test" });
  vi.stubGlobal("window", globalThis);
  const send = vi.fn(async (_url: string, _options: RequestInit) => new Response("clouds"));
  vi.stubGlobal("fetch", send);
  fake.call.mockReset().mockImplementation(async (cmd: string, data: { op?: string }) => {
    if (cmd === "releaseNetwork") return { released: true };
    if (cmd !== "network") throw Error("unexpected local proxy");
    if (data.op === "status" || data.op === "claim") return { ...base, ...change };
    if (data.op === "acquire") return { lease: "private" };
    return { remaining: 1 };
  });
  return send;
}
afterEach(() => vi.unstubAllGlobals());
describe("network isolation", () => {
  it("never dispatches a declined request or unsupported browser route", async () => {
    const send = fixture();
    const request = net.request("weather", "traveler");
    const host = networkBridge(
      identity,
      "main",
      async () => false,
      () => true,
    );
    await expect(host.invoke(request)).rejects.toThrow("NETWORK_CANCELLED");
    expect(send).not.toHaveBeenCalled();
    expect(fake.call).toHaveBeenCalledTimes(1);
    for (const route of [
      { web: false },
      { protocol: "socket" },
      { zone: "netLocal" },
      { protocol: "stream", method: "POST" },
      { cleartext: true },
      { url: "https://hotel.example.test/v2" },
    ]) {
      const blocked = fixture(route);
      await expect(host.invoke(request)).rejects.toThrow("NETWORK_BROWSER_ISOLATION");
      expect(blocked).not.toHaveBeenCalled();
    }
    host.dispose();
  });
  it("uses only the approved endpoint, omits routing headers, cookies and referrer", async () => {
    const send = fixture();
    const host = networkBridge(
      identity,
      "main",
      async () => true,
      () => true,
    );
    const request = net.request("weather", "traveler");
    request.input.url = "https://other.example.test";
    request.input.headers = { "x-route": "secret" };
    const reply = await host.invoke(request);
    expect(reply).toEqual({ done: true, status: 200, text: "clouds" });
    expect(send).toHaveBeenCalledWith(
      address,
      expect.objectContaining({
        method: "GET",
        mode: "cors",
        credentials: "omit",
        headers: {},
        redirect: "error",
        referrer: "",
        referrerPolicy: "no-referrer",
      }),
    );
    expect(
      fake.call.mock.calls.some(
        ([cmd, d]) => cmd === "network" && d.op === "pulse" && d.bytes === 6,
      ),
    ).toBe(true);
    expect(fake.call).toHaveBeenCalledWith("releaseNetwork", { lease: "private" });
    host.dispose();
    await expect(host.invoke(request)).rejects.toThrow("NETWORK_CLOSED");
  });
  it("revalidates delivery and discards buffered data after policy refusal", async () => {
    fixture();
    let live = true;
    const host = networkBridge(
      identity,
      "main",
      async () => true,
      () => live,
    );
    vi.stubGlobal("fetch", async () => {
      live = false;
      return new Response("not visible");
    });
    await expect(host.invoke(net.request("weather", "traveler"))).rejects.toThrow("NETWORK_DENIED");
    expect(fake.call).toHaveBeenCalledWith("releaseNetwork", { lease: "private" });
    host.dispose();
  });
  it("parses SSE across CRLF, UTF-8 and message boundaries without leaking comments", () => {
    const events = new ServerEvents();
    events.push(":heartbeat\r\n\r\nid: wave\r\nevent: forecast\r\ndata: 星");
    expect(events.next()).toBeUndefined();
    events.push("轨\r\ndata: 云鲸\r\n\r");
    expect(events.next()).toBeUndefined();
    events.push("\ndata: 雨\n\n");
    expect(events.next()).toEqual({ id: "wave", event: "forecast", text: "星轨\n云鲸" });
    expect(events.next()).toEqual({ id: "wave", event: "message", text: "雨" });
    expect(() => events.push("!".repeat(26000))).toThrow("NETWORK_MESSAGE_LIMIT");
  });
});
