import { afterEach, describe, expect, it, vi } from "vitest";
import { net } from "../../../platform/sdk/src/network";
import { ServerEvents, networkBridge } from "./NetworkIO";

const fake = vi.hoisted(() => ({ call: vi.fn(), native: false }));
vi.mock("./connection", () => ({
  get native() {
    return fake.native;
  },
  rpc: fake.call,
}));

const identity = {
  dream: "weather",
  version: "0.1.0",
  digest: "digest",
  epoch: 4,
  hostSdkVersion: "0.5.1",
};
const binding = () => ({ session: "current", channel: "local-channel" });
const address = "https://1.1.1.1/weather";
const base = {
  service: "weather",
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
  fake.native = false;
  vi.stubGlobal("location", { origin: "https://hotel.example.test" });
  vi.stubGlobal("window", globalThis);
  const send = vi.fn(async (_url: string, _options: RequestInit) => new Response("clouds"));
  vi.stubGlobal("fetch", send);
  fake.call.mockReset().mockImplementation(async (cmd: string, data: { op?: string }) => {
    if (cmd === "releaseNetwork") return { released: true };
    if (cmd !== "network") throw Error("unexpected local proxy");
    if (data.op === "status" || data.op === "claim") return { ...base, ...change };
    if (data.op === "acquire") return { lease: "private", channel: "public-channel" };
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
      binding,
      () => false,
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
      { url: "https://127.0.0.1/local" },
      { url: "https://192.168.1.1/station" },
      { url: "https://[::1]/v2" },
      { url: "https://test:pw@1.1.1.1/station" },
      { url: "https://1.1.1.1/station?token=1" },
      { url: "https://example.org/station" },
      { url: "http://1.1.1.1/station" },
      { url: "https://[2001:db8::1]/v2" },
      { url: "not a URL" },
      { method: "DELETE" },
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
      binding,
      () => false,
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
        ([cmd, d]) =>
          cmd === "network" &&
          d.op === "deliver" &&
          d.bytes === 6 &&
          d.channel === "public-channel",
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
      binding,
      () => false,
    );
    vi.stubGlobal("fetch", async () => {
      live = false;
      return new Response("not visible");
    });
    await expect(host.invoke(net.request("weather", "traveler"))).rejects.toThrow("NETWORK_DENIED");
    expect(fake.call).toHaveBeenCalledWith("releaseNetwork", { lease: "private" });
    host.dispose();
  });
  it("approves only the same target during this run and asks again after a link change", async () => {
    const link = new EventTarget();
    vi.stubGlobal("navigator", { connection: link });
    const mutable = { approval: "initial" };
    const send = fixture(mutable);
    const ask = vi.fn(async () => true);
    let active = "run-A";
    const host = networkBridge(
      identity,
      "main",
      ask,
      () => true,
      () => ({ ...binding(), session: active }),
      () => false,
    );
    const request = () => host.invoke(net.request("weather", "traveler"));
    await request();
    await request();
    expect(ask).toHaveBeenCalledTimes(1);
    mutable.approval = "updated-endpoint";
    await request();
    expect(ask).toHaveBeenCalledTimes(2);
    link.dispatchEvent(new Event("change"));
    await request();
    expect(ask).toHaveBeenCalledTimes(3);
    active = "run-B";
    await request();
    expect(ask).toHaveBeenCalledTimes(4);
    expect(send).toHaveBeenCalledTimes(5);
    host.dispose();
  });
  it("does not turn a login preapproval into a persistent target grant", async () => {
    fixture();
    let preselected = true;
    const ask = vi.fn(async () => true);
    const host = networkBridge(
      identity,
      "main",
      ask,
      () => true,
      binding,
      () => preselected,
    );
    await host.invoke(net.request("weather", "traveler"));
    expect(ask).not.toHaveBeenCalled();
    preselected = false;
    await host.invoke(net.request("weather", "traveler"));
    expect(ask).toHaveBeenCalledOnce();
    host.dispose();
  });
  it("stops only preset-dependent live and pending requests when login permission is removed", async () => {
    const send = fixture({ protocol: "stream" });
    const target = new EventTarget();
    vi.stubGlobal("window", Object.assign(target, { setTimeout, clearTimeout }));
    let preset = true;
    const ask = vi.fn(async () => true);
    const host = networkBridge(
      identity,
      "main",
      ask,
      () => true,
      binding,
      () => preset,
    );
    const request = () => host.invoke(net.request("weather", "traveler"));
    const revoke = () => {
      preset = false;
      target.dispatchEvent(new Event("hotel-device-revoked"));
    };
    send.mockImplementationOnce(async (_url, opts) => {
      revoke();
      expect(opts.signal?.aborted).toBe(true);
      return new Response("not delivered");
    });
    await expect(request()).rejects.toThrow("NETWORK_DENIED");
    preset = true;
    await request();
    revoke();
    await expect(host.invoke(net.read("public-channel"))).rejects.toThrow("NETWORK_CLOSED");
    await request();
    expect(ask).toHaveBeenCalledOnce();
    revoke();
    expect(await host.invoke(net.read("public-channel"))).toMatchObject({ text: "clouds" });
    host.dispose();
  });
  it("blocks stale target claims and does not transfer an approval across a network switch", async () => {
    const link = new EventTarget();
    vi.stubGlobal("navigator", { connection: link });
    const send = fixture();
    const host = networkBridge(
      identity,
      "main",
      async () => {
        link.dispatchEvent(new Event("change"));
        return true;
      },
      () => true,
      binding,
      () => false,
    );
    await expect(host.invoke(net.request("weather", "traveler"))).rejects.toThrow(
      "NETWORK_CANCELLED",
    );
    host.dispose();
    const second = networkBridge(
      identity,
      "main",
      async () => true,
      () => true,
      binding,
      () => false,
    );
    fake.call
      .mockResolvedValueOnce(base)
      .mockResolvedValueOnce({ lease: "private", channel: "public-channel" })
      .mockResolvedValueOnce({ ...base, url: "https://1.1.1.2/weather" });
    await expect(second.invoke(net.request("weather", "traveler"))).rejects.toThrow(
      "NETWORK_BROWSER_ISOLATION",
    );
    expect(send).not.toHaveBeenCalled();
    second.dispose();
  });
  it("closes a live stream when a network change is observed", async () => {
    const link = new EventTarget();
    vi.stubGlobal("navigator", { connection: link });
    fixture({ protocol: "stream" });
    const host = networkBridge(
      identity,
      "main",
      async () => true,
      () => true,
      binding,
      () => false,
    );
    const result = await host.invoke(net.request("weather", "traveler"));
    expect(result).toEqual({ channel: "public-channel" });
    link.dispatchEvent(new Event("change"));
    await expect(host.invoke(net.read("public-channel"))).rejects.toThrow("NETWORK_CLOSED");
    expect(fake.call.mock.calls.filter(([cmd]) => cmd === "releaseNetwork")).toHaveLength(1);
    host.dispose();
  });
  it("renews only the verified run and omits the foreground call from heartbeats", async () => {
    fixture({ protocol: "stream" });
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const context = { ...identity, dreamCall: "one-foreground-call" };
    const host = networkBridge(
      context,
      "main",
      async () => true,
      () => true,
      binding,
      () => false,
    );
    try {
      await host.invoke(net.request("weather", "traveler"));
      context.dreamCall = "unrelated-call";
      await vi.advanceTimersByTimeAsync(1600);
      const heartbeat = fake.call.mock.calls.find(([, data]) => data.op === "pulse")?.[1];
      expect(heartbeat).toMatchObject({
        dream: "weather",
        source: "main",
        localSession: "current",
        localChannel: "local-channel",
        lease: "private",
        channel: "public-channel",
        bytes: 0,
      });
      expect(heartbeat).not.toHaveProperty("dreamCall");
    } finally {
      host.dispose();
      vi.useRealTimers();
    }
  });
  it("checks the live lease even when the next SSE event is already buffered", async () => {
    fixture({ protocol: "sse" });
    vi.stubGlobal(
      "fetch",
      async () =>
        new Response("data: first\n\ndata: next\n\n", {
          headers: { "Content-Type": "text/event-stream" },
        }),
    );
    const host = networkBridge(
      identity,
      "main",
      async () => true,
      () => true,
      binding,
      () => false,
    );
    try {
      await host.invoke(net.request("weather", "traveler"));
      expect(await host.invoke(net.read("public-channel"))).toMatchObject({ text: "first" });
      fake.call.mockRejectedValueOnce(Error("NETWORK_LEASE_EXPIRED"));
      await expect(host.invoke(net.read("public-channel"))).rejects.toThrow(
        "NETWORK_LEASE_EXPIRED",
      );
      await expect(host.invoke(net.read("public-channel"))).rejects.toThrow("NETWORK_CLOSED");
    } finally {
      host.dispose();
    }
  });
  it("forwards the current local module proof to native IO, never to background cleanup", async () => {
    const send = fixture();
    fake.native = true;
    const context = { ...identity, dreamCall: "open-ticket" };
    const ask = vi.fn(async () => false);
    const host = networkBridge(
      context,
      "main",
      ask,
      () => true,
      binding,
      () => false,
    );
    fake.call
      .mockResolvedValueOnce({ channel: "native-id", protocol: "socket" })
      .mockResolvedValueOnce({ written: true })
      .mockResolvedValueOnce({ text: "reply" });
    await host.invoke(net.request("weather", "traveler"));
    context.dreamCall = "write-ticket";
    await host.invoke(net.write("native-id", "message"));
    context.dreamCall = "read-ticket";
    await host.invoke(net.read("native-id"));
    host.dispose();
    expect(send).not.toHaveBeenCalled();
    expect(ask).not.toHaveBeenCalled();
    expect(
      fake.call.mock.calls.map(([cmd, data]) => [
        cmd,
        data.operation,
        data.dreamCall,
        data.localSession,
      ]),
    ).toEqual([
      ["netIO", "open", "open-ticket", "current"],
      ["netIO", "write", "write-ticket", "current"],
      ["netIO", "read", "read-ticket", "current"],
      ["netIO", "close", undefined, undefined],
    ]);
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
