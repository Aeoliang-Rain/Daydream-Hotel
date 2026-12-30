// @vitest-environment node
// Synthetic positions only. Never import navigator, a WebView or a platform sensor.
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { location } from "../../../platform/sdk/src/location";
import type { Program } from "../../../platform/sdk/src/program";
import { type LocationDriver, locationBridge, position } from "./LocationBridge";

const program = {
  location: [
    {
      layer: "main",
      modes: ["once", "foreground", "background"],
      precision: ["coarse", "precise"],
      purpose: "显示附近的公共车站",
    },
  ],
} as unknown as Program;
const fake = { latitude: 0.0123456, longitude: 0.0123456, accuracy: 3.5, heading: 17.5, speed: 51 };
const once = location.once("coarse");
const front = location.watch({
  mode: "foreground",
  precision: "coarse",
  intervalMs: 1,
  distanceMeters: 100,
});
const back = location.watch({ mode: "background", precision: "precise", intervalMs: 1200 });

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});
async function flush(ms = 0) {
  await vi.advanceTimersByTimeAsync(ms);
}
function setup() {
  const view = { active: true, visible: true, device: true };
  const grant = { allowed: true, automaticDevice: false, locationIntervalMs: 2000, revision: "4" };
  const ui = { stop: () => {}, hidden: vi.fn() };
  let fix: PositionCallback = () => {};
  let error: PositionErrorCallback = () => {};
  const watchPosition = vi.fn(
    (ok: PositionCallback, fail?: PositionErrorCallback | null, _options?: PositionOptions) => {
      fix = ok;
      if (fail) error = fail;
      return 37;
    },
  );
  const clearWatch = vi.fn();
  const event = vi.fn<LocationDriver["event"]>(async () => {});
  const prompt = vi.fn<LocationDriver["prompt"]>(async () => {});
  const policy = vi.fn<LocationDriver["policy"]>(async () => grant);
  const bridge = locationBridge(program, "main", {
    device: () => (view.device ? { watchPosition, clearWatch } : undefined),
    policy,
    foreground: () => view.active,
    available: () => view.visible,
    event,
    prompt,
    indicator: (_task, stop) => {
      ui.stop = stop;
      return ui.hidden;
    },
  });
  return {
    view,
    grant,
    ui,
    watchPosition,
    clearWatch,
    event,
    prompt,
    policy,
    bridge,
    send: (coords = fake) => fix({ coords } as GeolocationPosition),
    deny: () => error({ code: 1 } as GeolocationPositionError),
  };
}
it("exposes only the approximate cell without secondary raw fields or invalid coordinates", () => {
  const coarse = position(fake, "coarse");
  expect(Object.keys(coarse).sort()).toEqual(["accuracy", "latitude", "longitude", "precision"]);
  expect(coarse.latitude).not.toBe(fake.latitude);
  expect(coarse.longitude).not.toBe(fake.longitude);
  expect(coarse.accuracy).toBeGreaterThanOrEqual(10000);
  expect(position({ ...fake, longitude: fake.longitude + 0.001 }, "coarse")).toEqual(coarse);
  expect(() => position({ ...fake, latitude: 91 }, "coarse")).toThrow("LOCATION_UNAVAILABLE");
  expect(position(fake, "precise").latitude).toBe(fake.latitude);
});
it("uses exactly one fix, one confirmation and no position data in probes", async () => {
  const t = setup();
  const pending = t.bridge.invoke(once, true);
  await flush();
  expect(t.watchPosition.mock.calls[0]?.[2]).toMatchObject({
    maximumAge: 0,
    enableHighAccuracy: false,
  });
  t.send();
  expect(await pending).toEqual(position(fake, "coarse"));
  t.send();
  expect(t.clearWatch).toHaveBeenCalledExactlyOnceWith(37);
  expect(t.event).not.toHaveBeenCalled();
  expect(t.ui.hidden).toHaveBeenCalledOnce();
  for (const [probe] of t.policy.mock.calls)
    expect(probe).toEqual({ source: "main", mode: "once", precision: "coarse" });
  await expect(t.bridge.invoke(once, true)).rejects.toThrow("LOCATION_RATE_LIMIT");
  await flush(2100);
  t.prompt.mockRejectedValueOnce(Error("LOCATION_DECLINED"));
  await expect(t.bridge.invoke(front, true)).rejects.toThrow("LOCATION_DECLINED");
  expect(t.prompt).toHaveBeenCalledTimes(2);
  expect(t.watchPosition).toHaveBeenCalledOnce();
});
it("cannot turn a one-shot request into a stream or start via automation or background", async () => {
  const t = setup();
  await expect(t.bridge.invoke({ ...front, input: once.input }, true)).rejects.toThrow(
    "UNDECLARED_OPERATION",
  );
  await expect(t.bridge.invoke(once, false)).rejects.toThrow("FOREGROUND_REQUIRED");
  t.view.active = false;
  await expect(t.bridge.invoke(back, true)).rejects.toThrow("FOREGROUND_REQUIRED");
  expect(t.prompt).not.toHaveBeenCalled();
  expect(t.watchPosition).not.toHaveBeenCalled();
});
it("never upgrades coarse to precise or treats a device opt-in as an OS permission", async () => {
  const t = setup();
  t.grant.automaticDevice = true;
  t.grant.allowed = false;
  await expect(t.bridge.invoke(location.once("precise"), true)).rejects.toThrow("LOCATION_DENIED");
  expect(t.watchPosition).not.toHaveBeenCalled();
  t.grant.allowed = true;
  const pending = t.bridge.invoke(once, true);
  await flush();
  expect(t.prompt).not.toHaveBeenCalled();
  t.deny();
  await expect(pending).rejects.toThrow("LOCATION_DENIED");
  expect(t.clearWatch).toHaveBeenCalledOnce();
});
it("clamps intervals, uses only visible movement, stops foreground on tab switch", async () => {
  const t = setup();
  expect(await t.bridge.invoke(front, true)).toMatchObject({
    intervalMs: 2000,
    distanceMeters: 100,
  });
  t.send();
  await flush(800);
  t.send({ ...fake, latitude: 1 });
  await flush(1200);
  t.send({ ...fake, latitude: fake.latitude + 0.001 });
  await flush();
  expect(t.event).toHaveBeenCalledOnce();
  t.send({ ...fake, latitude: 1 });
  await flush();
  expect(t.event).toHaveBeenCalledTimes(2);
  t.view.active = false;
  t.bridge.tick();
  t.send();
  await flush(5000);
  expect(t.event).toHaveBeenCalledTimes(3);
  expect(t.event.mock.calls.at(-1)?.[0]).toMatchObject({
    name: "location.stopped",
    value: { reason: "FOREGROUND_REQUIRED" },
  });
  expect(t.clearWatch).toHaveBeenCalledOnce();
});
it("continues only an explicitly approved in-hotel watch and stops at page hide", async () => {
  const t = setup();
  t.grant.automaticDevice = true;
  await t.bridge.invoke(back, true);
  expect(t.prompt).toHaveBeenCalledOnce();
  t.view.active = false;
  t.send();
  await flush();
  expect(t.event.mock.calls[0]?.[0]).toMatchObject({
    name: "location.position",
    value: { fix: { latitude: fake.latitude } },
  });
  t.view.visible = false;
  t.bridge.tick();
  expect(t.clearWatch).toHaveBeenCalledOnce();
  t.send();
  await flush();
  expect(t.event).toHaveBeenCalledTimes(2);
});
it.each(["scope", "device", "revision"] as const)(
  "revokes a silent active watch when %s changes despite no new samples",
  async (kind) => {
    const t = setup();
    t.grant.automaticDevice = true;
    await t.bridge.invoke(front, true);
    if (kind === "scope") t.grant.allowed = false;
    else if (kind === "device") t.grant.automaticDevice = false;
    else t.grant.revision = "5";
    await flush(5500);
    expect(t.clearWatch).toHaveBeenCalledOnce();
    expect(t.ui.hidden).toHaveBeenCalledOnce();
  },
);
it("ends both system and guest subscriptions via the host stop control or session exit", async () => {
  const t = setup();
  await t.bridge.invoke(back, true);
  t.ui.stop();
  t.send();
  await flush();
  expect(t.clearWatch).toHaveBeenCalledOnce();
  await t.bridge.invoke(back, true);
  expect(t.prompt).toHaveBeenCalledTimes(2);
  t.bridge.dispose();
  t.send();
  await flush();
  expect(t.clearWatch).toHaveBeenCalledTimes(2);
  expect(t.event).toHaveBeenCalledOnce();
});
it("fails closed for unsupported devices and advertises the system background limitation", async () => {
  const t = setup();
  t.view.device = false;
  const status = await t.bridge.invoke(location.status("background", "precise"), true);
  expect(status).toMatchObject({
    available: false,
    minimumIntervalMs: 2000,
    systemBackground: false,
  });
  expect(status).toHaveProperty("background", "visibleHotelOnly");
  await expect(t.bridge.invoke(front, true)).rejects.toThrow("DEVICE_UNSUPPORTED");
  expect(t.prompt).not.toHaveBeenCalled();
});
it("stops on an unanswered policy renewal", async () => {
  const t = setup();
  await t.bridge.invoke(front, true);
  t.policy.mockImplementationOnce(() => new Promise(() => {}));
  await flush(12200);
  expect(t.clearWatch).toHaveBeenCalledOnce();
});

it("drops a sample if the account changes while authorization is in flight", async () => {
  const t = setup();
  await t.bridge.invoke(front, true);
  let release = () => {};
  t.policy.mockImplementationOnce(async () => {
    await new Promise<void>((ok) => {
      release = ok;
    });
    return t.grant;
  });
  t.send();
  await flush();
  t.view.visible = false;
  t.bridge.dispose();
  release();
  await flush();
  expect(t.event).not.toHaveBeenCalled();
  expect(t.clearWatch).toHaveBeenCalledOnce();
});
it("does not track after a refused system permission and late sensor callback", async () => {
  const t = setup();
  await t.bridge.invoke(front, true);
  t.deny();
  t.send();
  await flush();
  expect(t.event).toHaveBeenCalledTimes(1);
  expect(t.event.mock.calls[0]?.[0]).toMatchObject({
    name: "location.stopped",
    value: { reason: "LOCATION_DENIED" },
  });
});

it.each(["hotel-device-revoked", "hotel-stop-location"])(
  "immediately releases a pre-approved stream on %s",
  async (type) => {
    vi.stubGlobal("window", new EventTarget());
    vi.stubGlobal("document", new EventTarget());
    const t = setup();
    t.grant.automaticDevice = true;
    await t.bridge.invoke(front, true);
    window.dispatchEvent(new Event(type));
    expect(t.clearWatch).toHaveBeenCalledExactlyOnceWith(37);
    expect(t.ui.hidden).toHaveBeenCalledOnce();
  },
);

it("asks separately for precise fixes even when coarse positioning is preapproved", async () => {
  const t = setup();
  t.grant.automaticDevice = true;
  t.prompt.mockRejectedValueOnce(Error("LOCATION_DECLINED"));
  await expect(t.bridge.invoke(location.once("precise"), true)).rejects.toThrow(
    "LOCATION_DECLINED",
  );
  expect(t.watchPosition).not.toHaveBeenCalled();
  expect(t.prompt).toHaveBeenCalledOnce();
});
it("keeps the active coarse watch through unrelated revocations", async () => {
  vi.stubGlobal("window", new EventTarget());
  vi.stubGlobal("document", new EventTarget());
  const t = setup();
  t.grant.automaticDevice = true;
  await t.bridge.invoke(front, true, "from-module");
  const revoke = (...revoked: string[]) =>
    window.dispatchEvent(new CustomEvent("hotel-device-revoked", { detail: { revoked } }));
  revoke("notifications", "singleLocation");
  expect(t.clearWatch).not.toHaveBeenCalled();
  expect(t.policy.mock.calls[0]?.[2]?.dreamCall).toBe("from-module");
  expect(t.policy.mock.calls[1]?.[2]?.deviceSession).toBe(t.policy.mock.calls[0]?.[2]?.startDevice);
  revoke("continuousLocation");
  expect(t.clearWatch).toHaveBeenCalledExactlyOnceWith(37);
});
