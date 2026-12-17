import { describe, expect, it, vi } from "vitest";
import type { Environment } from "../../../platform/sdk/src/index";
import { afterFormPaint } from "./ArrivalLoad";
import { layoutFor, projection } from "./EnvironmentPreview";

const host: Environment = {
  device: "desktop",
  platform: "web",
  layout: layoutFor(415),
  width: 415,
  height: 687,
  orientation: "portrait",
  mode: "split",
  visible: true,
  stage: "debug",
  input: ["pointer"],
  density: "compact",
  deviceOnline: false,
  hotelReachable: false,
  safeArea: { left: 1, top: 0, bottom: 0, right: 0 },
  capsule: { x: 296, y: 14, width: 108, height: 44 },
};
function simulated(query: string, notch = false) {
  return projection(host, new URLSearchParams(query), notch);
}
describe("debug presentation", () => {
  it("narrow desktop can use a phone-sized content layout without impersonating a phone", () => {
    expect(simulated("").effectiveEnvironment).toEqual(host);
    expect([host.device, host.layout]).toEqual(["desktop", "phone"]);
    expect([layoutFor(590), layoutFor(1340)]).toEqual(["tablet", "desktop"]);
  });
  it("does not grant native powers, restore a connection or expose unrelated query fields", () => {
    const query =
      "platform=android&native=1&stage=live&visible=0&deviceOnline=1&hotelReachable=1&layout=other&input=other&mode=other&account=unknown&capabilities=all&limits=all";
    expect(simulated(query).effectiveEnvironment).toEqual(host);
    expect(simulated(`${query}&size=manual`).effectiveEnvironment).toEqual({
      ...host,
      stage: "simulation",
    });
  });
  it.each(["fullscreen", "split", "window"])(
    "keeps real geometry and capabilities during forced %s",
    (mode) => {
      const result = simulated(
        `layout=phone&content=tablet&mode=${mode}&input=mixed&density=compact&platform=windows&deviceOnline=1`,
        true,
      );
      expect(result.actualEnvironment).toEqual(host);
      expect(result.effectiveEnvironment).toEqual({
        ...host,
        mode,
        stage: "simulation",
        device: "phone",
        layout: "tablet",
        input: ["touch", "pointer", "pen"],
        density: "compact",
        safeArea: { left: 1, top: 36, right: 0, bottom: 20 },
      });
      expect(result.effectiveEnvironment.capsule).not.toBe(host.capsule);
      expect(simulated("").effectiveEnvironment).toEqual(host);
    },
  );
  it.each(["pen", "touch", "mixed"])(
    "offers touch targets for %s separately from layout",
    (input) => {
      expect(simulated(`input=${input}`).effectiveEnvironment).toMatchObject({
        density: "touch",
        layout: "phone",
        device: "desktop",
        stage: "simulation",
      });
    },
  );
  it("respects larger hardware insets", () => {
    const actual = { ...host, safeArea: { left: 4, top: 49, bottom: 34, right: 8 } };
    expect(projection(actual, new URLSearchParams(), true).effectiveEnvironment.safeArea).toEqual(
      actual.safeArea,
    );
  });
});
describe("arrival scheduler", () => {
  it("waits for two frames, a mobile grace period and idle; cancels on navigation", () => {
    vi.useFakeTimers();
    try {
      const frames: Array<() => void> = [];
      const idle: Array<() => void> = [];
      vi.stubGlobal("requestAnimationFrame", (fn: () => void) => frames.push(fn));
      vi.stubGlobal("cancelAnimationFrame", vi.fn());
      vi.stubGlobal("window", {
        setTimeout,
        requestIdleCallback: (fn: () => void) => idle.push(fn),
        cancelIdleCallback: vi.fn(),
      });
      const draw = vi.fn();
      const cancel = afterFormPaint(true, draw);
      afterFormPaint(true, draw);
      frames[0]?.();
      frames[1]?.();
      vi.advanceTimersByTime(2500);
      expect(idle).toHaveLength(0);
      frames[2]?.();
      frames[3]?.();
      vi.advanceTimersByTime(419);
      expect(idle).toHaveLength(0);
      vi.advanceTimersByTime(1);
      expect(idle).toHaveLength(2);
      cancel();
      idle[0]?.();
      expect(draw).not.toHaveBeenCalled();
      idle[1]?.();
      expect(draw).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });
});
