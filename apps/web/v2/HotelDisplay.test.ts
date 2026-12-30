// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import type { Environment, Program } from "../../../platform/sdk/src/index";
import { selectSurface } from "../../../platform/sdk/src/windows";
import { displayDirection, phoneViewport, splitPosition } from "./HotelDisplay";
import { spaces } from "./ShelfCompatibility";

function env(
  device: Environment["device"],
  width: number,
  height: number,
  platform: Environment["platform"] = device === "desktop" ? "windows" : "android",
): Environment {
  return {
    device,
    width,
    height,
    platform,
    layout: device,
    stage: "live",
    mode: "fullscreen",
    visible: true,
    input: ["touch", "pointer"],
    orientation: width > height ? "landscape" : "portrait",
    density: "touch",
    safeArea: { top: 0, left: 0, right: 0, bottom: 0 },
    capsule: null,
  };
}
const requirements: Program["requirements"] = {
  platforms: ["android", "windows", "web"],
  devices: ["phone", "tablet", "desktop"],
  windows: ["fullscreen", "split", "window"],
  orientation: ["portrait", "landscape"],
  inputAny: ["touch", "pointer"],
  minWidth: 320,
  minHeight: 240,
  preferredWidth: 640,
  preferredHeight: 480,
  required: [],
  optional: [],
  memoryMiB: 16,
};
function choices(e: Environment, r = requirements) {
  return selectSurface(r, e, spaces(e, r, 50));
}

describe("display shape and window policy", () => {
  it("uses the selected Android phone orientation and returns to the shell when closed", () => {
    const phone = env("phone", 384, 824);
    const locked: Program["requirements"] = {
      ...requirements,
      minWidth: 680,
      windowRules: [
        {
          platform: "android",
          device: "phone",
          windows: ["fullscreen"],
          orientation: ["landscape"],
        },
      ],
    };
    expect(displayDirection(phone)).toBe("shell");
    expect(displayDirection(phone, locked)).toBe("landscape");
    expect(phoneViewport(phone, locked)).toEqual({ width: 824, height: 384 });
    expect(choices(phone, locked)).toEqual({ available: ["fullscreen"], mode: "fullscreen" });
    const rotated = env("phone", 824, 384);
    expect(displayDirection(rotated, requirements)).toBe("both");
    expect(displayDirection(rotated, { ...requirements, orientation: ["portrait"] })).toBe(
      "portrait",
    );
    expect(displayDirection(rotated)).toBe("shell");
    expect(displayDirection({ ...phone, stage: "simulation" }, locked)).toBe("shell");
    expect(displayDirection(env("tablet", 600, 900), locked)).toBe("shell");
    for (const backend of ["browser", "remote"] as const) {
      const web = { ...phone, platform: "web" as const, backend };
      expect(displayDirection(web, locked)).toBe("shell");
      expect(choices(web, locked).available).toEqual([]);
    }
  });
  it("provides split as a real choice on a portrait tablet and defaults to it on rotation", () => {
    const portrait = env("tablet", 600, 900);
    const landscape = env("tablet", 900, 600);
    expect(choices(portrait)).toEqual({ available: ["fullscreen", "split"], mode: "fullscreen" });
    expect(choices(landscape)).toEqual({ available: ["fullscreen", "split"], mode: "split" });
    const position = splitPosition(portrait, requirements, 55);
    expect(position.value).toBeLessThan(55);
    expect(position.space?.width).toBeGreaterThanOrEqual(320);
    expect(splitPosition(portrait, { ...requirements, minWidth: 410 }, 55).space).toBeUndefined();
    expect(choices(env("phone", 900, 600)).available).toEqual(["fullscreen"]);
  });
  it("keeps narrow desktop window commands when the declared content still fits", () => {
    for (const platform of ["web", "windows"] as const) {
      const desk = env("desktop", 640, 660, platform);
      expect(choices(desk)).toEqual({
        available: ["fullscreen", "split", "window"],
        mode: "split",
      });
      expect(choices({ ...desk, width: 480 }).available).toEqual(["fullscreen", "window"]);
      expect(
        choices(desk, { ...requirements, orientation: ["landscape"] }).available,
      ).not.toContain("split");
      expect(choices(desk, { ...requirements, minHeight: 610 }).available).toEqual([]);
    }
  });
});
