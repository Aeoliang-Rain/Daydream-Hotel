// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { type WebSite, choices, loginTarget, validWebSite } from "./web-login";

const start = `/_ddh/start/${"t".repeat(43)}`;
const approval = "https://identity.example.test";
const hotel: WebSite = {
  instance: "test-hotel",
  architecture: "browser",
  site: "hotel",
  approvalOrigin: approval,
  webIsolation: "separate-origin",
  connection: { entry: "https://hotel.example.test", proxies: [], headers: [], cookies: [] },
};
const ticket = {
  authorize: approval + start,
  loginAttempt: "a".repeat(64),
  webIsolation: hotel.webIsolation,
};

describe("Web sign-in", () => {
  it("models hosting and hotel admission independently", () => {
    for (const architecture of ["browser", "compatibility"]) {
      for (const site of ["hotel", "universal"]) {
        expect(validWebSite({ ...hotel, site, architecture })).toBe(true);
      }
    }
    expect(validWebSite({ ...hotel, architecture: "universal" })).toBe(false);
    expect(validWebSite({ ...hotel, webIsolation: "same-path" })).toBe(false);
    expect(validWebSite({ ...hotel, hotels: "invalid" })).toBe(false);
    expect(validWebSite({ ...hotel, connection: { ...hotel.connection, headers: [true] } })).toBe(
      false,
    );
  });

  it("requires an advertised origin and a pending login", () => {
    expect(loginTarget(hotel, "internal", ticket).href).toBe(approval + start);
    expect(loginTarget(hotel, "external", ticket).href).toBe(approval + start);
    expect(() => loginTarget(hotel, "internal", { ...ticket, loginAttempt: "" })).toThrow();
    for (const mode of ["external", "internal"] as const) {
      for (const authorize of [
        `${approval}/auth/v1/oidc/authorize?state=a`,
        `${approval + start}?next=/`,
        `${approval}/other/..${start}`,
        `${approval + start}#not-a-ticket`,
      ]) {
        expect(() => loginTarget(hotel, mode, { ...ticket, authorize })).toThrow();
      }
    }
    const isolated = { ...hotel, webIsolation: "firefox-container" as const };
    expect(() => loginTarget(isolated, "external", ticket)).toThrow();
  });

  it("offers separately hosted hotels only in a universal directory", () => {
    const target = {
      instance: "two",
      name: "第二家酒店",
      entry: "https://two.example.test",
      site: "https://app2.example.test/traveler/",
    };
    const rows = [
      target,
      { ...target, site: `${target.site}?from=home` },
      { ...target, instance: hotel.instance },
    ];
    expect(choices({ ...hotel, hotels: rows })).toEqual([]);
    expect(choices({ ...hotel, site: "universal", hotels: rows })).toEqual([target]);
  });
});
