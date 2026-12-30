import { afterEach, describe, expect, it, vi } from "vitest";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
});

function setup(ua: string, maxTouchPoints: number, boot = true) {
  const location = {
    hostname: "127.0.0.1",
    pathname: "/",
    hash: boot ? `#native=${"x".repeat(43)}` : "",
    search: "?platform=windows&native=1",
  };
  const navigator = { userAgent: ua, maxTouchPoints, onLine: true };
  const view = Object.assign(new EventTarget(), {
    navigator,
    screen: { width: 400, height: 800 },
    matchMedia: (q: string) => ({ matches: q.includes("fine") }),
    getComputedStyle: () => ({}),
  });
  const doc = { defaultView: view };
  vi.stubGlobal("location", location);
  vi.stubGlobal("history", { replaceState: vi.fn() });
  vi.stubGlobal("navigator", navigator);
  vi.stubGlobal("window", view);
  vi.stubGlobal("document", doc);
  let activate!: (r: Response) => void;
  const response = new Promise<Response>((resolve) => {
    activate = resolve;
  });
  const fetch = vi.fn(() => response);
  vi.stubGlobal("fetch", fetch);
  const node = {
    ownerDocument: doc,
    closest: () => null,
    isConnected: true,
    getBoundingClientRect: () => ({ width: 368, height: 652 }),
  } as unknown as HTMLElement;
  return {
    node,
    fetch,
    answer: (platform: string) =>
      activate(Response.json({ session: "ticket", initial: "live", platform })),
  };
}

describe("host environment", () => {
  it.each([
    ["windows", "Android Mobile", "desktop"],
    ["android", "Windows NT", "phone"],
  ])("waits for the %s host before enabling desktop controls", async (platform, ua, device) => {
    const { node, answer } = setup(ua, 5);
    const session = await import("./connection");
    const { environment } = await import("./environment");
    expect(session.windowsClient).toBe(false);
    expect(session.hostPlatform).toBe("web");
    answer(platform);
    expect(await session.initialAccount()).toBe("live");
    expect(session.windowsClient).toBe(platform === "windows");
    const { actualEnvironment: actual, effectiveEnvironment: effective } =
      environment(node).current();
    expect(actual).toMatchObject({
      platform,
      backend: "native",
      device,
      layout: "phone",
      input: ["touch", "pointer"],
      density: "compact",
    });
    expect(effective).toEqual(actual);
  });

  it("ignores invalid activation data", async () => {
    const { answer } = setup("Windows NT", 0);
    const session = await import("./connection");
    answer("other");
    expect(await session.initialAccount()).toBe("new");
    expect(session.hostPlatform).toBe("web");
    expect(session.windowsClient).toBe(false);
    await expect(session.post("preferences")).rejects.toThrow("NATIVE_EXPIRED");
  });

  it("keeps a regular browser on web despite platform query parameters", async () => {
    const { node, fetch } = setup("Windows NT", 0, false);
    const { environment } = await import("./environment");
    expect(environment(node).current().actualEnvironment).toMatchObject({
      platform: "web",
      device: "desktop",
      input: ["pointer"],
    });
    expect(fetch).not.toHaveBeenCalled();
  });
});
