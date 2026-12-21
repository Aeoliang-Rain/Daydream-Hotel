// @vitest-environment jsdom
import { act, cleanup, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./hotelStartup", () => ({
  product: "traveler",
  title: "白日梦酒店",
  key: "ddh.traveler.notice",
  read: (k: string) => localStorage.getItem(k),
  save: (k: string, v: string) => localStorage.setItem(k, v),
}));
vi.mock("./connection", () => ({
  native: false,
  windowsClient: false,
  desktopTarget: "",
  hostPlatform: "web",
  hotelReachable: () => true,
  product: "traveler",
  rpc: vi.fn(),
  post: vi.fn(),
  preferences: {},
  rememberPreference: vi.fn(),
  rememberedPreference: () => null,
}));

vi.mock("./view", () =>
  Object.fromEntries([
    [
      "Background",
      ({ night }: { night: boolean }) => <div data-testid="bg" data-night={String(night)} />,
    ],
    ["Dreams", () => <div />],
    ["Settings", ({ appearance }: { appearance: unknown }) => <div>{appearance as never}</div>],
    ["Workspace", ({ children }: { children: (l: unknown) => unknown }) => children(null)],
    ["accountSignedOut", vi.fn()],
    ["api", { account: vi.fn().mockRejectedValue(Error("SIGNED_OUT")) }],
    ["scopeOf", () => "scope"],
    ["syncAccount", vi.fn()],
    ["watch", () => () => {}],
  ]),
);

vi.mock("./Admin", () => ({ Admin: () => <div /> }));
vi.mock("./Accounts", () => ({ Accounts: () => <div />, LoginMethods: () => <div /> }));
vi.mock("./Creator", () => ({ Creator: () => <div /> }));
vi.mock("./DelegatedRecovery", () => ({ DelegatedRecovery: () => <div /> }));
vi.mock("./History", () => ({ History: () => <div /> }));
vi.mock("./Legal", () => ({
  LegalEditor: () => <div />,
  LegalNotice: () => <div />,
  acknowledged: () => true,
}));
vi.mock("./NativeAccounts", () => ({ NativeEntry: () => <div /> }));
vi.mock("./Transfer", () => ({ TransferPanel: () => <div /> }));
vi.mock("./legal/bundle", () => ({
  key: "ddh.notice.test",
  prepared: { id: "test", version: "1" },
}));

import { Hotel } from "./main";

describe("R11 C4 dynamic prefers-color-scheme listener", () => {
  let darkQuery: MediaQueryList & { matches: boolean };

  beforeEach(() => {
    localStorage.clear();
    darkQuery = Object.assign(new EventTarget(), {
      matches: false,
      media: "(prefers-color-scheme: dark)",
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
    }) as unknown as MediaQueryList & { matches: boolean };
    vi.stubGlobal("matchMedia", (q: string) =>
      q.includes("prefers-color-scheme")
        ? darkQuery
        : Object.assign(new EventTarget(), { matches: false, media: q }),
    );
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({ product: "traveler", modes: ["external"], legal: null }),
      }),
    );
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    localStorage.clear();
  });

  it("updates data-tone reactively on system prefers-color-scheme change unless manually overridden", async () => {
    const { container } = render(<Hotel prepared={{ id: "test", version: "1" } as never} />);
    const root = container.querySelector("[data-ddh]") as HTMLElement;
    expect(root.getAttribute("data-tone")).toBe("day");

    await act(async () => {
      darkQuery.matches = true;
      darkQuery.dispatchEvent(Object.assign(new Event("change"), { matches: true }));
    });
    expect(root.getAttribute("data-tone")).toBe("night");

    await act(async () => {
      darkQuery.matches = false;
      darkQuery.dispatchEvent(Object.assign(new Event("change"), { matches: false }));
    });
    expect(root.getAttribute("data-tone")).toBe("day");

    // Manual override via ddh.tone prevents system change from clobbering user's choice.
    localStorage.setItem("ddh.tone", "day");
    await act(async () => {
      darkQuery.matches = true;
      darkQuery.dispatchEvent(Object.assign(new Event("change"), { matches: true }));
    });
    expect(root.getAttribute("data-tone")).toBe("day");
  });
});
