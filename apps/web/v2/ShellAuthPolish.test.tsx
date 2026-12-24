// @vitest-environment jsdom
import { webDarkTheme, webLightTheme } from "@fluentui/react-components";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Account } from "../../../platform/sdk/src/client";
import fluentTokens from "./art/fluent-v9.json";

const rpcMock = vi.fn();
const postMock = vi.fn();
const nativeFlag = { value: false };
const initialAccountMock = vi.fn();
const deviceStatusMock = vi.fn();
const deviceFingerprintMock = vi.fn();

vi.mock("./hotelStartup", () => ({
  product: "traveler",
  title: "白日梦酒店",
  version: "0.3.1",
  key: "ddh.traveler.notice",
  preferences: {},
  read: (k: string) => localStorage.getItem(k),
  save: (k: string, v: string) => localStorage.setItem(k, v),
  clear: (k: string) => localStorage.removeItem(k),
}));

vi.mock("./connection", () => ({
  get native() {
    return nativeFlag.value;
  },
  windowsClient: false,
  desktopTarget: "",
  hostPlatform: "web",
  hotelReachable: () => true,
  initialAccount: () => initialAccountMock(),
  rpc: (...args: unknown[]) => rpcMock(...args),
  post: (...args: unknown[]) => postMock(...args),
  preferences: {},
}));

vi.mock("./view", () => Object.fromEntries([["Background", () => <div data-testid="bg" />]]));
vi.mock("./TravelerView", () => ({
  TravelerWorkspace: ({
    children,
  }: { children: (launcher: unknown, paneWidth?: number) => unknown }) =>
    children({ open: vi.fn(), close: vi.fn() }, 1024),
  TravelerDreams: () => <div data-testid="dreams" />,
}));

vi.mock("./device-host", () => ({
  assertAccount: vi.fn(),
  status: (...args: unknown[]) => deviceStatusMock(...args),
  fingerprint: (...args: unknown[]) => deviceFingerprintMock(...args),
  createIdentity: vi.fn(),
  changeTrust: vi.fn(),
  clearIdentity: vi.fn(),
}));

import { DeviceRecovery, Devices } from "./Devices";
import { Hotel, errorMessage, syncThemeColor } from "./main";
import { NativeEntry } from "./native";

const preparedNotice = {
  app: "traveler",
  version: "0.3.1",
  text: "首次声明全文",
  digest: "a".repeat(64),
  summary: ["第一段", "第二段", "第三段"],
};

const sampleAccount: Account = {
  id: "11111111-1111-4111-8111-111111111111",
  name: "Alice",
  instance: "22222222-2222-4222-8222-222222222222",
  product: "traveler",
  revision: 1,
  favorites: [],
  version: "0.3.1",
  channel: "preview",
};

function stubMatchMedia() {
  vi.stubGlobal("matchMedia", (q: string) =>
    Object.assign(new EventTarget(), {
      matches: false,
      media: q,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
    }),
  );
}

describe("Shell, Auth, Fonts & Mobile Polish", () => {
  beforeEach(() => {
    localStorage.clear();
    rpcMock.mockReset();
    postMock.mockReset();
    initialAccountMock.mockReset();
    initialAccountMock.mockResolvedValue("new");
    deviceStatusMock.mockReset();
    deviceStatusMock.mockResolvedValue({
      device: { deviceId: "dev-1", publicKey: "pk", algorithm: "Ed25519" },
    });
    deviceFingerprintMock.mockReset();
    deviceFingerprintMock.mockResolvedValue(
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    );
    nativeFlag.value = false;
    stubMatchMedia();
    localStorage.setItem(
      "ddh.traveler.notice",
      JSON.stringify({
        app: "traveler",
        at: Date.now() - 1000,
        digest: preparedNotice.digest,
        status: "acknowledged",
        version: "0.3.1",
      }),
    );
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    localStorage.clear();
  });

  it("skips unauthenticated /client/rpc me and /client/accounts on cold Web visit (B8) and renders Preview badge (C3)", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        product: "traveler",
        modes: ["internal", "external"],
        legal: null,
        channel: "preview",
        authenticated: false,
        hasAccounts: false,
      }),
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<Hotel prepared={preparedNotice} />);
    await waitFor(() => {
      expect(screen.getByText(/请联系管理员先发布酒店条款/)).toBeTruthy();
    });
    expect(fetchMock).toHaveBeenCalledWith(
      "./client/info",
      expect.objectContaining({ credentials: "same-origin" }),
    );
    expect(rpcMock).not.toHaveBeenCalled();
    expect(postMock).not.toHaveBeenCalled();
    expect(screen.getByText("Preview")).toBeTruthy();
  });

  it("switches to data-layout=phone when viewport width <= 640px (C4)", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          product: "traveler",
          modes: ["external"],
          legal: null,
          authenticated: false,
          hasAccounts: false,
        }),
      }),
    );
    const prevWidth = window.innerWidth;
    Object.defineProperty(window, "innerWidth", { configurable: true, value: 390 });
    try {
      const { container } = render(<Hotel prepared={preparedNotice} />);
      const root = container.querySelector("[data-ddh]") as HTMLElement;
      expect(root.getAttribute("data-layout")).toBe("phone");
    } finally {
      Object.defineProperty(window, "innerWidth", { configurable: true, value: prevWidth });
    }
  });

  it("NativeEntry omits redundant pre-connect retention Policy dropdown (B7)", async () => {
    nativeFlag.value = true;
    postMock.mockResolvedValue({ desktop: false, profiles: [], exit: "ask" });
    render(<NativeEntry onChange={vi.fn()} />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "连接酒店" })).toBeTruthy();
    });
    expect(screen.queryByLabelText("在这台设备上")).toBeNull();
  });

  it("Devices renders monospace fingerprint pill with one-click copy feedback (C5.5) and 24h zh-CN dates (C4)", async () => {
    const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "devices") {
        return {
          devices: [
            {
              device: { deviceId: "dev-1", publicKey: "pk", algorithm: "Ed25519" },
              state: "trusted",
              fingerprint: fp,
            },
          ],
        };
      }
      if (cmd === "deviceRecoveries") {
        return [
          {
            request: "req-1",
            user: "33333333-3333-4333-8333-333333333333",
            name: "Bob",
            fingerprint: fp,
            expires: "2026-12-24T05:33:20.000Z",
          },
        ];
      }
      return {};
    });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    const { container } = render(<Devices account={sampleAccount} />);
    const copyBtn = await screen.findByRole("button", { name: "复制指纹" });
    expect(copyBtn.className).toContain("fingerprintCopyBtn");
    expect(copyBtn.className).not.toContain("fui-Button--small");
    expect(container.querySelector(".fingerprintPill")).toBeTruthy();
    await act(async () => {
      fireEvent.click(copyBtn);
    });
    expect(writeText).toHaveBeenCalledWith(fp.match(/.{1,8}/g)?.join(" "));
    expect(screen.getByRole("button", { name: "已复制" })).toBeTruthy();
    cleanup();

    render(<DeviceRecovery account={sampleAccount} />);
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "查看恢复申请" }));
    });
    await waitFor(() => {
      const expiryNode = screen.getByText(/有效期至/);
      expect(expiryNode.textContent).not.toMatch(/\b(?:AM|PM)\b/i);
    });
  });

  it("fluent-v9.json provides complete dark/light disabled and hover tokens and system UI font stack (A4, C3)", () => {
    expect(fluentTokens.night.colorNeutralBackgroundDisabled).toBeTruthy();
    expect(fluentTokens.night.colorNeutralBackgroundDisabled).not.toBe(
      webDarkTheme.colorNeutralBackgroundDisabled,
    );
    expect(fluentTokens.night.colorNeutralForegroundDisabled).toBeTruthy();
    expect(fluentTokens.night.colorNeutralStrokeDisabled).toBeTruthy();
    expect(fluentTokens.night.colorNeutralBackground1Hover).toBeTruthy();
    expect(fluentTokens.night.colorNeutralBackground1Pressed).toBeTruthy();
    expect(fluentTokens.night.colorNeutralBackground1Selected).toBeTruthy();
    expect(fluentTokens.night.colorSubtleBackgroundHover).toBeTruthy();
    expect(fluentTokens.night.colorSubtleBackgroundPressed).toBeTruthy();
    expect(fluentTokens.day.colorNeutralBackgroundDisabled).toBeTruthy();
    expect(fluentTokens.day.colorNeutralBackgroundDisabled).not.toBe(
      webLightTheme.colorNeutralBackgroundDisabled,
    );
    expect(fluentTokens.day.colorNeutralForegroundDisabled).toBeTruthy();
    expect(fluentTokens.day.fontFamilyBase).toContain("Segoe UI Variable");
    expect(fluentTokens.day.fontFamilyBase).toContain("Microsoft YaHei UI");
    expect(fluentTokens.day.fontFamilyBase).not.toContain("DDH Sans");
    expect(fluentTokens.night.fontFamilyMonospace).toContain("DDH Mono");
  });

  it("translates all six 0.3.1 error codes to Chinese messages (B8)", () => {
    const codes = [
      "LOGIN_PERMISSION_DENIED",
      "SYNC_KEY_UNAVAILABLE",
      "SYNC_KEY_UNCONFIGURED",
      "SYNC_KEY_CORRUPT",
      "MLS_EPOCH_CONFLICT",
      "PASSWORD_WRAPPED_UNREADABLE",
    ];
    for (const code of codes) {
      const msg = errorMessage(code);
      expect(msg).not.toBe("操作未完成，请检查连接、输入和权限。");
      expect(msg.length).toBeGreaterThan(8);
    }
  });

  it("falls back to checking me/accounts when /client/info omits authenticated/hasAccounts (B8)", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          product: "traveler",
          modes: ["external"],
          legal: null,
        }),
      }),
    );
    rpcMock.mockRejectedValue(Error("SIGNED_OUT"));
    postMock.mockRejectedValue(Error("SIGNED_OUT"));
    render(<Hotel prepared={preparedNotice} />);
    await waitFor(() => {
      expect(rpcMock).toHaveBeenCalledWith("me");
      expect(postMock).toHaveBeenCalledWith("accounts", { action: "list" });
    });
  });

  it("NativeEntry cancel login passes cancelPending and skips reconnect when cancelled is returned (B4, B7)", async () => {
    nativeFlag.value = true;
    const policy = {
      digest: "c".repeat(64),
      instance: sampleAccount.instance,
      scope: "hotel",
      date: "2026-12-24",
      revision: 1,
      terms: "条款内容",
      privacy: "隐私规则内容",
      contact: "privacy@example.test",
      operator: "Daydream",
      name: "示例酒店",
      rights: "权利",
      optional: [],
      agreementDigest: "a".repeat(64),
      privacyDigest: "b".repeat(64),
    };
    initialAccountMock.mockResolvedValue("saved-profile-1");
    postMock.mockImplementation(async (path: string) => {
      if (path === "accounts")
        return {
          entry: "https://hotel.example.test",
          legal: policy,
          modes: ["internal", "external"],
          channel: "preview",
          signed: false,
        };
      if (path === "login") return { mode: "internal", opened: true };
      if (path === "logout") return { ok: true, revoked: true, cancelled: true };
      return {};
    });
    rpcMock.mockRejectedValue(Error("SIGNED_OUT"));
    const channelSpy = vi.fn();
    const { container } = render(<NativeEntry onChange={vi.fn()} onChannel={channelSpy} />);
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "登录酒店" })).toBeTruthy();
    });
    expect(channelSpy).toHaveBeenCalledWith("preview");

    const privacyDetails = container.querySelector("details") as HTMLDetailsElement;
    privacyDetails.open = true;
    fireEvent(privacyDetails, new Event("toggle"));
    fireEvent.click(screen.getByRole("button", { name: "我同意酒店用户协议" }));
    expect(screen.getByText(/已接受第 1 版协议/)).toBeTruthy();

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "内置认证" }));
    });
    expect(screen.getByText(/请在独立认证窗口完成登录/)).toBeTruthy();

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "取消登录" }));
    });
    expect(screen.getByRole("heading", { name: "登录酒店" })).toBeTruthy();
    expect(screen.getByText(/已接受第 1 版协议/)).toBeTruthy();
    expect(postMock).toHaveBeenCalledWith("logout", { cancelPending: true });
    expect(postMock.mock.calls.filter(([p]) => p === "accounts").length).toBe(1);
    expect(postMock.mock.calls.filter(([p]) => p === "connect").length).toBe(0);
  });

  it("NativeEntry cancel login falls back to re-establishing connection when cancelled is absent (B4, B7)", async () => {
    nativeFlag.value = true;
    const policy = {
      digest: "c".repeat(64),
      instance: sampleAccount.instance,
      scope: "hotel",
      date: "2026-12-24",
      revision: 1,
      terms: "条款内容",
      privacy: "隐私规则内容",
      contact: "privacy@example.test",
      operator: "Daydream",
      name: "示例酒店",
      rights: "权利",
      optional: [],
      agreementDigest: "a".repeat(64),
      privacyDigest: "b".repeat(64),
    };
    postMock.mockImplementation(async (path: string) => {
      if (path === "accounts") return { desktop: false, profiles: [], exit: "ask" };
      if (path === "connect")
        return { legal: policy, modes: ["internal", "external"], channel: "preview" };
      if (path === "login") return { mode: "internal", opened: true };
      if (path === "logout") return { ok: true };
      return {};
    });
    rpcMock.mockRejectedValue(Error("SIGNED_OUT"));
    const channelSpy = vi.fn();
    const { container } = render(<NativeEntry onChange={vi.fn()} onChannel={channelSpy} />);
    const input = await screen.findByLabelText("酒店服务入口");
    fireEvent.change(input, { target: { value: "https://hotel.example.test" } });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "连接酒店" }));
    });
    expect(channelSpy).toHaveBeenCalledWith("preview");
    expect(screen.getByRole("heading", { name: "登录酒店" })).toBeTruthy();

    const privacyDetails = container.querySelector("details") as HTMLDetailsElement;
    privacyDetails.open = true;
    fireEvent(privacyDetails, new Event("toggle"));
    fireEvent.click(screen.getByRole("button", { name: "我同意酒店用户协议" }));
    expect(screen.getByText(/已接受第 1 版协议/)).toBeTruthy();

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "内置认证" }));
    });
    expect(screen.getByText(/请在独立认证窗口完成登录/)).toBeTruthy();

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "取消登录" }));
    });
    expect(screen.getByRole("heading", { name: "登录酒店" })).toBeTruthy();
    expect(screen.getByText(/已接受第 1 版协议/)).toBeTruthy();
    expect(postMock).toHaveBeenCalledWith("logout", { cancelPending: true });
    expect(postMock.mock.calls.filter(([p]) => p === "connect").length).toBe(2);
  });

  it("stacks title and Preview badge vertically inside sidebar rail markLabel to prevent clipping", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          product: "traveler",
          modes: ["external"],
          legal: null,
          channel: "preview",
          authenticated: true,
          hasAccounts: true,
        }),
      }),
    );
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "me") return sampleAccount;
      if (cmd === "catalog") return [];
      return {};
    });
    postMock.mockResolvedValue({ current: sampleAccount.id, context: "ctx", others: [] });
    const { container } = render(<Hotel prepared={preparedNotice} />);
    await waitFor(() => {
      const markLabel = container.querySelector(".rail button.mark .markLabel");
      expect(markLabel).toBeTruthy();
      expect(markLabel?.querySelector(".previewBadge")?.textContent).toBe("Preview");
    });
  });

  it("synchronizes dynamic meta[name=theme-color] across Day and Night modes (R2-UI-7)", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          product: "traveler",
          modes: ["external"],
          legal: null,
          channel: "preview",
          authenticated: false,
          hasAccounts: false,
        }),
      }),
    );
    localStorage.setItem("ddh.tone", "night");
    render(<Hotel prepared={preparedNotice} />);
    await waitFor(() => {
      const meta = document.head.querySelector('meta[name="theme-color"]') as HTMLMetaElement;
      expect(meta?.content).toBe(fluentTokens.night.colorNeutralBackground2);
    });

    syncThemeColor(false);
    expect(
      (document.head.querySelector('meta[name="theme-color"]') as HTMLMetaElement)?.content,
    ).toBe(fluentTokens.day.colorNeutralBackground2);

    syncThemeColor(true);
    expect(
      (document.head.querySelector('meta[name="theme-color"]') as HTMLMetaElement)?.content,
    ).toBe(fluentTokens.night.colorNeutralBackground2);
    document.head.querySelector('meta[name="theme-color"]')?.remove();
  });
});
