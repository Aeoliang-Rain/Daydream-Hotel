import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { MemoryRouter, useLocation } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PlainText } from "../chat/PlainText.js";
import { AccountView } from "../shell/AccountView.js";
import { AppMenuDrawer } from "../shell/AppMenuDrawer.js";
import { Connection } from "../shell/Connection.js";

const hostState = vi.hoisted(() => ({ current: undefined as unknown }));
const sourceMeta = vi.hoisted(() => ({
  current: { license: "AGPL-3.0-only", version: "9.9.9" } as Record<string, unknown>,
}));

vi.mock("@daydream/sdk/host", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@daydream/sdk/host")>();
  return {
    ...actual,
    nativeHost: () => hostState.current as ReturnType<typeof actual.nativeHost>,
    useCurrentUser: () => ({
      id: "u1",
      username: "alice",
      displayName: "Alice",
      role: "member",
      avatarFileId: null,
      avatarUrl: null,
      passkeys: [],
    }),
    useMembers: () => ({ members: [] }),
    useHostShellFileUpload: () => ({
      upload: async () => ({ id: "file-1" }),
      isUploading: false,
    }),
    apiFetch: vi.fn(async () => []),
    apiFetchRawJson: vi.fn(async () => sourceMeta.current),
  };
});

function stubBrowserGlobals() {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  vi.stubGlobal(
    "matchMedia",
    (query: string) =>
      ({
        matches: query === "(min-width: 64rem)",
        media: query,
        onchange: null,
        addListener() {},
        removeListener() {},
        addEventListener() {},
        removeEventListener() {},
        dispatchEvent: () => false,
      }) as MediaQueryList,
  );
}

function sourceOf(relative: string) {
  return readFileSync(fileURLToPath(new URL(relative, import.meta.url)), "utf8");
}

beforeEach(() => {
  stubBrowserGlobals();
});

afterEach(() => {
  cleanup();
  hostState.current = undefined;
  vi.unstubAllGlobals();
});

function snapshot() {
  return {
    instanceId: "inst",
    connectionGeneration: 1,
    authenticatedUserId: null,
    profile: {
      instanceId: "inst",
      displayName: "实例",
      services: {
        platformOrigin: "https://app.example.com",
        authOrigin: "https://auth.example.com",
        gitOrigin: "https://git.example.com",
      },
      oidcIssuerUrl: "https://auth.example.com/auth/v1/",
      catalogRootPublicKeys: [],
      customHeaders: { platform: [], auth: [], git: [] },
    },
  };
}

describe("UI 轨回归", () => {
  it("窄屏从同一份设置目录选择分区，成员无管理权限", async () => {
    vi.stubGlobal("matchMedia", () => ({ matches: false }));
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <AccountView onUserUpdated={() => {}} onLoggedOut={() => {}} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const choose = screen.getByRole("combobox", { name: "设置分区" });
    expect(screen.queryByRole("option", { name: "管理员面板" })).toBeNull();
    fireEvent.change(choose, { target: { value: "settings-appearance" } });
    expect(await screen.findByRole("radiogroup", { name: "外观主题" })).toBeTruthy();
    expect(screen.getByRole("region", { name: "外观" })).toBeTruthy();
    client.clear();
  });
  it("设置分类只渲染当前面板，关于页读取裸 JSON 且无诊断按钮", async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <AccountView onUserUpdated={() => {}} onLoggedOut={() => {}} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    for (const label of [
      "个人资料",
      "连接与实例",
      "外观",
      "成员管理",
      "应用权限",
      "开发者工具",
      "关于",
    ]) {
      expect(screen.getByRole("tab", { name: label })).toBeTruthy();
    }
    expect(screen.queryByText("复制脱敏诊断报告")).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "外观" }));
    expect(await screen.findByRole("radiogroup", { name: "外观主题" })).toBeTruthy();
    expect(screen.queryByLabelText("显示昵称")).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "关于" }));
    expect(await screen.findByText("AGPL-3.0-only")).toBeTruthy();
    expect(screen.queryByRole("tabpanel", { name: "个人资料" })).toBeNull();
    expect(screen.getByText("Daydream Hotel")).toBeTruthy();
    client.clear();
  });

  it("连接主界面只有三个主控件，高级默认收起，测试连接自动回填且不发送 overrides", async () => {
    const probe = vi.fn(async () => ({
      ok: true,
      instanceId: "inst",
      discoveredServices: {
        platformOrigin: "https://app.example.com",
        authOrigin: "https://auth.example.com",
        gitOrigin: "https://git.example.com",
      },
      oidcIssuerUrl: "https://auth.example.com/auth/v1/",
      catalog: {
        enabled: true,
        rootPublicKey: {
          kid: "root",
          publicKeyBase64: "AAAA",
          sha256Fingerprint: "fingerprint",
        },
      },
      discoveredCustomHeaders: {
        platform: [],
        auth: [{ name: "X-Discovered", value: "secret-value" }],
        git: [],
      },
      checks: {
        platform: { status: "ok" },
        auth: { status: "ok" },
        git: { status: "ok" },
      },
    }));
    hostState.current = {
      getConnectionSnapshot: async () => snapshot(),
      probeInstance: probe,
      saveInstanceProfile: async () => snapshot(),
      startOidcLogin: async () => snapshot(),
      logout: async () => snapshot(),
    };
    render(<Connection signedIn={false} />);
    const url = await screen.findByPlaceholderText("https://app.example.com");
    expect(screen.getByRole("button", { name: "测试连接" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "登录" })).toBeTruthy();
    expect(screen.queryByText("自定义请求头")).toBeNull();
    expect(screen.queryByText("服务端下发（自动）")).toBeNull();
    expect(screen.queryByText(/按 ID 切换/)).toBeNull();

    fireEvent.change(url, { target: { value: "https://app.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "测试连接" }));
    expect(await screen.findByText("连接探测完成")).toBeTruthy();
    expect(probe).toHaveBeenCalledWith(
      1,
      expect.objectContaining({
        entryUrl: "https://app.example.com",
        overrides: {},
        checkServices: true,
      }),
    );
    fireEvent.click(screen.getByRole("button", { name: "展开高级选项" }));
    const parts = screen.getByRole("navigation", { name: "连接设置分区" });
    fireEvent.click(within(parts).getByText("请求头管理"));
    expect(await screen.findByText("服务端下发（自动）")).toBeTruthy();
    expect(screen.getByText("X-Discovered")).toBeTruthy();
    expect(screen.getByText("se••••ue")).toBeTruthy();
    expect(document.body.textContent).not.toContain("secret-value");
    fireEvent.click(within(parts).getByText("服务地址"));
    const authInput = screen.getByLabelText("Auth 服务地址") as HTMLInputElement;
    expect(authInput.value).toBe("https://auth.example.com");
    expect(authInput.disabled).toBe(true);
    expect(
      (screen.getByRole("switch", { name: "覆盖 Auth 服务地址" }) as HTMLInputElement).checked,
    ).toBe(false);
  });

  it("受邀注册分步填写，丢弃跨实例的设置草稿后保留原步骤和输入", async () => {
    const probe = vi.fn();
    const save = vi.fn();
    const login = vi.fn();
    hostState.current = {
      getConnectionSnapshot: async () => snapshot(),
      probeInstance: probe,
      saveInstanceProfile: save,
      startOidcLogin: login,
    };
    render(<Connection signedIn={false} />);
    const url = await screen.findByDisplayValue("https://app.example.com");
    const click = (name: string) => fireEvent.click(screen.getByText(name));
    fireEvent.click(screen.getByRole("tab", { name: "受邀注册" }));
    expect(screen.getByRole("tablist").getAttribute("data-register")).toBe("true");
    const code = "i".repeat(43);
    fireEvent.change(screen.getByPlaceholderText("43 位一次性邀请码"), { target: { value: code } });
    click("下一步");
    const email = screen.getByPlaceholderText("name@example.com") as HTMLInputElement;
    expect(email.closest("[hidden]")).toBeNull();
    fireEvent.change(email, { target: { value: "demo@example.com" } });
    click("高级选项");
    const address = document.getElementById("advanced-platform") as HTMLInputElement;
    fireEvent.change(address, { target: { value: "invalid" } });
    click("保存并返回");
    expect(await screen.findByText("请填写有效的 HTTP 或 HTTPS 服务器 URL")).toBeTruthy();
    fireEvent(window, new Event("daydream-back", { cancelable: true }));
    click("继续编辑");
    expect(address.value).toBe("invalid");
    click("取消");
    click("放弃更改");
    expect(email.closest("[hidden]")).toBeNull();
    expect(email.value).toBe("demo@example.com");
    click("上一步");
    expect(screen.getByDisplayValue(code)).toBeTruthy();
    expect(screen.getByDisplayValue("https://app.example.com")).toBe(url);
    expect(probe).not.toHaveBeenCalled();
    expect(save).not.toHaveBeenCalled();
    expect(login).not.toHaveBeenCalled();
  });

  it("高级设置保存后按新实例探测公开注册策略，不触发登录", async () => {
    const save = vi.fn();
    const login = vi.fn();
    const probe = vi.fn(async () => ({
      ok: true,
      instanceId: "other",
      registrationPolicy: "open",
      checks: { platform: { status: "ok" } },
    }));
    hostState.current = {
      getConnectionSnapshot: async () => snapshot(),
      probeInstance: probe,
      saveInstanceProfile: save,
      startOidcLogin: login,
    };
    render(<Connection signedIn={false} />);
    await screen.findByDisplayValue("https://app.example.com");
    fireEvent.click(screen.getByRole("button", { name: "展开高级选项" }));
    const address = document.getElementById("advanced-platform") as HTMLInputElement;
    fireEvent.change(address, { target: { value: "https://open.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "保存并返回" }));
    expect(await screen.findByDisplayValue("https://open.example.com")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "测试连接" }));
    expect(await screen.findByRole("button", { name: "登录或注册" })).toBeTruthy();
    expect(screen.queryByRole("tab", { name: "受邀注册" })).toBeNull();
    expect(probe).toHaveBeenCalledOnce();
    expect(login).not.toHaveBeenCalled();
    expect(save).not.toHaveBeenCalled();
  });

  it("保存配置触发重挂载后仍显示换票进度和错误，允许重试", async () => {
    const saved = { ...snapshot(), connectionGeneration: 2 };
    const login = Promise.withResolvers<ReturnType<typeof snapshot>>();
    const startOidcLogin = vi.fn(() => login.promise);
    let active = snapshot();
    hostState.current = {
      getConnectionSnapshot: async () => active,
      probeInstance: async () => ({
        ok: true,
        instanceId: saved.instanceId,
        discoveredServices: saved.profile.services,
        oidcIssuerUrl: saved.profile.oidcIssuerUrl,
        checks: { platform: { status: "ok" }, auth: { status: "ok" }, git: { status: "ok" } },
      }),
      saveInstanceProfile: async () => {
        active = saved;
        return saved;
      },
      startOidcLogin,
    };
    const first = render(<Connection signedIn={false} />);
    await screen.findByDisplayValue("https://app.example.com");
    fireEvent.click(screen.getByRole("button", { name: "登录" }));
    await waitFor(() => expect(startOidcLogin).toHaveBeenCalledWith("inst", 2));
    first.unmount();
    render(<Connection signedIn={false} />);
    expect(await screen.findByText(/正在等待身份验证/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "登录" }) as HTMLButtonElement).disabled).toBe(true);
    login.reject({ code: "LOGIN_CLOCK_SKEW" });
    expect(await screen.findByText(/同步系统时间/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "登录" }) as HTMLButtonElement).disabled).toBe(
      false,
    );
    expect(startOidcLogin).toHaveBeenCalledTimes(1);
  });

  it("身份验证主动返回时恢复服务器焦点，不显示失败提示", async () => {
    const saved = { ...snapshot(), connectionGeneration: 2 };
    let active = snapshot();
    const startOidcLogin = vi.fn(async () => {
      throw { code: "LOGIN_CANCELLED" };
    });
    hostState.current = {
      getConnectionSnapshot: async () => active,
      probeInstance: async () => ({
        ok: true,
        instanceId: saved.instanceId,
        discoveredServices: saved.profile.services,
        oidcIssuerUrl: saved.profile.oidcIssuerUrl,
        checks: { platform: { status: "ok" }, auth: { status: "ok" }, git: { status: "ok" } },
      }),
      saveInstanceProfile: async () => {
        active = saved;
        return saved;
      },
      startOidcLogin,
    };
    render(<Connection signedIn={false} />);
    const address = await screen.findByDisplayValue("https://app.example.com");
    fireEvent.click(screen.getByRole("button", { name: "登录" }));
    await waitFor(() => expect(startOidcLogin).toHaveBeenCalledOnce());
    await waitFor(() => expect(document.activeElement).toBe(address));
    expect(screen.queryByText("已取消登录")).toBeNull();
    expect(screen.queryByText(/正在等待身份验证/)).toBeNull();
  });
  it("不同设备共用入口，缩放不重建表单，提示就地显示，返回清除密码", async () => {
    const agent = vi.spyOn(window.navigator, "userAgent", "get").mockReturnValue("Android");
    try {
      const save = vi.fn();
      hostState.current = {
        getConnectionSnapshot: async () => snapshot(),
        saveInstanceProfile: save,
      };
      const ui = render(<Connection signedIn={false} />);
      await screen.findByDisplayValue("https://app.example.com");
      const original = ui.container.querySelector(".moon-gate .moon-form");
      expect(original).toBeTruthy();
      expect(screen.getByRole("heading", { name: "白日梦酒店" })).toBeTruthy();
      fireEvent.click(screen.getByRole("tab", { name: "受邀注册" }));
      const next = () => fireEvent.click(screen.getByRole("button", { name: "下一步" }));
      const change = (placeholder: string, value: string) =>
        fireEvent.change(screen.getByPlaceholderText(placeholder), { target: { value } });
      next();
      expect(screen.getByText("请输入完整的 43 位邀请码。")).toBeTruthy();
      change("43 位一次性邀请码", "a".repeat(43));
      next();
      change("2–32 位字母、数字、_ 或 -", "demo");
      change("name@example.com", "guest@example.com");
      const email = screen.getByDisplayValue("guest@example.com");
      email.focus();
      agent.mockReturnValue("Windows");
      window.dispatchEvent(new Event("resize"));
      expect(ui.container.querySelector(".moon-form")).toBe(original);
      expect(document.activeElement).toBe(email);
      next();
      change("15–128 个字符", "examplePassword!1");
      fireEvent(window, new Event("daydream-back", { cancelable: true }));
      expect(screen.getByDisplayValue("guest@example.com").closest("[hidden]")).toBeNull();
      expect((screen.getByPlaceholderText("15–128 个字符") as HTMLInputElement).value).toBe("");
      fireEvent.keyDown(window, { key: "Escape" });
      expect(screen.getByDisplayValue("a".repeat(43)).closest("[hidden]")).toBeNull();
      expect(save).not.toHaveBeenCalled();
    } finally {
      agent.mockRestore();
    }
  });
  it("导航抽屉提供四个入口且不含主题切换，点击可导航", async () => {
    function LocationProbe() {
      return <output data-testid="path">{useLocation().pathname}</output>;
    }
    function Harness() {
      const [open, setOpen] = useState(true);
      return (
        <>
          <AppMenuDrawer open={open} onOpenChange={setOpen} />
          <LocationProbe />
        </>
      );
    }
    render(
      <MemoryRouter initialEntries={["/chat"]}>
        <Harness />
      </MemoryRouter>,
    );
    expect(
      (await screen.findByRole("button", { name: "加密公屏" })).getAttribute("aria-current"),
    ).toBe("page");
    for (const label of ["灵感大堂", "加密公屏", "共创动态", "成员与设置"]) {
      expect(screen.getByRole("button", { name: label })).toBeTruthy();
    }
    expect(screen.queryByText("外观")).toBeNull();
    expect(screen.queryByText("主题")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "灵感大堂" }));
    await waitFor(() => expect(screen.getByTestId("path").textContent).toBe("/"));
  });

  it("公屏纯文本渲染不解析 Markdown，保留安全链接", () => {
    const { container } = render(
      <PlainText value={"**不是粗体** <b>html</b>\nhttps://example.com/a"} />,
    );
    expect(container.textContent).toContain("**不是粗体** <b>html</b>");
    const link = screen.getByRole("link", { name: "https://example.com/a" });
    expect(link.getAttribute("href")).toBe("https://example.com/a");
    expect(link.getAttribute("rel")).toBe("noopener noreferrer");
  });

  it("公屏保留图片预览并移除 Markdown 预览与常驻操作按钮", () => {
    const source = sourceOf("../chat/ChatView.tsx");
    expect(source).toContain("previewOpen");
    expect(source).toContain("previewUrl");
    expect(source).not.toContain("previewMode");
    expect(source).toContain("onContextMenu");
    expect(source).toContain("<PlainText");
  });

  it("壳层不再包含 ThemeMenu 和移动底栏预留，主题只留在设置外观", () => {
    const layout = sourceOf("../shell/HostLayout.tsx");
    expect(layout).not.toContain("ThemeMenu");
    expect(layout).not.toContain("pb-20");
    expect(layout).not.toContain("pb-24");
    expect(layout).toContain("AppMenuDrawer");
    const account = sourceOf("../shell/AccountView.tsx");
    expect(account).not.toContain("复制脱敏诊断报告");
    expect(account).toContain("apiFetchRawJson");
  });
});
