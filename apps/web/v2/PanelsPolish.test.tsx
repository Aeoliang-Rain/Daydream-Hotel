// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { FluentProvider, webLightTheme } from "@fluentui/react-components";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Account } from "../../../platform/sdk/src/client";

const rpcMock = vi.fn();
const postMock = vi.fn();
const nativeFlag = { value: false };
const windowsFlag = { value: false };

vi.mock("./hotelStartup", () => ({
  product: "traveler",
  title: "白日梦酒店",
  version: "0.3.2-preview",
  key: "ddh.traveler.notice",
  notice: "首次使用声明全文",
  preferences: {},
  saved: Promise.resolve(),
  read: () => null,
  save: vi.fn(),
  clear: vi.fn(),
}));

vi.mock("./connection", () => ({
  get native() {
    return nativeFlag.value;
  },
  get windowsClient() {
    return windowsFlag.value;
  },
  hostPlatform: "web",
  hotelReachable: () => true,
  rpc: (...args: unknown[]) => rpcMock(...args),
  post: (...args: unknown[]) => postMock(...args),
  preferences: {},
}));

import { AdminView } from "./AdminView";
import { Creator } from "./Creator";
import { LegalEditor } from "./LegalEditor";
import { PolicyView, TextSnapshot, parseLegalDocument } from "./LegalView";
import { LoginTool } from "./LoginTool";
import { formatGapRanges } from "./RecoveryPanel";
import { SettingsView } from "./SettingsView";
import { StoragePanel } from "./StoragePanel";
import { StudioView } from "./StudioView";
import { PendingManage, VisitPanel } from "./VisitPanel";

const baseAccount: Account = {
  id: "11111111-1111-4111-8111-111111111111",
  name: "Alice",
  instance: "22222222-2222-4222-8222-222222222222",
  product: "traveler",
  revision: 1,
  favorites: [],
  version: "0.3.2-preview",
  channel: "preview",
};

const sampleStorageUsage = {
  thresholds: null,
  reclamation: {
    redundancy: 0,
    quarantined: 0,
    reserved: 1_000_000,
    pending: 0,
    problems: 0,
    recent: [
      {
        action: "cleanStorage",
        at: "2026-12-24T05:17:13Z",
        batch: "b-1",
        actor: "admin",
        bytes: 4096,
      },
    ],
  },
  backend: "local" as const,
  available: true,
  free: 25_000_000_000,
  reserve: 3_000_000_000,
  warning: 6_000_000_000,
  total: 60_000_000_000,
  sampled: Math.floor(Date.parse("2026-12-24T05:17:13Z") / 1000),
  files: 12,
  logical: 102400,
  physical: 65536,
  thumbnails: 8192,
  groups: [],
  places: 0,
  references: 4,
  reclaimable: 0,
  target: "vol-1",
  previewCache: { bytes: 0, entries: 0, maxBytes: 1024, hits: 0 },
  metrics: {
    database: 0,
    bytes: 0,
    metadata: 0,
    historical: 0,
    staged: 0,
    audit: 0,
    source: 0,
    packages: 0,
    current: 0,
    pressure: null,
    recent: [{ at: "2026-12-24T05:17:13Z", actor: "admin", action: "cleanStorage", detail: {} }],
    trend: [
      {
        at: "2026-12-24T05:17:13Z",
        free: 25_000_000_000,
        logical: 102400,
        database: 4096,
        pressure: "ready",
      },
    ],
  },
  tables: null,
};

const sampleSdkPolicy = {
  revision: 1,
  self: baseAccount.id,
  modes: [],
  access: [],
  people: [],
  dreams: [],
  policies: [],
  memberships: [],
  quotas: [],
  audit: [],
  management: { policy: true, quota: true, owner: true },
};

describe("High-frequency Web panels polish (C4 / C5.2 / C5.3 / C5.4)", () => {
  beforeEach(() => {
    rpcMock.mockReset();
    postMock.mockReset();
    nativeFlag.value = false;
    windowsFlag.value = false;
  });

  afterEach(() => {
    vi.useRealTimers();
    cleanup();
    vi.restoreAllMocks();
  });

  it("VisitPanel denoises Web local permissions into a single info bar and formats expiry in zh-CN 24h", async () => {
    nativeFlag.value = false;
    const expires = Math.floor(Date.parse("2026-12-24T06:08:00Z") / 1000);
    rpcMock.mockResolvedValue({
      ...baseAccount,
      loginChoices: {
        preset: "personal",
        expires,
        cloudAllowed: [],
        localAllowed: [],
      },
    });

    render(
      <FluentProvider theme={webLightTheme}>
        <VisitPanel account={baseAccount} />
      </FluentProvider>,
    );

    await waitFor(() => {
      expect(screen.getByLabelText("本机逐项权限状态")).toBeTruthy();
    });
    expect(screen.queryByText("仅本机客户端")).toBeNull();
    expect(screen.getByText(/网页版也可分别管理云端和本机权限/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "管理本机权限" })).toBeTruthy();
    expect(screen.queryByText(/鉴权|业务前端/)).toBeNull();
    expect(screen.queryByLabelText("通知（普通）：仅本机客户端")).toBeNull();

    const expiryNode = screen.getByLabelText(/本次登录期限/);
    expect(expiryNode.textContent).not.toMatch(/\b(?:AM|PM)\b/i);
    expect(expiryNode.textContent).toMatch(/2026/);
  });

  it("VisitPanel pins enabled native permissions with semantic badges, collapses disabled items, renders 6 retention chips, and shows inline spinner during openLocalManager", async () => {
    nativeFlag.value = true;
    let finishManage!: (v: unknown) => void;
    rpcMock.mockImplementation((cmd: string) => {
      if (cmd === "me") {
        return Promise.resolve({
          ...baseAccount,
          loginChoices: {
            preset: "custom",
            expires: Math.floor(Date.parse("2026-12-24T13:30:00Z") / 1000),
            cloudAllowed: ["payment"],
            localAllowed: ["notifications", "screenCapture"],
            retention: {
              rememberAccount: true,
              retainLocalData: true,
              keepLoggedIn: false,
              autoLogin: false,
              backgroundOnline: true,
              retainDeviceKeys: false,
            },
          },
        });
      }
      if (cmd === "manageLocalPermissions") {
        return new Promise((resolve) => {
          finishManage = resolve;
        });
      }
      return Promise.resolve({});
    });

    const { container } = render(
      <FluentProvider theme={webLightTheme}>
        <VisitPanel account={baseAccount} />
      </FluentProvider>,
    );

    await waitFor(() => {
      expect(screen.getByLabelText("通知（普通）：已开启")).toBeTruthy();
    });

    // Retention renders as 6 compact status chips.
    const chipList = screen.getByRole("list", { name: "账号保留状态芯片" });
    const chips = chipList.querySelectorAll("li");
    expect(chips.length).toBe(6);
    expect(chipList.textContent).toContain("记住账号 · 开启");
    expect(chipList.textContent).toContain("保持登录 · 关闭");

    // Local permission group omits duplicate count in title (badge owns count) and pins enabled items above collapsed disclosure.
    const localGroup = screen.getByLabelText("本机逐项权限状态");
    const localTitle = localGroup.querySelector("strong")?.textContent;
    expect(localTitle).toBe("本机权限（仅在这台设备生效）");
    expect(localTitle).not.toContain("已开启");
    const cloudGroup = screen.getByLabelText("云端逐项权限状态");
    expect(cloudGroup.querySelector("strong")?.textContent).toBe("云端权限（在当前酒店生效）");
    const localDetails = localGroup.querySelector("details") as HTMLDetailsElement;
    expect(localDetails).toBeTruthy();
    expect(localDetails.open).toBe(false);
    expect(localDetails.querySelector("summary")?.textContent).toContain(
      "查看其余 14 项未开启权限",
    );

    const enabledNormal = screen.getByLabelText("通知（普通）：已开启");
    const enabledHigh = screen.getByLabelText("屏幕采集（高风险）：已开启");
    expect(localDetails.contains(enabledNormal)).toBe(false);
    expect(localDetails.contains(enabledHigh)).toBe(false);
    expect(localDetails.contains(screen.getByLabelText("后台运行（普通）：已关闭"))).toBe(true);

    // Clicking "管理本机权限" displays inline spinner + "等待独立窗口确认…" while blocked.
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "管理本机权限" }));
    });
    expect(screen.getByText("等待独立窗口确认…")).toBeTruthy();
    expect(container.querySelector(".fui-Spinner")).toBeTruthy();

    await act(async () => {
      finishManage({ changed: false });
    });
    await waitFor(() => {
      expect(screen.queryByText("等待独立窗口确认…")).toBeNull();
    });
  });

  it("PendingManage debounces focus/visibilitychange (400ms) and polls silently every 3000ms while visible", async () => {
    vi.useFakeTimers();
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      value: "visible",
    });
    const onDone = vi.fn();
    rpcMock
      .mockResolvedValueOnce({ state: "pending" })
      .mockResolvedValueOnce({ state: "pending" })
      .mockResolvedValueOnce({ state: "completed", discardSyncKey: true });

    render(
      <FluentProvider theme={webLightTheme}>
        <PendingManage
          task={{
            id: "11111111-1111-4111-8111-111111111111",
            url: "https://id.example.test/_ddh/manage/11111111-1111-4111-8111-111111111111",
            mode: "external",
          }}
          onDone={onDone}
          onClose={vi.fn()}
        />
      </FluentProvider>,
    );

    // Burst of focus + visibilitychange within 400ms coalesces into a single check.
    act(() => {
      window.dispatchEvent(new Event("focus"));
      document.dispatchEvent(new Event("visibilitychange"));
    });
    expect(rpcMock).not.toHaveBeenCalled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(400);
    });
    expect(rpcMock).toHaveBeenCalledTimes(1);
    expect(rpcMock).toHaveBeenCalledWith("checkManagePrompt", {
      prompt: "11111111-1111-4111-8111-111111111111",
    });
    expect(onDone).not.toHaveBeenCalled();

    // Hidden tab skips background interval polling.
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      value: "hidden",
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(rpcMock).toHaveBeenCalledTimes(1);

    // Visible tab resumes 3000ms silent polling and completes automatically.
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      value: "visible",
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(rpcMock).toHaveBeenCalledTimes(2);
    expect(onDone).not.toHaveBeenCalled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(rpcMock).toHaveBeenCalledTimes(3);
    expect(onDone).toHaveBeenCalledWith("已在独立管理页完成撤销并轮换同步密钥。", "completed");
  });

  it("Studio Creator.css aligns 3-col form top and switches toggle icon when expanded", async () => {
    const creatorCss = readFileSync(resolve(process.cwd(), "v2/Creator.css"), "utf8");
    expect(creatorCss).toMatch(/\.creatorFields\s*\{[^}]*align-items:\s*flex-start/s);
    expect(creatorCss).toMatch(/\.creator\s+\.fui-Input\s*\{[^}]*min-height:\s*36px/s);
    expect(creatorCss).toMatch(/\.creator\s+\.fui-Input__input\s*\{[^}]*min-height:\s*32px/s);

    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "projects") return [];
      if (cmd === "forgeState") return { enabled: false };
      if (cmd === "studioData") return [];
      return {};
    });
    postMock.mockResolvedValue({ configured: false });

    render(
      <FluentProvider theme={webLightTheme}>
        <Creator hotel="h1" debug={false} run={(fn) => void fn()} history={() => null} />
      </FluentProvider>,
    );

    const expandedBtn = await screen.findByRole("button", { name: "收起创建表单" });
    expect(expandedBtn.getAttribute("aria-expanded")).toBe("true");
    const expandedSvg = expandedBtn.querySelector("svg")?.innerHTML;
    expect(expandedSvg).toBeTruthy();

    const title = document.querySelector<HTMLInputElement>('input[name="title"]');
    if (!title) throw Error("Missing creation title");
    fireEvent.change(title, { target: { value: "海岛旅店" } });
    fireEvent.click(expandedBtn);
    const collapsedBtn = await screen.findByRole("button", { name: "创建梦境" });
    expect(collapsedBtn.getAttribute("aria-expanded")).toBe("false");
    const collapsedSvg = collapsedBtn.querySelector("svg")?.innerHTML;
    expect(collapsedSvg).toBeTruthy();
    expect(expandedSvg).not.toBe(collapsedSvg);
    fireEvent.click(collapsedBtn);
    expect(screen.getByDisplayValue("海岛旅店")).toBe(title);
    fireEvent.click(screen.getByText("放弃草稿"));
    fireEvent.click(await screen.findByText("取消"));
    expect(title.value).toBe("海岛旅店");
    fireEvent.click(screen.getByText("放弃草稿"));
    fireEvent.click(await screen.findByText("确认继续"));
    await waitFor(() => expect(title.value).toBe(""));
  });

  it("keeps the Studio draft only within the current account, hotel and session", async () => {
    rpcMock.mockImplementation(async (cmd: string) =>
      cmd === "forgeState" ? { enabled: false } : [],
    );
    postMock.mockResolvedValue({ configured: false });
    const run = (fn: () => Promise<unknown>) => void fn();
    const studio = (me: Account) => (
      <FluentProvider theme={webLightTheme}>
        <StudioView me={me} page={0} run={run} />
      </FluentProvider>
    );
    let me: Account = { ...baseAccount, product: "studio", context: "first" };
    const app = render(studio(me));
    for (const change of [{ id: "other" }, { instance: "elsewhere" }, { context: "next" }]) {
      const summary = await screen.findByRole("textbox", { name: /简介/ });
      const source = screen.getByRole("textbox", { name: /公开仓库地址/ });
      fireEvent.change(summary, { target: { value: "未发布简介" } });
      fireEvent.change(source, { target: { value: "https://github.com/example/studio" } });
      fireEvent.click(screen.getByRole("button", { name: "收起创建表单" }));
      app.rerender(studio({ ...me }));
      fireEvent.click(screen.getByRole("button", { name: "创建梦境" }));
      expect(screen.getByDisplayValue("未发布简介")).toBe(summary);
      expect(screen.getByDisplayValue("https://github.com/example/studio")).toBe(source);
      me = { ...me, ...change };
      app.rerender(studio(me));
      await screen.findByRole("textbox", { name: /简介/ });
      expect(screen.queryByDisplayValue("未发布简介")).toBeNull();
      expect(screen.queryByDisplayValue("https://github.com/example/studio")).toBeNull();
    }
  });

  it("LegalEditor uses 2-col Input grid without raw fieldset/details, supports missing-field jump focus, and hides setupOnly banner on 旅者档案", async () => {
    rpcMock.mockResolvedValue({
      base: 1,
      draft: null,
      current: null,
      editor: {
        fields: [
          ["name", "服务名称"],
          ["operator", "运营主体"],
          ["support", "支持联络"],
          ["privacy", "隐私联络"],
          ["region", "适用地域"],
          ["service", "功能与平台"],
        ],
        process: [
          ["code", "用途编号"],
          ["purpose", "处理目的"],
          ["fields", "字段与来源"],
        ],
        template: { terms: "# 协议", privacy: "# 隐私" },
      },
      context: { flows: "酒店账号与存储", flowsDigest: "digest-1" },
      preview: {
        missing: ["支持联络", "用途 1 · 唯一用途编号"],
      },
    });

    const scrollSpy = vi.fn();
    Element.prototype.scrollIntoView = scrollSpy;

    const { container } = render(
      <FluentProvider theme={webLightTheme}>
        <LegalEditor setupOnly activeNav="酒店管理" />
      </FluentProvider>,
    );

    await waitFor(() => {
      expect(container.querySelector('[data-legal-grid="short-facts"]')).toBeTruthy();
    });

    // Zero raw <fieldset> or <details> nesting.
    expect(container.querySelectorAll("fieldset").length).toBe(0);
    expect(container.querySelectorAll("details").length).toBe(0);

    // Setup banner visible on 酒店管理.
    expect(container.querySelector('[data-legal-setup-banner="true"]')).toBeTruthy();

    // Short metadata fields use <input>, long prose uses <textarea>.
    const shortGrid = container.querySelector('[data-legal-grid="short-facts"]')!;
    expect(shortGrid.querySelectorAll("input").length).toBe(5);
    expect(shortGrid.querySelectorAll("textarea").length).toBe(0);
    expect(container.querySelector('textarea[data-legal-field="service"]')).toBeTruthy();

    // Clicking missing-field jump focuses and scrolls to the target input.
    const jumpSupport = screen.getByRole("button", { name: "定位：支持联络" });
    fireEvent.click(jumpSupport);
    const supportInput = container.querySelector('input[data-legal-field="support"]');
    expect(document.activeElement).toBe(supportInput);
    expect(scrollSpy).toHaveBeenCalled();

    // Collapse purpose 1 then jump to its missing field -> auto-expands & focuses.
    const collapsePurpose = screen.getByRole("button", { name: "收起" });
    fireEvent.click(collapsePurpose);
    const jumpUseCode = screen.getByRole("button", { name: "定位：用途 1 · 唯一用途编号" });
    fireEvent.click(jumpUseCode);
    await waitFor(() => {
      const codeInput = screen.getByLabelText(/用途编号/);
      expect(document.activeElement).toBe(codeInput);
    });
    expect(container.querySelector(".fui-Label__required")?.textContent).toBe("*");

    // In setupOnly mode switched to 旅者档案 (both explicit activeNav and DOM fallback), setup banner is hidden.
    cleanup();
    const { container: profileContainer } = render(
      <FluentProvider theme={webLightTheme}>
        <main>
          <h1>旅者档案</h1>
          <LegalEditor setupOnly />
        </main>
      </FluentProvider>,
    );
    await waitFor(() => {
      expect(profileContainer.querySelector('[data-legal-grid="short-facts"]')).toBeTruthy();
    });
    expect(profileContainer.querySelector('[data-legal-setup-banner="true"]')).toBeNull();
  });

  it("LegalView renders structured headings, <dl> tables, bullet lists, and nowrap ISO dates", () => {
    const sampleDoc = [
      "# 酒店隐私与个人信息保护规则",
      "",
      "服务名称\u3000白日梦酒店 Preview",
      "运营主体\u3000白日梦测试运营方",
      "发布及生效日期\u30002026-12-23 UTC",
      "",
      "## 1\u3000处理哪些信息",
      "",
      "- **连接及安全。** 记录必要连接信息，2026-12-23 起适用。",
    ].join("\n");

    const parsed = parseLegalDocument(sampleDoc);
    expect(parsed.map((b) => b.kind)).toEqual(["heading", "dl", "heading", "list"]);

    const { container } = render(
      <FluentProvider theme={webLightTheme}>
        <PolicyView
          policy={{
            digest: "d".repeat(64),
            instance: "inst-1",
            scope: "hotel",
            date: "2026-12-23",
            revision: 1,
            terms: "# 酒店用户协议\n\n服务名称\u3000白日梦酒店 Preview",
            privacy: sampleDoc,
            contact: "privacy@hotel.example",
            operator: "白日梦测试运营方",
            name: "白日梦酒店 Preview",
            rights: "可通过邮件提交请求。",
            optional: [],
            agreementDigest: "a".repeat(64),
            privacyDigest: "p".repeat(64),
          }}
        />
      </FluentProvider>,
    );

    // No raw markdown heading prefixes rendered.
    expect(container.textContent).not.toContain("# 酒店隐私与个人信息保护规则");
    expect(container.textContent).not.toContain("## 1");
    expect(
      screen.getByRole("heading", { level: 4, name: "酒店隐私与个人信息保护规则" }),
    ).toBeTruthy();

    // Key-value lines rendered as <dl><dt>/<dd>.
    const dts = Array.from(container.querySelectorAll("dl dt")).map((n) => n.textContent);
    expect(dts).toContain("服务名称");
    expect(dts).toContain("发布及生效日期");
    expect(dts).toContain("酒店编号");

    // ISO dates wrapped in <time dateTime="2026-12-23"> with nowrap class.
    const times = Array.from(container.querySelectorAll('time[datetime="2026-12-23"]'));
    expect(times.length).toBeGreaterThanOrEqual(2);
    for (const t of times) {
      expect(t.className.length).toBeGreaterThan(0);
    }

    // Every LegalView disclosure <summary> renders an explicit rotating chevron indicator (R2-UI-1).
    const summaries = Array.from(container.querySelectorAll("details > summary"));
    expect(summaries.length).toBe(3);
    for (const s of summaries) {
      expect(s.getAttribute("data-has-chevron")).toBe("true");
      expect(s.querySelector('svg[data-disclosure-chevron="true"]')).toBeTruthy();
    }

    cleanup();
    const { container: snapContainer } = render(
      <FluentProvider theme={webLightTheme}>
        <TextSnapshot value={sampleDoc} title="privacy.txt" />
      </FluentProvider>,
    );
    expect(snapContainer.querySelectorAll("ul li strong").length).toBe(1);
  });

  it("all inline-flex disclosure summaries, LoginTool toggle, LegalView container query, and mobile shelf scrim meet R2 UI polish", () => {
    const legalSrc = readFileSync(resolve(process.cwd(), "v2/LegalView.tsx"), "utf8");
    expect(legalSrc).toContain('containerType: "inline-size"');
    expect(legalSrc).toContain('"@container (max-width: 380px)"');
    expect(legalSrc).toContain('gridTemplateColumns: "minmax(88px, 128px) minmax(0, 1fr)"');
    expect(legalSrc).toContain('overflowWrap: "break-word"');
    const details = legalSrc.slice(legalSrc.indexOf("  dd: {"), legalSrc.indexOf("  list: {"));
    expect(details).toContain('overflowWrap: "anywhere"');
    expect(details).toContain("minWidth: 0");

    for (const rel of ["v2/AdminView.tsx", "v2/StoragePanel.tsx"]) {
      const src = readFileSync(resolve(process.cwd(), rel), "utf8");
      expect(src).toContain('"& summary:not([data-has-chevron])::before"');
      expect(src).toContain('"& details[open] > summary:not([data-has-chevron])::before"');
      expect(src).toContain('"&::-webkit-details-marker"');
    }
    for (const rel of ["v2/Creator.css", "v2/Studio.css"]) {
      const src = readFileSync(resolve(process.cwd(), rel), "utf8");
      expect(src).toContain("summary:not([data-has-chevron])::before");
      expect(src).toContain("details[open] > summary:not([data-has-chevron])::before");
      expect(src).toContain("summary::-webkit-details-marker");
    }

    const hotelCss = readFileSync(resolve(process.cwd(), "v2/hotel.css"), "utf8");
    expect(
      hotelCss.match(/var\(--colorNeutralBackground2\)\s+72%,\s*transparent\s+96%/g)?.length,
    ).toBe(4);
    expect(
      hotelCss.match(/\.sky\s+\.shelfWelcome\s+p\s*\{\s*max-width:\s*min\(22ch,\s*68%\);/g)?.length,
    ).toBe(2);

    const { container } = render(
      <FluentProvider theme={webLightTheme}>
        <LoginTool select={vi.fn()} busy={false} />
      </FluentProvider>,
    );
    const aiBtn = screen.getByRole("button", { name: "登录时配对 AI（可选）" });
    expect(aiBtn.getAttribute("aria-expanded")).toBe("false");
    expect(container.querySelector("button svg")).toBeTruthy();
  });

  it("enforces R5 UI polish: full-row disclosures, sticky settings rail, 3-col studio grid, rail/bottom spacing, gap merging, mask fade, and settings metadata", async () => {
    // R5-UI-1: full-row flex summaries across LegalView, VisitPanel, hotel.css
    const legalSrc = readFileSync(resolve(process.cwd(), "v2/LegalView.tsx"), "utf8");
    expect(legalSrc).toContain('display: "flex"');
    expect(legalSrc).toContain('width: "100%"');
    expect(legalSrc).toContain('minHeight: "44px"');
    expect(legalSrc).toContain("colorNeutralBackground1Hover");

    const visitSrc = readFileSync(resolve(process.cwd(), "v2/VisitPanel.tsx"), "utf8");
    expect(visitSrc).toContain('display: "flex"');
    expect(visitSrc).toContain('data-has-chevron="true"');
    expect(visitSrc).toContain('appearance="outline"');
    expect(visitSrc).toContain("<ArrowSyncRegular />");

    const hotelCss = readFileSync(resolve(process.cwd(), "v2/hotel.css"), "utf8");
    expect(hotelCss).toMatch(/\.sky\s+summary\s*\{[^}]*display:\s*flex;[^}]*width:\s*100%;/s);
    expect(hotelCss).toContain(".sky summary:not([data-has-chevron])::before");
    // R5-UI-2: sticky desktop settings nav + mobile static reset
    expect(hotelCss).toMatch(/\.preferences\s+nav\s*\{[^}]*position:\s*sticky;[^}]*top:\s*24px;/s);
    expect(hotelCss).toMatch(/@container\s*\(width\s*<=\s*720px\)[\s\S]*position:\s*static;/);
    // R5-UI-4: 22px desktop nav icons + 2px mobile pill breathing room
    expect(hotelCss).toMatch(/\.rail\s+button:not\(\.mark\)\s+svg\s*\{[^}]*width:\s*22px;/s);
    expect(hotelCss).toMatch(
      /\[data-layout="phone"\]\s+\.rail\s+button\[aria-current="page"\]::before\s*\{[^}]*top:\s*2px;/s,
    );
    // R5-UI-8: night disabled button border token
    expect(hotelCss).toMatch(
      /\.sky\[data-tone="night"\]\s+\.fui-Button:disabled\s*\{[^}]*border-color:\s*var\(--colorNeutralStrokeDisabled\);/s,
    );

    // R5-UI-3: explicit 3-column studio create grid with 1fr narrow fallback
    const creatorCss = readFileSync(resolve(process.cwd(), "v2/Creator.css"), "utf8");
    expect(creatorCss).toContain("grid-template-columns: repeat(3, minmax(0, 1fr))");
    expect(creatorCss).toMatch(
      /@container\s+studio\s*\(max-width:\s*640px\)[\s\S]*grid-template-columns:\s*1fr;/,
    );

    // R5-UI-5: contiguous missing-hour range folding
    const baseHour = Math.floor(new Date(2026, 11, 25, 5, 0, 0).getTime() / 1000);
    const contiguous = Array.from({ length: 18 }, (_, i) => baseHour + i * 3600);
    expect(formatGapRanges(contiguous)).toEqual(["12/25 05:00–22:00"]);
    const splitGaps = [
      baseHour,
      baseHour + 3600,
      baseHour + 5 * 3600,
      Math.floor(new Date(2026, 11, 25, 23, 0, 0).getTime() / 1000),
      Math.floor(new Date(2026, 11, 26, 0, 0, 0).getTime() / 1000),
    ];
    expect(formatGapRanges(splitGaps)).toEqual([
      "12/25 05:00–06:00",
      "12/25 10:00",
      "12/25 23:00–12/26 00:00",
    ]);

    // R5-UI-6: mobile portrait backdrop fade mask + merged single-row accepted policy
    const arrivalCss = readFileSync(resolve(process.cwd(), "v2/Arrival.css"), "utf8");
    expect(arrivalCss).toContain(
      "mask-image: linear-gradient(to bottom, currentColor 72%, transparent 100%)",
    );
    const { container: policyWrap } = render(
      <FluentProvider theme={webLightTheme}>
        <PolicyView
          confirmed
          confirmedAction={<button type="button">取消接受，暂不登录</button>}
          policy={{
            digest: "d".repeat(64),
            instance: "inst-1",
            scope: "hotel",
            date: "2026-12-26",
            revision: 2,
            terms: "# 条款",
            privacy: "# 隐私",
            contact: "privacy@hotel.example",
            operator: "Daydream",
            name: "白日梦酒店",
            rights: "权利",
            optional: [],
            agreementDigest: "a".repeat(64),
            privacyDigest: "p".repeat(64),
          }}
        />
      </FluentProvider>,
    );
    const acceptedRow = policyWrap.querySelector(".legalAcceptedRow");
    expect(acceptedRow?.textContent).toContain("已接受第 2 版协议");
    expect(acceptedRow?.textContent).toContain("取消接受，暂不登录");
    cleanup();

    // R5-UI-8: SettingsView semantic <dl> software metadata with monospace instance UUID & copy button
    postMock.mockResolvedValue({ current: baseAccount.id, context: "ctx", others: [] });
    rpcMock.mockResolvedValue({
      ...baseAccount,
      loginChoices: { preset: "personal", cloudAllowed: [], localAllowed: [] },
    });
    const { container: settingsWrap } = render(
      <FluentProvider theme={webLightTheme}>
        <SettingsView
          prepared={{
            app: "traveler",
            version: "0.3.2-preview",
            text: "声明",
            digest: "a".repeat(64),
            summary: ["摘要"],
          }}
          run={(fn) => void fn()}
          account={{ ...baseAccount, product: "admin" }}
          logout={vi.fn()}
          appearance={<div />}
        />
      </FluentProvider>,
    );
    await waitFor(() => {
      const metaDl = settingsWrap.querySelector("dl.settingsMeta");
      expect(metaDl).toBeTruthy();
      expect(metaDl?.querySelector("code")?.textContent).toBe(baseAccount.instance);
    });
    expect(screen.getByRole("button", { name: "复制标识" })).toBeTruthy();
    const nav = screen.getByRole("navigation", { name: "设置" });
    const tab = screen.getByRole("button", { name: "外观与动态效果" });
    tab.focus();
    fireEvent.click(tab);
    expect(tab.getAttribute("aria-current")).toBe("true");
    vi.spyOn(nav, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, 180, 40));
    vi.spyOn(tab, "getBoundingClientRect").mockReturnValue(new DOMRect(130, 0, 140, 40));
    fireEvent.resize(window);
    expect(nav.scrollLeft).toBe(90);
    expect(document.activeElement).toBe(tab);
  });

  it("AdminView unifies overview cards, StoragePanel renders segmented capacity bar, hides spurious 使用中 when unfiltered, and formats zh-CN 24h timestamps", async () => {
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "catalog") return [];
      if (cmd === "storage") return [];
      if (cmd === "fileStorage") return sampleStorageUsage;
      if (cmd === "sdkPolicy") return sampleSdkPolicy;
      return {};
    });

    const { container } = render(
      <FluentProvider theme={webLightTheme}>
        <AdminView account={{ ...baseAccount, product: "admin" }} run={(fn) => void fn()} />
      </FluentProvider>,
    );

    await waitFor(() => {
      expect(container.querySelector('[data-overview-card="protocol"]')).toBeTruthy();
    });
    expect(container.querySelector('[data-overview-card="edition"]')).toBeTruthy();
    expect(container.querySelector('[data-overview-card="featured"]')).toBeTruthy();
    expect(container.querySelector('[data-overview-card="reports"]')).toBeTruthy();

    // Switch to Storage tab.
    await act(async () => {
      fireEvent.click(screen.getByRole("tab", { name: "存储与记录" }));
    });

    await waitFor(() => {
      expect(container.querySelector('[data-storage-capacity="true"]')).toBeTruthy();
    });

    // Visual segmented capacity bar renders SVG segments.
    expect(container.querySelector('svg[role="img"] [data-segment="used"]')).toBeTruthy();
    expect(container.querySelector('svg[role="img"] [data-segment="reserve"]')).toBeTruthy();
    expect(container.querySelector('svg[role="img"] [data-segment="writable"]')).toBeTruthy();

    // Spurious "· 使用中" is NOT shown when no advanced filter is active.
    const filterSummary = Array.from(container.querySelectorAll("summary")).find((s) =>
      s.textContent?.includes("按聊天、时间、大小和归属筛选"),
    );
    expect(filterSummary).toBeTruthy();
    expect(filterSummary?.textContent?.trim()).toBe("按聊天、时间、大小和归属筛选");
    expect(filterSummary?.textContent).not.toContain("使用中");

    // Applying a non-default filter updates summary cleanly, and clearing restores default without "使用中".
    const stateSelect = screen.getByLabelText("文件状态") as HTMLSelectElement;
    fireEvent.change(stateSelect, { target: { value: "expired" } });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "应用筛选" }));
    });
    await waitFor(() => {
      expect(filterSummary?.textContent).toContain("已过期");
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "清除全部筛选" }));
    });
    await waitFor(() => {
      expect(filterSummary?.textContent?.trim()).toBe("按聊天、时间、大小和归属筛选");
    });

    // Timestamps use zh-CN 24h formatting (no AM/PM).
    expect(container.textContent).not.toMatch(/\b(?:AM|PM)\b/i);
    expect(container.textContent).toMatch(/采样于\s+2026/);
  });

  it("StoragePanel standalone does not render AM/PM timestamps", async () => {
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "fileStorage") return sampleStorageUsage;
      if (cmd === "sdkPolicy") return sampleSdkPolicy;
      return {};
    });
    const { container } = render(
      <FluentProvider theme={webLightTheme}>
        <StoragePanel />
      </FluentProvider>,
    );
    await waitFor(() => {
      expect(container.querySelector('[data-storage-capacity="true"]')).toBeTruthy();
    });
    expect(container.textContent).not.toMatch(/\b(?:AM|PM)\b/i);
  });
});
