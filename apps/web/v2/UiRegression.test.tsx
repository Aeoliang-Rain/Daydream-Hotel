// @vitest-environment jsdom
import { FluentProvider, webLightTheme } from "@fluentui/react-components";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useRef, useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Account } from "../../../platform/sdk/src/client";
import { sdkVersion } from "../../../platform/sdk/src/index";
import { NumberStepper } from "./NumberStepper";

const rpcMock = vi.fn();
const postMock = vi.fn();
const nativeFlag = { value: false };
const windowsFlag = { value: false };

vi.mock("./connection", () => ({
  get native() {
    return nativeFlag.value;
  },
  get windowsClient() {
    return windowsFlag.value;
  },
  desktopTarget: "",
  hostPlatform: "web",
  hotelReachable: () => true,
  rpc: (...args: unknown[]) => rpcMock(...args),
  post: (...args: unknown[]) => postMock(...args),
  preferences: {},
}));

import { AdminView } from "./AdminView";
import { BackgroundIndicators } from "./BackgroundActivity";
import { LegalNotice } from "./LegalNotice";
import { useLocationConsent } from "./LocationPrompt";
import {
  NativeAccounts,
  Policy as NativeRetentionPolicy,
  normal as normalRetention,
} from "./NativeAccounts";
import { History } from "./RecoveryPanel";
import { StoragePanel } from "./StoragePanel";
import { prepare as prepareTemplate } from "./StudioTemplates";
import { LoginMethods } from "./modes";
import { Dreams } from "./shelf";

const baseAccount: Account = {
  id: "11111111-1111-4111-8111-111111111111",
  name: "Alice",
  instance: "22222222-2222-4222-8222-222222222222",
  product: "traveler",
  revision: 1,
  favorites: [],
  version: "0.3.1",
  channel: "stable",
};

describe("Web UI, Performance & Requirement regressions", () => {
  beforeEach(() => {
    rpcMock.mockReset();
    postMock.mockReset();
    nativeFlag.value = false;
    windowsFlag.value = false;
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it("LoginMethods decrements live countdown every second from ticketExpiresAt while waiting (UI-08, B3)", async () => {
    vi.useFakeTimers();
    nativeFlag.value = true;
    const now = Date.now();
    postMock.mockResolvedValue({
      mode: "internal",
      opened: true,
      ticketExpiresAt: now + 180_000,
      loginExpiresAt: now + 300_000,
    });
    rpcMock.mockRejectedValue(Error("SIGNED_OUT"));
    const prevProduct = import.meta.env.VITE_PRODUCT;
    import.meta.env.VITE_PRODUCT = "admin";
    try {
      render(<LoginMethods available={["internal"]} onChange={vi.fn()} reset={vi.fn()} />);
      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "内置认证" }));
      });
      expect(screen.getByText(/请在独立认证窗口完成登录/)).toBeTruthy();
      expect(screen.getByText(/剩余约 180 秒/)).toBeTruthy();
      expect(screen.getByRole("button", { name: "重新核验登录状态" })).toBeTruthy();
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      expect(screen.getByText(/剩余约 175 秒/)).toBeTruthy();
      await act(async () => {
        vi.advanceTimersByTime(175_000);
      });
      expect(screen.getByText(/初始认证票据已过期/)).toBeTruthy();
      expect(screen.getByRole("button", { name: "重新发起登录" })).toBeTruthy();
    } finally {
      import.meta.env.VITE_PRODUCT = prevProduct;
    }
  });

  it.each([
    "cancel",
    "cancel-retry",
    "deadline",
    "ticket",
    "LOGIN_CANCELLED",
    "LOGIN_EXPIRED",
    "LOGIN_SUPERSEDED",
    "ACCOUNT_CHANGED",
    "CONNECTION_EXPIRED",
  ])("requires a fresh Web route after %s during internal sign-in", async (reason) => {
    vi.useFakeTimers();
    const reset = vi.fn();
    const previous = import.meta.env.VITE_PRODUCT;
    import.meta.env.VITE_PRODUCT = "admin";
    const route = "r".repeat(43);
    const loginAttempt = "a".repeat(64);
    const approvalOrigin = "https://id.example.test";
    const authorize = `${approvalOrigin}/_ddh/start/${"t".repeat(43)}`;
    const webSite = {
      architecture: "compatibility" as const,
      site: "hotel" as const,
      approvalOrigin,
      instance: baseAccount.instance,
      connection: { entry: "https://hotel.example.test", proxies: [], headers: [], cookies: [] },
      webIsolation: "separate-origin" as const,
    };
    const popup = {
      opener: window as Window | null,
      closed: false,
      close: vi.fn(),
      location: { replace: vi.fn() },
    };
    const open = vi.spyOn(window, "open").mockReturnValue(popup as unknown as Window);
    if (reason === "CONNECTION_EXPIRED") postMock.mockRejectedValueOnce(Error(reason));
    postMock.mockResolvedValueOnce({
      mode: "internal",
      loginAttempt,
      authorize,
      ticketExpiresAt: Date.now() + 1000,
      loginExpiresAt: Date.now() + 3000,
      webIsolation: webSite.webIsolation,
    });
    if (reason === "cancel-retry") postMock.mockRejectedValueOnce(Error("REQUEST_TIMEOUT"));
    postMock.mockResolvedValueOnce({ cancelled: true });
    const ended = reason.startsWith("LOGIN_") || reason === "ACCOUNT_CHANGED";
    rpcMock.mockRejectedValue(Error(ended ? reason : "SIGNED_OUT"));
    try {
      render(
        <LoginMethods
          webSite={webSite}
          route={route}
          available={["internal"]}
          onChange={vi.fn()}
          reset={reset}
        />,
      );
      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "内置认证" }));
      });
      expect(postMock).toHaveBeenCalledWith(
        "login?mode=internal",
        expect.objectContaining({ route }),
      );
      expect(popup.opener).toBeNull();
      if (reason === "CONNECTION_EXPIRED") {
        expect(popup.close).toHaveBeenCalled();
        expect(rpcMock).not.toHaveBeenCalled();
      } else {
        expect(popup.location.replace).toHaveBeenCalledWith(authorize);
        expect(rpcMock).toHaveBeenCalledWith("me", { loginAttempt }, expect.any(AbortSignal));
      }
      if (reason === "cancel-retry") {
        await act(async () => {
          fireEvent.click(screen.getByRole("button", { name: "取消登录" }));
        });
        expect(reset).not.toHaveBeenCalled();
        expect(screen.queryByRole("button", { name: /内置认证|重新发起登录/ })).toBeNull();
        await act(async () => {
          fireEvent.click(screen.getByRole("button", { name: "重试取消登录" }));
        });
        expect(postMock.mock.calls.slice(1)).toEqual([
          ["cancel", { loginAttempt }],
          ["cancel", { loginAttempt }],
        ]);
      } else if (reason === "cancel" || reason === "deadline" || reason === "ticket") {
        await act(async () => {
          await vi.advanceTimersByTimeAsync(reason === "deadline" ? 3000 : 1000);
        });
        if (reason !== "deadline") {
          const name = reason === "ticket" ? "取消并重新核对连接" : "取消登录";
          await act(async () => {
            fireEvent.click(screen.getByRole("button", { name }));
          });
        }
        expect(postMock).toHaveBeenLastCalledWith("cancel", { loginAttempt });
        expect(postMock).toHaveBeenCalledTimes(2);
      } else {
        expect(postMock).toHaveBeenCalledTimes(1);
      }
      expect(reset).toHaveBeenCalledTimes(1);
    } finally {
      open.mockRestore();
      import.meta.env.VITE_PRODUCT = previous;
    }
  });

  it("shows only enabled Web login modes and preserves the legal receipt on cancel", async () => {
    nativeFlag.value = false;
    const policy = {
      digest: "d".repeat(64),
      instance: baseAccount.instance,
      scope: "hotel",
      date: "2026-12-24",
      revision: 1,
      terms: "使用协议正文",
      privacy: "隐私规则正文",
      contact: "privacy@example.test",
      operator: "Daydream",
      name: "示例酒店",
      rights: "权利说明",
      optional: [],
      agreementDigest: "e".repeat(64),
      privacyDigest: "f".repeat(64),
    };
    const { rerender } = render(
      <LoginMethods
        policy={policy}
        available={["internal", "external"]}
        onChange={vi.fn()}
        reset={vi.fn()}
      />,
    );
    expect(screen.getByRole("button", { name: "内置认证" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "外部认证" })).toBeTruthy();

    rerender(
      <LoginMethods policy={policy} available={["internal"]} onChange={vi.fn()} reset={vi.fn()} />,
    );
    expect(screen.getByRole("button", { name: "内置认证" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "外部认证" })).toBeNull();
    cleanup();

    // Uninitialized legal on Traveler shows friendly hint card instead of dead-gray buttons (C3)
    const prevProduct = import.meta.env.VITE_PRODUCT;
    import.meta.env.VITE_PRODUCT = "traveler";
    try {
      render(
        <LoginMethods policy={null} available={["external"]} onChange={vi.fn()} reset={vi.fn()} />,
      );
      expect(screen.getByText("酒店暂未开放")).toBeTruthy();
      expect(screen.getAllByText(/发布酒店使用条款/)).toHaveLength(1);
      expect(screen.getByRole("button", { name: "重新连接" })).toBeTruthy();
      expect(screen.queryByRole("button", { name: "外部认证" })).toBeNull();
    } finally {
      import.meta.env.VITE_PRODUCT = prevProduct;
    }
    cleanup();

    // Native cancel login returns to connected login card without reset() and keeps accepted legal digest (B4)
    nativeFlag.value = true;
    const resetSpy = vi.fn();
    const cancelSpy = vi.fn().mockResolvedValue(undefined);
    postMock.mockImplementation(async (path: string) => {
      if (path === "login") return { mode: "internal", opened: true };
      return { ok: true };
    });
    rpcMock.mockRejectedValue(Error("SIGNED_OUT"));
    const { container } = render(
      <LoginMethods
        policy={policy}
        available={["internal", "external"]}
        onChange={vi.fn()}
        reset={resetSpy}
        onCancelLogin={cancelSpy}
      />,
    );
    const privacyDetails = container.querySelector("details") as HTMLDetailsElement;
    privacyDetails.open = true;
    fireEvent(privacyDetails, new Event("toggle"));
    fireEvent.click(screen.getByRole("button", { name: "我同意酒店用户协议" }));
    expect(screen.getByText(/已接受第 1 版协议/)).toBeTruthy();
    const revokeBtn = screen.getByRole("button", { name: "取消接受，暂不登录" });
    expect(revokeBtn.className).toContain("legalRevokeLink");

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "内置认证" }));
    });
    expect(screen.getByText(/请在独立认证窗口完成登录/)).toBeTruthy();

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "取消登录" }));
    });
    expect(resetSpy).not.toHaveBeenCalled();
    expect(cancelSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/已接受第 1 版协议/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "内置认证" })).toBeTruthy();
  });

  it("NativeAccounts displays active session preset (including script) separately from save policy (B6)", async () => {
    postMock.mockResolvedValue({
      desktop: false,
      profiles: [],
      policy: normalRetention,
      exit: "ask",
    });
    render(
      <NativeAccounts
        signed
        me={{
          ...baseAccount,
          loginChoices: {
            cloudPrivacy: true,
            localPrivacy: false,
            device: true,
            preset: "script",
          },
        }}
      />,
    );
    await waitFor(() => {
      expect(screen.getByText("当前会话：脚本（含 AI） · 账号保存：个人")).toBeTruthy();
    });
  });

  it("offline Traveler mine() displays downloaded non-favorited dreams instead of dead-end empty state (UI-14)", async () => {
    rpcMock.mockResolvedValue([
      {
        id: "dream-offline-1",
        slug: "notes",
        title: "窗边便笺",
        summary: "离线便笺",
        category: "效率",
        version: "0.1.0",
        digest: "a".repeat(64),
        published: "2026-12-01T00:00:00Z",
        uses: 10,
        online: 0,
        recommended: false,
        manifest: { sdk: 5 },
      },
    ]);
    render(
      <Dreams
        lobby={false}
        account={{ ...baseAccount, disconnected: true, favorites: [] }}
        onAccount={vi.fn()}
        run={(fn) => void fn()}
        launcher={{ open: vi.fn(), close: vi.fn() }}
        visit={vi.fn()}
      />,
    );
    await waitFor(() => {
      expect(screen.getByText("窗边便笺")).toBeTruthy();
    });
    expect(screen.getByText("已下载的梦境")).toBeTruthy();
    expect(screen.queryByText("这里没有可离线使用的梦境")).toBeNull();
  });

  it("NumberStepper allows clearing and retyping without per-keystroke clamping, and clamps on blur (UI-15)", () => {
    const spy = vi.fn();
    function Harness() {
      const [val, setVal] = useState(12);
      return (
        <NumberStepper
          value={val}
          min={10}
          max={100}
          onChange={(next) => {
            spy(next);
            setVal(next);
          }}
          ariaLabel="额度"
        />
      );
    }
    render(<Harness />);
    const input = screen.getByLabelText("额度") as HTMLInputElement;
    fireEvent.focus(input);
    fireEvent.change(input, { target: { value: "" } });
    expect(input.value).toBe("");
    expect(spy).not.toHaveBeenCalled();

    fireEvent.change(input, { target: { value: "25" } });
    expect(spy).toHaveBeenCalledWith(25);

    fireEvent.change(input, { target: { value: "3" } });
    expect(input.value).toBe("3");
    fireEvent.blur(input);
    expect(spy).toHaveBeenLastCalledWith(10);
    expect(input.value).toBe("10");
  });

  it("LegalNotice differentiates product greetings, uses outlined buttons, and NativeAccounts omits no-op script preset (UI-15, C3)", () => {
    for (const [app, greeting] of [
      ["traveler", "初次见面，旅者"],
      ["studio", "初次见面，造梦者"],
      ["admin", "初次见面，管理员"],
    ] as const) {
      render(
        <LegalNotice
          notice={{
            app,
            version: "0.3.1",
            text: "完整声明",
            digest: "b".repeat(64),
            summary: ["第一条", "第二条"],
          }}
          web
          android={false}
          continueToApp={vi.fn()}
        />,
      );
      expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(greeting);
      const proceed = screen.getByRole("button", { name: "我已知悉，继续" });
      expect(proceed.className).toContain("fui-Button");
      expect(screen.getByText(/向下阅读，末尾可选择继续或退出/)).toBeTruthy();
      expect(
        (screen.getByRole("checkbox", { name: "仅本次知悉，不保存记录" }) as HTMLInputElement)
          .checked,
      ).toBe(false);
      expect(screen.getByRole("button", { name: "阅读完整声明及隐私说明" })).toBeTruthy();
      expect(screen.getByRole("button", { name: "保存全文" })).toBeTruthy();
      cleanup();
    }

    render(<NativeRetentionPolicy value={normalRetention} onChange={vi.fn()} disabled={false} />);
    expect(screen.queryByRole("option", { name: /脚本/ })).toBeNull();
    expect(screen.getByRole("option", { name: "个人" })).toBeTruthy();
  });

  it.each([
    { size: null, hour: null, expected: "暂无采样" },
    { size: 0, hour: null, expected: "0 B" },
    { size: 2048, hour: "2026-12-22T01:00:00Z", expected: "2 KiB" },
  ])(
    "StoragePanel keeps audit details accessible with database size $size (REQ-05)",
    async ({ size, hour, expected }) => {
      rpcMock.mockImplementation(async (cmd: string) => {
        if (cmd === "reviewCleanup") {
          return {
            plan: "preview-only",
            estimated: 0,
            shared: 1,
            staged: 1,
            expired: 1,
            references: 2,
            objects: 0,
            candidates: [
              {
                id: "0123456789abcdef",
                traveler: "owner-a",
                dream: "library",
                bytes: 4096,
                estimated: 0,
                shared: 1,
                staged: 2,
                quarantined: false,
                references: [
                  { file: "file-a", part: -1, kind: "image/png", reason: "expired", room: null },
                  {
                    file: "file-b",
                    part: 0,
                    kind: "image/png",
                    reason: "unreferenced",
                    room: "chat",
                  },
                ],
              },
            ],
            protected: [{ file: "saved", point: null, captured: null, bytes: 4, locked: null }],
          };
        }
        if (cmd === "fileStorage") {
          return {
            thresholds: null,
            reclamation: {
              redundancy: 0,
              quarantined: 0,
              reserved: 0,
              pending: 0,
              problems: 0,
              recent: [],
            },
            backend: "local",
            available: true,
            free: 10_000_000,
            reserve: 0,
            warning: 2_000_000,
            total: 20_000_000,
            sampled: 0,
            files: 0,
            logical: 0,
            physical: 0,
            thumbnails: 0,
            groups: [],
            places: 0,
            references: 0,
            reclaimable: 0,
            stagingOverlap: 4096,
            target: null,
            previewCache: { bytes: 0, entries: 0, maxBytes: 1024, hits: 0 },
            metrics: {
              database: 0,
              bytes: size,
              databaseHour: hour,
              metadata: 0,
              historical: 0,
              staged: 0,
              reservedChunks: 4096,
              audit: 0,
              source: 0,
              packages: 0,
              current: 0,
              pressure: null,
              recent: [
                {
                  at: "2026-12-22T00:00:00Z",
                  actor: null,
                  action: "verifyPointQueued",
                  detail: {
                    point: "point-a",
                    jobId: "job-1",
                    status: "queued",
                    valid: false,
                    checked: 0,
                    repairs: 0,
                  },
                },
                {
                  at: "2026-12-22T00:01:00Z",
                  actor: "operator",
                  action: "cancelVerifyPoint",
                  detail: {
                    point: "point-a",
                    jobId: "job-1",
                    status: "cancelled",
                    valid: false,
                    checked: 9,
                    repairs: 0,
                  },
                },
                {
                  at: "2026-12-22T00:02:00Z",
                  actor: null,
                  action: "verifyPoint",
                  detail: {
                    point: "point-a",
                    jobId: "job-2",
                    valid: true,
                    checked: 15,
                    repairs: 2,
                  },
                },
                {
                  at: "2026-12-22T00:03:00Z",
                  actor: null,
                  action: "verifyPoint",
                  detail: { point: "damaged", valid: false, problem: "CHECK_FAILED", repairs: 0 },
                },
                {
                  at: "2026-12-22T00:04:00Z",
                  actor: null,
                  action: "verifyPoint",
                  detail: { point: "unknown" },
                },
                {
                  at: "2026-12-22T00:05:00Z",
                  actor: null,
                  action: "checkpoint",
                  detail: { point: "other", jobId: "unrelated", valid: true, checked: 1 },
                },
              ],
              trend: [],
            },
            tables: null,
          };
        }
        if (cmd === "sdkPolicy") {
          return {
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
        }
        throw Error(`unexpected ${cmd}`);
      });
      render(<StoragePanel />);
      const queued = (await screen.findByText("入队恢复点校验")).closest(".panel")?.textContent;
      const database = screen.getByText("业务数据库").closest(".panel");
      expect(database?.querySelector("h3")?.textContent).toBe(expected);
      expect(database?.textContent?.includes("每小时采样")).toBe(hour !== null);
      expect(rpcMock.mock.calls.find(([c]) => c === "fileStorage")?.[1]).toMatchObject({
        includeTables: false,
        state: "live",
        role: "owner",
      });
      expect(screen.getByText(/其中 4 KiB 仍有上传暂存引用/)).toBeTruthy();
      fireEvent.click(screen.getByRole("button", { name: "预览可清理空间" }));
      const candidate = await screen.findByText(/对象 0123456789ab · 4 KiB/);
      expect(candidate.textContent).toContain("本批移除 2 条引用 · 可回收 0 B");
      fireEvent.click(candidate);
      expect(screen.getByText("仍有 2 条上传暂存引用。")).toBeTruthy();
      expect(screen.getByText(/附件 file-a · image\/png · 基础缩略图 · 已过期或取消/)).toBeTruthy();
      expect(
        screen.getByText(/附件 file-b · image\/png · 分片 0 · 无引用 · 会话 chat/),
      ).toBeTruthy();
      expect(screen.getByText(/附件 saved · 4 B · 受保留规则保护/)).toBeTruthy();
      expect(rpcMock.mock.calls.some(([cmd]) => cmd === "cleanStorage")).toBe(false);
      expect(queued).toContain(
        "恢复点 point-a · 任务号 job-1 · 已入队 · 已核对 0 项 · 已修复 0 项",
      );
      expect(queued).not.toMatch(/系统|校验未通过|校验通过/);
      const cancelled = screen.getByText("取消恢复点校验").closest(".panel")?.textContent;
      expect(cancelled).toContain("operator");
      expect(cancelled).toContain("任务号 job-1 · 已取消 · 已核对 9 项 · 已修复 0 项");
      expect(cancelled).not.toMatch(/校验未通过|校验通过/);
      expect(screen.getByText(/任务号 job-2/).textContent).toContain(
        "校验通过 · 已核对 15 项 · 已修复 2 项",
      );
      expect(screen.getByText(/恢复点 damaged/).textContent).toBe(
        "恢复点 damaged · 校验未通过 · 已修复 0 项 · CHECK_FAILED",
      );
      expect(screen.getByText("恢复点 unknown")).toBeTruthy();
      const other = screen.getByText("新建保护点").closest(".panel")?.textContent;
      expect(other).toContain("other");
      expect(other).not.toMatch(/任务号|校验通过|已核对/);
    },
  );

  it("shows a delegated empty guard without offering hotel-wide controls", async () => {
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "points") {
        return [
          {
            id: "project-guard",
            captured: "2026-12-22T00:00:00Z",
            guardKind: "import",
            records: 0,
          },
        ];
      }
      throw Error(cmd);
    });
    render(<History dream={baseAccount.id} run={vi.fn()} delegated />);
    expect(await screen.findByText(/导入前空保护点/)).toBeTruthy();
    expect(screen.getByText(/此时梦境为空/)).toBeTruthy();
    expect(screen.getByText(/project-guard · 0 条记录/)).toBeTruthy();
    expect(screen.queryByText("创建全酒店保护点")).toBeNull();
    expect(rpcMock.mock.calls.map(([cmd]) => cmd)).toEqual(["points"]);
  });

  it("RecoveryPanel hydrates activeVerifyJobs from checkpointStatus on mount (REQ-10)", async () => {
    const pointId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const jobId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "points") {
        return [
          {
            automatic: true,
            id: pointId,
            captured: "2026-12-22T00:00:00Z",
            locked: false,
            checked: null,
            repaired: 0,
            problem: null,
          },
        ];
      }
      if (cmd === "checkpointStatus") {
        return {
          directoryHealthy: true,
          latest: null,
          gaps: [],
          locked: 0,
          pending: 1,
          failed: 0,
          versionBytes: 0,
          replicaBytes: 0,
          metaBytes: 0,
          activeVerifyJobs: [
            {
              jobId,
              point: pointId,
              status: "running",
              pending: true,
              checked: 42,
              repairs: 1,
              problem: null,
              valid: false,
            },
          ],
        };
      }
      return {};
    });
    render(<History run={(fn) => void fn()} />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "取消校验" })).toBeTruthy();
    });
    expect(screen.getByLabelText("恢复点校验进度")).toBeTruthy();
    expect(screen.getByText(/已核对 42 项，已修复 1 项/)).toBeTruthy();
  });

  it("StudioTemplates embeds dynamic sdkVersion rather than stale hardcoded version (REQ-11)", async () => {
    const zip = prepareTemplate("manual");
    const raw = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(reader.error);
      reader.readAsText(zip, "utf-8");
    });
    expect(raw).toContain(`使用 SDK ${sdkVersion}`);
  });

  it("AdminView only fires active-tab RPC on mount and deduplicates sdkPolicy across tabs (PERF-02)", async () => {
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "catalog") return [];
      if (cmd === "storage") return [];
      if (cmd === "sdkPolicy") {
        return {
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
      }
      if (cmd === "forgeState") return { enabled: false, rules: [], requests: [] };
      if (cmd === "buildPolicy") return { revision: 1, rules: [] };
      if (cmd === "functionPolicy") return { enabled: false, revision: 1, rules: [] };
      if (cmd === "connectors") return { items: [] };
      if (cmd === "fileStorage") {
        return {
          thresholds: null,
          reclamation: {
            redundancy: 0,
            quarantined: 0,
            reserved: 0,
            pending: 0,
            problems: 0,
            recent: [],
          },
          backend: "local",
          available: true,
          free: 1000,
          reserve: 0,
          warning: 200,
          total: 2000,
          sampled: 0,
          files: 0,
          logical: 0,
          physical: 0,
          thumbnails: 0,
          groups: [],
          places: 0,
          references: 0,
          reclaimable: 0,
          target: null,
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
            recent: [],
            trend: [],
          },
          tables: null,
        };
      }
      return {};
    });

    render(<AdminView account={{ ...baseAccount, product: "admin" }} run={(fn) => void fn()} />);
    await waitFor(() => {
      expect(rpcMock).toHaveBeenCalledWith("catalog", { q: "", offset: 0, limit: 25 });
    });
    // Only default catalog tab mounts -> no loginPolicy/offlinePolicy/fileStorage/points/sdkPolicy storm!
    const initialCommands = rpcMock.mock.calls.map(([c]) => c);
    expect(initialCommands).toEqual(["catalog"]);

    // Open "能力与构建" tab -> loads sdkPolicy once.
    await act(async () => {
      fireEvent.click(screen.getByRole("tab", { name: "能力与构建" }));
    });
    await waitFor(() => {
      expect(rpcMock.mock.calls.filter(([c]) => c === "sdkPolicy").length).toBe(1);
    });

    // Switch to "存储与记录" tab -> reuses cached sdkPolicy instead of calling sdkPolicy a 2nd time!
    await act(async () => {
      fireEvent.click(screen.getByRole("tab", { name: "存储与记录" }));
    });
    await waitFor(() => {
      expect(rpcMock.mock.calls.some(([c]) => c === "fileStorage")).toBe(true);
    });
    expect(rpcMock.mock.calls.filter(([c]) => c === "sdkPolicy").length).toBe(1);
  });

  it("BackgroundIndicators skips polling on admin/studio and stops interval when idle (PERF-11)", async () => {
    vi.useFakeTimers();
    windowsFlag.value = true;
    postMock.mockResolvedValue({ ids: [] });

    render(<BackgroundIndicators account={{ ...baseAccount, product: "admin" }} />);
    await act(async () => {
      vi.advanceTimersByTime(6000);
    });
    expect(postMock).not.toHaveBeenCalled();
    cleanup();

    render(<BackgroundIndicators account={{ ...baseAccount, product: "traveler" }} />);
    await act(async () => {
      await Promise.resolve();
    });
    expect(postMock).toHaveBeenCalledTimes(1);
    await act(async () => {
      vi.advanceTimersByTime(10000);
    });
    // Interval cleared immediately once idle -> no further wakeups.
    expect(postMock).toHaveBeenCalledTimes(1);
  });

  it("alert Dialog stays mounted across close, clears inert/aria-hidden, and restores focus (UI-10)", async () => {
    function ConsentHarness() {
      const { ask, dialog } = useLocationConsent("微风罗盘");
      const controller = useRef(new AbortController());
      return (
        <FluentProvider theme={webLightTheme}>
          <main data-testid="host-shell">
            <button
              type="button"
              onClick={() => {
                void ask(
                  {
                    mode: "once",
                    precision: "coarse",
                    purpose: "显示周边风向",
                    intervalMs: 1000,
                    distanceMeters: 10,
                  },
                  controller.current.signal,
                ).catch(() => {});
              }}
            >
              请求定位
            </button>
          </main>
          {dialog}
        </FluentProvider>
      );
    }

    render(<ConsentHarness />);
    const trigger = screen.getByRole("button", { name: "请求定位" });
    trigger.focus();
    expect(document.activeElement).toBe(trigger);

    fireEvent.click(trigger);
    const deny = await screen.findByRole("button", { name: "拒绝" });
    fireEvent.click(deny);

    await waitFor(() => {
      expect(screen.queryByRole("alertdialog")).toBeNull();
    });
    const host = screen.getByTestId("host-shell");
    expect(host.getAttribute("aria-hidden")).not.toBe("true");
    expect(host.hasAttribute("inert")).toBe(false);
    await waitFor(() => {
      expect(document.activeElement).toBe(trigger);
    });
  });
});
