// @vitest-environment jsdom
import { FluentProvider, webLightTheme } from "@fluentui/react-components";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useEffect, useRef } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Account, Listing } from "../../../platform/sdk/src/client";

const rpcMock = vi.fn();
const postMock = vi.fn();
const deviceStatusMock = vi.fn();
const deviceFingerprintMock = vi.fn();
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
  initialAccount: () => Promise.resolve("new"),
  rpc: (...args: unknown[]) => rpcMock(...args),
  post: (...args: unknown[]) => postMock(...args),
  sendPlayback: vi.fn(),
  preferences: {},
}));

vi.mock("./hotelStartup", () => ({
  product: "traveler",
  title: "白日梦酒店",
  version: "0.3.4",
  key: "ddh.traveler.notice",
  notice: "首次使用声明",
  preferences: {},
  saved: Promise.resolve(),
  read: () => null,
  save: vi.fn(),
  clear: vi.fn(),
}));

vi.mock("./device-host", () => ({
  assertAccount: vi.fn(),
  status: (...args: unknown[]) => deviceStatusMock(...args),
  fingerprint: (...args: unknown[]) => deviceFingerprintMock(...args),
  createIdentity: vi.fn(),
  changeTrust: vi.fn(),
  clearIdentity: vi.fn(),
}));

import { Attachments } from "./Attachments";
import { AutomationPanel } from "./AutomationPanel";
import { useDecision } from "./Decision";
import { Devices } from "./Devices";
import { useNativePlayback } from "./NativePlayback";
import { PolicyPanel } from "./PolicyPanel";
import { History } from "./RecoveryPanel";
import { useSecureDialog } from "./SecurePanel";
import { SettingsView } from "./SettingsView";
import { createStyleSync, detach } from "./Surface";
import { VisitPanel } from "./VisitPanel";
import { LoginMethods } from "./modes";
import { Permission } from "./runtime";
import { startVisiblePoll } from "./useVisiblePoll";

const baseAccount: Account = {
  id: "11111111-1111-4111-8111-111111111111",
  name: "Alice",
  instance: "22222222-2222-4222-8222-222222222222",
  product: "traveler",
  context: "ctx-1",
  revision: 1,
  favorites: [],
  version: "0.3.4",
  channel: "stable",
};

function setDocumentHidden(hidden: boolean) {
  Object.defineProperty(document, "hidden", { configurable: true, value: hidden });
  Object.defineProperty(document, "visibilityState", {
    configurable: true,
    value: hidden ? "hidden" : "visible",
  });
  document.dispatchEvent(new Event("visibilitychange"));
}

describe("Web v2 runtime stability, polling, style sync & concurrency", () => {
  beforeEach(() => {
    rpcMock.mockReset();
    postMock.mockReset();
    deviceStatusMock.mockReset();
    deviceStatusMock.mockResolvedValue({
      device: { deviceId: "dev-1", publicKey: "pk", algorithm: "Ed25519" },
    });
    deviceFingerprintMock.mockReset();
    deviceFingerprintMock.mockResolvedValue("abcd1234efgh5678");
    nativeFlag.value = false;
    windowsFlag.value = false;
    setDocumentHidden(false);
  });

  afterEach(() => {
    cleanup();
    setDocumentHidden(false);
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("startVisiblePoll guarantees zero overlapping polls under slow RPCs and pauses on hidden tab", async () => {
    vi.useFakeTimers();
    let inFlight = 0;
    let maxConcurrent = 0;
    let calls = 0;
    const resolvers: Array<() => void> = [];

    const poller = startVisiblePoll(
      async () => {
        calls++;
        inFlight++;
        maxConcurrent = Math.max(maxConcurrent, inFlight);
        try {
          await new Promise<void>((resolve) => {
            resolvers.push(resolve);
          });
        } finally {
          inFlight--;
        }
      },
      { intervalMs: 100, immediate: true },
    );

    // Call 1 is immediately in flight.
    expect(calls).toBe(1);
    expect(inFlight).toBe(1);

    // Even after 10x interval while slow RPC is still in flight, zero overlap occurs.
    await vi.advanceTimersByTimeAsync(1000);
    expect(calls).toBe(1);
    expect(maxConcurrent).toBe(1);

    // Rapid visibility flutter while in-flight never starts a concurrent call.
    setDocumentHidden(true);
    setDocumentHidden(false);
    setDocumentHidden(true);
    setDocumentHidden(false);
    expect(calls).toBe(1);
    expect(maxConcurrent).toBe(1);

    // Finish call 1 -> next poll is scheduled strictly 100ms AFTER completion.
    resolvers.shift()?.();
    await Promise.resolve();
    await Promise.resolve();
    expect(inFlight).toBe(0);

    await vi.advanceTimersByTimeAsync(99);
    expect(calls).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(calls).toBe(2);
    expect(maxConcurrent).toBe(1);

    // Finish call 2, then hide tab -> zero polls fire while hidden even across 60s.
    resolvers.shift()?.();
    await Promise.resolve();
    await Promise.resolve();
    setDocumentHidden(true);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(calls).toBe(2);

    // Returning to visible resumes immediately since interval elapsed while hidden.
    setDocumentHidden(false);
    expect(calls).toBe(3);
    expect(maxConcurrent).toBe(1);

    resolvers.shift()?.();
    poller.stop();
    await vi.advanceTimersByTimeAsync(5000);
    expect(calls).toBe(3);
  });

  it("reconciles a lost verification reply, shares the existing job and confirms cancellation", async () => {
    const point = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const jobId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const job = {
      jobId,
      point,
      pending: true,
      status: "running",
      checked: 7,
      repairs: 0,
      valid: false,
    };
    let pending = false;
    let starts = 0;
    rpcMock.mockImplementation(async (cmd: string, data: { jobId?: string }) => {
      if (cmd === "points") return [{ id: point, captured: "2026-12-20T00:00:00Z", repaired: 0 }];
      if (cmd === "checkpointStatus")
        return {
          directoryHealthy: true,
          gaps: [],
          locked: 0,
          pending: 1,
          failed: 0,
          versionBytes: 0,
          replicaBytes: 0,
          metaBytes: 0,
          activeVerifyJobs: pending ? [job] : [],
        };
      if (cmd === "startVerifyPoint") {
        starts++;
        pending = true;
        throw Error("OFFLINE");
      }
      if (cmd === "verifyPointStatus") return job;
      if (cmd === "cancelVerifyPoint") {
        expect(data.jobId).toBe(jobId);
        pending = false;
        return { ...job, status: "cancelled", pending: false };
      }
      throw Error(cmd);
    });
    render(<History run={(fn) => void fn()} />);
    fireEvent.click(await screen.findByText("校验与修复"));
    await screen.findByText(/已核对 7 项/);
    fireEvent.click(screen.getByText("刷新恢复点"));
    fireEvent.click(await screen.findByText("取消校验"));
    await screen.findByText("已取消恢复点校验。");
    expect(starts).toBe(1);
    expect(pending).toBe(false);
    expect(screen.queryByText(/校验未通过|校验通过|尚未确认/)).toBeNull();
  });

  it.each(["both", "unrelated", "none"])(
    "reconciles only the requested point after a lost start reply (active: %s)",
    async (active) => {
      const a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
      const b = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
      const first = {
        point: a,
        jobId: "job-a",
        status: "running",
        checked: 11,
        pending: true,
        repairs: 0,
      };
      const second = { ...first, point: b, jobId: "job-b", checked: 27 };
      const start = vi.fn();
      const cancel = vi.fn();
      let jobs: (typeof first)[] = [];
      rpcMock.mockImplementation(async (cmd: string, data: unknown) => {
        if (cmd === "points")
          return [a, b].map((id) => ({ id, captured: "2026-12-20T00:00:00Z", repaired: 0 }));
        if (cmd === "checkpointStatus")
          return {
            directoryHealthy: true,
            gaps: [],
            locked: 0,
            pending: jobs.length,
            failed: 0,
            versionBytes: 0,
            replicaBytes: 0,
            metaBytes: 0,
            activeVerifyJobs: jobs,
          };
        if (cmd === "startVerifyPoint") {
          start(data);
          jobs = active === "both" ? [first, second] : active === "unrelated" ? [first] : [];
          throw Error("OFFLINE");
        }
        if (cmd === "verifyPointStatus") return second;
        if (cmd === "cancelVerifyPoint") {
          cancel(data);
          jobs = [first];
          return { ...second, status: "cancelled", pending: false };
        }
        throw Error(cmd);
      });
      render(<History run={(fn) => void fn()} />);
      fireEvent.click((await screen.findAllByText("校验与修复"))[1]!);
      if (active !== "both") {
        await screen.findByText(/尚未确认校验结果/);
        expect(screen.queryByText("取消校验")).toBeNull();
        expect(screen.queryByText(/正在刷新|已核对 11 项/)).toBeNull();
        jobs = [first, second];
        fireEvent.click(screen.getByText("刷新恢复点"));
      }
      expect((await screen.findByText(/已核对 27 项/)).closest("output")?.textContent).toContain(b);
      fireEvent.click(screen.getByText("取消校验"));
      await screen.findByText("已取消恢复点校验。");
      await screen.findByText("查看校验进度");
      expect(screen.queryByText(/已核对 11 项/)).toBeNull();
      expect(start.mock.calls).toEqual([[{ point: b }]]);
      expect(cancel.mock.calls).toEqual([[{ jobId: second.jobId }]]);
      fireEvent.click(screen.getByText("查看校验进度"));
      expect((await screen.findByText(/已核对 11 项/)).closest("output")?.textContent).toContain(a);
      expect(start).toHaveBeenCalledOnce();
    },
  );

  it("RecoveryPanel verify poller never overlaps slow RPCs and pauses while tab is hidden", async () => {
    vi.useFakeTimers();
    const pointId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const jobId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    let statusCalls = 0;
    let resolveStatus!: (v: unknown) => void;

    rpcMock.mockImplementation((cmd: string) => {
      if (cmd === "points") return Promise.resolve([]);
      if (cmd === "checkpointStatus") {
        return Promise.resolve({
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
              checked: 1,
              repairs: 0,
              problem: null,
              valid: false,
            },
          ],
        });
      }
      if (cmd === "verifyPointStatus") {
        statusCalls++;
        return new Promise((resolve) => {
          resolveStatus = resolve;
        });
      }
      return Promise.resolve({});
    });

    render(<History run={(fn) => void fn()} />);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    // Advance 2000ms -> 1st poll starts.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(statusCalls).toBe(1);

    // Slow RPC takes 8000ms (> 4 intervals) -> STILL only 1 call in flight!
    await act(async () => {
      await vi.advanceTimersByTimeAsync(8000);
    });
    expect(statusCalls).toBe(1);

    // Resolve 1st poll, hide tab immediately -> 0 further polls while hidden.
    await act(async () => {
      resolveStatus({
        jobId,
        point: pointId,
        status: "running",
        pending: true,
        checked: 2,
        repairs: 0,
        problem: null,
        valid: false,
      });
      await Promise.resolve();
    });
    setDocumentHidden(true);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(20_000);
    });
    expect(statusCalls).toBe(1);

    // Become visible -> resumes cleanly.
    await act(async () => {
      setDocumentHidden(false);
      await Promise.resolve();
    });
    expect(statusCalls).toBe(2);
    resolveStatus({
      jobId,
      point: pointId,
      status: "completed",
      pending: false,
      checked: 3,
      repairs: 0,
      problem: null,
      valid: true,
    });
  });

  it("AutomationPanel, VisitPanel, and NativePlayback pause polling when hidden and resume on visibilitychange", async () => {
    vi.useFakeTimers();
    windowsFlag.value = true;
    nativeFlag.value = true;

    let automationCalls = 0;
    let playbackCalls = 0;
    let visitMeCalls = 0;

    postMock.mockImplementation(async (cmd: string) => {
      if (cmd === "automation") {
        automationCalls++;
        return { tools: [], history: [], viewsPaused: false };
      }
      if (cmd === "playback") {
        playbackCalls++;
        return { available: true, playing: false };
      }
      return {};
    });
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "catalog") return [];
      if (cmd === "me") {
        visitMeCalls++;
        return {
          ...baseAccount,
          loginChoices: {
            preset: "personal",
            pending: true,
            cloudAllowed: [],
            localAllowed: [],
          },
        };
      }
      return {};
    });

    function PlaybackHarness() {
      const { controls } = useNativePlayback("dream-1", true);
      return <div>{controls}</div>;
    }

    render(
      <FluentProvider theme={webLightTheme}>
        <AutomationPanel account={baseAccount} />
        <VisitPanel account={baseAccount} />
        <PlaybackHarness />
      </FluentProvider>,
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(automationCalls).toBe(1);
    expect(playbackCalls).toBe(1);
    expect(visitMeCalls).toBe(1);

    setDocumentHidden(true);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    expect(automationCalls).toBe(1);
    expect(playbackCalls).toBe(1);
    expect(visitMeCalls).toBe(1);

    await act(async () => {
      setDocumentHidden(false);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(automationCalls).toBe(2);
    expect(playbackCalls).toBe(2);
    expect(visitMeCalls).toBe(2);
  });

  it("Surface incremental style sync preserves node identity, diffs hrefs, and coalesces 100 mutations into 1 rAF", async () => {
    // 1. Direct incremental diffing test on createStyleSync
    const srcDoc = document.implementation.createHTMLDocument("src");
    const dstDoc = document.implementation.createHTMLDocument("dst");

    const linkA = srcDoc.createElement("link");
    linkA.rel = "stylesheet";
    linkA.href = "https://app.example.test/base.css";
    srcDoc.head.append(linkA);

    const style1 = srcDoc.createElement("style");
    style1.textContent = ".a { display: block; }";
    srcDoc.head.append(style1);

    const sync = createStyleSync(srcDoc.head, dstDoc);
    sync();

    const clonedLinkA = dstDoc.head.querySelector("link");
    const clonedStyle1 = dstDoc.head.querySelector("style");
    expect(clonedLinkA?.getAttribute("href")).toBe("https://app.example.test/base.css");
    expect(clonedStyle1?.textContent).toBe(".a { display: block; }");

    // Mutating style1 and adding style2 preserves clonedLinkA and clonedStyle1 object identity.
    style1.textContent = ".a { display: inline-block; }";
    const style2 = srcDoc.createElement("style");
    style2.textContent = ".b { display: flex; }";
    srcDoc.head.append(style2);
    sync();

    const linksAfter = dstDoc.head.querySelectorAll("link");
    const stylesAfter = dstDoc.head.querySelectorAll("style");
    expect(linksAfter.length).toBe(1);
    expect(linksAfter[0]).toBe(clonedLinkA);
    expect(stylesAfter.length).toBe(2);
    expect(stylesAfter[0]).toBe(clonedStyle1);
    expect(stylesAfter[0]?.textContent).toBe(".a { display: inline-block; }");
    expect(stylesAfter[1]?.textContent).toBe(".b { display: flex; }");

    // Changing link href replaces only the link, leaving styles untouched.
    linkA.href = "https://app.example.test/v2.css";
    sync();
    const linksAfterHref = dstDoc.head.querySelectorAll("link");
    expect(linksAfterHref.length).toBe(1);
    expect(linksAfterHref[0]).not.toBe(clonedLinkA);
    expect(linksAfterHref[0]?.getAttribute("href")).toBe("https://app.example.test/v2.css");
    expect(dstDoc.head.querySelectorAll("style")[0]).toBe(clonedStyle1);

    // 2. Burst of 100 document.head mutations in detach() coalesces into a single rAF pass.
    const provider = document.createElement("div");
    provider.className = "sky";
    document.body.append(provider);

    const popupDoc = document.implementation.createHTMLDocument("popup");
    const fakePopup = {
      closed: false,
      opener: window,
      document: popupDoc,
      close: vi.fn(),
      addEventListener: vi.fn(),
    } as unknown as Window;

    const rafCallbacks: FrameRequestCallback[] = [];
    const rafSpy = vi.spyOn(window, "requestAnimationFrame").mockImplementation((cb) => {
      rafCallbacks.push(cb);
      return rafCallbacks.length;
    });
    const cancelRafSpy = vi.spyOn(window, "cancelAnimationFrame").mockImplementation(() => {});
    vi.spyOn(window, "open").mockReturnValue(fakePopup);

    const addedStyles: HTMLStyleElement[] = [];
    const detached = detach("测试梦境", vi.fn());
    expect(detached).not.toBeNull();
    rafSpy.mockClear();

    try {
      for (let i = 0; i < 100; i++) {
        const s = document.createElement("style");
        s.textContent = `.burst-${i} { opacity: 1; }`;
        document.head.append(s);
        addedStyles.push(s);
      }
      // Flush MutationObserver microtasks.
      await Promise.resolve();
      await Promise.resolve();

      // 100 mutations coalesced into exactly ONE requestAnimationFrame scheduling!
      expect(rafSpy).toHaveBeenCalledTimes(1);
      expect(rafCallbacks.length).toBe(1);

      // Running that single rAF flushes all 100 styles cleanly in one pass.
      rafCallbacks[0]?.(16);
      const popupStyles = Array.from(popupDoc.head.querySelectorAll("style"));
      expect(popupStyles.some((s) => s.textContent?.includes(".burst-99"))).toBe(true);
    } finally {
      detached?.dispose();
      for (const s of addedStyles) s.remove();
      provider.remove();
      expect(cancelRafSpy).not.toThrow();
    }
  });

  it("useDecision resolves superseded concurrent ask() calls and unmounted prompts without hanging", async () => {
    let askFn!: (text: string) => Promise<boolean>;
    function Harness() {
      const { ask, dialog } = useDecision();
      askFn = ask;
      return <FluentProvider theme={webLightTheme}>{dialog}</FluentProvider>;
    }

    const { unmount } = render(<Harness />);
    const pending: Array<Promise<boolean>> = [];
    act(() => {
      for (let i = 0; i < 20; i++) {
        pending.push(askFn(`确认操作 #${i}`));
      }
    });

    // All 19 superseded promises resolve immediately to false.
    const superseded = await Promise.all(pending.slice(0, 19));
    expect(superseded).toEqual(Array(19).fill(false));

    // Only the latest prompt (#19) is displayed and resolves true on confirm.
    expect(await screen.findByText("确认操作 #19")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "确认继续" }));
    await expect(pending[19]).resolves.toBe(true);

    // Unmounting while a prompt is open resolves false immediately instead of hanging.
    let unmountPromise!: Promise<boolean>;
    act(() => {
      unmountPromise = askFn("卸载前待确认");
    });
    expect(await screen.findByText("卸载前待确认")).toBeTruthy();
    unmount();
    await expect(unmountPromise).resolves.toBe(false);
  });

  it("emits zero duplicate React key warnings across PolicyPanel, SettingsView, and runtime Permission", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    nativeFlag.value = true;
    windowsFlag.value = true;

    postMock.mockResolvedValue({ current: baseAccount.id, context: "ctx-1", others: [] });
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "me") {
        return {
          ...baseAccount,
          loginChoices: { preset: "personal", cloudAllowed: [], localAllowed: [] },
        };
      }
      if (cmd === "permissions") return ["open", "localCompute"];
      if (cmd === "sdkPolicy") {
        return {
          revision: 3,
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
      if (cmd === "connectors") return { items: [] };
      if (cmd === "offline") return { installed: false, bytes: 0 };
      if (cmd === "legalRead") {
        return {
          snapshot: {
            digest: "d".repeat(64),
            instance: baseAccount.instance,
            scope: "hotel",
            date: "2026-12-24",
            revision: 1,
            terms: "# 协议",
            privacy: "# 隐私",
            contact: "privacy@example.test",
            operator: "Daydream",
            name: "白日梦酒店",
            rights: "权利",
            optional: [],
            agreementDigest: "a".repeat(64),
            privacyDigest: "b".repeat(64),
          },
          state: { accepted: true, choices: {}, receipts: [] },
          history: [],
        };
      }
      if (cmd === "backgroundSettings") return { blocked: false };
      if (cmd === "legalRights") return [];
      if (cmd === "privacyObjects") return { items: [] };
      return {};
    });

    // 1. PolicyPanel (admin renders both <form> and <Budget> inside Quota <details>).
    render(
      <FluentProvider theme={webLightTheme}>
        <PolicyPanel
          product="admin"
          run={(fn) => void fn()}
          initial={{
            revision: 3,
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
          }}
        />
      </FluentProvider>,
    );
    cleanup();

    // 2. SettingsView (traveler tab 0 has VisitPanel + ConnectorSettings; tab 3 has PrivacyPanel + LegalRights + AgreementPanel).
    const prepared = {
      app: "traveler",
      version: "0.3.4",
      text: "声明",
      digest: "a".repeat(64),
      summary: ["摘要"],
    };
    const { rerender } = render(
      <FluentProvider theme={webLightTheme}>
        <SettingsView
          prepared={prepared}
          run={(fn) => void fn()}
          account={baseAccount}
          logout={vi.fn()}
          appearance={<div />}
        />
      </FluentProvider>,
    );
    await waitFor(() => expect(screen.getByText("声明与隐私")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "声明与隐私" }));
    await waitFor(() =>
      expect(screen.getByRole("heading", { level: 3, name: "首次使用声明" })).toBeTruthy(),
    );

    // Also verify out-of-bounds index clamping when switching from traveler (8 tabs) to admin (5 tabs).
    const navButtons = screen.getAllByRole("button").filter((b) => b.closest("nav"));
    fireEvent.click(navButtons[navButtons.length - 1]!);
    rerender(
      <FluentProvider theme={webLightTheme}>
        <SettingsView
          prepared={prepared}
          run={(fn) => void fn()}
          account={{ ...baseAccount, product: "admin", context: undefined }}
          logout={vi.fn()}
          appearance={<div />}
        />
      </FluentProvider>,
    );
    const adminNav = screen.getAllByRole("button").filter((b) => b.closest("nav"));
    expect(adminNav[0]?.getAttribute("aria-current")).toBe("true");
    cleanup();

    // 3. runtime Permission with both BackgroundPreference and OfflineDownload.
    const entry: Listing = {
      id: "dream-dup-key",
      slug: "demo",
      title: "示例梦境",
      summary: "摘要",
      category: "工具",
      version: "0.1.0",
      digest: "b".repeat(64),
      published: "2026-12-24T00:00:00Z",
      rating: null,
      uses: 1,
      online: 0,
      recommended: false,
      manifest: {
        format: "daydream.dream/1",
        protocolVersion: 5,
        sdk: 5,
        manifestVersion: 1,
        localModule: true,
        requirements: { offline: "optional" },
      },
    };
    render(
      <FluentProvider theme={webLightTheme}>
        <Permission
          entry={entry}
          launcher={{ open: vi.fn(), close: vi.fn() }}
          run={(fn) => void fn()}
        />
      </FluentProvider>,
    );
    await waitFor(() => expect(screen.getByText("梦境权限")).toBeTruthy());

    const duplicateKeyWarnings = errorSpy.mock.calls.filter((args) =>
      args.some((arg) => typeof arg === "string" && arg.includes("same key")),
    );
    expect(duplicateKeyWarnings).toEqual([]);
  });

  it("handles SecurePanel showModal error, Devices arbitrary fingerprint length, Attachments object URL revocation, and modes manual check abort", async () => {
    // 1. SecurePanel guards throwing showModal() cleanly.
    const origShowModal = HTMLDialogElement.prototype.showModal;
    const origClose = HTMLDialogElement.prototype.close;
    HTMLDialogElement.prototype.showModal = () => {
      throw new DOMException("already open", "InvalidStateError");
    };
    HTMLDialogElement.prototype.close = vi.fn();
    let secureResult: string | null | undefined;
    try {
      const entry: Listing = {
        id: "d1",
        slug: "s",
        title: "T",
        summary: "S",
        category: "C",
        version: "0.1.0",
        digest: "a".repeat(64),
        published: "2026-12-24T00:00:00Z",
        rating: null,
        uses: 1,
        online: 0,
        recommended: false,
        manifest: { sdk: 5 },
      };
      function SecureHarness() {
        const ref = useRef<HTMLDivElement | null>(null);
        const { ui, dialog } = useSecureDialog(baseAccount, entry, ref);
        useEffect(() => {
          void ui.prompt({ kind: "verify" }).then((v) => {
            secureResult = v;
          });
        }, [ui]);
        return (
          <FluentProvider theme={webLightTheme}>
            <div ref={ref} />
            {dialog}
          </FluentProvider>
        );
      }
      render(<SecureHarness />);
      await waitFor(() => expect(secureResult).toBeNull());
    } finally {
      HTMLDialogElement.prototype.showModal = origShowModal;
      HTMLDialogElement.prototype.close = origClose;
      cleanup();
    }

    // 2. Devices slice uses fp.length + 1 (works for non-64-char fingerprints).
    const shortFp = "00112233445566778899";
    deviceFingerprintMock.mockImplementation(async (dev: { deviceId: string }) =>
      dev.deviceId === "dev-2" ? shortFp : "abcd1234efgh5678",
    );
    rpcMock.mockImplementation(async (cmd: string) => {
      if (cmd === "devices") {
        return {
          devices: [
            {
              device: { deviceId: "dev-1", publicKey: "pk", algorithm: "Ed25519" },
              state: "trusted",
              fingerprint: "abcd1234efgh5678",
            },
            {
              device: { deviceId: "dev-2", publicKey: "pk2", algorithm: "Ed25519" },
              state: "pending",
              fingerprint: shortFp,
            },
          ],
        };
      }
      return {};
    });
    render(
      <FluentProvider theme={webLightTheme}>
        <Devices account={baseAccount} />
      </FluentProvider>,
    );
    const fpInput = (await screen.findByLabelText(
      "对照新设备，输入指纹最后 8 位",
    )) as HTMLInputElement;
    fireEvent.change(fpInput, { target: { value: shortFp.slice(-8) } });
    expect(fpInput.value).toBe(shortFp.slice(-8));
    cleanup();

    // 3. Attachments Photo uses URL.createObjectURL and revokes on unmount.
    const origCreate = Object.getOwnPropertyDescriptor(URL, "createObjectURL");
    const origRevoke = Object.getOwnPropertyDescriptor(URL, "revokeObjectURL");
    const createUrlMock = vi.fn().mockReturnValue("blob:thumb-1");
    const revokeUrlMock = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { configurable: true, value: createUrlMock });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: revokeUrlMock });
    try {
      rpcMock.mockResolvedValue([]);
      const fakeFiles = {
        list: vi
          .fn()
          .mockResolvedValue([{ id: "img-1", name: "photo.webp", kind: "image/webp", bytes: 128 }]),
        image: vi.fn().mockResolvedValue(new Blob(["img"], { type: "image/webp" })),
        upload: vi.fn(),
      } as unknown as Parameters<typeof Attachments>[0]["files"];
      const { unmount } = render(<Attachments dreamId="d1" files={fakeFiles} />);
      await waitFor(() => {
        const img = document.querySelector("img.fileThumbnail") as HTMLImageElement | null;
        expect(img?.getAttribute("src")).toBe("blob:thumb-1");
      });
      expect(createUrlMock).toHaveBeenCalledTimes(1);
      unmount();
      expect(revokeUrlMock).toHaveBeenCalledWith("blob:thumb-1");
    } finally {
      if (origCreate) Object.defineProperty(URL, "createObjectURL", origCreate);
      else Reflect.deleteProperty(URL, "createObjectURL");
      if (origRevoke) Object.defineProperty(URL, "revokeObjectURL", origRevoke);
      else Reflect.deleteProperty(URL, "revokeObjectURL");
    }

    // 4. modes.tsx manual rpc("me") is aborted and ignored when login is cancelled.
    nativeFlag.value = true;
    const onChange = vi.fn();
    let resolveManualMe!: (v: Account) => void;
    let manualSignal: AbortSignal | undefined;
    postMock.mockImplementation(async (path: string) => {
      if (path === "login") return { mode: "internal", opened: true };
      return { ok: true, cancelled: true };
    });
    let meCalls = 0;
    rpcMock.mockImplementation((cmd: string, _data?: unknown, signal?: AbortSignal) => {
      if (cmd === "me") {
        meCalls++;
        if (meCalls === 1) return Promise.reject(Error("SIGNED_OUT"));
        manualSignal = signal;
        return new Promise<Account>((resolve) => {
          resolveManualMe = resolve;
        });
      }
      return Promise.resolve({});
    });
    const prevProduct = import.meta.env.VITE_PRODUCT;
    import.meta.env.VITE_PRODUCT = "admin";
    try {
      render(<LoginMethods available={["internal"]} onChange={onChange} reset={vi.fn()} />);
      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "内置认证" }));
      });
      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "重新核验登录状态" }));
      });
      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "取消登录" }));
      });
      expect(manualSignal?.aborted).toBe(true);
      await act(async () => {
        resolveManualMe(baseAccount);
        await Promise.resolve();
      });
      expect(onChange).not.toHaveBeenCalled();
    } finally {
      import.meta.env.VITE_PRODUCT = prevProduct;
    }
  });
});
