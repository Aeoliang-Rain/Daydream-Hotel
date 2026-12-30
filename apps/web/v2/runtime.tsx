import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Field,
  Tab,
  TabList,
  Textarea,
  useRestoreFocusTarget,
} from "@fluentui/react-components";
import {
  ArrowEnterLeftRegular,
  ArrowMaximizeRegular,
  ArrowMinimizeRegular,
  DismissRegular,
  OpenRegular,
  SplitHorizontalRegular,
} from "@fluentui/react-icons";
import { type ReactNode, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { type Account, type Listing, client, context } from "../../../platform/sdk/src/client";
import {
  type Environment,
  type Mode,
  hostRequirements,
  manifestVersion,
  sdkVersion,
  windowPolicy,
} from "../../../platform/sdk/src/index";
import {
  type LocalBinding,
  type Program,
  supportsProgram,
  verifyProgram,
} from "../../../platform/sdk/src/program";
import type { PushItem } from "../../../platform/sdk/src/push";
import { type Task, ensure, namedPage, pageSpec } from "./AssistProtocol";
import { AssistSurface } from "./AssistSurface";
import { BackgroundIndicators, BackgroundPreference } from "./BackgroundActivity";
import { CaptureIndicators } from "./CapturePrompt";
import { useEditionReview } from "./EditionReview";
import { useHotelBack } from "./HotelBack";
import { displayDirection, splitPosition, updateDisplay } from "./HotelDisplay";
import { AgreementPanel } from "./LegalView";
import { LocationIndicators } from "./LocationPrompt";
import type { NoteClosers } from "./NoteCloseGuard";
import { OfflineDownload } from "./Offline";
import { PackageGrants, reviewProgram } from "./PackageGrants";
import { ProgramView } from "./ProgramView";
import { enter as enterNotification } from "./PushBridge";
import { PushSurface } from "./PushSurface";
import { assess, requiresPolicy, sessionJournal, spaces } from "./ShelfCompatibility";
import { readHostPolicy } from "./ShelfPolicies";
import { type Detached, Surface, detach } from "./Surface";
import { LaunchError, confirmTerms } from "./UpdateDraft";
import { browserBackend } from "./browser/connection";
import { hotelReachable, native, post, rpc, windowsClient } from "./connection";
import { environment } from "./environment";
import {
  type Launcher,
  type Running,
  desktopShortcut,
  forgetTarget,
  requested,
  reserve,
  scopeOf,
} from "./launch";
import { type VisiblePollHandle, startVisiblePoll } from "./useVisiblePoll";
import "./runtime.css";
export type Opened = {
  recovered?: { owner: string; text: string };
  local: LocalBinding;
  entry: Listing;
  data: Program;
  epoch: number;
};
export const supported = (entry: Listing) =>
  !!entry.manifest && !entry.protocolHeld && supportsProgram(entry.manifest, entry.protocols);
const identity = (entry: Listing) => ({
  dream: entry.id,
  version: entry.version,
  digest: entry.digest,
  sdk: 5 as const,
  hostSdkVersion: sdkVersion,
  protocolVersion: 5 as const,
  manifestVersion,
});
export async function start(entry: Listing, prior?: Opened): Promise<Opened> {
  if (!supported(entry)) throw Error("SDK_INCOMPATIBLE");
  const restart = prior && {
    session: prior.local.session,
    digest: prior.entry.digest,
    epoch: prior.epoch,
  };
  const { result, epoch, local } = await rpc<{
    result: Program;
    epoch: number;
    local: LocalBinding;
  }>("open", { ...identity(entry), ...(restart ? { restart } : {}) });
  try {
    if (
      !local?.session ||
      !local.owner ||
      !Number.isSafeInteger(epoch) ||
      result.version !== entry.version ||
      result.sdk !== entry.manifest.sdk
    )
      throw Error("INVALID_PACKAGE");
    await verifyProgram(result, entry.digest);
    return { entry, data: result, epoch, local };
  } catch (error) {
    if (local?.session)
      void rpc("close", { dream: entry.id, session: local.session }).catch(() => {});
    throw error;
  }
}

function requirements(entry: Listing) {
  return entry.manifest.requirements as Program["requirements"] | undefined;
}
// A temporary journal is part of the signed package contract. Never infer
// permission to discard a persistent store from a failed storage check.
function temporaryJournal(entry: Listing, retainLocalData?: boolean) {
  return !native && (!browserBackend() || retainLocalData === false) && sessionJournal(entry);
}
function features(entry: Listing) {
  const caps: string[] = [];
  if (entry.manifest.localModule === true) caps.push("localCompute");
  if (entry.manifest.playsAudio === true) caps.push("mediaPlayback");
  if (requirements(entry)?.localState || entry.manifest.localObjects === true)
    caps.push("localState");
  if (entry.manifest.managedRecords === true) caps.push("read", "write");
  else if (requirements(entry)?.required?.includes("content.read")) caps.push("read");
  return caps;
}
function authorized(entry: Listing, grants: string[]) {
  return grants.includes("open") && features(entry).every((k) => grants.includes(k));
}
const permissionsChanged = "daydream-permissions-changed";
function refreshPermissions(id: string) {
  window.dispatchEvent(new CustomEvent(permissionsChanged, { detail: id }));
}

export function Permission({
  entry,
  launcher,
  disabledReason,
  run,
}: {
  entry: Listing;
  launcher: Launcher;
  disabledReason?: string;
  run: (fn: () => Promise<unknown>) => void;
}) {
  const [consent, ready] = useState(false);
  const [grants, set] = useState<string[] | null>(null);
  const [busy, wait] = useState(false);
  const [revocation, reviewRevocation] = useState<{
    id: string;
    digest: string;
    cap: string;
    label: string;
  }>();
  const [temporary, setTemporary] = useState<string[]>([]);
  const [launchFailure, describeLaunch] = useState("");
  const supportsOffline = native || browserBackend();
  const id = entry.id;
  const transient = temporaryJournal(entry, launcher.retainLocalData);
  const storage =
    !transient && Boolean(requirements(entry)?.localState || entry.manifest.localObjects === true);
  const [canStore, allowStorage] = useState<boolean | null>(null);
  const [unavailable, markUnavailable] = useState(false);
  const [reload, retry] = useState(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: manual retry must restart the same request and cancel its predecessor.
  useEffect(() => {
    if (!supported(entry) || busy) return;
    let sequence = 0;
    const poller = startVisiblePoll(
      async (signal) => {
        const attempt = ++sequence;
        try {
          const [v, status] = await Promise.all([
            rpc<string[]>("permissions", { dream: id, detail: true }, signal),
            storage && supportsOffline
              ? rpc<{ canStore?: boolean; reason?: string }>("offlineStatus", { dream: id }, signal)
              : undefined,
          ]);
          if (signal.aborted || sequence !== attempt) return;
          if (!Array.isArray(v)) throw Error("PERMISSIONS_UNAVAILABLE");
          set(v);
          allowStorage(!storage || (supportsOffline && status?.canStore === true));
          markUnavailable(false);
        } catch {
          if (!signal.aborted && sequence === attempt) {
            set(null);
            allowStorage(null);
            markUnavailable(true);
          }
        }
      },
      { intervalMs: 15000 },
    );
    const invalidate = (e: Event) => {
      if (e instanceof CustomEvent && e.detail !== id) return;
      sequence++;
      set(null);
      retry((n) => n + 1);
    };
    window.addEventListener(permissionsChanged, invalidate);
    window.addEventListener("focus", invalidate);
    return () => {
      poller.stop();
      window.removeEventListener(permissionsChanged, invalidate);
      window.removeEventListener("focus", invalidate);
    };
  }, [entry, id, busy, storage, reload, supportsOffline]);
  if (!supported(entry))
    return <output>此梦境需要当前客户端尚未提供的运行环境。仍可收藏或评价。</output>;
  const offline = requirements(entry)?.offline;
  const pending =
    revocation?.id === id && revocation.digest === entry.digest && grants?.includes(revocation.cap)
      ? revocation
      : undefined;
  function update(open: boolean, cap = "open") {
    describeLaunch("");
    wait(true);
    run(async () => {
      try {
        if (!open) {
          await rpc("revoke", { dream: id, cap });
          launcher.close(id);
          setTemporary([]);
          return;
        }
        if (!grants || (storage && !canStore)) return;
        await launcher.open(entry, grants, temporary);
      } catch (error) {
        if (!(error instanceof LaunchError)) throw error;
        describeLaunch(error.message);
      } finally {
        // Grant and open are separate transactions. Even a failed open may
        // have completed the grant. Read the authority again before retry.
        set(null);
        wait(false);
        retry((n) => n + 1);
      }
    });
  }
  return (
    <section className="stack panel">
      <AgreementPanel
        key={entry.digest}
        dream={entry.id}
        digest={entry.digest}
        onReady={ready}
        onWithdraw={() => {
          launcher.close(entry.id);
          set([]);
          setTemporary([]);
        }}
      />
      <h2>梦境权限</h2>
      <p>打开后，酒店会记录最近使用时间以统计使用人数和在线人数。你可以随时撤销授权。</p>
      {requirements(entry)?.required?.includes("content.read") && (
        <p>允许此版本读取造梦者发布的公开内容及附件。此项授权不包含成员记录或写入权限。</p>
      )}
      {entry.manifest.managedRecords === true && (
        <p>允许此版本在酒店读取和保存梦境记录。共享范围由记录所有者和梦境规则共同限定。</p>
      )}
      {entry.manifest.localModule === true &&
        grants?.includes("open") &&
        hotelReachable() !== false && (
          <BackgroundPreference key={`bg-${entry.id}`} dream={entry.id} />
        )}
      {entry.manifest.localModule === true && (
        <p>此版本会在客户端后端运行造梦者提供的计算模块，切换界面时保留当前状态。</p>
      )}
      {disabledReason && <output>{disabledReason}</output>}
      {storage && supportsOffline && canStore === false && (
        <output>
          此梦境需要保留本机数据。请重新登录并选择记住账号、保留本机数据，再打开梦境。现有授权不会因此改变。
        </output>
      )}
      {unavailable && (
        <div className="row">
          <output>暂时无法核对当前权限，请重试。</output>
          <Button disabled={busy} onClick={() => retry((n) => n + 1)}>
            重新核对权限
          </Button>
        </div>
      )}
      {storage && (
        <p>
          {supportsOffline
            ? "允许此梦境在本机保存你的记录。移除离线包后，记录仍会保留。"
            : "此梦境需要本机存储，请使用浏览器本地运行模式或本机客户端。"}
        </p>
      )}
      {entry.manifest.playsAudio === true && (
        <p>允许此版本控制你主动选择的音频播放和暂停。原文件由客户端保管。</p>
      )}
      {grants && (
        <PackageGrants
          temporary={temporary}
          onTemporaryChange={setTemporary}
          required={features(entry)}
          granted={grants}
          busy={busy}
          online={hotelReachable() !== false}
          revoke={(cap, label) => reviewRevocation({ id, digest: entry.digest, cap, label })}
        />
      )}
      {transient && (
        <p>
          {supportsOffline
            ? "本次登录未开启保留本机数据，此梦境只在浏览器中临时保存记录。"
            : "此站点只支持临时会话数据。"}
          切换账号或退出后数据会清除，持久本地库与离线运行不可用。长期授权不会延长数据保留时间。
        </p>
      )}
      {!!temporary.length && !transient && (
        <p>本次运行授权不能用于安装离线包，原有持久数据仍会保留。</p>
      )}
      {launchFailure && <p role="alert">{launchFailure}</p>}
      <div className="row">
        <Button
          appearance="primary"
          disabled={!consent || !grants || busy || !!disabledReason || (storage && !canStore)}
          data-dream-open={id}
          onClick={() => update(true)}
        >
          {!grants
            ? unavailable
              ? "权限待核对"
              : "正在核对权限…"
            : authorized(entry, grants)
              ? "打开梦境"
              : "授权并打开"}
        </Button>
        {grants?.includes("open") && hotelReachable() !== false && (
          <Button
            disabled={busy}
            onClick={() =>
              reviewRevocation({ id, digest: entry.digest, cap: "open", label: "打开权限" })
            }
          >
            撤销授权并关闭
          </Button>
        )}
      </div>
      {pending && (
        <Dialog
          modalType="alert"
          open
          onOpenChange={(_, d) => {
            if (!d.open) reviewRevocation(undefined);
          }}
        >
          <DialogSurface>
            <DialogBody>
              <DialogTitle>撤销{pending.label}并关闭梦境？</DialogTitle>
              <DialogContent>
                将关闭「<bdi>{entry.title}</bdi>」。未保存的内容可能丢失，请先保存。
                {pending.cap !== "open" && "本机离线包也会移除，其他授权和本机记录将保留。"}
              </DialogContent>
              <DialogActions>
                <Button onClick={() => reviewRevocation(undefined)}>取消</Button>
                <Button
                  disabled={busy || hotelReachable() === false}
                  onClick={() => {
                    reviewRevocation(undefined);
                    update(false, pending.cap);
                  }}
                >
                  确认撤销
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      )}
      {supportsOffline && offline && offline !== "online" && grants && (
        <OfflineDownload
          key={`offline-${id}`}
          identity={identity(entry)}
          authorized={
            consent && authorized(entry, grants) && temporary.length === 0 && !disabledReason
          }
          busy={busy}
          run={run}
        />
      )}
    </section>
  );
}
export function Workspace({
  children,
  me,
  launch,
  accounts,
  layout,
  width,
  height,
  simulation,
  insets,
}: {
  simulation: string;
  children: (launcher: Launcher, paneWidth?: number) => ReactNode;
  me: Account;
  accounts: () => void;
  launch: number;
  layout: string;
  width: number;
  height: number;
  insets: boolean;
}) {
  const [tabs, set] = useState<Opened[]>([]);
  // Keep Fluent's focus manager alive when discarding a draft unmounts
  // the last dialog with its tab. It still has to unhide the workspace.
  const closeTarget = useRestoreFocusTarget();
  const [noteClosers] = useState<NoteClosers>(() => new Map());
  const [programBack] = useState(() => new Map<string, () => boolean>());
  const review = useEditionReview();
  const desk = useRef<HTMLDivElement>(null);
  const [focusTarget, requestFocus] = useState<{ id: string; restore?: boolean }>();
  // Surfaces are portals. Move focus only after their nodes have been attached,
  // never in response to polling, a draft edit or a passive layout change.
  useLayoutEffect(() => {
    const root = desk.current;
    if (!focusTarget || !root) return;
    const target = focusTarget.restore
      ? Array.from(root.querySelectorAll<HTMLButtonElement>("button[data-dream-open]")).find(
          (button) =>
            button.dataset.dreamOpen === focusTarget.id &&
            !button.disabled &&
            !button.closest("[hidden]"),
        )
      : Array.from(root.querySelectorAll<HTMLElement>(".capsule[data-dream-window]"))
          .find(
            (capsule) =>
              capsule.dataset.dreamWindow === focusTarget.id && !capsule.closest("[hidden]"),
          )
          ?.parentElement?.querySelector<HTMLElement>(".programView");
    if (target && !target.contains(target.ownerDocument.activeElement)) {
      target.focus({ preventScroll: true });
    }
  }, [focusTarget]);
  const [surface, measure] = useState<Environment>();
  useLayoutEffect(() => {
    if (desk.current)
      return environment(desk.current).listen(({ effectiveEnvironment }) =>
        measure(effectiveEnvironment),
      );
  }, []);
  function permits(entry: Listing, mode: Mode) {
    const r = requirements(entry);
    return !r || !surface || windowPolicy(r, surface).allowed.includes(mode);
  }
  const [selected, choose] = useState("");
  const [requestedPercent, ratio] = useState(49);
  const [parallel, pair] = useState("");
  const [overrides, assignMode] = useState<Record<string, boolean>>({});
  const scope = `${selected}-${layout}-${width < height ? "portrait" : "landscape"}`;
  const override = overrides[scope];
  const mode = (full: boolean) => assignMode((prev) => ({ ...prev, [scope]: full }));
  const [notice, tell] = useState("");
  const owners = useRef(new Map<string, Running>());
  const [requestNotice, report] = useState("");
  const [wrongAccount, mismatch] = useState(false);
  const live = useRef(true);
  const outside = useRef(new Map<string, Detached>());
  const [generation, update] = useState(0);
  const closing = useRef<Detached[]>([]);
  useLayoutEffect(() => {
    for (const handle of closing.current.splice(0)) handle.dispose();
  });
  const drag = useRef<{ id: string; x: number; y: number } | null>(null);
  const desktop = layout === "desktop";
  const forced = import.meta.env.DEV && ["split", "fullscreen", "window"].includes(simulation);
  const docked = tabs.filter((t) => !outside.current.has(t.entry.id));
  const active = docked.find((t) => t.entry.id === selected) ?? docked[0];
  const activeRequirements =
    active?.data.format === "daydream.dream/1" ? active.data.requirements : undefined;
  const direction = displayDirection(surface, activeRequirements);
  useLayoutEffect(() => {
    updateDisplay(direction);
  }, [direction]);
  useLayoutEffect(() => () => updateDisplay("shell"), []);
  const split = surface && splitPosition(surface, activeRequirements, requestedPercent);
  const percent = split?.value ?? requestedPercent;
  const canSplit = layout !== "phone" && width >= 560;
  const auto = layout === "tablet" && width <= height;
  function available(entry: Listing, mode: Mode) {
    if (!permits(entry, mode)) return false;
    if (!surface || !requirements(entry)) return true;
    const fit = assess(entry, surface, percent, mode);
    return !fit.blocked && !!fit.available?.includes(mode);
  }
  const projected =
    active &&
    surface &&
    assess(
      active.entry,
      surface,
      percent,
      override === undefined ? undefined : override ? "fullscreen" : "split",
    );
  const dock =
    projected?.mode === "window"
      ? projected.available?.find((m) => m !== "window")
      : projected?.mode;
  const full =
    !!active &&
    (forced
      ? simulation !== "split"
      : dock
        ? dock === "fullscreen"
        : !canSplit ||
          !permits(active.entry, "split") ||
          (permits(active.entry, "fullscreen") && (override ?? auto)));
  const mocked = forced && simulation === "window";
  const showTabs = desktop && !mocked;
  const pairable = docked.filter((t) => available(t.entry, "split"));
  const canPair =
    showTabs &&
    active &&
    pairable.includes(active) &&
    pairable.length > 1 &&
    (full ? width : width * (1 - percent / 100)) >= 580;
  const second = canPair && pairable.find((t) => t.entry.id === parallel && t !== active);
  function select(id: string) {
    if (id === parallel) pair(active?.entry.id ?? "");
    choose(id);
  }
  function pop(id: string) {
    const tab = tabs.find((t) => t.entry.id === id);
    if (!tab || !desktop || forced || outside.current.has(id) || !available(tab.entry, "window"))
      return;
    const r = requirements(tab.entry);
    const handle = detach(
      tab.entry.title,
      () => merge(id),
      surface && r ? spaces(surface, hostRequirements(r, surface), percent).window : undefined,
    );
    if (!handle) {
      tell("窗口未能打开。请允许此站点弹出窗口，再试一次。");
      return;
    }
    outside.current.set(id, handle);
    tell("");
    update((n) => n + 1);
    pair("");
  }
  const merge = useCallback((id: string) => {
    const handle = outside.current.get(id);
    if (!handle) return;
    outside.current.delete(id);
    choose(id);
    requestFocus({ id });
    pair("");
    update((n) => n + 1);
    // Move the existing document nodes before closing the secondary window.
    closing.current.push(handle);
  }, []);
  useEffect(() => {
    live.current = true;
    const leases = owners.current;
    const list = outside.current;
    const pending = closing.current;
    const generation = !native && !browserBackend() ? context() : undefined;
    let closed = false;
    const closeRemote = (event?: PageTransitionEvent) => {
      if (!generation || closed || event?.persisted || context() !== generation) return;
      closed = true;
      for (const tab of latest.current.tabs) {
        if (leases.has(tab.entry.id))
          void rpc("close", { dream: tab.entry.id, session: tab.local.session }).catch(() => {});
      }
    };
    if (generation) window.addEventListener("pagehide", closeRemote);
    return () => {
      live.current = false;
      if (generation) window.removeEventListener("pagehide", closeRemote);
      closeRemote();
      for (const lease of leases.values()) lease.release();
      leases.clear();
      for (const h of list.values()) h.dispose();
      list.clear();
      for (const item of pending.splice(0)) item.dispose();
    };
  }, []);
  useEffect(() => {
    if (!generation || !outside.current.size) return;
    const timer = window.setInterval(() => {
      for (const [id, h] of outside.current) {
        if (h.win.closed) merge(id);
      }
    }, 700);
    return () => clearInterval(timer);
  }, [generation, merge]);
  const show = (id: string, v: Opened | null) => {
    if (!v) {
      review.cancel(id);
      owners.current.get(id)?.release();
      owners.current.delete(id);
    }
    const handle = outside.current.get(id);
    if (!v && handle) {
      outside.current.delete(id);
      handle.dispose();
      update((n) => n + 1);
    }
    set((prev) => {
      if (!v) return prev.filter((t) => t.entry.id !== id);
      if (!prev.some((t) => t.entry.id === id)) return [...prev, v];
      return prev;
    });
    if (v && handle) handle.win.focus();
    else if (v) {
      select(id);
      requestFocus({ id });
    } else {
      if (id === active?.entry.id || handle) requestFocus({ id, restore: true });
      if (id === parallel) pair("");
      const prior = tabs.find((t) => t.entry.id === id);
      if (prior) void rpc("close", { dream: id, session: prior.local.session }).catch(() => {});
    }
  };
  type Assisted = { task: Task; check: () => Promise<void> };
  function preflight(entry: Listing, preferred?: Mode) {
    if (!desk.current) throw Error("CLOSED");
    const env = environment(desk.current).current().effectiveEnvironment;
    const fit = assess(entry, env, percent, preferred, undefined, me.webCapabilities);
    if (fit.blocked) throw new LaunchError(fit.blocked);
    if (!fit.mode || (forced && !fit.available?.includes(env.mode)))
      throw new LaunchError("当前窗口模式不在此版本支持范围内。");
    const raw = requirements(entry);
    if (!raw) throw Error("INVALID_PACKAGE");
    return { env, fit, r: hostRequirements(raw, env) };
  }
  const retainLocalData = me.loginChoices?.pending
    ? undefined
    : me.loginChoices?.retention?.retainLocalData;
  async function verifyConditions(entry: Listing, preferred?: Mode) {
    const { env, r } = preflight(entry, preferred);
    const transient = temporaryJournal(entry, retainLocalData);
    const storage = !transient && Boolean(r.localState || entry.manifest.localObjects === true);
    const [access, status] = await Promise.all([
      requiresPolicy(entry, env) ? readHostPolicy(entry.id) : undefined,
      storage ? rpc<{ canStore?: boolean }>("offlineStatus", { dream: entry.id }) : undefined,
    ]);
    if (storage && status?.canStore !== true)
      throw new LaunchError("请先为这个账号开启本机数据保留。");
    const fresh = preflight(entry, preferred);
    const policy =
      !access && requiresPolicy(entry, fresh.env) ? await readHostPolicy(entry.id) : access;
    const fit = assess(entry, fresh.env, percent, preferred, policy, me.webCapabilities);
    if (fit.blocked) throw new LaunchError(fit.blocked);
    return { ...fresh, fit };
  }
  const open = async (
    entry: Listing,
    grants?: string[],
    temporary?: string[],
    activation?: Assisted | { shortcut: () => boolean },
  ) => {
    const assist = activation && "task" in activation ? activation : undefined;
    const shortcut = activation && "shortcut" in activation ? activation.shortcut : undefined;
    const id = entry.id;
    const running = tabs.find((t) => t.entry.id === id);
    const focus = () => {
      if (!live.current) return;
      const out = outside.current.get(id);
      if (out) out.win.focus();
      else {
        choose(id);
        pair("");
        window.focus();
        requestFocus({ id });
      }
    };
    if (running) {
      if (assist)
        ensure(
          running.entry.digest === assist.task.digest &&
            running.epoch === assist.task.epoch &&
            !outside.current.has(id),
        );
      if (assist && namedPage(assist.task)) pageSpec(running.data, assist.task);
      if (!activation) focus();
      // A compatible update may leave the older package running with unsaved work.
      // Check that exact run before a shortcut brings the window to the foreground.
      const status = await rpc<{ epoch: number }>("check", {
        ...identity(running.entry),
        epoch: running.epoch,
      });
      if (assist) await assist.check();
      if (shortcut) {
        if (
          !shortcut() ||
          !owners.current.has(id) ||
          !latest.current.tabs.some(
            (t) => t.entry.id === id && t.local.session === running.local.session,
          )
        )
          return;
        if (status.epoch !== running.epoch) throw Error("DATA_GENERATION_CHANGED");
      }
      if (activation) focus();
      return;
    }
    const { env, fit, r } = preflight(entry);
    if (assist) ensure(fit.mode !== "window" && !grants);
    const popup =
      !forced && fit.mode === "window" && r
        ? detach(entry.title, () => merge(id), spaces(env, r, percent).window)
        : null;
    if (!forced && fit.mode === "window" && !popup && !fit.available?.some((m) => m !== "window"))
      throw Error("WINDOW_REQUIRED");
    let adopted = false;
    try {
      const lease = await reserve(scopeOf(me), id, () => {
        const current = latest.current.tabs.find((tab) => tab.entry.id === id);
        if (current) void latest.current.open(current.entry).catch(() => {});
        else focus();
      });
      if (!lease) throw Error("ALREADY_RUNNING");
      try {
        if (!live.current) return;
        if (shortcut && !shortcut()) throw Error("CLOSED");
        owners.current.set(id, lease);
        const current = () =>
          live.current && owners.current.get(id) === lease && (!shortcut || shortcut());
        await verifyConditions(entry);
        if (!current()) throw Error("CLOSED");
        if (grants && !authorized(entry, grants)) {
          await rpc("allowProgram", {
            dream: id,
            digest: entry.digest,
            ...reviewProgram(features(entry), grants, temporary),
          });
        }
        await assist?.check();
        if (!current()) throw Error("CLOSED");
        const ready = await start(entry);
        const release = () =>
          rpc("close", { dream: id, session: ready.local.session }).catch(() => {});
        if (!current()) {
          await release();
          throw Error("CLOSED");
        }
        if (assist) {
          try {
            ensure(
              ready.epoch === assist.task.epoch && live.current && owners.current.get(id) === lease,
            );
            if (namedPage(assist.task)) pageSpec(ready.data, assist.task);
            await assist.check();
          } catch (e) {
            await release();
            throw e;
          }
        }
        if (live.current && owners.current.get(id) === lease) {
          if (popup && !popup.win.closed) {
            outside.current.set(id, popup);
            adopted = true;
            update((n) => n + 1);
          } else if (
            fit.mode === "window" &&
            !forced &&
            !fit.available?.some((m) => m !== "window")
          ) {
            await release();
            throw Error("WINDOW_REQUIRED");
          }
          show(id, ready);
        }
      } catch (error) {
        if (owners.current.get(id) === lease) owners.current.delete(id);
        lease.release();
        throw error;
      } finally {
        if (!live.current) lease.release();
      }
    } finally {
      if (!adopted) popup?.dispose();
    }
  };
  const latest = useRef({ open, me, launch, tabs });
  latest.current = { open, me, launch, tabs };
  useEffect(() => {
    let cancelled = false;
    if (me.product !== "traveler") return;
    const current = () => {
      const next = latest.current;
      return (
        live.current &&
        !cancelled &&
        next.launch === launch &&
        next.me.product === "traveler" &&
        next.me.id === me.id &&
        next.me.instance === me.instance &&
        next.me.context === me.context
      );
    };
    let poller: VisiblePollHandle | undefined;
    async function poll(signal: AbortSignal) {
      try {
        const result: { focus: string[]; shortcut?: string } = await post("focus", {}, signal);
        if (result.shortcut && current() && desktopShortcut(result.shortcut)) await consume();
        for (const id of result.focus) {
          const target = latest.current.tabs.find((t) => t.entry.id === id);
          if (target && !signal.aborted) await latest.current.open(target.entry);
        }
      } catch {
        // The SDK heartbeat handles authorization loss. Never start a new
        // instance just because another process asked for focus.
      }
    }
    async function visit() {
      const startingTabs = latest.current.tabs;
      const target = await requested(latest.current.me);
      if (!current() || !target) return;
      report("");
      mismatch(!!target.mismatch);
      if (target.mismatch) {
        report("这个快捷方式属于另一个酒店或旅者，请先核对并选择账号。");
        return;
      }
      forgetTarget();
      if (native && target.id?.[14] === "8") {
        const me = latest.current.me;
        const item: PushItem = await post("reminders", { op: "redeem", ticket: target.id });
        if (cancelled || latest.current.me !== me) return;
        await openNotice(item);
        if (cancelled || latest.current.me !== me) return;
        enterNotification(me, item);
        if (item.id) await rpc("pushInbox", { op: "ack", id: item.id });
        return;
      }
      if (!target.id) return;
      const previous = startingTabs.find((tab) => tab.entry.id === target.id);
      const item = await client(rpc).listing(target.id);
      if (!current()) return;
      const running = latest.current.tabs.find((tab) => tab.entry.id === target.id);
      // Closing or replacing the previous run also retires its pending shortcut.
      if (previous && previous.local.session !== running?.local.session) return;
      if (!item || !supported(item)) {
        report("梦境已下架或当前环境不兼容，请在梦境大厅查看。");
        return;
      }
      if (!running) {
        const grants = await rpc<string[]>("permissions", { dream: item.id });
        if (!current()) return;
        if (!authorized(item, grants)) {
          report("快捷方式不能代替授权，请先在梦境详情页确认。");
          return;
        }
        if (!(await confirmTerms(item, rpc, me.instance))) throw Error("DREAM_TERMS_REQUIRED");
      }
      if (current()) await latest.current.open(item, undefined, undefined, { shortcut: current });
    }
    async function consume() {
      try {
        await visit();
      } catch (error) {
        const message = error instanceof Error ? error.message : "";
        if (current())
          report(
            error instanceof LaunchError
              ? error.message
              : message === "DREAM_TERMS_REQUIRED"
                ? "请先在梦境详情页阅读隐私规则并确认本版协议。"
                : message === "ALREADY_RUNNING"
                  ? "梦境已在其他窗口打开，请查看原窗口。"
                  : message === "WINDOW_REQUIRED"
                    ? "此梦境需要独立窗口，请在详情页中打开并允许弹窗。"
                    : message === "SDK_INCOMPATIBLE"
                      ? "此梦境与当前设备或窗口不兼容，请在详情页核对运行要求。"
                      : "快捷方式未能打开，请核对账号、权限和最新版本。",
          );
      }
    }
    // Finish validating the current activation, including the cold-start
    // target, before asking the native listener for another shortcut.
    void consume().then(() => {
      if (windowsClient && current()) {
        poller = startVisiblePoll(poll, { intervalMs: 900, immediate: true });
      }
    });
    return () => {
      cancelled = true;
      poller?.stop();
    };
  }, [launch, me.id, me.instance, me.context, me.product]);
  async function assistOpen(task: Task, check: () => Promise<void>) {
    const target = await client(rpc).listing(task.dream);
    ensure(target && supported(target) && target.digest === task.digest);
    const permissions = await rpc<string[]>("permissions", { dream: target.id });
    ensure(authorized(target, permissions));
    await check();
    await latest.current.open(target, undefined, undefined, { task, check });
  }
  async function openNotice(item: Pick<PushItem, "dream" | "digest" | "epoch">) {
    const entry = await client(rpc).listing(item.dream);
    if (!entry || !supported(entry) || entry.digest !== item.digest) throw Error("VERSION_REVOKED");
    const granted = await rpc<string[]>("permissions", { dream: item.dream });
    if (!authorized(entry, granted)) throw Error("CONSENT_REQUIRED");
    const result = await rpc<{ epoch: number }>("check", identity(entry));
    if (result.epoch !== item.epoch) throw Error("DATA_GENERATION_CHANGED");
    await latest.current.open(entry);
  }
  function requestClose(id: string) {
    if (review.cancel(id)) return;
    const reviewDraft = noteClosers.get(id);
    if (reviewDraft) reviewDraft();
    else show(id, null);
  }
  useHotelBack(
    "dream",
    active
      ? () => {
          const id = active.entry.id;
          if (!noteClosers.has(id) && programBack.get(id)?.()) return;
          requestClose(id);
        }
      : undefined,
  );
  const launcher: Launcher = { open, close: (id) => show(id, null), retainLocalData };
  const resize = (n: number) => ratio(Math.min(68, Math.max(35, Math.round(n))));
  const paneWidth = active && !full ? Math.round((percent * width) / 100) : width;
  const content = (
    <div className="desk" ref={desk} data-full={full}>
      <PushSurface
        key={JSON.stringify([me.id, me.instance, me.context])}
        account={me}
        open={openNotice}
      />
      <AssistSurface
        account={me}
        open={assistOpen}
        target={(task) =>
          !parallel &&
          active?.entry.id === task.dream &&
          active.epoch === task.epoch &&
          active.entry.digest === task.digest
            ? active.entry.title
            : undefined
        }
      />
      <div
        className="hotelPane"
        data-width={active ? paneWidth : "auto"}
        data-pct={active ? Math.round(percent) : undefined}
        hidden={full}
      >
        {requestNotice && (
          <div className="row windowNotice">
            <output>{requestNotice}</output>
            {wrongAccount && <Button onClick={accounts}>选择账号</Button>}
            <Button
              appearance="subtle"
              onClick={() => {
                forgetTarget();
                report("");
              }}
            >
              关闭提示
            </Button>
          </div>
        )}
        {children(launcher, paneWidth)}
        {outside.current.size > 0 && (
          <section aria-label="独立运行的梦境" className="satellites">
            {tabs
              .filter((t) => outside.current.has(t.entry.id))
              .map(({ entry }) => (
                <div key={entry.id}>
                  <Button
                    appearance="subtle"
                    size="small"
                    icon={<OpenRegular />}
                    aria-label={`聚焦独立窗口 ${entry.title}`}
                    onClick={() => outside.current.get(entry.id)?.win.focus()}
                  >
                    {entry.title}
                  </Button>
                  {(available(entry, "split") || available(entry, "fullscreen")) && (
                    <Button
                      size="small"
                      appearance="subtle"
                      icon={<ArrowEnterLeftRegular />}
                      aria-label={`合并 ${entry.title}`}
                      title="合并到主窗口"
                      onClick={() => merge(entry.id)}
                    />
                  )}
                </div>
              ))}
          </section>
        )}
      </div>
      {active && !full && (
        <input
          type="range"
          className="splitGrip"
          aria-label="酒店宽度"
          min={split?.lower ?? 35}
          max={split?.upper ?? 68}
          value={percent}
          onPointerDown={(e) => {
            e.preventDefault();
            e.currentTarget.setPointerCapture(e.pointerId);
          }}
          onPointerMove={(e) => {
            if (e.currentTarget.hasPointerCapture(e.pointerId)) {
              const rect = e.currentTarget.parentElement?.getBoundingClientRect();
              if (rect) resize((100 * (e.clientX - rect.left)) / rect.width);
            }
          }}
          onChange={(e) => resize(Number(e.target.value))}
        />
      )}
      <aside
        className="dreamPane"
        hidden={!active}
        data-mock={mocked || undefined}
        aria-label="梦境窗口"
      >
        {active && showTabs && (
          <div className="hostBar">
            <TabList
              aria-label="运行中的梦境"
              selectedValue={active.entry.id}
              onTabSelect={(_, d) => select(String(d.value))}
            >
              {docked.map(({ entry }) => (
                <Tab
                  key={entry.id}
                  value={entry.id}
                  onPointerDown={(e) => {
                    if (e.button !== 0 || forced || e.pointerType !== "mouse") return;
                    drag.current = { id: entry.id, x: e.clientX, y: e.clientY };
                    e.currentTarget.setPointerCapture(e.pointerId);
                  }}
                  onPointerCancel={() => {
                    drag.current = null;
                  }}
                  onPointerUp={(e) => {
                    const d = drag.current;
                    drag.current = null;
                    if (
                      !d ||
                      d.id !== entry.id ||
                      Math.hypot(e.clientX - d.x, e.clientY - d.y) < 32
                    )
                      return;
                    const bounds = e.currentTarget.closest(".hostBar")?.getBoundingClientRect();
                    if (
                      bounds &&
                      (e.clientY < bounds.top ||
                        e.clientY > bounds.bottom ||
                        e.clientX < bounds.left ||
                        e.clientX > bounds.right)
                    )
                      pop(entry.id);
                  }}
                >
                  {entry.title}
                </Tab>
              ))}
            </TabList>
            {canPair && (
              <Button
                icon={<SplitHorizontalRegular />}
                appearance="subtle"
                title={second ? "取消并排" : "并排显示"}
                aria-label={second ? "取消并排" : "并排显示"}
                aria-pressed={!!second}
                onClick={() =>
                  pair(second ? "" : (pairable.find((t) => t !== active)?.entry.id ?? ""))
                }
              />
            )}
          </div>
        )}
        {notice && active && <output className="windowNotice">{notice}</output>}
        <div className="paneGroup">
          {tabs.map((t) => {
            const id = t.entry.id;
            const out = outside.current.get(id);
            const surfaceMode = out || mocked ? "window" : full ? "fullscreen" : "split";
            const owner = JSON.stringify([me.instance, me.id, me.context, id, t.epoch]);
            const renew = async (text?: string) => {
              const lease = owners.current.get(id);
              const current = () =>
                !!lease &&
                live.current &&
                lease === owners.current.get(id) &&
                latest.current.tabs.some((tab) => tab.local.session === t.local.session);
              const guard = () => {
                if (!current()) throw Error("CLOSED");
              };
              guard();
              const entry = await client(rpc).listing(id);
              guard();
              if (!entry) throw Error("UNAVAILABLE");
              await verifyConditions(entry, surfaceMode);
              guard();
              if (!(await confirmTerms(entry, rpc, me.instance))) {
                guard();
                if (!(await review.terms(entry))) throw Error("DREAM_TERMS_REQUIRED");
              }
              guard();
              const granted = await rpc<string[]>("permissions", { dream: id, detail: true });
              guard();
              if (!granted.includes("open")) throw Error("DENIED");
              const allow = features(entry);
              const missing = allow.filter((cap) => !granted.includes(cap));
              if (missing.length) {
                const modules = granted
                  .filter((cap) => cap.startsWith("reviewModule:"))
                  .map((cap) => cap.slice("reviewModule:".length));
                if (!(await review.request(entry, missing, modules)))
                  throw Error("CONSENT_REQUIRED");
                guard();
                const once = missing.filter(
                  (cap) => cap === "localCompute" || cap === "localState",
                );
                await rpc("allowProgram", {
                  dream: id,
                  digest: entry.digest,
                  ...reviewProgram(allow, granted, once),
                });
                refreshPermissions(id);
              }
              guard();
              // Reading terms or considering permissions may take minutes.
              // Do not substitute a newer target or rely on stale geometry.
              const latestEntry = await client(rpc).listing(id);
              guard();
              if (latestEntry?.digest !== entry.digest) throw Error("UNAVAILABLE");
              const { fit, r, env } = await verifyConditions(latestEntry, surfaceMode);
              guard();
              const detached = outside.current.get(id);
              const needsWindow = !forced && fit.available?.every((mode) => mode === "window");
              const popup: { handle?: Detached } = {};
              let adopted = false;
              try {
                if (needsWindow && !detached) {
                  const approved = await review.openWindow(entry, () => {
                    if (!current()) return false;
                    popup.handle =
                      detach(entry.title, () => merge(id), spaces(env, r, percent).window) ??
                      undefined;
                    return !!popup.handle;
                  });
                  guard();
                  if (!approved || !popup.handle || popup.handle.win.closed)
                    throw Error("WINDOW_REQUIRED");
                }
                const next = await start(latestEntry, t);
                if (!current()) {
                  void rpc("close", { dream: id, session: next.local.session }).catch(() => {});
                  throw Error("CLOSED");
                }
                if (popup.handle) {
                  outside.current.set(id, popup.handle);
                  adopted = true;
                  update((n) => n + 1);
                } else if (detached && !fit.available?.includes("window")) merge(id);
                if (fit.mode === "fullscreen") pair("");
                // After restore, old text remains outside the new data generation.
                const recovered =
                  next.epoch !== t.epoch
                    ? undefined
                    : text !== undefined
                      ? { owner, text }
                      : t.recovered;
                set((prev) =>
                  prev.map((item) =>
                    item.local.session === t.local.session ? { ...next, recovered } : item,
                  ),
                );
              } finally {
                if (!adopted) popup.handle?.dispose();
              }
            };
            return (
              <Surface
                key={id}
                to={out?.mount ?? null}
                mode={surfaceMode}
                insets={insets && !out}
                visible={!!out || t === active || t === second}
              >
                <div className="hostInsets" aria-hidden="true" />
                <section
                  className="capsule"
                  data-dream-window={id}
                  aria-label={`${t.entry.title} 窗口操作`}
                >
                  {out
                    ? (available(t.entry, "split") || available(t.entry, "fullscreen")) && (
                        <Button
                          icon={<ArrowEnterLeftRegular />}
                          appearance="subtle"
                          title="合并到主窗口"
                          aria-label="合并到主窗口"
                          onClick={() => merge(id)}
                        />
                      )
                    : !forced &&
                      desktop &&
                      available(t.entry, "window") && (
                        <Button
                          appearance="subtle"
                          icon={<OpenRegular />}
                          aria-label="弹出为独立窗口"
                          title="弹出为独立窗口"
                          onClick={() => pop(id)}
                        />
                      )}
                  {!out &&
                    !forced &&
                    (canSplit || (!full && layout !== "phone")) &&
                    available(t.entry, full ? "split" : "fullscreen") && (
                      <Button
                        appearance="subtle"
                        icon={full ? <ArrowMinimizeRegular /> : <ArrowMaximizeRegular />}
                        aria-label={full ? "返回分栏" : "梦境全屏"}
                        title={full ? "返回分栏" : "梦境全屏"}
                        onClick={() => {
                          choose(id);
                          pair("");
                          mode(!full);
                        }}
                      />
                    )}
                  <Button
                    appearance="subtle"
                    icon={<DismissRegular />}
                    {...closeTarget}
                    aria-label="关闭梦境"
                    title="关闭梦境"
                    onClick={() => requestClose(id)}
                  />
                </section>
                {review.render(id)}
                {t.recovered?.owner === owner && (
                  <aside className="panel" data-private="">
                    <Field label="更新前的草稿 · 仅此窗口可见">
                      <Textarea readOnly value={t.recovered.text} />
                    </Field>
                    <Button
                      onClick={() =>
                        set((prev) =>
                          prev.map((item) =>
                            item === t ? { ...item, recovered: undefined } : item,
                          ),
                        )
                      }
                    >
                      清除草稿
                    </Button>
                  </aside>
                )}
                <ProgramView
                  backHandlers={programBack}
                  account={me}
                  closers={noteClosers}
                  key={t.local.session}
                  entry={t.entry}
                  program={t.data}
                  peerOpen={openNotice}
                  local={t.local}
                  identity={{ ...identity(t.entry), epoch: t.epoch }}
                  quit={() => show(id, null)}
                  renew={renew}
                />
              </Surface>
            );
          })}
        </div>
      </aside>
    </div>
  );
  return (
    <div className="deviceStage">
      {content}
      {me.product === "traveler" && (
        <BackgroundIndicators key={JSON.stringify([me.instance, me.id, me.context])} account={me} />
      )}
      <LocationIndicators account={me} />
      <CaptureIndicators account={me} />
    </div>
  );
}
