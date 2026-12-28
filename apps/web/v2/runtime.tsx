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
  BookOpenRegular,
  DismissRegular,
  OpenRegular,
  SplitHorizontalRegular,
} from "@fluentui/react-icons";
import { type ReactNode, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Account, Listing } from "../../../platform/sdk/src/client";
import { bindHost } from "../../../platform/sdk/src/host";
import {
  type Environment,
  type Mode,
  type Update,
  dream,
  manifestVersion,
  sdkVersion,
  supportsLibrary,
  verifyLibrary,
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
import { Attachments } from "./Attachments";
import { BackgroundIndicators, BackgroundPreference } from "./BackgroundActivity";
import { CaptureIndicators } from "./CapturePrompt";
import { useEditionReview } from "./EditionReview";
import { watchEdition } from "./EditionStream";
import { EncryptionDemo } from "./EncryptionDemo";
import { useHotelBack } from "./HotelBack";
import { AgreementPanel } from "./LegalView";
import { LocationIndicators } from "./LocationPrompt";
import { NoteCloseGuard, type NoteClosers } from "./NoteCloseGuard";
import { OfflineDownload } from "./Offline";
import { PackageGrants, reviewProgram } from "./PackageGrants";
import { ProgramView } from "./ProgramView";
import { enter as enterNotification } from "./PushBridge";
import { PushSurface } from "./PushSurface";
import { useSecureDialog } from "./SecurePanel";
import { assess, spaces } from "./ShelfCompatibility";
import { type Detached, Surface, detach } from "./Surface";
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
import { sealedHost } from "./secure-host";
import { type VisiblePollHandle, startVisiblePoll } from "./useVisiblePoll";
import "./runtime.css";
interface Library {
  format: "daydream.library/1";
  sdk: 1 | 2 | 3 | 4;
  version: string;
  books: { title: string; author: string }[];
}
export type Opened = {
  recovered?: { owner: string; text: string };
  local?: LocalBinding;
  entry: Listing;
  data: Library | Program;
  notes: boolean;
  epoch: number;
};
export const supported = (entry: Listing) =>
  !!entry.manifest &&
  (supportsLibrary(entry.manifest, entry.protocols) ||
    supportsProgram(entry.manifest, entry.protocols));
const identity = (entry: Listing) => ({
  dream: entry.id,
  version: entry.version,
  digest: entry.digest,
  sdk: entry.manifest.sdk as Library["sdk"],
  hostSdkVersion: sdkVersion,
  protocolVersion: entry.manifest.sdk as number,
  manifestVersion,
});
export async function start(entry: Listing, notes: boolean) {
  if (!supported(entry)) throw Error("SDK_INCOMPATIBLE");
  const { result, epoch, local } = await rpc<{
    result: Library | Program;
    epoch: number;
    local?: LocalBinding;
  }>("open", identity(entry));
  if (result.format === "daydream.dream/1") {
    if (result.version !== entry.version || result.sdk !== entry.manifest.sdk)
      throw Error("INVALID_PACKAGE");
    await verifyProgram(result, entry.digest);
    return { entry, data: result, notes: false, epoch, local };
  }
  if (
    !supportsLibrary({ ...result }, entry.protocols) ||
    result.version !== entry.version ||
    result.sdk !== entry.manifest.sdk
  )
    throw Error("INVALID_PACKAGE");
  await verifyLibrary(result, entry.digest, entry.protocols);
  return { entry, data: result, notes, epoch };
}
function requirements(entry: Listing) {
  return entry.manifest.requirements as Program["requirements"] | undefined;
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
  const [notes, change] = useState(false);
  const id = entry.id;
  const storage = Boolean(requirements(entry)?.localState || entry.manifest.localObjects === true);
  const [canStore, allowStorage] = useState<boolean | null>(null);
  const [unavailable, markUnavailable] = useState(false);
  const [reload, retry] = useState(0);
  const previous = useRef<string | undefined>(undefined);
  // biome-ignore lint/correctness/useExhaustiveDependencies: manual retry must restart the same request and cancel its predecessor.
  useEffect(() => {
    if (!supported(entry) || busy) return;
    let sequence = 0;
    const poller = startVisiblePoll(
      async (signal) => {
        const attempt = ++sequence;
        try {
          const [v, status] = await Promise.all([
            rpc<string[]>("permissions", { dream: id }, signal),
            storage && native
              ? rpc<{ canStore?: boolean; reason?: string }>("offlineStatus", { dream: id }, signal)
              : undefined,
          ]);
          if (signal.aborted || sequence !== attempt) return;
          if (!Array.isArray(v)) throw Error("PERMISSIONS_UNAVAILABLE");
          const key = JSON.stringify([id, entry.digest, [...v].sort()]);
          if (key !== previous.current) change(v.includes("read") && v.includes("write"));
          previous.current = key;
          set(v);
          allowStorage(!storage || (native && status?.canStore === true));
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
  }, [entry, id, busy, storage, reload]);
  if (!supported(entry))
    return <output>此梦境需要当前客户端尚未提供的运行环境。仍可收藏或评价。</output>;
  const offline = requirements(entry)?.offline;
  const pending =
    revocation?.id === id && revocation.digest === entry.digest && grants?.includes(revocation.cap)
      ? revocation
      : undefined;
  function update(open: boolean, cap = "open") {
    wait(true);
    run(async () => {
      try {
        if (!open) {
          await rpc("revoke", { dream: id, cap });
          launcher.close(id);
          if (cap === "open") change(false);
          return;
        }
        if (!grants || (storage && !canStore)) return;
        await launcher.open(entry, notes, grants);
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
          change(false);
        }}
      />
      <h2>{entry.manifest.sdk === 5 ? "梦境权限" : "书库梦境"}</h2>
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
      {storage && native && canStore === false && (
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
          {native
            ? "允许此梦境在本机保存你的记录。移除离线包后，记录仍会保留。"
            : "该梦境需要本机存储，请使用 Windows 或 Android 客户端。"}
        </p>
      )}
      {entry.manifest.playsAudio === true && (
        <p>允许此版本控制你主动选择的音频播放和暂停。原文件由客户端保管。</p>
      )}
      {entry.manifest.sdk === 5 && grants && (
        <PackageGrants
          required={features(entry)}
          granted={grants}
          busy={busy}
          online={hotelReachable() !== false}
          revoke={(cap, label) => reviewRevocation({ id, digest: entry.digest, cap, label })}
        />
      )}
      {entry.manifest.sdk !== 5 && (
        <label>
          <input
            type="checkbox"
            checked={notes}
            disabled={!grants || busy}
            onChange={(e) => change(e.target.checked)}
          />{" "}
          允许读写我在此梦境的阅读笔记
        </label>
      )}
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
      {native && entry.manifest.sdk === 5 && offline && offline !== "online" && grants && (
        <OfflineDownload
          key={`offline-${id}`}
          identity={identity(entry)}
          authorized={consent && authorized(entry, grants)}
          busy={busy}
          run={run}
        />
      )}
    </section>
  );
}
function LibraryView({
  account,
  value,
  closers,
  quit,
  renew,
}: {
  account: Account;
  value: Opened;
  closers: NoteClosers;
  quit: () => void;
  renew: (draft?: string) => Promise<void>;
}) {
  const ref = useRef<HTMLElement>(null);
  const launchAccount = useRef(account);
  const { ui, dialog } = useSecureDialog(account, value.entry, ref);
  const [note, edit] = useState("");
  const savedNote = useRef("");
  const draft = useRef<string | undefined>(undefined);
  const [revision, set] = useState<number | null>(null);
  const [status, tell] = useState("");
  const [pending, wait] = useState(false);
  const [update, notify] = useState<Update | null>(null);
  const [attachments, expose] = useState<ReturnType<typeof dream>["files"]>();
  const handle = useRef<ReturnType<typeof dream> | null>(null);
  const callbacks = useRef({ quit, renew });
  callbacks.current = { quit, renew };
  useEffect(() => {
    const node = ref.current;
    if (!node) return;
    let live = true;
    let replacing = false;
    const info = environment(node);
    const host = bindHost(
      identity(value.entry),
      info.current(),
      () => rpc("capabilities", { dream: value.entry.id }),
      rpc,
      async () => {
        await callbacks.current.renew(draft.current);
        replacing = true;
      },
      () => {
        if (live && !replacing) callbacks.current.quit();
      },
      sealedHost(launchAccount.current, identity(value.entry), value.epoch, ui),
    );
    const sdk = dream(host.bridge);
    handle.current = sdk;
    expose(sdk.files);
    const stop = info.listen(host.resize);
    const trace = import.meta.env.DEV
      ? sdk.subscribeEnv((next) => {
          node.dispatchEvent(new CustomEvent("ddh-environment", { detail: next, bubbles: true }));
        })
      : undefined;
    if (import.meta.env.DEV)
      node.dispatchEvent(
        new CustomEvent("ddh-environment", { detail: sdk.getEnvSnapshot(), bubbles: true }),
      );
    sdk.app.onUpdateAvailable(notify);
    sdk.app.onUpdateRequired(notify);
    const stopVersions = watchEdition({ ...identity(value.entry), epoch: value.epoch }, (event) => {
      if (!live) return;
      if (event.state === "DENIED" || event.state === "VERSION_REVOKED") {
        refreshPermissions(value.entry.id);
        host.close();
      } else if (event.epoch !== value.epoch) {
        set(null);
        tell("数据已回档，请复制草稿后重新打开。");
      } else host.notify(event);
    });
    const check = () =>
      sdk.app.checkUpdate().catch((e) => {
        if (!live) return;
        if (
          [
            "DENIED",
            "CAPABILITY_DISABLED",
            "APPROVAL_REQUIRED",
            "POLICY_DENIED",
            "SIGNED_OUT",
            "INVALID_PACKAGE",
            "UNVERIFIED_BUILD",
            "PROTOCOL_DISABLED",
            "PROTOCOL_INCOMPATIBLE",
            "PROTOCOL_HELD",
          ].includes(e.message)
        ) {
          refreshPermissions(value.entry.id);
          host.close();
        } else if (e.message === "DATA_GENERATION_CHANGED") {
          set(null);
          tell("数据已回档，请复制草稿后重新打开。");
        } else if (e.message !== "UPDATE_REQUIRED") tell("暂时无法检查版本，请检查网络。");
      });
    const poller = startVisiblePoll(
      async () => {
        await check();
      },
      { intervalMs: 30000, immediate: false },
    );
    if (value.notes)
      void sdk.records
        .read<string>("reading-notes")
        .then((v) => {
          if (live) {
            savedNote.current = typeof v.value === "string" ? v.value : "";
            edit(savedNote.current);
            set(v.revision);
          }
        })
        .catch(() => {
          if (live) tell("未能读取笔记。请检查权限后重新打开。");
        });
    return () => {
      live = false;
      host.close();
      handle.current = null;
      stopVersions();
      stop();
      trace?.();
      poller.stop();
    };
  }, [value.entry, value.epoch, value.notes, ui]);

  async function save() {
    if (!handle.current || revision === null || pending || update?.state === "UPDATE_REQUIRED")
      return false;
    const host = handle.current;
    wait(true);
    try {
      const result = await host.records.write("reading-notes", note, revision);
      if (host !== handle.current) return false;
      savedNote.current = note;
      draft.current = undefined;
      set(result.revision);
      tell("已保存");
      return true;
    } catch (e) {
      if (host !== handle.current) return false;
      const cause = e instanceof Error ? e.message : "";
      if (cause === "DENIED") {
        callbacks.current.quit();
        return false;
      }
      tell(
        cause === "WRITE_CONFLICT"
          ? "笔记已在其他地方更新，请先复制草稿再重新打开。"
          : "未能保存，请先保留这份草稿。",
      );
      return false;
    } finally {
      wait(false);
    }
  }
  return (
    <article className="library stack" aria-label={value.entry.title} ref={ref} tabIndex={-1}>
      {update && (
        <div className="panel">
          <p>
            {update.state === "UPDATE_REQUIRED"
              ? "版本已过期，请复制草稿，30 秒后将重新打开。"
              : "有新版可用。"}
          </p>
          <Button
            onClick={() =>
              void handle.current?.app
                .restart()
                .catch(() => tell("新版尚未就绪，草稿仍保留在本窗口。"))
            }
          >
            重新打开
          </Button>
        </div>
      )}
      <h2>{value.entry.title}</h2>
      {dialog}
      {import.meta.env.DEV && (
        <EncryptionDemo key={value.entry.digest} api={() => handle.current?.e2ee} />
      )}
      {value.data.format === "daydream.library/1" &&
        value.data.books.map((book, i) => (
          <div className="bookLine" key={String(i) + book.title}>
            <BookOpenRegular />
            <span>
              <strong>{book.title}</strong>
              <small>{book.author}</small>
            </span>
          </div>
        ))}
      {value.notes && (
        <>
          <NoteCloseGuard
            id={value.entry.id}
            closers={closers}
            dirty={draft.current !== undefined}
            busy={pending}
            readonly={revision === null || update?.state === "UPDATE_REQUIRED"}
            save={save}
            quit={quit}
          />
          <Field label="阅读笔记">
            <Textarea
              value={note}
              rows={5}
              maxLength={8000}
              disabled={revision === null || pending}
              onChange={(e) => {
                draft.current = e.target.value === savedNote.current ? undefined : e.target.value;
                edit(e.target.value);
                tell("");
              }}
            />
          </Field>
          <Button
            appearance="primary"
            onClick={save}
            disabled={revision === null || pending || update?.state === "UPDATE_REQUIRED"}
          >
            保存笔记
          </Button>
        </>
      )}
      <output>{status}</output>
      {attachments && <Attachments files={attachments} dreamId={value.entry.id} />}
    </article>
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
          ?.parentElement?.querySelector<HTMLElement>(".library");
    target?.focus({ preventScroll: true });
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
  const [percent, ratio] = useState(49);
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
  const canSplit = layout !== "phone" && width >= 560;
  const auto = width < 700 || (layout === "tablet" && width < height);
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
  const pairable = docked.filter((t) => permits(t.entry, "split"));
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
    if (!tab || !desktop || forced || outside.current.has(id) || !permits(tab.entry, "window"))
      return;
    const r = requirements(tab.entry);
    const handle = detach(
      tab.entry.title,
      () => merge(id),
      surface && r ? spaces(surface, r, percent).window : undefined,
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
    return () => {
      live.current = false;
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
      return prev.map((t) => (t.entry.id === id && t.notes !== v.notes ? v : t));
    });
    if (v && handle) handle.win.focus();
    else if (v) {
      select(id);
      requestFocus({ id });
    } else {
      if (id === active?.entry.id || handle) requestFocus({ id, restore: true });
      if (id === parallel) pair("");
      void rpc("close", { dream: id }).catch(() => {});
    }
  };
  type Assisted = { task: Task; check: () => Promise<void> };
  const open = async (entry: Listing, notes: boolean, grants?: string[], assist?: Assisted) => {
    const id = entry.id;
    if (!supported(entry)) throw Error("SDK_INCOMPATIBLE");
    const running = tabs.find((t) => t.entry.id === id);
    if (grants && running && notes !== running.notes) throw Error("CLOSE_TO_CHANGE");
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
      await rpc("check", identity(running.entry));
      await assist?.check();
      focus();
      return;
    }
    if (!desk.current) throw Error("SDK_INCOMPATIBLE");
    const env = environment(desk.current).current().effectiveEnvironment;
    const fit = assess(entry, env, percent);
    if (fit.blocked || (forced && fit.available && !fit.available.includes(env.mode)))
      throw Error("SDK_INCOMPATIBLE");
    const r = requirements(entry);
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
        void rpc("check", identity(entry))
          .then(focus)
          .catch(() => {});
      });
      if (!lease) throw Error("ALREADY_RUNNING");
      try {
        if (!live.current) return;
        owners.current.set(id, lease);
        if (grants) {
          if (entry.manifest.sdk === 5) {
            if (!authorized(entry, grants))
              await rpc("allowProgram", {
                dream: id,
                digest: entry.digest,
                ...reviewProgram(features(entry), grants),
              });
          } else
            for (const cap of ["open", "read", "write"]) {
              const want = cap === "open" || notes;
              if (want !== grants.includes(cap))
                await rpc(want ? "grant" : "revoke", { dream: id, cap });
            }
        }
        await assist?.check();
        const ready = await start(entry, notes);
        if (assist) {
          try {
            ensure(
              ready.epoch === assist.task.epoch && live.current && owners.current.get(id) === lease,
            );
            if (namedPage(assist.task)) pageSpec(ready.data, assist.task);
            await assist.check();
          } catch (e) {
            await rpc("close", { dream: id }).catch(() => {});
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
            await rpc("close", { dream: id }).catch(() => {});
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
    if (latest.current.me.product !== "traveler") return;
    let poller: VisiblePollHandle | undefined;
    async function poll(signal: AbortSignal) {
      try {
        const result: { focus: string[]; shortcut?: string } = await post("focus", {}, signal);
        if (result.shortcut && !cancelled && desktopShortcut(result.shortcut)) await consume();
        for (const id of result.focus) {
          const target = latest.current.tabs.find((t) => t.entry.id === id);
          if (target && !signal.aborted) await latest.current.open(target.entry, target.notes);
        }
      } catch {
        // The SDK heartbeat handles authorization loss. Never start a new
        // instance just because another process asked for focus.
      }
    }
    async function visit() {
      const target = await requested(latest.current.me);
      if (cancelled || !target || latest.current.launch !== launch) return;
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
      const items = await rpc<Listing[]>("catalog");
      const item = items.find((x) => x.id === target.id);
      if (!item || !supported(item)) {
        if (!cancelled) report("梦境已下架或当前环境不兼容，请在梦境大厅查看。");
        return;
      }
      const grants = await rpc<string[]>("permissions", { dream: item.id });
      if (cancelled) return;
      if (!authorized(item, grants)) {
        report("快捷方式不能代替授权，请先在梦境详情页确认。");
        return;
      }
      await latest.current.open(item, grants.includes("read") && grants.includes("write"));
    }
    async function consume() {
      try {
        await visit();
      } catch (error) {
        const message = error instanceof Error ? error.message : "";
        if (!cancelled)
          report(
            message === "ALREADY_RUNNING"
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
      if (windowsClient && !cancelled) {
        poller = startVisiblePoll(poll, { intervalMs: 900, immediate: true });
      }
    });
    return () => {
      cancelled = true;
      poller?.stop();
    };
  }, [launch]);
  async function assistOpen(task: Task, check: () => Promise<void>) {
    const catalog = await rpc<Listing[]>("catalog");
    const target = catalog.find((e) => e.id === task.dream && e.digest === task.digest);
    ensure(target && supported(target) && target.manifest.sdk === 5);
    const permissions = await rpc<string[]>("permissions", { dream: target.id });
    ensure(authorized(target, permissions));
    await check();
    await latest.current.open(target, false, undefined, { task, check });
  }
  async function openNotice(item: Pick<PushItem, "dream" | "digest" | "epoch">) {
    const catalog = await rpc<Listing[]>("catalog");
    const entry = catalog.find((x) => x.id === item.dream && x.digest === item.digest);
    if (!entry || !supported(entry)) throw Error("VERSION_REVOKED");
    const granted = await rpc<string[]>("permissions", { dream: item.dream });
    if (!authorized(entry, granted)) throw Error("CONSENT_REQUIRED");
    const result = await rpc<{ epoch: number }>("check", identity(entry));
    if (result.epoch !== item.epoch) throw Error("DATA_GENERATION_CHANGED");
    await latest.current.open(entry, false);
  }
  function requestClose(id: string) {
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
  const launcher = { open, close: (id: string) => show(id, null) };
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
                  {(permits(entry, "split") || permits(entry, "fullscreen")) && (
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
          min={35}
          max={68}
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
              const current = () => !!lease && live.current && lease === owners.current.get(id);
              if (!current()) throw Error("CLOSED");
              const entry = (await rpc<Listing[]>("catalog")).find((a) => a.id === id);
              if (!entry) throw Error("UNAVAILABLE");
              if (entry.digest === t.entry.digest) throw Error("UNAVAILABLE");
              if (entry.manifest.sdk === 5 && supported(entry)) {
                const granted = await rpc<string[]>("permissions", { dream: id });
                if (!current() || !granted.includes("open")) throw Error("DENIED");
                const allow = features(entry);
                const missing = allow.filter((cap) => !granted.includes(cap));
                if (missing.length) {
                  if (!(await review.request(entry, missing)) || !current()) throw Error("DENIED");
                  await rpc("allowProgram", {
                    dream: id,
                    digest: entry.digest,
                    allow,
                    review: missing,
                  });
                }
              }
              if (!current()) throw Error("CLOSED");
              const next = await start(entry, t.notes);
              if (!current()) throw Error("CLOSED");
              if (next.epoch !== t.epoch) {
                set((prev) => prev.map((item) => (item === t ? next : item)));
                return;
              }
              const recovered = text !== undefined ? { owner, text } : t.recovered;
              set((prev) => prev.map((item) => (item === t ? { ...next, recovered } : item)));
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
                    ? (permits(t.entry, "split") || permits(t.entry, "fullscreen")) && (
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
                      permits(t.entry, "window") && (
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
                    canSplit &&
                    permits(t.entry, full ? "split" : "fullscreen") && (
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
                {t.data.format === "daydream.dream/1" ? (
                  <ProgramView
                    backHandlers={programBack}
                    account={me}
                    closers={noteClosers}
                    key={`${t.entry.digest}/${t.epoch}`}
                    entry={t.entry}
                    program={t.data}
                    peerOpen={openNotice}
                    local={t.local}
                    identity={{ ...identity(t.entry), epoch: t.epoch }}
                    quit={() => show(id, null)}
                    renew={renew}
                  />
                ) : (
                  <LibraryView
                    key={`${t.entry.digest}/${t.epoch}`}
                    account={me}
                    value={t}
                    closers={noteClosers}
                    quit={() => show(id, null)}
                    renew={renew}
                  />
                )}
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
