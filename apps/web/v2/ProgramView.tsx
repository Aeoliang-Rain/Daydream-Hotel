import { Button, Field, Select, Spinner } from "@fluentui/react-components";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { businessSession } from "../../../platform/sdk/src/business-session";
import type { Account, Listing } from "../../../platform/sdk/src/client";
import { cloudFunctions } from "../../../platform/sdk/src/functions";
import { type EventFields, projectFields } from "../../../platform/sdk/src/local-business";
import {
  type Action,
  type Invocation,
  type Layer,
  type LocalBinding,
  type Program,
  type Transition,
  type ViewModel,
  bytes,
  checkFields,
} from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { hostRequirements, surfaceFailures, windowPolicy } from "../../../platform/sdk/src/windows";
import {
  type SurfaceOwner,
  ensure,
  localDisplay,
  pageSpec,
  pageState,
  viewState,
} from "./AssistProtocol";
import { registerSurface } from "./AssistVisual";
import { markBackground, useBackgroundApproval } from "./BackgroundActivity";
import { type HostBackgroundEvent, backgroundBridge } from "./BackgroundBridge";
import { type CaptureEvent, captureBridge } from "./CaptureBridge";
import { processorHost } from "./CaptureProcessor";
import { captureDriver, onStopCaptures, useCapturePrompt } from "./CapturePrompt";
import { clipboardBridge, useClipboard } from "./ClipboardBridge";
import { FunctionConsent, cloudActions, useConnectorConsent } from "./CloudPanel";
import { useDecision } from "./Decision";
import { type EditionSignal, editionFault, watchBusiness } from "./EditionEvents";
import { watchEdition } from "./EditionStream";
import { type LocalProxyDecision, resolveLocalProxyCall } from "./LocalProxy";
import { type LocationDriver, locationBridge } from "./LocationBridge";
import { locationDriver, useLocationConsent } from "./LocationPrompt";
import { memberCall, useMemberPicker } from "./MemberPicker";
import { readPublished } from "./MigrationReader";
import { moduleAccess } from "./ModuleAccess";
import { useModuleApproval } from "./ModulePrompt";
import { useNativePlayback } from "./NativePlayback";
import { networkBridge } from "./NetworkIO";
import { NetworkPanel, useNetworkPrompt } from "./NetworkPanel";
import { NoteCloseGuard, type NoteClosers } from "./NoteCloseGuard";
import { type Target, peerBridge, receiveVisits } from "./PeerBridge";
import { PeerPanel, usePeerFile } from "./PeerPanel";
import { Pending, type PendingApproval, resourceAccess } from "./PrivacyPanel";
import { ProgramSurface } from "./ProgramSurface";
import { invokeNotification, route } from "./PushBridge";
import { useNotificationConsent } from "./PushPrompt";
import { PushCategories } from "./PushSettings";
import { useSecureDialog } from "./SecurePanel";
import { processStep } from "./ServiceBridge";
import { labels, unavailableCapability } from "./ShelfCompatibility";
import { withTemporaryFile } from "./TemporaryFile";
import { restartWithDraft, updateFailure } from "./UpdateDraft";
import { browserBackend } from "./browser/connection";
import { hostPlatform, hotelReachable, native, post, rpc, windowsClient } from "./connection";
import { environment } from "./environment";
import { storageBridge } from "./private-storage";
import { programSessions } from "./secure-host";
import { startVisiblePoll } from "./useVisiblePoll";

class ModuleTimeout extends Error {
  constructor(
    readonly method: string,
    readonly source: "script" | "wait",
  ) {
    super("EXECUTION_TIMEOUT");
  }
}

const timeoutPhases = new Map([
  ["init", "打开梦境"],
  ["connect", "打开梦境"],
  ["view", "显示内容"],
  ["receive", "处理返回结果"],
  ["interact", "处理操作"],
]);

function timeoutNotice(error: Error, retry: number) {
  const stopped = "梦境响应超时，已停止当前界面。";
  if (!(error instanceof ModuleTimeout)) return stopped;
  const opening = error.method === "init" || error.method === "connect";
  const phase = timeoutPhases.get(error.method);
  if (!phase) return stopped;
  const reason = error.source === "script" ? "脚本执行超过时限" : "未及时收到回复";
  const advice = opening
    ? retry
      ? `本窗口已重试 ${retry} 次，可关闭梦境后重新打开。`
      : "请稍后重试。"
    : "如果刚提交过操作，请先核对结果，避免重复提交。";
  return `${stopped}${phase}时${reason}。${advice}`;
}

export class ModuleChannel {
  private worker = new Worker(new URL("./program.worker.ts", import.meta.url), { type: "module" });
  private closed = false;
  private warmed = false;
  private sequence = 0;
  private pending?: {
    id: number;
    method: string;
    timeout: number;
    resolve: (v: unknown) => void;
    reject: (e: Error) => void;
  };
  constructor() {
    this.worker.onmessage = ({ data }) => {
      const p = this.pending;
      if (!p || p.id !== data.id || this.closed) return;
      if (data.error) {
        if (data.error === "EXECUTION_TIMEOUT") this.stop(new ModuleTimeout(p.method, "script"));
        else this.close(data.error);
        return;
      }
      window.clearTimeout(p.timeout);
      this.pending = undefined;
      p.resolve(data.result);
    };
    this.worker.onerror = (e) => {
      e.preventDefault();
      this.close("SCRIPT_ERROR");
    };
    this.worker.onmessageerror = () => this.close("INVALID_OUTPUT");
  }
  get isClosed() {
    return this.closed;
  }
  async load(layer: Layer) {
    if (layer.kind !== "js" || layer.role === "cloud") throw Error("UNSUPPORTED_MODULE");
    const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes(layer));
    await this.run("init", [source], 12000);
    this.warmed = true;
  }
  async runIsolated(layer: Layer, method: "visit", args: unknown[], timeout = 1000) {
    if (layer.kind !== "js" || layer.role === "cloud") throw Error("UNSUPPORTED_MODULE");
    const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes(layer));
    const budget = this.warmed ? timeout : timeout + 12000;
    const result = await this.run("runIsolated", [source, method, args], budget);
    this.warmed = true;
    return result;
  }
  run(method: string, args: unknown[], timeout = 1000) {
    if (this.closed) return Promise.reject(Error("CLOSED"));
    if (this.pending) return Promise.reject(Error("BUSY"));
    const id = ++this.sequence;
    return new Promise<unknown>((resolve, reject) => {
      this.pending = {
        id,
        method,
        resolve,
        reject,
        timeout: window.setTimeout(() => this.stop(new ModuleTimeout(method, "wait")), timeout),
      };
      try {
        this.worker.postMessage({ id, method, args });
      } catch {
        this.close("INVALID_INPUT");
      }
    });
  }
  close(error = "CLOSED") {
    this.stop(Error(error));
  }
  private stop(error: Error) {
    if (this.closed) return;
    this.closed = true;
    this.worker.terminate();
    if (this.pending) {
      window.clearTimeout(this.pending.timeout);
      this.pending.reject(error);
      this.pending = undefined;
    }
  }
}
export function view(v: unknown): ViewModel {
  const m = v as ViewModel;
  if (
    !m ||
    typeof m.title !== "string" ||
    m.title.length > 140 ||
    typeof m.text !== "string" ||
    m.text.length > 16384 ||
    (m.input !== undefined &&
      (!m.input ||
        typeof m.input.label !== "string" ||
        !m.input.label.trim() ||
        m.input.label.length > 96 ||
        !Number.isInteger(m.input.limit) ||
        m.input.limit < 1 ||
        m.input.limit > 4096 ||
        !Number.isSafeInteger(m.input.revision) ||
        m.input.revision < 0)) ||
    !Array.isArray(m.actions) ||
    m.actions.length > 32 ||
    m.actions.some(
      (a) =>
        !a ||
        typeof a.id !== "string" ||
        !/^[a-zA-Z0-9.-]{1,64}$/.test(a.id) ||
        typeof a.label !== "string" ||
        a.label.length > 80,
    ) ||
    new Set(m.actions.map((a) => a.id)).size !== m.actions.length
  )
    throw Error("INVALID_OUTPUT");
  return m;
}
type DrawPhase = "working" | "environment";
type Props = {
  account: Account;
  entry: Listing;
  program: Program;
  backHandlers: Map<string, () => boolean>;
  closers: NoteClosers;
  peerOpen: (item: Target) => Promise<void>;
  local?: LocalBinding;
  identity: RecordContext & Record<string, unknown>;
  quit: () => void;
  renew: (draft?: string) => Promise<void>;
};
export function ProgramView({
  account,
  entry,
  program,
  identity,
  quit,
  renew,
  local,
  peerOpen,
  backHandlers,
  closers,
}: Props) {
  const {
    ask: approveModule,
    cancel: cancelModule,
    dialog: moduleDialog,
  } = useModuleApproval(entry.title);
  const access = useRef(peerOpen);
  access.current = peerOpen;
  const {
    ask: askBackground,
    cancel: cancelBackground,
    dialog: backgroundDialog,
  } = useBackgroundApproval(entry.title, account);
  const { selectFile, cancelFile, dialog } = usePeerFile();
  const audio = useRef<HTMLAudioElement | undefined>(undefined);
  const [source, choose] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const pick = useRef<HTMLInputElement>(null);
  const [track, setTrack] = useState("");
  const [audioError, notify] = useState("");
  const media =
    !!local &&
    program.actions.some((a) => a.permission === "media.control" && a.audience.includes("ui"));
  const {
    selection: sound,
    selectTrack,
    prepare: preparePCM,
    transfer: deliverPCM,
    controls: playback,
    active: nativePlaying,
  } = useNativePlayback(entry.id, media);
  // The local module can request playback. Only the output device knows
  // whether it actually started. Never expose a track name or media bytes.
  const observed = useRef({ playing: false, plays: 0 });
  const refreshPlayback = useRef<(() => void) | undefined>(undefined);
  const observePlayback = useCallback((playing: boolean) => {
    if (playing === observed.current.playing) return;
    observed.current = { playing, plays: observed.current.plays + Number(playing) };
    refreshPlayback.current?.();
  }, []);
  useEffect(() => {
    if (nativePlaying || !audio.current || audio.current.paused) observePlayback(nativePlaying);
  }, [nativePlaying, observePlayback]);
  useEffect(() => {
    if (!source) return;
    const player = new Audio(source);
    player.loop = true;
    player.preload = "metadata";
    audio.current = player;
    const stopped = () => observePlayback(sound.current.playing);
    player.onplaying = () => observePlayback(true);
    player.onended = player.onpause = stopped;
    player.onerror = () => {
      stopped();
      notify("无法播放，请重新选择可用的音频。");
    };
    stopped();
    return () => {
      player.onplaying = player.onended = player.onpause = player.onerror = null;
      player.pause();
      player.removeAttribute("src");
      player.load();
      URL.revokeObjectURL(source);
      audio.current = undefined;
    };
  }, [source, sound, observePlayback]);
  const surface = useRef<HTMLElement>(null);
  const [selected, select] = useState(program.defaultFrontend);
  const { request: callService, dialog: connectorDialog } = useConnectorConsent();
  const {
    ask: pickMember,
    cancel: cancelMember,
    dialog: memberPicker,
  } = useMemberPicker(entry.title);
  const {
    ask: askClipboard,
    cancel: cancelClipboard,
    dialog: clipboardDialog,
  } = useClipboard(entry.title);
  const { ask: askNetwork, cancel: cancelNetwork, dialog: networkDialog } = useNetworkPrompt();
  const {
    ask: askNotification,
    cancel: cancelNotification,
    dialog: notificationDialog,
  } = useNotificationConsent(entry.title);
  const { request: requestCapture, dialog: captureDialog } = useCapturePrompt(entry.title);
  const { ask: askPosition, dialog: locationDialog } = useLocationConsent(entry.title);
  const positionClock = useRef({ last: Number.NEGATIVE_INFINITY });
  const [pendingApproval, showApproval] = useState<PendingApproval>();
  const { ui: secureUi, dialog: secureDialog } = useSecureDialog(account, entry, surface);
  const [cloudNote, say] = useState("");
  const [checked, stamp] = useState(0);
  const [screen, show] = useState<ViewModel>();
  const { ask: discard, dialog: discardDialog } = useDecision();
  const [edited, markEdited] = useState<number>();
  // The program owns the meaning of its actions. Never guess which action
  // saves a draft. Its input is replaced when a new revision is committed.
  const unsaved = edited !== undefined && screen?.input?.revision === edited;
  const [error, report] = useState("");
  const [incompatible, explain] = useState("");
  const [phase, wait] = useState<DrawPhase | "idle">("working");
  const [environmentFits, setEnvironmentFits] = useState(false);
  const [reopening, setReopening] = useState(false);
  const [suspended, suspend] = useState(false);
  const [restartMessage, describeRestart] = useState("");
  const [preserved, preserve] = useState<string>();
  const busy = phase !== "idle" || reopening;
  const [update, offer] = useState("");
  const restart = useRef<() => void>(() => {});
  const [retry, reset] = useState(0);
  const actions = useRef({ account, identity, quit, renew });
  actions.current = { account, identity, quit, renew };
  const active = useRef<((id: string, gesture: boolean) => Promise<void>) | undefined>(undefined);
  const privateSession = useRef(false);
  const display = useRef<SurfaceOwner["act"] | undefined>(undefined);
  useLayoutEffect(() => {
    const host = surface.current;
    const act = display.current;
    if (
      !windowsClient ||
      account.product !== "traveler" ||
      !host ||
      !act ||
      !screen ||
      busy ||
      pendingApproval ||
      incompatible ||
      error ||
      update ||
      selected !== program.defaultFrontend ||
      !localDisplay(program)
    )
      return;
    return registerSurface({
      account: account.id,
      dream: entry.id,
      digest: entry.digest,
      epoch: identity.epoch,
      host,
      model: screen,
      draft: input.current,
      locked: () => privateSession.current || act !== display.current,
      taint: () => {
        privateSession.current = true;
      },
      act,
    });
  }, [
    account.product,
    account.id,
    program,
    entry.id,
    entry.digest,
    identity.epoch,
    screen,
    busy,
    pendingApproval,
    incompatible,
    error,
    update,
    selected,
  ]);
  const choices = Object.entries(program.layers).filter(([, layer]) => layer.role === "frontend");
  useEffect(() => {
    let live = true;
    const node = surface.current;
    const layer = selected && program.layers[selected];
    wait("working");
    show(undefined);
    report("");
    offer("");
    suspend(false);
    if (!node || !layer || layer.role !== "frontend") {
      report("此梦境没有可用的界面。");
      return;
    }
    const info = environment(node);
    say("");
    const eligible = cloudActions(program, selected);
    // Transition delivery is serialized. All transports read this getter at
    // use time so a ticket cannot be retained by the next gesture or page.
    let dreamCall: string | undefined;
    let issuingModule: string | undefined;
    const captureFields = new Map<string, EventFields>();
    let positionFields: { watch: string; fields: EventFields } | undefined;
    // Device continuations have their own rotating grant. Copying the current
    // business ticket into a renewal would invalidate it, even on the same turn.
    const { dream, digest, epoch, version, hostSdkVersion } = actions.current.identity;
    const runIdentity = {
      dream,
      digest,
      epoch,
      version,
      hostSdkVersion,
      sdk: program.sdk,
      protocolVersion: program.protocolVersion,
      manifestVersion: program.manifestVersion,
    };
    const context: RecordContext & Record<string, unknown> = {
      ...runIdentity,
      get dreamCall() {
        return dreamCall;
      },
    };
    // Only the active local operation owns this identity. Keep it out of
    // general RPC payloads and pass it explicitly to scoped privacy sessions.
    Object.defineProperty(context, "issuingModule", { get: () => issuingModule });
    const remote = cloudFunctions(rpc, context, selected);
    function fits() {
      const env = info.current().effectiveEnvironment;
      if (!env.visible) return false;
      const r = hostRequirements(program.requirements, env);
      const reasons = surfaceFailures(r, env);
      const unavailable = unavailableCapability(r, info.current().actualEnvironment);
      const hint =
        unavailable ||
        (reasons.includes("PLATFORM")
          ? `需要${labels(r.platforms)}`
          : reasons.includes("DEVICE")
            ? `需要${labels(r.devices)}`
            : reasons.includes("MODE")
              ? `请切换到${labels(windowPolicy(r, env).allowed)}`
              : reasons.includes("INPUT")
                ? `请连接或使用${labels(r.inputAny)}`
                : reasons.includes("ORIENTATION")
                  ? `请调整至${labels(r.orientation)}`
                  : reasons.includes("SIZE")
                    ? `请将窗口扩大到 ${r.minWidth} × ${r.minHeight} 或以上`
                    : "");
      explain(hint ? `${hint}。当前内容已保留。` : "");
      return !reasons.length && !unavailable;
    }
    const frontend = new ModuleChannel();
    showApproval(undefined);
    const storage = storageBridge(actions.current.account, context, selected, secureUi);
    const data = resourceAccess(
      context,
      program,
      selected,
      storage,
      async (resource, operation, userActivation = false) => {
        if (!live || !link || !local || blocked || !fits()) throw Error("SESSION_CLOSED");
        const result = await rpc<{ revision: string; value?: unknown }>("local", {
          ...context,
          session: local.session,
          channel: link.channel,
          method: "resource",
          userActivation,
          resource,
          operation,
          request: crypto.randomUUID(),
        });
        if (!live || blocked) throw Error("SESSION_CLOSED");
        return result;
      },
      (v) => {
        if (live) showApproval(v);
      },
    );
    type ModuleSessionsFn = (
      account: Parameters<typeof programSessions>[0],
      identity: Parameters<typeof programSessions>[1],
      program: Parameters<typeof programSessions>[2],
      source: Parameters<typeof programSessions>[3],
      ui: Parameters<typeof programSessions>[4],
      moduleId?: string,
    ) => ReturnType<typeof programSessions>;
    const openProgramSessions: ModuleSessionsFn = programSessions;
    const secureModules = new Map<string, ReturnType<typeof programSessions>>();
    function secureModule(id: string) {
      if (!selected) throw Error("SESSION_CLOSED");
      let bridge = secureModules.get(id);
      if (!bridge) {
        bridge = openProgramSessions(
          actions.current.account,
          context,
          program,
          selected,
          secureUi,
          id,
        );
        secureModules.set(id, bridge);
      }
      return bridge;
    }
    const clipboard = clipboardBridge(
      runIdentity,
      program,
      selected,
      askClipboard,
      cancelClipboard,
      () =>
        live &&
        !blocked &&
        fits() &&
        node.isConnected &&
        node.ownerDocument.visibilityState === "visible" &&
        node.ownerDocument.hasFocus() &&
        info.current().actualEnvironment.visible,
      data,
      rpc,
      true,
    );
    const owner = actions.current.account;
    const positionHost = locationDriver(
      runIdentity,
      owner,
      entry.title,
      node,
      askPosition,
      () =>
        live &&
        !blocked &&
        actions.current.account.id === owner.id &&
        actions.current.account.instance === owner.instance &&
        actions.current.account.context === owner.context,
      () => info.current().actualEnvironment.visible && fits(),
      onPosition,
    );
    const mediaHost = processorHost(
      captureDriver(
        runIdentity,
        owner,
        entry.title,
        selected,
        node,
        requestCapture,
        () =>
          live &&
          !blocked &&
          actions.current.account.id === owner.id &&
          actions.current.account.instance === owner.instance &&
          actions.current.account.context === owner.context,
        () => info.current().actualEnvironment.visible && fits(),
        onHostEvent,
      ),
      runIdentity,
      () => (local && link ? { session: local.session, channel: link.channel } : undefined),
    );
    const capture = captureBridge(program, selected, mediaHost);
    const stopCapture = () => capture.stopAll();
    const clearStop = onStopCaptures(owner, stopCapture);
    const refreshCapture = () => capture.recheck();
    const revokeCapture = (event: Event) => capture.revokeDevice(event);
    window.addEventListener("pagehide", stopCapture);
    window.addEventListener("hotel-device-revoked", revokeCapture);
    document.addEventListener("visibilitychange", refreshCapture);
    const geo = locationBridge(program, selected, positionHost, positionClock.current);
    const stopLocations = () => geo.stop();
    window.addEventListener("pagehide", stopLocations);
    const network = networkBridge(
      context,
      selected,
      askNetwork,
      () =>
        live &&
        !blocked &&
        actions.current.account.id === owner.id &&
        actions.current.account.instance === owner.instance &&
        actions.current.account.context === owner.context,
      () => (local && link ? { session: local.session, channel: link.channel } : undefined),
      () =>
        actions.current.account.loginChoices?.localAllowed?.includes("outboundNetwork") === true,
    );
    let stopVisits: (() => void) | undefined;
    let visitWorker: ModuleChannel | undefined;
    const runIsolatedVisit = (args: unknown[], timeoutMs: number) => {
      if (!visitWorker || visitWorker.isClosed) {
        visitWorker = new ModuleChannel();
      }
      return visitWorker.runIsolated(layer, "visit", args, timeoutMs);
    };
    const delegate = peerBridge(
      actions.current.account,
      { ...runIdentity, layer: selected },
      layer.imports ?? [],
      (t) => access.current(t),
      selectFile,
      () => live && !blocked,
      () => dreamCall,
    );
    let stopEnvironment: (() => void) | undefined;
    let disposed = false;
    function dispose(notify = false) {
      if (disposed) return;
      disposed = true;
      stopEnvironment?.();
      stopEnvironment = undefined;
      stopVisits?.();
      visitWorker?.close();
      visitWorker = undefined;
      cancelFile();
      cancelNetwork();
      cancelNotification();
      cancelMember();
      clipboard.dispose();
      window.removeEventListener("pagehide", stopLocations);
      window.removeEventListener("pagehide", stopCapture);
      window.removeEventListener("hotel-device-revoked", revokeCapture);
      document.removeEventListener("visibilitychange", refreshCapture);
      clearStop();
      capture.dispose();
      geo.dispose();
      network.dispose();
      data.close();
      storage.dispose();
      cancelModule();
      cancelBackground();
      const terminal = background.dispose(notify);
      document.removeEventListener("visibilitychange", lifecycle);
      window.removeEventListener("pagehide", hiding);
      window.removeEventListener("hotel-connection", lost);
      for (const bridge of secureModules.values()) bridge.dispose();
      secureModules.clear();
      detach();
      if (notify && terminal && !running && !blocked) {
        // A bounded, state-only callback. Never dispatch new calls on exit.
        void frontend
          .run(
            "receive",
            [{ name: "app.lifecycle", value: { event: "terminating" } }, state, info.current()],
            250,
          )
          .catch(() => {})
          .finally(() => frontend.close());
      } else frontend.close();
      // A frontend change only disposes its handlers. The audio element
      // belongs to this open program and is released with its source above.
      if (!notify) audio.current?.pause();
    }
    let link: { channel: string; actions: Action[] } | undefined;
    function detach() {
      if (!local || !link) return;
      const channel = link.channel;
      link = undefined;
      void rpc("local", {
        ...runIdentity,
        method: "detach",
        session: local.session,
        channel,
      }).catch(() => {});
    }
    let state: unknown = {};
    // Only the most recent view of a display-only program can be restored.
    // A system Back must never invoke a program action or replay a write.
    const displayOnly =
      !program.actions.length &&
      Object.values(program.layers).every((part) => part.role === "frontend");
    let previous: { state: unknown } | undefined;
    let blocked = false;
    let running = false;
    let dirty: DrawPhase | undefined;
    let forced: number | undefined;
    let cutoff: number | undefined;
    let lastOffer = "";
    let awaitingVersion = false;
    let subscribed = false;
    const background = backgroundBridge(program, selected, {
      platform: hostPlatform,
      resident: async (op, params) => {
        if (op !== "stop" && (!link || !local)) throw Error("SESSION_CLOSED");
        return post("background", {
          ...runIdentity,
          ...(op === "start" || op === "status" ? { dreamCall } : {}),
          ...params,
          op,
          session: local?.session,
          channel: link?.channel,
        });
      },
      live: () =>
        live &&
        !blocked &&
        !!node.isConnected &&
        actions.current.account.id === owner.id &&
        actions.current.account.instance === owner.instance &&
        actions.current.account.context === owner.context &&
        hotelReachable() !== false,
      visible: () =>
        info.current().actualEnvironment.visible &&
        node.ownerDocument.visibilityState === "visible",
      query: async (backgroundProbe) => {
        if (!link || !local) throw Error("UNSUPPORTED_MODULE");
        const { result } = await rpc<{
          result: { review: string; id?: string; seconds: number | null; intervalMs: number };
        }>("backgroundRun", {
          ...runIdentity,
          backgroundProbe,
          ...(backgroundProbe.op === "review" || backgroundProbe.op === "start"
            ? { dreamCall }
            : {}),
        });
        return result;
      },
      release: async (id) => {
        await rpc("backgroundSettings", { dream: entry.id, op: "stop", id });
      },
      compute: async (operation, input) => {
        if (!link || !local) throw Error("SESSION_CLOSED");
        return rpc("local", {
          ...runIdentity,
          session: local.session,
          channel: link.channel,
          method: "compute",
          operation,
          input,
        });
      },
      confirmTask: askBackground,
      register: (stop, id) =>
        markBackground({ owner, dream: entry.id, title: entry.title, id, stop }),
      notice: (event) => void onHostEvent(event, () => live && !blocked).catch(fail),
    });
    const lifecycle = () => {
      background.visibility();
      if (
        !info.current().actualEnvironment.visible ||
        node.ownerDocument.visibilityState !== "visible"
      )
        cancelBackground();
    };
    const stopBackground = () => {
      cancelBackground();
      background.lost();
    };
    const hiding = () => {
      cancelBackground();
      background.pagehide();
    };
    window.addEventListener("pagehide", hiding);
    const lost = () => {
      if (hotelReachable() === false) {
        cancelBackground();
        background.lost();
      }
    };
    document.addEventListener("visibilitychange", lifecycle);
    window.addEventListener("hotel-connection", lost);
    let finishing: Promise<string | undefined> | undefined;
    const reopen = restartWithDraft({
      live: () => live,
      input: () => input.current?.value,
      renew: (draft) => {
        setReopening(true);
        describeRestart("");
        if (draft) preserve(draft);
        return actions.current.renew(draft);
      },
      failed: (error) => {
        setReopening(false);
        describeRestart(`${updateFailure(error)} 当前草稿仍在本窗口。`);
      },
    });
    restart.current = () => {
      window.clearTimeout(forced);
      void reopen(finishing);
    };
    function end() {
      if (!live) return;
      live = false;
      window.clearTimeout(forced);
      window.clearTimeout(cutoff);
      dispose();
      actions.current.quit();
    }
    function requireUpdate(terms = false) {
      if (!live || blocked) return;
      blocked = true;
      suspend(true);
      window.clearTimeout(cutoff);
      stopBackground();
      forced = window.setTimeout(() => {
        if (live) restart.current();
      }, 30000);
      offer(terms ? "需要确认本版协议，30 秒后进入确认流程" : "需要更新，30 秒后重新打开");
      wait("idle");
      // No new business commands. Give a subscribed idle frontend a
      // bounded opportunity to return plain text to the host, never a call.
      finishing =
        subscribed && !frontend.isClosed
          ? frontend
              .run(
                "receive",
                [
                  { name: "app.updateRequired", value: { state: "UPDATE_REQUIRED" } },
                  state,
                  info.current(),
                ],
                500,
              )
              .then((v) => {
                const result = v as { draft?: string; call?: unknown };
                if (
                  !result?.call &&
                  typeof result?.draft === "string" &&
                  result.draft.length <= 8000
                )
                  return result.draft;
                return undefined;
              })
          : undefined;
      if (finishing) void finishing.catch(() => {}).finally(dispose);
      else dispose();
    }
    // One state transition for all delivery paths. Only the service can
    // force a deadline. A local timer wakes a check, even on a hidden tab.
    function receiveEdition(event: EditionSignal) {
      if (!live) return;
      if (event.state === "VERSION_REVOKED") {
        end();
        return;
      }
      if (
        event.state === "DATA_GENERATION_CHANGED" ||
        (event.epoch !== undefined && event.epoch !== context.epoch)
      ) {
        blocked = true;
        suspend(true);
        window.clearTimeout(cutoff);
        window.clearTimeout(forced);
        dispose();
        offer("需要重新打开，酒店数据已回档。请先复制草稿。");
        return;
      }
      if (blocked) return;
      if (event.state === "UPDATE_REQUIRED" || event.state === "DREAM_TERMS_REQUIRED") {
        requireUpdate(event.state === "DREAM_TERMS_REQUIRED");
        return;
      }
      if (event.state === "CURRENT") {
        window.clearTimeout(cutoff);
        lastOffer = "";
        offer("");
        return;
      }
      const token = JSON.stringify([event.target, event.deadline]);
      if (lastOffer === token) return;
      lastOffer = token;
      window.clearTimeout(cutoff);
      const due = event.deadline;
      const date = due ? new Date(due * 1000).toLocaleString("zh-CN", { hour12: false }) : "";
      offer(date ? `有新版本，请在 ${date} 前更新` : "有新版本，可稍后更新");
      if (due) {
        const schedule = () => {
          if (!live || blocked || lastOffer !== token) return;
          const remaining = due * 1000 - Date.now();
          if (remaining > 0) cutoff = window.setTimeout(schedule, Math.min(remaining, 2147483647));
          else void check();
        };
        schedule();
      }
      if (subscribed && !running)
        void onHostEvent(
          { name: "app.updateAvailable", value: event },
          () => live && !blocked && lastOffer === token,
        ).catch(fail);
    }
    function handleEditionError(error: unknown) {
      const event = editionFault(error);
      if (!event) return false;
      receiveEdition(event);
      return true;
    }
    function fail(e: unknown) {
      if (handleEditionError(e) || !live || blocked || disposed) return;
      dispose();
      report(
        e instanceof Error && e.message === "EXECUTION_TIMEOUT"
          ? timeoutNotice(e, retry)
          : e instanceof Error && e.message === "LOCAL_PRIVACY_CANCELLED"
            ? "已取消本次读取，没有返回内容。"
            : "无法运行这个界面，请检查版本或联系造梦者。",
      );
      wait("idle");
    }
    let checkingUpdate = false;
    async function check() {
      if (!live || checkingUpdate) return;
      checkingUpdate = true;
      try {
        const result = await rpc<EditionSignal>("check", runIdentity);
        if (!live) return;
        receiveEdition(result);
        if (result.epoch === context.epoch) awaitingVersion = false;
      } catch (e) {
        if (!live) return;
        const code = e instanceof Error ? e.message : "";
        if (handleEditionError(e)) return;
        if (
          [
            "DENIED",
            "POLICY_DENIED",
            "CAPABILITY_DISABLED",
            "SIGNED_OUT",
            "INVALID_PACKAGE",
            "UNVERIFIED_BUILD",
            "PROTOCOL_DISABLED",
            "PROTOCOL_INCOMPATIBLE",
            "PROTOCOL_HELD",
            "VERSION_REVOKED",
            "UNKNOWN_PACKAGE",
            "OFFLINE_INTEGRITY",
            "NOT_INSTALLED",
            "OFFLINE_EXPIRED",
          ].includes(code)
        )
          end();
      } finally {
        checkingUpdate = false;
      }
    }
    async function onHostEvent(
      event: CaptureEvent | HostBackgroundEvent | { name: "app.updateAvailable"; value: unknown },
      valid: () => boolean,
    ) {
      const until = performance.now() + 1500;
      while (running && valid()) {
        if (performance.now() > until) {
          if (event.name === "app.lifecycle" || event.name === "background.stopped") return;
          throw Error("CAPTURE_OVERFLOW");
        }
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      if (!valid() || !live || blocked) return;
      running = true;
      try {
        let incoming: unknown = event;
        if (event.name === "capture.chunk") {
          const fields = captureFields.get(event.value.session);
          if (!fields) return;
          incoming = { name: event.name, value: projectFields(fields, event.value) };
        } else if (event.name === "capture.ended") {
          captureFields.delete(event.value.session);
        }
        const args = [incoming, state, info.current()];
        if (JSON.stringify(args).length > 65536) throw Error("RESULT_LIMIT");
        const received = (await frontend.run("receive", args)) as Transition;
        if (!valid() || !live || blocked) return;
        if (!received || received.call) throw Error("INVALID_OUTPUT");
        if (received.state !== undefined) state = received.state;
      } finally {
        running = false;
      }
      if (live && !blocked && info.current().actualEnvironment.visible) await draw();
    }
    async function onPosition(event: Parameters<LocationDriver["event"]>[0]) {
      if (!live || blocked || running || event.value.watch !== positionFields?.watch) return;
      const incoming =
        event.name === "location.position"
          ? { name: event.name, value: projectFields(positionFields.fields, event.value) }
          : event;
      if (event.name === "location.stopped") positionFields = undefined;
      running = true;
      try {
        const result = (await frontend.run("receive", [
          incoming,
          state,
          info.current(),
        ])) as Transition;
        if (!live || blocked) return;
        if (!result || result.call) throw Error("INVALID_OUTPUT");
        if (result.state !== undefined) state = result.state;
      } finally {
        running = false;
      }
      if (live && !blocked && info.current().actualEnvironment.visible) await draw();
    }
    async function executeService(call: Invocation, gesture: boolean, module?: string) {
      let value: unknown;
      if (call.name.startsWith("dream.")) value = await delegate(call);
      else if (call.name.startsWith("capture."))
        value = await capture.invoke(call, gesture, dreamCall);
      else if (call.name.startsWith("location."))
        value = await geo.invoke(call, gesture, dreamCall);
      else if (call.name.startsWith("members.")) {
        privateSession.current = true;
        value = await memberCall(
          context,
          selected,
          call,
          gesture,
          pickMember,
          () =>
            live &&
            !blocked &&
            fits() &&
            !!node &&
            node.isConnected &&
            node.ownerDocument.visibilityState === "visible" &&
            node.ownerDocument.hasFocus() &&
            info.current().actualEnvironment.visible,
        );
      } else if (call.name.startsWith("clipboard.")) {
        if (call.name === "clipboard.read") privateSession.current = true;
        value = await clipboard.invoke(call, gesture, dreamCall);
      } else if (call.name.startsWith("notifications.")) {
        if (!selected) throw Error("OPERATION_DENIED");
        value = await invokeNotification(
          actions.current.account,
          entry.title,
          { ...context, dreamCall },
          selected,
          call,
          askNotification,
          () => live && !blocked && fits(),
        );
      } else if (call.name.startsWith("net.")) {
        value = await network.invoke(call);
      } else if (call.name === "env.getLimits") {
        if (Object.keys(call.input).length) throw Error("INVALID_INPUT");
        const result = await rpc<{ result?: Record<string, number>; state: string }>("check", {
          ...context,
          limits: true,
        });
        if (!result.result) throw Error("OFFLINE");
        if (result.state === "UPDATE_AVAILABLE") receiveEdition(result as EditionSignal);
        value = result.result;
      } else if (call.name === "records.request") {
        value = await data.read(call.input, gesture);
      } else {
        if (!module || !dreamCall) throw Error("LOCAL_BACKEND_REQUIRED");
        value = await secureModule(module).invoke(call);
      }
      return value;
    }
    async function transition(reply: unknown, opening = false, gesture = false) {
      if (!live || blocked) return;
      if (!reply || typeof reply !== "object") throw Error("INVALID_OUTPUT");
      const { call: rawCall, state: next } = reply as Transition;
      if (next !== undefined) state = next;
      if (!rawCall || (!opening && !fits())) return;
      privateSession.current = true;
      if (typeof rawCall.name !== "string") throw Error("OPERATION_DENIED");
      const channel = link?.channel;
      const turn =
        channel && local
          ? businessSession(
              rpc,
              runIdentity,
              { session: local.session, channel },
              () => live && !blocked && link?.channel === channel,
            )
          : undefined;
      let proxy: LocalProxyDecision;
      try {
        proxy = await resolveLocalProxyCall(
          program,
          selected,
          rawCall,
          eligible,
          opening ? undefined : turn?.dispatch,
        );
      } catch (error) {
        if (handleEditionError(error)) return;
        const code = error instanceof Error ? error.message : "";
        proxy = {
          allowed: false,
          error: /^[A-Z][A-Z0-9_]{1,63}$/.test(code) ? code : "OPERATION_DENIED",
        };
      }
      if (!live || blocked) return;
      if (!proxy.allowed) {
        const out = (await frontend.run("receive", [
          { name: rawCall.name, value: { error: proxy.error } },
          state,
          info.current(),
        ])) as Transition;
        if (!out || out.call) throw Error("INVALID_OUTPUT");
        if (out.state !== undefined) state = out.state;
        return;
      }
      const ticket = proxy.ticket;
      dreamCall = ticket;
      issuingModule = proxy.module;
      let pending = !!ticket;
      const present = async (response: unknown) => {
        let value = response;
        if (ticket) {
          if (!turn) throw Error("SESSION_CLOSED");
          if (new TextEncoder().encode(JSON.stringify(value ?? null)).length > 65536) {
            say("内容超出本次展示上限，请缩小读取范围。");
            value = { error: "RESULT_LIMIT" };
          }
          const started = value as { session?: unknown; watch?: unknown } | null;
          value = await turn.present(ticket, value);
          pending = false;
          dreamCall = undefined;
          issuingModule = undefined;
          if (!live || blocked || channel !== link?.channel) throw Error("SESSION_CLOSED");
          if (
            proxy.events !== undefined &&
            proxy.call.name === "capture.start" &&
            typeof started?.session === "string"
          )
            captureFields.set(started.session, proxy.events);
          if (
            proxy.events !== undefined &&
            proxy.call.name === "location.watch" &&
            typeof started?.watch === "string"
          )
            positionFields = { watch: started.watch, fields: proxy.events };
        }
        return { name: rawCall.name, value };
      };
      try {
        await invokeIssued(proxy, opening, gesture, present);
      } catch (error) {
        if (!handleEditionError(error)) throw error;
      } finally {
        dreamCall = undefined;
        issuingModule = undefined;
        if (pending && ticket && turn && live && !blocked && channel === link?.channel) {
          await turn.cancel(ticket).catch(() => {});
        }
      }
    }
    async function invokeIssued(
      proxy: Extract<LocalProxyDecision, { allowed: true }>,
      opening: boolean,
      gesture: boolean,
      present: (value: unknown) => Promise<{ name: string; value: unknown }>,
    ) {
      const call = proxy.call;
      if (call.name.startsWith("background.")) {
        let value: unknown;
        try {
          if (call.temporaryFile) throw Error("OPERATION_DENIED");
          value = await background.invoke(call, gesture && !!node?.ownerDocument.hasFocus());
        } catch (error) {
          if (handleEditionError(error)) return;
          const code = error instanceof Error ? error.message : "";
          value = { error: /^[A-Z][A-Z0-9_]{1,63}$/.test(code) ? code : "OPERATION_DENIED" };
        }
        if (!live || blocked) return;
        const out = (await frontend.run("receive", [
          await present(value),
          state,
          info.current(),
        ])) as Transition;
        if (!out || out.call) throw Error("INVALID_OUTPUT");
        if (out.state !== undefined) state = out.state;
        return;
      }
      if (call.name === "app.checkUpdate" && call.version === 1) {
        subscribed = call.input?.subscribe === true;
        const result = await rpc<{ state: string; target: string; deadline: number | null }>(
          "check",
          context,
        );
        if (!live || blocked) return;
        receiveEdition(result as EditionSignal);
        const { state: status, target, deadline } = result;
        const out = (await frontend.run("receive", [
          { name: call.name, value: { state: status, target, deadline } },
          state,
          info.current(),
        ])) as Transition;
        if (!out || out.call) throw Error("INVALID_OUTPUT");
        if (out.state !== undefined) state = out.state;
        return;
      }
      if (call.name === "app.restart" && call.version === 1 && gesture) {
        restart.current();
        return;
      }
      if (call.name === "content.request") {
        if (opening || !selected) throw Error("OPERATION_DENIED");
        let value: unknown;
        try {
          const result = await readPublished(rpc, context, program, selected, call);
          if (!live || blocked) return;
          if (result.available) void check();
          value = result.value;
        } catch (e) {
          if (handleEditionError(e)) return;
          if (!live || blocked) return;
          const code = e instanceof Error ? e.message : "";
          if (code === "DATA_GENERATION_CHANGED")
            say("酒店数据已更新，请先保留当前工作，再重新打开梦境。");
          if (
            [
              "UPDATE_REQUIRED",
              "VERSION_REVOKED",
              "DENIED",
              "POLICY_DENIED",
              "SIGNED_OUT",
              "CAPABILITY_DISABLED",
            ].includes(code)
          )
            await check();
          value = {
            error: [
              "UPDATE_REQUIRED",
              "VERSION_REVOKED",
              "DATA_GENERATION_CHANGED",
              "CONSENT_REQUIRED",
              "OFFLINE",
              "INVALID_CONTENT",
              "DATA_CONTENT_DAMAGED",
            ].includes(code)
              ? code
              : "OPERATION_DENIED",
          };
        }
        if (!live || blocked || !fits()) return;
        const item = await present(value);
        const args = [item, state, info.current()];
        if (JSON.stringify(args).length > 65536) item.value = { error: "RESULT_LIMIT" };
        if (JSON.stringify(args).length > 65536) {
          say("当前界面状态过大，请先精简内容。");
          return;
        }
        const received = (await frontend.run("receive", args)) as Transition;
        if (!received || received.call) throw Error("INVALID_OUTPUT");
        if (received.state !== undefined) state = received.state;
        return;
      }
      if (
        call.name.startsWith("compute.") ||
        call.name.startsWith("dream.") ||
        call.name.startsWith("capture.") ||
        call.name.startsWith("location.") ||
        call.name.startsWith("members.") ||
        call.name.startsWith("clipboard.") ||
        call.name.startsWith("notifications.") ||
        call.name.startsWith("net.") ||
        call.name === "env.getLimits" ||
        call.name === "records.request" ||
        call.name.startsWith("secure.")
      ) {
        if (
          opening ||
          call.version !== 1 ||
          !call.input ||
          Array.isArray(call.input) ||
          typeof call.input !== "object"
        )
          throw Error("OPERATION_DENIED");
        let value: unknown;
        try {
          if (call.name === "compute.access" && selected) {
            if (call.temporaryFile) throw Error("INVALID_INPUT");
            const channel = link?.channel;
            value = await moduleAccess(program, selected, call.input, {
              installed: !!native || browserBackend(),
              capture: (item) => mediaHost.available(item),
              location: () => !!positionHost.device(),
              policy: () => rpc("capabilities", { dream: context.dream }),
            });
            if (
              link?.channel !== channel ||
              owner.id !== actions.current.account.id ||
              owner.context !== actions.current.account.context ||
              owner.instance !== actions.current.account.instance
            )
              return;
          } else if (call.name.startsWith("compute.")) {
            if (!link || !local || !selected) throw Error("UNSUPPORTED_MODULE");
            const channel = link.channel;
            if (
              !["compute.pause", "compute.release", "compute.cancel"].includes(call.name) &&
              !info.current().actualEnvironment.visible
            )
              throw Error("FOREGROUND_REQUIRED");
            if (call.temporaryFile) throw Error("OPERATION_DENIED");
            const session = local.session;
            value = await processStep(call, {
              program,
              source: selected,
              installed: !!native || browserBackend(),
              gesture,
              valid: () =>
                live &&
                !blocked &&
                link?.channel === channel &&
                fits() &&
                !!node &&
                node.isConnected &&
                node.ownerDocument.visibilityState === "visible" &&
                node.ownerDocument.hasFocus() &&
                info.current().actualEnvironment.visible &&
                owner.id === actions.current.account.id &&
                owner.instance === actions.current.account.instance &&
                owner.context === actions.current.account.context,
              invoke: (operation, input) =>
                rpc("local", { ...context, session, channel, method: "compute", operation, input }),
              ask: approveModule,
              execute: async (request, id, ticket) => {
                dreamCall = ticket;
                issuingModule = id;
                try {
                  return await executeService(request, true, id);
                } finally {
                  dreamCall = undefined;
                  issuingModule = undefined;
                }
              },
            });
            if (link?.channel !== channel) return;
          } else value = await executeService(call, gesture, proxy.module);
        } catch (e) {
          if (handleEditionError(e)) return;
          const code = e instanceof Error ? e.message : "";
          value = {
            error:
              e instanceof Error && e.name === "AbortError"
                ? "PRIVACY_CANCELLED"
                : /^[A-Z][A-Z0-9_]{1,63}$/.test(code)
                  ? code
                  : "OPERATION_DENIED",
          };
        }
        if (!live || blocked) return;
        const received = (await frontend.run("receive", [
          await present(value),
          state,
          info.current(),
        ])) as Transition;
        if (!received || received.call) throw Error("INVALID_OUTPUT");
        if (received.state !== undefined) state = received.state;
        return;
      }
      const action = eligible.find((a) => a.name === call.name && a.version === call.version);
      if (action) {
        if (!proxy.ticket || opening || !checkFields(action.input, call.input))
          throw Error("OPERATION_DENIED");
        say("");
        let reply: Awaited<ReturnType<typeof remote.invoke>>;
        try {
          if (action.cloud?.operation === "connector") {
            if (!selected || !["payment", "external"].includes(action.sideEffect))
              throw Error("OPERATION_DENIED");
            const receipt = await callService({
              identity: context,
              source: selected,
              spec: action,
              input: call.input,
              valid: () => live && !blocked && fits(),
            });
            if (!receipt) return;
            reply = receipt;
          } else {
            const consent = await remote.access(action.name, action.version);
            if (!live || blocked) return;
            if (!fits()) return;
            if (!consent.enabled || !consent.allowed) {
              say(consent.enabled ? "请先在上方允许此云函数。" : "酒店尚未开放这项能力。");
              return;
            }
            reply =
              action.cloud?.operation === "readOwn"
                ? ((await data.read({
                    resource: action.cloud.resource,
                    operation: {
                      kind: "readOwn",
                      name: action.name,
                      actionVersion: action.version,
                    },
                  })) as Awaited<ReturnType<typeof remote.invoke>>)
                : await remote.invoke(action.name, action.version, call.input);
          }
        } catch (e) {
          if (handleEditionError(e)) return;
          if (live && !blocked) {
            const code = e instanceof Error ? e.message : "";
            say(
              code === "FUNCTION_RATE_LIMIT" || code === "QUOTA_EXCEEDED"
                ? "暂时达到调用上限，请稍后重试。"
                : "无法确认结果。请先核对授权和账户记录，系统不会自动重试。",
            );
            await check();
            if (!live || blocked) return;
            const failure = await present({
              error: /^[A-Z][A-Z0-9_]{1,63}$/.test(code) ? code : "OPERATION_DENIED",
            });
            const out = (await frontend.run("receive", [
              failure,
              state,
              info.current(),
            ])) as Transition;
            if (!out || out.call) throw Error("INVALID_OUTPUT");
            if (out.state !== undefined) state = out.state;
          }
          return;
        } finally {
          if (live) stamp((n) => n + 1);
        }
        if (!live || blocked) return;
        if (
          reply.name !== action.name ||
          reply.version !== action.version ||
          !checkFields(action.output, reply.value)
        )
          throw Error("INVALID_OUTPUT");
        const received = (await frontend.run("receive", [
          await present(reply.value),
          state,
          info.current(),
        ])) as Transition;
        if (!received || received.call) throw Error("INVALID_OUTPUT");
        if (received.state !== undefined) state = received.state;
        return;
      }
      const spec = link?.actions.find((a) => a.name === call.name && a.version === call.version);
      if (
        !!proxy.ticket ||
        !local ||
        !link ||
        !spec ||
        !checkFields(spec.input, call.input) ||
        (opening && spec.sideEffect !== "none")
      )
        throw Error("OPERATION_DENIED");
      if (spec.permission === "media.control" && !audio.current && !sound.current.playing) {
        notify("请先选择本机音频。");
        return;
      }
      let pcm: ArrayBuffer | undefined;
      if (spec.permission === "media.control" && sound.current.once && !sound.current.playing) {
        try {
          pcm = await preparePCM.current();
        } catch {
          return;
        }
      }
      if (!live || blocked) return;
      let args = call.input;
      if (call.temporaryFile === true) {
        const channel = link.channel;
        try {
          args = await withTemporaryFile(
            {
              ...program,
              requirements: hostRequirements(
                program.requirements,
                info.current().actualEnvironment,
              ),
            },
            spec,
            call,
            gesture && !opening,
            () =>
              live &&
              !blocked &&
              fits() &&
              link?.channel === channel &&
              info.current().actualEnvironment.visible,
            () => rpc("capabilities", { dream: context.dream }),
            () => selectFile({ title: entry.title, spec }),
          );
        } catch (e) {
          if (handleEditionError(e)) return;
          if (e instanceof Error && e.message === "FILE_CANCELLED") return;
          throw e;
        }
        if (!live || blocked || link?.channel !== channel) return;
      }
      const result = await rpc<{
        outputGrant?: string;
        media?: "play" | "pause";
        value: unknown;
        revision: number;
        error?: string;
      }>("local", {
        ...context,
        session: local.session,
        channel: link.channel,
        method: "invoke",
        request: crypto.randomUUID(),
        name: spec.name,
        continueOnce: !!pcm,
        version: spec.version,
        input: args,
      });
      if (!live || blocked) return;
      if (result.error) {
        if (!spec.errors.includes(result.error)) throw Error("INVALID_OUTPUT");
        const failed = (await frontend.run("receive", [
          { name: spec.name, error: result.error, revision: result.revision },
          state,
          info.current(),
        ])) as Transition;
        if (!failed || failed.call) throw Error("INVALID_OUTPUT");
        if (failed.state !== undefined) state = failed.state;
        return;
      }
      if (!checkFields(spec.output, result.value)) throw Error("INVALID_OUTPUT");
      if (result.media === "play" && pcm) {
        audio.current?.pause();
        if (!result.outputGrant) {
          notify("当前无法在后台播放。");
          return;
        }
        try {
          await deliverPCM.current(context.dream, result.outputGrant, pcm);
        } catch {
          return;
        }
      } else if (result.media && audio.current) {
        const player = audio.current;
        if (result.media === "play") {
          try {
            await player.play();
            if (audio.current === player && live && !blocked) notify("");
          } catch {
            if (audio.current === player && live && !blocked) {
              observePlayback(sound.current.playing);
              notify("无法播放，请重新选择可用的音频。");
            }
          }
        } else player.pause();
      }
      if (!live || blocked) return;
      const received = (await frontend.run("receive", [
        { name: spec.name, value: result.value, revision: result.revision },
        state,
        info.current(),
      ])) as Transition;
      if (!received || received.call) throw Error("INVALID_OUTPUT");
      if (received.state !== undefined) state = received.state;
    }
    const back = () => {
      if (!previous || !live || blocked || disposed) return false;
      if (!running) {
        state = previous.state;
        previous = undefined;
        void draw();
      }
      return true;
    };
    const reportsPlayback =
      media &&
      program.actions.some(
        (a) =>
          a.permission === "media.control" && program.layers[selected]?.allow?.includes(a.name),
      );
    function viewEnvironment(env: ReturnType<typeof info.current>) {
      return reportsPlayback ? { ...env, playback: observed.current } : env;
    }
    function flushDraw() {
      if (!live || !dirty) return;
      const queued = dirty;
      dirty = undefined;
      void draw(undefined, false, queued);
    }
    async function draw(id?: string, gesture = false, nextPhase: DrawPhase = "working") {
      // listen() publishes its initial snapshot synchronously. The first awaited
      // draw below also consumes any notification queued while the module loaded.
      if (!live || blocked || disposed || !stopEnvironment) return;
      if (id && !fits()) return;
      if (id && awaitingVersion) {
        say("正在复核联网后的版本与数据状态，请稍后重试。");
        void check();
        return;
      }
      if (running) {
        if (!id && dirty !== "working") dirty = nextPhase;
        return;
      }
      const trigger = id ? node?.ownerDocument.activeElement : null;
      running = true;
      wait(nextPhase);
      try {
        if (id) {
          const before = state;
          const reply = await frontend.run("interact", [
            id,
            state,
            info.current(),
            input.current?.value ?? "",
          ]);
          await transition(reply, false, gesture);
          if (displayOnly && !(reply as Transition).call && !input.current) {
            previous =
              previous && JSON.stringify(state) === JSON.stringify(previous.state)
                ? undefined
                : { state: before };
          }
          if (!live || blocked) return;
        }
        const model = view(
          await frontend.run("view", [
            state,
            viewEnvironment(info.current()),
            route(actions.current.account, context, program.notifications),
          ]),
        );
        if (live && !blocked && !disposed) show(model);
      } catch (e) {
        fail(e);
      } finally {
        running = false;
        if (live) wait("idle");
        if (live && trigger && node?.contains(trigger)) {
          const doc = node.ownerDocument;
          doc.defaultView?.requestAnimationFrame(() => {
            if (
              live &&
              !blocked &&
              trigger.isConnected &&
              doc.activeElement === doc.body &&
              doc.hasFocus() &&
              fits() &&
              "focus" in trigger
            ) {
              (trigger as HTMLElement).focus({ preventScroll: true });
            }
          });
        }
        flushDraw();
      }
    }
    const start = async () => {
      await frontend.load(layer);
      if (!live || blocked || disposed) return;
      if (local) {
        link = await rpc("local", {
          ...runIdentity,
          ...local,
          method: "attach",
          frontend: selected,
        });
        if (!live || blocked || disposed) {
          detach();
          return;
        }
      }
      if (
        (native || browserBackend()) &&
        actions.current.account.product === "traveler" &&
        !actions.current.account.disconnected &&
        program.resources.some(
          (r) =>
            r.access === "owner" &&
            r.location === "cloud" &&
            r.classification === "private" &&
            !r.encrypted &&
            r.encryption !== "server_password_wrapped",
        )
      ) {
        // Silent V28 encrypted auto-sync pull: downloads server-sealed ciphertext
        // into the host's encrypted packet cache with zero prompt and zero plaintext.
        void data
          .syncPull()
          .then(({ paused }) => {
            if (live && !blocked && !disposed && paused.length)
              say("部分云端隐私库已暂停同步。请核对表结构设置和读取权限。本地草稿已保留。");
          })
          .catch((error) => {
            if (
              live &&
              !blocked &&
              error instanceof Error &&
              /^SYNC_(CACHE_LIMIT|ITEM_LIMIT|PULL_INCOMPLETE)$/.test(error.message)
            )
              say("云端隐私数据同步未完成。请检查数据大小和可用空间，再重新同步。本地草稿已保留。");
          });
      }
      if ((link && Object.keys(layer.requires).length) || eligible.length) {
        await transition(
          await frontend.run("connect", [[...(link?.actions ?? []), ...eligible], info.current()]),
          true,
        );
        if (!live || blocked || disposed) return;
      }
      // Automation has no bridge to the normal transition dispatcher. Only a
      // strictly local view-state replacement can commit, after revalidation.
      const pageCalls = new Map<string, number[]>();
      if (windowsClient && localDisplay(program))
        display.current = async (id, revalidate) => {
          ensure(
            live &&
              !blocked &&
              !running &&
              !privateSession.current &&
              !input.current?.value &&
              fits(),
          );
          running = true;
          try {
            const env = info.current();
            let next: unknown;
            if (typeof id === "string")
              next = viewState(await frontend.run("interact", [id, state, env, ""]));
            else {
              const spec = pageSpec(program, id);
              const now = performance.now();
              const recent = (pageCalls.get(spec.name) ?? []).filter((t) => now - t < 60000);
              ensure(recent.length < Math.min(60, spec.maxCalls));
              pageCalls.set(spec.name, [...recent, now]);
              // Reuse the isolated visit worker's compiled QuickJS WASM module
              // while evaluating every visit in a brand-new runtime/context.
              await revalidate();
              next = pageState(
                await runIsolatedVisit(
                  [
                    {
                      source: "ai",
                      name: spec.name,
                      version: spec.version,
                      input: id.input.params,
                    },
                  ],
                  spec.timeoutMs,
                ),
              );
            }
            const draft = next === undefined ? state : next;
            const output = view(await frontend.run("view", [draft, viewEnvironment(env)]));
            await revalidate();
            ensure(
              live &&
                !blocked &&
                !dirty &&
                !privateSession.current &&
                !input.current?.value &&
                fits(),
            );
            state = draft;
            show(output);
          } finally {
            running = false;
            flushDraw();
          }
        };
      active.current = draw;
      backHandlers.set(entry.id, back);
      stopEnvironment = info.listen((snapshot) => {
        if (import.meta.env.DEV && window.self !== window.top) {
          node.dispatchEvent(
            new CustomEvent("ddh-environment", { detail: snapshot, bubbles: true }),
          );
        }
        lifecycle();
        geo.tick();
        // Keyboard resizes can arrive between keystrokes. Queue the source,
        // not stale visibility or size, and keep actions serialized.
        setEnvironmentFits(fits());
        void draw(undefined, false, "environment");
      });
      await draw();
      if (
        live &&
        !blocked &&
        !disposed &&
        program.actions.some(
          (a) =>
            a.permission === "navigate" && a.layer === selected && a.audience.includes("dream"),
        )
      ) {
        stopVisits = receiveVisits(
          actions.current.account,
          context,
          selected,
          async (request, timeout, validate) => {
            const action = program.actions.find(
              (a) =>
                a.layer === selected &&
                a.name === request.name &&
                a.version === request.version &&
                a.permission === "navigate" &&
                a.audience.includes("dream"),
            );
            // A newly selected tab may be finishing its resize redraw.
            // Wait only for the host to show it, never replay the visit.
            const deadline = performance.now() + 2000;
            while (
              live &&
              !blocked &&
              (running || !info.current().effectiveEnvironment.visible) &&
              performance.now() < deadline
            )
              await new Promise((resolve) => setTimeout(resolve, 25));
            if (
              !live ||
              blocked ||
              running ||
              !fits() ||
              !action ||
              !checkFields(action.input, request.input)
            )
              throw Error("OPERATION_DENIED");
            // Evaluate a clean QuickJS runtime/context with no running state,
            // control channel or ambient credentials. Only the validated typed result leaves it.
            running = true;
            wait("working");
            try {
              const out = (await runIsolatedVisit(
                [request],
                Math.min(timeout, action.timeoutMs),
              )) as { state?: unknown; value?: unknown };
              if (
                !live ||
                blocked ||
                !out ||
                Object.keys(out).some((k) => !["state", "value"].includes(k)) ||
                out.state === undefined ||
                !checkFields(action.output, out.value)
              )
                throw Error("INVALID_OUTPUT");
              await validate(out.value);
              if (!live || blocked) throw Error("CLOSED");
              state = out.state;
            } finally {
              running = false;
              if (live) wait("idle");
            }
            await draw();
          },
        );
      }
    };
    const unobserve = watchBusiness(runIdentity, receiveEdition);
    const unwatch = watchEdition(runIdentity, (event) => {
      if (event.state === "DENIED") {
        if (!handleEditionError(Error(event.reason))) end();
      } else receiveEdition(event);
    });
    const connectionChanged = () => {
      awaitingVersion = hotelReachable() !== false;
      if (awaitingVersion) void check();
    };
    void start().catch(fail);
    const poller = startVisiblePoll(() => check(), { intervalMs: 30000, immediate: false });
    const redraw = () => void draw();
    refreshPlayback.current = redraw;
    window.addEventListener("hotel-notification", redraw);
    window.addEventListener("hotel-connection", connectionChanged);
    return () => {
      live = false;
      display.current = undefined;
      active.current = undefined;
      if (backHandlers.get(entry.id) === back) backHandlers.delete(entry.id);
      dispose(true);
      unwatch();
      unobserve();
      poller.stop();
      refreshPlayback.current = undefined;
      window.removeEventListener("hotel-notification", redraw);
      window.removeEventListener("hotel-connection", connectionChanged);
      window.clearTimeout(cutoff);
      window.clearTimeout(forced);
    };
  }, [
    program,
    selected,
    backHandlers,
    retry,
    local,
    sound,
    media,
    observePlayback,
    preparePCM,
    deliverPCM,
    callService,
    secureUi,
    requestCapture,
    askPosition,
    pickMember,
    cancelMember,
    approveModule,
    askBackground,
    cancelBackground,
    cancelModule,
    askClipboard,
    cancelClipboard,
    askNetwork,
    cancelNetwork,
    askNotification,
    cancelNotification,
    selectFile,
    cancelFile,
    entry.title,
    entry.id,
  ]);
  return (
    <article tabIndex={-1} className="programView stack" aria-label={entry.title} ref={surface}>
      <small>
        {entry.title} · {entry.version}
      </small>
      {incompatible && <output className="windowNotice">{incompatible}</output>}
      {dialog}
      {discardDialog}
      <NoteCloseGuard
        id={entry.id}
        closers={closers}
        dirty={unsaved || !!preserved}
        busy={(unsaved || !!preserved) && busy}
        readonly
        quit={quit}
      />
      {selected && program.layers[selected]?.imports?.length ? (
        <PeerPanel
          key={selected}
          from={{ ...identity, layer: selected }}
          title={entry.title}
          names={program.layers[selected]?.imports ?? []}
        />
      ) : null}
      {choices.length > 1 && (
        <Field label="界面">
          <Select
            disabled={busy || suspended}
            value={selected}
            onChange={async (e) => {
              const next = e.target.value;
              if (unsaved && !(await discard("切换界面将放弃尚未提交的输入，继续吗？"))) return;
              markEdited(undefined);
              select(next);
            }}
          >
            {choices.map(([id, option]) => (
              <option key={id} value={id}>
                {option.label ?? id}
              </option>
            ))}
          </Select>
        </Field>
      )}
      {selected &&
        cloudActions(program, selected).map((a) => (
          <FunctionConsent
            key={`${selected}/${a.name}/${a.version}`}
            source={selected}
            spec={a}
            identity={identity}
            locked={!!incompatible || busy || suspended}
            refresh={checked}
          />
        ))}
      {(!!program.notifications?.length ||
        Object.values(program.layers).some((layer) => layer.secure?.length)) && (
        <PushCategories ctx={identity} account={account} />
      )}
      {!!program.connections?.length && <NetworkPanel product="traveler" dream={identity.dream} />}
      {captureDialog}
      {notificationDialog}
      {locationDialog}
      {memberPicker}
      {clipboardDialog}
      {networkDialog}
      {connectorDialog}
      {moduleDialog}
      {backgroundDialog}
      {secureDialog}
      {pendingApproval && <Pending value={pendingApproval} />}
      {cloudNote && <output>{cloudNote}</output>}
      {media && (
        <div className="stack">
          <div className="row">
            <Button onClick={() => pick.current?.click()}>
              {source ? "更换音频" : "选择本机音频"}
            </Button>
            <span className="localTrack" title={track}>
              {track}
            </span>
          </div>
          <small>由酒店在本机播放，梦境无法读取原文件。</small>
          <input
            ref={pick}
            hidden
            aria-label="本机音频"
            type="file"
            accept="audio/*"
            onChange={(e) => {
              const file = e.currentTarget.files?.[0];
              if (!file) return;
              if (!file.type.startsWith("audio/")) {
                notify("请选择音频文件。");
                return;
              }
              selectTrack(file);
              setTrack(file.name);
              choose(URL.createObjectURL(file));
              notify("");
            }}
          />
        </div>
      )}
      {playback}
      {audioError && <output>{audioError}</output>}
      {(update || restartMessage) && (
        <div className="stack" data-private="">
          {update && <output>{update}</output>}
          {restartMessage && <output role="alert">{restartMessage}</output>}
          {preserved && !unsaved && <p>更新前的草稿 · {preserved}</p>}
          <div className="row">
            <Button disabled={reopening} onClick={() => restart.current()}>
              {reopening ? "正在核对…" : "重新打开"}
            </Button>
          </div>
        </div>
      )}
      {error ? (
        <>
          <p role="alert">{error}</p>
          <Button disabled={reopening || suspended} onClick={() => reset(retry + 1)}>
            重试
          </Button>
        </>
      ) : screen ? (
        <ProgramSurface
          mode="runtime"
          screen={screen}
          selected={selected ?? ""}
          input={input}
          disabled={!!incompatible}
          readOnly={
            reopening || suspended || (busy && !(phase === "environment" && environmentFits))
          }
          actionsDisabled={busy}
          onPrivateInput={() => {
            privateSession.current = true;
          }}
          onDraftChange={(dirty) => markEdited(dirty ? screen.input?.revision : undefined)}
          onAction={(id, trusted) => void active.current?.(id, trusted)}
        />
      ) : (
        <Spinner label="正在打开梦境" />
      )}
    </article>
  );
}
