import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
} from "@fluentui/react-components";
import { useCallback, useState, useSyncExternalStore } from "react";
import "./DeviceBar.css";
import { captureScope } from "../../../platform/sdk/src/capture";
import type { Account } from "../../../platform/sdk/src/client";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { type CaptureDriver, type Intent, recordingOptions } from "./CaptureBridge";
import { rpc } from "./connection";
import { useDialogFocusRestore } from "./dialogFocus";
const names = { microphone: "麦克风", camera: "摄像头", screen: "屏幕共享" };
type Prompt = { intent: Intent; answer: (ok: boolean) => void };
type Task = { key: string; title: string; account: Account; device: string; stop: () => void };
const listeners = new Set<() => void>();
let tasks: Task[] = [];
function update(entries: Task[]) {
  tasks = entries;
  for (const fn of listeners) fn();
}
function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}
function media(intent: Intent) {
  const api = navigator.mediaDevices;
  if (intent.device === "screen") return api.getDisplayMedia({ video: true, audio: false });
  return api.getUserMedia({
    audio: intent.device === "microphone",
    video:
      intent.device === "camera"
        ? { width: { ideal: 640 }, height: { ideal: 360 }, frameRate: { ideal: 15 } }
        : false,
  });
}
export function useCapturePrompt(title: string) {
  const [pending, set] = useState<Prompt>();
  const request = useCallback<CaptureDriver["request"]>((intent, automatic, signal) => {
    if (signal.aborted) return Promise.reject(Error("CAPTURE_STOPPED"));
    if (automatic) return media(intent);
    return new Promise((resolve, reject) => {
      let settled = false;
      const cancel = () => answer(false);
      function answer(ok: boolean) {
        if (settled) return;
        settled = true;
        signal.removeEventListener("abort", cancel);
        set(undefined);
        if (!ok || signal.aborted) {
          reject(Error("CAPTURE_DECLINED"));
          return;
        }
        try {
          resolve(media(intent));
        } catch (e) {
          reject(e);
        }
      }
      signal.addEventListener("abort", cancel, { once: true });
      set({ intent, answer });
    });
  }, []);
  useDialogFocusRestore(!!pending);
  const dialog = (
    <Dialog
      modalType="alert"
      inertTrapFocus
      open={!!pending}
      onOpenChange={(_, d) => {
        if (!d.open) pending?.answer(false);
      }}
    >
      <DialogSurface>
        {pending && (
          <DialogBody>
            <DialogTitle>
              允许<bdi>「{title}」</bdi>使用{names[pending.intent.device]}？
            </DialogTitle>
            <DialogContent>
              <p>
                用途 · <bdi>{pending.intent.purpose}</bdi>
                {pending.intent.processor && (
                  <>
                    <br />
                    交给本机模块 <bdi>{pending.intent.processor.layer}</bdi>{" "}
                    处理，梦境前端接收处理结果。
                    <br />
                    模块用途 · <bdi>{pending.intent.processor.purpose}</bdi>
                  </>
                )}
              </p>
              <p>
                {pending.intent.background
                  ? "切换到其他梦境后仍将继续采集。请留意酒店的使用提示，随时可以停止。"
                  : "离开当前梦境即停止。"}
                隐藏酒店窗口或结束会话后停止采集。
              </p>
              <p>
                {pending.intent.device === "screen"
                  ? "请在系统选择器中选择这次要共享的窗口、标签页或屏幕。请先隐藏无关的个人信息。"
                  : "仅在本次连续采集期间有效，系统可能另行询问。"}
              </p>
            </DialogContent>
            <DialogActions>
              <Button onClick={() => pending.answer(false)}>拒绝</Button>
              <Button
                appearance="primary"
                onClick={(e) => {
                  if (e.nativeEvent.isTrusted) pending.answer(true);
                }}
              >
                {pending.intent.device === "screen"
                  ? "选择共享目标"
                  : pending.intent.background
                    ? "允许本次后台采集"
                    : "允许本次采集"}
              </Button>
            </DialogActions>
          </DialogBody>
        )}
      </DialogSurface>
    </Dialog>
  );
  return { request, dialog };
}
const stops = new Set<(account: Account) => void>();
function same(a: Account, b: Account) {
  return a.id === b.id && a.instance === b.instance && a.context === b.context;
}
export function onStopCaptures(owner: Account, stop: () => void) {
  const release = (account: Account) => {
    if (same(owner, account)) stop();
  };
  stops.add(release);
  return () => stops.delete(release);
}
export function CaptureIndicators({ account }: { account: Account }) {
  const active = useSyncExternalStore(subscribe, () => tasks).filter((t) =>
    same(t.account, account),
  );
  if (!active.length) return null;
  return (
    <section className="deviceBar captureBar" aria-label="正在采集媒体" aria-live="polite">
      <div className="deviceStop">
        <strong>
          <span aria-hidden="true">● </span>正在采集
        </strong>
        <Button
          onClick={() => {
            // A pending chooser in another dream must not restart capture.
            for (const stop of stops) stop(account);
          }}
        >
          停止全部采集
        </Button>
      </div>
      {active.map((t) => (
        <div className="deviceTask" key={t.key}>
          <span>
            <bdi>{t.title}</bdi> · {t.device}
          </span>
          <Button aria-label={`停止「${t.title}」${t.device}`} onClick={t.stop}>
            停止
          </Button>
        </div>
      ))}
    </section>
  );
}
function screenSurface(track: MediaStreamTrack) {
  const target = track.getSettings().displaySurface;
  return target === "browser"
    ? "标签页"
    : target === "window"
      ? "窗口"
      : target === "monitor"
        ? "屏幕"
        : "系统所选目标";
}
export function captureDriver(
  context: RecordContext,
  account: Account,
  title: string,
  source: string,
  node: HTMLElement,
  request: CaptureDriver["request"],
  live: () => boolean,
  visible: () => boolean,
  deliver: CaptureDriver["deliver"],
): CaptureDriver {
  const active = () =>
    live() &&
    node.isConnected &&
    document.visibilityState === "visible" &&
    node.ownerDocument.visibilityState === "visible";
  return {
    active,
    connected: () => live() && node.isConnected,
    visible,
    foreground: () => active() && visible() && node.ownerDocument.hasFocus(),
    available: ({ device }) =>
      window.isSecureContext &&
      typeof MediaRecorder === "function" &&
      (device === "screen"
        ? typeof navigator.mediaDevices?.getDisplayMedia === "function"
        : typeof navigator.mediaDevices?.getUserMedia === "function"),
    release: async ({ device, background, processor }, auth) => {
      await rpc("check", {
        ...context,
        ...auth,
        validationOnly: true,
        captureProbe: {
          source,
          ...captureScope(device, background),
          ...(processor ? { processor: processor.layer } : {}),
        },
      });
    },
    verify: async ({ device, background, processor }, signal, auth) => {
      const out = await rpc<{
        epoch: number;
        result?: { allowed?: boolean; automaticDevice?: boolean; revision?: string };
      }>(
        "check",
        {
          ...context,
          ...auth,
          validationOnly: true,
          captureProbe: {
            source,
            ...captureScope(device, background),
            ...(processor ? { processor: processor.layer } : {}),
          },
        },
        signal,
      );
      return {
        allowed: out.epoch === context.epoch && out.result?.allowed === true,
        automaticDevice: out.result?.automaticDevice === true,
        revision: out.result?.revision ?? "",
      };
    },
    request,
    record: (device, stream) =>
      new MediaRecorder(
        stream,
        recordingOptions(
          device,
          /Android/i.test(navigator.userAgent),
          (mime) => MediaRecorder.isTypeSupported?.(mime) === true,
        ),
      ),
    indicator: (intent, track, stop) => {
      const key = crypto.randomUUID();
      const device =
        names[intent.device] + (intent.device === "screen" ? `（${screenSurface(track)}）` : "");
      update([...tasks, { key, account, title, device, stop }]);
      return () => update(tasks.filter((t) => t.key !== key));
    },
    deliver,
  };
}
