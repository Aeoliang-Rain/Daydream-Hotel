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
import type { Account } from "../../../platform/sdk/src/client";
import type { RecordContext } from "../../../platform/sdk/src/records";
import type { LocationDriver, LocationRequest } from "./LocationBridge";
import { rpc } from "./connection";
import { useDialogFocusRestore } from "./dialogFocus";

function scope(mode: LocationRequest["mode"]) {
  return mode === "once"
    ? "单次定位"
    : mode === "foreground"
      ? "前台连续定位"
      : "酒店内后台连续定位";
}
const accuracy = { coarse: "粗略位置", precise: "精确位置" };
type Pending = { task: LocationRequest; finish: (yes: boolean) => void };
export function useLocationConsent(title: string) {
  const [current, show] = useState<Pending>();
  const ask = useCallback<LocationDriver["prompt"]>(
    (task, signal) =>
      new Promise((resolve, reject) => {
        let closed = false;
        const cancel = () => finish(false);
        function finish(yes: boolean) {
          if (closed) return;
          closed = true;
          signal.removeEventListener("abort", cancel);
          show(undefined);
          if (yes && !signal.aborted) resolve();
          else reject(Error("LOCATION_DECLINED"));
        }
        if (signal.aborted) {
          cancel();
          return;
        }
        signal.addEventListener("abort", cancel, { once: true });
        show({ task, finish });
      }),
    [],
  );
  const task = current?.task;
  useDialogFocusRestore(!!(current && task));
  const dialog = (
    <Dialog
      modalType="alert"
      inertTrapFocus
      open={!!(current && task)}
      onOpenChange={(_, d) => {
        if (!d.open) current?.finish(false);
      }}
    >
      <DialogSurface>
        {current && task && (
          <DialogBody>
            <DialogTitle>
              允许<bdi>「{title}」</bdi>使用{accuracy[task.precision]}？
            </DialogTitle>
            <DialogContent>
              <p>
                {scope(task.mode)} · <bdi>{task.purpose}</bdi>
              </p>
              {task.precision === "coarse" && <p>只向梦境提供大致区域，不提供精确坐标。</p>}
              {task.mode === "once" ? (
                <p>本次只提供一次位置。再次定位须另行发起。</p>
              ) : (
                <>
                  <p>
                    限这次定位会话。最快每 {task.intervalMs / 1000} 秒更新，最小移动距离{" "}
                    {task.distanceMeters} 米。可随时在酒店停止。
                  </p>
                  <p>
                    {task.mode === "background"
                      ? "切换至其他梦境后仍可更新位置。酒店页面隐藏或窗口关闭时停止。"
                      : "离开当前梦境或酒店页面隐藏时停止。"}
                  </p>
                </>
              )}
              <p>系统可能另行询问。酒店不会保存位置轨迹。</p>
            </DialogContent>
            <DialogActions>
              <Button onClick={() => current.finish(false)}>拒绝</Button>
              <Button
                appearance="primary"
                onClick={(e) => {
                  if (e.nativeEvent.isTrusted) current.finish(true);
                }}
              >
                {task.mode === "once" ? "允许这一次" : "允许本次会话"}
              </Button>
            </DialogActions>
          </DialogBody>
        )}
      </DialogSurface>
    </Dialog>
  );
  return { ask, dialog };
}
type Active = {
  key: string;
  account: Account;
  title: string;
  task: LocationRequest;
  stop: () => void;
};
let active: Active[] = [];
const listeners = new Set<() => void>();
function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}
function changed(next: Active[]) {
  active = next;
  for (const notify of listeners) notify();
}
function same(a: Account, b: Account) {
  return a.id === b.id && a.instance === b.instance && a.context === b.context;
}
export function LocationIndicators({ account }: { account: Account }) {
  const jobs = useSyncExternalStore(subscribe, () => active).filter((job) =>
    same(job.account, account),
  );
  if (!jobs.length) return null;
  return (
    <section className="deviceBar locationBar" aria-label="正在定位" aria-live="polite">
      {jobs.map(({ key, title, task, stop }) => (
        <div className="deviceTask" key={key}>
          <span>
            <strong>
              正在定位 · <bdi>{title}</bdi>
            </strong>{" "}
            · <bdi>{account.name}</bdi> · {scope(task.mode)} · {accuracy[task.precision]}
          </span>
          <Button appearance="primary" onClick={stop}>
            停止定位
          </Button>
        </div>
      ))}
    </section>
  );
}

export function locationDriver(
  context: RecordContext,
  account: Account,
  title: string,
  node: HTMLElement,
  prompt: LocationDriver["prompt"],
  live: () => boolean,
  visible: () => boolean,
  event: LocationDriver["event"],
): LocationDriver {
  return {
    device: () => {
      if (!window.isSecureContext) return undefined;
      const api = navigator.geolocation;
      if (typeof api?.watchPosition !== "function" || typeof api.clearWatch !== "function")
        return undefined;
      return api;
    },
    available: () =>
      live() &&
      node.isConnected &&
      document.visibilityState === "visible" &&
      node.ownerDocument.visibilityState === "visible",
    foreground: visible,
    release: async (locationProbe, auth) => {
      await rpc("check", { ...context, ...auth, validationOnly: true, locationProbe });
    },
    policy: async (locationProbe, signal, auth) => {
      const reply = await rpc<{ result?: Awaited<ReturnType<LocationDriver["policy"]>> }>(
        "check",
        { ...context, ...auth, validationOnly: true, locationProbe },
        signal,
      );
      if (!reply.result) return undefined;
      return { ...reply.result, automaticDevice: reply.result.automaticDevice === true };
    },
    prompt,
    event,
    indicator: (task, stop) => {
      const key = crypto.randomUUID();
      changed([...active, { key, account, title, task, stop }]);
      return () => changed(active.filter((job) => job.key !== key));
    },
  };
}
