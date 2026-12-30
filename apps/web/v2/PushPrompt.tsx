import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
} from "@fluentui/react-components";
import { useCallback, useRef, useState } from "react";
import type { ApprovalRequest, AskNotice, NoticeDecision } from "./PushBridge";
import { useDialogFocusRestore } from "./dialogFocus";

const labels = { instant: "即时通知", scheduled: "系统定时提醒", remote: "远程推送" };
type Pending = ApprovalRequest & { finish: (choice?: NoticeDecision) => void };

export function useNotificationConsent(title: string) {
  const ref = useRef<Pending | undefined>(undefined);
  const [pending, set] = useState<Pending>();
  const cancel = useCallback(() => ref.current?.finish(), []);
  const ask = useCallback<AskNotice>(
    (request) =>
      new Promise((resolve, reject) => {
        if (ref.current || document.visibilityState !== "visible") {
          reject(Error("FOREGROUND_REQUIRED"));
          return;
        }
        const item: Pending = {
          ...request,
          finish: (choice) => {
            if (ref.current !== item) return;
            ref.current = undefined;
            set(undefined);
            clearTimeout(timer);
            document.removeEventListener("visibilitychange", cancel);
            if (!choice || document.visibilityState !== "visible")
              reject(Error("NOTIFICATION_DECLINED"));
            else if (item.requestSystem && choice !== "deny") {
              void item.requestSystem().then(() => resolve(choice), reject);
            } else resolve(choice);
          },
        };
        const timer = setTimeout(cancel, 90000);
        document.addEventListener("visibilitychange", cancel);
        ref.current = item;
        set(item);
      }),
    [cancel],
  );
  useDialogFocusRestore(!!pending);
  const dialog = (
    <Dialog
      modalType="alert"
      inertTrapFocus
      open={!!pending}
      onOpenChange={(_, d) => {
        if (!d.open) cancel();
      }}
    >
      <DialogSurface>
        {pending && (
          <DialogBody>
            <DialogTitle>
              允许<bdi>「{title}」</bdi>发送{labels[pending.kind]}？
            </DialogTitle>
            <DialogContent>
              <p>
                通知类别 · <bdi>{pending.label}</bdi>
              </p>
              {pending.kind === "scheduled" && typeof pending.at === "number" && (
                <p>
                  计划时间 · {new Date(pending.at * 1000).toLocaleString()}。关掉梦境后仍可提醒。
                </p>
              )}
              {pending.requestSystem && <p>需要系统通知权限。继续后请在系统提示中确认。</p>}
              {!pending.systemOnly && (
                <p>长期选择只对当前账号、此梦境的这个类别及方式生效。可在通知偏好中更改。</p>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={cancel}>取消</Button>
              {pending.systemOnly ? (
                <Button
                  appearance="primary"
                  onClick={(e) => {
                    if (e.nativeEvent.isTrusted) pending.finish("system");
                  }}
                >
                  继续申请系统权限
                </Button>
              ) : (
                <>
                  <Button
                    onClick={(e) => {
                      if (e.nativeEvent.isTrusted) pending.finish("deny");
                    }}
                  >
                    拒绝此类
                  </Button>
                  <Button
                    onClick={(e) => {
                      if (e.nativeEvent.isTrusted) pending.finish("always");
                    }}
                  >
                    长期允许此类
                  </Button>
                  {pending.kind !== "remote" && (
                    <Button
                      appearance="primary"
                      onClick={(e) => {
                        if (e.nativeEvent.isTrusted) pending.finish("once");
                      }}
                    >
                      只允许这条
                    </Button>
                  )}
                </>
              )}
            </DialogActions>
          </DialogBody>
        )}
      </DialogSurface>
    </Dialog>
  );
  return { ask, cancel, dialog };
}
