import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
} from "@fluentui/react-components";
import { useCallback, useEffect, useRef, useState } from "react";
import type { Access } from "./ServiceBridge";
import { useDialogFocusRestore } from "./dialogFocus";

function serviceLabel(name: string) {
  if (name === "records.request") return "访问记录或文件";
  if (name === "members.pick") return "打开旅者选择窗口";
  if (name.startsWith("members.")) return "查询梦境成员";
  if (name === "net.request") return "向网络服务发送请求";
  if (name === "net.status") return "查询网络服务";
  if (name.startsWith("notifications.")) return "使用通知";
  if (name.startsWith("secure.")) return "使用加密通信";
  if (name.startsWith("location.")) return "使用定位";
  if (name.startsWith("clipboard.")) return "访问剪贴板";
  if (name.startsWith("dream.")) return "联系另一个梦境";
  return "读取当前性能额度";
}

export function useModuleApproval(title: string) {
  const [value, show] = useState<Access>();
  const pending = useRef<((ok: boolean) => void) | undefined>(undefined);
  const finish = useCallback((ok: boolean) => {
    const resolve = pending.current;
    pending.current = undefined;
    show(undefined);
    resolve?.(ok);
  }, []);
  const cancel = useCallback(() => finish(false), [finish]);
  const ask = useCallback((access: Access) => {
    if (pending.current) return Promise.resolve(false);
    return new Promise<boolean>((resolve) => {
      pending.current = resolve;
      show(access);
    });
  }, []);
  useEffect(() => {
    const hide = () => {
      if (document.hidden) cancel();
    };
    window.addEventListener("pagehide", cancel);
    document.addEventListener("visibilitychange", hide);
    return () => {
      window.removeEventListener("pagehide", cancel);
      document.removeEventListener("visibilitychange", hide);
      cancel();
    };
  }, [cancel]);
  useDialogFocusRestore(!!value);
  const dialog = (
    <Dialog
      modalType="alert"
      inertTrapFocus
      open={!!value}
      onOpenChange={(_, d) => {
        if (!d.open) cancel();
      }}
    >
      <DialogSurface>
        {value && (
          <DialogBody>
            <DialogTitle>{serviceLabel(value.declaration.operation)}</DialogTitle>
            <DialogContent>
              <p>
                「{title}」的本机模块 <bdi>{value.module}</bdi> 请求执行一次操作。
              </p>
              <p>造梦者说明</p>
              <blockquote>
                <bdi>{value.declaration.purpose}</bdi>
              </blockquote>
              {value.declaration.scope && (
                <p>
                  范围　<bdi>{value.declaration.scope}</bdi>
                </p>
              )}
              <p>结果将交给这个模块处理。设备授权及隐私确认仍需分别完成。</p>
              <details>
                <summary>核对请求来源</summary>
                <p>界面　{value.declaration.source}</p>
                <p>动作　{value.declaration.action}</p>
                <p>操作　{value.declaration.operation}</p>
                <p>
                  模块摘要　<code style={{ overflowWrap: "anywhere" }}>{value.digest}</code>
                </p>
              </details>
            </DialogContent>
            <DialogActions>
              <Button onClick={cancel}>拒绝</Button>
              <Button appearance="primary" onClick={(e) => finish(e.nativeEvent.isTrusted)}>
                仅允许这一次
              </Button>
            </DialogActions>
          </DialogBody>
        )}
      </DialogSurface>
    </Dialog>
  );
  return { ask, cancel, dialog };
}
