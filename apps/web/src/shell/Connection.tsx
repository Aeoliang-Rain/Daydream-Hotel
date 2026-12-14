import {
  type DaydreamConnectionInfo,
  bridgeNeedsUpgrade,
  openBridgeConnectionSettingsAndReset,
  readBridgeConnectionInfo,
  supportsBridgeConnectionSettings,
} from "@daydream/sdk/host";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
  Button,
  toast,
} from "@daydream/ui";
import { MessageBar, MessageBarBody, Text } from "@fluentui/react-components";
import { useEffect, useState } from "react";
export function Connection({ signedIn = false }: { signedIn?: boolean }) {
  const [info, set] = useState<DaydreamConnectionInfo | null>(null);
  useEffect(() => {
    if (supportsBridgeConnectionSettings()) void readBridgeConnectionInfo().then(set);
  }, []);
  if (bridgeNeedsUpgrade())
    return (
      <MessageBar intent="error">
        <MessageBarBody>连接已锁定，请升级原生客户端。</MessageBarBody>
      </MessageBar>
    );
  if (!supportsBridgeConnectionSettings()) return null;
  const change = async () => {
    try {
      if ((await openBridgeConnectionSettingsAndReset()).updated) {
        set(await readBridgeConnectionInfo());
        toast.success("连接已更新，请重新登录");
      }
    } catch {
      toast.error("连接仍被锁定，请核对配置");
    }
  };
  const action = (
    <Button variant="outline" type="button" onClick={signedIn ? undefined : change}>
      修改服务端连接设置
    </Button>
  );
  return (
    <div className="space-y-2 py-3 text-xs">
      <Text block>{info ? `${info.origin} · ${info.headerName}` : "请在客户端配置连接"}</Text>
      {signedIn ? (
        <AlertDialog>
          <AlertDialogTrigger asChild>{action}</AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>更改连接并退出当前账户？</AlertDialogTitle>
              <AlertDialogDescription>
                确认更改后需要重新登录，本地调试包将移除。
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>取消</AlertDialogCancel>
              <AlertDialogAction onClick={change}>继续设置</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ) : (
        action
      )}
    </div>
  );
}
