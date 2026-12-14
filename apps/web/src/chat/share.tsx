import type { ShareCardRpcInput, ShareCardRpcResult } from "@daydream/contracts";
import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  FluentProvider,
  webDarkTheme,
  webLightTheme,
} from "@fluentui/react-components";
import { createRoot } from "react-dom/client";
import { Markdown } from "./Markdown";
import { ChatClient } from "./client";

export function confirmShare(
  localAppUuid: string,
  args: ShareCardRpcInput,
  signal: AbortSignal,
): Promise<ShareCardRpcResult> {
  return new Promise((resolve) => {
    if (window.top !== window || signal.aborted)
      return resolve({ ok: false, code: "CONNECTION_CHANGED" });
    const mount = document.createElement("div");
    document.body.append(mount);
    const root = createRoot(mount);
    let busy = false;
    let closed = false;
    const client = new ChatClient(
      () => {},
      () => {},
    );
    const cancel = () => finish({ ok: false, code: "CONNECTION_CHANGED" });
    function finish(result: ShareCardRpcResult) {
      if (closed) return;
      closed = true;
      signal.removeEventListener("abort", cancel);
      client.close();
      root.unmount();
      mount.remove();
      resolve(result);
    }
    signal.addEventListener("abort", cancel, { once: true });
    async function send() {
      if (busy || closed) return;
      busy = true;
      try {
        await client.start();
        const { messageId, eventSeq } = await client.send({
          kind: "share_card",
          localAppUuid,
          ...args,
        });
        finish({ ok: true, messageId, eventSeq });
      } catch (e) {
        finish({
          ok: false,
          code:
            (e as { status: number }).status === 429 ? "SHARE_RATE_LIMITED" : "CHAT_UNAVAILABLE",
        });
      }
    }
    const decline = () => {
      if (!busy) finish({ ok: false, code: "SHARE_CANCELLED" });
    };
    root.render(
      <FluentProvider
        theme={document.documentElement.classList.contains("dark") ? webDarkTheme : webLightTheme}
      >
        <Dialog
          open
          onOpenChange={(_: unknown, d: { open: boolean }) => {
            if (!d.open) decline();
          }}
        >
          <DialogSurface>
            <DialogBody>
              <DialogTitle>分享到加密公屏</DialogTitle>
              <DialogContent>
                <p>当前实例 · {location.host}</p>
                <Markdown value={args.title} />
                <Markdown value={args.summary} />
                {args.deepLinkState && (
                  <pre className="whitespace-pre-wrap break-all">
                    {JSON.stringify(args.deepLinkState, null, 2)}
                  </pre>
                )}
              </DialogContent>
              <DialogActions>
                <Button onClick={decline}>取消</Button>
                <Button appearance="primary" onClick={send}>
                  确认分享
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      </FluentProvider>,
    );
  });
}
