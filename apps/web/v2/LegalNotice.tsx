import { Button, Checkbox, Textarea } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";

import { summaryOf } from "./legal/statement";

type Notice = { app: string; version: string; text: string; digest: string; summary: string[] };

export async function prepareNotice(app: string, version: string, text: string): Promise<Notice> {
  const base = { app, version, text, digest: "", summary: [] };
  const summary = summaryOf(text);
  if (!summary.length) return base;
  try {
    const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return {
      ...base,
      digest: Array.from(new Uint8Array(bytes), (x) => x.toString(16).padStart(2, "0")).join(""),
      summary,
    };
  } catch {
    return base;
  }
}

export function acknowledged({ app, version, digest }: Notice, raw: string | null) {
  if (!raw || !digest) return false;
  try {
    const value = JSON.parse(raw);
    return (
      value.app === app &&
      value.version === version &&
      value.status === "acknowledged" &&
      value.digest === digest &&
      Number.isSafeInteger(value.at) &&
      value.at > 0 &&
      value.at <= Date.now() &&
      Object.keys(value).length === 5
    );
  } catch {
    return false;
  }
}

export function snapshot(text: string, filename: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}

// Android WebView may omit the asynchronous Clipboard API entirely.
// A denied write must remain denied. Use the selection fallback only if absent.
export async function copyText(text: string, event: { readonly isTrusted: boolean }) {
  if (!event.isTrusted) throw Error("USER_ACTION_REQUIRED");
  if (typeof navigator.clipboard?.writeText === "function") {
    await navigator.clipboard.writeText(text);
    return;
  }
  const focused = document.activeElement;
  const selection = document.getSelection();
  const ranges = Array.from({ length: selection?.rangeCount ?? 0 }, (_, i) =>
    selection?.getRangeAt(i).cloneRange(),
  );
  const field = document.createElement("textarea");
  field.value = text;
  field.readOnly = true;
  field.tabIndex = -1;
  field.rows = 1;
  field.cols = 1;
  document.body.append(field);
  try {
    field.focus({ preventScroll: true });
    field.select();
    if (!document.execCommand("copy")) throw Error("COPY_UNAVAILABLE");
  } finally {
    field.remove();
    if (focused instanceof HTMLElement) focused.focus({ preventScroll: true });
    selection?.removeAllRanges();
    for (const range of ranges) if (range) selection?.addRange(range);
  }
}

export function ManualCopy({ text }: { text: string }) {
  const field = useRef<HTMLTextAreaElement>(null);
  return (
    <div className="stack">
      <p aria-live="polite">系统未允许应用直接复制。选中全文后，请长按选中的文字并选择「复制」。</p>
      <Textarea aria-label="可手动复制的全文" readOnly rows={4} value={text} ref={field} />
      <Button
        onClick={() => {
          field.current?.focus();
          field.current?.select();
        }}
      >
        选择全文
      </Button>
    </div>
  );
}

const greetings: Record<string, string> = {
  traveler: "初次见面，旅者",
  studio: "初次见面，造梦者",
  admin: "初次见面，管理员",
};

export function LegalNotice({
  notice,
  web,
  android,
  continueToApp,
}: {
  notice: Notice;
  web: boolean;
  android: boolean;
  continueToApp: (record?: string) => void;
}) {
  const [view, show] = useState<"summary" | "full" | "exit">("summary");
  const [once, temporary] = useState(false);
  const [saved, message] = useState<boolean>();
  const title = useRef<HTMLHeadingElement>(null);
  const { text, summary, digest, version, app } = notice;
  useEffect(() => {
    const leave = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !event.isComposing) show(view === "full" ? "summary" : "exit");
    };
    title.current?.focus();
    const panel = document.querySelector(".entry");
    if (panel) panel.scrollTop = 0;
    window.addEventListener("keydown", leave);
    return () => window.removeEventListener("keydown", leave);
  }, [view]);
  if (view === "exit")
    return (
      <>
        <h1 ref={title} tabIndex={-1}>
          已退出
        </h1>
        <p>{web ? "已停止连接流程，请关闭此标签页。" : "尚未连接酒店，可以关闭此窗口。"}</p>
        <Button onClick={() => show("summary")}>重新打开</Button>
      </>
    );
  if (!digest)
    return (
      <>
        <h1 ref={title} tabIndex={-1}>
          暂时无法核对声明
        </h1>
        <p role="alert">尚未连接酒店。请确认使用安全页面和完整的软件包。</p>
        <div className="row">
          <Button onClick={() => show("exit")}>退出</Button>
          <Button onClick={() => location.reload()}>重新加载</Button>
        </div>
      </>
    );
  return (
    <>
      <h1 ref={title} tabIndex={-1}>
        {view === "full" ? "首次使用声明与客户端隐私说明" : (greetings[app] ?? "初次见面，旅者")}
      </h1>
      <small className="noticeHint">向下阅读，末尾可选择继续或退出。</small>
      {web && (
        <p>
          <strong>网页访问</strong>　为交付此页，{location.host}{" "}
          会收到网络地址、请求时间和浏览器发送的必要访问信息。
        </p>
      )}
      {view === "full" ? (
        // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable text must support keyboard paging
        <article className="legal" aria-label="声明全文" tabIndex={0}>
          {text}
        </article>
      ) : (
        <div>
          {summary.map((s, i) => (
            <p key={`${i}-${s}`}>{i === 1 ? <strong>{s}</strong> : s}</p>
          ))}
        </div>
      )}
      <div className="row">
        <Button appearance="outline" onClick={() => show(view === "full" ? "summary" : "full")}>
          {view === "full" ? "返回摘要" : "阅读完整声明及隐私说明"}
        </Button>
        {android ? (
          <Button
            appearance="outline"
            onClick={async (event) => {
              try {
                await copyText(text, event);
                message(true);
              } catch {
                message(false);
              }
            }}
          >
            复制全文
          </Button>
        ) : (
          <Button
            appearance="outline"
            onClick={() => snapshot(text, `首次使用声明-${version}.txt`)}
          >
            保存全文
          </Button>
        )}
      </div>
      {saved && <output>已复制全文，可粘贴到本机文档保存。</output>}
      {saved === false && <ManualCopy text={text} />}
      <p>继续仅表示知悉，酒店和梦境的协议及授权另行选择。</p>
      <Checkbox
        label="仅本次知悉，不保存记录"
        checked={once}
        onChange={(_, data) => temporary(data.checked === true)}
      />
      <div className="row right">
        <Button onClick={() => show("exit")}>退出</Button>
        <Button
          appearance="primary"
          onClick={() =>
            continueToApp(
              once
                ? undefined
                : JSON.stringify({ app, at: Date.now(), digest, status: "acknowledged", version }),
            )
          }
        >
          我已知悉，继续
        </Button>
      </div>
    </>
  );
}
