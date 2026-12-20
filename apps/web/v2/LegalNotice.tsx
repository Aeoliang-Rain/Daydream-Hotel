import { Button, Checkbox } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";

type Notice = { app: string; version: string; text: string; digest: string; summary: string[] };

export async function prepareNotice(app: string, version: string, text: string): Promise<Notice> {
  const base = { app, version, text, digest: "", summary: [] };
  const summary = text
    .split("连接酒店前，请了解内容由谁提供")[1]
    ?.split("完整声明")[0]
    ?.trim()
    .split(/\n\s*\n/);
  if (
    !summary ||
    summary.length < 3 ||
    text.includes("{{") ||
    text.includes("}}") ||
    !text.includes("完整声明")
  )
    return base;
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
  const [saved, message] = useState("");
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
        {view === "full" ? "首次使用声明与客户端隐私说明" : "初次见面，旅者"}
      </h1>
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
            <p key={s}>{i === 1 ? <strong>{s}</strong> : s}</p>
          ))}
        </div>
      )}
      <div className="row">
        <Button appearance="transparent" onClick={() => show(view === "full" ? "summary" : "full")}>
          {view === "full" ? "返回摘要" : "阅读完整声明及隐私说明"}
        </Button>
        {android ? (
          <Button
            appearance="transparent"
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(text);
                message("已复制全文，可粘贴到本机文档保存。");
              } catch {
                message("未能复制，请打开全文，长按选择后保存。");
              }
            }}
          >
            复制全文
          </Button>
        ) : (
          <Button
            appearance="transparent"
            onClick={() => snapshot(text, `首次使用声明-${version}.txt`)}
          >
            保存全文
          </Button>
        )}
      </div>
      {saved && <output>{saved}</output>}
      <p>继续仅表示知悉，酒店和梦境的协议及授权另行选择。</p>
      <Checkbox
        label="仅本次知悉，不保存记录"
        checked={once}
        onChange={(_, data) => temporary(data.checked === true)}
      />
      <div className="row right">
        <Button onClick={() => show("exit")}>退出</Button>
        <Button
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
