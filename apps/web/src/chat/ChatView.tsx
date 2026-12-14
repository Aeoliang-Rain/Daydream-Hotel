import type { EncryptedMediaCleartextDescriptor as Attachment } from "@daydream/contracts";
import { clearChatMedia } from "@daydream/sdk/host";
import {
  Button,
  Card,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  FluentProvider,
  Input,
  Select,
  Textarea,
  webDarkTheme,
  webLightTheme,
} from "@fluentui/react-components";
import {
  Attach24Regular,
  LockClosed20Regular,
  Send20Regular,
  ShieldCheckmark20Regular,
  Star20Filled,
  Star20Regular,
  ThumbLike20Regular,
} from "@fluentui/react-icons";
import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { useShellStore } from "../shell/store";
import { Markdown } from "./Markdown";
import { ChatClient, type View } from "./client";
import { safetyBinding } from "./crypto";
import { placeholder } from "./history";
import { openMedia, preflight } from "./media";

function Media({ id, item, evicted }: { id: string; item: Attachment; evicted: boolean }) {
  const [url, setUrl] = useState("");
  const [error, setError] = useState(false);
  const abort = useRef(new AbortController());
  useEffect(() => {
    const controller = new AbortController();
    abort.current = controller;
    if (item.mediaKind === "image")
      void openMedia(id, item, true, controller.signal)
        .then(setUrl)
        .catch(() => setError(true));
    return () => {
      controller.abort();
      clearChatMedia(id);
    };
  }, [id, item]);
  const download = async () => {
    try {
      const link = document.createElement("a");
      link.href = await openMedia(id, item, false, abort.current.signal);
      link.download =
        item.mediaKind === "image" ? `${item.originalFileName}.webp` : item.originalFileName;
      link.click();
    } catch {
      setError(true);
    }
  };
  return (
    <div className="grid justify-items-start gap-2">
      {url && <img src={url} alt="加密图片缩略图" className="max-h-40 rounded-lg" />}
      <Button disabled={evicted} onClick={download}>
        {evicted ? "原图已按存储配额策略清理" : item.originalFileName}
      </Button>
      {error && <span>附件不可用</span>}
    </div>
  );
}
export default function ChatView() {
  const [client, setClient] = useState<ChatClient>();
  const [, update] = useState(0);
  const [error, setErrorMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [text, setText] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [pass, setPass] = useState("");
  const [settings, setSettings] = useState(false);
  const [shown, setShown] = useState<Awaited<ReturnType<ChatClient["showSafety"]>>>();
  const [backups, setBackups] = useState<{ archiveId: string; createdAt: string }[]>([]);
  const [archiveId, setArchiveId] = useState("");
  const [recovery, setRecovery] = useState<Awaited<ReturnType<ChatClient["unlock"]>>>();
  const [replyId, setReply] = useState<string>();
  const reply = client?.views.find(
    (v) => v.message.messageId === replyId && v.message.lifecycleState === "active",
  );
  const input = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  const theme = useShellStore((s) => s.theme);
  useEffect(() => {
    let live = true;
    const c = new ChatClient(
      () => {
        if (live) update((n) => n + 1);
      },
      (e) => {
        if (live) setErrorMessage(e);
      },
    );
    void c
      .start()
      .then(() => {
        if (live) setClient(c);
      })
      .catch((e) => {
        if (live) setErrorMessage(e.message);
      });
    return () => {
      live = false;
      c.close();
    };
  }, []);
  const run = async (fn: () => Promise<unknown>) => {
    if (busy) return;
    setBusy(true);
    setErrorMessage("");
    try {
      await fn();
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : "操作失败");
    } finally {
      setBusy(false);
    }
  };
  const select = (list: FileList) => {
    try {
      const next = [...files, ...list];
      preflight(next);
      setFiles(next);
      setErrorMessage("");
    } catch (e) {
      setErrorMessage((e as Error).message);
    }
  };
  const send = () =>
    run(async () => {
      if (!client || (!text.trim() && !files.length)) return;
      await client.send(
        {
          kind: "text",
          markdown: text,
          ...(reply && reply.clear?.kind === "text"
            ? {
                replyTo: {
                  messageId: reply.message.messageId,
                  senderUserId: reply.message.senderUserId,
                  previewSnippet: reply.clear.markdown.slice(0, 100),
                },
              }
            : {}),
        },
        files,
      );
      setText("");
      setFiles([]);
      setReply(undefined);
    });
  const action = (v: View, op: string, active?: boolean) =>
    run(async () => client?.action(v.message.messageId, op, active));
  const me = client?.session.userId;
  const earlier = client?.earlier;
  const views = earlier?.views ?? client?.views ?? [];
  const version = client?.cacheVersion;
  useEffect(() => {
    if (version) {
      setReply(undefined);
      setText("");
      setPass("");
      setFiles([]);
      setSettings(false);
    }
  }, [version]);
  const checks = client?.history.anchor.safety;
  const changed = Object.values(checks ?? {}).some((entry) => entry.changed);
  const code =
    client &&
    shown &&
    shown.binding ===
      safetyBinding(client.session.instanceId, client.session.userId, shown.peer, client.devices)
      ? shown
      : undefined;
  const notice = changed && <p role="alert">设备列表已变更，请重新核对 60 位安全码</p>;
  useEffect(() => {
    if (shown && !code) setShown(undefined);
  }, [shown, code]);
  useEffect(() => {
    if (!settings || !client) return;
    let live = true;
    void client.listBackups().then(
      (list) => {
        if (live) setBackups(list);
      },
      () => {
        if (live) setErrorMessage("读取备份列表失败");
      },
    );
    return () => {
      live = false;
    };
  }, [settings, client]);
  return (
    <FluentProvider theme={theme === "dark" ? webDarkTheme : webLightTheme}>
      <section
        className="mx-auto flex min-h-[70dvh] max-w-3xl flex-col gap-4 p-4 sm:p-6"
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          select(e.dataTransfer.files);
        }}
        onPaste={(e) => {
          if (e.clipboardData.files.length) {
            e.preventDefault();
            select(e.clipboardData.files);
          }
        }}
      >
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-4">
          <div>
            <h1 className="text-xl font-semibold">加密公屏</h1>
            <div className="mt-1 flex items-center gap-1 text-xs text-muted-foreground">
              <LockClosed20Regular />
              端到端加密 · {client ? `纪元 ${client.history.state.epoch}` : "正在连接"}
            </div>
          </div>
          <Button
            disabled={!client}
            icon={<ShieldCheckmark20Regular />}
            onClick={() => {
              setArchiveId("");
              setRecovery(undefined);
              setSettings(true);
            }}
          >
            安全与设备
          </Button>
        </header>
        {!settings && notice}
        {error && (
          <p role="alert" className="break-all">
            {error}
          </p>
        )}
        {(views.length === 100 || earlier) && (
          <div className="flex flex-wrap items-center gap-2">
            {views.length === 100 ? (
              <Button disabled={busy} onClick={() => run(async () => client?.loadEarlier())}>
                加载更早消息
              </Button>
            ) : (
              <span>已到最早的消息</span>
            )}
            {earlier && (
              <Button disabled={busy} onClick={() => run(async () => client?.showLatest())}>
                返回最新消息
              </Button>
            )}
          </div>
        )}
        <div role="log" className="flex flex-1 flex-col gap-3">
          {!views.length && client && !earlier && (
            <div className="my-auto py-10 text-center text-sm text-muted-foreground">
              还没有消息，发送第一条加密消息吧。
            </div>
          )}
          {views.map((v) => {
            const { message: m, clear: c } = v;
            const own = m.senderUserId === me;
            const active = m.lifecycleState === "active";
            return (
              <article
                key={m.messageId}
                className={`w-fit min-w-0 max-w-[94%] ${own ? "self-end" : "self-start"}`}
              >
                <Card className="min-w-0">
                  <header className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                    <strong>{own ? "我" : m.senderUserId.slice(0, 8)}</strong>
                    <time dateTime={m.createdAt}>{new Date(m.createdAt).toLocaleString()}</time>
                    {m.pinned && "置顶"}
                  </header>
                  {!active ? (
                    <span>{m.lifecycleState === "recalled" ? "消息已撤回" : "管理员已删除"}</span>
                  ) : !c ? (
                    <p className="text-sm text-muted-foreground">{placeholder}</p>
                  ) : c.kind === "text" ? (
                    <>
                      {c.replyTo && (
                        <blockquote>
                          {views.some(
                            (x) =>
                              x.message.messageId === c.replyTo?.messageId &&
                              x.message.lifecycleState === "active",
                          ) ? (
                            <Markdown value={c.replyTo.previewSnippet} />
                          ) : (
                            "引用不可用"
                          )}
                        </blockquote>
                      )}
                      <Markdown value={c.markdown} />
                      {c.mentions?.map((name) => (
                        <Markdown key={name} value={name} />
                      ))}
                      {c.attachments?.map((item, n) => (
                        <Media
                          key={item.mediaId}
                          id={m.messageId}
                          item={item}
                          evicted={m.mediaItems[n]?.originalStatus !== "available"}
                        />
                      ))}
                    </>
                  ) : c.kind === "share_card" ? (
                    <>
                      <Markdown value={c.title} />
                      <Markdown value={c.summary} />
                      <Button
                        onClick={() =>
                          run(async () => {
                            if (client)
                              navigate(`/app/${await client.launch(v)}`, {
                                state: c.deepLinkState,
                              });
                          })
                        }
                      >
                        打开应用
                      </Button>
                    </>
                  ) : (
                    <span>
                      {c.active ? "已回应" : "已取消回应"} · {c.targetMessageId.slice(0, 8)}
                    </span>
                  )}
                  {active && !earlier && (
                    <div className="flex flex-wrap items-center gap-1">
                      <Button
                        size="small"
                        appearance="subtle"
                        aria-label="标星"
                        icon={m.starredByMe ? <Star20Filled /> : <Star20Regular />}
                        onClick={() => action(v, "star", !m.starredByMe)}
                      />
                      {c?.kind === "text" && (
                        <Button
                          size="small"
                          appearance="subtle"
                          onClick={() => setReply(v.message.messageId)}
                        >
                          引用
                        </Button>
                      )}
                      <Button
                        size="small"
                        appearance="subtle"
                        aria-label="赞"
                        icon={<ThumbLike20Regular />}
                        onClick={() =>
                          run(async () =>
                            client?.send({
                              kind: "reaction",
                              targetMessageId: m.messageId,
                              reactionKey: "thumbs_up",
                              active: true,
                            }),
                          )
                        }
                      />
                      {own && Date.now() - Date.parse(m.createdAt) <= 120000 && (
                        <Button
                          size="small"
                          appearance="subtle"
                          onClick={() => action(v, "recall")}
                        >
                          撤回
                        </Button>
                      )}
                      {client?.session.admin && (
                        <>
                          <Button
                            size="small"
                            appearance="subtle"
                            onClick={() => action(v, "pin", !m.pinned)}
                          >
                            {m.pinned ? "取消置顶" : "置顶"}
                          </Button>
                          <Button
                            size="small"
                            appearance="subtle"
                            onClick={() => action(v, "delete")}
                          >
                            删除
                          </Button>
                        </>
                      )}
                    </div>
                  )}
                </Card>
              </article>
            );
          })}
        </div>
        {!earlier && (
          <Card>
            {reply && <Button onClick={() => setReply(undefined)}>取消引用</Button>}
            {text && (
              <details>
                <summary>预览</summary>
                <Markdown value={text} />
              </details>
            )}
            <Textarea
              aria-label="加密消息"
              resize="vertical"
              placeholder="输入消息，或粘贴、拖入文件"
              value={text}
              onChange={(_, d) => setText(d.value)}
            />
            {files.length > 0 && (
              <div className="break-all text-xs">
                {files.map((f) => f.name).join(" · ")}{" "}
                <Button size="small" onClick={() => setFiles([])}>
                  清空附件
                </Button>
              </div>
            )}
            <div className="flex flex-wrap justify-between gap-2">
              <input
                ref={input}
                type="file"
                multiple
                hidden
                onChange={(e) => {
                  if (e.target.files) select(e.target.files);
                  e.target.value = "";
                }}
              />
              <Button icon={<Attach24Regular />} onClick={() => input.current?.click()}>
                选择附件
              </Button>
              <Button
                appearance="primary"
                icon={<Send20Regular />}
                disabled={!client || busy || (!text.trim() && !files.length)}
                onClick={send}
              >
                {busy ? "处理中" : files.length ? "确认加密并发送" : "发送"}
              </Button>
            </div>
          </Card>
        )}
        <Dialog
          open={settings}
          onOpenChange={(_: unknown, d: { open: boolean }) => {
            setSettings(d.open);
            setPass("");
          }}
        >
          <DialogSurface>
            <DialogBody>
              <DialogTitle>安全与设备</DialogTitle>
              <DialogContent>
                <p className="mb-2 text-sm">与对方当面核对 60 位安全码。</p>
                {notice}
                {error && <p role="alert">{error}</p>}
                {client?.devices.map((d) => (
                  <div
                    key={d.deviceId}
                    className="mb-2 flex flex-wrap items-center justify-between gap-2"
                  >
                    <span>
                      {d.userId.slice(0, 8)} · {d.deviceId.slice(0, 8)}
                    </span>
                    {d.userId === me ? (
                      <Button
                        disabled={client.device.deviceId === d.deviceId}
                        onClick={() => run(() => client.revoke(d.deviceId))}
                      >
                        {d.deviceId === client.device.deviceId ? "本机" : "吊销"}
                      </Button>
                    ) : (
                      <Button
                        disabled={busy}
                        onClick={() => run(async () => setShown(await client.showSafety(d.userId)))}
                      >
                        显示安全码
                      </Button>
                    )}
                  </div>
                ))}
                {code && (
                  <>
                    <output className="font-mono break-all">
                      {code.code.match(/.{5}/g)?.join(" ")}
                    </output>
                    {checks?.[code.peer]?.verified ? (
                      <p>已核验</p>
                    ) : (
                      <Button
                        disabled={busy}
                        onClick={() =>
                          run(async () => client?.confirmSafety(code.peer, code.binding))
                        }
                      >
                        确认已核对
                      </Button>
                    )}
                  </>
                )}
                <p className="my-3">只读历史备份 · 仅备份本页可读消息和附件密钥。请保管好口令。</p>
                <Select
                  aria-label="选择备份批次"
                  disabled={busy}
                  value={archiveId}
                  onChange={(_, data) => {
                    setArchiveId(data.value);
                    setRecovery(undefined);
                    setErrorMessage("");
                  }}
                >
                  <option value="">最新备份（验证失败时停止）</option>
                  {backups.map((b) => (
                    <option key={b.archiveId} value={b.archiveId}>
                      {new Date(b.createdAt).toLocaleString()} · {b.archiveId.slice(0, 8)}
                    </option>
                  ))}
                </Select>
                <Input
                  type="password"
                  autoComplete="new-password"
                  aria-label="恢复口令"
                  disabled={busy}
                  placeholder="至少 12 位"
                  value={pass}
                  onChange={(_, d) => {
                    setRecovery(undefined);
                    setPass(d.value);
                  }}
                />
                <div className="mt-2 flex flex-wrap gap-2">
                  <Button
                    disabled={busy}
                    onClick={() =>
                      run(async () => {
                        if (!client) return;
                        setRecovery(undefined);
                        await client.backup(pass);
                        setBackups(await client.listBackups());
                        setArchiveId("");
                        setPass("");
                      })
                    }
                  >
                    加密备份
                  </Button>
                  <Button
                    disabled={busy}
                    onClick={() =>
                      run(async () => {
                        if (!client) return;
                        setRecovery(undefined);
                        const result = await client.unlock(pass, archiveId);
                        setRecovery(result);
                        setPass("");
                      })
                    }
                  >
                    解锁历史
                  </Button>
                </div>
                {recovery && (
                  <p
                    role={recovery.restored === recovery.total ? "status" : "alert"}
                    className="mt-2 text-sm"
                  >
                    批次 {recovery.archiveId?.slice(0, 8)} · 已恢复 {recovery.restored}/
                    {recovery.total} 条只读消息。
                    {recovery.restored !== recovery.total &&
                      `已撤回 ${recovery.recalled} 条，管理员删除 ${recovery.admin_deleted} 条，服务端未保留 ${recovery.not_retained} 条。`}
                    {recovery.restored > 0 && "可在公屏中加载更早消息查看。"}
                  </p>
                )}
              </DialogContent>
              <DialogActions>
                <Button
                  appearance="primary"
                  onClick={() => {
                    setSettings(false);
                    setPass("");
                  }}
                >
                  完成
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      </section>
    </FluentProvider>
  );
}
