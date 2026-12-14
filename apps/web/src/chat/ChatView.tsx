import type { EncryptedMediaCleartextDescriptor as Attachment } from "@daydream/contracts";
import { clearChatMedia, resolveApiUrl, useMembers } from "@daydream/sdk/host";
import {
  Button,
  Card,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Divider,
  DrawerBody,
  DrawerHeader,
  DrawerHeaderTitle,
  Badge as FluentBadge,
  Input,
  MessageBar,
  MessageBarBody,
  OverlayDrawer,
  Select,
  Spinner,
  Textarea,
} from "@fluentui/react-components";
import {
  ArrowClockwise20Regular,
  ArrowDown20Regular,
  ArrowReply20Regular,
  ArrowUndo20Regular,
  ArrowUp20Regular,
  Attach24Regular,
  Checkmark20Regular,
  CheckmarkCircle20Regular,
  Delete20Regular,
  Dismiss20Regular,
  Document20Regular,
  ErrorCircle20Regular,
  Eye20Regular,
  LockClosed20Regular,
  Open20Regular,
  Pin20Regular,
  Send20Regular,
  ShieldCheckmark20Regular,
  Star20Filled,
  Star20Regular,
  ThumbLike20Regular,
} from "@fluentui/react-icons";
import { Fragment, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { MemberAvatar } from "../shell/MemberAvatar.js";
import { Markdown } from "./Markdown";
import { ChatClient, type View } from "./client";
import { type Device, safetyBinding } from "./crypto";
import { placeholder } from "./history";
import { openMedia, preflight } from "./media";

type ConnectionInfo = {
  label: string;
  spinning: boolean;
  error: boolean;
};

function connectionInfo(client?: ChatClient): ConnectionInfo {
  if (!client || client.status === "connecting") {
    return { label: "正在连接…", spinning: true, error: false };
  }
  if (client.status === "registering_device") {
    return { label: "正在注册设备…", spinning: true, error: false };
  }
  if (client.status === "syncing") {
    return { label: "正在同步消息…", spinning: true, error: false };
  }
  if (client.status === "online") {
    return { label: "已加密连接", spinning: false, error: false };
  }
  if (client.status === "reconnecting") {
    return { label: "网络重连中…", spinning: true, error: false };
  }
  return {
    label: client.statusError || (client.status === "offline" ? "连接已断开" : "连接失败"),
    spinning: false,
    error: true,
  };
}

function resolveMemberAvatar(url: string | null | undefined) {
  if (!url) return null;
  return url.startsWith("/api/") ? resolveApiUrl(url) : url;
}

function startOfDayKey(date: Date) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function formatDateLabel(date: Date, now = new Date()) {
  const key = startOfDayKey(date);
  if (key === startOfDayKey(now)) return "今天";
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (key === startOfDayKey(yesterday)) return "昨天";
  return key;
}

function formatTime(value: string) {
  return new Date(value).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" });
}

function formatBytes(size: number) {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

function Media({ id, item, evicted }: { id: string; item: Attachment; evicted: boolean }) {
  const [url, setUrl] = useState("");
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewUrl, setPreviewUrl] = useState("");
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState(false);
  const [error, setError] = useState(false);
  const abort = useRef(new AbortController());
  useEffect(() => {
    const controller = new AbortController();
    abort.current = controller;
    if (item.mediaKind === "image")
      void openMedia(id, item, true, controller.signal)
        .then(setUrl)
        .catch(() => {
          if (!controller.signal.aborted) setError(true);
        });
    return () => {
      controller.abort();
      clearChatMedia(id);
    };
  }, [id, item]);
  useEffect(() => {
    if (!previewOpen || item.mediaKind !== "image" || evicted) return;
    let active = true;
    const controller = new AbortController();
    setPreviewLoading(true);
    setPreviewError(false);
    setPreviewUrl("");
    void openMedia(id, item, false, controller.signal)
      .then((value) => {
        if (active) setPreviewUrl(value);
      })
      .catch(() => {
        if (active) setPreviewError(true);
      })
      .finally(() => {
        if (active) setPreviewLoading(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [previewOpen, id, item, evicted]);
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
  const image = item.mediaKind === "image";
  return (
    <div className="flex min-w-0 flex-col gap-2">
      {image && url && (
        <button
          type="button"
          aria-label={`放大预览 ${item.originalFileName}`}
          disabled={evicted}
          onClick={() => setPreviewOpen(true)}
          className="block max-w-full cursor-pointer overflow-hidden rounded-md border border-border p-0 disabled:cursor-default"
        >
          <img src={url} alt={item.originalFileName} className="max-h-48 max-w-full object-cover" />
        </button>
      )}
      <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-border bg-background px-2.5 py-2">
        <div className="flex min-w-0 items-center gap-2">
          <Document20Regular className="shrink-0 text-muted-foreground" />
          <div className="min-w-0">
            <div className="truncate text-xs font-medium text-foreground">
              {item.originalFileName}
            </div>
            <div className="text-xs text-muted-foreground">
              {formatBytes(item.origCipherSize)}
              {evicted ? " · 原图已按存储配额策略清理" : ""}
            </div>
          </div>
        </div>
        <Button
          size="small"
          appearance="subtle"
          icon={<ArrowDown20Regular />}
          disabled={evicted}
          onClick={download}
        >
          下载
        </Button>
      </div>
      {error && <span className="text-xs text-muted-foreground">附件不可用</span>}
      {image && (
        <Dialog
          open={previewOpen}
          onOpenChange={(_: unknown, data: { open: boolean }) => setPreviewOpen(data.open)}
        >
          <DialogSurface className="max-w-4xl">
            <DialogBody>
              <DialogTitle>{item.originalFileName}</DialogTitle>
              <DialogContent>
                <div className="flex min-h-40 flex-col items-center justify-center gap-3">
                  {evicted && (
                    <MessageBar intent="warning">
                      <MessageBarBody>原图已按存储配额策略清理</MessageBarBody>
                    </MessageBar>
                  )}
                  {previewLoading && <Spinner size="small" label="正在解密原图…" />}
                  {previewError && (
                    <MessageBar intent="error">
                      <MessageBarBody>无法加载原图，可能已按存储配额策略清理。</MessageBarBody>
                    </MessageBar>
                  )}
                  {!previewLoading && !previewError && previewUrl && (
                    <img
                      src={previewUrl}
                      alt={item.originalFileName}
                      className="mx-auto max-h-[70dvh] max-w-full rounded-md object-contain"
                    />
                  )}
                </div>
              </DialogContent>
              <DialogActions>
                <Button appearance="subtle" disabled={evicted} onClick={download}>
                  下载原图
                </Button>
                <Button appearance="primary" onClick={() => setPreviewOpen(false)}>
                  关闭
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      )}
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
  const [replyId, setReplyId] = useState<string>();
  const [previewMode, setPreviewMode] = useState(false);
  const [atBottom, setAtBottom] = useState(true);
  const [hasNew, setHasNew] = useState(false);
  const [highlightId, setHighlightId] = useState<string>();
  const [connectKey, setConnectKey] = useState(0);
  const { members } = useMembers();
  const navigate = useNavigate();
  const input = useRef<HTMLInputElement>(null);
  const logRef = useRef<HTMLDivElement>(null);
  const highlightTimer = useRef<number | undefined>(undefined);
  const seenLatest = useRef<string | undefined>(undefined);
  const wasEarlier = useRef(false);

  const memberMap = new Map<string, (typeof members)[number]>();
  for (const member of members) {
    memberMap.set(member.id, {
      ...member,
      avatarUrl: resolveMemberAvatar(member.avatarUrl),
    });
  }
  const session = client?.session;
  const history = client?.history;
  const state = history?.state;
  const me = session?.userId;
  const admin = Boolean(session?.admin);
  const epoch = state?.epoch;
  const devices: Device[] = client && history && state ? client.devices : [];
  const deviceId = client && history && state ? client.device.deviceId : undefined;
  const earlier = client?.earlier;
  const views = earlier?.views ?? client?.views ?? [];
  const version = client?.cacheVersion;
  const checks = history?.anchor?.safety;
  const changed = Object.values(checks ?? {}).some((entry) => entry.changed);
  const inspectable = Boolean(client && session && history && state);
  const canWrite =
    inspectable && (client?.status === "online" || client?.status === "reconnecting");
  const connection = connectionInfo(client);
  const shownError = error || (connection.error ? (client?.statusError ?? "") : "");
  const reply = replyId
    ? client?.views.find(
        (view) => view.message.messageId === replyId && view.message.lifecycleState === "active",
      )
    : undefined;
  const code =
    shown && session && history && state
      ? shown.binding === safetyBinding(session.instanceId, session.userId, shown.peer, devices)
        ? shown
        : undefined
      : undefined;
  const codeGroups = (code?.code.match(/.{5}/g) ?? []).map((group, index) => ({
    id: `${index}-${group}`,
    group,
  }));
  const verified = code ? Boolean(checks?.[code.peer]?.verified) : false;
  const latestLastId = client?.views.at(-1)?.message.messageId;
  const deviceGroups: { userId: string; devices: Device[] }[] = [];
  for (const device of devices) {
    const group = deviceGroups.find((item) => item.userId === device.userId);
    if (group) group.devices.push(device);
    else deviceGroups.push({ userId: device.userId, devices: [device] });
  }

  const memberName = (userId: string) => memberMap.get(userId)?.displayName ?? "未知成员";
  const memberAvatar = (userId: string) => memberMap.get(userId)?.avatarUrl ?? null;

  const scrollLogToBottom = (behavior: ScrollBehavior = "smooth") => {
    const log = logRef.current;
    if (!log) return;
    if (typeof log.scrollTo === "function") {
      log.scrollTo({ top: log.scrollHeight, behavior });
    } else {
      log.scrollTop = log.scrollHeight;
    }
  };

  const handleScroll = () => {
    const log = logRef.current;
    if (!log) return;
    const bottom = log.scrollHeight - log.scrollTop - log.clientHeight < 64;
    setAtBottom(bottom);
    if (bottom && !earlier) setHasNew(false);
  };

  const jumpToMessage = (messageId: string) => {
    const target = document.getElementById(`message-${messageId}`);
    if (!target) return;
    target.scrollIntoView({ behavior: "smooth", block: "center" });
    setHighlightId(messageId);
    window.clearTimeout(highlightTimer.current);
    highlightTimer.current = window.setTimeout(() => setHighlightId(undefined), 2200);
  };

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
      if (!client || !canWrite || (!text.trim() && !files.length)) return;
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
      setReplyId(undefined);
    });

  const action = (v: View, op: string, active?: boolean) =>
    run(async () => client?.action(v.message.messageId, op, active));

  const showLatestPage = () =>
    run(async () => {
      await client?.showLatest();
    });

  const goToLatest = async () => {
    if (earlier) await showLatestPage();
    setHasNew(false);
    scrollLogToBottom("smooth");
  };

  const reconnect = () => {
    setErrorMessage("");
    setShown(undefined);
    setSettings(false);
    setReplyId(undefined);
    setPass("");
    setArchiveId("");
    setRecovery(undefined);
    setBackups([]);
    setHasNew(false);
    setAtBottom(true);
    setClient(undefined);
    setConnectKey((key) => key + 1);
  };

  useEffect(() => {
    if (connectKey < 0) return;
    let live = true;
    const c = new ChatClient(
      () => {
        if (live) update((n) => n + 1);
      },
      (message) => {
        if (live) setErrorMessage(message);
      },
    );
    setClient(c);
    void c.start().catch((e: unknown) => {
      if (live) setErrorMessage(e instanceof Error ? e.message : "聊天连接不可用");
    });
    return () => {
      live = false;
      c.close();
    };
  }, [connectKey]);

  useEffect(() => {
    if (version) {
      setReplyId(undefined);
      setText("");
      setPass("");
      setFiles([]);
      setSettings(false);
    }
  }, [version]);

  useEffect(() => {
    if (shown && !code) setShown(undefined);
  }, [shown, code]);

  useEffect(() => {
    if (!settings || !client || !client.session || !client.history) return;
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

  useEffect(() => {
    if (wasEarlier.current && !earlier) {
      setHasNew(false);
      const log = logRef.current;
      if (log) log.scrollTop = log.scrollHeight;
    }
    wasEarlier.current = Boolean(earlier);
  }, [earlier]);

  useEffect(() => {
    const previous = seenLatest.current;
    seenLatest.current = latestLastId;
    if (!latestLastId) return;
    if (!previous) {
      const log = logRef.current;
      if (!earlier && log) log.scrollTop = log.scrollHeight;
      return;
    }
    if (previous === latestLastId) return;
    if (!earlier && atBottom) {
      const log = logRef.current;
      if (log) log.scrollTop = log.scrollHeight;
    } else {
      setHasNew(true);
    }
  }, [latestLastId, earlier, atBottom]);

  useEffect(
    () => () => {
      window.clearTimeout(highlightTimer.current);
    },
    [],
  );

  return (
    <>
      <section
        className="mx-auto flex h-full min-h-[75dvh] max-h-[calc(100dvh-1rem)] w-full max-w-3xl flex-col overflow-hidden rounded-xl border border-border bg-background shadow-[var(--shadow-card)]"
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
        <header className="flex shrink-0 flex-col gap-2 border-b border-border bg-card px-4 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
              <h1 className="text-lg font-semibold tracking-[-0.015em] text-foreground">
                加密公屏
              </h1>
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span className="inline-flex items-center gap-1">
                  <LockClosed20Regular />
                  端到端加密 · 纪元 {epoch ?? "—"}
                </span>
                <FluentBadge
                  color={connection.error ? "danger" : connection.spinning ? "warning" : "success"}
                  appearance="tint"
                >
                  {connection.spinning ? (
                    <Spinner size="tiny" />
                  ) : connection.error ? (
                    <ErrorCircle20Regular />
                  ) : (
                    <CheckmarkCircle20Regular />
                  )}
                  <span className="max-w-56 truncate" title={connection.label}>
                    {connection.label}
                  </span>
                </FluentBadge>
                {connection.error && (
                  <Button
                    size="small"
                    appearance="secondary"
                    icon={<ArrowClockwise20Regular />}
                    disabled={busy}
                    onClick={reconnect}
                  >
                    重新连接
                  </Button>
                )}
              </div>
            </div>
            <div className="flex items-center gap-2">
              {changed && (
                <FluentBadge color="danger" appearance="filled" size="small">
                  需核对
                </FluentBadge>
              )}
              <Button
                appearance="secondary"
                icon={<ShieldCheckmark20Regular />}
                disabled={!inspectable}
                onClick={() => {
                  setArchiveId("");
                  setRecovery(undefined);
                  setSettings(true);
                }}
              >
                安全与设备
              </Button>
            </div>
          </div>
          {changed && (
            <MessageBar intent="warning">
              <MessageBarBody>设备列表已变更，请重新核对 60 位安全码</MessageBarBody>
            </MessageBar>
          )}
          {shownError && (
            <MessageBar intent="error">
              <MessageBarBody>{shownError}</MessageBarBody>
            </MessageBar>
          )}
        </header>

        <div className="relative flex min-h-0 flex-1 flex-col">
          <div
            ref={logRef}
            role="log"
            aria-label="加密公屏消息流"
            onScroll={handleScroll}
            className="flex flex-1 flex-col gap-1 overflow-y-auto px-4 py-3"
          >
            {(views.length === 100 || earlier) && (
              <div className="flex flex-wrap items-center justify-center gap-2 pb-1">
                {views.length === 100 ? (
                  <Button
                    size="small"
                    appearance="subtle"
                    icon={<ArrowUp20Regular />}
                    disabled={busy || !canWrite}
                    onClick={() =>
                      run(async () => {
                        await client?.loadEarlier();
                      })
                    }
                  >
                    加载更早消息
                  </Button>
                ) : (
                  <span className="text-xs text-muted-foreground">已到最早的消息</span>
                )}
                {earlier && (
                  <Button
                    size="small"
                    appearance="secondary"
                    disabled={busy || !canWrite}
                    onClick={() => void showLatestPage()}
                  >
                    返回最新消息
                  </Button>
                )}
              </div>
            )}

            {!views.length && !earlier && (
              <div className="my-auto flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
                {connection.error ? (
                  <>
                    <ErrorCircle20Regular className="text-muted-foreground" />
                    <p className="text-sm font-medium text-foreground">暂时无法加载加密消息</p>
                    <p className="max-w-sm text-xs text-muted-foreground">
                      {shownError || "连接已断开，请点击右上角重新连接。"}
                    </p>
                  </>
                ) : client?.status === "online" ? (
                  <>
                    <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-secondary text-muted-foreground">
                      <LockClosed20Regular />
                    </div>
                    <p className="text-sm font-medium text-foreground">还没有消息</p>
                    <p className="max-w-sm text-xs text-muted-foreground">
                      发送第一条端到端加密消息吧。消息与附件均在本地加密后再传输。
                    </p>
                  </>
                ) : (
                  <>
                    <Spinner size="small" />
                    <p className="text-sm font-medium text-foreground">
                      {client?.status === "reconnecting" ? "网络重连中" : "正在准备加密公屏"}
                    </p>
                    <p className="max-w-sm text-xs text-muted-foreground">
                      {client?.status === "registering_device"
                        ? "正在注册本机设备密钥…"
                        : client?.status === "syncing"
                          ? "正在同步并解密最新消息…"
                          : client?.status === "reconnecting"
                            ? "连接暂时中断，正在自动重连。"
                            : "正在建立端到端加密连接…"}
                    </p>
                  </>
                )}
              </div>
            )}

            {views.map((v, index) => {
              const { message: m, clear: c } = v;
              const own = m.senderUserId === me;
              const active = m.lifecycleState === "active";
              const prev = index > 0 ? views[index - 1] : undefined;
              const created = new Date(m.createdAt);
              const day = startOfDayKey(created);
              const previousDay = prev
                ? startOfDayKey(new Date(prev.message.createdAt))
                : undefined;
              const showDate = day !== previousDay;
              const currentTime = created.getTime();
              const previousTime = prev ? new Date(prev.message.createdAt).getTime() : Number.NaN;
              const grouped = Boolean(
                prev &&
                  !showDate &&
                  prev.message.senderUserId === m.senderUserId &&
                  Number.isFinite(currentTime) &&
                  Number.isFinite(previousTime) &&
                  Math.abs(currentTime - previousTime) <= 5 * 60 * 1000,
              );
              const firstInGroup = !grouped;
              const senderName = own ? "我" : memberName(m.senderUserId);
              const senderAvatar = own ? null : memberAvatar(m.senderUserId);
              const highlighted = highlightId === m.messageId;
              const replyTo = c && c.kind === "text" ? c.replyTo : undefined;
              const replyView = replyTo
                ? views.find(
                    (x) =>
                      x.message.messageId === replyTo.messageId &&
                      x.message.lifecycleState === "active",
                  )
                : undefined;
              return (
                <Fragment key={m.messageId}>
                  {showDate && (
                    <Divider
                      alignContent="center"
                      appearance="subtle"
                      className="my-2 text-xs text-muted-foreground"
                    >
                      {formatDateLabel(created)}
                    </Divider>
                  )}
                  <article
                    id={`message-${m.messageId}`}
                    aria-label={`${memberName(m.senderUserId)} 于 ${created.toLocaleString()} 发送的消息`}
                    className={`flex w-full min-w-0 gap-2 ${own ? "flex-row-reverse" : "flex-row"} ${firstInGroup ? "mt-3" : "mt-1"} ${highlighted ? "rounded-lg bg-secondary p-1" : ""}`}
                  >
                    {!own && (
                      <div className="w-7 shrink-0">
                        {firstInGroup ? (
                          <MemberAvatar
                            displayName={memberName(m.senderUserId)}
                            avatarUrl={senderAvatar}
                            size="sm"
                          />
                        ) : null}
                      </div>
                    )}
                    <div
                      className={`flex min-w-0 max-w-[85%] flex-col gap-1 sm:max-w-[75%] ${own ? "items-end" : "items-start"}`}
                    >
                      {firstInGroup && (
                        <div
                          className={`flex flex-wrap items-center gap-1.5 px-1 text-xs text-muted-foreground ${own ? "justify-end" : ""}`}
                        >
                          <span className="font-medium text-foreground">{senderName}</span>
                          <time dateTime={m.createdAt} title={created.toLocaleString()}>
                            {formatTime(m.createdAt)}
                          </time>
                          {m.pinned && (
                            <FluentBadge color="warning" appearance="tint" size="small">
                              <Pin20Regular />
                              <span>置顶</span>
                            </FluentBadge>
                          )}
                        </div>
                      )}
                      {m.pinned && !firstInGroup && (
                        <FluentBadge color="warning" appearance="tint" size="small">
                          <Pin20Regular />
                          <span>置顶</span>
                        </FluentBadge>
                      )}
                      <Card
                        appearance={own ? "filled-alternative" : "outline"}
                        className="max-w-full min-w-0 gap-2 rounded-lg px-3 py-2 text-sm text-foreground"
                      >
                        {!active ? (
                          <span className="text-sm text-muted-foreground">
                            {m.lifecycleState === "recalled" ? "消息已撤回" : "管理员已删除"}
                          </span>
                        ) : !c ? (
                          <p className="text-sm text-muted-foreground">{placeholder}</p>
                        ) : c.kind === "text" ? (
                          <>
                            {replyTo && (
                              <button
                                type="button"
                                disabled={!replyView}
                                onClick={() =>
                                  replyView && jumpToMessage(replyView.message.messageId)
                                }
                                className="flex w-full flex-col items-start gap-0.5 border-l-2 border-primary pl-2 text-left"
                              >
                                <span className="text-xs font-medium text-accent">
                                  {memberName(replyTo.senderUserId)}
                                </span>
                                <span className="line-clamp-2 break-words text-xs text-muted-foreground">
                                  {replyView ? replyTo.previewSnippet : "引用不可用"}
                                </span>
                              </button>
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
                          <div className="flex flex-col gap-2">
                            <div className="flex flex-col gap-1 rounded-md border border-border bg-background p-2.5">
                              <span className="text-xs font-medium text-accent">小程序分享</span>
                              <Markdown value={c.title} />
                              <Markdown value={c.summary} />
                            </div>
                            <Button
                              size="small"
                              appearance="primary"
                              icon={<Open20Regular />}
                              disabled={!canWrite}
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
                          </div>
                        ) : (
                          <span className="text-xs text-muted-foreground">
                            {c.active ? "已回应" : "已取消回应"} · 消息{" "}
                            {c.targetMessageId.slice(0, 8)}
                          </span>
                        )}
                      </Card>
                      {active && !earlier && (
                        <div
                          className={`flex flex-wrap items-center gap-0.5 ${own ? "justify-end" : "justify-start"}`}
                        >
                          <Button
                            size="small"
                            appearance="subtle"
                            aria-label={m.starredByMe ? "取消标星" : "标星"}
                            title={m.starredByMe ? "取消标星" : "标星"}
                            disabled={!canWrite || busy}
                            icon={m.starredByMe ? <Star20Filled /> : <Star20Regular />}
                            onClick={() => action(v, "star", !m.starredByMe)}
                          />
                          {c?.kind === "text" && (
                            <Button
                              size="small"
                              appearance="subtle"
                              icon={<ArrowReply20Regular />}
                              disabled={!canWrite || busy}
                              onClick={() => setReplyId(v.message.messageId)}
                            >
                              引用
                            </Button>
                          )}
                          <Button
                            size="small"
                            appearance="subtle"
                            aria-label="点赞回应"
                            title="点赞回应"
                            disabled={!canWrite || busy}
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
                              icon={<ArrowUndo20Regular />}
                              disabled={!canWrite || busy}
                              onClick={() => action(v, "recall")}
                            >
                              撤回
                            </Button>
                          )}
                          {admin && (
                            <>
                              <Button
                                size="small"
                                appearance="subtle"
                                icon={<Pin20Regular />}
                                disabled={!canWrite || busy}
                                onClick={() => action(v, "pin", !m.pinned)}
                              >
                                {m.pinned ? "取消置顶" : "置顶"}
                              </Button>
                              <Button
                                size="small"
                                appearance="subtle"
                                icon={<Delete20Regular />}
                                disabled={!canWrite || busy}
                                onClick={() => action(v, "delete")}
                              >
                                删除
                              </Button>
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  </article>
                </Fragment>
              );
            })}
          </div>
          {(hasNew || (!atBottom && views.length > 0)) && (
            <Button
              appearance="primary"
              size="small"
              icon={<ArrowDown20Regular />}
              className="absolute right-4 bottom-4 z-10 shadow-[var(--shadow-card)]"
              onClick={() => void goToLatest()}
            >
              {hasNew ? "有新消息 · 回到底部" : "回到底部"}
            </Button>
          )}
        </div>

        <footer className="flex shrink-0 flex-col gap-2 border-t border-border bg-card px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="small"
              appearance={previewMode ? "secondary" : "subtle"}
              aria-pressed={previewMode}
              icon={<Eye20Regular />}
              onClick={() => setPreviewMode((value) => !value)}
            >
              预览 Markdown
            </Button>
            <span className="text-xs text-muted-foreground">支持拖放或粘贴文件</span>
          </div>
          {previewMode && (
            <div className="max-h-40 overflow-y-auto rounded-md border border-border bg-background px-3 py-2">
              {text.trim() ? (
                <Markdown value={text} />
              ) : (
                <p className="text-xs text-muted-foreground">输入 Markdown 后可在此实时预览。</p>
              )}
            </div>
          )}
          {reply && (
            <div className="flex items-center justify-between gap-2 rounded-md border border-border bg-background px-3 py-2">
              <div className="flex min-w-0 items-center gap-2 text-xs">
                <ArrowReply20Regular className="shrink-0 text-muted-foreground" />
                <div className="min-w-0">
                  <div className="truncate font-medium text-foreground">
                    回复 {memberName(reply.message.senderUserId)}
                  </div>
                  <div className="truncate text-muted-foreground">
                    {reply.clear?.kind === "text"
                      ? reply.clear.markdown.slice(0, 100)
                      : "非文本消息"}
                  </div>
                </div>
              </div>
              <Button
                size="small"
                appearance="subtle"
                aria-label="取消引用"
                icon={<Dismiss20Regular />}
                onClick={() => setReplyId(undefined)}
              />
            </div>
          )}
          {files.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {files.map((file, index) => (
                <span
                  key={`${file.name}-${file.size}-${file.lastModified}`}
                  className="inline-flex max-w-full items-center gap-1 rounded-full border border-border bg-secondary px-2 py-0.5 text-xs text-foreground"
                >
                  <Document20Regular className="shrink-0" />
                  <span className="max-w-40 truncate">{file.name}</span>
                  <span className="shrink-0 text-muted-foreground">{formatBytes(file.size)}</span>
                  <Button
                    size="small"
                    appearance="subtle"
                    aria-label={`移除附件 ${file.name}`}
                    icon={<Dismiss20Regular />}
                    className="min-w-0"
                    onClick={() => setFiles((current) => current.filter((_, i) => i !== index))}
                  />
                </span>
              ))}
              <Button size="small" appearance="subtle" onClick={() => setFiles([])}>
                清空附件
              </Button>
            </div>
          )}
          <Textarea
            aria-label="加密消息"
            className="w-full"
            resize="vertical"
            placeholder="输入消息，或粘贴、拖入文件"
            value={text}
            onChange={(_, data) => setText(data.value)}
            onKeyDown={(event) => {
              if (
                event.key === "Enter" &&
                !event.shiftKey &&
                !event.ctrlKey &&
                !event.metaKey &&
                !event.altKey &&
                !event.nativeEvent.isComposing &&
                typeof window !== "undefined" &&
                window.innerWidth >= 768
              ) {
                event.preventDefault();
                void send();
              }
            }}
          />
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1">
              <input
                ref={input}
                type="file"
                multiple
                hidden
                onChange={(event) => {
                  if (event.target.files) select(event.target.files);
                  event.target.value = "";
                }}
              />
              <Button
                icon={<Attach24Regular />}
                appearance="subtle"
                onClick={() => input.current?.click()}
              >
                选择附件
              </Button>
            </div>
            <div className="flex flex-wrap items-center justify-end gap-2">
              <span className="hidden text-xs text-muted-foreground md:inline">
                Enter 发送 · Shift+Enter 换行
              </span>
              <Button
                appearance="primary"
                icon={<Send20Regular />}
                disabled={!canWrite || busy || (!text.trim() && !files.length)}
                onClick={() => void send()}
              >
                {busy ? "处理中…" : files.length ? "确认加密并发送" : "发送"}
              </Button>
            </div>
          </div>
        </footer>
      </section>

      <OverlayDrawer
        position="end"
        size="medium"
        modalType="modal"
        open={settings}
        onOpenChange={(_: unknown, data: { open: boolean }) => {
          setSettings(data.open);
          setPass("");
        }}
      >
        <DrawerHeader>
          <DrawerHeaderTitle
            action={
              <Button
                appearance="subtle"
                aria-label="关闭安全与设备"
                onClick={() => {
                  setSettings(false);
                  setPass("");
                }}
              >
                完成
              </Button>
            }
          >
            安全与设备
          </DrawerHeaderTitle>
        </DrawerHeader>
        <DrawerBody className="flex flex-col gap-4">
          {shownError && (
            <MessageBar intent="error" politeness="assertive" role="alert">
              <MessageBarBody>{shownError}</MessageBarBody>
            </MessageBar>
          )}

          <section className="flex flex-col gap-2">
            <div>
              <h2 className="text-sm font-semibold text-foreground">成员设备</h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                按成员查看当前活跃设备。本机不可吊销，己方其他设备可立即吊销。
              </p>
            </div>
            {deviceGroups.length === 0 ? (
              <p className="rounded-md border border-border bg-secondary px-3 py-2 text-xs text-muted-foreground">
                暂无可用的设备信息。
              </p>
            ) : (
              deviceGroups.map((group) => (
                <div
                  key={group.userId}
                  className="flex flex-col gap-2 rounded-lg border border-border bg-card p-3"
                >
                  <div className="flex items-center gap-2.5">
                    <MemberAvatar
                      displayName={memberName(group.userId)}
                      avatarUrl={memberAvatar(group.userId)}
                      size="sm"
                    />
                    <div className="min-w-0">
                      <div className="truncate text-xs font-semibold text-foreground">
                        {memberName(group.userId)}
                      </div>
                      <div className="truncate font-mono text-xs text-muted-foreground">
                        @{memberMap.get(group.userId)?.username ?? "未知账号"}
                      </div>
                    </div>
                  </div>
                  <div className="flex flex-col gap-1.5">
                    {group.devices.map((device) => {
                      const isCurrent = device.deviceId === deviceId;
                      return (
                        <div
                          key={device.deviceId}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-background px-2.5 py-2"
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <span className="truncate font-mono text-xs text-muted-foreground">
                              {device.deviceId.slice(0, 8)}
                            </span>
                            {isCurrent && (
                              <FluentBadge color="brand" appearance="tint" size="small">
                                本机
                              </FluentBadge>
                            )}
                          </div>
                          {device.userId === me ? (
                            !isCurrent && (
                              <Button
                                size="small"
                                appearance="subtle"
                                disabled={busy || !canWrite}
                                onClick={() =>
                                  run(async () => {
                                    await client?.revoke(device.deviceId);
                                  })
                                }
                              >
                                吊销
                              </Button>
                            )
                          ) : (
                            <Button
                              size="small"
                              appearance="subtle"
                              disabled={busy || !canWrite}
                              onClick={() =>
                                run(async () => {
                                  if (client) setShown(await client.showSafety(device.userId));
                                })
                              }
                            >
                              显示安全码
                            </Button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))
            )}
          </section>

          <Divider />

          <section className="flex flex-col gap-3">
            <div>
              <h2 className="text-sm font-semibold text-foreground">60 位安全码核对</h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                与对方当面核对 60 位安全码；设备列表变更后需要重新核对。
              </p>
            </div>
            {changed && (
              <MessageBar intent="warning">
                <MessageBarBody>设备列表已变更，请重新核对 60 位安全码</MessageBarBody>
              </MessageBar>
            )}
            {code ? (
              <div className="flex flex-col gap-3">
                <div className="text-xs text-muted-foreground">
                  正在与 {memberName(code.peer)} 核对安全码
                </div>
                <output
                  aria-label="60 位安全码"
                  className="grid grid-cols-2 gap-1.5 sm:grid-cols-3"
                >
                  {codeGroups.map(({ id, group }) => (
                    <span
                      key={id}
                      className="rounded-md border border-border bg-card px-2 py-1.5 text-center font-mono text-sm tracking-widest tabular-nums"
                    >
                      {group}
                    </span>
                  ))}
                </output>
                {verified ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <FluentBadge color="success" appearance="tint">
                      <Checkmark20Regular />
                      <span>已核验</span>
                    </FluentBadge>
                    <span className="text-xs text-muted-foreground">
                      已确认与 {memberName(code.peer)} 的安全码一致
                    </span>
                  </div>
                ) : (
                  <Button
                    appearance="primary"
                    icon={<Checkmark20Regular />}
                    disabled={busy || !canWrite}
                    onClick={() =>
                      run(async () => {
                        await client?.confirmSafety(code.peer, code.binding);
                      })
                    }
                  >
                    确认已核对
                  </Button>
                )}
              </div>
            ) : (
              <p className="rounded-md border border-border bg-secondary px-3 py-2 text-xs text-muted-foreground">
                在成员设备列表中选择“显示安全码”生成 60 位安全码。
              </p>
            )}
          </section>

          <Divider />

          <section className="flex flex-col gap-3">
            <div>
              <h2 className="text-sm font-semibold text-foreground">只读加密历史备份</h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                仅备份本页可读消息和附件密钥。请妥善保管恢复口令，口令不会上传。
              </p>
            </div>
            <div className="flex flex-col gap-2">
              <label htmlFor="chat-backup-batch" className="text-xs font-medium text-foreground">
                备份批次
              </label>
              <Select
                id="chat-backup-batch"
                aria-label="选择备份批次"
                disabled={busy || !canWrite}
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
              <label htmlFor="chat-backup-pass" className="text-xs font-medium text-foreground">
                恢复口令
              </label>
              <Input
                id="chat-backup-pass"
                type="password"
                autoComplete="new-password"
                aria-label="恢复口令"
                disabled={busy || !canWrite}
                placeholder="至少 12 位"
                value={pass}
                onChange={(_, data) => {
                  setRecovery(undefined);
                  setPass(data.value);
                }}
              />
              <div className="flex flex-wrap gap-2">
                <Button
                  icon={<LockClosed20Regular />}
                  disabled={busy || !canWrite}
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
                  appearance="primary"
                  icon={<ArrowUndo20Regular />}
                  disabled={busy || !canWrite}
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
            </div>
            {recovery && (
              <MessageBar intent={recovery.restored === recovery.total ? "success" : "warning"}>
                <MessageBarBody>
                  批次 {recovery.archiveId?.slice(0, 8) ?? "未知"} · 已恢复 {recovery.restored}/
                  {recovery.total} 条只读消息。
                  {recovery.restored !== recovery.total &&
                    `已撤回 ${recovery.recalled} 条，管理员删除 ${recovery.admin_deleted} 条，服务端未保留 ${recovery.not_retained} 条。`}
                  {recovery.restored > 0 && "可在公屏中加载更早消息查看。"}
                </MessageBarBody>
              </MessageBar>
            )}
          </section>
        </DrawerBody>
      </OverlayDrawer>
    </>
  );
}
