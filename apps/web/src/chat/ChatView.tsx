import type { EncryptedMediaCleartextDescriptor as Attachment } from "@daydream/contracts";
import { clearChatMedia, resolveApiUrl, revokeChatObjectUrl, useMembers } from "@daydream/sdk/host";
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
  Menu,
  MenuDivider,
  MenuItem,
  MenuList,
  MenuPopover,
  MenuTrigger,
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
  LockClosed20Regular,
  MoreHorizontal20Regular,
  Open20Regular,
  Pin20Regular,
  Send20Regular,
  ShieldCheckmark20Regular,
  Star20Filled,
  Star20Regular,
} from "@fluentui/react-icons";
import { Fragment, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { useAppMenu } from "../shell/AppMenuDrawer.js";
import { MemberAvatar } from "../shell/MemberAvatar.js";
import { OverlayBoundary } from "../shell/OverlayBoundary";
import { Markdown } from "./Markdown";
import { PlainText } from "./PlainText.js";
import { ChatClient, type TrustRequest, type View } from "./client";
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
    return { label: "连接中", spinning: true, error: false };
  }
  if (client.status === "registering_device") {
    return { label: "注册设备中", spinning: true, error: false };
  }
  if (client.status === "syncing") {
    return { label: "同步中", spinning: true, error: false };
  }
  if (client.status === "online") {
    return { label: "已加密", spinning: false, error: false };
  }
  if (client.status === "reconnecting") {
    return { label: "重连中", spinning: true, error: false };
  }
  return {
    label: client.status === "offline" ? "连接已断开" : "连接失败",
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
  const downloadTimers = useRef(new Set<number>());
  useEffect(() => {
    const controller = new AbortController();
    abort.current = controller;
    const timers = downloadTimers.current;
    if (item.mediaKind === "image")
      void openMedia(id, item, true, controller.signal)
        .then(setUrl)
        .catch(() => {
          if (!controller.signal.aborted) setError(true);
        });
    return () => {
      controller.abort();
      for (const timer of timers) window.clearTimeout(timer);
      timers.clear();
      clearChatMedia(id);
    };
  }, [id, item]);
  useEffect(() => {
    if (!previewOpen || item.mediaKind !== "image" || evicted) {
      setPreviewUrl("");
      return;
    }
    let active = true;
    let ownedUrl: string | null = null;
    const controller = new AbortController();
    setPreviewLoading(true);
    setPreviewError(false);
    setPreviewUrl("");
    void openMedia(id, item, false, controller.signal)
      .then((value) => {
        if (!active) {
          revokeChatObjectUrl(id, value);
          return;
        }
        ownedUrl = value;
        setPreviewUrl(value);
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
      if (ownedUrl) {
        revokeChatObjectUrl(id, ownedUrl);
        ownedUrl = null;
      }
      setPreviewUrl("");
    };
  }, [previewOpen, id, item, evicted]);
  const download = async () => {
    let createdUrl: string | null = null;
    try {
      let href: string;
      if (previewOpen && previewUrl) {
        href = previewUrl;
      } else {
        createdUrl = await openMedia(id, item, false, abort.current.signal);
        href = createdUrl;
      }
      if (abort.current.signal.aborted) {
        if (createdUrl) revokeChatObjectUrl(id, createdUrl);
        return;
      }
      const link = document.createElement("a");
      link.href = href;
      link.download =
        item.mediaKind === "image" ? `${item.originalFileName}.webp` : item.originalFileName;
      link.click();
      if (createdUrl) {
        const urlToRevoke = createdUrl;
        const timer = window.setTimeout(() => {
          downloadTimers.current.delete(timer);
          revokeChatObjectUrl(id, urlToRevoke);
        }, 1000);
        downloadTimers.current.add(timer);
      }
    } catch {
      if (createdUrl) revokeChatObjectUrl(id, createdUrl);
      setError(true);
    }
  };
  const image = item.mediaKind === "image";
  return (
    <div className="flex min-w-0 flex-col gap-2">
      {image ? (
        <>
          {url ? (
            <button
              type="button"
              aria-label={`放大预览 ${item.originalFileName}`}
              disabled={evicted}
              onClick={() => setPreviewOpen(true)}
              className="block max-w-full cursor-pointer overflow-hidden rounded-md border border-border p-0 disabled:cursor-default"
            >
              <img
                src={url}
                alt={item.originalFileName}
                loading="lazy"
                className="max-h-48 max-w-full object-cover"
              />
            </button>
          ) : (
            <div
              className="flex h-32 w-48 max-w-full items-center justify-center rounded-md border border-border bg-secondary text-xs text-muted-foreground"
              role="img"
              aria-label={error ? "图片加载失败" : "正在加载图片"}
            >
              {error ? "图片不可用" : <Spinner size="tiny" />}
            </div>
          )}
          {evicted && (
            <span className="text-xs text-muted-foreground">原图已按存储配额策略清理</span>
          )}
          {error && <span className="text-xs text-muted-foreground">附件不可用</span>}
        </>
      ) : (
        <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-border bg-background px-2.5 py-2">
          <div className="flex min-w-0 items-center gap-2">
            <Document20Regular className="shrink-0 text-muted-foreground" />
            <div className="min-w-0">
              <div className="truncate text-xs font-medium text-foreground">
                {item.originalFileName}
              </div>
              <div className="text-xs text-muted-foreground">
                {formatBytes(item.origCipherSize)}
                {evicted ? " · 已按存储配额策略清理" : ""}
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
      )}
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

export default function ChatView({ mode = "chat" }: { mode?: "chat" | "backup" | "admin" } = {}) {
  const [applications, setApplications] = useState<TrustRequest[]>([]);
  const [confirm, setConfirm] = useState<string>();
  const writer = useRef<HTMLTextAreaElement>(null);
  const composing = useRef(false);
  const [client, setClient] = useState<ChatClient>();
  const [, update] = useState(0);
  const [error, setErrorMessage] = useState("");
  const [securityError, setSecurityError] = useState("");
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
  const [menuMessageId, setMenuMessageId] = useState<string>();
  const [highlightId, setHighlightId] = useState<string>();
  const [connectKey, setConnectKey] = useState(0);
  const { members } = useMembers();
  const navigate = useNavigate();
  const appMenu = useAppMenu();
  const input = useRef<HTMLInputElement>(null);
  const logRef = useRef<HTMLDivElement>(null);
  const highlightTimer = useRef<number | undefined>(undefined);
  const longPressTimer = useRef<number | undefined>(undefined);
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
  const statusError = connection.error ? client?.statusError : undefined;
  const displayError = (value: string) =>
    value === "Invalid encrypted record"
      ? "加密数据格式异常，请重新连接。若仍失败，请联系管理员。"
      : value;
  const shownError = displayError(statusError || error);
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

  const jumpToMessage = (messageId: string) => {
    const target = document.getElementById(`message-${messageId}`);
    if (!target) return;
    target.scrollIntoView({ behavior: "smooth", block: "center" });
    setHighlightId(messageId);
    window.clearTimeout(highlightTimer.current);
    highlightTimer.current = window.setTimeout(() => setHighlightId(undefined), 2200);
  };

  const run = async (
    fn: () => Promise<unknown>,
    onError: (message: string) => void = setErrorMessage,
  ) => {
    if (busy) return;
    setBusy(true);
    onError("");
    try {
      await fn();
    } catch (e) {
      onError(e instanceof Error ? e.message : "操作失败");
    } finally {
      setBusy(false);
    }
  };

  const picker = (
    window as Window & {
      daydreamChatFiles?: {
        onmessage: ((e: MessageEvent<string>) => void) | null;
        postMessage: (s: string) => void;
      };
    }
  ).daydreamChatFiles;
  useEffect(
    () => () => {
      if (picker && client) picker.onmessage = null;
    },
    [picker, client],
  );
  const pickFiles = () => {
    if (!picker) {
      input.current?.click();
      return;
    }
    if (picker.onmessage) return;
    let chunks: Uint8Array<ArrayBuffer>[] = [];
    const result: File[] = [];
    picker.onmessage = (event) => {
      try {
        const value = event.data;
        if (value.startsWith("chunk:")) {
          chunks.push(Uint8Array.from(atob(value.slice(6)), (x) => x.charCodeAt(0)));
          return;
        }
        if (value.startsWith("{")) {
          const { name, mime } = JSON.parse(value) as { name: string; mime: string };
          result.push(new File(chunks, name, { type: mime }));
          chunks = [];
          return;
        }
        picker.onmessage = null;
        if (value === "done") select(result);
        else if (value !== "cancel")
          setErrorMessage("无法读取附件，请选择最多 4 件、合计不超过 10 MiB 的文件");
      } catch {
        picker.onmessage = null;
        setErrorMessage("选择附件失败，请重试");
      }
    };
    picker.postMessage("pick");
  };
  const select = (list: FileList | File[]) => {
    try {
      const next = [...files, ...list];
      preflight(next);
      setFiles(next);
      setErrorMessage("");
    } catch (e) {
      setErrorMessage((e as Error).message);
    }
  };

  const send = () => {
    if (composing.current) return;
    try {
      if (!client || !canWrite || (!text.trim() && !files.length)) return;
      client.enqueue(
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
      setErrorMessage("");
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : "无法加入发送队列");
    }
  };

  const action = (v: View, op: string, active?: boolean) =>
    run(async () => client?.action(v.message.messageId, op, active));

  const showLatestPage = () =>
    run(async () => {
      await client?.showLatest();
    });

  const reconnect = () => {
    setErrorMessage("");
    setSecurityError("");
    setMenuMessageId(undefined);
    setShown(undefined);
    setSettings(false);
    setReplyId(undefined);
    setPass("");
    setArchiveId("");
    setRecovery(undefined);
    setBackups([]);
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
      setSecurityError("");
      setMenuMessageId(undefined);
    }
  }, [version]);

  useEffect(() => {
    if (shown && !code) setShown(undefined);
  }, [shown, code]);

  useEffect(() => {
    if (!client || client.status !== "online" || mode === "chat") return;
    if (mode === "admin") {
      if (!client.session?.admin) return;
      let mounted = true;
      void client.request<TrustRequest[]>("trust/recovery").then(
        (rows) => {
          if (mounted) setApplications(rows);
        },
        () => {
          if (mounted) setSecurityError("读取申请失败");
        },
      );
      return () => {
        mounted = false;
      };
    }
    let live = true;
    void client.listBackups().then(
      (list) => {
        if (live) setBackups(list);
      },
      () => {
        if (live) setSecurityError("读取备份列表失败");
      },
    );
    return () => {
      live = false;
    };
  }, [mode, client, client?.status]);

  useEffect(() => {
    if (wasEarlier.current && !earlier) {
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
    if (!earlier) {
      const log = logRef.current;
      if (log) log.scrollTop = log.scrollHeight;
    }
  }, [latestLastId, earlier]);

  useEffect(
    () => () => {
      window.clearTimeout(highlightTimer.current);
      window.clearTimeout(longPressTimer.current);
    },
    [],
  );
  useLayoutEffect(() => {
    const el = writer.current;
    if (!el || !client?.status) return;
    const fit = () => {
      if (!text) {
        el.rows = 1;
        return;
      }
      const style = window.getComputedStyle(el);
      const lh = Number.parseFloat(style.lineHeight) || 24;
      const padding = Number.parseFloat(style.paddingTop) + Number.parseFloat(style.paddingBottom);
      const limit = Math.min(
        window.innerWidth < 768 ? 5 : 8,
        Math.floor(((window.visualViewport?.height ?? window.innerHeight) * 0.3 - padding) / lh),
      );
      el.rows = 1;
      el.rows = Math.max(1, Math.min(limit, Math.ceil((el.scrollHeight - padding - 1) / lh)));
    };
    fit();
    window.addEventListener("resize", fit);
    window.visualViewport?.addEventListener("resize", fit);
    return () => {
      window.removeEventListener("resize", fit);
      window.visualViewport?.removeEventListener("resize", fit);
    };
  }, [text, client?.status]);
  useEffect(() => {
    const log = logRef.current;
    if (log && client?.outbox.length && !earlier) log.scrollTop = log.scrollHeight;
  }, [client?.outbox.length, earlier]);
  if (client?.waiting)
    return (
      <Card className="m-auto max-w-md p-6">
        <h2 className="text-lg font-semibold">确认新设备</h2>
        <p>
          {client.waiting.status === "recovery"
            ? "已向管理员提交恢复申请"
            : client.waiting.status === "pending"
              ? "请在可信设备的「安全与设备」里批准这台设备。"
              : "申请已结束，可重新发起。"}
        </p>
        <p className="break-all text-sm">本机编号 {deviceId}</p>
        <p className="break-all text-sm">申请编号 {client.waiting.id}</p>
        <p className="text-sm">
          没有可用的可信设备时，可请服务器管理员核对两个编号并在服务器本地恢复信任。此操作会撤销旧设备，无法找回历史密钥。
        </p>
        <Button appearance="primary" onClick={reconnect}>
          检查审批状态
        </Button>
        {client.waiting.status === "pending" && (
          <Button onClick={() => run(() => client.requestRecovery())}>
            所有可信设备均不可用，申请管理员恢复
          </Button>
        )}
        {["pending", "recovery"].includes(client.waiting.status) && (
          <Button onClick={() => run(() => client.requestRecovery(true))}>取消申请</Button>
        )}
        {error && <p role="alert">{error}</p>}
      </Card>
    );
  if (mode !== "chat")
    return (
      <Card className="gap-4 p-5">
        {client?.status !== "online" ? (
          <p>{shownError || "正在验证本机身份…"}</p>
        ) : mode === "backup" ? (
          <>
            {" "}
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
                    setSecurityError("");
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
                      }, setSecurityError)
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
                      }, setSecurityError)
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
          </>
        ) : (
          session?.admin && (
            <>
              <h2 className="text-lg font-semibold">设备恢复</h2>
              <p>
                只处理已无法使用任何可信设备的成员。请通过可信渠道核实本人和新设备编号。批准会撤销旧设备，不会解密历史消息。
              </p>
              {!applications.length && <p>暂无待处理申请</p>}
              {applications.map((row) => (
                <Card key={row.id}>
                  <strong>{memberName(row.userId)}</strong>
                  <p className="break-all">新设备 {row.deviceId}</p>
                  <p>申请时间 {new Date(row.createdAt).toLocaleString()}</p>
                  <Button
                    disabled={busy}
                    onClick={() =>
                      run(async () => {
                        await client.review(row, "decline");
                        setApplications((items) => items.filter((x) => x.id !== row.id));
                      }, setSecurityError)
                    }
                  >
                    拒绝
                  </Button>
                  <Button
                    disabled={busy}
                    appearance="primary"
                    onClick={() => {
                      if (confirm !== row.id) {
                        setConfirm(row.id);
                        return;
                      }
                      void run(async () => {
                        await client.review(row, "reset");
                        setApplications((items) => items.filter((x) => x.id !== row.id));
                      }, setSecurityError);
                    }}
                  >
                    {confirm === row.id
                      ? "确认已核实，批准换机（新机接入时撤销旧设备）"
                      : "审核恢复申请"}
                  </Button>
                </Card>
              ))}
            </>
          )
        )}
        {securityError && <p role="alert">{securityError}</p>}
      </Card>
    );

  return (
    <>
      <section
        className="flex h-full min-h-0 w-full flex-1 flex-col overflow-hidden bg-background"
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
        <header className="flex min-h-12 shrink-0 items-center gap-1.5 border-b border-border bg-card px-2 pt-[env(safe-area-inset-top,0px)] sm:gap-2 sm:px-3">
          <button
            type="button"
            className="dh-brand flex min-h-11 min-w-0 flex-1 items-center gap-2 text-left md:hidden"
            aria-label="打开导航菜单"
            aria-haspopup="dialog"
            onClick={() => appMenu?.openMenu()}
          >
            <img src="./icons/icon.svg" width="36" height="36" alt="" />
            <span className="min-w-0 truncate text-sm font-semibold">
              白日梦酒店
              <span className="block text-xs font-normal text-muted-foreground" aria-hidden="true">
                加密公屏
              </span>
            </span>
          </button>
          <h1 className="sr-only md:not-sr-only md:min-w-0 md:flex-1 md:truncate md:text-base md:font-semibold">
            加密公屏
          </h1>

          <div className="flex shrink-0 items-center gap-1">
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
              <output className="max-w-20 truncate" title={connection.label}>
                {connection.label}
              </output>
            </FluentBadge>
            {connection.error && (
              <Button
                appearance="subtle"
                aria-label="重新连接"
                title="重新连接"
                icon={<ArrowClockwise20Regular />}
                disabled={busy}
                onClick={reconnect}
                className="!min-h-11 !min-w-11"
              />
            )}
            <OverlayBoundary name="聊天选项">
              <Menu>
                <MenuTrigger disableButtonEnhancement>
                  <Button
                    appearance="subtle"
                    aria-label="更多操作"
                    title="更多"
                    icon={<MoreHorizontal20Regular />}
                    className="!min-h-11 !min-w-11"
                  />
                </MenuTrigger>
                <MenuPopover>
                  <MenuList>
                    <MenuItem
                      icon={<ShieldCheckmark20Regular />}
                      disabled={!inspectable}
                      onClick={() => {
                        setArchiveId("");
                        setRecovery(undefined);
                        setSecurityError("");
                        setSettings(true);
                      }}
                    >
                      安全与设备
                    </MenuItem>
                    <MenuDivider />
                    <MenuItem
                      icon={<ArrowClockwise20Regular />}
                      disabled={busy || !client}
                      onClick={reconnect}
                    >
                      重新连接
                    </MenuItem>
                  </MenuList>
                </MenuPopover>
              </Menu>
            </OverlayBoundary>
          </div>
        </header>

        <div className="relative flex min-h-0 flex-1 flex-col">
          <div
            ref={logRef}
            role="log"
            aria-label="加密公屏消息流"
            className="flex min-h-0 min-w-0 flex-1 flex-col gap-1 overflow-x-hidden overflow-y-auto px-3 py-2 sm:px-4 sm:py-3"
          >
            {client?.notice && (
              <MessageBar intent="warning">
                <MessageBarBody>
                  {client.notice.status === "registered"
                    ? "已添加可信设备"
                    : client.notice.status === "recovery"
                      ? "有设备申请管理员恢复"
                      : "已撤销设备"}{" "}
                  · {client.notice.deviceId.slice(0, 8)}
                  <Button
                    onClick={() => {
                      setSettings(true);
                      void client.acknowledge();
                    }}
                  >
                    查看设备
                  </Button>
                  <Button appearance="subtle" onClick={() => void client.acknowledge()}>
                    知道了
                  </Button>
                </MessageBarBody>
              </MessageBar>
            )}
            {client?.requests.some((x) => x.status === "pending") && (
              <MessageBar intent="info">
                <MessageBarBody>
                  有新设备等待确认 <Button onClick={() => setSettings(true)}>查看申请</Button>
                </MessageBarBody>
              </MessageBar>
            )}
            {changed && (
              <MessageBar intent="warning">
                <MessageBarBody>设备有变化，请查看安全与设备</MessageBarBody>
              </MessageBar>
            )}
            {connection.error && client?.statusError && views.length > 0 && (
              <MessageBar intent="error">
                <MessageBarBody>{displayError(client.statusError)}</MessageBarBody>
              </MessageBar>
            )}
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
              const canMenu = active && !earlier;
              const startLongPress = () => {
                if (!canMenu) return;
                window.clearTimeout(longPressTimer.current);
                longPressTimer.current = window.setTimeout(
                  () => setMenuMessageId(m.messageId),
                  500,
                );
              };
              const cancelLongPress = () => window.clearTimeout(longPressTimer.current);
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
                    onContextMenu={(event) => {
                      if (!canMenu) return;
                      event.preventDefault();
                      setMenuMessageId(m.messageId);
                    }}
                    onTouchStart={startLongPress}
                    onTouchMove={cancelLongPress}
                    onTouchEnd={cancelLongPress}
                    onTouchCancel={cancelLongPress}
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
                      className={`group relative flex min-w-0 max-w-[85%] flex-col gap-1 sm:max-w-[75%] ${own ? "items-end" : "items-start"}`}
                    >
                      {canMenu && (
                        <OverlayBoundary name="消息操作">
                          <Menu
                            open={menuMessageId === m.messageId}
                            onOpenChange={(_: unknown, data: { open: boolean }) =>
                              setMenuMessageId(data.open ? m.messageId : undefined)
                            }
                          >
                            <MenuTrigger disableButtonEnhancement>
                              <Button
                                className="!absolute !min-w-0 !w-1 !min-h-0 !h-1 !p-0 opacity-0 focus-visible:!h-10 focus-visible:!w-auto focus-visible:!px-2 focus-visible:opacity-100"
                                aria-label="消息操作"
                                onKeyDown={(event) => {
                                  if (
                                    event.key === "ContextMenu" ||
                                    (event.shiftKey && event.key === "F10")
                                  ) {
                                    event.preventDefault();
                                    setMenuMessageId(m.messageId);
                                  }
                                }}
                              >
                                消息操作
                              </Button>
                            </MenuTrigger>

                            <MenuPopover>
                              <MenuList>
                                <MenuItem
                                  icon={m.starredByMe ? <Star20Filled /> : <Star20Regular />}
                                  disabled={!canWrite || busy}
                                  onClick={() => action(v, "star", !m.starredByMe)}
                                >
                                  {m.starredByMe ? "取消标星" : "标星"}
                                </MenuItem>
                                {c?.kind === "text" && (
                                  <MenuItem
                                    icon={<ArrowReply20Regular />}
                                    disabled={!canWrite || busy}
                                    onClick={() => setReplyId(v.message.messageId)}
                                  >
                                    引用
                                  </MenuItem>
                                )}
                                {own && Date.now() - Date.parse(m.createdAt) <= 120000 && (
                                  <MenuItem
                                    icon={<ArrowUndo20Regular />}
                                    disabled={!canWrite || busy}
                                    onClick={() => action(v, "recall")}
                                  >
                                    撤回
                                  </MenuItem>
                                )}
                                {admin && (
                                  <>
                                    <MenuDivider />
                                    <MenuItem
                                      icon={<Pin20Regular />}
                                      disabled={!canWrite || busy}
                                      onClick={() => action(v, "pin", !m.pinned)}
                                    >
                                      {m.pinned ? "取消置顶" : "置顶"}
                                    </MenuItem>
                                    <MenuItem
                                      icon={<Delete20Regular />}
                                      disabled={!canWrite || busy}
                                      onClick={() => action(v, "delete")}
                                    >
                                      删除
                                    </MenuItem>
                                  </>
                                )}
                              </MenuList>
                            </MenuPopover>
                          </Menu>
                        </OverlayBoundary>
                      )}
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
                            <PlainText value={c.markdown} />
                            {c.mentions?.map((name) => (
                              <PlainText key={name} value={name} />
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
                    </div>
                  </article>
                </Fragment>
              );
            })}
            {!earlier &&
              client?.outbox.map((row) => (
                <div
                  className="ml-auto max-w-[85%] shrink-0 rounded-xl bg-secondary px-3 py-2 [overflow-wrap:anywhere]"
                  key={row.id}
                >
                  {row.payload.kind === "text" && (
                    <div className="whitespace-pre-wrap">{row.payload.markdown}</div>
                  )}
                  {row.files.map((f) => f.name).join("、")}{" "}
                  <span className="text-xs text-muted-foreground">
                    {row.status}
                    {row.storageHold ? " · 服务器空间或配额不足，释放空间后请手动重试" : ""}
                  </span>
                  {row.status === "发送失败" && (
                    <>
                      <Button size="small" onClick={() => client.retryItem(row)}>
                        重试
                      </Button>
                      <Button size="small" onClick={() => run(() => client.discard(row))}>
                        取消
                      </Button>
                    </>
                  )}
                </div>
              ))}
          </div>
        </div>

        <footer className="flex shrink-0 flex-col gap-2 border-t border-border bg-card px-3 py-2 pb-[max(0.5rem,env(safe-area-inset-bottom))] sm:px-4">
          {error &&
            !(
              connection.error &&
              (error === statusError || (!views.length && !earlier && !statusError))
            ) && (
              <MessageBar intent="error">
                <MessageBarBody>{displayError(error)}</MessageBarBody>
              </MessageBar>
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
          <div className="flex min-w-0 items-end gap-1">
            <Textarea
              ref={writer}
              rows={1}
              onCompositionStart={() => {
                composing.current = true;
              }}
              onCompositionEnd={() => {
                composing.current = false;
              }}
              aria-label="加密消息"
              className="dh-composer min-w-0 flex-1"
              resize="none"
              placeholder="输入消息"
              title="可粘贴或拖入文件"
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
            <div className="order-first shrink-0">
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
                aria-label="选择附件"
                title="选择附件"
                disabled={!canWrite}
                onClick={pickFiles}
                className="!min-h-11 !min-w-11"
              />
            </div>
            <div className="shrink-0">
              <Button
                appearance="primary"
                icon={<Send20Regular />}
                aria-label={files.length ? "确认加密并发送" : "发送"}
                title="发送"
                onPointerDown={(event) => {
                  if (document.activeElement === writer.current) event.preventDefault();
                }}
                disabled={!canWrite || (!text.trim() && !files.length)}
                onClick={() => void send()}
                className="!min-h-11 !min-w-11"
              />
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
          if (!data.open) {
            setPass("");
            setSecurityError("");
          }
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
                  setSecurityError("");
                }}
              >
                完成
              </Button>
            }
          >
            安全与设备
          </DrawerHeaderTitle>
        </DrawerHeader>
        <DrawerBody className="dh-inset-body flex flex-col gap-4 overflow-y-auto">
          {client?.requests
            .filter((x) => x.status === "pending")
            .map((req) => (
              <Card key={req.id}>
                <strong>新设备请求</strong>
                <p className="break-all">请核对新机编号 {req.deviceId}</p>
                <span>{new Date(req.createdAt).toLocaleString()}</span>
                <div className="flex gap-2">
                  <Button
                    disabled={busy}
                    appearance="primary"
                    onClick={() => run(() => client.review(req, "approve"), setSecurityError)}
                  >
                    批准
                  </Button>
                  <Button
                    disabled={busy}
                    onClick={() => run(() => client.review(req, "deny"), setSecurityError)}
                  >
                    拒绝
                  </Button>
                </div>
              </Card>
            ))}
          <section className="flex flex-col gap-2">
            <div>
              <h2 className="text-sm font-semibold text-foreground">我的设备</h2>
              <p className="text-xs text-muted-foreground">
                普通退出登录会保留本机密钥。移除会删除本机密钥，重新加入需要审批，请先在设置备份重要消息。
              </p>
            </div>
            {deviceGroups.length === 0 ? (
              <p className="rounded-md border border-border bg-secondary px-3 py-2 text-xs text-muted-foreground">
                暂无可用的设备信息。
              </p>
            ) : (
              deviceGroups
                .filter((group) => group.userId === me)
                .map((group) => (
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
                            {group.devices.length === 1 ? (
                              <p className="text-sm text-muted-foreground">
                                这是最后一台可信设备。换机请先在新设备登录，在这里批准并等它上线后再移除本机。普通退出登录会保留密钥。
                              </p>
                            ) : isCurrent ? (
                              <Button
                                size="small"
                                disabled={busy || !canWrite || !!client?.outbox.length}
                                onClick={() => {
                                  if (confirm !== device.deviceId) {
                                    setConfirm(device.deviceId);
                                    return;
                                  }
                                  void run(async () => {
                                    await client?.revoke(device.deviceId);
                                    setSettings(false);
                                  }, setSecurityError);
                                }}
                              >
                                {confirm === device.deviceId
                                  ? "确认撤销并删除本机密钥"
                                  : "移除此设备"}
                              </Button>
                            ) : (
                              <Button
                                size="small"
                                appearance="subtle"
                                disabled={busy || !canWrite}
                                onClick={() =>
                                  run(async () => {
                                    await client?.revoke(device.deviceId);
                                  }, setSecurityError)
                                }
                              >
                                吊销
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

          <details>
            <summary className="cursor-pointer py-3 font-semibold">高级安全设置</summary>
            {deviceGroups
              .filter((group) => group.userId !== me)
              .map((group) => (
                <Button
                  key={group.userId}
                  disabled={busy || !canWrite}
                  onClick={() =>
                    run(async () => {
                      if (client) setShown(await client.showSafety(group.userId));
                    }, setSecurityError)
                  }
                >
                  核对 {memberName(group.userId)}
                </Button>
              ))}

            <section className="flex flex-col gap-3">
              <div>
                <h2 className="text-sm font-semibold text-foreground">60 位安全码核对</h2>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  安全码用于当面确认对方公钥和设备列表，防止陌生设备冒充对方。设备变更后需重新核对。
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
                        }, setSecurityError)
                      }
                    >
                      确认已核对
                    </Button>
                  )}
                </div>
              ) : (
                <p className="rounded-md border border-border bg-secondary px-3 py-2 text-xs text-muted-foreground">
                  选择成员后可当面核对设备安全码。
                </p>
              )}
            </section>
          </details>

          {securityError && (
            <MessageBar intent="error" politeness="assertive" role="alert">
              <MessageBarBody>{securityError}</MessageBarBody>
            </MessageBar>
          )}
        </DrawerBody>
      </OverlayDrawer>
    </>
  );
}
