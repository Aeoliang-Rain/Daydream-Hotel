import { currentSession, useCurrentUser } from "@daydream/sdk/host";
import {
  AppIconContainer,
  Badge,
  Button,
  Card,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogTitle,
  Skeleton,
} from "@daydream/ui";
import {
  ArrowLeftRegular as ArrowLeft,
  BookmarkRegular as Bookmark,
  CompassNorthwestRegular as Compass,
  ChatRegular as MessageCircle,
  ShieldCheckmarkRegular as ShieldCheck,
  WarningRegular as Warning,
  DismissRegular as X,
} from "@fluentui/react-icons";
import { type CSSProperties, type ChangeEvent, useEffect, useMemo, useRef, useState } from "react";
import { useLocation, useNavigate, useParams, useSearchParams } from "react-router";
import { type ConsentDecision, ConsentDialog } from "./ConsentDialog.js";
import { MiniAppErrorBoundary } from "./MiniAppErrorBoundary.js";
import {
  type ConsentDialogModel,
  type HostActionRequest,
  type HostActionResult,
  type HostCapsuleState,
  type HostConfirmDialogOptions,
  type PermissionSnapshot,
  PluginFrame,
  type PluginFrameController,
} from "./PluginFrame.js";
import { ThemeMenu } from "./ThemeMenu.js";
import { useLobbyMetaQuery, useToggleFavoriteMutation } from "./queries.js";
import { pluginIcon, useLocal, useRegistry } from "./registry.js";
import { useShellStore } from "./store.js";

let mountSeq = 0;

type ModalState =
  | { kind: "consent"; model: ConsentDialogModel; resolve: (decision: ConsentDecision) => void }
  | { kind: "confirm"; options: HostConfirmDialogOptions; resolve: (confirmed: boolean) => void }
  | { kind: "external"; url: string; hostname: string; resolve: (opened: boolean) => void }
  | { kind: "permissions" };

interface ConsentQueueItem {
  model: ConsentDialogModel;
  resolve: (decision: ConsentDecision) => void;
}

interface ActionState {
  request: HostActionRequest;
  finish: (result: HostActionResult | null) => void;
}

const EMPTY_PERMISSIONS: PermissionSnapshot = {
  net: { granted: false, decision: null, policyHash: null, endpointCount: 0 },
  commands: {
    granted: false,
    decision: null,
    policyHash: null,
    commandCount: 0,
    wasiVersion: "none",
  },
  audit: [],
};

function normalizeLaunchState(state: unknown): Record<string, unknown> {
  if (!state || typeof state !== "object" || Array.isArray(state)) return {};
  try {
    const serialized = JSON.stringify(state);
    if (!serialized) return {};
    if (new TextEncoder().encode(serialized).byteLength > 16384) return {};
    const parsed: unknown = JSON.parse(serialized);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    return parsed as Record<string, unknown>;
  } catch {
    return {};
  }
}

function modalRateLimitError(): Error {
  const error = Error("当前已有宿主对话框打开") as Error & {
    code?: string;
    status?: number;
    retryAfterSeconds?: number;
  };
  error.code = "RATE_LIMITED";
  error.status = 429;
  error.retryAfterSeconds = 1;
  return error;
}

function copyArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function consentStatusLabel(decision: ConsentDecision | null): string {
  if (decision === "granted") return "已允许";
  if (decision === "revoked") return "已拒绝或已撤销";
  return "未授权";
}

/**
 * 32px 标准高度三段式宿主胶囊栏：
 * [加密公屏] | [常用收藏] | [关闭返回大堂]
 */
function HostCapsuleBar({
  isPinned,
  onOpenChat,
  onOpenPermissions,
  onTogglePin,
  sandbox,
  onCloseApp,
  capsule,
}: {
  isPinned: boolean;
  onOpenChat: () => void;
  onOpenPermissions: () => void;
  sandbox: boolean;
  onTogglePin: () => void;
  onCloseApp: () => void;
  capsule: HostCapsuleState | null;
}) {
  const capsuleTitle =
    capsule && typeof capsule.title === "string" && capsule.title.length > 0 ? capsule.title : null;
  const rawCapsuleTone = capsule?.tone;
  const capsuleTone: "auto" | "light" | "dark" =
    rawCapsuleTone === "dark" || rawCapsuleTone === "light" || rawCapsuleTone === "auto"
      ? rawCapsuleTone
      : "auto";
  const rawCapsuleActions = capsule?.actions;
  const capsuleActions: Array<{ id: string; label: string }> = Array.isArray(rawCapsuleActions)
    ? rawCapsuleActions.flatMap((entry: unknown) => {
        if (!entry || typeof entry !== "object" || Array.isArray(entry)) return [];
        const record = entry as Record<string, unknown>;
        if (typeof record.id !== "string" || typeof record.label !== "string") return [];
        return [{ id: record.id, label: record.label }];
      })
    : [];
  return (
    <div
      role="toolbar"
      aria-label={capsuleTitle ? `小程序宿主胶囊栏：${capsuleTitle}` : "小程序宿主胶囊栏"}
      data-capsule-tone={capsuleTone}
      className={`inline-flex h-8 shrink-0 items-center rounded-full px-1 shadow-[var(--shadow-capsule)] backdrop-blur-md ${
        capsuleTone === "dark"
          ? "bg-primary text-primary-foreground"
          : capsuleTone === "light"
            ? "bg-background text-foreground"
            : "bg-card/92"
      }`}
    >
      <ThemeMenu compact />
      {capsuleTitle ? (
        <span className="px-2 text-xs text-muted-foreground">{capsuleTitle}</span>
      ) : null}
      {capsuleActions.map((action) => (
        <span key={action.id} className="px-1.5 text-xs">
          {action.label}
        </span>
      ))}
      <button
        type="button"
        onClick={onOpenChat}
        aria-label="打开加密公屏"
        className="inline-flex h-7 items-center gap-1.5 rounded-full px-2.5 text-xs hover:bg-secondary"
      >
        <MessageCircle width={14} height={14} />
        <span>公屏</span>
      </button>

      <span className="h-3.5 w-px bg-border" aria-hidden="true" />

      <button
        type="button"
        onClick={onOpenPermissions}
        aria-label="应用权限"
        className="inline-flex h-7 items-center gap-1 rounded-full px-2.5 text-xs hover:bg-secondary cursor-pointer"
      >
        <ShieldCheck width={14} height={14} />
        <span>应用权限</span>
      </button>

      <span className="h-3.5 w-px bg-border" aria-hidden="true" />

      <button
        type="button"
        disabled={sandbox}
        onClick={onTogglePin}
        aria-label={isPinned ? "从常用中移除" : "收藏到常用"}
        className={`inline-flex h-7 w-8 items-center justify-center rounded-full transition-colors cursor-pointer ${
          isPinned
            ? "text-accent"
            : "text-muted-foreground hover:bg-secondary hover:text-foreground"
        }`}
      >
        <Bookmark width={14} height={14} fill={isPinned ? "currentColor" : "none"} />
      </button>

      <span className="h-3.5 w-px bg-border" aria-hidden="true" />

      <button
        type="button"
        onClick={onCloseApp}
        aria-label="关闭小程序返回大堂"
        className="inline-flex h-7 items-center gap-1 rounded-full px-2.5 text-xs font-medium text-foreground hover:bg-secondary cursor-pointer"
      >
        <X width={15} height={15} />
        <span className="hidden sm:inline">大堂</span>
      </button>
    </div>
  );
}

export function MiniAppHostContainer() {
  const { slug = "" } = useParams<{ slug: string }>();
  const location = useLocation();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const sandbox = params.has("sandbox");
  const user = useCurrentUser();
  const registry = useRegistry();
  const local = useLocal();
  const box =
    sandbox && local.enabled ? local.boxes.find((item) => item.item.slug === slug) : undefined;
  const app = sandbox ? box?.item : registry.data?.plugins.find((item) => item.slug === slug);
  const bound = box?.partition.partitionKey ?? slug;
  const generation = box?.partition.generation;
  const [seq, reload] = useState(() => ++mountSeq);
  const retry = useMemo(
    () => ({ identity: [slug, seq, user.id, sandbox].join(":"), used: false }),
    [slug, seq, user.id, sandbox],
  );
  const { theme, closeDrawer } = useShellStore();
  const isDark = theme === "dark";
  const launchState = useMemo(() => normalizeLaunchState(location.state), [location]);

  const lobbyMeta = useLobbyMetaQuery();
  const toggleFav = useToggleFavoriteMutation();

  const modalRef = useRef<ModalState | null>(null);
  const [modal, setModal] = useState<ModalState | null>(null);
  const consentQueueRef = useRef<ConsentQueueItem[]>([]);
  const actionRef = useRef<ActionState | null>(null);
  const [action, setAction] = useState<ActionState | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const controllerRef = useRef<PluginFrameController | null>(null);
  const [permissionSnapshot, setPermissionSnapshot] =
    useState<PermissionSnapshot>(EMPTY_PERMISSIONS);
  const [guestTitle, setGuestTitle] = useState<string | null>(null);
  const [capsule, setCapsule] = useState<HostCapsuleState | null>(null);
  const [runtimeError, setRuntimeError] = useState<string | null>(null);

  useEffect(() => {
    if (bound && (generation === undefined || generation > 0)) {
      closeDrawer();
    }
  }, [bound, generation, closeDrawer]);

  useEffect(() => {
    // Reset host UI state whenever the launched mini app, sandbox mode, or reload sequence changes.
    void slug;
    void sandbox;
    void seq;
    setGuestTitle(null);
    setCapsule(null);
    setRuntimeError(null);
    setPermissionSnapshot(EMPTY_PERMISSIONS);
    setAction(null);
    actionRef.current = null;
    consentQueueRef.current = [];
    modalRef.current = null;
    setModal(null);
  }, [slug, sandbox, seq]);

  function flushConsentQueue() {
    if (modalRef.current) return;
    const next = consentQueueRef.current.shift();
    if (!next) return;
    const state: ModalState = {
      kind: "consent",
      model: next.model,
      resolve: (decision) => {
        if (modalRef.current !== state) return;
        modalRef.current = null;
        setModal(null);
        flushConsentQueue();
        next.resolve(decision);
      },
    };
    modalRef.current = state;
    setModal(state);
  }

  function requestConsent(model: ConsentDialogModel): Promise<ConsentDecision> {
    return new Promise<ConsentDecision>((resolve) => {
      consentQueueRef.current.push({ model, resolve });
      flushConsentQueue();
    });
  }

  function requestConfirm(options: HostConfirmDialogOptions): Promise<boolean> {
    if (modalRef.current) return Promise.reject(modalRateLimitError());
    return new Promise<boolean>((resolve) => {
      const state: ModalState = {
        kind: "confirm",
        options,
        resolve: (confirmed) => {
          if (modalRef.current !== state) return;
          modalRef.current = null;
          setModal(null);
          flushConsentQueue();
          resolve(confirmed);
        },
      };
      modalRef.current = state;
      setModal(state);
    });
  }

  function requestOpenExternal(url: string, hostname: string): Promise<boolean> {
    if (modalRef.current) return Promise.reject(modalRateLimitError());
    return new Promise<boolean>((resolve) => {
      const state: ModalState = {
        kind: "external",
        url,
        hostname,
        resolve: (opened) => {
          if (modalRef.current !== state) return;
          modalRef.current = null;
          setModal(null);
          flushConsentQueue();
          resolve(opened);
        },
      };
      modalRef.current = state;
      setModal(state);
    });
  }

  function requestHostAction(request: HostActionRequest): Promise<HostActionResult | null> {
    if (actionRef.current) return Promise.reject(modalRateLimitError());
    return new Promise<HostActionResult | null>((resolve) => {
      let settled = false;
      function abortHandler() {
        finish(null);
      }
      function finish(result: HostActionResult | null) {
        if (settled) return;
        settled = true;
        request.signal.removeEventListener("abort", abortHandler);
        if (actionRef.current?.request === request) {
          actionRef.current = null;
          setAction(null);
        }
        resolve(result);
      }
      if (request.signal.aborted) {
        resolve(null);
        return;
      }
      const state: ActionState = { request, finish };
      actionRef.current = state;
      setAction(state);
      request.signal.addEventListener("abort", abortHandler, { once: true });
    });
  }

  function openPermissionsPanel() {
    if (modalRef.current) return;
    const state: ModalState = { kind: "permissions" };
    modalRef.current = state;
    setModal(state);
  }

  function closePermissionsPanel() {
    if (modalRef.current?.kind !== "permissions") return;
    modalRef.current = null;
    setModal(null);
    flushConsentQueue();
  }

  function handleFileInputChange(event: ChangeEvent<HTMLInputElement>) {
    const files = Array.from(event.target.files ?? []);
    event.target.value = "";
    const current = actionRef.current;
    if (!current || current.request.kind !== "pick") return;
    if (files.length === 0) {
      current.finish(null);
      return;
    }
    const selected = current.request.multiple ? files.slice(0, 8) : files.slice(0, 1);
    current.finish({ kind: "pick", files: selected });
  }

  if (!sandbox && registry.isLoading) return <Skeleton className="h-44" />;
  if (!sandbox && registry.isError)
    return <Button onClick={() => registry.refetch()}>清单加载失败，点击重试</Button>;
  if (!app || box?.clear || box?.partition.pendingDeletes) {
    return (
      <div className="flex min-h-dvh items-center justify-center bg-background p-4">
        <Card className="flex max-w-md flex-col items-center gap-3 p-8 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-secondary text-muted-foreground">
            <Compass width={24} height={24} />
          </div>
          <h1 className="text-base font-semibold">
            {sandbox ? (box ? "清空尚未完成" : "本地包已卸载或未启用") : "房间尚未上架或已下架"}
          </h1>
          <p className="text-xs text-muted-foreground">
            {sandbox ? "请在账户中查看调试包和清空进度。" : "请返回大堂查看当前可用的房间。"}
          </p>
          <Button type="button" onClick={() => navigate("/")} className="mt-1">
            <ArrowLeft width={14} height={14} />
            <span>返回灵感大堂</span>
          </Button>
        </Card>
      </div>
    );
  }

  const instanceKey = [
    currentSession(),
    user.id,
    sandbox ? "local" : "official",
    slug,
    app.manifestSha256,
    app.entrySha256,
    app.cssSha256,
    app.displayMode,
    bound,
    generation,
    seq,
  ].join(":");

  const frame = runtimeError ? (
    <Card className="mx-auto flex max-w-lg flex-col items-center gap-3 p-8 text-center">
      <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-secondary text-destructive">
        <Warning width={24} height={24} />
      </div>
      <div className="space-y-1">
        <h2 className="text-base font-semibold">小程序运行出错</h2>
        <p className="break-all text-xs text-muted-foreground">{runtimeError}</p>
      </div>
      <Button
        type="button"
        onClick={() => {
          setRuntimeError(null);
          reload(++mountSeq);
        }}
      >
        重新加载
      </Button>
    </Card>
  ) : (
    <MiniAppErrorBoundary key={instanceKey} appName={app.name}>
      <PluginFrame
        retry={retry}
        item={app}
        partition={box?.partition}
        bundle={box?.bundle}
        reload={() => reload(++mountSeq)}
        launchState={launchState}
        requestConsent={requestConsent}
        requestConfirm={requestConfirm}
        requestOpenExternal={requestOpenExternal}
        requestHostAction={requestHostAction}
        onRuntimeError={(message) => setRuntimeError(message)}
        onTitleChange={(title) => setGuestTitle(title)}
        onCapsuleChange={(next) => setCapsule((prev) => (next ? { ...prev, ...next } : null))}
        onClose={() => {
          closeDrawer();
          navigate("/");
        }}
        onPermissionsChange={(snapshot) => setPermissionSnapshot(snapshot)}
        controllerRef={controllerRef}
      />
    </MiniAppErrorBoundary>
  );

  const IconComp = pluginIcon(app);
  const displayMode = app.displayMode ?? "standard";
  const isPinned = !sandbox && !!lobbyMeta.data?.favorites.includes(app.slug);

  const handleCloseApp = () => {
    closeDrawer();
    navigate("/");
  };

  const openChat = () => navigate("/chat");
  const togglePin = () => toggleFav.mutate({ appSlug: app.slug, pinned: !isPinned });

  const overlays = (
    <>
      {action ? (
        <section
          aria-label="宿主操作条"
          className="fixed bottom-4 left-1/2 z-50 w-[calc(100vw-2rem)] max-w-xl -translate-x-1/2"
        >
          <Card className="flex flex-wrap items-center gap-2 p-3">
            <div className="flex flex-wrap items-center gap-1.5 text-xs font-medium">
              <span>{app.name}</span>
              {sandbox ? <Badge variant="outline">开发沙盒</Badge> : null}
            </div>
            {action.request.kind === "pick" ? (
              <>
                <span className="text-xs">
                  小程序请求选择文件（单个上限 {Math.round(action.request.maxBytes / 1048576)} MiB）
                </span>
                <input
                  ref={fileInputRef}
                  type="file"
                  aria-label="选择文件"
                  className="hidden"
                  multiple={action.request.multiple}
                  accept={action.request.accept?.join(",")}
                  onChange={handleFileInputChange}
                />
                <Button type="button" onClick={() => fileInputRef.current?.click()}>
                  选择文件
                </Button>
                <Button type="button" variant="outline" onClick={() => action.finish(null)}>
                  取消
                </Button>
              </>
            ) : action.request.kind === "saveHandle" ? (
              <>
                <span className="max-w-64 truncate text-xs">
                  小程序请求保存文件：{action.request.name}
                </span>
                <Button
                  type="button"
                  onClick={() => {
                    const payload = action.request;
                    if (payload.kind !== "saveHandle") return;
                    const blob = new Blob([copyArrayBuffer(payload.bytes)], {
                      type: payload.mimeType,
                    });
                    if (typeof URL.createObjectURL === "function") {
                      const url = URL.createObjectURL(blob);
                      const anchor = document.createElement("a");
                      anchor.href = url;
                      anchor.download = payload.name;
                      document.body.append(anchor);
                      anchor.click();
                      anchor.remove();
                      window.setTimeout(() => {
                        if (typeof URL.revokeObjectURL === "function") URL.revokeObjectURL(url);
                      }, 0);
                    }
                    action.finish({ kind: "saveHandle", confirmed: true });
                  }}
                >
                  保存文件
                </Button>
                <Button type="button" variant="outline" onClick={() => action.finish(null)}>
                  取消
                </Button>
              </>
            ) : (
              <>
                <span className="max-w-72 truncate text-xs">
                  小程序请求写入剪贴板：
                  <span className="font-mono">{action.request.text.slice(0, 80)}</span>
                </span>
                <Button
                  type="button"
                  onClick={() => {
                    const payload = action.request;
                    if (payload.kind !== "clipboardWrite") return;
                    if (!navigator.clipboard?.writeText) {
                      action.finish(null);
                      return;
                    }
                    void navigator.clipboard.writeText(payload.text).then(
                      () => action.finish({ kind: "clipboardWrite", confirmed: true }),
                      () => action.finish(null),
                    );
                  }}
                >
                  写入剪贴板
                </Button>
                <Button type="button" variant="outline" onClick={() => action.finish(null)}>
                  取消
                </Button>
              </>
            )}
          </Card>
        </section>
      ) : null}

      {modal?.kind === "consent" ? (
        <ConsentDialog
          open
          mode={modal.model.mode}
          appName={app.name}
          appVersion={app.version}
          sandbox={sandbox}
          provenance={modal.model.provenance}
          net={modal.model.net}
          commands={modal.model.commands}
          onDecision={(decision) => modal.resolve(decision)}
          onOpenChange={(open) => {
            if (!open) modal.resolve("revoked");
          }}
        />
      ) : null}

      {modal?.kind === "confirm" ? (
        <Dialog
          open
          modalType="alert"
          onOpenChange={(_event, data) => {
            if (!data.open) modal.resolve(false);
          }}
        >
          <DialogContent>
            <DialogTitle>
              <span className="flex flex-wrap items-center gap-1.5">
                <span>{app.name}</span>
                {sandbox ? <Badge variant="outline">开发沙盒</Badge> : null}
              </span>
              <span className="mt-1 block text-sm font-medium">{modal.options.title}</span>
            </DialogTitle>
            <DialogDescription>
              <div className="space-y-2 text-sm">
                <p>{modal.options.body}</p>
              </div>
            </DialogDescription>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => modal.resolve(false)}>
                {modal.options.cancelLabel}
              </Button>
              <Button
                type="button"
                variant={modal.options.destructive ? "destructive" : "default"}
                onClick={() => modal.resolve(true)}
              >
                {modal.options.confirmLabel}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      ) : null}

      {modal?.kind === "external" ? (
        <Dialog
          open
          modalType="alert"
          onOpenChange={(_event, data) => {
            if (!data.open) modal.resolve(false);
          }}
        >
          <DialogContent>
            <DialogTitle>
              <span className="flex flex-wrap items-center gap-1.5">
                <span>{app.name}</span>
                {sandbox ? <Badge variant="outline">开发沙盒</Badge> : null}
              </span>
              <span className="mt-1 block text-sm font-medium">确认打开外部链接</span>
            </DialogTitle>
            <DialogDescription>
              <div className="space-y-2 text-sm">
                <p>小程序请求打开以下外部链接：</p>
                <div className="break-all font-mono text-xs">{modal.hostname}</div>
                <div className="break-all font-mono text-xs text-muted-foreground">{modal.url}</div>
              </div>
            </DialogDescription>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => modal.resolve(false)}>
                取消
              </Button>
              <Button
                type="button"
                onClick={() => {
                  if (modalRef.current !== modal) return;
                  window.open(modal.url, "_blank", "noopener,noreferrer");
                  modal.resolve(true);
                }}
              >
                打开链接
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      ) : null}

      {modal?.kind === "permissions" ? (
        <Dialog
          open
          onOpenChange={(_event, data) => {
            if (!data.open) closePermissionsPanel();
          }}
        >
          <DialogContent>
            <DialogTitle>应用权限</DialogTitle>
            <DialogDescription>
              <div className="max-h-96 space-y-4 overflow-y-auto pr-1 text-sm">
                <section className="space-y-1 rounded-md border border-border p-3">
                  <h3 className="text-sm font-medium">网络出口授权</h3>
                  <p className="text-xs text-muted-foreground">
                    状态：{consentStatusLabel(permissionSnapshot.net.decision)}
                  </p>
                  <p className="break-all font-mono text-xs text-muted-foreground">
                    策略摘要：
                    {permissionSnapshot.net.policyHash
                      ? permissionSnapshot.net.policyHash.slice(0, 12)
                      : "未计算"}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    声明端点数量：{permissionSnapshot.net.endpointCount}
                  </p>
                  <Button
                    type="button"
                    variant="destructive"
                    disabled={!permissionSnapshot.net.granted}
                    onClick={() => controllerRef.current?.revokeConsent("net")}
                  >
                    撤销网络授权
                  </Button>
                </section>

                <section className="space-y-1 rounded-md border border-border p-3">
                  <h3 className="text-sm font-medium">计算命令授权</h3>
                  <p className="text-xs text-muted-foreground">
                    状态：{consentStatusLabel(permissionSnapshot.commands.decision)}
                  </p>
                  <p className="break-all font-mono text-xs text-muted-foreground">
                    策略摘要：
                    {permissionSnapshot.commands.policyHash
                      ? permissionSnapshot.commands.policyHash.slice(0, 12)
                      : "未计算"}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    声明命令数量：{permissionSnapshot.commands.commandCount} · WASI：
                    {permissionSnapshot.commands.wasiVersion}
                  </p>
                  <Button
                    type="button"
                    variant="destructive"
                    disabled={!permissionSnapshot.commands.granted}
                    onClick={() => controllerRef.current?.revokeConsent("commands")}
                  >
                    撤销命令授权
                  </Button>
                </section>

                <section className="space-y-2 rounded-md border border-border p-3">
                  <h3 className="text-sm font-medium">最近出口审计</h3>
                  {permissionSnapshot.audit.length === 0 ? (
                    <p className="text-xs text-muted-foreground">暂无出口审计记录</p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-border">
                            <th className="p-1.5 font-medium">时间</th>
                            <th className="p-1.5 font-medium">端点</th>
                            <th className="p-1.5 font-medium">方法</th>
                            <th className="p-1.5 font-medium">状态</th>
                            <th className="p-1.5 font-medium">耗时</th>
                            <th className="p-1.5 font-medium">结果</th>
                          </tr>
                        </thead>
                        <tbody>
                          {permissionSnapshot.audit.slice(0, 20).map((entry) => (
                            <tr key={entry.id} className="border-b border-border last:border-0">
                              <td className="whitespace-nowrap p-1.5 font-mono">
                                {entry.createdAt.slice(11, 19)}
                              </td>
                              <td className="p-1.5">
                                <div className="font-mono">{entry.endpointId}</div>
                                <div className="break-all text-muted-foreground">
                                  {entry.origin}
                                </div>
                              </td>
                              <td className="p-1.5 font-mono">{entry.method}</td>
                              <td className="p-1.5 font-mono">
                                {entry.statusCode === null ? "-" : entry.statusCode}
                              </td>
                              <td className="whitespace-nowrap p-1.5 font-mono">
                                {entry.durationMs} ms
                              </td>
                              <td className="break-all p-1.5 font-mono">{entry.outcome}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>
              </div>
            </DialogDescription>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={closePermissionsPanel}>
                关闭
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      ) : null}
    </>
  );

  if (displayMode === "immersive") {
    // 统一安全区坐标原点（视口顶部 0px）：胶囊与业务控件共用同一 env(safe-area-inset-top) 偏移，杜绝遗漏或重复叠加
    const immersiveVars = {
      "--dh-safe-top": "env(safe-area-inset-top, 0px)",
      "--dh-safe-right": "env(safe-area-inset-right, 0px)",
      "--dh-safe-bottom": "env(safe-area-inset-bottom, 0px)",
      "--dh-capsule-safe-top": "calc(env(safe-area-inset-top, 0px) + 52px)",
      "--dh-capsule-safe-right": "calc(env(safe-area-inset-right, 0px) + 184px)",
    } as CSSProperties;

    return (
      <>
        <div style={immersiveVars} className="relative h-dvh w-full bg-background text-foreground">
          <div
            style={{
              top: "calc(env(safe-area-inset-top, 0px) + 10px)",
              left: "calc(env(safe-area-inset-left, 0px) + 16px)",
            }}
            className="pointer-events-none fixed z-40 flex max-w-[58vw] items-center gap-2 rounded-full bg-card/92 px-3 py-1.5 shadow-[var(--shadow-capsule)] backdrop-blur-md"
          >
            <span className="truncate text-sm font-medium">{app.name}</span>
            {guestTitle ? (
              <span className="truncate text-xs text-muted-foreground">{guestTitle}</span>
            ) : null}
          </div>
          <div
            style={{
              top: "calc(env(safe-area-inset-top, 0px) + 10px)",
              right: "calc(env(safe-area-inset-right, 0px) + 16px)",
            }}
            className="fixed z-40"
          >
            <HostCapsuleBar
              sandbox={sandbox}
              isPinned={isPinned}
              capsule={capsule}
              onOpenChat={openChat}
              onOpenPermissions={openPermissionsPanel}
              onTogglePin={togglePin}
              onCloseApp={handleCloseApp}
            />
          </div>

          {sandbox && <Badge className="fixed left-3 bottom-3 z-40">开发沙盒</Badge>}
          {frame}
        </div>
        {overlays}
      </>
    );
  }

  return (
    <>
      <div className="flex min-h-dvh flex-col bg-background text-foreground">
        <header className="sticky top-0 z-30 border-b border-border bg-card/86 pt-[env(safe-area-inset-top,0px)] backdrop-blur-md">
          <div className="mx-auto flex h-13 max-w-6xl items-center justify-between gap-3 px-4">
            <div className="flex min-w-0 items-center gap-2.5">
              <AppIconContainer preset={app.accentPreset} isDark={isDark} compact>
                <IconComp size={16} />
              </AppIconContainer>
              <div className="flex min-w-0 items-center gap-2">
                <h1 className="truncate text-sm font-semibold tracking-[-0.012em]">{app.name}</h1>
                {guestTitle ? (
                  <span className="truncate text-xs text-muted-foreground">{guestTitle}</span>
                ) : null}
                <Badge mono className="hidden sm:inline-flex">
                  RM-{app.roomCode}
                </Badge>
              </div>
            </div>

            <HostCapsuleBar
              sandbox={sandbox}
              isPinned={isPinned}
              capsule={capsule}
              onOpenChat={openChat}
              onOpenPermissions={openPermissionsPanel}
              onTogglePin={togglePin}
              onCloseApp={handleCloseApp}
            />
          </div>
        </header>

        <main className="mx-auto h-[calc(100dvh-56px)] w-full max-w-5xl p-4 pb-[calc(env(safe-area-inset-bottom,0px)+1.5rem)] sm:p-6">
          {sandbox && <Badge className="fixed left-3 bottom-3 z-40">开发沙盒</Badge>}
          {frame}
        </main>
      </div>
      {overlays}
    </>
  );
}
