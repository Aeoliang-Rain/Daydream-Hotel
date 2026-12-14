import type { SocialSummaryDto } from "@daydream/contracts";
import { apiFetch, currentSession, scopeHeaders, useCurrentUser } from "@daydream/sdk/host";
import { AppIconContainer, Badge, Button, Card, Skeleton } from "@daydream/ui";
import {
  ArrowLeftRegular as ArrowLeft,
  BookmarkRegular as Bookmark,
  CompassNorthwestRegular as Compass,
  ChatRegular as MessageCircle,
  DismissRegular as X,
} from "@fluentui/react-icons";
import { useQuery } from "@tanstack/react-query";
import { type CSSProperties, useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router";
import { useSearchParams } from "react-router";
import { PluginFrame } from "./PluginFrame.js";
import { ThemeMenu } from "./ThemeMenu.js";
import { pluginIcon, useLocal, useRegistry } from "./registry.js";
let mountSeq = 0;
import { MiniAppErrorBoundary } from "./MiniAppErrorBoundary.js";
import { SocialDrawer } from "./SocialDrawer.js";
import { useLobbyMetaQuery, useToggleFavoriteMutation } from "./queries.js";
import { useShellStore } from "./store.js";

/**
 * 32px 标准高度三段式宿主胶囊栏（DH-SPEC-01 section 6.3）：
 * [评论互动抽屉] | [常用收藏] | [关闭返回大堂]
 */
function HostCapsuleBar({
  commentCount,
  isPinned,
  drawerActive,
  onToggleDrawer,
  onTogglePin,
  sandbox,
  onCloseApp,
}: {
  commentCount: number;
  isPinned: boolean;
  drawerActive: boolean;
  onToggleDrawer: () => void;
  sandbox: boolean;
  onTogglePin: () => void;
  onCloseApp: () => void;
}) {
  return (
    <div
      role="toolbar"
      aria-label="小程序宿主胶囊栏"
      className="inline-flex h-8 shrink-0 items-center rounded-full bg-card/92 px-1 shadow-[var(--shadow-capsule)] backdrop-blur-md"
    >
      <ThemeMenu compact />
      <button
        type="button"
        onClick={onToggleDrawer}
        aria-label="展开或收起评论与表态抽屉"
        className={`inline-flex h-7 items-center gap-1.5 rounded-full px-2.5 text-xs font-medium tabular-nums transition-colors cursor-pointer ${
          drawerActive ? "bg-accent/14 text-accent" : "text-foreground hover:bg-secondary"
        }`}
      >
        <MessageCircle width={14} height={14} />
        <span>{commentCount}</span>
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
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const sandbox = params.has("sandbox");
  const user = useCurrentUser();
  const registry = useRegistry();
  const local = useLocal();
  const box = sandbox && local.enabled ? local.boxes.find((b) => b.item.slug === slug) : undefined;
  const app = sandbox ? box?.item : registry.data?.plugins.find((p) => p.slug === slug);
  const bound = box?.partition.partitionKey ?? slug;
  const generation = box?.partition.generation;
  const [seq, reload] = useState(() => ++mountSeq);
  const retry = useMemo(
    () => ({ identity: [slug, seq, user.id, sandbox].join(":"), used: false }),
    [slug, seq, user.id, sandbox],
  );
  const summary = useQuery({
    queryKey: ["daydream", "social-summary", bound, "root", generation],
    enabled: !!box && !box.clear && !box.partition.pendingDeletes,
    queryFn: ({ signal }) =>
      apiFetch<SocialSummaryDto>(`/api/v1/social/apps/${bound}/summary?targetKey=root`, {
        signal,
        headers: scopeHeaders({ callerScope: bound, sandboxGeneration: generation }),
      }),
  });

  const { theme, drawerOpen, drawerTargetKey, drawerTitle, closeDrawer, toggleRootDrawer } =
    useShellStore();
  const isDark = theme === "dark";

  const lobbyMeta = useLobbyMetaQuery();
  const toggleFav = useToggleFavoriteMutation();

  useEffect(() => {
    if (bound && (generation === undefined || generation > 0)) {
      closeDrawer();
    }
  }, [bound, generation, closeDrawer]);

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
  const frame = (
    <MiniAppErrorBoundary key={instanceKey} appName={app.name}>
      <PluginFrame
        retry={retry}
        item={app}
        partition={box?.partition}
        bundle={box?.bundle}
        reload={() => reload(++mountSeq)}
      />
    </MiniAppErrorBoundary>
  );

  const IconComp = pluginIcon(app);
  const displayMode = app.displayMode ?? "standard";
  const isPinned = !sandbox && !!lobbyMeta.data?.favorites.includes(app.slug);
  const commentCount = sandbox
    ? (summary.data?.comments.length ?? 0)
    : (lobbyMeta.data?.apps[app.slug]?.commentCount ?? 0);

  const handleCloseApp = () => {
    closeDrawer();
    navigate("/");
  };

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
              right: "calc(env(safe-area-inset-right, 0px) + 16px)",
            }}
            className="fixed z-40"
          >
            <HostCapsuleBar
              sandbox={sandbox}
              commentCount={commentCount}
              isPinned={isPinned}
              drawerActive={drawerOpen}
              onToggleDrawer={toggleRootDrawer}
              onTogglePin={() => toggleFav.mutate({ appSlug: app.slug, pinned: !isPinned })}
              onCloseApp={handleCloseApp}
            />
          </div>

          {sandbox && <Badge className="fixed left-3 bottom-3 z-40">开发沙盒</Badge>}
          {frame}

          <SocialDrawer
            open={drawerOpen}
            key={instanceKey}
            appSlug={bound}
            generation={generation}
            appName={app.name}
            targetKey={drawerTargetKey}
            targetTitle={drawerTitle}
            onClose={closeDrawer}
          />
        </div>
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
                <Badge mono className="hidden sm:inline-flex">
                  RM-{app.roomCode}
                </Badge>
              </div>
            </div>

            <HostCapsuleBar
              sandbox={sandbox}
              commentCount={commentCount}
              isPinned={isPinned}
              drawerActive={drawerOpen}
              onToggleDrawer={toggleRootDrawer}
              onTogglePin={() => toggleFav.mutate({ appSlug: app.slug, pinned: !isPinned })}
              onCloseApp={handleCloseApp}
            />
          </div>
        </header>

        <main className="mx-auto h-[calc(100dvh-56px)] w-full max-w-5xl p-4 pb-[calc(env(safe-area-inset-bottom,0px)+1.5rem)] sm:p-6">
          {sandbox && <Badge className="fixed left-3 bottom-3 z-40">开发沙盒</Badge>}
          {frame}
        </main>

        <SocialDrawer
          open={drawerOpen}
          key={instanceKey}
          appSlug={bound}
          generation={generation}
          appName={app.name}
          targetKey={drawerTargetKey}
          targetTitle={drawerTitle}
          onClose={closeDrawer}
        />
      </div>
    </>
  );
}
