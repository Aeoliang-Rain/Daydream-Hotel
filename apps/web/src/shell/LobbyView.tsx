import { REACTION_LABELS, REACTION_TYPES } from "@daydream/contracts";
import { AppIconContainer, Badge, Card, Input, ReactionSvgIcon, Skeleton } from "@daydream/ui";
import {
  ArrowUpRightRegular as ArrowUpRight,
  BookmarkRegular as Bookmark,
  CompassNorthwestRegular as Compass,
  ChatRegular as MessageCircle,
  SearchRegular as Search,
} from "@fluentui/react-icons";
import { useNavigate } from "react-router";
import { currentGrants, grantCapabilities } from "./catalog.js";
import {
  useLobbyMetaQuery,
  useToggleFavoriteMutation,
  useToggleRootReactionMutation,
} from "./queries.js";
import { pluginIcon, useLocal, useRegistry } from "./registry.js";
import { useShellStore } from "./store.js";

export function LobbyView() {
  const registry = useRegistry();
  const MINIAPP_LIST = registry.data?.plugins ?? [];
  const local = useLocal();
  const navigate = useNavigate();
  const { theme, lobbyFilter, searchQuery, setLobbyFilter, setSearchQuery } = useShellStore();
  const isDark = theme === "dark";

  const lobbyMeta = useLobbyMetaQuery();
  const toggleFav = useToggleFavoriteMutation();
  const toggleReaction = useToggleRootReactionMutation();

  const favorites = lobbyMeta.data?.favorites ?? [];
  const appsMeta = lobbyMeta.data?.apps ?? {};

  const filteredApps = MINIAPP_LIST.filter((app) => {
    if (lobbyFilter === "pinned" && !favorites.includes(app.slug)) {
      return false;
    }
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      app.name.toLowerCase().includes(q) ||
      app.description.toLowerCase().includes(q) ||
      app.category.toLowerCase().includes(q) ||
      app.author.toLowerCase().includes(q) ||
      app.roomCode.toLowerCase().includes(q)
    );
  });

  // 在“常用”视图中按用户收藏顺序排序
  const orderedApps =
    lobbyFilter === "pinned"
      ? [...filteredApps].sort((a, b) => favorites.indexOf(a.slug) - favorites.indexOf(b.slug))
      : filteredApps;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-[-0.020em]">灵感大堂</h1>
          <p className="mt-0.5 text-xs text-muted-foreground tabular-nums">
            共收录 {MINIAPP_LIST.length} 个创意小程序 · 点击卡片直接进入房间
          </p>
        </div>

        <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
          <div className="relative min-w-48 flex-1 sm:w-56">
            <Search
              width={15}
              height={15}
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground"
            />
            <Input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="搜索小程序、门牌或作者..."
              className="h-11 pl-9 text-xs sm:h-10"
            />
          </div>

          <div className="inline-flex h-11 items-center gap-1 rounded-md border border-border bg-secondary p-1 sm:h-10">
            <button
              type="button"
              onClick={() => setLobbyFilter("all")}
              className={`min-h-9 rounded-md px-3 text-xs font-medium transition-colors cursor-pointer sm:min-h-8 ${
                lobbyFilter === "all"
                  ? "bg-card text-foreground shadow-xs"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              全部
            </button>
            <button
              type="button"
              onClick={() => setLobbyFilter("pinned")}
              className={`min-h-9 rounded-md px-3 text-xs font-medium tabular-nums transition-colors cursor-pointer sm:min-h-8 ${
                lobbyFilter === "pinned"
                  ? "bg-card text-foreground shadow-xs"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              常用 ({favorites.length})
            </button>
          </div>
        </div>
      </div>

      {local.enabled &&
        local.boxes.map((b) => (
          <button
            type="button"
            key={b.item.slug}
            disabled={!!b.clear || !!b.partition.pendingDeletes}
            className="rounded-lg bg-secondary px-4 py-3 text-sm font-medium"
            onClick={() => navigate(`/app/${b.item.slug}?sandbox=1`)}
          >
            开发沙盒 · {b.item.name}
          </button>
        ))}
      {registry.isError ? (
        <button type="button" onClick={() => registry.refetch()}>
          清单加载失败，点击重试
        </button>
      ) : registry.isLoading || lobbyMeta.isLoading ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <Skeleton className="h-44 w-full" />
          <Skeleton className="h-44 w-full" />
          <Skeleton className="h-44 w-full" />
          <Skeleton className="h-44 w-full" />
        </div>
      ) : orderedApps.length === 0 ? (
        <Card className="flex flex-col items-center justify-center gap-2.5 p-10 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-secondary text-muted-foreground">
            <Compass width={24} height={24} />
          </div>
          <p className="text-sm font-medium">
            {MINIAPP_LIST.length ? "未找到匹配的小程序" : "暂时没有上架的房间"}
          </p>
          <p className="text-xs text-muted-foreground">
            {MINIAPP_LIST.length
              ? "尝试清空搜索关键词，或切回「全部」小程序列表"
              : "可在成员与设置中导入本地调试包"}
          </p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {orderedApps.map((app) => {
            const IconComp = pluginIcon(app);
            const isPinned = favorites.includes(app.slug);
            const social = appsMeta[app.slug];
            const commentCount = social?.commentCount ?? 0;

            return (
              <Card
                key={app.slug}
                aria-disabled={app.disabled}
                onClick={() => !app.disabled && navigate(`/app/${app.slug}`)}
                className="group flex cursor-pointer flex-col justify-between gap-4 p-4 hover:shadow-[var(--shadow-card-hover)] sm:p-5"
              >
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-3">
                      <AppIconContainer preset={app.accentPreset} isDark={isDark}>
                        <IconComp size={20} />
                      </AppIconContainer>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <h2 className="truncate text-sm font-semibold tracking-[-0.012em]">
                            {app.name}
                          </h2>
                          {app.displayMode === "immersive" && <Badge variant="outline">沉浸</Badge>}
                        </div>
                        <div className="mt-0.5 flex items-center gap-1.5 text-xs text-muted-foreground">
                          <span>{app.author}</span>
                          <span>·</span>
                          <span>{app.category}</span>
                        </div>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      <Badge mono>RM-{app.roomCode}</Badge>
                      {/* 44x44px 透明点击热区扩展，阻止事件冒泡触发卡片跳转（DH-SPEC-01 section 6.2） */}
                      <button
                        type="button"
                        aria-label={isPinned ? `取消收藏 ${app.name}` : `收藏 ${app.name}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          toggleFav.mutate({ appSlug: app.slug, pinned: !isPinned });
                        }}
                        className={`-m-2 inline-flex h-11 w-11 items-center justify-center rounded-md transition-colors cursor-pointer ${
                          isPinned ? "text-accent" : "text-muted-foreground hover:text-foreground"
                        }`}
                      >
                        <Bookmark
                          width={15}
                          height={15}
                          fill={isPinned ? "currentColor" : "none"}
                        />
                      </button>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 text-xs empty:hidden">
                    {" "}
                    {app.disabledReason && <output>{app.disabledReason}</output>}
                    {[
                      ...app.summaryItem.capabilities.required,
                      ...app.summaryItem.capabilities.optional,
                    ]
                      .filter((c) => c === "wasi.compute" || c === "wasi.vfs")
                      .map((c) => {
                        const id = app.summaryItem.localAppUuid;
                        const selected = currentGrants(id).has(c);
                        return (
                          <button
                            type="button"
                            key={c}
                            className="rounded-lg border px-2 py-1"
                            aria-pressed={selected}
                            onClick={(e) => {
                              e.stopPropagation();
                              if (!e.nativeEvent.isTrusted) return;
                              const next = new Set(currentGrants(id));
                              if (selected) next.delete(c);
                              else next.add(c);
                              grantCapabilities(id, [...next]);
                              void registry.refetch();
                            }}
                          >
                            {selected ? "撤销" : "允许"}
                            {c === "wasi.compute" ? "计算" : "虚拟目录"}
                          </button>
                        );
                      })}
                  </div>
                  <p className="text-xs leading-relaxed text-muted-foreground">{app.description}</p>
                </div>

                <div className="flex items-center justify-between gap-2 border-t border-border pt-3">
                  <div className="flex flex-wrap items-center gap-2">
                    {REACTION_TYPES.map((type) => {
                      const count = social?.reactions.counts[type] ?? 0;
                      const active = social?.reactions.viewerReacted.includes(type) ?? false;
                      if (count === 0 && !active) return null;
                      return (
                        <button
                          key={type}
                          type="button"
                          title={REACTION_LABELS[type]}
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleReaction.mutate({ appSlug: app.slug, reactionType: type });
                          }}
                          className={`inline-flex h-7 items-center gap-1 rounded-full px-2.5 text-xs font-medium tabular-nums transition-colors cursor-pointer ${
                            active
                              ? "bg-accent/14 text-accent ring-1 ring-accent"
                              : "bg-secondary text-secondary-foreground hover:bg-secondary/80"
                          }`}
                        >
                          <ReactionSvgIcon type={type} size={13} />
                          <span>{count}</span>
                        </button>
                      );
                    })}

                    <span className="inline-flex h-7 items-center gap-1 px-1.5 text-xs text-muted-foreground tabular-nums">
                      <MessageCircle width={13} height={13} />
                      <span>{commentCount}</span>
                    </span>
                  </div>

                  <span className="inline-flex items-center gap-1 text-xs font-medium text-foreground">
                    <span>打开</span>
                    <ArrowUpRight width={14} height={14} />
                  </span>
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
