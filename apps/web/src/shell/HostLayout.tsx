import { resolveApiUrl, useCurrentUser } from "@daydream/sdk/host";
import { Card } from "@daydream/ui";
import { ChevronRightRegular as ChevronRight } from "@fluentui/react-icons";
import { type ReactNode, useEffect, useState } from "react";
import { useLocation, useNavigate } from "react-router";
import { AppMenuProviderState, HotelBrand, Navigation, useAppMenu } from "./AppMenuDrawer.js";
import { BackgroundAudioBar } from "./BackgroundAudioBar.js";
import { MemberAvatar } from "./MemberAvatar.js";
import { formatRelativeTime, useActivityFeedQuery } from "./queries.js";
import { useRegistry } from "./registry.js";

function HostLayoutView({ children }: { children: ReactNode }) {
  const me = useCurrentUser();
  const location = useLocation();
  const registry = useRegistry();
  const getMiniAppBySlug = (slug: string) => registry.data?.plugins.find((p) => p.slug === slug);
  const navigate = useNavigate();
  const menu = useAppMenu();

  const isChatRoute = location.pathname === "/chat";
  const isLobbyRoute = location.pathname === "/";
  const [isXlViewport, setIsXlViewport] = useState(
    () =>
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(min-width: 80rem)").matches,
  );
  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const media = window.matchMedia("(min-width: 80rem)");
    const update = () => setIsXlViewport(media.matches);
    update();
    media.addEventListener?.("change", update);
    return () => media.removeEventListener?.("change", update);
  }, []);
  const feedQuery = useActivityFeedQuery(6, { enabled: isLobbyRoute && isXlViewport });
  const recentFeed = feedQuery.data?.pages[0]?.data ?? [];

  return (
    <div className="dh-shell flex h-dvh flex-col overflow-hidden bg-background text-foreground md:flex-row">
      {/* 移动端顶部品牌栏（< 768px）；公屏路由由 ChatView 自带头部，避免重复标题 */}
      {!isChatRoute && (
        <header className="sticky top-0 z-30 flex min-h-13 shrink-0 items-center justify-between gap-2 border-b border-border bg-card/85 px-3 pt-[env(safe-area-inset-top,0px)] backdrop-blur-md md:hidden">
          <button
            type="button"
            onClick={() => menu?.openMenu()}
            aria-label="打开导航菜单"
            aria-haspopup="dialog"
            className="dh-brand flex min-h-11 min-w-0 items-center gap-2 text-left"
          >
            <HotelBrand />
          </button>

          <button
            type="button"
            onClick={() => navigate("/account")}
            aria-label="打开成员设置"
            className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-full transition-colors hover:bg-secondary cursor-pointer"
          >
            <MemberAvatar
              displayName={me.displayName}
              avatarUrl={me.avatarUrl ? resolveApiUrl(me.avatarUrl) : null}
              size="sm"
            />
          </button>
        </header>
      )}

      <aside className="dh-rail hidden shrink-0 flex-col border-r border-border bg-card md:flex">
        <HotelBrand />
        <Navigation />
      </aside>

      <main
        id="workspace"
        tabIndex={-1}
        className={
          isChatRoute
            ? "flex h-dvh min-h-0 min-w-0 flex-1 flex-col overflow-hidden p-0"
            : "dh-content min-h-0 min-w-0 flex-1 overflow-y-auto"
        }
      >
        <BackgroundAudioBar />
        {children}
      </main>

      {isLobbyRoute && (
        <aside className="dh-recent hidden w-64 shrink-0 flex-col gap-3 border-l border-border bg-card p-4 xl:sticky xl:top-0 xl:flex xl:h-dvh xl:overflow-y-auto">
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-semibold text-foreground">最近共创动态</span>
            <button
              type="button"
              onClick={() => navigate("/feed")}
              className="inline-flex min-h-9 items-center gap-0.5 rounded-md px-2 text-sm text-muted-foreground transition-colors hover:text-foreground cursor-pointer"
            >
              <span>全部</span>
              <ChevronRight width={13} height={13} />
            </button>
          </div>

          {feedQuery.isPending ? (
            <output>正在加载动态…</output>
          ) : feedQuery.isError && !recentFeed.length ? (
            <button
              type="button"
              className="min-h-11 text-sm text-accent"
              onClick={() => void feedQuery.refetch()}
            >
              动态加载失败，重试
            </button>
          ) : recentFeed.length === 0 ? (
            <Card className="p-3 text-xs text-muted-foreground">暂无最新动态</Card>
          ) : (
            <div className="space-y-2.5">
              {recentFeed.map((evt) => {
                const appInfo = getMiniAppBySlug(evt.appSlug);
                return (
                  <Card key={evt.id} className="min-w-0 p-0">
                    <button
                      type="button"
                      onClick={() => navigate(`/app/${evt.appSlug}`)}
                      className="w-full space-y-1.5 rounded-lg p-3 text-left text-xs transition-colors hover:bg-secondary cursor-pointer"
                    >
                      <span className="flex items-center justify-between gap-2">
                        <span className="truncate font-medium text-foreground">
                          {evt.actor.displayName}
                        </span>
                        <span className="shrink-0 text-muted-foreground tabular-nums">
                          {formatRelativeTime(evt.createdAt)}
                        </span>
                      </span>
                      <span className="block truncate font-medium text-accent">
                        {appInfo ? appInfo.name : evt.appSlug}
                      </span>
                      <span className="line-clamp-2 block leading-relaxed text-muted-foreground">
                        {evt.summary}
                      </span>
                    </button>
                  </Card>
                );
              })}
            </div>
          )}
        </aside>
      )}
    </div>
  );
}

export function HostLayout({ children }: { children: ReactNode }) {
  return (
    <AppMenuProviderState>
      <HostLayoutView>{children}</HostLayoutView>
    </AppMenuProviderState>
  );
}
