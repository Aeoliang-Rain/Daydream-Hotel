import { resolveApiUrl, useCurrentUser, useMembers } from "@daydream/sdk/host";
import { Badge, Card, DaydreamBrandIcon } from "@daydream/ui";
import {
  PulseRegular as Activity,
  ChevronRightRegular as ChevronRight,
  AppsRegular as LayoutGrid,
  ChatMultipleRegular as MessagesSquare,
  ShieldCheckmarkRegular as ShieldCheck,
  PersonRegular as UserRound,
} from "@fluentui/react-icons";
import type { ReactNode } from "react";
import { useLocation, useNavigate } from "react-router";
import { MemberAvatar } from "./MemberAvatar.js";
import { ThemeMenu } from "./ThemeMenu.js";
import { formatRelativeTime, useActivityFeedQuery } from "./queries.js";
import { useRegistry } from "./registry.js";

const NAV_ITEMS = [
  { path: "/", label: "灵感大堂", icon: LayoutGrid },
  { path: "/chat", label: "加密公屏", icon: MessagesSquare },
  { path: "/feed", label: "共创动态", icon: Activity },
  { path: "/account", label: "成员与设置", icon: UserRound },
] as const;

export function HostLayout({ children }: { children: ReactNode }) {
  const me = useCurrentUser();
  const { members } = useMembers();
  const location = useLocation();
  const registry = useRegistry();
  const getMiniAppBySlug = (slug: string) => registry.data?.plugins.find((p) => p.slug === slug);
  const navigate = useNavigate();

  const isPreview = import.meta.env.VITE_APP_CHANNEL === "preview";
  const isChatRoute = location.pathname === "/chat";
  const feedQuery = useActivityFeedQuery(6);
  const recentFeed = feedQuery.data?.pages[0]?.data ?? [];
  const isLobbyRoute = location.pathname === "/";

  return (
    <div className="flex min-h-dvh flex-col overflow-x-clip bg-background text-foreground md:flex-row">
      {/* 移动端顶部 52px 毛玻璃品牌栏（< 768px） */}
      <header className="sticky top-0 z-30 flex min-h-13 items-center justify-between gap-2 border-b border-border bg-card/85 px-4 pt-[env(safe-area-inset-top,0px)] backdrop-blur-md md:hidden">
        <div className="flex min-w-0 items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-primary text-primary-foreground">
            <DaydreamBrandIcon size={16} />
          </div>
          <div className="min-w-0">
            <div className="flex min-w-0 items-center gap-1.5">
              <span className="truncate text-sm font-semibold leading-none tracking-[-0.015em]">
                Daydream Hotel
              </span>
              {isPreview && <Badge variant="accent">Preview</Badge>}
            </div>
            <div className="mt-1 truncate text-xs leading-none text-muted-foreground">
              创意小程序宿主
            </div>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <ThemeMenu compact />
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
        </div>
      </header>

      {/* 桌面与平板左侧 224px 导航侧栏（>= 768px） */}
      <aside className="hidden w-56 shrink-0 flex-col justify-between border-r border-border bg-card p-4 md:sticky md:top-0 md:flex md:h-dvh">
        <div className="space-y-5">
          <div className="flex min-w-0 items-center gap-2.5 px-1">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-primary text-primary-foreground">
              <DaydreamBrandIcon size={16} />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex min-w-0 items-center gap-1.5">
                <span className="truncate text-sm font-semibold tracking-[-0.015em]">
                  Daydream Hotel
                </span>
                {isPreview && <Badge variant="accent">Preview</Badge>}
              </div>
              <div className="truncate text-xs text-muted-foreground">自托管小程序平台</div>
            </div>
          </div>

          <nav className="space-y-1">
            {NAV_ITEMS.map((item) => {
              const IconComp = item.icon;
              const active = location.pathname === item.path;
              return (
                <button
                  key={item.path}
                  type="button"
                  onClick={() => navigate(item.path)}
                  aria-current={active ? "page" : undefined}
                  className={`relative flex h-10 w-full items-center gap-2.5 rounded-md px-3 text-left text-xs transition-colors cursor-pointer ${
                    active
                      ? "bg-secondary text-foreground font-semibold"
                      : "font-medium text-muted-foreground hover:bg-secondary/60 hover:text-foreground"
                  }`}
                >
                  {active && (
                    <span
                      aria-hidden="true"
                      className="pointer-events-none absolute left-0 top-1/2 h-5 w-1 -translate-y-1/2 rounded-full bg-primary"
                    />
                  )}
                  <IconComp width={16} height={16} />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="space-y-3 border-t border-border pt-3">
          <ThemeMenu />

          <div className="flex items-center justify-between gap-2 px-1">
            <button
              type="button"
              onClick={() => navigate("/account")}
              className="flex min-w-0 items-center gap-2.5 rounded-md p-1 text-left transition-colors hover:bg-secondary cursor-pointer"
            >
              <MemberAvatar
                displayName={me.displayName}
                avatarUrl={me.avatarUrl ? resolveApiUrl(me.avatarUrl) : null}
                size="sm"
              />
              <div className="min-w-0">
                <div className="truncate text-xs font-medium text-foreground">{me.displayName}</div>
                <div className="truncate text-xs text-muted-foreground tabular-nums">
                  {members.length || 1} 位成员
                </div>
              </div>
            </button>
            <span className="shrink-0 text-muted-foreground" title="成员鉴权已开启">
              <ShieldCheck width={15} height={15} />
            </span>
          </div>
        </div>
      </aside>

      {/* 中央主舞台：公屏路由使用全高弹性舞台，其余路由保留舒适留白 */}
      <main
        className={
          isChatRoute
            ? "flex flex-col h-[calc(100dvh-52px)] md:h-dvh p-0 min-h-0 min-w-0 flex-1 overflow-y-auto pb-20 md:pb-0"
            : "min-w-0 flex-1 p-4 pb-24 md:p-6 md:pb-6"
        }
      >
        {children}
      </main>

      {/* 桌面宽屏右侧 256px 最近共创动态栏（>= 1024px 且位于大堂页） */}
      {isLobbyRoute && (
        <aside className="hidden w-64 shrink-0 flex-col gap-3 border-l border-border bg-card p-4 lg:sticky lg:top-0 lg:flex lg:h-dvh lg:overflow-y-auto">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-foreground">最近共创动态</span>
            <button
              type="button"
              onClick={() => navigate("/feed")}
              className="inline-flex items-center gap-0.5 rounded-md px-1 py-0.5 text-xs text-muted-foreground transition-colors hover:text-foreground cursor-pointer"
            >
              <span>全部</span>
              <ChevronRight width={13} height={13} />
            </button>
          </div>

          {recentFeed.length === 0 ? (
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

      {/* 移动端底部固定 TabBar（触控高度 >= 48px + 底部安全区） */}
      <nav
        aria-label="主导航"
        className="fixed inset-x-0 bottom-0 z-30 grid min-h-12 grid-cols-4 border-t border-border bg-card/90 px-2 pb-[env(safe-area-inset-bottom,0px)] pt-1 backdrop-blur-md md:hidden"
      >
        {NAV_ITEMS.map((item) => {
          const IconComp = item.icon;
          const active = location.pathname === item.path;
          return (
            <button
              key={item.path}
              type="button"
              onClick={() => navigate(item.path)}
              aria-current={active ? "page" : undefined}
              className={`flex min-h-12 flex-col items-center justify-center gap-1 px-1 text-xs font-medium transition-colors cursor-pointer ${
                active ? "text-accent" : "text-muted-foreground"
              }`}
            >
              <IconComp width={18} height={18} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>
    </div>
  );
}
