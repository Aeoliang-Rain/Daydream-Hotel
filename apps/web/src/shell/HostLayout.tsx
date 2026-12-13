import { resolveApiUrl, useCurrentUser, useMembers } from "@daydream/sdk/host";
import { Button, DaydreamBrandIcon } from "@daydream/ui";
import {
  Activity,
  ChevronRight,
  LayoutGrid,
  Moon,
  ShieldCheck,
  Sun,
  UserRound,
} from "lucide-react";
import type { ReactNode } from "react";
import { useLocation, useNavigate } from "react-router";
import { MemberAvatar } from "./MemberAvatar.js";
import { formatRelativeTime, useActivityFeedQuery } from "./queries.js";
import { useRegistry } from "./registry.js";
import { useShellStore } from "./store.js";

const NAV_ITEMS = [
  { path: "/", label: "灵感大堂", icon: LayoutGrid },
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
  const { theme, toggleTheme } = useShellStore();
  const feedQuery = useActivityFeedQuery(6);
  const recentFeed = feedQuery.data?.pages[0]?.data ?? [];
  const isLobbyRoute = location.pathname === "/";

  return (
    <div className="flex min-h-dvh flex-col bg-background text-foreground md:flex-row">
      {/* 移动端顶部 52px 毛玻璃品牌栏（< 768px） */}
      <header className="sticky top-0 z-30 flex min-h-13 items-center justify-between border-b border-border bg-card/85 px-4 pt-[env(safe-area-inset-top,0px)] backdrop-blur-md md:hidden">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary text-primary-foreground">
            <DaydreamBrandIcon size={16} />
          </div>
          <div>
            <div className="text-sm font-semibold leading-none tracking-[-0.015em]">
              Daydream Hotel
            </div>
            <div className="mt-1 text-xs leading-none text-muted-foreground">创意小程序宿主</div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={toggleTheme}
            aria-label={theme === "dark" ? "切换至浅色模式" : "切换至深色模式"}
          >
            {theme === "dark" ? (
              <Sun size={16} strokeWidth={1.75} />
            ) : (
              <Moon size={16} strokeWidth={1.75} />
            )}
          </Button>
          <button
            type="button"
            onClick={() => navigate("/account")}
            aria-label="打开成员设置"
            className="inline-flex h-11 w-11 items-center justify-center rounded-full cursor-pointer"
          >
            <MemberAvatar
              displayName={me.displayName}
              avatarUrl={me.avatarUrl ? resolveApiUrl(me.avatarUrl) : null}
              size="sm"
            />
          </button>
        </div>
      </header>

      {/* 桌面与平板左侧 224px (w-56) 导航侧栏（>= 768px） */}
      <aside className="hidden w-56 shrink-0 flex-col justify-between border-r border-border bg-card p-4 md:sticky md:top-0 md:flex md:h-dvh">
        <div className="space-y-5">
          <div className="flex items-center justify-between gap-2 px-1">
            <div className="flex min-w-0 items-center gap-2.5">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-primary text-primary-foreground">
                <DaydreamBrandIcon size={16} />
              </div>
              <div className="min-w-0">
                <div className="truncate text-sm font-semibold tracking-[-0.015em]">
                  Daydream Hotel
                </div>
                <div className="truncate text-xs text-muted-foreground">自托管小程序平台</div>
              </div>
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
                  className={`flex h-9 w-full items-center gap-2.5 rounded-md px-3 text-xs font-medium transition-colors cursor-pointer ${
                    active
                      ? "bg-secondary text-foreground"
                      : "text-muted-foreground hover:bg-secondary/60 hover:text-foreground"
                  }`}
                >
                  <IconComp size={16} strokeWidth={1.75} />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="space-y-3 border-t border-border pt-3">
          <button
            type="button"
            onClick={toggleTheme}
            className="flex h-9 w-full items-center justify-between rounded-md px-2.5 text-xs font-medium text-muted-foreground hover:bg-secondary hover:text-foreground cursor-pointer"
          >
            <span className="inline-flex items-center gap-2">
              {theme === "dark" ? (
                <Sun size={15} strokeWidth={1.75} />
              ) : (
                <Moon size={15} strokeWidth={1.75} />
              )}
              <span>{theme === "dark" ? "当前深色主题" : "当前浅色主题"}</span>
            </span>
            <span className="text-xs text-muted-foreground">切换</span>
          </button>

          <div className="flex items-center justify-between gap-2 px-1">
            <button
              type="button"
              onClick={() => navigate("/account")}
              className="flex min-w-0 items-center gap-2.5 text-left cursor-pointer"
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
            <span className="text-muted-foreground" title="成员鉴权已开启">
              <ShieldCheck size={15} strokeWidth={1.75} />
            </span>
          </div>
        </div>
      </aside>

      {/* 中央主舞台 */}
      <main className="min-w-0 flex-1 p-4 pb-24 md:p-6 md:pb-6">{children}</main>

      {/* 桌面宽屏右侧 256px (w-64) 最近共创动态栏（>= 1024px 且位于大堂页） */}
      {isLobbyRoute && (
        <aside className="hidden w-64 shrink-0 flex-col gap-3 border-l border-border bg-card p-4 lg:sticky lg:top-0 lg:flex lg:h-dvh lg:overflow-y-auto">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-foreground">最近共创动态</span>
            <button
              type="button"
              onClick={() => navigate("/feed")}
              className="inline-flex items-center gap-0.5 text-xs text-muted-foreground hover:text-foreground cursor-pointer"
            >
              <span>全部</span>
              <ChevronRight size={13} strokeWidth={1.75} />
            </button>
          </div>

          {recentFeed.length === 0 ? (
            <p className="rounded-lg bg-secondary p-3 text-xs text-muted-foreground">
              暂无最新动态
            </p>
          ) : (
            <div className="space-y-2.5">
              {recentFeed.map((evt) => {
                const appInfo = getMiniAppBySlug(evt.appSlug);
                return (
                  <button
                    key={evt.id}
                    type="button"
                    onClick={() => navigate(`/app/${evt.appSlug}`)}
                    className="w-full space-y-1.5 rounded-lg bg-secondary p-3 text-left text-xs transition-opacity hover:opacity-90 cursor-pointer"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-medium text-foreground">
                        {evt.actor.displayName}
                      </span>
                      <span className="shrink-0 text-muted-foreground tabular-nums">
                        {formatRelativeTime(evt.createdAt)}
                      </span>
                    </div>
                    <div className="truncate font-medium text-accent">
                      {appInfo ? appInfo.name : evt.appSlug}
                    </div>
                    <p className="line-clamp-2 leading-relaxed text-muted-foreground">
                      {evt.summary}
                    </p>
                  </button>
                );
              })}
            </div>
          )}
        </aside>
      )}

      {/* 移动端底部固定三栏 TabBar（触控高度 >= 48px + 底部安全区） */}
      <nav
        aria-label="主导航"
        className="fixed inset-x-0 bottom-0 z-30 grid grid-cols-3 border-t border-border bg-card/90 px-2 pb-[env(safe-area-inset-bottom,0px)] pt-1 backdrop-blur-md md:hidden"
      >
        {NAV_ITEMS.map((item) => {
          const IconComp = item.icon;
          const active = location.pathname === item.path;
          return (
            <button
              key={item.path}
              type="button"
              onClick={() => navigate(item.path)}
              className={`flex min-h-12 flex-col items-center justify-center gap-1 text-xs font-medium transition-colors cursor-pointer ${
                active ? "text-accent" : "text-muted-foreground"
              }`}
            >
              <IconComp size={18} strokeWidth={1.75} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>
    </div>
  );
}
