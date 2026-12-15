import { resolveApiUrl, useCurrentUser, useMembers } from "@daydream/sdk/host";
import {
  Button,
  DrawerBody,
  DrawerHeader,
  DrawerHeaderTitle,
  OverlayDrawer,
} from "@fluentui/react-components";
import {
  PulseRegular as Activity,
  DismissRegular,
  AppsRegular as LayoutGrid,
  ChatMultipleRegular as MessagesSquare,
  PersonRegular as UserRound,
} from "@fluentui/react-icons";
import { type ReactNode, createContext, useContext, useMemo, useState } from "react";
import { useLocation, useNavigate } from "react-router";
import { MemberAvatar } from "./MemberAvatar.js";

export const APP_NAV_ITEMS = [
  { path: "/", label: "灵感大堂", icon: LayoutGrid },
  { path: "/chat", label: "加密公屏", icon: MessagesSquare },
  { path: "/feed", label: "共创动态", icon: Activity },
  { path: "/account", label: "成员与设置", icon: UserRound },
] as const;

type AppMenuContextValue = { openMenu: () => void; closeMenu: () => void };

const AppMenuContext = createContext<AppMenuContextValue | null>(null);

export function useAppMenu(): AppMenuContextValue | null {
  return useContext(AppMenuContext);
}

export function AppMenuProvider({
  children,
  open,
  onOpenChange,
}: {
  children: ReactNode;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const value = useMemo(
    () => ({ openMenu: () => onOpenChange(true), closeMenu: () => onOpenChange(false) }),
    [onOpenChange],
  );
  return (
    <AppMenuContext.Provider value={value}>
      {children}
      <AppMenuDrawer open={open} onOpenChange={onOpenChange} />
    </AppMenuContext.Provider>
  );
}

export function AppMenuProviderState({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <AppMenuProvider open={open} onOpenChange={setOpen}>
      {children}
    </AppMenuProvider>
  );
}

export function AppMenuDrawer({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const me = useCurrentUser();
  const { members } = useMembers();
  const location = useLocation();
  const navigate = useNavigate();
  const go = (path: string) => {
    navigate(path);
    onOpenChange(false);
  };
  return (
    <OverlayDrawer
      position="start"
      size="small"
      modalType="modal"
      open={open}
      onOpenChange={(_: unknown, data: { open: boolean }) => onOpenChange(data.open)}
    >
      <DrawerHeader>
        <DrawerHeaderTitle
          action={
            <Button
              appearance="subtle"
              aria-label="关闭导航菜单"
              icon={<DismissRegular />}
              onClick={() => onOpenChange(false)}
            />
          }
        >
          Daydream Hotel
        </DrawerHeaderTitle>
      </DrawerHeader>
      <DrawerBody className="flex min-h-0 flex-1 flex-col justify-between gap-4">
        <nav aria-label="主导航" className="flex flex-col gap-1">
          {APP_NAV_ITEMS.map((item) => {
            const IconComp = item.icon;
            const active = location.pathname === item.path;
            return (
              <Button
                key={item.path}
                appearance={active ? "secondary" : "subtle"}
                icon={<IconComp />}
                aria-current={active ? "page" : undefined}
                aria-selected={active}
                className="!h-11 !justify-start !px-3"
                onClick={() => go(item.path)}
              >
                {item.label}
              </Button>
            );
          })}
        </nav>
        <button
          type="button"
          onClick={() => go("/account")}
          className="flex min-h-11 w-full items-center gap-3 rounded-md border border-border bg-card px-3 py-2 text-left transition-colors hover:bg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          <MemberAvatar
            displayName={me.displayName}
            avatarUrl={me.avatarUrl ? resolveApiUrl(me.avatarUrl) : null}
            size="sm"
          />
          <span className="min-w-0">
            <span className="block truncate text-xs font-medium text-foreground">
              {me.displayName}
            </span>
            <span className="block truncate text-xs text-muted-foreground">
              {members.length || 1} 位成员 · 成员与设置
            </span>
          </span>
        </button>
      </DrawerBody>
    </OverlayDrawer>
  );
}
