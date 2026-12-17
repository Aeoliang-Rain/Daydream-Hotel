import { resolveApiUrl, useCurrentUser, useMembers } from "@daydream/sdk/host";
import { Badge, DaydreamBrandIcon } from "@daydream/ui";
import {
  Button,
  DrawerBody,
  DrawerHeader,
  DrawerHeaderTitle,
  OverlayDrawer,
  createPresenceComponent,
  motionTokens,
} from "@fluentui/react-components";
import {
  PulseRegular as Activity,
  DismissRegular,
  AppsRegular as LayoutGrid,
  ChatMultipleRegular as MessagesSquare,
  PersonRegular as UserRound,
} from "@fluentui/react-icons";
import { type ReactNode, createContext, useContext, useEffect, useMemo, useState } from "react";
import { useLocation, useNavigate } from "react-router";
import { MemberAvatar } from "./MemberAvatar.js";

const drawerTransition = (keyframes: Keyframe[]) =>
  createPresenceComponent({
    enter: { keyframes, duration: 160, easing: motionTokens.curveDecelerateMid },
    exit: {
      keyframes: [...keyframes].reverse(),
      duration: 120,
      easing: motionTokens.curveAccelerateMin,
    },
  });
const Slide = drawerTransition([
  { transform: "translate3d(-100%,0,0)" },
  { transform: "translate3d(0,0,0)" },
]);
const Fade = drawerTransition([{ opacity: 0 }, { opacity: 1 }]);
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
  useEffect(() => {
    const desktop = window.matchMedia?.("(min-width: 768px)");
    const clear = () => {
      if (desktop?.matches) setOpen(false);
    };
    desktop?.addEventListener?.("change", clear);
    return () => desktop?.removeEventListener?.("change", clear);
  }, []);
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
  return (
    <OverlayDrawer
      className="dh-navigation"
      surfaceMotion={{ children: (_, props) => <Slide {...props} /> }}
      backdropMotion={{ children: (_, props) => <Fade {...props} /> }}
      position="start"
      size="small"
      modalType="modal"
      open={open}
      onOpenChange={(_: unknown, data: { open: boolean }) => onOpenChange(data.open)}
    >
      <DrawerHeader className="dh-inset-head">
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
          <HotelBrand />
        </DrawerHeaderTitle>
      </DrawerHeader>
      <DrawerBody className="dh-inset-body flex min-h-0 flex-1 flex-col justify-between gap-4">
        <Navigation onNavigate={() => onOpenChange(false)} />
      </DrawerBody>
    </OverlayDrawer>
  );
}

export function HotelBrand() {
  return (
    <span className="dh-wordmark">
      <DaydreamBrandIcon size={36} />
      <span>
        <span className="flex items-center gap-1.5">
          白日梦酒店
          {import.meta.env.VITE_APP_CHANNEL === "preview" && (
            <Badge variant="accent">Preview</Badge>
          )}
        </span>
        <span lang="en">Daydream Hotel</span>
      </span>
    </span>
  );
}

// Changing between the rail and drawer must never change the available destinations.
export function Navigation({ onNavigate }: { onNavigate?: () => void }) {
  const me = useCurrentUser();
  const { members } = useMembers();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  function go(path: string) {
    onNavigate?.();
    if (path !== pathname) navigate(path);
  }
  return (
    <>
      <nav aria-label="主导航" className="dh-destinations">
        {APP_NAV_ITEMS.map((item) => {
          const IconComp = item.icon;
          const active = pathname === item.path;
          return (
            <Button
              key={item.path}
              appearance="subtle"
              icon={<IconComp />}
              aria-current={active ? "page" : undefined}
              className="dh-destination"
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
          <span className="block truncate text-sm font-medium text-foreground">
            {me.displayName}
          </span>
          <span className="block truncate text-xs text-muted-foreground">
            {members.length ? `${members.length} 位成员` : "成员与设置"}
          </span>
        </span>
      </button>
    </>
  );
}
