import type {
  CommentDrawerRpcResult,
  ShareCardRpcInput,
  ShareCardRpcResult,
} from "@daydream/contracts";
import { type CurrentUserDto, type MiniAppManifest, guestResults } from "@daydream/contracts";
import { type ReactNode, createContext, useContext } from "react";

export interface OpenCommentDrawerParams {
  targetKey?: string;
  title?: string;
}

export interface DaydreamHostContextValue {
  user: CurrentUserDto;
  openCommentDrawer: (params?: OpenCommentDrawerParams) => Promise<CommentDrawerRpcResult>;
  requestShareCard: (input: ShareCardRpcInput) => Promise<ShareCardRpcResult>;
}

export function createSocialActions(
  invoke: (op: "drawer" | "requestShareCard", args: unknown) => Promise<unknown>,
): Omit<DaydreamHostContextValue, "user"> {
  return {
    openCommentDrawer: async (params) =>
      guestResults.drawer.parse(await invoke("drawer", params ?? {})),
    requestShareCard: async (input) =>
      guestResults.requestShareCard.parse(await invoke("requestShareCard", input)),
  };
}

const HostContext = createContext<DaydreamHostContextValue | null>(null);
const MiniAppSlugContext = createContext<string | null>(null);

export function defineMiniApp(manifest: MiniAppManifest): MiniAppManifest {
  return manifest;
}

export function DaydreamHostProvider({
  value,
  children,
}: {
  value: DaydreamHostContextValue;
  children: ReactNode;
}) {
  return <HostContext.Provider value={value}>{children}</HostContext.Provider>;
}

export function MiniAppScopeProvider({
  slug,
  children,
}: {
  slug: string;
  children: ReactNode;
}) {
  return <MiniAppSlugContext.Provider value={slug}>{children}</MiniAppSlugContext.Provider>;
}

export function useCurrentUser(): CurrentUserDto {
  const ctx = useContext(HostContext);
  if (!ctx) {
    throw new Error("useCurrentUser 必须在已登录的 DaydreamHostProvider 内部调用");
  }
  return ctx.user;
}

export function useDaydreamHost(): DaydreamHostContextValue {
  const ctx = useContext(HostContext);
  if (!ctx) {
    throw new Error("useDaydreamHost 必须在 DaydreamHostProvider 内部调用");
  }
  return ctx;
}

export function useMiniAppSlug(): string {
  const ctxSlug = useContext(MiniAppSlugContext);
  const resolved = ctxSlug;
  if (!resolved) {
    throw new Error("未检测到当前小程序 slug 上下文，请在 MiniAppScopeProvider 内使用");
  }
  return resolved;
}
