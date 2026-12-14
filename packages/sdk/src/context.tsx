import type {
  CurrentUserDto,
  MiniAppManifest,
  ShareCardRpcInput,
  ShareCardRpcResult,
} from "@daydream/contracts";
import { guestResults } from "@daydream/contracts";
import { type ReactElement, type ReactNode, createContext, useContext } from "react";

export interface DaydreamHostContextValue {
  user: CurrentUserDto;
  requestShareCard: (input: ShareCardRpcInput) => Promise<ShareCardRpcResult>;
  [key: string]: unknown;
}

export function createSocialActions(
  invoke: (op: string, args: unknown) => Promise<unknown>,
): Pick<DaydreamHostContextValue, "requestShareCard"> {
  return {
    requestShareCard: async (input) =>
      guestResults["social.requestShareCard"].parse(
        await invoke("requestShareCard", input),
      ) as ShareCardRpcResult,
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
}): ReactElement {
  return <HostContext.Provider value={value}>{children}</HostContext.Provider>;
}

export function MiniAppScopeProvider({
  slug,
  children,
}: {
  slug: string;
  children: ReactNode;
}): ReactElement {
  return <MiniAppSlugContext.Provider value={slug}>{children}</MiniAppSlugContext.Provider>;
}

export function useCurrentUser(): CurrentUserDto {
  const ctx = useContext(HostContext);
  if (!ctx) {
    throw new Error("useCurrentUser must be called inside DaydreamHostProvider");
  }
  return ctx.user;
}

export function useDaydreamHost(): DaydreamHostContextValue {
  const ctx = useContext(HostContext);
  if (!ctx) {
    throw new Error("useDaydreamHost must be called inside DaydreamHostProvider");
  }
  return ctx;
}

export function useMiniAppSlug(): string {
  const slug = useContext(MiniAppSlugContext);
  if (!slug) {
    throw new Error("useMiniAppSlug must be called inside MiniAppScopeProvider");
  }
  return slug;
}
