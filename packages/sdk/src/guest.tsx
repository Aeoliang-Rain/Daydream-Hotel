import { type ComponentProps, useEffect, useState } from "react";
import { useMiniAppSlug } from "./context.js";
import { extractControlledFileId, setLimit } from "./public.js";
type Rpc = (op: string, args: unknown) => Promise<unknown>;
let invoke: Rpc | undefined;
export function setGuestRpc(fn: Rpc, limit: number) {
  invoke = fn;
  setLimit(limit);
}
export async function rpc<T>(op: string, args: unknown = {}): Promise<T> {
  if (!invoke) throw Error("未连接宿主");
  return (await invoke(op, args)) as T;
}
const disposers = new Map<() => void, string>();
export function dropGuestAssets(id?: string) {
  for (const [dispose, key] of disposers) if (!id || key === id) dispose();
}
export function useAuthenticatedAsset(path?: string | null) {
  useMiniAppSlug();
  const [state, set] = useState<{ path: string; url: string }>();
  useEffect(() => {
    if (!path) return;
    const fileId = extractControlledFileId(path);
    let active = true;
    let url: string | undefined;
    function dispose() {
      active = false;
      if (url) URL.revokeObjectURL(url);
      set(undefined);
      disposers.delete(dispose);
    }
    disposers.set(dispose, fileId);
    void rpc<Blob>("asset", { fileId })
      .then((blob) => {
        if (!active) return;
        url = URL.createObjectURL(blob);
        set({ path, url });
      })
      .catch(dispose);
    return dispose;
  }, [path]);
  return state && state.path === path ? state.url : null;
}
export type AuthenticatedImageProps = Omit<ComponentProps<"img">, "src" | "srcSet"> & {
  src: string;
  alt: string;
};
export function AuthenticatedImage({ src, alt, ...props }: AuthenticatedImageProps) {
  const url = useAuthenticatedAsset(src);
  return url ? <img {...props} src={url} alt={alt} /> : null;
}
