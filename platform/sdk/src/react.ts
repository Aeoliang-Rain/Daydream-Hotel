import type { Snapshot, Update, dream } from "./index.js";

type Source = Pick<ReturnType<typeof dream>, "getEnvSnapshot" | "subscribeEnv" | "app">;
interface Hooks {
  useSyncExternalStore<T>(subscribe: (notify: () => void) => () => void, read: () => T): T;
  useEffect(effect: () => () => void, deps: readonly unknown[]): void;
}

/** Bind once for a mounted client. React comes from the consumer, never a second renderer. */
export function createDreamHooks(react: Hooks, sdk: Source) {
  const { useSyncExternalStore, useEffect } = react;
  // A bridge can hand out fresh structured clones on every read. React needs
  // a stable snapshot for unchanged content, including between render and subscribe.
  let previous: Snapshot | undefined;
  let key: string | undefined;
  function read(): Snapshot {
    const next = sdk.getEnvSnapshot();
    const encoded = JSON.stringify(next);
    if (previous && key === encoded) return previous;
    key = encoded;
    previous = next;
    return next;
  }
  function subscribe(notify: () => void) {
    return sdk.subscribeEnv(notify);
  }
  function useEnv() {
    return useSyncExternalStore(subscribe, read);
  }
  function useVisibility() {
    return useEnv().effectiveEnvironment.visible;
  }
  function useUpdateRequired(handler: (update: Update) => void) {
    useEffect(() => sdk.app.onUpdateRequired(handler), [handler]);
  }
  function useUpdateAvailable(handler: (update: Update) => void) {
    useEffect(() => sdk.app.onUpdateAvailable(handler), [handler]);
  }
  return { useEnv, useVisibility, useUpdateRequired, useUpdateAvailable };
}
