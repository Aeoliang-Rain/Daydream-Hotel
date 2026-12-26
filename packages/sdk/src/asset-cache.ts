import { type AssetOptions, authenticatedBlob, resolveFileUrl } from "./client.js";
type Listener = (url: string | null) => void;
type Entry = {
  refs: Set<Listener>;
  pendingListeners: Set<Listener>;
  url: string | null;
  id: string;
  inflight: Promise<Blob> | null;
};
const assets = new Map<string, Entry>();
const fileIdToKeys = new Map<string, Set<string>>();
const invalidations = new Set<(id: string) => void>();
export function onAssetInvalidated(fn: (id: string) => void) {
  invalidations.add(fn);
  return () => {
    invalidations.delete(fn);
  };
}
let sessionEpoch = 0;
function discard(key: string, e: Entry) {
  if (assets.get(key) !== e) return;
  assets.delete(key);
  const keys = fileIdToKeys.get(e.id);
  keys?.delete(key);
  if (!keys?.size) fileIdToKeys.delete(e.id);
  e.inflight = null;
  e.pendingListeners.clear();
  if (e.url) URL.revokeObjectURL(e.url);
  for (const cb of e.refs) cb(null);
  e.refs.clear();
}
export function clearAuthenticatedAssets() {
  sessionEpoch++;
  for (const [key, e] of [...assets]) discard(key, e);
}
export function clearSandboxAssets(partitionKey: string, generation: number) {
  const prefix = `${sessionEpoch}::${partitionKey}@${generation}::`;
  for (const [key, entry] of assets) if (key.startsWith(prefix)) discard(key, entry);
}
export function invalidateAuthenticatedAsset(path: string) {
  const id = resolveFileUrl(path).slice(-36);
  for (const key of [...(fileIdToKeys.get(id) ?? [])]) {
    const e = assets.get(key);
    if (e) discard(key, e);
  }
  for (const fn of invalidations) fn(id);
}
export function retainAuthenticatedAsset(
  path: string,
  update: Listener,
  options: AssetOptions = {},
) {
  if (path.includes("/snapshots/")) throw Error("快照文件不可缓存");
  const url = resolveFileUrl(path);
  const id = url.slice(-36);
  const scope = options.callerScope
    ? `${options.callerScope}@${options.sandboxGeneration ?? 0}`
    : "host:unscoped";
  const key = `${sessionEpoch}::${scope}::${url}`;
  const old = assets.get(key);
  const e: Entry = old ?? {
    refs: new Set(),
    pendingListeners: new Set(),
    url: null,
    id,
    inflight: null,
  };
  const listener: Listener = (value) => update(value);
  e.refs.add(listener);
  e.pendingListeners.add(listener);
  assets.set(key, e);
  const keys = fileIdToKeys.get(id) ?? new Set();
  keys.add(key);
  fileIdToKeys.set(id, keys);
  // A retained URL is not an authorization grant. Revalidate before a new wave of readers
  // uses it, while coalescing concurrent readers onto a single in-flight fetch per
  // (sessionEpoch, scope, url).
  if (!e.inflight) {
    const fetchOptions: AssetOptions = {
      ...(options.callerScope !== undefined ? { callerScope: options.callerScope } : {}),
      ...(options.sandboxGeneration !== undefined
        ? { sandboxGeneration: options.sandboxGeneration }
        : {}),
    };
    const request = authenticatedBlob(url, fetchOptions);
    e.inflight = request;
    void request
      .then((blob) => {
        if (assets.get(key) !== e) return;
        if (e.inflight === request) e.inflight = null;
        if (!e.refs.size) return;
        e.url ??= URL.createObjectURL(blob);
        const recipients = [...e.pendingListeners];
        e.pendingListeners.clear();
        for (const cb of recipients) {
          if (e.refs.has(cb)) cb(e.url);
        }
      })
      .catch(() => {
        if (assets.get(key) === e) discard(key, e);
      });
  }
  return () => {
    e.pendingListeners.delete(listener);
    if (e.refs.delete(listener) && !e.refs.size) discard(key, e);
  };
}
