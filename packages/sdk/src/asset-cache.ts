import { type AssetOptions, authenticatedBlob, resolveFileUrl } from "./client.js";
type Listener = (url: string | null) => void;
type Entry = { refs: Set<Listener>; url: string | null; id: string };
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
  const e: Entry = old ?? { refs: new Set(), url: null, id };
  const listener: Listener = (value) => update(value);
  e.refs.add(listener);
  assets.set(key, e);
  const keys = fileIdToKeys.get(id) ?? new Set();
  keys.add(key);
  fileIdToKeys.set(id, keys);
  // A retained URL is not an authorization grant. Revalidate before a new reader uses it.
  if (!old || e.url || options.callerScope) {
    void authenticatedBlob(url, options)
      .then((blob) => {
        if (assets.get(key) !== e || !e.refs.size) return;
        e.url ??= URL.createObjectURL(blob);
        if (options.callerScope) {
          if (e.refs.has(listener)) listener(e.url);
        } else if (!old) for (const cb of e.refs) cb(e.url);
        else if (e.refs.has(listener)) listener(e.url);
      })
      .catch(() => discard(key, e));
  }
  return () => {
    if (e.refs.delete(listener) && !e.refs.size) discard(key, e);
  };
}
