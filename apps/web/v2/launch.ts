import type { Account, Listing } from "../../../platform/sdk/src/client";
import { desktopTarget, hostPlatform, native, post, windowsClient } from "./connection";

export type Launcher = {
  /** The active login's storage choice. The backend still checks the package and grants. */
  readonly retainLocalData?: boolean;
  open: (entry: Listing, grants?: string[], temporary?: string[]) => Promise<void>;
  close: (id: string) => void;
};

export interface Running {
  release: () => void;
}
const local = new Map<string, () => void>();
// A browser lock is owned by the document, including its detached surfaces.
// The key never includes a token, user-supplied slug, version or launch args.
export async function reserve(
  scope: string,
  id: string,
  focus: () => void,
): Promise<Running | null> {
  const key = JSON.stringify(["ddh.open.1", scope, id]);
  const existing = local.get(key);
  if (existing) {
    existing();
    return null;
  }
  let unlock: () => void = () => {};
  const held = new Promise<void>((release) => {
    unlock = release;
  });
  if (!navigator.locks || typeof BroadcastChannel !== "function") throw Error("LOCKS_UNAVAILABLE");
  const channel = new BroadcastChannel(key);
  channel.onmessage = (e) => {
    if (e.data === "focus") focus();
  };
  local.set(key, focus);
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    if (local.get(key) === focus) local.delete(key);
    channel.close();
    unlock();
  };
  try {
    const acquired = await new Promise<boolean>((done, fail) => {
      navigator.locks
        .request(key, { ifAvailable: true }, (lock) => {
          done(Boolean(lock));
          if (lock) return held;
        })
        .catch(fail);
    });
    if (!acquired) {
      channel.postMessage("focus");
      release();
      return null;
    }
    return { release };
  } catch (e) {
    release();
    throw e;
  }
}
export const scopeOf = (me: Account) => JSON.stringify([me.instance, me.id]);
const hint = async (me: Account) => {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(scopeOf(me)));
  return Array.from(new Uint8Array(bytes), (n) => n.toString(16).padStart(2, "0")).join("");
};
const shortcut = /^#open=([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.([0-9a-f]{64})$/;
const storageKey = "ddh.open.pending";
let requestId = "";
let current = desktopTarget ? `#open=${desktopTarget}` : "";
function remember() {
  if (native || !shortcut.test(location.hash)) return false;
  current = location.hash;
  history.replaceState(null, "", location.pathname + location.search);
  try {
    sessionStorage.setItem(
      storageKey,
      JSON.stringify({ target: current, until: Date.now() + 600_000 }),
    );
  } catch {
    /* Continue without reload persistence in a restricted browser. */
  }
  return true;
}
export function desktopShortcut(value: string) {
  if (!windowsClient || !shortcut.test(`#open=${value}`)) return false;
  current = `#open=${value}`;
  return true;
}
export function watch(fn: () => void) {
  const onHash = () => {
    if (remember()) fn();
  };
  onHash();
  window.addEventListener("hashchange", onHash);
  if (native) window.addEventListener("hotel-shortcut", fn);
  return () => {
    window.removeEventListener("hashchange", onHash);
    window.removeEventListener("hotel-shortcut", fn);
  };
}
export async function requested(me: Account) {
  let target = current;
  if (hostPlatform === "android") {
    const queue: { request?: string; target?: string } = await post("shortcut-request");
    if (!queue.request || !queue.target) return;
    requestId = queue.request;
    target = `#open=${queue.target}`;
  }
  if (!native)
    try {
      const stored = JSON.parse(sessionStorage.getItem(storageKey) ?? "null");
      if (stored?.until <= Date.now()) {
        forgetTarget();
        return;
      }
      if (!target && stored?.until > Date.now() && typeof stored.target === "string")
        target = stored.target;
    } catch {
      /* No stored request. */
    }
  const match = shortcut.exec(target);
  if (!match) return;
  if (match[2] !== (await hint(me))) return { mismatch: true } as const;
  return { id: match[1], target } as const;
}
export function forgetTarget() {
  current = "";
  if (requestId) {
    const ack = requestId;
    requestId = "";
    void post("shortcut-request", { ack }).catch(() => {});
  }
  try {
    sessionStorage.removeItem(storageKey);
  } catch {
    /* Session storage disabled. */
  }
}
export function canSave() {
  return (
    native ||
    (!native &&
      (location.protocol === "https:" ||
        location.hostname === "127.0.0.1" ||
        location.hostname === "localhost") &&
      !/Android|iPhone|iPad|Mobile/i.test(navigator.userAgent))
  );
}
export async function saveShortcut(entry: Listing, me: Account) {
  if (!canSave()) throw Error("SHORTCUT_UNAVAILABLE");
  if (native) {
    const result: { created: boolean } = await post("shortcut", { dream: entry.id });
    if (hostPlatform === "android")
      return result.created
        ? "已向系统桌面发出添加请求，请在系统中确认。"
        : "当前系统桌面不支持添加快捷方式。";
    return result.created ? "已在桌面创建快捷方式。" : "已取消创建快捷方式。";
  }
  const url = new URL("./", location.href);
  url.hash = `open=${entry.id}.${await hint(me)}`;
  if (!shortcut.test(url.hash)) throw Error("INVALID_DREAM");
  const file = new Blob([`[InternetShortcut]\r\nURL=${url.href}\r\n`], {
    type: "application/octet-stream",
  });
  const a = document.createElement("a");
  a.download = `白日梦酒店 - ${entry.title.replace(/[^\p{L}\p{N} _-]/gu, "_").slice(0, 60)}.url`;
  a.href = URL.createObjectURL(file);
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  return "已请求下载 Windows 网址快捷方式。请保存到桌面，使用已登录此账号的浏览器打开。";
}
