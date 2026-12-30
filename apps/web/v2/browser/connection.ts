import { context, signedOut } from "../../../../platform/sdk/src/client";
import workerAsset from "./browser.worker.ts?worker&url";
import { inviteConfirmation } from "./confirmation";
import { type Dict, type Site, codeOf, dict, ensure, product, validateInfo } from "./shared";

type Pending = { complete: (value: unknown, error?: Error) => void };
type Answer = {
  id?: number;
  value?: unknown;
  failure?: string;
  details?: Dict;
  prompt?: string;
  reachable?: boolean;
  expired?: boolean;
  stream?: MessagePort;
};
let current: Backend | undefined;
let selected: Site["architecture"] | undefined;
let notify: ((value: boolean) => void) | undefined;
let installed: Promise<boolean> | undefined;
const entered = () => new URL("./index.html", location.href);
export const browserBackend = () => selected === "browser";

async function install() {
  if (product !== "traveler" || !navigator.serviceWorker || import.meta.env.DEV) return false;
  const entry = entered();
  const file = new URL("./browser-shell.js", entry);
  async function register(scope: string) {
    const reg = await navigator.serviceWorker.register(file, { scope, updateViaCache: "none" });
    if (reg.active?.state === "activated") return;
    const pending = reg.installing ?? reg.waiting ?? reg.active;
    if (!pending) throw Error("SHELL_UNAVAILABLE");
    await new Promise<void>((resolve, reject) => {
      const stop = setTimeout(() => reject(Error("SHELL_UNAVAILABLE")), 45000);
      const changed = () => {
        if (pending.state === "activated" || pending.state === "redundant") {
          clearTimeout(stop);
          pending.removeEventListener("statechange", changed);
          if (pending.state === "activated") resolve();
          else reject(Error("SHELL_UNAVAILABLE"));
        }
      };
      pending.addEventListener("statechange", changed);
      changed();
    });
  }
  // Neither registration owns the gateway, confirmation or login paths.
  await register(entry.pathname);
  await register(new URL("./device/", entry).pathname);
  const path = new URL(location.href);
  if (path.pathname === new URL("./", entry).pathname) {
    path.pathname = entry.pathname;
    history.replaceState(history.state, "", path);
  }
  return true;
}

class Backend {
  draft?: string;
  private readonly worker: Worker;
  private readonly waiting = new Map<number, Pending>();
  private sequence = 0;
  private closed = false;
  private prompt?: string;
  private closeStream?: () => void;
  constructor(public offline: boolean) {
    ensure(
      window.isSecureContext &&
        typeof Worker !== "undefined" &&
        crypto.subtle &&
        navigator.locks &&
        typeof indexedDB !== "undefined" &&
        typeof BroadcastChannel !== "undefined",
      "BROWSER_BACKEND_UNAVAILABLE",
    );
    // workerAsset is emitted at build time. Only the trusted bootstrap issues
    // the ephemeral online credential. Never accept a worker URL from a page.
    ensure(workerAsset, "BROWSER_BACKEND_UNAVAILABLE");
    const script = offline
      ? "./index.html-runtime/offline.js"
      : "./index.html-runtime/browser-worker.js";
    this.worker = new Worker(script, { type: "module", name: "hotel-local" });
    this.worker.onmessage = ({ data }: { data: Answer }) => {
      if (this.closed) return;
      if (data.expired && current === this) {
        signedOut();
        window.dispatchEvent(new Event("ddh-session-ended"));
        return;
      }
      if ("prompt" in data) {
        this.prompt = data.prompt;
        inviteConfirmation(data.prompt);
      }
      if (typeof data.reachable === "boolean" && current === this) notify?.(data.reachable);
      if (data.id === undefined) return;
      const waiting = this.waiting.get(data.id);
      if (data.stream) {
        const port = data.stream;
        if (!waiting) {
          port.postMessage("cancel");
          port.close();
          return;
        }
        const close = () => {
          this.closeStream = undefined;
          port.postMessage("cancel");
          port.close();
        };
        const stream = new ReadableStream<Uint8Array>({
          start: (controller) => {
            this.closeStream = () => {
              controller.close();
              close();
            };
            port.onmessage = ({ data }) => {
              if (data?.chunk instanceof Uint8Array) controller.enqueue(data.chunk);
              else if (data?.done) {
                this.closeStream?.();
              } else {
                controller.error(Error("PUSH_DISABLED"));
                close();
              }
            };
          },
          pull: () => port.postMessage("pull"),
          cancel: close,
        });
        waiting.complete(stream);
        return;
      }
      waiting?.complete(
        data.value,
        data.failure ? Object.assign(Error(data.failure), data.details) : undefined,
      );
    };
    this.worker.onmessageerror = this.worker.onerror = () =>
      this.stop("BROWSER_BACKEND_UNAVAILABLE");
    window.addEventListener("ddh-private-cancel", this.cancel);
  }
  private cancel = (event: Event) => {
    if (event instanceof CustomEvent && event.detail === this.prompt)
      this.worker.postMessage({ cancelPrompt: this.prompt });
  };
  stop(reason = "ACCOUNT_CHANGED") {
    this.closed = true;
    this.closeStream?.();
    this.worker.terminate();
    window.removeEventListener("ddh-private-cancel", this.cancel);
    if (this.prompt) inviteConfirmation(undefined);
    for (const item of this.waiting.values()) item.complete(undefined, Error(reason));
    if (current === this) current = undefined;
  }
  send<T>(path: string, params: Dict, signal?: AbortSignal, expected?: string): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      ensure(!this.closed, "ACCOUNT_CHANGED");
      ensure(this.waiting.size < 48, "BUSY");
      const id = ++this.sequence;
      function aborted() {
        return new DOMException("Operation cancelled", "AbortError");
      }
      if (signal?.aborted) return reject(aborted());
      const cancel = (reason: Error) => {
        this.worker.postMessage({ cancel: id });
        complete(undefined, reason);
      };
      const abort = () => cancel(aborted());
      const timer = window.setTimeout(
        () => cancel(Error("REQUEST_TIMEOUT")),
        path === "boot" ? 30000 : 125000,
      );
      const complete = (value: unknown, error?: Error) => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
        this.waiting.delete(id);
        if (error) reject(error);
        else {
          if (path === "listen" && signal)
            signal.addEventListener("abort", () => this.closeStream?.(), { once: true });
          resolve(value as T);
        }
      };
      signal?.addEventListener("abort", abort, { once: true });
      this.waiting.set(id, { complete });
      try {
        this.worker.postMessage({ id, path, params, expected });
      } catch (e) {
        complete(undefined, Error(codeOf(e, "INVALID_INPUT")));
      }
    });
  }
}

async function boot(offline: boolean, expected?: Site) {
  const backend = new Backend(offline);
  try {
    const info = await backend.send<Site>("boot", {});
    ensure(
      info.architecture === "browser" && (!expected || info.instance === expected.instance),
      "INSTANCE_CHANGED",
    );
    return { backend, info };
  } catch (e) {
    backend.stop();
    throw e;
  }
}
export async function inspectSite(changed: (online: boolean) => void): Promise<Site> {
  notify = changed;
  let site: Site | undefined;
  let res: Response | undefined;
  try {
    res = await fetch("./client/info", {
      redirect: "error",
      credentials: "same-origin",
      cache: "no-store",
      signal: AbortSignal.timeout(12000),
    });
  } catch (e) {
    if (!navigator.serviceWorker?.controller || product !== "traveler") throw e;
  }
  if (res) {
    ensure(res.ok, "CONNECTION");
    site = validateInfo(await res.json(), location.origin, new URL("./", location.href).pathname);
    if (selected !== undefined && site.architecture !== selected)
      throw Error("ARCHITECTURE_CHANGED");
    selected = site.architecture;
    if (!browserBackend()) return site;
    installed ??= install().catch(() => false);
    // A dedicated worker keeps its initial controller. Starting it before
    // activation leaves the very first session unable to reach the private
    // confirmation channel, even after the document becomes controlled.
    await installed;
  }
  const { backend, info } = await boot(!site, site);
  current?.stop();
  current = backend;
  selected = "browser";
  changed(!info.offline);
  return info;
}

export async function browserRequest<T>(
  path: string,
  params: Dict,
  signal?: AbortSignal,
  expected = context(),
): Promise<T> {
  const previous = current;
  ensure(previous && browserBackend(), "BROWSER_BACKEND_UNAVAILABLE");
  if (path.startsWith("login?mode=")) ensure(params.route === previous.draft, "CONNECTION_EXPIRED");
  const command = path === "rpc" ? params.command : undefined;
  if (command === "open" && dict(params.data ?? {}).download === true) {
    ensure(await installed, "SHELL_UNAVAILABLE");
  }
  const result = await previous.send<T>(path, params, signal, expected);
  ensure(previous === current, "ACCOUNT_CHANGED");
  if (command === "me" && previous.offline && dict(result).disconnected !== true) {
    previous.offline = false;
    installed ??= install().catch(() => false);
    notify?.(true);
  }
  if (
    command === "offlineStatus" &&
    dict(result).reason !== "CACHE_DISABLED" &&
    !(await installed) &&
    !previous.offline
  ) {
    return { ...dict(result), reason: "SHELL_UNAVAILABLE" } as T;
  }
  return result;
}

// A pending connection belongs to one login attempt. Account changes are
// announced across tabs only after the gateway installs a confirmed account.
export async function setBrowserRoute(next: string | undefined) {
  ensure(next === undefined || /^[a-zA-Z0-9_-]{43}$/.test(next), "CONNECTION_EXPIRED");
  if (current) current.draft = next;
}
export function disposeBrowser() {
  current?.stop();
}

if (typeof window !== "undefined") {
  window.addEventListener("ddh-session-ended", disposeBrowser);
  window.addEventListener("pagehide", (e: PageTransitionEvent) => {
    if (!e.persisted) disposeBrowser();
  });
}
