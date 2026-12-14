import * as contracts from "@daydream/contracts";
import {
  CurrentUserDtoSchema,
  GuestRequestSchema,
  ReplySchema,
  checkMessage,
  guestResults,
} from "@daydream/contracts";
import * as sdk from "@daydream/sdk";
import {
  DaydreamHostProvider,
  MiniAppScopeProvider,
  createSocialActions,
  dropGuestAssets,
  setGuestRpc,
  setNotificationSink,
} from "@daydream/sdk/host";
import * as ui from "@daydream/ui";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import * as React from "react";
import * as dom from "react-dom";
import { createRoot } from "react-dom/client";
import * as jsx from "react/jsx-runtime";
import { z } from "zod";

const bootNonce = document.currentScript?.getAttribute("data-boot");
Object.defineProperty(window, "open", { value: () => null, writable: false, configurable: false });
for (const type of ["click", "auxclick"])
  document.addEventListener(
    type,
    (e) => {
      if (e.composedPath().some((n) => n instanceof Element && n.matches("a,area")))
        e.preventDefault();
    },
    true,
  );
document.addEventListener("submit", (e) => e.preventDefault(), true);
const freeze = (value: object) => Object.freeze({ ...value });
Object.defineProperty(globalThis, "__runtime", {
  value: Object.freeze({
    react: freeze(React),
    "react/jsx-runtime": freeze(jsx),
    "react-dom": freeze(dom),
    "@daydream/contracts": freeze(contracts),
    "@daydream/sdk": freeze(sdk),
    "@daydream/ui": freeze(ui),
  }),
});
const pending = new Map<
  number,
  { op: keyof typeof guestResults; resolve: (v: unknown) => void; reject: (e: Error) => void }
>();
let seq = 0;
setNotificationSink((intent, text) => ui.toast[intent](text));
const theme = contracts.GuestThemeSchema.transform(ui.validateGuestTheme);
let current: contracts.GuestTheme;
const listeners = new Set<() => void>();
function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}
function GuestSurface({ children }: { children: React.ReactNode }) {
  const value = React.useSyncExternalStore(subscribe, () => current);
  return (
    <ui.ThemeProvider theme={value}>
      {children}
      <ui.Toaster />
    </ui.ThemeProvider>
  );
}
const initial = z
  .object({
    type: z.literal("init"),
    user: CurrentUserDtoSchema.strict(),
    code: z.string().min(1).max(786432),
    css: z.string().max(262144),
    limit: z.number().int().positive().max(26214400),
    theme,
  })
  .strict();
function setTheme(t: contracts.GuestTheme) {
  current = t;
  document.documentElement.dataset.theme = t.mode;
  document.documentElement.classList.toggle("dark", t.mode === "dark");
  for (const fn of listeners) fn();
}
function connect(event: MessageEvent) {
  if (event.source !== parent || event.ports.length !== 1 || event.data !== bootNonce) return;
  window.removeEventListener("message", connect);
  const port = event.ports[0]!;
  const compute = new Map<string, (value: unknown) => void>();
  document.addEventListener("daydream:wasi", (event) => {
    if (!started || closed || compute.size >= 16) return;
    const { detail } = event as CustomEvent;
    event.preventDefault();
    const id = crypto.randomUUID();
    detail.reply = new Promise((resolve) => compute.set(id, resolve));
    port.postMessage({ type: "compute", id, name: detail.exportName, args: detail.args });
  });
  let started = false;
  let closed = false;
  function close() {
    if (closed) return;
    closed = true;
    dropGuestAssets();
    port.postMessage({ type: "fatal" });
    port.close();
    for (const p of pending.values()) p.reject(Error("连接已关闭"));
    pending.clear();
  }
  window.addEventListener("pagehide", close, { once: true });
  window.addEventListener("error", close);
  function call(op: string, args: unknown) {
    if (closed || pending.size >= 32) return Promise.reject(Error("请求过多"));
    const req = GuestRequestSchema.parse({ type: "request", id: ++seq, op, args });
    checkMessage(req);
    return new Promise<unknown>((resolve, reject) => {
      pending.set(seq, { op: req.op, resolve, reject });
      port.postMessage(req);
    });
  }
  async function receive(data: unknown) {
    if (!started) {
      checkMessage(data, 5 * 1048576);
      const msg = initial.parse(data);
      started = true;
      setTheme(msg.theme);
      setGuestRpc(call, msg.limit);
      const style = document.createElement("style");
      style.textContent = msg.css;
      document.head.append(style);
      const url = URL.createObjectURL(new Blob([msg.code], { type: "text/javascript" }));
      try {
        const App = (await import(/* @vite-ignore */ url)).default;
        if (closed) return;
        const root = createRoot(document.getElementById("canvas")!, { onUncaughtError: close });
        function Mounted() {
          React.useLayoutEffect(() => {
            if (!closed) port.postMessage({ type: "mounted" });
          }, []);
          return null;
        }
        root.render(
          <QueryClientProvider
            client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
          >
            <DaydreamHostProvider
              value={{
                user: msg.user,
                ...createSocialActions(call),
              }}
            >
              <MiniAppScopeProvider slug="bound">
                <GuestSurface>
                  <App />
                  <Mounted />
                </GuestSurface>
              </MiniAppScopeProvider>
            </DaydreamHostProvider>
          </QueryClientProvider>,
        );
      } finally {
        URL.revokeObjectURL(url);
      }
      return;
    }
    checkMessage(data, 56 * 1048576);
    const completed = z
      .object({ type: z.literal("computed"), id: z.string().uuid(), result: z.unknown() })
      .strict()
      .safeParse(data);
    if (completed.success) {
      const { id, result } = completed.data;
      compute.get(id)?.(result);
      compute.delete(id);
      return;
    }
    const control = z
      .discriminatedUnion("type", [
        z.object({ type: z.literal("theme"), theme }).strict(),
        z.object({ type: z.literal("invalidate"), fileId: z.string().uuid() }).strict(),
      ])
      .safeParse(data);
    if (control.success) {
      if (control.data.type === "theme") setTheme(control.data.theme);
      else dropGuestAssets(control.data.fileId);
      return;
    }
    const r = ReplySchema.parse(data);
    const p = pending.get(r.id);
    if (!p) throw Error();
    if (r.type === "result") p.resolve(guestResults[p.op].parse(r.data));
    else
      p.reject(
        new sdk.DaydreamApiError(
          r.conflict ? "CONFLICT_VERSION" : "VALIDATION_FAILED",
          "请求未完成",
          r.conflict ? 409 : 400,
        ),
      );
    pending.delete(r.id);
  }
  port.onmessage = (e) => {
    void receive(e.data).catch(close);
  };
  port.onmessageerror = close;
  port.postMessage({ type: "ready" });
}
window.addEventListener("message", connect);
parent.postMessage({ type: "boot", bootNonce }, "*");
