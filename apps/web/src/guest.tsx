import * as contracts from "@daydream/contracts";
import {
  GuestControlMessageSchema,
  GuestInitSchema,
  GuestRequestSchema,
  GuestThemeSchema,
  ReplySchema,
  type ShareCardRpcResult,
  checkMessage,
  guestResults,
} from "@daydream/contracts";
import * as sdk from "@daydream/sdk";
import {
  DaydreamHostProvider,
  MiniAppScopeProvider,
  connectGuestRuntime,
  dispatchGuestControl,
  dropGuestAssets,
  setNotificationSink,
} from "@daydream/sdk/host";
import * as sdkReact from "@daydream/sdk/react";
import * as ui from "@daydream/ui";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import * as React from "react";
import * as dom from "react-dom";
import { createRoot } from "react-dom/client";
import * as jsx from "react/jsx-runtime";
import { z } from "zod";

const getOwnPropDesc = Object.getOwnPropertyDescriptor;
const apply = Reflect.apply;
const portPostMsg = MessagePort.prototype.postMessage;
const protoIsTrustedGet = getOwnPropDesc(Event.prototype, "isTrusted")?.get;

const bootNonce = document.currentScript?.getAttribute("data-boot");
Object.defineProperty(window, "open", { value: () => null, writable: false, configurable: false });
for (const type of ["click", "auxclick"])
  document.addEventListener(
    type,
    (event) => {
      if (event.composedPath().some((node) => node instanceof Element && node.matches("a,area")))
        event.preventDefault();
    },
    true,
  );
document.addEventListener("submit", (event) => event.preventDefault(), true);

let dispatchingSyntheticSubmit = false;

function isSubmitControl(node: unknown): node is HTMLButtonElement | HTMLInputElement {
  return (
    (node instanceof HTMLButtonElement && node.type === "submit") ||
    (node instanceof HTMLInputElement && (node.type === "submit" || node.type === "image"))
  );
}

function dispatchSandboxedSubmit(form: HTMLFormElement, submitter: HTMLElement | null): void {
  if (dispatchingSyntheticSubmit) return;
  const skipValidate =
    form.noValidate ||
    ((submitter instanceof HTMLButtonElement || submitter instanceof HTMLInputElement) &&
      submitter.formNoValidate);
  if (!skipValidate && typeof form.reportValidity === "function" && !form.reportValidity()) return;
  const ev =
    typeof SubmitEvent === "function"
      ? new SubmitEvent("submit", {
          bubbles: true,
          cancelable: true,
          ...(submitter ? { submitter } : {}),
        })
      : new Event("submit", { bubbles: true, cancelable: true });
  dispatchingSyntheticSubmit = true;
  try {
    form.dispatchEvent(ev);
  } finally {
    dispatchingSyntheticSubmit = false;
  }
}

window.addEventListener(
  "click",
  (event) => {
    if (event.defaultPrevented) return;
    const control = event.composedPath().find(isSubmitControl);
    if (!control || control.matches(":disabled")) return;
    const form = control.form;
    if (!form) return;
    event.preventDefault();
    dispatchSandboxedSubmit(form, control);
  },
  false,
);

window.addEventListener(
  "keydown",
  (event) => {
    if (event.defaultPrevented || event.isComposing || event.key !== "Enter") return;
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) return;
    const form = target.form;
    if (
      !form ||
      /^(?:button|checkbox|color|file|hidden|image|radio|range|reset|submit)$/i.test(target.type) ||
      target.matches(":disabled")
    )
      return;
    const submitter =
      Array.from(
        form.querySelectorAll<HTMLButtonElement | HTMLInputElement>(
          'button, input[type="submit"], input[type="image"]',
        ),
      ).find((el) => isSubmitControl(el) && !el.matches(":disabled") && el.form === form) ?? null;
    event.preventDefault();
    dispatchSandboxedSubmit(form, submitter);
  },
  false,
);

HTMLFormElement.prototype.requestSubmit = function requestSubmit(
  this: HTMLFormElement,
  submitter?: HTMLElement | null,
): void {
  if (submitter !== undefined && submitter !== null) {
    if (!isSubmitControl(submitter) || submitter.form !== this) {
      throw new TypeError("The specified element is not a submit button owned by this form.");
    }
  }
  dispatchSandboxedSubmit(this, submitter ?? null);
};

const freeze = (value: object) => Object.freeze({ ...value });
Object.defineProperty(globalThis, "__runtime", {
  value: Object.freeze({
    react: freeze(React),
    "react/jsx-runtime": freeze(jsx),
    "react-dom": freeze(dom),
    "@daydream/contracts": freeze(contracts),
    "@daydream/sdk": freeze(sdk),
    "@daydream/sdk/react": freeze(sdkReact),
    "@daydream/ui": freeze(ui),
  }),
});

const isRecord = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === "object" && !Array.isArray(value);

function maxRequestBytesForOp(op: string): number {
  if (op === "vault.set") return 5 * 1048576;
  if (op === "audio.backgroundSetSource") return 16 * 1048576 + 327680;
  if (op === "compute.run") return 6 * 1048576;
  if (op === "net.request") return 2 * 1048576;
  if (op === "files.upload" || op === "files.saveHandle") return 25 * 1048576 + 327680;
  return 327680;
}

const pending = new Map<
  number,
  { op: keyof typeof guestResults; resolve: (v: unknown) => void; reject: (e: Error) => void }
>();
let seq = 0;
setNotificationSink((intent, text) => ui.toast[intent](text));
const theme = GuestThemeSchema.transform(ui.validateGuestTheme);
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

function setTheme(next: contracts.GuestTheme) {
  current = next;
  document.documentElement.dataset.theme = next.mode;
  document.documentElement.classList.toggle("dark", next.mode === "dark");
  for (const fn of listeners) fn();
}

class GuestErrorBoundary extends React.Component<
  { report: (message: string) => void; children: React.ReactNode },
  { failed: boolean }
> {
  public override state = { failed: false };

  public static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  public override componentDidCatch(error: Error, info: React.ErrorInfo): void {
    void info;
    const unknownError: unknown = error;
    const message =
      unknownError instanceof Error
        ? unknownError.message
        : typeof unknownError === "string"
          ? unknownError
          : "Unknown runtime error";
    this.props.report(message || "Unknown runtime error");
  }

  public override render() {
    if (this.state.failed) {
      return (
        <div role="alert" className="p-4 text-sm">
          小程序运行遇到异常，请重新加载。
        </div>
      );
    }
    return this.props.children;
  }
}

function replyError(error: contracts.GuestErrorPayload): sdk.DaydreamError {
  const raw = error as unknown as Record<string, unknown>;
  const retryAfterMs =
    typeof raw.retryAfterMs === "number" && Number.isFinite(raw.retryAfterMs)
      ? raw.retryAfterMs
      : typeof error.retryAfterSeconds === "number"
        ? error.retryAfterSeconds * 1000
        : undefined;
  const details: Record<string, unknown> = error.details ? { ...error.details } : {};
  if (error.issues) details.issues = error.issues;
  if (error.conflict !== undefined) details.conflict = error.conflict;
  const retryable =
    typeof error.retryable === "boolean"
      ? error.retryable
      : typeof error.details?.retryable === "boolean"
        ? error.details.retryable
        : undefined;
  if (retryable !== undefined && details.retryable === undefined) {
    details.retryable = retryable;
  }
  return new sdk.DaydreamError(error.code, error.message, {
    status: error.status,
    retryable,
    retryAfterMs,
    details: Object.keys(details).length > 0 ? details : error.details,
  });
}

function connect(event: MessageEvent) {
  if (event.source !== parent || event.ports.length !== 1 || event.data !== bootNonce) return;
  window.removeEventListener("message", connect);
  const port = event.ports[0]!;
  const send = portPostMsg.bind(port);
  let started = false;
  let closed = false;
  let runtimeHandle: ReturnType<typeof connectGuestRuntime> | undefined;

  const onTrustedGesture = (ev: Event) => {
    if (closed || !(ev instanceof Event)) return;
    const ownGet = getOwnPropDesc(ev, "isTrusted")?.get;
    const getter = ownGet ?? protoIsTrustedGet;
    const trusted = typeof getter === "function" && apply(getter, ev, []) === true;
    if (!trusted) return;
    try {
      send({ type: "userGesture" });
    } catch {
      /* Port may already be closed. */
    }
  };
  window.addEventListener("pointerdown", onTrustedGesture, true);
  window.addEventListener("keydown", onTrustedGesture, true);

  function reportRuntimeError(message: string) {
    if (closed) return;
    const text = String(message || "Unknown runtime error").slice(0, 512);
    try {
      send({ type: "runtimeError", message: text });
    } catch {
      /* The host channel may already be closed. */
    }
  }

  function close() {
    if (closed) return;
    closed = true;
    window.removeEventListener("pointerdown", onTrustedGesture, true);
    window.removeEventListener("keydown", onTrustedGesture, true);
    dropGuestAssets();
    runtimeHandle?.disconnect();
    try {
      send({ type: "fatal" });
    } catch {
      /* Port may already be closed. */
    }
    port.close();
    for (const entry of pending.values())
      entry.reject(
        new sdk.DaydreamError("HOST_DISCONNECTED", "宿主连接已断开", { retryable: false }),
      );
    pending.clear();
  }

  function call(op: string, args: unknown): Promise<unknown> {
    if (closed || pending.size >= 32) {
      return Promise.reject(
        new sdk.DaydreamError("RATE_LIMITED", "请求过多", {
          status: 429,
          retryable: true,
          retryAfterMs: 1000,
        }),
      );
    }
    let req: contracts.GuestRequest | undefined;
    try {
      const candidate = { type: "request" as const, id: ++seq, op, args };
      checkMessage(candidate, maxRequestBytesForOp(op));
      req = GuestRequestSchema.parse(candidate);
    } catch (error) {
      if (isRecord(error)) {
        const code = error.code;
        if (code === "PAYLOAD_TOO_LARGE" || code === "PROTOCOL_ERROR") {
          return Promise.reject(
            new sdk.DaydreamError(code, error instanceof Error ? error.message : code, {
              status: code === "PAYLOAD_TOO_LARGE" ? 413 : 400,
              retryable: false,
            }),
          );
        }
      }
      return Promise.reject(
        new sdk.DaydreamError(
          "VALIDATION_FAILED",
          error instanceof Error ? error.message : "请求参数无效",
          { status: 400 },
        ),
      );
    }
    if (!req) {
      return Promise.reject(
        new sdk.DaydreamError("VALIDATION_FAILED", "请求参数无效", { status: 400 }),
      );
    }
    const request = req;
    return new Promise<unknown>((resolve, reject) => {
      pending.set(request.id, { op: request.op, resolve, reject });
      send(request);
    });
  }

  const onWindowError = (event: ErrorEvent) => {
    const error = event.error;
    reportRuntimeError(
      error instanceof Error
        ? error.message
        : typeof event.message === "string"
          ? event.message
          : "",
    );
  };
  const onUnhandledRejection = (event: PromiseRejectionEvent) => {
    const reason = event.reason;
    reportRuntimeError(
      reason instanceof Error
        ? reason.message
        : typeof reason === "string"
          ? reason
          : "Unhandled rejection",
    );
  };
  window.addEventListener("error", onWindowError);
  window.addEventListener("unhandledrejection", onUnhandledRejection);
  const onPageHide = () => {
    window.removeEventListener("error", onWindowError);
    window.removeEventListener("unhandledrejection", onUnhandledRejection);
    close();
  };
  window.addEventListener("pagehide", onPageHide, { once: true });

  async function handleBeforeUnmount(message: unknown) {
    let timer: number | undefined;
    const work = dispatchGuestControl(message).catch(() => {});
    const timeout = new Promise<void>((resolve) => {
      timer = window.setTimeout(resolve, 250);
    });
    await Promise.race([work, timeout]);
    if (timer !== undefined) clearTimeout(timer);
    if (!closed) {
      try {
        send({ type: "unmountAck" });
      } catch {
        /* Port may already be closed. */
      }
    }
  }

  async function receive(data: unknown) {
    if (!started) {
      checkMessage(data, 5 * 1048576);
      const message = GuestInitSchema.parse(data);
      started = true;
      const initialTheme = message.theme ? theme.parse(message.theme) : ui.guestTheme("light");
      setTheme(initialTheme);
      runtimeHandle = connectGuestRuntime(
        {
          protocol: message.protocol,
          sdkVersion: message.sdkVersion,
          app: message.app,
          user: message.user,
          env: message.env,
          launch: message.launch,
          capabilities: message.capabilities,
          limits: message.limits,
          theme: initialTheme,
        },
        call,
      );
      const style = document.createElement("style");
      style.textContent = message.css;
      document.head.append(style);
      const url = URL.createObjectURL(new Blob([message.code], { type: "text/javascript" }));
      try {
        const App = (await import(/* @vite-ignore */ url)).default as React.ComponentType;
        if (closed) return;
        const root = createRoot(document.getElementById("canvas")!, {
          onUncaughtError: (error) => {
            reportRuntimeError(error instanceof Error ? error.message : String(error));
          },
        });
        function Mounted() {
          React.useLayoutEffect(() => {
            if (!closed) send({ type: "mounted" });
          }, []);
          return null;
        }
        root.render(
          <QueryClientProvider
            client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
          >
            <DaydreamHostProvider
              value={{
                user: message.user,
                requestShareCard: async (input) =>
                  (await call("social.requestShareCard", input)) as ShareCardRpcResult,
              }}
            >
              <MiniAppScopeProvider slug={message.app.slug}>
                <GuestSurface>
                  <GuestErrorBoundary report={reportRuntimeError}>
                    <App />
                  </GuestErrorBoundary>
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
      return;
    }
    const control = GuestControlMessageSchema.safeParse(data);
    if (control.success) {
      if (control.data.type === "theme") {
        setTheme(theme.parse(control.data.theme));
        await dispatchGuestControl(control.data);
        return;
      }
      if (control.data.type === "beforeUnmount") {
        await handleBeforeUnmount(control.data);
        return;
      }
      await dispatchGuestControl(control.data);
      return;
    }
    const reply = ReplySchema.parse(data);
    const entry = pending.get(reply.id);
    if (!entry) throw Error("未知的回复");
    pending.delete(reply.id);
    if (reply.type === "result") {
      entry.resolve(guestResults[entry.op].parse(reply.data));
    } else {
      entry.reject(replyError(reply.error));
    }
  }

  port.onmessage = (message) => {
    void receive(message.data).catch((error: unknown) => {
      reportRuntimeError(error instanceof Error ? error.message : "消息处理失败");
      close();
    });
  };
  port.onmessageerror = close;
  send({ type: "ready" });
}

window.addEventListener("message", connect);
parent.postMessage({ type: "boot", bootNonce }, "*");
