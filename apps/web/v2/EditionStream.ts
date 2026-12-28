import type { Update } from "../../../platform/sdk/src/index";
import { hotelReachable, rpc } from "./connection";

export interface Binding {
  dream: string;
  version: string;
  digest: string;
  sdk: number;
  epoch: number;
  hostSdkVersion: string;
  protocolVersion: number;
  manifestVersion: number;
}
type Notice =
  | (Update & { dream: string; digest: string; version?: string; targetVersion?: string })
  | { state: "DENIED"; reason: string; dream: string; digest: string };
type Subscriber = { binding: Binding; receive: (event: Notice) => void };
const clients = new Set<Subscriber>();
let close: (() => void) | undefined;
let changed = false;

const terminalErrors = new Set([
  "SIGNED_OUT",
  "ACCOUNT_CHANGED",
  "NATIVE_EXPIRED",
  "SESSION_CLOSED",
  "DENIED",
  "POLICY_DENIED",
  "OPERATION_DENIED",
  "APPROVAL_REQUIRED",
  "CAPABILITY_DISABLED",
  "INVALID_PACKAGE",
  "UNVERIFIED_BUILD",
  "PROTOCOL_DISABLED",
  "PROTOCOL_INCOMPATIBLE",
  "PROTOCOL_HELD",
  "VERSION_REVOKED",
  "INVALID_WATCH",
]);

export function listenEditions(subscribers: Subscriber[]) {
  let closed = false;
  let current: WebSocket | undefined;
  let timer: number | undefined;
  let backoff = 1000;
  const controller = new AbortController();
  const retired = new Set<Subscriber>();
  function stop() {
    if (closed) return;
    closed = true;
    controller.abort();
    window.clearTimeout(timer);
    const socket = current;
    current = undefined;
    socket?.close();
  }
  function retry() {
    if (closed || hotelReachable() === false) return;
    // Keep some delay even when randomness is near zero. A short-lived
    // socket delivering its initial snapshot must not reset the backoff.
    const delay = Math.round(backoff * (0.5 + Math.random() * 0.5));
    timer = window.setTimeout(connect, delay);
    backoff = Math.min(backoff * 2, 30000);
  }
  async function connect() {
    if (closed || hotelReachable() === false) return;
    const items = subscribers.filter((item) => !retired.has(item));
    if (!items.length) return stop();
    try {
      const result = await rpc<{ ticket: string }>(
        "versionChannel",
        { bindings: items.map((i) => i.binding) },
        controller.signal,
      );
      if (closed) return;
      if (!/^[a-f0-9-]{36}$/.test(result.ticket)) throw Error("INVALID_WATCH");
      const url = new URL("./client/versions", location.href);
      url.protocol = location.protocol === "https:" ? "wss:" : "ws:";
      const socket = new WebSocket(url);
      current = socket;
      const connectedAt = Date.now();
      socket.onopen = () => {
        if (!closed && current === socket) socket.send(result.ticket);
      };
      socket.onmessage = (message) => {
        if (closed || socket !== current) return;
        try {
          if (typeof message.data !== "string" || message.data.length > 32768)
            throw Error("INVALID_WATCH");
          const rows = JSON.parse(message.data) as Notice[];
          if (!Array.isArray(rows) || rows.length !== items.length) throw Error("INVALID_WATCH");
          for (const [i, row] of rows.entries()) {
            const binding = items[i]?.binding;
            if (
              !binding ||
              row.dream !== binding.dream ||
              row.digest !== binding.digest ||
              ![
                "CURRENT",
                "UPDATE_AVAILABLE",
                "UPDATE_REQUIRED",
                "VERSION_REVOKED",
                "DENIED",
              ].includes(row.state)
            )
              throw Error("INVALID_WATCH");
          }
          for (const [i, row] of rows.entries()) {
            if (closed) break;
            const item = items[i];
            if (!item || retired.has(item)) continue;
            if (row.state === "DENIED" || row.state === "VERSION_REVOKED") retired.add(item);
            item.receive(row);
          }
          if (retired.size === subscribers.length) stop();
        } catch {
          stop();
        }
      };
      socket.onclose = (event) => {
        if (current !== socket) return;
        current = undefined;
        if ([1002, 1003, 1007, 1008, 1009].includes(event?.code)) return stop();
        if (Date.now() - connectedAt >= 30000) backoff = 1000;
        retry();
      };
    } catch (error) {
      if (error instanceof Error && terminalErrors.has(error.message)) return stop();
      retry();
    }
  }
  void connect();
  return stop;
}

// A single socket multiplexes the current workspace. Capture the generation
// chosen by its owner. A switch invalidates outstanding tickets and callbacks.
function refresh() {
  if (changed) return;
  changed = true;
  queueMicrotask(() => {
    changed = false;
    close?.();
    close = undefined;
    if (hotelReachable() === false || !clients.size) return;
    const items = [...clients];
    const stops: (() => void)[] = [];
    for (let n = 0; n < items.length; n += 16) stops.push(listenEditions(items.slice(n, n + 16)));
    close = () => {
      for (const stop of stops) stop();
    };
  });
}
export function watchEdition(binding: Binding, receive: Subscriber["receive"]) {
  const subscriber: Subscriber = {
    binding,
    receive(event) {
      // A sibling may close this dream while dispatching the same batch.
      if (!clients.has(subscriber)) return;
      if (event.state === "DENIED" || event.state === "VERSION_REVOKED") unsubscribe();
      receive(event);
    },
  };
  if (!clients.size) window.addEventListener("hotel-connection", refresh);
  clients.add(subscriber);
  refresh();
  function unsubscribe() {
    if (!clients.delete(subscriber)) return;
    if (!clients.size) window.removeEventListener("hotel-connection", refresh);
    refresh();
  }
  return unsubscribe;
}
