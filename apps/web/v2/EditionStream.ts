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

export function listenEditions(items: Subscriber[]) {
  let closed = false;
  let current: WebSocket | undefined;
  let timer: number | undefined;
  let backoff = 1000;
  const controller = new AbortController();
  function retry() {
    if (closed) return;
    timer = window.setTimeout(connect, backoff);
    backoff = Math.min(backoff * 2, 30000);
  }
  async function connect() {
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
          backoff = 1000;
          for (const [i, row] of rows.entries()) {
            if (closed) break;
            items[i]?.receive(row);
          }
        } catch {
          socket.close();
        }
      };
      socket.onclose = () => {
        if (current !== socket) return;
        current = undefined;
        retry();
      };
    } catch {
      retry();
    }
  }
  void connect();
  return () => {
    closed = true;
    controller.abort();
    window.clearTimeout(timer);
    current?.close();
  };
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
      if (clients.has(subscriber)) receive(event);
    },
  };
  if (!clients.size) window.addEventListener("hotel-connection", refresh);
  clients.add(subscriber);
  refresh();
  return () => {
    clients.delete(subscriber);
    if (!clients.size) window.removeEventListener("hotel-connection", refresh);
    refresh();
  };
}
