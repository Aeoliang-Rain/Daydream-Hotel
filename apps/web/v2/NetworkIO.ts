import {
  type NetworkContext,
  type NetworkRoute,
  networkStatus,
} from "../../../platform/sdk/src/network";
import type { Invocation } from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { native, rpc } from "./connection";

export type Ask = (route: NetworkRoute) => Promise<boolean>;
type Frame = { text?: string; chunk?: string; pending?: boolean; done?: boolean; status?: number };
type Scope = NetworkContext & { lease: string };
type Wire = {
  read: () => Promise<Frame>;
  write: (text: string, finish: boolean) => Promise<void>;
  close: () => void;
};
function ensure(value: unknown, error = "NETWORK_DENIED"): asserts value {
  if (!value) throw Error(error);
}
const size = (s: string) => new TextEncoder().encode(s).length;
const release = (lease: string) => void rpc("releaseNetwork", { lease }).catch(() => {});
async function nativeWire(scope: Scope, text: string): Promise<Wire> {
  const { channel } = await rpc<{ channel: string }>("netIO", { operation: "open", scope, text });
  return {
    read: () => rpc<Frame>("netIO", { operation: "read", channel }),
    write: (text, finish) => rpc("netIO", { operation: "write", channel, text, finish }),
    close: () => {
      void rpc("netIO", { operation: "close", channel }).catch(() => {});
    },
  };
}
function webEligible(route: NetworkRoute) {
  // Browsers do not let the host pin DNS, exclude WebSocket cookies, or
  // verify a LAN peer. Keep those paths on the actual native device.
  return (
    route.web === true &&
    !route.cleartext &&
    route.zone === "netPublic" &&
    route.protocol !== "socket" &&
    !(route.protocol === "stream" && route.method === "POST") &&
    new URL(route.url).origin !== location.origin &&
    new URL(route.url).protocol === "https:"
  );
}
async function browserWire(scope: Scope, text: string, valid: () => boolean): Promise<Wire> {
  const controller = new AbortController();
  const signal = controller.signal;
  let timer: number | undefined;
  let idle = performance.now();
  function close() {
    controller.abort();
    window.clearTimeout(timer);
  }
  const meter = async (bytes: number) => {
    ensure(valid() && !signal.aborted);
    await rpc("network", { ...scope, op: "pulse", bytes }, signal);
    ensure(valid() && !signal.aborted);
  };
  const poll = async () => {
    try {
      ensure(performance.now() - idle < 60000);
      await meter(0);
      timer = window.setTimeout(() => void poll(), 1500);
    } catch {
      close();
    }
  };
  try {
    const route = await rpc<NetworkRoute>(
      "network",
      { ...scope, op: "claim", bytes: size(text) },
      signal,
    );
    ensure(valid() && webEligible(route), "NETWORK_BROWSER_ISOLATION");
    timer = window.setTimeout(() => void poll(), 1500);
    const answer = await fetch(route.url, {
      method: route.method,
      mode: "cors",
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      referrerPolicy: "no-referrer",
      referrer: "",
      signal,
      headers: route.protocol === "sse" ? { accept: "text/event-stream" } : {},
      body: route.method === "POST" ? text : undefined,
    });
    if (route.protocol === "sse")
      ensure(
        answer.ok &&
          answer.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() ===
            "text/event-stream",
        "NETWORK_SSE_TYPE",
      );
    const reader = answer.body?.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let chunk = new Uint8Array(0);
    return {
      async read() {
        idle = performance.now();
        if (!chunk.length) {
          const next = await reader?.read();
          if (!next || next.done) {
            await meter(0);
            return { done: true, status: answer.status, text: decoder.decode() };
          }
          ensure(next.value.length <= 262144, "NETWORK_MESSAGE_LIMIT");
          chunk = new Uint8Array(next.value);
        }
        const part = chunk.subarray(0, 8192);
        chunk = chunk.subarray(part.length);
        await meter(part.length);
        return { status: answer.status, text: decoder.decode(part, { stream: true }) };
      },
      async write() {
        throw Error("NETWORK_BROWSER_ISOLATION");
      },
      close,
    };
  } catch (e) {
    close();
    if (e instanceof Error && e.message.startsWith("NETWORK_")) throw e;
    throw Error("NETWORK_BROWSER_UNAVAILABLE");
  }
}

export class ServerEvents {
  private buffer = "";
  private lastId = "";
  push(text: string) {
    this.buffer += text;
    ensure(this.buffer.length <= 24576, "NETWORK_MESSAGE_LIMIT");
  }
  next(): { event: string; id: string; text: string } | undefined {
    for (;;) {
      // A CR at a chunk boundary can be the first half of CRLF.
      const match = /(?:\r\n|\r(?!\n)|\n)(?:\r\n|\r(?!\n|$)|\n)/.exec(this.buffer);
      if (!match) return;
      const body = this.buffer.slice(0, match.index);
      this.buffer = this.buffer.slice(match.index + match[0].length);
      let event = "message";
      const data: string[] = [];
      for (const line of body.split(/\r\n|\r|\n/)) {
        const i = line.indexOf(":");
        const name = i < 0 ? line : line.slice(0, i);
        const value = i < 0 ? "" : line.slice(i + 1).replace(/^ /, "");
        if (name === "event") event = value || "message";
        if (name === "id" && !value.includes("\0")) this.lastId = value;
        if (name === "data") data.push(value);
      }
      if (data.length) return { event, id: this.lastId, text: data.join("\n") };
    }
  }
}
type Session = { scope: Scope; wire: Wire; decoder: TextDecoder; events?: ServerEvents };
function part(row: Session, frame: Frame) {
  if (frame.text !== undefined) return frame.text;
  const bytes = frame.chunk
    ? Uint8Array.from(atob(frame.chunk.replaceAll("-", "+").replaceAll("_", "/")), (x) =>
        x.charCodeAt(0),
      )
    : undefined;
  return row.decoder.decode(bytes, { stream: !frame.done });
}
export function networkBridge(
  identity: RecordContext,
  source: string,
  ask: Ask,
  online: () => boolean,
) {
  const connections = new Map<string, Session>();
  let disposed = false;
  const valid = () => !disposed && online();
  function close(id: string) {
    const row = connections.get(id);
    if (row) {
      connections.delete(id);
      row.wire.close();
      release(row.scope.lease);
    }
  }
  async function read(id: string, row: Session, all = false) {
    let text = "";
    do {
      const event = row.events?.next();
      if (event) {
        // Even an event already buffered locally needs a live lease.
        await rpc("network", { ...row.scope, op: "pulse", bytes: 0 });
        ensure(valid());
        return event;
      }
      const frame = await row.wire.read();
      ensure(valid());
      if (frame.pending) {
        if (all) throw Error("NETWORK_TIMEOUT");
        return { pending: true };
      }
      text += part(row, frame);
      ensure(size(text) <= 16384, "NETWORK_MESSAGE_LIMIT");
      if (row.events) {
        row.events.push(text);
        text = "";
        if (!frame.done) {
          const event = row.events.next();
          return event ?? { pending: true };
        }
      }
      if (frame.done || !all) {
        if (frame.done) close(id);
        return { status: frame.status, text, done: frame.done === true };
      }
    } while (valid());
    throw Error("NETWORK_CLOSED");
  }
  async function invoke({ name, input }: Invocation) {
    ensure(valid(), "NETWORK_CLOSED");
    const data = input.text ?? "";
    ensure(typeof data === "string" && size(data) <= 16384, "NETWORK_MESSAGE_LIMIT");
    if (name === "net.status" || name === "net.request") {
      const { service, provider } = input;
      ensure(
        typeof service === "string" &&
          service.length <= 48 &&
          (provider === "developer" || provider === "instance" || provider === "traveler"),
      );
      const scope: NetworkContext & { sdk: 5; protocolVersion: 5; manifestVersion: 1 } = {
        ...identity,
        sdk: 5,
        protocolVersion: 5,
        manifestVersion: 1,
        source,
        service,
        provider,
      };
      const route = await networkStatus(rpc, scope);
      ensure(valid());
      if (!native && !webEligible(route)) throw Error("NETWORK_BROWSER_ISOLATION");
      if (name === "net.status")
        return {
          url: route.url,
          method: route.method,
          protocol: route.protocol,
          provider,
          confirmEach: true,
        };
      ensure((route.method === "POST" && route.protocol === "request") || !data);
      ensure((await ask(route)) && valid(), "NETWORK_CANCELLED");
      const { lease } = await rpc<{ lease: string }>("network", {
        ...scope,
        op: "acquire",
        approval: route.approval,
      });
      const request = { ...scope, lease };
      const id = crypto.randomUUID();
      try {
        ensure(valid());
        const wire = await (native ? nativeWire(request, data) : browserWire(request, data, valid));
        const row: Session = {
          wire,
          scope: request,
          decoder: new TextDecoder("utf-8", { fatal: true }),
        };
        if (route.protocol === "sse") row.events = new ServerEvents();
        connections.set(id, row);
        ensure(valid());
        return route.protocol === "request" ? await read(id, row, true) : { channel: id };
      } catch (e) {
        if (connections.has(id)) close(id);
        else release(lease);
        throw e;
      }
    }
    const id = input.channel;
    ensure(typeof id === "string");
    const row = connections.get(id);
    ensure(row, "NETWORK_CLOSED");
    try {
      if (name === "net.read") return await read(id, row);
      if (name === "net.write") {
        await row.wire.write(data, input.finish === true);
        ensure(valid());
        return { written: true };
      }
      ensure(name === "net.close");
      close(id);
      return { done: true };
    } catch (e) {
      close(id);
      throw e;
    }
  }
  return {
    invoke,
    dispose() {
      disposed = true;
      for (const id of connections.keys()) close(id);
    },
  };
}
