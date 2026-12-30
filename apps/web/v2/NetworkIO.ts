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
type Scope = NetworkContext & {
  lease: string;
  channel: string;
  localSession: string;
  localChannel: string;
};
type Run = { session: string; channel: string };
type Proof = () => RecordContext & { source: string; localSession: string; localChannel: string };
type Wire = {
  protocol: NetworkRoute["protocol"];
  channel?: string;
  validate: () => Promise<void>;
  read: () => Promise<Frame>;
  write: (text: string, finish: boolean) => Promise<void>;
  close: () => void;
};
function ensure(value: unknown, error = "NETWORK_DENIED"): asserts value {
  if (!value) throw Error(error);
}
const size = (s: string) => new TextEncoder().encode(s).length;
const release = (lease: string) => void rpc("releaseNetwork", { lease }).catch(() => {});
async function nativeWire(context: NetworkContext, proof: Proof, text: string): Promise<Wire> {
  // The native backend resolves the destination, obtains local permission
  // and consumes the lease. No transport token is held by the renderer.
  const { channel, protocol } = await rpc<{
    channel: string;
    protocol: NetworkRoute["protocol"];
  }>("netIO", { ...context, ...proof(), operation: "open", text });
  return {
    protocol,
    channel,
    validate: () => rpc("netIO", { ...proof(), operation: "read", channel, validateOnly: true }),
    read: () => rpc<Frame>("netIO", { ...proof(), operation: "read", channel }),
    write: (text, finish) =>
      rpc("netIO", { ...proof(), operation: "write", channel, text, finish }),
    close: () => {
      void rpc("netIO", { operation: "close", channel }).catch(() => {});
    },
  };
}

// Repeat the public literal-address check in the actual browser. A remote
// compatibility site cannot nominate its own loopback or a DNS alias.
function publicAddress(host: string) {
  if (host.startsWith("[")) {
    const [first, second] = host.slice(1, -1).split(":");
    const a = Number.parseInt(first ?? "", 16);
    const b = Number.parseInt(second || "0", 16);
    return (
      a >= 0x2000 &&
      a < 0x4000 &&
      a !== 0x2002 &&
      !(a === 0x2001 && (b <= 0x01ff || b === 0x0db8)) &&
      !(a === 0x3fff && b <= 0x0fff)
    );
  }
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) return false;
  const [a = 0, b = 0, c = 0] = host.split(".").map(Number);
  return !(
    a === 0 ||
    a === 10 ||
    a === 127 ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && ((b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99) || b === 168)) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113)
  );
}

function webEligible(route: NetworkRoute) {
  try {
    const url = new URL(route.url);
    return (
      route.web === true &&
      route.cleartext === false &&
      route.zone === "netPublic" &&
      (route.method === "GET"
        ? ["request", "stream", "sse"].includes(route.protocol)
        : route.method === "POST" && route.protocol === "request") &&
      typeof route.approval === "string" &&
      route.approval.length > 0 &&
      url.origin !== location.origin &&
      url.hostname !== location.hostname &&
      url.protocol === "https:" &&
      url.port !== "0" &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash &&
      route.url.length <= 512 &&
      (url.href === route.url || url.href === `${route.url}/`) &&
      /^\/[A-Za-z0-9/_\-.]*$/.test(url.pathname) &&
      !url.pathname.includes("//") &&
      publicAddress(url.hostname)
    );
  } catch {
    return false;
  }
}
async function browserWire(
  scope: Scope,
  approved: NetworkRoute,
  proof: Proof,
  text: string,
  valid: () => boolean,
  controller: AbortController,
): Promise<Wire> {
  const signal = controller.signal;
  let timer: number | undefined;
  let idle = performance.now();
  signal.addEventListener(
    "abort",
    () => {
      window.clearTimeout(timer);
      release(scope.lease);
    },
    { once: true },
  );
  function close() {
    controller.abort();
  }
  const meter = async (bytes: number, heartbeat = false) => {
    ensure(valid() && !signal.aborted);
    const body = heartbeat
      ? { ...scope, op: "pulse", bytes: 0 }
      : { ...scope, ...proof(), op: "deliver", bytes };
    await rpc("network", body, signal);
    ensure(valid() && !signal.aborted);
  };
  const poll = async () => {
    try {
      ensure(performance.now() - idle < 60000);
      await meter(0, true);
      timer = window.setTimeout(() => void poll(), 1500);
    } catch {
      close();
    }
  };
  try {
    const route = await rpc<NetworkRoute>(
      "network",
      { ...scope, ...proof(), op: "claim", bytes: size(text) },
      signal,
    );
    ensure(
      valid() &&
        !signal.aborted &&
        webEligible(route) &&
        route.approval === approved.approval &&
        route.url === approved.url &&
        route.provider === scope.provider &&
        route.service === scope.service &&
        route.protocol === approved.protocol &&
        route.method === approved.method,
      "NETWORK_BROWSER_ISOLATION",
    );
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
    ensure(valid() && !signal.aborted);
    ensure(
      !answer.redirected && (answer.status < 300 || answer.status >= 400),
      "NETWORK_REDIRECT_DENIED",
    );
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
      protocol: route.protocol,
      channel: scope.channel,
      validate: () => meter(0),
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
type Session = { wire: Wire; decoder: TextDecoder; events?: ServerEvents; preallowed: boolean };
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
  binding: () => Run | undefined,
  preallowed: () => boolean,
) {
  const connections = new Map<string, Session>();
  const pending = new Map<AbortController, boolean>();
  const accepted = new Map<string, string>();
  let disposed = false;
  let generation = 0;
  const valid = () => !disposed && online();
  const reset = () => {
    generation++;
    accepted.clear();
    for (const controller of pending.keys()) controller.abort();
    for (const id of connections.keys()) close(id);
  };
  const revoke = () => {
    if (native || preallowed()) return;
    for (const [controller, usesPreset] of pending) {
      if (usesPreset) controller.abort();
    }
    for (const [id, row] of connections) {
      if (row.preallowed) close(id);
    }
  };
  const disconnect = (event: Event) => {
    if ((event as CustomEvent<string>).detail === identity.dream) reset();
  };
  const connection = (
    globalThis.navigator as (Navigator & { connection?: EventTarget }) | undefined
  )?.connection;
  if (!native) {
    window.addEventListener?.("offline", reset);
    window.addEventListener?.("online", reset);
    connection?.addEventListener("change", reset);
    window.addEventListener?.("hotel-device-revoked", revoke);
  }
  window.addEventListener?.("hotel-network-disconnect", disconnect);
  function close(id: string) {
    const row = connections.get(id);
    if (row) {
      connections.delete(id);
      row.wire.close();
    }
  }
  async function read(id: string, row: Session, all = false) {
    let text = "";
    do {
      const event = row.events?.next();
      if (event) {
        // Even an event already buffered locally needs a live lease.
        await row.wire.validate();
        ensure(valid() && connections.get(id) === row);
        return event;
      }
      const frame = await row.wire.read();
      ensure(valid() && connections.get(id) === row);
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
      const run = binding();
      ensure(run?.session && run.channel, "NETWORK_CLOSED");
      const start = generation;
      const current = () =>
        valid() &&
        start === generation &&
        binding()?.session === run.session &&
        binding()?.channel === run.channel;
      const proof = () => {
        ensure(current(), "NETWORK_CLOSED");
        // The current module ticket changes on each interaction. Never
        // retain it in a lease, background renewal, or cleanup request.
        return { ...identity, source, localSession: run.session, localChannel: run.channel };
      };
      const scope: NetworkContext & { sdk: 5; protocolVersion: 5; manifestVersion: 1 } = {
        dream: identity.dream,
        version: identity.version,
        digest: identity.digest,
        epoch: identity.epoch,
        hostSdkVersion: identity.hostSdkVersion,
        sdk: 5,
        protocolVersion: 5,
        manifestVersion: 1,
        source,
        service,
        provider,
      };
      let wire: Wire;
      let dependsOnPreset = false;
      if (native && name === "net.request") {
        wire = await nativeWire(scope, proof, data);
      } else {
        const route = await networkStatus(rpc, { ...scope, ...proof() });
        ensure(current());
        if (!native && !webEligible(route)) throw Error("NETWORK_BROWSER_ISOLATION");
        ensure(route.provider === provider && route.service === service);
        if (name === "net.status") {
          return {
            url: route.url,
            method: route.method,
            protocol: route.protocol,
            provider,
            consentScope: "run",
          };
        }
        ensure((route.method === "POST" && route.protocol === "request") || !data);
        const key = JSON.stringify([run.session, source, service, provider]);
        const target = JSON.stringify([route.approval, route.url, route.method, route.protocol]);
        if (accepted.get(key) !== target) {
          accepted.delete(key);
          if (preallowed()) dependsOnPreset = true;
          else {
            ensure((await ask(route)) && current(), "NETWORK_CANCELLED");
            accepted.set(key, target);
          }
        }
        const permitted = () => current() && (!dependsOnPreset || preallowed());
        const { lease, channel } = await rpc<{ lease: string; channel: string }>("network", {
          ...scope,
          ...proof(),
          op: "acquire",
          approval: route.approval,
        });
        if (!permitted()) {
          release(lease);
          throw Error("NETWORK_CLOSED");
        }
        const controller = new AbortController();
        pending.set(controller, dependsOnPreset);
        try {
          wire = await browserWire(
            {
              ...scope,
              lease,
              channel,
              localSession: run.session,
              localChannel: run.channel,
            },
            route,
            proof,
            data,
            permitted,
            controller,
          );
        } finally {
          pending.delete(controller);
        }
      }
      const id = wire.channel ?? crypto.randomUUID();
      try {
        ensure(current() && (!dependsOnPreset || preallowed()));
        const row: Session = {
          wire,
          preallowed: dependsOnPreset,
          decoder: new TextDecoder("utf-8", { fatal: true }),
        };
        if (wire.protocol === "sse") row.events = new ServerEvents();
        connections.set(id, row);
        return wire.protocol === "request" ? await read(id, row, true) : { channel: id };
      } catch (e) {
        if (connections.has(id)) close(id);
        else wire.close();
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
        ensure(valid() && connections.get(id) === row);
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
      reset();
      if (!native) {
        window.removeEventListener?.("offline", reset);
        window.removeEventListener?.("online", reset);
        connection?.removeEventListener("change", reset);
        window.removeEventListener?.("hotel-device-revoked", revoke);
      }
      window.removeEventListener?.("hotel-network-disconnect", disconnect);
    },
  };
}
