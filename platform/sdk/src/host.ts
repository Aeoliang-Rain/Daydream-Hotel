import { type FileCommand, fileCommands } from "./files.js";
import {
  type Bridge,
  type Capabilities,
  type Snapshot,
  type Update,
  manifestVersion,
  sdkVersion,
} from "./index.js";
export type PackageIdentity = {
  dream: string;
  version: string;
  digest: string;
  sdk: 1 | 2 | 3 | 4;
};
export type Transport = <T>(command: string, data?: unknown) => Promise<T>;
export function bindHost(
  identity: PackageIdentity,
  initial: Snapshot,
  capabilities: () => Promise<Capabilities>,
  call: Transport,
  restart: () => Promise<void>,
  terminate: () => void,
) {
  const fixed = Object.freeze({
    ...identity,
    protocolVersion: identity.sdk,
    manifestVersion,
    hostSdkVersion: sdkVersion,
  });
  const events = new Set<(s: Snapshot) => void>();
  const updates = new Set<(u: Update) => void>();
  let snapshot = structuredClone(initial);
  let epoch: number | undefined;
  let last = "";
  let closed = false;
  let blocked = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let restarting: Promise<void> | undefined;
  const close = () => {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    events.clear();
    updates.clear();
    terminate();
  };
  const renew = () => {
    if (closed) return Promise.reject(Error("CLOSED"));
    restarting ??= restart().finally(close);
    return restarting;
  };
  function notify(u: Update) {
    if (closed) return;
    if (u.state === "VERSION_REVOKED") {
      close();
      return;
    }
    if (blocked || last === u.state + u.target) return;
    last = u.state + u.target;
    if (u.state === "UPDATE_REQUIRED") {
      blocked = true;
      timer = setTimeout(() => {
        void renew().catch(() => {});
      }, 30000);
    }
    for (const fn of updates) fn(structuredClone(u));
  }
  const bridge: Bridge = {
    getEnvSnapshot: () => structuredClone(snapshot),
    subscribeEnv(fn) {
      events.add(fn);
      return () => events.delete(fn);
    },
    subscribeUpdates(fn) {
      updates.add(fn);
      return () => updates.delete(fn);
    },
    async capabilities() {
      if (closed) throw Error("CLOSED");
      const result = await capabilities();
      if (closed) throw Error("CLOSED");
      return structuredClone(result);
    },
    restart: renew,
    async request<T>(cmd: FileCommand | "check" | "read" | "write" | "delete", args: unknown) {
      if (closed || blocked) throw Error(closed ? "CLOSED" : "UPDATE_REQUIRED");
      if (![...fileCommands, "check", "read", "write", "delete"].includes(cmd))
        throw Error("DENIED");
      if (epoch === undefined && cmd !== "check") await bridge.request("check", {});
      if (closed || blocked) throw Error("CLOSED");
      try {
        const response = await call<Update & { result: T }>(cmd, {
          ...structuredClone(args as object),
          ...fixed,
          epoch,
        });
        if (closed || blocked) throw Error("CLOSED");
        if (epoch !== undefined && epoch !== response.epoch) throw Error("DATA_GENERATION_CHANGED");
        epoch = response.epoch;
        notify(response);
        if (closed || blocked) throw Error("CLOSED");
        return cmd === "check" ? (response as T) : response.result;
      } catch (error) {
        const code = error instanceof Error ? error.message : "";
        if (code === "VERSION_REVOKED" || code === "UPDATE_REQUIRED")
          notify({ state: code, epoch: epoch ?? 0, target: "", deadline: null });
        throw error;
      }
    },
  };
  return {
    bridge: Object.freeze(bridge),
    close,
    notify,
    resize(next: Snapshot) {
      if (closed) return;
      snapshot = structuredClone(next);
      for (const fn of events) fn(structuredClone(snapshot));
    },
  };
}
