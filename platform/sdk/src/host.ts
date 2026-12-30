import type { SealedCommand, SecureRequest } from "./e2ee.js";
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
  sdk: 5;
};
export type Transport = <T>(command: string, data?: unknown) => Promise<T>;
export function bindHost(
  identity: PackageIdentity,
  initial: Snapshot,
  capabilities: () => Promise<Capabilities>,
  call: Transport,
  restart: () => Promise<void>,
  terminate: () => void,
  protectedHost?: { request: SecureRequest; dispose: () => void },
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
  // A launch which receives decrypted material cannot then export it via
  // ordinary records, uploads, or a different room. Retain this restriction
  // through revocation and re-authorization until the guest is destroyed.
  let isolated = false;
  let disposed = false;
  const release = () => {
    if (disposed) return;
    disposed = true;
    protectedHost?.dispose();
  };
  const close = () => {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    release();
    events.clear();
    updates.clear();
    terminate();
  };
  const renew = () => {
    if (closed) return Promise.reject(Error("CLOSED"));
    // A refused upgrade must not destroy an unsaved draft. Keep the
    // original blocked instance available for an explicit retry only.
    restarting ??= restart().then(close, (error) => {
      restarting = undefined;
      throw error;
    });
    return restarting;
  };
  function notify(u: Update) {
    if (closed) return;
    if (u.state === "VERSION_REVOKED") {
      close();
      return;
    }
    const key = JSON.stringify([u.state, u.target, u.deadline]);
    if (blocked || last === key) return;
    last = key;
    if (u.state === "UPDATE_REQUIRED") {
      blocked = true;
      release();
      timer = setTimeout(() => {
        void renew().catch(() => {});
      }, 30000);
    }
    for (const fn of updates) fn(structuredClone(u));
  }
  const bridge: Bridge = {
    async secure<T>(cmd: SealedCommand, data: unknown) {
      if (closed || blocked) throw Error("CLOSED");
      if (!protectedHost) throw Error("E2EE_UNAVAILABLE");
      const payload = structuredClone(data);
      if (
        isolated &&
        ![
          "devices.status",
          "sessions.watch",
          "sessions.close",
          "messages.list",
          "messages.read",
          "history.status",
          "history.requestRecovery",
        ].includes(cmd)
      )
        throw Error("PRIVATE_SESSION");

      if (
        cmd === "history.requestRecovery" &&
        (!payload ||
          typeof payload !== "object" ||
          Array.isArray(payload) ||
          Object.keys(payload).length)
      )
        throw Error("OPERATION_DENIED");
      const value = await protectedHost.request<T>(cmd, payload);
      if (cmd === "messages.read") isolated = true;
      if (closed || blocked) throw Error("CLOSED");
      if (cmd === "history.requestRecovery") return { completed: false } as T;
      return structuredClone(value);
    },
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
    async request<T>(cmd: "check", _args: unknown) {
      if (closed) throw Error("CLOSED");
      if (cmd !== "check") throw Error("DENIED");
      try {
        const response = await call<Update>(cmd, {
          ...fixed,
          epoch,
        });
        if (closed) throw Error("CLOSED");
        if (epoch !== undefined && epoch !== response.epoch) throw Error("DATA_GENERATION_CHANGED");
        epoch = response.epoch;
        notify(response);
        if (closed || blocked) throw Error("CLOSED");
        return response as T;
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
