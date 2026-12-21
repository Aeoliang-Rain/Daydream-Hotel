import type { Transport } from "./host.js";
import { type RecordContext, cloudRecords } from "./records.js";

export type CloudPrompt = {
  state: "pending";
  id: string;
  mode: "external" | "internal";
  transport: "direct" | "tunnel";
  url: string;
  expires: number;
};
export type SyncCiphertext = {
  format: "daydream.autosync/1";
  scope: {
    instanceId: string;
    userId: string;
    dreamId: string;
    objectId: string;
    keyVersion: number;
    itemId: string;
    revision: number;
  };
  nonceB64: string;
  ciphertextB64: string;
};
export type SyncPulledObject = {
  objectId: string;
  resource: string;
  kind: "database" | "folder";
  keyVersion: number;
  localDigest: string;
  items: SyncCiphertext[];
};
export type SyncPullResult = {
  epoch: number;
  dream: string;
  objects: SyncPulledObject[];
};
export type SyncKeyGrant = {
  objectId: string;
  localDigest: string;
  mode: "once" | "running" | "remember";
  version: number;
  keyB64: string;
};
export type CloudDecision<T> =
  | { state: "approved"; value: T; syncKey?: SyncKeyGrant }
  | CloudPrompt;
export type CloudPreference = {
  object: string;
  resource: string;
  dream: string;
  title: string;
  updated: string;
  declaration: { purpose: string; contents: string[]; revision: number };
};

export function pullEncryptedSync(call: Transport, context: RecordContext, resource?: string) {
  const { dream, digest, version, epoch, hostSdkVersion } = context;
  return call<SyncPullResult>("syncPull", {
    dream,
    digest,
    version,
    epoch,
    hostSdkVersion,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
    ...(resource ? { resource } : {}),
  });
}

export function readCachedSync(
  call: Transport,
  args: {
    dream: string;
    resource: string;
    localDigest: string;
    run?: string;
    syncKey?: Pick<SyncKeyGrant, "version" | "keyB64">;
  },
) {
  return call<{
    objectId: string;
    resource: string;
    keyVersion: number;
    items: { itemId: string; revision: number; value: unknown }[];
  }>("syncCachedRead", args);
}

export function cloudPreferences(call: Transport) {
  return {
    list: () => call<CloudPreference[]>("privacyPreferences"),
    forget: (object: string) => call<{ cleared: boolean }>("forgetPrivacy", { object }),
  };
}

/** Host-only transport. The provided renderer opens the exact, verified
 * HTTPS destination in its proper trusted context. It cannot grant access;
 * the hotel checks the independent identity page on every poll. */
export async function startCloudSession(
  call: Transport,
  context: RecordContext,
  source: string,
  open: (prompt: CloudPrompt) => Promise<void>,
  signal?: AbortSignal,
) {
  const { dream, digest, version, epoch, hostSdkVersion } = context;
  const fixed = {
    dream,
    digest,
    version,
    epoch,
    hostSdkVersion,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
  };
  const { run } = await call<{ run: string }>("startPrivacyRun", { ...fixed, source });
  let active = true;
  const onceSyncKeys = new Map<string, SyncKeyGrant>();
  const cancel = (prompt: string) => call("cancelPrivacy", { ...fixed, run, prompt });
  const request = async <T>(
    resource: string,
    operation: unknown,
    id = crypto.randomUUID() as string,
  ) => {
    if (!active) throw Error("PRIVACY_CONTEXT_CHANGED");
    const selection = {
      ...fixed,
      run,
      resource,
      operation: structuredClone(operation),
      request: id,
    };
    signal?.throwIfAborted();
    let response = await call<CloudDecision<T>>("privacyRead", selection);
    if (response.state === "approved") {
      signal?.throwIfAborted();
      if (!active) throw Error("PRIVACY_CONTEXT_CHANGED");
      if (response.syncKey) onceSyncKeys.set(resource, response.syncKey);
      return response.value;
    }
    const prompt = response.id;
    try {
      const target = new URL(response.url);
      if (
        target.protocol !== "https:" ||
        target.href !== `${target.origin}/_ddh/privacy/${prompt}` ||
        !active
      )
        throw Error("PRIVACY_CONTEXT_CHANGED");
      signal?.throwIfAborted();
      await open(response);
      while (active) {
        signal?.throwIfAborted();
        response = await call<CloudDecision<T>>("privacyRead", { ...selection, prompt });
        signal?.throwIfAborted();
        if (!active) break;
        if (response.state === "approved") {
          if (response.syncKey) onceSyncKeys.set(resource, response.syncKey);
          return response.value;
        }
        if (response.id !== prompt || response.expires <= Date.now() / 1000)
          throw Error("PRIVACY_EXPIRED");
        await new Promise((resolve) => setTimeout(resolve, 500));
      }
      throw Error("PRIVACY_CONTEXT_CHANGED");
    } catch (error) {
      await cancel(prompt).catch(() => {});
      throw error;
    }
  };
  return {
    run,
    takeSyncKey(resource: string) {
      const key = onceSyncKeys.get(resource);
      onceSyncKeys.delete(resource);
      return key;
    },
    records: (resource: string) =>
      cloudRecords(call, context, resource, <T>(operation: unknown) =>
        request<T>(resource, operation),
      ),
    request,
    async close() {
      if (!active) return;
      active = false;
      onceSyncKeys.clear();
      await call("endPrivacyRun", { ...fixed, run });
    },
  };
}
