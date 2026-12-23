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
  nextCursor?: string | null;
};
export type SyncKeyGrant = {
  objectId: string;
  localDigest: string;
  mode: "once" | "running" | "remember";
  version: number;
  keyB64: string;
};
export type CloudDecision<T> = { state: "approved"; value: T } | CloudPrompt;
export type CloudPreference = {
  object: string;
  resource: string;
  dream: string;
  title: string;
  updated: string;
  declaration: { purpose: string; contents: string[]; revision: number };
};
export type CloudManageKind = "login" | "privacy" | "all";
export type CloudManageRequest = {
  kind?: CloudManageKind;
  object?: string;
};
export type CloudManagePrompt = {
  state: "pending";
  id: string;
  promptId?: string;
  mode: "external" | "internal";
  transport: "direct" | "tunnel";
  url: string;
  expires: number;
  fallbackPollSupported?: boolean;
};
export type ManagePromptStatus = {
  state: "pending" | "completed" | "cancelled" | "expired";
  expires?: number;
  actionTaken?: Record<string, unknown>;
  discardSyncKey?: boolean;
  objectId?: string;
};
export type PrivacyPromptStatus = {
  state: "pending" | "approved" | "cancelled" | "expired";
  choice?: "once" | "running" | "remember" | "cancel" | null;
  expires?: number;
};
export type LocalPermissionManageResult = {
  managed?: boolean;
  changed: boolean;
  revoked: string[];
  clearedLocal: string[];
};

export function pullEncryptedSync(
  call: Transport,
  context: RecordContext,
  resource?: string,
  cursor?: string,
) {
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
    ...(cursor ? { cursor } : {}),
  });
}

export function readCachedSync(
  call: Transport,
  args: {
    dream: string;
    resource: string;
    localDigest: string;
    run?: string;
    /** @deprecated Host-managed `SyncKeyCache` supplies keys; renderer-supplied keys are never forwarded. */
    syncKey?: Pick<SyncKeyGrant, "version" | "keyB64">;
  },
) {
  const { dream, resource, localDigest, run } = args;
  return call<{
    objectId: string;
    resource: string;
    keyVersion: number;
    items: { itemId: string; revision: number; value: unknown }[];
  }>("syncCachedRead", {
    dream,
    resource,
    localDigest,
    ...(run ? { run } : {}),
  });
}

export function openCloudManage(call: Transport, params: CloudManageRequest = {}) {
  return call<CloudManagePrompt>("openCloudManage", params);
}

export function checkManagePrompt(call: Transport, prompt: string) {
  return call<ManagePromptStatus>("checkManagePrompt", { prompt });
}

export function checkPrivacyPrompt(call: Transport, prompt: string) {
  return call<PrivacyPromptStatus>("checkPrivacyPrompt", { prompt });
}

export function manageLocalPermissions(call: Transport, params: { object?: string } = {}) {
  return call<LocalPermissionManageResult>("manageLocalPermissions", params);
}

export function cloudPreferences(call: Transport) {
  return {
    list: () => call<CloudPreference[]>("privacyPreferences"),
    openManage: (object?: string) =>
      openCloudManage(call, object ? { kind: "privacy", object } : { kind: "privacy" }),
    checkManage: (prompt: string) => checkManagePrompt(call, prompt),
    checkPrompt: (prompt: string) => checkPrivacyPrompt(call, prompt),
    /**
     * @deprecated Direct `forgetPrivacy` RPC is blocked by the server (`403 HIGHER_PRIVILEGE_REQUIRED`).
     * Use `openCloudManage(call, { kind: "privacy", object })` and `checkManagePrompt(call, prompt)` instead.
     */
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
    /** @deprecated Sync keys are managed exclusively inside the host `SyncKeyCache` and never retained in the renderer. */
    takeSyncKey(_resource: string): SyncKeyGrant | undefined {
      return undefined;
    },
    records: (resource: string) =>
      cloudRecords(call, context, resource, <T>(operation: unknown) =>
        request<T>(resource, operation),
      ),
    request,
    async close() {
      if (!active) return;
      active = false;
      await call("endPrivacyRun", { ...fixed, run });
    },
  };
}
