import type { Transport } from "./host.js";
import { type RecordContext, cloudRecords } from "./records.js";

export type CloudPrompt = {
  state: "pending";
  id: string;
  mode: "external" | "internal";
  /** Native in-app approvals are opened by the local backend without a URL. */
  url?: string;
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
  localDigests: string[];
  items: SyncCiphertext[];
};
type PausedSyncObject = {
  resource: string;
  objectId: string;
  error: "TABLE_MODE_DISABLED" | "RECORD_DENIED";
};
export type SyncPullResult = {
  digest: string;
  epoch: number;
  dream: string;
  objects: SyncPulledObject[];
  paused?: PausedSyncObject[];
  nextCursor?: string | null;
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
  /** Native in-app approvals are opened by the local backend without a URL. */
  url?: string;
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
  url?: string;
  state?: "pending" | "completed" | "cancelled";
  changed: boolean;
  revoked: string[];
  clearedLocal?: string[];
};

export function pullEncryptedSync(
  call: Transport,
  context: RecordContext,
  resource?: string,
  cursor?: string,
  pullId = crypto.randomUUID() as string,
) {
  const { dream, digest, version, epoch, hostSdkVersion } = context;
  return call<SyncPullResult>("syncPull", {
    pullId,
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

/** The local backend commits the staged ciphertext only after the last page.
 * An interrupted pull cannot report success or replace the last complete copy. */
export async function pullCompleteEncryptedSync(
  call: Transport,
  context: RecordContext,
  resource?: string,
  signal?: AbortSignal,
): Promise<SyncPullResult> {
  const pullId = crypto.randomUUID();
  const pages = new SyncPages(context, resource);
  do {
    signal?.throwIfAborted();
    const page = await pullEncryptedSync(call, context, resource, pages.cursor, pullId);
    signal?.throwIfAborted();
    const complete = pages.accept(page);
    if (complete) return complete;
  } while (pages.cursor);
  throw Error("SYNC_PULL_INCOMPLETE");
}

type SyncContext = Pick<RecordContext, "dream" | "digest" | "epoch">;
const syncLabel = (s: unknown): s is string =>
  typeof s === "string" &&
  s.length > 0 &&
  s.length <= 256 &&
  Array.from(s).every((ch) => ch.charCodeAt(0) >= 32 && ch.charCodeAt(0) !== 127);

/** A bounded, single-use accumulator shared by the host and browser backend. */
export class SyncPages {
  private readonly objects = new Map<string, SyncPulledObject>();
  private readonly paused = new Map<string, PausedSyncObject>();
  private readonly items = new Map<string, Set<string>>();
  private readonly cursors = new Set<string>();
  private bytes = 0;
  private principal?: { instanceId: string; userId: string };
  private finished = false;
  cursor?: string;
  constructor(
    private readonly context: SyncContext,
    private readonly resource?: string,
  ) {}
  accept(page: SyncPullResult): SyncPullResult | undefined {
    if (this.finished) throw Error("SYNC_PULL_INCOMPLETE");
    this.finished = true;
    if (
      page?.dream !== this.context.dream ||
      page.digest !== this.context.digest ||
      page.epoch !== this.context.epoch ||
      !Array.isArray(page.objects) ||
      (page.paused !== undefined && !Array.isArray(page.paused)) ||
      (this.resource !== undefined && (page.objects.length !== 1 || page.paused?.length))
    )
      throw Error("PRIVACY_CONTEXT_CHANGED");
    this.bytes += new TextEncoder().encode(JSON.stringify(page)).length;
    if (this.bytes > 16 * 1024 * 1024 || this.cursors.size >= 256) throw Error("SYNC_CACHE_LIMIT");
    for (const item of page.paused ?? []) {
      if (
        !syncLabel(item?.resource) ||
        !syncLabel(item.objectId) ||
        (item.error !== "TABLE_MODE_DISABLED" && item.error !== "RECORD_DENIED") ||
        this.objects.has(item.resource) ||
        this.paused.has(item.resource) ||
        this.items.has(item.objectId)
      )
        throw Error("PRIVACY_CONTEXT_CHANGED");
      if (this.items.size >= 64) throw Error("SYNC_CACHE_LIMIT");
      const { resource, objectId, error } = item;
      this.paused.set(resource, { resource, objectId, error });
      // Reserve this object id across pages, including under other names.
      this.items.set(objectId, new Set());
    }
    for (const part of page.objects) {
      if (
        !syncLabel(part?.resource) ||
        (this.resource !== undefined && part.resource !== this.resource) ||
        !syncLabel(part.objectId) ||
        !Array.isArray(part.localDigests) ||
        !part.localDigests.length ||
        part.localDigests.length > 64 ||
        !part.localDigests.every((d, i, all) => syncLabel(d) && (!i || d > all[i - 1]!)) ||
        (part.kind !== "database" && part.kind !== "folder") ||
        !Number.isSafeInteger(part.keyVersion) ||
        part.keyVersion <= 0 ||
        !Array.isArray(part.items) ||
        part.items.length > (part.kind === "folder" ? 64 : 128)
      )
        throw Error("SYNC_PULL_INCOMPLETE");
      let target = this.objects.get(part.resource);
      if (!target) {
        if (this.items.size >= 64) throw Error("SYNC_CACHE_LIMIT");
        if (this.items.has(part.objectId) || this.paused.has(part.resource))
          throw Error("PRIVACY_CONTEXT_CHANGED");
        target = { ...part, localDigests: [...part.localDigests], items: [] };
        this.objects.set(part.resource, target);
        this.items.set(part.objectId, new Set());
      }
      if (
        target.objectId !== part.objectId ||
        target.localDigests.length !== part.localDigests.length ||
        target.localDigests.some((d, i) => part.localDigests[i] !== d) ||
        target.keyVersion !== part.keyVersion ||
        target.kind !== part.kind
      )
        throw Error("PRIVACY_CONTEXT_CHANGED");
      const ids = this.items.get(part.objectId)!;
      for (const packet of part.items) {
        const scope = packet?.scope;
        if (
          packet?.format !== "daydream.autosync/1" ||
          typeof packet.nonceB64 !== "string" ||
          packet.nonceB64.length !== 16 ||
          typeof packet.ciphertextB64 !== "string" ||
          packet.ciphertextB64.length < 24 ||
          packet.ciphertextB64.length > Math.ceil((1024 * 1024 + 16) / 3) * 4 ||
          scope?.dreamId !== page.dream ||
          !syncLabel(scope.instanceId) ||
          !syncLabel(scope.userId) ||
          scope.objectId !== part.objectId ||
          scope.keyVersion !== part.keyVersion ||
          !Number.isSafeInteger(scope.revision) ||
          scope.revision <= 0 ||
          !syncLabel(scope.itemId) ||
          ids.has(scope.itemId)
        )
          throw Error("SYNC_PULL_INCOMPLETE");
        this.principal ??= { instanceId: scope.instanceId, userId: scope.userId };
        if (
          this.principal.instanceId !== scope.instanceId ||
          this.principal.userId !== scope.userId
        )
          throw Error("PRIVACY_CONTEXT_CHANGED");
        if (ids.size >= 4096) throw Error("SYNC_CACHE_LIMIT");
        ids.add(scope.itemId);
        target.items.push(packet);
      }
    }
    if (page.nextCursor != null) {
      if (!syncLabel(page.nextCursor) || this.cursors.has(page.nextCursor))
        throw Error("SYNC_PULL_INCOMPLETE");
      this.cursors.add(page.nextCursor);
      this.cursor = page.nextCursor;
      this.finished = false;
      return;
    }
    return {
      dream: page.dream,
      digest: page.digest,
      epoch: page.epoch,
      objects: [...this.objects.values()],
      paused: [...this.paused.values()],
      nextCursor: null,
    };
  }
}

export function readCachedSync(
  call: Transport,
  args: SyncContext & {
    resource: string;
    localDigest: string;
    issuingModule: string;
    run?: string;
    cacheRequest?: string;
  },
) {
  const { dream, digest, epoch, resource, localDigest, run, cacheRequest } = args;
  return call<{
    objectId: string;
    resource: string;
    keyVersion: number;
    items: { itemId: string; revision: number; value: unknown }[];
  }>("syncCachedRead", {
    dream,
    digest,
    epoch,
    resource,
    localDigest,
    issuingModule: args.issuingModule,
    ...(run ? { run } : {}),
    ...(cacheRequest ? { cacheRequest } : {}),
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
  };
}

/** Host-only transport. Present progress when the native backend already
 * opened the prompt. Where a URL is provided, verify the destination before
 * opening it. Only the independent identity flow can grant access. */
export async function startCloudSession(
  call: Transport,
  context: RecordContext & { readonly issuingModule: string },
  source: string,
  open: (prompt: CloudPrompt) => Promise<void>,
  signal?: AbortSignal,
) {
  const { dream, digest, version, epoch, hostSdkVersion } = context;
  const fixed = {
    issuingModule: context.issuingModule,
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
      if (
        !active ||
        !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(prompt) ||
        !Number.isSafeInteger(response.expires) ||
        response.expires <= Date.now() / 1000 ||
        (response.mode !== "internal" && response.mode !== "external")
      )
        throw Error("PRIVACY_CONTEXT_CHANGED");
      if (response.url !== undefined) {
        const target = new URL(response.url);
        if (
          target.protocol !== "https:" ||
          response.url !== `${target.origin}/_ddh/privacy/${prompt}`
        )
          throw Error("PRIVACY_CONTEXT_CHANGED");
      } else if (response.mode !== "internal") throw Error("PRIVACY_CONTEXT_CHANGED");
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
    async authorizeCacheRead(resource: string) {
      const id = crypto.randomUUID();
      const result = await request<{ authorized: boolean }>(
        resource,
        { kind: "authorizeCacheRead" },
        id,
      );
      if (result?.authorized !== true) throw Error("SYNC_KEY_REQUIRED");
      return id;
    },
    records: (resource: string) =>
      cloudRecords(call, context, resource, <T>(operation: unknown) =>
        request<T>(resource, operation),
      ),
    request,
    async close() {
      if (!active) return;
      active = false;
      await call("endPrivacyRun", { ...fixed, source, run });
    },
  };
}
