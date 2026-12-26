import type {
  AppChannel,
  CatalogRootKeyPin,
  InstanceProbeRequest,
  InstanceProbeResult,
  InstanceProfile,
  InviteRegistration,
  LocationPermissionLevel,
  PermissionId,
  PermissionState,
  RepoOperationProgressEvent,
} from "@daydream/contracts";

export interface SafeConnectionSnapshot {
  instanceId: string;
  /** 单调递增正整数（每次切换实例、编辑配置、更新目录信任锚、登入、登出或会话失效均在同一互斥锁内 +1） */
  connectionGeneration: number;
  /** 仅含公开配置、服务地址与目录根公钥信息；严禁包含任何会话令牌或运行时秘密！ */
  profile: InstanceProfile;
  authenticatedUserId: string | null;
  channel?: AppChannel;
  appVersion?: string;
  migrationWarnings?: string[];
}

export interface NativeShareQuarantineTicket {
  quarantineId: string; // 一次性不透明句柄（Rust 内部强绑定接收当刻的 instanceId、userId、generation 与 5 分钟期限）
  instanceId: string | null;
  expectedConnectionGeneration: number;
  mimeType: string;
  byteLength: number; // <= 10,485,760 B
  expiresAt: string;
}

export type NativeHostInboundEvent =
  | {
      kind: "share_quarantined";
      generation: number;
      ticket: NativeShareQuarantineTicket;
    }
  | {
      kind: "chat_ws_frame";
      generation: number;
      socketId: string;
      payloadJson: string;
    }
  | {
      kind: "chat_ws_closed";
      generation: number;
      socketId: string;
      code: number;
      reason: string;
    }
  | {
      kind: "connection_invalidated";
      oldGeneration: number;
      newSnapshot: SafeConnectionSnapshot;
      reason:
        | "switched"
        | "logged_in"
        | "logged_out"
        | "revoked"
        | "profile_updated"
        | "catalog_trust_updated";
    }
  | ({ kind: "repo_op_progress" } & RepoOperationProgressEvent);

export interface DeclaredEgressEndpoint {
  id: string;
  origin: string;
  paths: string[];
  methods: string[];
}

export interface MiniAppEgressRequest {
  expectedGeneration: number;
  appSlug: string;
  appKey?: string;
  url: string;
  method: string;
  headers?: Record<string, string>;
  bodyBase64?: string;
  timeoutMs?: number;
  endpoints: DeclaredEgressEndpoint[];
}

export type MiniAppEgressErrorCode =
  | "NET_BLOCKED"
  | "NET_NOT_DECLARED"
  | "NET_REDIRECT_BLOCKED"
  | "NET_TIMEOUT"
  | "NET_RESPONSE_TOO_LARGE"
  | "NET_UPSTREAM_ERROR"
  | "RATE_LIMITED";

export type MiniAppEgressResult =
  | {
      ok: true;
      status: number;
      headers: Record<string, string>;
      bodyBase64: string;
    }
  | { ok: false; code: MiniAppEgressErrorCode; message: string };

export type NativeVaultTier = "standard" | "protected";

export interface NativeDevicePermissionEntry {
  appKey: string;
  permission: PermissionId;
  state: PermissionState;
  strikeCount: number;
  precision: LocationPermissionLevel | null;
  policyHash: string | null;
  policySnapshot: unknown | null;
  updatedAt: string;
}

export interface ListDevicePermissionsRequest {
  expectedGeneration: number;
  appKey?: string | null;
}

export interface SetDevicePermissionRequest {
  expectedGeneration: number;
  appKey: string;
  permission: PermissionId;
  state: PermissionState;
  strikeCount?: number | null;
  precision?: LocationPermissionLevel | null;
  policyHash?: string | null;
  policySnapshot?: unknown;
}

export interface ResetAppPermissionsRequest {
  expectedGeneration: number;
  appKey: string;
}

export interface ResetAppPermissionsResult {
  reset: true;
}

export interface NativeDevicePermissionAuditEntry {
  id: string;
  appKey: string;
  permission: PermissionId;
  action: string;
  outcome: string;
  detail: string | null;
  createdAt: string;
}

export interface AppendDevicePermissionAuditRequest {
  expectedGeneration: number;
  appKey: string;
  permission: PermissionId;
  action: string;
  outcome: string;
  detail?: string | null;
}

export interface ListDevicePermissionAuditRequest {
  expectedGeneration: number;
  appKey?: string | null;
  limit?: number | null;
}

export interface VaultGetRequest {
  expectedGeneration: number;
  appKey: string;
  key: string;
  tier?: NativeVaultTier | null;
}

export interface VaultGetResult {
  value: unknown | null;
  version: number;
  tier?: NativeVaultTier | null;
  updatedAt?: string | null;
  expiresAt?: number | null;
}

export interface VaultSetRequest {
  maxKeys?: number;
  maxTotalBytes?: number;
  maxEntryBytes?: number;
  expectedGeneration: number;
  appKey: string;
  key: string;
  value: unknown;
  tier?: NativeVaultTier | null;
  expectedVersion?: number | null;
  ifAbsent?: boolean | null;
  ttlMs?: number | null;
}

export interface VaultSetResult {
  key: string;
  version: number;
  tier: NativeVaultTier;
  plaintextBytes: number;
  updatedAt: string;
  expiresAt: number | null;
}

export interface VaultDeleteRequest {
  expectedGeneration: number;
  appKey: string;
  key: string;
  tier?: NativeVaultTier | null;
  expectedVersion?: number | null;
}

export interface VaultDeleteResult {
  deleted: boolean;
}

export interface VaultListRequest {
  expectedGeneration: number;
  appKey: string;
  prefix?: string | null;
  tier?: NativeVaultTier | null;
  limit?: number | null;
  cursor?: string | null;
}

export interface VaultEntrySummary {
  key: string;
  tier: NativeVaultTier;
  version: number;
  plaintextBytes: number;
  updatedAt: string;
  expiresAt: number | null;
}

export interface VaultListResult {
  items: VaultEntrySummary[];
  hasMore: boolean;
  nextCursor: string | null;
}

export interface VaultStatsRequest {
  expectedGeneration: number;
  appKey: string;
}

export interface VaultStatsResult {
  keyCount: number;
  totalPlaintextBytes: number;
  maxKeys: number;
  maxTotalBytes: number;
  maxEntryBytes: number;
  protectedUnlocked: boolean;
  vaultEpoch: number;
}

export interface VaultUnlockProtectedRequest {
  expectedGeneration: number;
  appKey: string;
  appName: string;
}

export interface VaultUnlockProtectedResult {
  unlocked: true;
  expiresInMs: number;
}

export interface VaultLockProtectedRequest {
  expectedGeneration: number;
  appKey: string;
}

export interface VaultClearRequest {
  expectedGeneration: number;
  appKey: string;
}

export interface VaultClearResult {
  cleared: true;
  vaultEpoch: number;
}

// biome-ignore format: Preserve the published host interface.
export interface DaydreamNativeHostBridge {
  readonly bridgeVersion: 2;
  /** 冷启动自举首读当前连接快照与初始 connectionGeneration */
  getConnectionSnapshot(capToken: string): Promise<SafeConnectionSnapshot>;
  /** 原子比较 expectedGeneration === currentGeneration 后保存非秘密配置并升代 +1；失配返回 CONNECTION_CHANGED 零写入！ */
  saveInstanceProfile(capToken: string, expectedGeneration: number, profile: InstanceProfile): Promise<SafeConnectionSnapshot>;
  probeInstance(capToken: string, expectedGeneration: number, req: InstanceProbeRequest): Promise<InstanceProbeResult>;
  updateCatalogTrustPins(
    capToken: string,
    expectedGeneration: number,
    instanceId: string,
    pins: CatalogRootKeyPin[]
  ): Promise<SafeConnectionSnapshot>;
  pickDirectory(capToken: string, expectedGeneration: number, defaultDir?: string): Promise<string | null>;
  switchInstance(capToken: string, instanceId: string, expectedGeneration: number): Promise<SafeConnectionSnapshot>;
  registerWithInvite(capToken:string, instanceId:string,expectedGeneration:number,input:InviteRegistration):Promise<boolean>;
  startOidcLogin(capToken: string, instanceId: string, expectedGeneration: number): Promise<SafeConnectionSnapshot>;
  logout(capToken: string, expectedGeneration: number): Promise<SafeConnectionSnapshot>;
  /** 受限业务 API 代理：Rust 禁止调用方传入 Cookie、Authorization、Origin、Referer、以 Sec-Fetch- 开头的请求头及一切保留头，禁止直调 /api/v1/auth/native/session 与 /git-credentials，响应剥离 Set-Cookie 与一切可重用秘密 */
  apiRequest(
    capToken: string,
    req: { expectedGeneration: number; method: string; path: string; headers?: Record<string, string>; bodyBase64?: string }
  ): Promise<{ status: number; headers: Record<string, string>; bodyBase64: string }>;
  /** 受限第三方出口代理：严格 HTTPS 默认端口、公网 IP 校验与钉扎、逐跳重定向校验、跨源剥离 Authorization、响应仅回传白名单头 */
  miniappEgressRequest(
    capToken: string,
    req: MiniAppEgressRequest
  ): Promise<MiniAppEgressResult>;
  openChatSocket(capToken: string, expectedGeneration: number, lastEventSeq: string | null): Promise<{ socketId: string }>;
  sendChatSocket(capToken: string, socketId: string, expectedGeneration: number, payloadJson: string): Promise<void>;
  closeChatSocket(capToken: string, socketId: string, expectedGeneration: number): Promise<void>;
  /** 仅顶层主帧可订阅的有序入站通道（基于 Tauri 2 Channel / 受控回调）：冷启动订阅前最多有界缓存 8 条待领分享事件、每 socket 最多缓存 256 帧（4 MiB），订阅建立时按序重放一次；切换代次后旧代事件自动丢弃 */
  subscribeHostEvents(
    capToken: string,
    expectedGeneration: number,
    onEvent: (event: NativeHostInboundEvent) => void
  ): Promise<{ subscriptionId: string }>;
  unsubscribeHostEvents(capToken: string, subscriptionId: string, expectedGeneration: number): Promise<void>;
  createAndCloneMiniAppRepo(
    capToken: string,
    expectedGeneration: number,
    slug: string,
    targetParentDir: string,
    taskId?: string
  ): Promise<{ immutableRepoId: string; cloneUrlHttps: string; worktreePath: string }>;
  cloneExistingMiniAppRepo(
    capToken: string,
    expectedGeneration: number,
    immutableRepoId: string,
    targetParentDir: string,
    taskId: string
  ): Promise<{ immutableRepoId: string; cloneUrlHttps: string; worktreePath: string }>;
  cancelRepoOperation(capToken: string, expectedGeneration: number, taskId: string): Promise<void>;
  enableLoopbackGitRelay(
    capToken: string,
    expectedGeneration: number,
    repoId: string,
    mode: "read" | "write",
    allowedRefPrefix?: string
  ): Promise<{ loopbackUrl: string; expiresAt: string }>;
  openIsolatedRepoWindow(capToken: string, expectedGeneration: number, subpath?: string): Promise<void>;
  generateZeroSecretAiPrompt(capToken: string, expectedGeneration: number, templateKind: "new-miniapp" | "wasi-worker"): Promise<string>;
  /** 冷启动或重挂载后主动拉取当前 (instanceId, authenticatedUserId, expectedGeneration) 下未过期的暂存分享列表 */
  listPendingQuarantinedShares(capToken: string, expectedGeneration: number): Promise<NativeShareQuarantineTicket[]>;
  inspectQuarantinedShare(capToken: string, quarantineId: string, expectedGeneration: number): Promise<NativeShareQuarantineTicket | null>;
  /** 用户在顶层确认发送后单次原子认领并立即物理删除本地暂存文件，将原始字节仅交顶层宿主完成统一无 EXIF WebP 转码与 E2EE 双随机密钥加密后再经流式密文接口上传（重放第二次必拒！） */
  claimQuarantinedShareBytes(
    capToken: string,
    quarantineId: string,
    expectedInstanceId: string,
    expectedUserId: string,
    expectedGeneration: number
  ): Promise<{ ticket: NativeShareQuarantineTicket; bytesBase64: string }>;
  discardQuarantinedShare(capToken: string, quarantineId: string, expectedGeneration: number): Promise<void>;
  listDevicePermissions(capToken: string, req: ListDevicePermissionsRequest): Promise<NativeDevicePermissionEntry[]>;
  setDevicePermission(capToken: string, req: SetDevicePermissionRequest): Promise<NativeDevicePermissionEntry>;
  resetAppPermissions(capToken: string, req: ResetAppPermissionsRequest): Promise<ResetAppPermissionsResult>;
  appendDevicePermissionAudit(
    capToken: string,
    req: AppendDevicePermissionAuditRequest
  ): Promise<NativeDevicePermissionAuditEntry>;
  listDevicePermissionAudit(
    capToken: string,
    req: ListDevicePermissionAuditRequest
  ): Promise<NativeDevicePermissionAuditEntry[]>;
  chatStorageKey(capToken: string, req: {expectedGeneration:number;instanceId:string;userId:string;salt:string;initialize:boolean}): Promise<string>;
  vaultGet(capToken: string, req: VaultGetRequest): Promise<VaultGetResult>;
  vaultSet(capToken: string, req: VaultSetRequest): Promise<VaultSetResult>;
  vaultDelete(capToken: string, req: VaultDeleteRequest): Promise<VaultDeleteResult>;
  vaultList(capToken: string, req: VaultListRequest): Promise<VaultListResult>;
  vaultStats(capToken: string, req: VaultStatsRequest): Promise<VaultStatsResult>;
  vaultUnlockProtected(
    capToken: string,
    req: VaultUnlockProtectedRequest
  ): Promise<VaultUnlockProtectedResult>;
  vaultLockProtected(capToken: string, req: VaultLockProtectedRequest): Promise<true>;
  vaultClear(capToken: string, req: VaultClearRequest): Promise<VaultClearResult>;
}

type Bound<T> = T extends (cap: string, ...args: infer A) => infer R ? (...args: A) => R : T;
export type NativeAdapter = {
  [K in keyof DaydreamNativeHostBridge]: Bound<DaydreamNativeHostBridge[K]>;
};

export function validateDistinctHttpsServices(
  services: InstanceProfile["services"],
  oidcIssuerUrl: string,
) {
  for (const raw of [
    services.platformOrigin,
    services.gitOrigin,
    services.authOrigin,
    oidcIssuerUrl,
  ]) {
    let url: URL;
    try {
      url = new URL(raw);
    } catch {
      throw Error("INVALID_INSTANCE_TOPOLOGY");
    }
    if (
      (url.protocol !== "http:" && url.protocol !== "https:") ||
      url.username ||
      url.password ||
      url.search ||
      url.hash ||
      /[\p{Cc}?#]/u.test(raw)
    )
      throw Error("INVALID_INSTANCE_TOPOLOGY");
  }
}

type ConnectionObserver = {
  generation: number;
  snapshot?: SafeConnectionSnapshot;
  reconciling: number;
  refresh: (wipeStorage?: boolean) => void;
};
const observers = new WeakMap<NativeAdapter, ConnectionObserver>();

export function refreshNativeConnection(bridge: NativeAdapter) {
  observers.get(bridge)?.refresh();
}

function sameSessionIdentity(
  previous: SafeConnectionSnapshot | undefined,
  next: SafeConnectionSnapshot | undefined,
) {
  return (
    !!previous &&
    !!next &&
    next.instanceId === previous.instanceId &&
    !!next.authenticatedUserId &&
    next.authenticatedUserId === previous.authenticatedUserId
  );
}

// Only snapshots and subscriptions may be retried. An invalidation is a
// wake-up signal, never proof that its embedded snapshot is still current.
export async function watchNativeConnection(
  bridge: NativeAdapter,
  reset: (options?: { wipeStorage: boolean }) => void,
  ready: (snapshot: SafeConnectionSnapshot) => void,
  failed: () => void,
) {
  let current: { id: string; generation: number } | undefined;
  let revision = 0;
  let running = false;
  const observer: ConnectionObserver = {
    generation: 0,
    reconciling: 0,
    refresh(wipeStorage = true) {
      revision++;
      reset({ wipeStorage });
      if (!running) void reconcile().catch(failed);
    },
  };
  observers.set(bridge, observer);
  function detach() {
    const old = current;
    current = undefined;
    if (old)
      void bridge.unsubscribeHostEvents(old.id, old.generation).catch(() => {
        // The host already drains subscriptions when it commits a new generation.
      });
  }
  async function readSnapshot() {
    observer.reconciling++;
    try {
      return await bridge.getConnectionSnapshot();
    } finally {
      observer.reconciling--;
    }
  }
  async function reconcile() {
    running = true;
    try {
      for (;;) {
        const start = revision;
        detach();
        try {
          const snapshot = await readSnapshot();
          const g = snapshot.connectionGeneration;
          if (start !== revision || g < observer.generation) continue;
          observer.generation = g;
          observer.snapshot = snapshot;
          const handle = await bridge.subscribeHostEvents(g, (event) => {
            if (
              start === revision &&
              event.kind === "connection_invalidated" &&
              event.oldGeneration === g
            ) {
              const keepStorage =
                event.reason === "catalog_trust_updated" ||
                (event.reason === "profile_updated" &&
                  sameSessionIdentity(observer.snapshot, event.newSnapshot));
              observer.refresh(!keepStorage);
            }
          });
          current = { id: handle.subscriptionId, generation: g };
          if (revision !== start) continue;
          // Covers an event that arrived before its subscription acknowledgement.
          const latest = await readSnapshot();
          if (revision !== start || latest.connectionGeneration !== g) continue;
          observer.generation = latest.connectionGeneration;
          observer.snapshot = latest;
          ready(latest);
          return;
        } catch (error) {
          if ((error as { code?: string })?.code !== "CONNECTION_CHANGED") {
            detach();
            throw error;
          }
        }
      }
    } finally {
      running = false;
    }
  }
  reset({ wipeStorage: true });
  await reconcile();
}

export function bindNativeHost(
  capToken: string,
  invoke: (
    method: string,
    cap: string,
    args: unknown[],
    callback?: (event: NativeHostInboundEvent) => void,
  ) => Promise<unknown>,
): NativeAdapter {
  if (!/^[\w-]{43}$/.test(capToken)) throw Error("HOST_UNAVAILABLE");
  const adapter = { bridgeVersion: 2 } as NativeAdapter;
  const methods = [
    "getConnectionSnapshot",
    "saveInstanceProfile",
    "probeInstance",
    "updateCatalogTrustPins",
    "pickDirectory",
    "switchInstance",
    "startOidcLogin",
    "registerWithInvite",
    "logout",
    "apiRequest",
    "miniappEgressRequest",
    "openChatSocket",
    "sendChatSocket",
    "closeChatSocket",
    "subscribeHostEvents",
    "unsubscribeHostEvents",
    "createAndCloneMiniAppRepo",
    "cloneExistingMiniAppRepo",
    "cancelRepoOperation",
    "enableLoopbackGitRelay",
    "openIsolatedRepoWindow",
    "generateZeroSecretAiPrompt",
    "listPendingQuarantinedShares",
    "inspectQuarantinedShare",
    "claimQuarantinedShareBytes",
    "discardQuarantinedShare",
    "listDevicePermissions",
    "setDevicePermission",
    "resetAppPermissions",
    "appendDevicePermissionAudit",
    "listDevicePermissionAudit",
    "chatStorageKey",
    "vaultGet",
    "vaultSet",
    "vaultDelete",
    "vaultList",
    "vaultStats",
    "vaultUnlockProtected",
    "vaultLockProtected",
    "vaultClear",
  ] as const;
  for (const method of methods) {
    Object.defineProperty(adapter, method, {
      value: async (...args: unknown[]) => {
        const callback = method === "subscribeHostEvents" ? args.pop() : undefined;
        const observer = observers.get(adapter);
        const generation = observer?.generation;
        const previousSnapshot = observer?.snapshot;
        const control = method === "subscribeHostEvents" || method === "unsubscribeHostEvents";
        let result: unknown;
        try {
          result = await invoke(
            method,
            capToken,
            args,
            callback as ((event: NativeHostInboundEvent) => void) | undefined,
          );
        } catch (error) {
          if (
            !control &&
            observer &&
            observer.generation === generation &&
            (error as { code?: string })?.code === "CONNECTION_CHANGED"
          )
            observer.refresh();
          throw error;
        }
        if (!control && observer) {
          const resultSnapshot =
            result && typeof result === "object" && "connectionGeneration" in result
              ? (result as SafeConnectionSnapshot)
              : undefined;
          const next = resultSnapshot?.connectionGeneration;
          if (next !== undefined) {
            if (next < observer.generation) throw { code: "CONNECTION_CHANGED" };
            if (next > observer.generation) {
              const previous = observer.generation;
              observer.generation = next;
              observer.snapshot = resultSnapshot;
              if (previous && observer.reconciling === 0) {
                const keepStorage =
                  (method === "updateCatalogTrustPins" || method === "saveInstanceProfile") &&
                  sameSessionIdentity(previousSnapshot, resultSnapshot);
                observer.refresh(!keepStorage);
              }
            } else if (resultSnapshot) observer.snapshot = resultSnapshot;
          } else if (observer.generation !== generation) throw { code: "CONNECTION_CHANGED" };
        }
        return result;
      },
    });
  }
  return Object.freeze(adapter);
}
