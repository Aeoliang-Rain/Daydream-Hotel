import type { InstanceProfile } from "@daydream/contracts";

export interface SafeConnectionSnapshot {
  instanceId: string;
  /** 单调递增正整数（每次切换实例、编辑配置、编辑秘密头、登入、登出或会话失效均在同一互斥锁内 +1） */
  connectionGeneration: number;
  /** 仅含公开 URL、根公钥指纹及 hasCustomHeaders 布尔摘要；严禁包含任何秘密头名、秘密头值或会话令牌！ */
  profile: InstanceProfile;
  authenticatedUserId: string | null;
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
  | { kind: "share_quarantined"; generation: number; ticket: NativeShareQuarantineTicket }
  | { kind: "chat_ws_frame"; generation: number; socketId: string; payloadJson: string }
  | { kind: "chat_ws_closed"; generation: number; socketId: string; code: number; reason: string }
  | {
      kind: "connection_invalidated";
      oldGeneration: number;
      newSnapshot: SafeConnectionSnapshot;
      reason: "switched" | "logged_in" | "logged_out" | "revoked" | "profile_updated";
    };

export interface DaydreamNativeHostBridge {
  readonly bridgeVersion: 2;
  /** 冷启动自举首读当前连接快照与初始 connectionGeneration */
  getConnectionSnapshot(capToken: string): Promise<SafeConnectionSnapshot>;
  /** 原子比较 expectedGeneration === currentGeneration 后保存非秘密配置并升代 +1；失配返回 CONNECTION_CHANGED 零写入！ */
  saveInstanceProfile(
    capToken: string,
    expectedGeneration: number,
    profile: InstanceProfile,
  ): Promise<SafeConnectionSnapshot>;
  /** 由受控原生系统级对话框/原生输入页直接录入或清空自定义网关秘密头并直写系统安全凭据库，JS 零传参、零回显秘密！ */
  openNativeSecretHeaderEditor(
    capToken: string,
    expectedGeneration: number,
    instanceId: string,
    service: "platform" | "git" | "auth",
  ): Promise<SafeConnectionSnapshot>;
  switchInstance(
    capToken: string,
    instanceId: string,
    expectedGeneration: number,
  ): Promise<SafeConnectionSnapshot>;
  startOidcLogin(
    capToken: string,
    instanceId: string,
    expectedGeneration: number,
  ): Promise<SafeConnectionSnapshot>;
  logout(capToken: string, expectedGeneration: number): Promise<SafeConnectionSnapshot>;
  /** 受限业务 API 代理：Rust 禁止调用方传入 Cookie、Authorization、Origin、Referer、以 Sec-Fetch- 开头的请求头及一切保留头，禁止直调 /api/v1/auth/native/session 与 /git-credentials，响应剥离 Set-Cookie 与一切可重用秘密 */
  apiRequest(
    capToken: string,
    req: {
      expectedGeneration: number;
      method: string;
      path: string;
      headers?: Record<string, string>;
      bodyBase64?: string;
    },
  ): Promise<{ status: number; headers: Record<string, string>; bodyBase64: string }>;
  openChatSocket(
    capToken: string,
    expectedGeneration: number,
    lastEventSeq: string | null,
  ): Promise<{ socketId: string }>;
  sendChatSocket(
    capToken: string,
    socketId: string,
    expectedGeneration: number,
    payloadJson: string,
  ): Promise<void>;
  closeChatSocket(capToken: string, socketId: string, expectedGeneration: number): Promise<void>;
  /** 仅顶层主帧可订阅的有序入站通道（基于 Tauri 2 Channel / 受控回调）：冷启动订阅前最多有界缓存 8 条待领分享事件、每 socket 最多缓存 256 帧（4 MiB），订阅建立时按序重放一次；切换代次后旧代事件自动丢弃 */
  subscribeHostEvents(
    capToken: string,
    expectedGeneration: number,
    onEvent: (event: NativeHostInboundEvent) => void,
  ): Promise<{ subscriptionId: string }>;
  unsubscribeHostEvents(
    capToken: string,
    subscriptionId: string,
    expectedGeneration: number,
  ): Promise<void>;
  createAndCloneMiniAppRepo(
    capToken: string,
    expectedGeneration: number,
    slug: string,
    targetParentDir: string,
  ): Promise<{ immutableRepoId: string; cloneUrlHttps: string; worktreePath: string }>;
  enableLoopbackGitRelay(
    capToken: string,
    expectedGeneration: number,
    repoId: string,
    mode: "read" | "write",
    allowedRefPrefix?: string,
  ): Promise<{ loopbackUrl: string; expiresAt: string }>;
  openIsolatedRepoWindow(
    capToken: string,
    expectedGeneration: number,
    subpath?: string,
  ): Promise<void>;
  generateZeroSecretAiPrompt(
    capToken: string,
    expectedGeneration: number,
    templateKind: "new-miniapp" | "wasi-worker",
  ): Promise<string>;
  /** 冷启动或重挂载后主动拉取当前 (instanceId, authenticatedUserId, expectedGeneration) 下未过期的暂存分享列表 */
  listPendingQuarantinedShares(
    capToken: string,
    expectedGeneration: number,
  ): Promise<NativeShareQuarantineTicket[]>;
  inspectQuarantinedShare(
    capToken: string,
    quarantineId: string,
    expectedGeneration: number,
  ): Promise<NativeShareQuarantineTicket | null>;
  /** 用户在顶层确认发送后单次原子认领并立即物理删除本地暂存文件，将原始字节仅交顶层宿主完成统一无 EXIF WebP 转码与 E2EE 双随机密钥加密后再经流式密文接口上传（重放第二次必拒！） */
  claimQuarantinedShareBytes(
    capToken: string,
    quarantineId: string,
    expectedInstanceId: string,
    expectedUserId: string,
    expectedGeneration: number,
  ): Promise<{ ticket: NativeShareQuarantineTicket; bytesBase64: string }>;
  discardQuarantinedShare(
    capToken: string,
    quarantineId: string,
    expectedGeneration: number,
  ): Promise<void>;
}
