/** 十进制非负 bigint 字符串（如 "0", "1", "42"），严禁用 JS Number 传输纪元或全局序号 */
export type EpochString = string;
export type UserAccountStatus = "active" | "disabled";
export type RegistrationPolicy = "open" | "invite_only" | "closed";
export type SessionChannel = "web_cookie" | "native_rust";

export interface AuthenticatedUserSummary {
  instanceId: string;
  userId: string;
  username: string;
  displayName: string;
  role: "admin" | "member";
  status: UserAccountStatus;
  authzRevocationEpoch: EpochString;
}

export interface InviteRegistration {
  invite: string;
  username: string;
  email: string;
  password: string;
}
export interface InviteGrantSummary {
  inviteId: string;
  instanceId: string;
  startedAt: string | null;
  purpose: string;
  expiresAt: string;
  revokedAt: string | null;
  consumedAt: string | null;
}

/** POST /api/v1/auth/native/session 唯一请求结构（仅允许纯 Rust 传输，严禁出现任何浏览器头！） */
export interface NativeSessionExchangeRequest {
  instanceId: string;
  /** Rauthy 针对 client_id="daydream-native" 签发的非对称签名 ID Token (JWT，必须包含 iss===oidcIssuerUrl 与 at_hash) */
  idToken: string;
  /** 同次授权码兑换所得 Rauthy Access Token (JWT，必须包含 iss===oidcIssuerUrl、匹配 idToken.at_hash 且经 /auth/v1/oidc/introspect 实时核验 active===true) */
  accessToken: string;
}

/** POST /api/v1/auth/native/session 成功响应（nativeSessionToken 仅限 Rust 写入系统安全凭据库，绝不暴露给 JS） */
export interface NativeSessionExchangeResponse {
  sessionId: string;
  nativeSessionToken: string;
  user: AuthenticatedUserSummary;
  expiresAt: string;
  absoluteExpiresAt: string;
}

export interface RevocationNodeAck {
  opId: string;
  instanceId: string;
  userId: string;
  targetUserEpoch: EpochString;
  globalRevocationSeq: EpochString;
  nodeId: string;
  ackedAt: string;
}

/**
 * Rauthy 0.38.3 启用 [access] token_revoke_on_logout=true & token_revoke_device_tokens=true 后，
 * 由平台经已鉴权 Rauthy 管理 API 置主体禁用、执行含设备的全量会话/令牌吊销并读回确认的权威回执
 *（生产协调器不保存用户原始 Bearer 令牌，亦不依赖已撤销 JTI 内省返回 HTTP 200）
 */
export interface IdpRevocationReceipt {
  opId: string;
  instanceId: string;
  userId: string;
  oidcIssuer: string;
  oidcSubject: string;
  targetUserEpoch: EpochString;
  revocationMethod: "admin_disable_and_revoke_all_user_sessions_and_tokens";
  userDisabledInIdp: true;
  activeSessionsCount: 0;
  activeRefreshTokensCount: 0;
  verifiedAt: string;
}

export interface ForgeRevocationReceipt {
  opId: string;
  instanceId: string;
  userId: string;
  targetUserEpoch: EpochString;
  revokedWebSessions: number;
  revokedAccessTokens: number;
  revokedOAuthGrants: number;
  cancelledPendingBuilds: number;
  revokedShortGitCredentials: number;
  verifiedRemainingActiveCount: 0;
}

export interface ForgeRevocationAdapter {
  revokeAndVerifyZero(input: {
    opId: string;
    instanceId: string;
    userId: string;
    oidcSubject: string;
    targetUserEpoch: EpochString;
  }): Promise<ForgeRevocationReceipt>;
}

/** 供公屏聊天模块注册至撤权协调服务，在用户停用或设备撤权同一数据库事务内原子推进公屏 E2EE 纪元与成员名册版本（0 宽限窗） */
export interface ChatRevocationHook<Tx = unknown> {
  onPrincipalRevoked(
    tx: Tx,
    input: {
      instanceId: string;
      userId: string;
      deviceId: string | null;
      reason: "user_deactivated" | "device_revoked";
      targetUserEpoch: EpochString;
    },
  ): Promise<{ newChannelEpochId: string; newRosterVersion: string }>;
}

export interface AppMaintainerResolver {
  verifyLiveMaintainerAccess(input: {
    instanceId: string;
    localAppUuid: string;
    userId: string;
    oidcSubject: string;
    expectedUserEpoch: EpochString;
  }): Promise<{ isMaintainer: boolean; immutableRepoId: string | null }>;
}

/** 可辨识联合：仅全部外部清零与全节点回执确认完成（HTTP 200）时 completed===true 且携带非空双清零回执；未完成（HTTP 503 REVOCATION_INCOMPLETE）绝不把未知外部状态伪标为 0！ */
export type DeactivateUserResult =
  | {
      completed: true;
      opId: string;
      instanceId: string;
      userId: string;
      status: "disabled";
      targetUserEpoch: EpochString;
      globalRevocationSeq: EpochString;
      coordinationState: "completed";
      ackedNodeIds: string[];
      idpReceipt: IdpRevocationReceipt;
      forgeReceipt: ForgeRevocationReceipt;
    }
  | {
      completed: false;
      opId: string;
      instanceId: string;
      userId: string;
      status: "disabled";
      targetUserEpoch: EpochString;
      globalRevocationSeq: EpochString;
      coordinationState: "pending_forge_confirmation" | "pending_node_or_idp_ack";
      ackedNodeIds: string[];
      idpReceipt: IdpRevocationReceipt | null;
      forgeReceipt: ForgeRevocationReceipt | null;
    };
