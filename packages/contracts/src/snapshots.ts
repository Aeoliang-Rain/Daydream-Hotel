export interface SnapshotGrant {
  grantId: string;
  instanceId: string;
  localAppUuid: string;
  authorizerUserId: string;
  developerUserId: string;
  purpose: string; // 非空排障/调试用途说明
  allowedFields: string[];   // 可显式为空数组 []
  allowedFileIds: string[];  // 可显式为空数组 []，绝不由字段可读推导附件可读！
  issuedAt: string;          // 服务端权威 UTC 时间
  expiresAt: string;         // 0 < expiresAt - issuedAt <= 7 * 86400_000 ms
  revokedAt: string | null;
}
