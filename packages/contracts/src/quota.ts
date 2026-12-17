import type { EpochString } from "./oidc.js";

export type QuotaBucketKind = "user_files" | "app_packages" | "chat_media";
export type WriteLeaseState = "ACTIVE" | "FENCED_DRAINING" | "PENDING_PHYSICAL_DELETE" | "RELEASED";
export type BlobRefKind =
  | "user_file"
  | "app_package"
  | "chat_staged_upload"
  | "chat_original"
  | "chat_thumbnail"
  | "chat_pin"
  | "chat_star"
  | "snapshot_baseline";

export interface ReserveQuotaInput {
  instanceId: string;
  userId: string;
  /** 同一授权安全域才允许内容哈希去重（如 `app:${localAppUuid}:user:${userId}` 或 `chat:${instanceId}`），严禁客户端覆盖 */
  authDomain: string;
  idempotencyKey: string;
  bucket: QuotaBucketKind;
  /** 仅主文件/原图最终落盘最坏字节上限（严格不含缩略图字节！>= 0） */
  worstCaseFinalBytes: number;
  /** 仅 chat_media 缩略图最终落盘最坏字节上限（默认 0，<= 20,480 B，独立计入 20% 缩略图子限） */
  worstCaseThumbnailBytes?: number;
  /** 上传流暂存 + 处理并存峰值临时盘字节（计入 staging_transcode_temp，>= 0） */
  worstCaseStagingBytes: number;
  /** 写入租约对应的受校验相对路径（user_files: YYYY-MM/<blobId>.<ext>；app_packages: <blobId>；chat_media 留空） */
  storagePath?: string;
}

export interface QuotaReservationReceipt {
  receiptId: string;
  instanceId: string;
  userId: string;
  authDomain: string;
  bucket: QuotaBucketKind;
  idempotencyKey: string;
  fencingToken: EpochString;
  /** 预留发生当刻按服务端 INSTANCE_TIMEZONE (默认 "UTC") 计算的 "YYYY-MM-DD"；跨日扩额与结算始终绑定该原日！ */
  accountingDay: string;
  state: WriteLeaseState;
  reservedOriginalBytes: number;
  reservedThumbnailBytes: number;
  /** 恒等于 reservedOriginalBytes + reservedThumbnailBytes */
  reservedBucketBytes: number;
  /** 恒等于 reservedBucketBytes */
  reservedGlobalBytes: number;
  reservedStagingBytes: number;
  /** 恒等于 reservedBucketBytes，计入 accountingDay 当日用户配额 */
  reservedDailyBytes: number;
}

export interface ExpandQuotaInput {
  receiptId: string;
  fencingToken: EpochString;
  additionalOriginalBytes: number;
  additionalThumbnailBytes?: number;
  additionalStagingBytes: number;
}

export interface FinalizeWriteActuals {
  primaryBlob?: {
    blobId: string;
    contentSha256: string;
    actualDiskBytes: number; // <= reservedOriginalBytes
    deduplicatedExistingBlob: boolean;
    initialRef: Omit<BlobReferenceKey, "blobId">;
    /** 受校验相对路径；app_packages/chat_media 可由 blobId 推导，user_files 必须提供或沿用租约 */
    storagePath?: string;
  };
  thumbnailBlob?: {
    blobId: string;
    contentSha256: string;
    actualDiskBytes: number; // <= reservedThumbnailBytes
    deduplicatedExistingBlob: boolean;
    initialRef: Omit<BlobReferenceKey, "blobId">;
    storagePath?: string;
  };
}

export interface FinalizeWriteResult {
  receiptId: string;
  settledOriginalBytes: number;
  settledThumbnailBytes: number;
  refundedBucketBytes: number;
  refundedDailyBytes: number;
  releasedStagingBytes: number;
}

export interface BlobReferenceKey {
  instanceId: string;
  authDomain: string;
  refKind: BlobRefKind;
  refId: string;
  blobId: string;
}

export interface ReadLeaseHandle {
  leaseId: string;
  blobId: string;
  storagePath: string;
  byteLength: number;
  /** 受校验路径所属桶，调用方据此解析真实路径 */
  bucket?: QuotaBucketKind;
}

export interface ReclaimBatchResult {
  evictedCount: number;
  unlinkedBlobIds: string[];
  physicallyReleasedBytes: number;
  /** 单批实际释放 0 B 时置 true，调用方立即有界停止循环并触发配额告警 */
  haltedZeroProgress: boolean;
}

export interface ChatMediaReclaimCandidate {
  messageId: string;
  mediaId: string;
  originalBlobId: string;
  reason: "orphaned_unlinked_or_deleted" | "oldest_unprotected_original";
}

export interface ChatMediaReclaimProvider<Tx = unknown> {
  selectAndMarkEvictableOriginals(
    tx: Tx,
    instanceId: string,
    limit: number
  ): Promise<ChatMediaReclaimCandidate[]>;
}

/** 与具体 ORM 解耦的四账本配额与物理块生命周期接口（供存储配额服务实现，并由目录发布、文件与公屏媒体模块复用） */
export interface StorageQuotaService<Tx = unknown> {
  reserveBeforeWrite(tx: Tx, input: ReserveQuotaInput): Promise<QuotaReservationReceipt>;
  expandReservation(tx: Tx, input: ExpandQuotaInput): Promise<QuotaReservationReceipt>;
  finalizeWrite(tx: Tx, receiptId: string, fencingToken: EpochString, actuals: FinalizeWriteActuals): Promise<FinalizeWriteResult>;
  fenceAndDrainWrite(tx: Tx, receiptId: string, reason: "timeout" | "aborted" | "restart_recovery"): Promise<WriteLeaseState>;
  confirmDrainedToPendingDelete(tx: Tx, receiptId: string, fencingToken: EpochString): Promise<void>;
  addReference(tx: Tx, ref: BlobReferenceKey): Promise<{ totalRefCount: number; protectedRefCount: number }>;
  unlinkReference(tx: Tx, ref: BlobReferenceKey): Promise<{ tombstoned: boolean; totalRefCount: number; protectedRefCount: number }>;
  acquireReadLease(tx: Tx, instanceId: string, authDomain: string, blobId: string): Promise<ReadLeaseHandle | null>;
  releaseReadLease(leaseId: string): Promise<void>;
  confirmPhysicalUnlinkAndRelease(blobId: string): Promise<{ settled: boolean; releasedBytes: number }>;
  registerChatReclaimProvider(provider: ChatMediaReclaimProvider<Tx>): void;
  reclaimChatMediaIfNeeded(instanceId: string): Promise<ReclaimBatchResult>;
}
