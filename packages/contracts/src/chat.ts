// packages/contracts/src/chat.ts（阶段 3 从零 E2EE 服务端零明文冻结契约）
export type EventSeqString = string; // 十进制正整数字符串
export type ChannelEpochString = string; // 十进制正整数字符串 ("1", "2", ...)
export type RosterVersionString = string; // 十进制正整数字符串 ("1", "2", ...)，每次注册/吊销设备或停用用户同事务 +1
/** 严禁任何可重复使用的轮换降级接收预密钥！所有可封装链起点的接收预密钥均为全局单次领用、解封即物理销毁私钥的 "one_time" OPK */
export type PreKeyKind = "one_time";

/** 写入帧魔数：POST /api/v1/chat/media/upload ("DHCM1" + 1B flags + u32be origCipherLen + u32be thumbCipherLen + origCipher + thumbCipher) */
export const CHAT_MEDIA_STREAM_MAGIC = "DHCM1" as const;
export const CHAT_LIMITS = {
  MAX_RAW_MEDIA_INPUT_BYTES: 10_485_760,       // 10 MiB 客户端解码/读取前硬限（+1 B 本地立即拒绝）
  MAX_ENCRYPTED_IMAGE_ORIG_BYTES: 4_194_304,   // 4 MiB 含 12B IV + 16B GCM Tag 的落盘密文原图硬限
  MAX_ENCRYPTED_GENERAL_FILE_BYTES: 10_485_788,// 10 MiB + 28B 普通聊天文件落盘密文硬限
  MAX_ENCRYPTED_THUMB_BYTES: 20_480,           // 20 KiB 含 12B IV + 16B GCM Tag 的落盘密文缩略图硬限（精确匹配 52,428/52,429 边界！）
  MAX_UPLOAD_STREAM_BODY_BYTES: 11_534_336,    // 11 MiB 网关与 boundary.ts 流式请求体上限
  MAX_ATTACHMENTS_PER_MESSAGE: 4,
  MAX_CLEARTEXT_MARKDOWN_UTF8_BYTES: 16_384,
  CIPHERTEXT_PAD_BLOCK_BYTES: 256,
  MAX_PADDED_CIPHERTEXT_BYTES: 32_768,         // 填充后明文上限 32,768 B（对应线上含 16B GCM Tag 密文上限 32,784 B）
  MAX_PADDED_WIRE_CIPHERTEXT_WITH_TAG_BYTES: 32_784,
  ONE_TIME_PREKEY_BATCH_SIZE: 128,             // 每设备预传单次 OPK 池大小（低于 32 把时下发 prekey_low_watermark 自动补齐）
  ONE_TIME_PREKEY_REPLENISH_WATERMARK: 32,
  MAX_WS_FRAME_BYTES: 65_536,                  // 64 KiB 单 WS 帧及分片合计硬限
  MAX_WS_OUTBOUND_QUEUE_FRAMES: 256,           // 慢客户端有界发送队列帧上限（或 4 MiB，超限主动断开）
  RATE_LIMIT_MESSAGES_PER_10S: 8,              // 每用户每 10 秒发言速率上限
  RATE_LIMIT_REACTIONS_PER_10S: 20,            // 每用户每 10 秒表情回应速率上限
  RECALL_WINDOW_MS: 120_000,                   // 2 分钟发送者撤回窗口
  UNLINKED_UPLOAD_TTL_MS: 600_000,             // 10 分钟未关联消息的暂存密文媒体自动围栏回收期限
  EPOCH_MAX_MESSAGES: 1_000,
  EPOCH_MAX_AGE_MS: 86_400_000,
  MAX_SKIPPED_RATCHET_STEPS: 256,
} as const;

export interface ChatSignedPreKeyRecord {
  preKeyId: number;
  preKeyKind: PreKeyKind;
  preKeyDhPubKeyBase64: string; // 32B X25519
  issuedAt: string;
  expiresAt: string;
  /**
   * 设备 Ed25519 签名（域前缀含末尾 0x00 的 UTF-8 hex = 646179647265616d2d636861742d7072656b65792d763100）：
   * "daydream-chat-prekey-v1\0" + JCS({ deviceId, expiresAt, identityDhPubKeyBase64, instanceId, issuedAt, preKeyDhPubKeyBase64, preKeyId, preKeyKind, userId })
   */
  preKeySignatureBase64: string;
}

export interface ChatDeviceKeyBundle {
  instanceId: string;
  userId: string;
  deviceId: string; // UUIDv4
  identitySignPubKeyBase64: string; // 32B Ed25519
  identityDhPubKeyBase64: string;   // 32B X25519
  /** 服务端在目标设备行锁 FOR UPDATE 下串行单次原子弹出 1 把未领 one_time OPK（禁止 SKIP LOCKED 误判耗尽，禁止任何可复用降级预密钥！） */
  claimedPreKey: ChatSignedPreKeyRecord;
  registeredAt: string;
  revokedAt: string | null;
}

/** 链式透明日志的 JCS 哈希核心固定 8 字段投影 */
export interface KeyTransparencyEntryCore {
  action: "register_device" | "replenish_prekeys" | "revoke_device" | "deactivate_user";
  createdAt: string;
  deviceId: string | null;
  identityDhPubKeyBase64: string | null;
  identitySignPubKeyBase64: string | null;
  instanceId: string;
  ktSeq: EventSeqString;
  userId: string;
}

export interface KeyTransparencyLogEntry extends KeyTransparencyEntryCore {
  prevEntrySha256: string; // 创世前项为 "0".repeat(64)
  /** 小写 hex SHA-256(UTF8(prevEntrySha256 + "\0" + JCS(entryCore))) */
  entrySha256: string;
}

/**
 * 标准 RFC 9180 HPKE mode_auth (0x02) 逐接收设备封装的频道纪元发送者初始棘轮密钥包
 * - KEM: DHKEM(X25519, HKDF-SHA256) (0x0020, AuthEncap(pkR=claimedPreKey, skS=senderIdentityDhPriv))
 * - KDF: HKDF-SHA256 (0x0001)
 * - AEAD: AES-256-GCM (0x0002)，单次 Seal(seq=0) 直接使用 HPKE KeySchedule 派生的 12B base_nonce（无需外置 wrapIvBase64！）
 * - HPKE info = UTF8("daydream-chat-hpke-info-v1\0" + JCS({ channelEpochId, instanceId, preKeyKind, recipientDeviceId, recipientPreKeyId, recipientUserId, rosterVersion, senderDeviceId, senderUserId }))
 *   （前缀含 NUL hex = 646179647265616d2d636861742d68706b652d696e666f2d763100）
 * - HPKE aad  = UTF8("daydream-chat-sk-aad-v1\0"    + JCS({ ...infoObject, encBase64 }))
 *   （前缀含 NUL hex = 646179647265616d2d636861742d736b2d6161642d763100）
 * - 明文载荷  = UTF8(JCS({ chainKeyBase64, channelEpochId, startStep }))
 * - 外层发送设备 Ed25519 签名输入 = UTF8("daydream-chat-sk-sig-v1\0" + JCS({ ...infoObject, encBase64, sealedChainKeySha256 }))
 *   （前缀含 NUL hex = 646179647265616d2d636861742d736b2d7369672d763100）
 */
export interface SealedEpochSenderKeyEnvelope {
  instanceId: string;
  channelEpochId: ChannelEpochString;
  rosterVersion: RosterVersionString;
  senderUserId: string;
  senderDeviceId: string;
  recipientUserId: string;
  recipientDeviceId: string;
  recipientPreKeyId: number;
  preKeyKind: PreKeyKind;
  /** DHKEM SerializePublicKey(pkE) 32B 标准 Base64 */
  encBase64: string;
  /** HPKE Context.Seal(aad, UTF8(JCS({ chainKeyBase64, channelEpochId, startStep }))) 产出的密文+16B GCM Tag Base64 */
  sealedChainKeyBase64: string;
  sealedChainKeySha256: string;
  senderSignatureBase64: string;
}

/** 仅存在于 E2EE 消息密文内部的附件解密描述符（服务端绝不可见！） */
export interface EncryptedMediaCleartextDescriptor {
  mediaId: string;
  mediaKind: "image" | "file";
  originalFileName: string;
  mimeType: string; // 图片恒为 "image/webp"（客户端已剥离 EXIF/GPS）
  width?: number;
  height?: number;
  origKeyBase64: string; // 32B 随机 AES-256-GCM 密钥
  origIvBase64: string;  // 12B IV（与密文块头部 12B 一致）
  origCipherSize: number;
  origCipherSha256: string;
  thumbKeyBase64?: string; // 32B 独立随机 AES-256-GCM 密钥
  thumbIvBase64?: string;  // 12B IV
  thumbCipherSize?: number;
  thumbCipherSha256?: string;
}

/** 仅存在于客户端内存与 E2EE 密文内部的消息明文结构（严禁以明文发往服务端！） */
export type ChatCleartextPayload =
  | {
      kind: "text";
      markdown: string;
      replyTo?: { messageId: string; senderUserId: string; previewSnippet: string };
      mentions?: string[];
      attachments?: EncryptedMediaCleartextDescriptor[];
    }
  | {
      kind: "share_card";
      localAppUuid: string;
      title: string;
      summary: string;
      deepLinkState?: Record<string, unknown>;
    }
  | {
      kind: "reaction";
      targetMessageId: string;
      /** 固定受控 ASCII 反应标识（如 "thumbs_up" | "heart" | "sparkle" | "celebrate"），严禁原始 Emoji 充当 UI 图标 */
      reactionKey: string;
      active: boolean;
    };

/** POST /api/v1/chat/media/upload 成功回执（未关联消息前处于 STAGED_UNLINKED，其他用户不可见，10 分钟未关联自动围栏回收） */
export interface UploadEncryptedChatMediaResponse {
  mediaId: string;
  origCipherSize: number;
  origCipherSha256: string;
  thumbCipherSize: number;
  thumbCipherSha256: string | null;
  expiresAt: string;
}

export interface ChatCiphertextMessageAad {
  instanceId: string;
  channelEpochId: ChannelEpochString;
  senderUserId: string;
  senderDeviceId: string;
  chainStep: number;
  clientMsgId: string;
  envelopeKind: "text" | "share_card" | "reaction";
  /** 仅当 envelopeKind === "share_card" 时携带应用 UUID 供服务端 launch-check 实时核权；卡片标题/摘要/参数全在密文内！ */
  cardLocalAppUuid: string | null;
  mediaIds: string[];
}

/** POST /api/v1/chat/messages 请求体（常规 JSON <= 256 KiB，幂等键为 (instanceId, senderUserId, clientMsgId)） */
export interface PostEncryptedChatMessageRequest {
  clientMsgId: string;
  channelEpochId: ChannelEpochString;
  senderDeviceId: string;
  chainStep: number;
  envelopeKind: "text" | "share_card" | "reaction";
  cardLocalAppUuid?: string | null;
  mediaIds?: string[];
  ivBase64: string;               // 12B AES-256-GCM IV
  paddedCiphertextBase64: string; // 256B 整数倍填充后的 AES-256-GCM 密文+16B Tag
  ciphertextSha256: string;
  /** 发送设备 Ed25519 签名："daydream-chat-e2ee-sig-v1\0" + JCS({ aad, ivBase64, ciphertextSha256 }) */
  signatureBase64: string;
}

export interface PostEncryptedChatMessageResponse {
  messageId: string;
  eventSeq: EventSeqString;
  createdAt: string;
}

export interface ChatWireMessageRecord {
  messageId: string;
  instanceId: string;
  eventSeq: EventSeqString;
  channelEpochId: ChannelEpochString;
  senderUserId: string;
  senderDeviceId: string;
  chainStep: number;
  clientMsgId: string;
  envelopeKind: "text" | "share_card" | "reaction";
  cardLocalAppUuid: string | null;
  mediaItems: Array<{
    mediaId: string;
    hasThumbnail: boolean;
    originalStatus: "available" | "evicted_by_quota" | "deleted";
    origCipherSize: number;
    origCipherSha256: string;
    thumbCipherSize: number;
    thumbCipherSha256: string | null;
  }>;
  pinned: boolean;
  starredByMe?: boolean;
  lifecycleState: "active" | "recalled" | "admin_deleted";
  /** 撤回或管理员删除后服务端立即物理置空密文载荷并解绑全部媒体块！ */
  ivBase64: string | null;
  paddedCiphertextBase64: string | null;
  ciphertextSha256: string | null;
  signatureBase64: string | null;
  createdAt: string;
}

export type ChatEventKind =
  | "message_committed"
  | "message_recalled"
  | "message_admin_deleted"
  | "message_pinned_changed"
  | "message_starred_changed"
  | "media_original_evicted"
  | "epoch_rotated"
  | "device_key_logged";

export interface ChatWireEvent {
  eventSeq: EventSeqString;
  eventKind: ChatEventKind;
  channelEpochId: ChannelEpochString;
  message?: ChatWireMessageRecord;
  targetMessageId?: string;
  mediaId?: string;
  ktEntry?: KeyTransparencyLogEntry;
  createdAt: string;
}

export interface ChatRecalibrateResponse {
  instanceId: string;
  /** 单一 REPEATABLE READ 只读快照内同时读取的权威事件水位、当前密钥纪元、名册版本、密钥透明日志链尾及首屏密文记录 */
  snapshotEventSeq: EventSeqString;
  activeChannelEpochId: ChannelEpochString;
  activeRosterVersion: RosterVersionString;
  latestKtSeq: EventSeqString;
  latestKtEntrySha256: string;
  messages: ChatWireMessageRecord[];
}

export type ChatWsDownlinkFrame =
  | { type: "chat_event"; event: ChatWireEvent }
  | { type: "sender_key_available"; channelEpochId: ChannelEpochString; senderUserId: string; senderDeviceId: string }
  | { type: "prekey_low_watermark"; deviceId: string; remainingOneTimePreKeys: number }
  | { type: "control_error"; code: "CURSOR_EXPIRED_RECALIBRATE" | "RATE_LIMITED" | "EPOCH_STALE" | "UNAUTHORIZED"; message: string }
  | { type: "pong"; ts: number };
