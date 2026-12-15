import type { MiniAppAccentPreset, MiniAppDisplayMode, MiniAppPermissions } from "./miniapp.js";

export type TargetPlatform = "web" | "pwa" | "windows" | "android" | "ios-pwa";
export type TargetFormFactor = "desktop" | "mobile" | "tablet";
export type WasiRuntimeVersion = "none" | "0.2" | "preview1";

export interface SignedWireEnvelope<TPayload> {
  payload: TPayload;
  signatureBase64: string;
}

/** 8 字段密钥轮换背书证书（签名字节 = "daydream-key-endorsement-v1\0" + JCS(payload)） */
export interface KeyRotationEndorsementPayload {
  instanceId: string;
  oldKid: string;
  oldPubKeySha256: string; // 64 hex
  newKid: string;
  newPubKeyBytes: string; // 32 字节裸公钥 Base64
  issuedAt: string; // RFC 3339 UTC "...Z"
  notBefore: string;
  expiresAt: string;
}

/** 一级目录单项（在下载任何二级清单前即可完整判定目标端、外形、必需能力与可选 WASI 降级模式！） */
export interface CatalogTier1Item {
  sourceId: string;
  localAppUuid: string; // UUIDv4，不可复用
  immutableUpstreamAppId: string;
  slug: string;
  name: string;
  version: string;
  summary: string;
  iconPaths: string[];
  platforms: TargetPlatform[];
  formFactors: TargetFormFactor[];
  capabilities: { required: string[]; optional: string[] };
  wasiVersion: WasiRuntimeVersion;
  sdkRange: string;
  displayMode: MiniAppDisplayMode;
  accentPreset: MiniAppAccentPreset;
  category: string;
  packageManifestDigest: string; // 二级原始信封 UTF-8 字节的 SHA-256（64 hex）
  packageManifestSize: number;
}

/** 一级目录已签载荷（签名字节 = "daydream-catalog-v2\0" + JCS(payload)，传输信封为 SignedWireEnvelope<CatalogTier1Payload>） */
export interface CatalogTier1Payload {
  instanceId: string;
  catalogSequence: number; // 安全正整数 1..Number.MAX_SAFE_INTEGER，严格单调递增
  issuedAt: string;
  expiresAt: string;
  kid: string;
  revokedKids: string[];
  items: CatalogTier1Item[];
}

/** 二级包清单已签载荷（先验未解析原始信封字节长度与 SHA-256 === item.packageManifestDigest，再验签 "daydream-pkg-manifest-v2\0" + JCS(payload)） */
export interface PackageTier2Payload {
  data?: import("./managed-data.js").ManagedData;
  instanceId: string;
  sourceId: string;
  localAppUuid: string;
  version: string;
  kid: string;
  platforms: TargetPlatform[];
  formFactors: TargetFormFactor[];
  capabilities: { required: string[]; optional: string[] };
  wasiVersion: WasiRuntimeVersion;
  sdkRange: string;
  permissions: MiniAppPermissions;
  sourceCommitSha?: string;
  description: string;
  assets: Array<{
    path: string;
    kind: "js" | "css" | "wasm" | "asset";
    size: number;
    sha256: string;
    wasmMaxPages?: number;
  }>;
}

export type CatalogLaunchEvaluation =
  | {
      runnable: false;
      reasonCode:
        | "UNSUPPORTED_PLATFORM"
        | "UNSUPPORTED_FORM_FACTOR"
        | "MISSING_REQUIRED_CAPABILITY"
        | "MISSING_REQUIRED_WASI";
    }
  | { runnable: true; wasiEnabled: boolean; degradedOptionalCapabilities: string[] };
