// packages/contracts/src/wasi.ts
import type { WasiRuntimeVersion } from "./catalog.js";

/** 独立第一方监管帧唯一最窄 CSP：允许其受控 data: Worker 编译已验字节 WASM，严禁 'unsafe-eval'、严禁联网、严禁客体 JS */
export const WASI_SUPERVISOR_CSP =
  "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; worker-src data:; connect-src 'none'; form-action 'none'" as const;

export const WASI_COMMAND_MAX_TIMEOUT_MS = 30000;
export const WASI_COMMAND_MIN_TIMEOUT_MS = 100;

export type WasiErrorCode =
  | "CAPABILITY_UNAVAILABLE"
  | "PERMISSION_DENIED"
  | "USER_GESTURE_REQUIRED"
  | "EXEC_GENERATION_STALE"
  | "EXEC_TIMEOUT"
  | "MEMORY_LIMIT_EXCEEDED"
  | "VFS_QUOTA_EXCEEDED"
  | "INVALID_WASM_MODULE"
  | "INVALID_COMMAND_ARGS"
  | "COMMAND_NOT_FOUND"
  | "COMMAND_TIMEOUT"
  | "COMMAND_CANCELLED"
  | "COMMAND_FAILED"
  | "OUTPUT_LIMIT_EXCEEDED";

export interface WasiCommandReadFile {
  name: string;
  virtualPath: string;
  handleId: string;
  maxBytes: number;
}

export interface WasiCommandWriteFile {
  name: string;
  virtualPath: string;
  maxBytes: number;
}

export interface WasiCommandOutput {
  name: string;
  virtualPath: string;
  handleId: string;
  bytes: number;
}

export type WasiSupervisorControlMessage =
  | {
      type: "WASI_INIT";
      bootNonce: string;
      localAppUuid: string;
      execGeneration: number;
      wasiVersion: Exclude<WasiRuntimeVersion, "none">;
      wasmBytes: ArrayBuffer;
      grantedCapabilities: string[];
      vfsSnapshotEntries: Array<{ path: string; bytes: Uint8Array }>;
    }
  | {
      type: "WASI_INVOKE";
      execGeneration: number;
      callId: string;
      exportName: string;
      argsJson: string;
    }
  | {
      type: "WASI_RUN_COMMAND";
      execGeneration: number;
      callId: string;
      slotId: string;
      commandId: string;
      argv: string[];
      stdinText?: string;
      stdinBase64?: string;
      timeoutMs: number;
      readFiles?: WasiCommandReadFile[];
      writeFiles?: WasiCommandWriteFile[];
    }
  | {
      type: "WASI_CANCEL";
      execGeneration: number;
      callId: string;
      slotId?: string;
      reason?: "user" | "timeout" | "permission_revoked" | "room_closed" | "instance_switched";
    }
  | {
      type: "WASI_TERMINATE";
      execGeneration: number;
      reason: "timeout" | "permission_revoked" | "room_closed" | "instance_switched";
    };

export type WasiSupervisorEventMessage =
  | { type: "WASI_READY"; bootNonce: string; execGeneration: number }
  | {
      type: "WASI_RESULT";
      execGeneration: number;
      callId: string;
      ok: true;
      resultJson: string;
      vfsDirtyEntries?: Array<{ path: string; bytes: Uint8Array }>;
    }
  | {
      type: "WASI_RESULT";
      execGeneration: number;
      callId: string;
      ok: false;
      degraded?: boolean;
      code: WasiErrorCode;
      capability?: string;
    }
  | {
      type: "WASI_PROGRESS";
      execGeneration: number;
      callId: string;
      slotId: string;
      timeoutMs: number;
      stdoutBytes?: number;
      stderrText?: string;
      elapsedMs?: number;
    }
  | {
      type: "WASI_COMMAND_RESULT";
      execGeneration: number;
      callId: string;
      slotId: string;
      exitCode: number;
      stdoutBytes: number;
      stdoutText?: string;
      stderrText: string;
      outputs: WasiCommandOutput[];
      timeoutMs: number;
      durationMs?: number;
    }
  | { type: "WASI_TERMINATED_ACK"; execGeneration: number };

export interface ProvenanceAttestationPayload {
  instance_id: string;
  immutable_repo_id: string;
  immutable_actor_id: string;
  event: "protected_tag";
  full_ref: string; // e.g. "refs/tags/v1.0.0"
  resolved_commit_sha: string;
  trusted_workflow_digest: string;
  base_image_digest: string;
  run_id: string; // 无损十进制整数字符串
  run_attempt: number;
  artifact_sha256_map: Record<string, string>; // 规范相对路径 -> 64 位小写 hex SHA-256
  total_bytes: number;
}

export interface CreateMiniAppRepoRequest {
  slug: string;
  description?: string;
  visibility?: "private" | "public";
  template?: "starter" | "empty";
}

export interface CreateMiniAppRepoResponse {
  immutableRepoId: string;
  owner: string;
  repoName: string;
  /** 纯净 HTTPS 克隆地址，严禁内嵌任何用户名或令牌 */
  cloneUrlHttps: string;
  defaultBranch: string;
}

export interface IssueShortGitCredentialRequest {
  mode: "read" | "write";
  /** mode === "write" 时必填非空引用前缀（如 "refs/heads/" 或 "refs/tags/v"），服务端与回环代理双重强制限制 */
  allowedRefPrefix?: string;
  /** 0 < ttlSeconds <= 1800（最长 30 分钟） */
  ttlSeconds?: number;
}

export interface IssueShortGitCredentialResponse {
  credentialId: string;
  instanceId: string;
  immutableRepoId: string;
  gitSmartHttpOrigin: string;
  httpBasicUsername: string;
  ephemeralSecret: string;
  mode: "read" | "write";
  allowedRefPrefix: string | null;
  boundUserEpoch: string;
  expiresAt: string;
}
