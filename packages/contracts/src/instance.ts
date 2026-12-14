export interface CatalogRootKeyPin {
  kid: string;
  /** 32 字节裸 Ed25519 公钥的标准 Base64 编码（固定 44 字符，末尾 '='） */
  publicKeyBase64: string;
  /** 对 32 字节裸公钥计算的 SHA-256 小写十六进制（固定 64 字符） */
  sha256Fingerprint: string;
}

export interface InstanceServiceOrigins {
  platformOrigin: string; // e.g. "https://app.example.test"
  gitOrigin: string; // e.g. "https://git.example.test"
  authOrigin: string; // e.g. "https://auth.example.test"
}

export interface CustomHeader {
  name: string;
  value: string;
}

export interface ServiceCustomHeaders {
  platform: CustomHeader[];
  auth: CustomHeader[];
  git: CustomHeader[];
}

export type AppChannel = "stable" | "preview";

export interface InstanceProfile {
  instanceId: string;
  displayName: string;
  services: InstanceServiceOrigins;
  /** 精确 OIDC Issuer URL（如 Rauthy 0.38.3 标准带尾斜杠值为 "https://auth.example.test/auth/v1/"），其 origin 必须全等于 services.authOrigin 且原样保留路径与尾斜杠 */
  oidcIssuerUrl: string;
  catalogRootPublicKeys: CatalogRootKeyPin[];
  /** 仅用于旧快照与迁移兼容的布尔摘要；新的配置来源为 customHeaders */
  hasCustomHeaders?: { platform: boolean; git: boolean; auth: boolean };
  /** 仅由受信任的原生宿主填充或消费，前端常规业务请求不得携带或回显其中的头值 */
  customHeaders?: ServiceCustomHeaders;
  migrationWarnings?: string[];
}

export interface InstanceProbeRequest {
  entryUrl: string;
  overrides?: {
    authOrigin?: string;
    gitOrigin?: string;
    oidcIssuerUrl?: string;
  };
  customHeaders?: {
    platform?: CustomHeader[];
    auth?: CustomHeader[];
    git?: CustomHeader[];
  };
  checkServices?: boolean;
}

export type ServiceProbeState =
  | "ok"
  | "network_unreachable"
  | "tls_error"
  | "gateway_rejected"
  | "timeout"
  | "invalid_payload"
  | "unprobed_external_origin";

export interface ServiceProbeStatus {
  status: ServiceProbeState;
  httpStatus?: number;
  latencyMs?: number;
  message?: string;
}

export interface InstanceProbeCatalogInfo {
  enabled: boolean;
  rootPublicKey?: CatalogRootKeyPin;
}

export interface ManagedForgeRepoSummary {
  immutableRepoId: string;
  slug: string;
  owner: string;
  repoName: string;
  cloneUrlHttps: string;
  defaultBranch: string;
}

export interface InstanceProbeResult {
  ok: boolean;
  instanceId?: string;
  discoveredServices?: InstanceServiceOrigins;
  oidcIssuerUrl?: string;
  registrationPolicy?: string;
  catalog?: InstanceProbeCatalogInfo;
  checks: {
    platform: ServiceProbeStatus;
    auth?: ServiceProbeStatus;
    git?: ServiceProbeStatus;
  };
}

export type RepoOperationStage =
  | "provisioning"
  | "creating_remote"
  | "issuing_credential"
  | "cloning"
  | "revoking_credential"
  | "done"
  | "cancelled"
  | "failed";

export interface RepoOperationProgressEvent {
  generation: number;
  taskId: string;
  stage: RepoOperationStage;
  message?: string;
  code?: string;
  immutableRepoId?: string;
  worktreePath?: string;
}

/** URL performs IDNA and IP normalization before we compare hostnames. */
export function validateDistinctHttpsServices(
  services: InstanceServiceOrigins,
  oidcIssuerUrl: string,
  allowTestHosts = false,
): void {
  const invalid = () => {
    throw new Error("INVALID_INSTANCE_TOPOLOGY");
  };
  function parse(input: string) {
    try {
      const url = new URL(input);
      if (url.protocol !== "https:" || url.username || url.password || /[?#\\\s]/.test(input))
        return invalid();
      return url;
    } catch {
      return invalid();
    }
  }
  if (!services) invalid();
  const hosts = [services.platformOrigin, services.gitOrigin, services.authOrigin].map((raw) => {
    const url = parse(raw);
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    if (raw !== url.origin || url.pathname !== "/" || !host || host.endsWith(".")) return invalid();
    if (!allowTestHosts) {
      if (host.startsWith("[")) {
        if (!/^\[[23][0-9a-f]{3}:/.test(host) || host.startsWith("[2001:db8:")) return invalid();
      } else if (/^\d+(\.\d+){3}$/.test(host)) {
        const [a = 0, b = 0] = host.split(".").map(Number);
        if (
          [0, 10, 127].includes(a) ||
          a >= 224 ||
          (a === 100 && b >= 64 && b < 128) ||
          (a === 169 && b === 254) ||
          (a === 172 && b >= 16 && b < 32) ||
          (a === 192 && b === 168) ||
          (a === 198 && (b === 18 || b === 19))
        )
          return invalid();
      } else if (!host.includes(".") || /\.(localhost|local|internal|test)$/.test(host)) {
        return invalid();
      }
    }
    return host;
  });
  const issuer = parse(oidcIssuerUrl);
  if (
    new Set(hosts).size !== 3 ||
    issuer.origin !== services.authOrigin ||
    issuer.href !== oidcIssuerUrl ||
    !oidcIssuerUrl.endsWith("/")
  )
    invalid();
}

/** 同域单入口原生模式：三个服务共用一个规范 HTTPS 源，issuer 固定保留 /auth/v1/ 与尾斜杠 */
export function validateSingleOriginNativeServices(
  services: InstanceServiceOrigins,
  oidcIssuerUrl: string,
  allowTestHosts = false,
): void {
  const invalid = () => {
    throw new Error("INVALID_INSTANCE_TOPOLOGY");
  };
  function parse(input: string) {
    try {
      const url = new URL(input);
      if (url.protocol !== "https:" || url.username || url.password || /[?#\\\s]/.test(input))
        return invalid();
      return url;
    } catch {
      return invalid();
    }
  }
  if (!services) invalid();
  const origins = [services.platformOrigin, services.gitOrigin, services.authOrigin];
  if (new Set(origins).size !== 1) invalid();
  const parsed = origins.map((raw) => {
    const url = parse(raw);
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    if (raw !== url.origin || url.pathname !== "/" || !host || host.endsWith(".")) return invalid();
    if (!allowTestHosts) {
      if (host.startsWith("[")) {
        if (!/^\[[23][0-9a-f]{3}:/.test(host) || host.startsWith("[2001:db8:")) return invalid();
      } else if (/^\d+(\.\d+){3}$/.test(host)) {
        const [a = 0, b = 0] = host.split(".").map(Number);
        if (
          [0, 10, 127].includes(a) ||
          a >= 224 ||
          (a === 100 && b >= 64 && b < 128) ||
          (a === 169 && b === 254) ||
          (a === 172 && b >= 16 && b < 32) ||
          (a === 192 && b === 168) ||
          (a === 198 && (b === 18 || b === 19))
        )
          return invalid();
      } else if (!host.includes(".") || /\.(localhost|local|internal|test)$/.test(host)) {
        return invalid();
      }
    }
    return host;
  });
  const issuer = parse(oidcIssuerUrl);
  if (
    parsed.length !== 3 ||
    issuer.origin !== services.authOrigin ||
    issuer.href !== oidcIssuerUrl ||
    issuer.pathname !== "/auth/v1/" ||
    !oidcIssuerUrl.endsWith("/")
  )
    invalid();
}
