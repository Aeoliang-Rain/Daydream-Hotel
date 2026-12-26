import type { AppConfig } from "./config.js";
import type { AppDatabase } from "./db/index.js";
import type { StorageQuota } from "./modules/quota/index.js";

export interface SessionUser {
  id: string;
  username: string;
  displayName: string;
  avatarFileId: string | null;
  role: "admin" | "member";
  status: "active" | "disabled";
  authzRevocationEpoch: bigint;
  oidcSubject: string | null;
  createdAt: Date;
}

export interface ActiveSession {
  id: string;
  expiresAt: Date;
  absoluteExpiresAt?: Date;
  channel: "web_cookie" | "native_rust";
}

export interface ApiEnv {
  Bindings: { incoming?: { socket?: { remoteAddress?: string } } };
  Variables: {
    proxyVerified: boolean;
    limits: ReturnType<typeof import("./middlewares/rate-limit.js").createLimiters>;
    routeLimits: ReturnType<typeof import("./middlewares/rate-limit.js").createRouteLimiters>;
    db: AppDatabase;
    quota: StorageQuota;
    config: AppConfig;
    user: SessionUser | null;
    session: ActiveSession | null;
  };
}
