import type { AppConfig } from "./config.js";
import type { AppDatabase } from "./db/index.js";
import type { createAuth } from "./lib/auth.js";

export interface SessionUser {
  id: string;
  username: string;
  displayName: string;
  avatarFileId: string | null;
  role: "admin" | "member";
  isActive: boolean;
  createdAt: Date;
}

export interface ActiveSession {
  id: string;
  expiresAt: Date;
  authChannel: "cookie" | "bearer";
}

export interface ApiEnv {
  Bindings: { incoming?: { socket?: { remoteAddress?: string } } };
  Variables: {
    proxyVerified: boolean;
    pendingExplicitSessionToken?: string;
    pendingRenewedSessionToken?: string;
    pendingPasskeyChallengeValue?: string;
    pendingCookie?: string;
    suppressBearerExport: boolean;
    limits: ReturnType<typeof import("./middlewares/rate-limit.js").createLimiters>;
    db: AppDatabase;
    auth: ReturnType<typeof createAuth>;
    config: AppConfig;
    user: SessionUser | null;
    session: ActiveSession | null;
  };
}
