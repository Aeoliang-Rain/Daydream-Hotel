import { z } from "zod";

export const ERROR_CODES = [
  "VALIDATION_FAILED",
  "AUTH_REQUIRED",
  "FORBIDDEN_ROLE",
  "INVITE_INVALID",
  "RESOURCE_NOT_FOUND",
  "CONFLICT_VERSION",
  "DUPLICATE_ENTRY",
  "PAYLOAD_TOO_LARGE",
  "RATE_LIMITED",
  "INTERNAL_ERROR",
  "INSUFFICIENT_STORAGE",
  "THUMBNAIL_QUOTA_EXCEEDED",
  "DEPRECATED_COMMENT_DRAWER",
  "CURSOR_EXPIRED_RECALIBRATE",
  "REVOCATION_INCOMPLETE",
  "INVALID_INSTANCE_TOPOLOGY",
  "INVITE_TARGET_MISMATCH",
  "FORBIDDEN_BROWSER_CONTEXT",
  "NATIVE_PROOF_REPLAYED",
  "STALE_PRE_DEACTIVATION_PROOF",
  "TOKEN_PAIR_MISMATCH",
  "EPOCH_STALE",
  "ROSTER_STALE",
  "RATCHET_GAP_EXCEEDED",
  "PREKEY_EXHAUSTED_AWAIT_REPLENISH",
  "AMBIGUOUS_OR_MISSING_PRODUCER_JOB",
  "RECIPIENT_REVOKED",
  "SHARE_FORBIDDEN_UNPUBLISHED",
  "SANDBOX_RESET",
  "IDEMPOTENCY_CONFLICT",
  "RECORD_QUOTA_EXCEEDED",
  "PERMISSION_DENIED",
  "FORGE_DISABLED",
  "REPO_ALREADY_EXISTS",
  "REPO_SETUP_PENDING",
  "FORGE_UNAVAILABLE",
] as const;

export const ErrorCodeSchema = z.enum(ERROR_CODES);
export type ErrorCode = z.infer<typeof ErrorCodeSchema>;

export const ERROR_HTTP_STATUS: Record<
  ErrorCode,
  400 | 401 | 403 | 404 | 409 | 413 | 429 | 500 | 410 | 503 | 507
> = {
  VALIDATION_FAILED: 400,
  AUTH_REQUIRED: 401,
  FORBIDDEN_ROLE: 403,
  INVITE_INVALID: 403,
  RESOURCE_NOT_FOUND: 404,
  CONFLICT_VERSION: 409,
  DUPLICATE_ENTRY: 409,
  PAYLOAD_TOO_LARGE: 413,
  RATE_LIMITED: 429,
  INTERNAL_ERROR: 500,
  INSUFFICIENT_STORAGE: 507,
  THUMBNAIL_QUOTA_EXCEEDED: 507,
  DEPRECATED_COMMENT_DRAWER: 410,
  CURSOR_EXPIRED_RECALIBRATE: 409,
  REVOCATION_INCOMPLETE: 503,
  INVALID_INSTANCE_TOPOLOGY: 400,
  INVITE_TARGET_MISMATCH: 403,
  FORBIDDEN_BROWSER_CONTEXT: 403,
  NATIVE_PROOF_REPLAYED: 401,
  STALE_PRE_DEACTIVATION_PROOF: 401,
  TOKEN_PAIR_MISMATCH: 401,
  EPOCH_STALE: 409,
  ROSTER_STALE: 409,
  RATCHET_GAP_EXCEEDED: 409,
  PREKEY_EXHAUSTED_AWAIT_REPLENISH: 409,
  AMBIGUOUS_OR_MISSING_PRODUCER_JOB: 409,
  RECIPIENT_REVOKED: 403,
  SHARE_FORBIDDEN_UNPUBLISHED: 403,
  SANDBOX_RESET: 409,
  IDEMPOTENCY_CONFLICT: 409,
  RECORD_QUOTA_EXCEEDED: 507,
  PERMISSION_DENIED: 403,
  FORGE_DISABLED: 503,
  REPO_ALREADY_EXISTS: 409,
  REPO_SETUP_PENDING: 503,
  FORGE_UNAVAILABLE: 503,
};

const count = z.number().int().nonnegative().safe();
const binding = {
  opId: z.string().uuid(),
  instanceId: z.string().uuid(),
  userId: z.string().uuid(),
  targetUserEpoch: z.string().regex(/^[0-9]{1,20}$/),
};

// Only return the allowlisted pending receipt. An unavailable provider has no receipt.
const pendingRevocation = z
  .object({
    ...binding,
    completed: z.literal(false),
    status: z.literal("disabled"),
    globalRevocationSeq: binding.targetUserEpoch,
    coordinationState: z.enum(["pending_forge_confirmation", "pending_node_or_idp_ack"]),
    ackedNodeIds: z.array(z.string().min(1).max(256)),
    idpReceipt: z
      .object({
        ...binding,
        oidcIssuer: z.string().url(),
        oidcSubject: z.string().min(1).max(255),
        revocationMethod: z.literal("admin_disable_and_revoke_all_user_sessions_and_tokens"),
        userDisabledInIdp: z.literal(true),
        activeSessionsCount: z.literal(0),
        activeRefreshTokensCount: z.literal(0),
        verifiedAt: z.string().datetime(),
      })
      .strict()
      .nullable(),
    forgeReceipt: z
      .object({
        ...binding,
        revokedWebSessions: count,
        revokedAccessTokens: count,
        revokedOAuthGrants: count,
        cancelledPendingBuilds: count,
        revokedShortGitCredentials: count,
        verifiedRemainingActiveCount: z.literal(0),
      })
      .strict()
      .nullable(),
  })
  .strict();

export const ApiErrorBodySchema = z
  .object({
    code: ErrorCodeSchema,
    message: z.string().min(1).max(512),
    details: z
      .object({
        requestId: z.string().uuid().optional(),
        layer: z.literal("transport").optional(),
        sizeBytes: z.number().int().nonnegative().safe().optional(),
        maxBytes: z.number().int().nonnegative().safe().optional(),
        currentVersion: z.number().int().nonnegative().safe().nullable().optional(),
        expectedVersion: z.number().int().nonnegative().safe().optional(),
        retryAfterSeconds: z.number().int().nonnegative().safe().optional(),
        issues: z
          .array(
            z
              .object({
                path: z.array(z.union([z.string().max(128), z.number().int()])).max(16),
                message: z.string().max(256),
              })
              .strict(),
          )
          .max(32)
          .optional(),
      })
      .strict()
      .optional(),
  })
  .strict()
  .or(
    z
      .object({
        code: z.literal("REVOCATION_INCOMPLETE"),
        message: z.string().min(1).max(512),
        details: pendingRevocation,
      })
      .strict(),
  );

export type ApiErrorBody = z.infer<typeof ApiErrorBodySchema>;
