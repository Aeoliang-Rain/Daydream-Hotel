import type {
  GuestErrorCode as ContractGuestErrorCode,
  ErrorCode,
  GuestErrorPayload,
} from "@daydream/contracts";

/** Error codes surfaced by the SDK guest runtime and its host bridge. */
export type GuestErrorCode = ContractGuestErrorCode;

type StructuredErrorCode =
  | ErrorCode
  | GuestErrorCode
  | "REQUEST_FORBIDDEN"
  | "SERVICE_UNAVAILABLE"
  | "CONNECTION_CHANGED"
  | "CATALOG_UNAVAILABLE"
  | "PROTOCOL_VIOLATION";

/** A single validation issue attached to a structured guest error. */
export interface GuestErrorIssue {
  path: (string | number)[];
  message: string;
}

/** Structured details attached to a {@link DaydreamError}. */
export interface GuestErrorDetails {
  issues?: GuestErrorIssue[];
  conflict?: boolean;
  currentVersion?: number | null;
  expectedVersion?: number;
  [key: string]: unknown;
}

/** Optional fields accepted by the {@link DaydreamError} constructor. */
export interface DaydreamErrorOptions {
  status?: number;
  retryable?: boolean;
  retryAfterMs?: number;
  details?: GuestErrorDetails;
  cause?: unknown;
}

const RETRYABLE_CODES: ReadonlySet<string> = new Set([
  "RATE_LIMITED",
  "NET_TIMEOUT",
  "NET_UPSTREAM_ERROR",
  "NET_UNAVAILABLE",
  "COMMAND_TIMEOUT",
  "COMMAND_FAILED",
  "COMPUTE_TIMEOUT",
  "COMPUTE_CONCURRENCY_LIMIT",
  "TIMEOUT",
  "SERVICE_UNAVAILABLE",
  "INTERNAL_ERROR",
  "REVOCATION_INCOMPLETE",
]);

function defaultRetryable(
  code: string,
  status: number | undefined,
  retryAfterMs: number | undefined,
): boolean {
  if (retryAfterMs !== undefined) return true;
  if (status === 501) return false;
  if (RETRYABLE_CODES.has(code)) return true;
  if (status === 429 || status === 408) return true;
  return status !== undefined && status >= 500;
}

/** Structured error thrown by every SDK call that fails. */
export class DaydreamError extends Error {
  readonly code: StructuredErrorCode;
  readonly status?: number;
  readonly retryable: boolean;
  readonly retryAfterMs?: number;
  readonly details?: GuestErrorDetails;

  constructor(code: StructuredErrorCode, message: string, options: DaydreamErrorOptions = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "DaydreamError";
    this.code = code;
    this.status = options.status;
    this.retryAfterMs = options.retryAfterMs;
    this.details = options.details;
    this.retryable =
      options.retryable ?? defaultRetryable(code, options.status, options.retryAfterMs);
  }
}

/** Returns true when a value is a {@link DaydreamError} instance. */
export function isDaydreamError(err: unknown): err is DaydreamError {
  return err instanceof DaydreamError;
}

function detailsFromPayload(payload: Record<string, unknown>): GuestErrorDetails | undefined {
  let details: GuestErrorDetails | undefined;
  const raw = payload.details;
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    details = { ...(raw as Record<string, unknown>) } as GuestErrorDetails;
  }
  if (Array.isArray(payload.issues)) {
    details ??= {};
    details.issues = payload.issues as GuestErrorIssue[];
  }
  if (payload.conflict === true) {
    details ??= {};
    details.conflict = true;
  }
  if (typeof payload.currentVersion === "number" || payload.currentVersion === null) {
    details ??= {};
    details.currentVersion = payload.currentVersion as number | null;
  }
  if (typeof payload.expectedVersion === "number") {
    details ??= {};
    details.expectedVersion = payload.expectedVersion;
  }
  return details;
}

/** Builds a {@link DaydreamError} from a protocol error payload or error-like object. */
export function errorFromPayload(payload: unknown, fallbackStatus?: number): DaydreamError {
  const record = payload && typeof payload === "object" ? (payload as Record<string, unknown>) : {};
  const nested =
    record.error && typeof record.error === "object" && !Array.isArray(record.error)
      ? (record.error as Record<string, unknown>)
      : record;
  const code =
    typeof nested.code === "string" && nested.code.length > 0
      ? (nested.code as GuestErrorCode)
      : "INTERNAL_ERROR";
  const rawMessage =
    typeof nested.message === "string" && nested.message.length > 0
      ? nested.message
      : typeof record.message === "string" && record.message.length > 0
        ? record.message
        : code;
  const status =
    typeof nested.status === "number"
      ? nested.status
      : typeof record.status === "number"
        ? record.status
        : fallbackStatus;
  const retryAfterSeconds =
    typeof nested.retryAfterSeconds === "number"
      ? nested.retryAfterSeconds
      : typeof nested.retryAfterMs === "number"
        ? nested.retryAfterMs / 1000
        : undefined;
  const retryAfterMs =
    typeof nested.retryAfterMs === "number"
      ? nested.retryAfterMs
      : retryAfterSeconds !== undefined
        ? retryAfterSeconds * 1000
        : undefined;
  const details = detailsFromPayload(nested);
  return new DaydreamError(code, rawMessage, {
    status,
    retryAfterMs,
    details,
    retryable: typeof nested.retryable === "boolean" ? nested.retryable : undefined,
    cause: payload instanceof Error ? payload : undefined,
  });
}

/** Normalizes an arbitrary thrown value into a {@link DaydreamError}. */
export function toDaydreamError(error: unknown): DaydreamError {
  if (isDaydreamError(error)) return error;
  if (error && typeof error === "object") {
    const record = error as Record<string, unknown>;
    if (record.type === "error" && "error" in record) {
      return errorFromPayload(record.error);
    }
    if (typeof record.code === "string" || "error" in record) {
      return errorFromPayload(record);
    }
    if (error instanceof Error) {
      return new DaydreamError("INTERNAL_ERROR", error.message || "Internal error", {
        cause: error,
      });
    }
  }
  if (typeof error === "string" && error.length > 0) {
    return new DaydreamError("INTERNAL_ERROR", error);
  }
  return new DaydreamError("INTERNAL_ERROR", "Internal error", { cause: error });
}

/** Converts a protocol error payload into a {@link DaydreamError}. */
export function errorFromReply(reply: unknown): DaydreamError | null {
  if (!reply || typeof reply !== "object") return null;
  const record = reply as Record<string, unknown>;
  if (record.type === "error") {
    return errorFromPayload(record.error);
  }
  if (record.ok === false && "error" in record) {
    return errorFromPayload(record.error);
  }
  return null;
}

/** Validates and forwards a raw protocol error payload. */
export function payloadToError(payload: GuestErrorPayload): DaydreamError {
  return errorFromPayload(payload);
}
