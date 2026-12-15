import type { ErrorCode } from "@daydream/contracts";
import { DaydreamError, type GuestErrorCode, type GuestErrorDetails } from "./errors.js";

export type DaydreamErrorCode =
  | ErrorCode
  | GuestErrorCode
  | "REQUEST_FORBIDDEN"
  | "SERVICE_UNAVAILABLE"
  | "TIMEOUT"
  | "CONNECTION_CHANGED"
  | "CATALOG_UNAVAILABLE"
  | "PROTOCOL_VIOLATION";

/** Error created by the host API client; extends the SDK structured error. */
export class DaydreamApiError extends DaydreamError {
  public override readonly status: number;

  constructor(
    code: DaydreamErrorCode,
    message: string,
    status: number,
    details?: Record<string, unknown>,
  ) {
    super(code, message, {
      status,
      details: details as unknown as GuestErrorDetails | undefined,
    });
    this.status = status;
    this.name = "DaydreamApiError";
  }
}
