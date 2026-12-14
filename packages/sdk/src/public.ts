import type { ErrorCode } from "@daydream/contracts";
import { DaydreamError, type GuestErrorCode, type GuestErrorDetails } from "./errors.js";

/** Error created by the host API client; extends the SDK structured error. */
export class DaydreamApiError extends DaydreamError {
  constructor(
    code: ErrorCode | GuestErrorCode,
    message: string,
    status: number,
    details?: Record<string, unknown>,
  ) {
    super(code, message, {
      status,
      details: details as unknown as GuestErrorDetails | undefined,
    });
    this.name = "DaydreamApiError";
  }
}
