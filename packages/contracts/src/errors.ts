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
] as const;

export const ErrorCodeSchema = z.enum(ERROR_CODES);
export type ErrorCode = z.infer<typeof ErrorCodeSchema>;

export const ERROR_HTTP_STATUS: Record<ErrorCode, 400 | 401 | 403 | 404 | 409 | 413 | 429 | 500> = {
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
};

export const ApiErrorBodySchema = z.object({
  code: ErrorCodeSchema,
  message: z.string(),
  details: z.record(z.unknown()).optional(),
});

export type ApiErrorBody = z.infer<typeof ApiErrorBodySchema>;
