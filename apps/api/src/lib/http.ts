import {
  ApiErrorBodySchema,
  type CursorPaginationMeta,
  ERROR_HTTP_STATUS,
  type ErrorCode,
} from "@daydream/contracts";
import type { Context, TypedResponse } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import type { JSONParsed } from "hono/utils/types";

export class AppException extends Error {
  public readonly code: ErrorCode;
  public readonly status: ContentfulStatusCode;
  public readonly details?: Record<string, unknown>;

  constructor(
    code: ErrorCode,
    message: string,
    details?: Record<string, unknown>,
    statusOverride?: ContentfulStatusCode,
  ) {
    super(message);
    this.name = "AppException";
    this.code = code;
    this.status = statusOverride ?? ERROR_HTTP_STATUS[code];
    this.details = details;
  }
}

export function ok<T>(
  c: Context,
  data: T,
): Response & TypedResponse<JSONParsed<{ ok: true; data: T }>, 200, "json">;
export function ok<T, S extends ContentfulStatusCode>(
  c: Context,
  data: T,
  status: S,
): Response & TypedResponse<JSONParsed<{ ok: true; data: T }>, S, "json">;
export function ok<T>(c: Context, data: T, status: ContentfulStatusCode = 200) {
  return c.json({ ok: true as const, data }, status);
}

export function okPaginated<T>(
  c: Context,
  data: T[],
  meta: CursorPaginationMeta,
): Response &
  TypedResponse<JSONParsed<{ ok: true; data: T[]; meta: CursorPaginationMeta }>, 200, "json">;
export function okPaginated<T, S extends ContentfulStatusCode>(
  c: Context,
  data: T[],
  meta: CursorPaginationMeta,
  status: S,
): Response &
  TypedResponse<JSONParsed<{ ok: true; data: T[]; meta: CursorPaginationMeta }>, S, "json">;
export function okPaginated<T>(
  c: Context,
  data: T[],
  meta: CursorPaginationMeta,
  status: ContentfulStatusCode = 200,
) {
  return c.json({ ok: true as const, data, meta }, status);
}

export function fail(
  c: Context,
  code: ErrorCode,
  message: string,
  details?: Record<string, unknown>,
  statusOverride?: ContentfulStatusCode,
) {
  const status = statusOverride ?? ERROR_HTTP_STATUS[code];
  // A conflict may contain the entire stored document. Return only its version counters.
  const safeDetails =
    code === "CONFLICT_VERSION" && details
      ? { currentVersion: details.currentVersion, expectedVersion: details.expectedVersion }
      : details;
  const result = ApiErrorBodySchema.safeParse({
    code,
    message,
    ...(safeDetails ? { details: safeDetails } : {}),
  });
  const error = result.success ? result.data : { code, message: "请求未完成" };
  return c.json({ ok: false as const, error }, status);
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PG_ISO_MICRO_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{1,6}Z$/;

export interface DecodedKeysetCursor {
  timestampIso: string;
  id: string;
}

/**
 * 编码无状态复合游标：完整保留 PostgreSQL 微秒级时间戳与 36 位完整 UUID
 */
export function encodeKeysetCursor(timestampIso: string, id: string): string {
  return `${timestampIso}_${id}`;
}

export function decodeKeysetCursor(cursor: string): DecodedKeysetCursor {
  const idx = cursor.lastIndexOf("_");
  if (idx <= 0) {
    throw new AppException("VALIDATION_FAILED", "分页游标格式无效");
  }
  const timestampIso = cursor.slice(0, idx);
  const id = cursor.slice(idx + 1);
  if (!PG_ISO_MICRO_REGEX.test(timestampIso) || !UUID_REGEX.test(id)) {
    throw new AppException("VALIDATION_FAILED", "分页游标时间戳或记录 ID 无效");
  }
  const parsed = Date.parse(timestampIso);
  if (Number.isNaN(parsed)) {
    throw new AppException("VALIDATION_FAILED", "分页游标时间不可解析");
  }
  return { timestampIso, id };
}

export function assertJsonbSize(payload: unknown, label = "JSONB 文档"): void {
  const encoded = Buffer.byteLength(JSON.stringify(payload ?? null), "utf8");
  if (encoded > 256 * 1024) {
    throw new AppException(
      "PAYLOAD_TOO_LARGE",
      `${label}大小超出 256KB 上限（当前 ${encoded} 字节）`,
      { sizeBytes: encoded, maxBytes: 256 * 1024 },
    );
  }
}
