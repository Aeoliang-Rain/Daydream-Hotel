import type { ErrorCode } from "@daydream/contracts";
export type DaydreamErrorCode =
  | ErrorCode
  | "REQUEST_FORBIDDEN"
  | "SERVICE_UNAVAILABLE"
  | "TIMEOUT"
  | "CONNECTION_CHANGED"
  | "CATALOG_UNAVAILABLE"
  | "PROTOCOL_VIOLATION";
export class DaydreamApiError extends Error {
  public readonly code: DaydreamErrorCode;
  public readonly status: number;
  public readonly details?: Record<string, unknown>;

  constructor(
    code: DaydreamErrorCode,
    message: string,
    status: number,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "DaydreamApiError";
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

let max = 15 * 1048576;
export function setLimit(bytes: number) {
  max = bytes;
}
export function maxUploadBytes() {
  return max;
}
export function extractControlledFileId(path: string) {
  const id = /^\/api\/v1\/files\/([\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12})(?:\?[^#\s]*)?$/i.exec(
    path,
  )?.[1];
  if (!id) throw Error("无效文件地址");
  return id.toLowerCase();
}
export function resolveFileUrl(path: string) {
  return `/api/v1/files/${extractControlledFileId(path)}`;
}
