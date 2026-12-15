import { DaydreamError } from "./errors.js";

const CONTROLLED_FILE_PATH =
  /^\/api\/v1\/files\/([\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12})(?:\?[^#\s]*)?$/i;

/** Extracts the UUID from a controlled file path, throwing VALIDATION_FAILED otherwise. */
export function extractControlledFileId(path: string): string {
  if (typeof path !== "string") {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid controlled file path");
  }
  const id = CONTROLLED_FILE_PATH.exec(path)?.[1];
  if (!id) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid controlled file path");
  }
  return id.toLowerCase();
}

/** Normalizes a controlled file path to its canonical URL, throwing VALIDATION_FAILED. */
export function normalizeFileUrl(path: string): string {
  return `/api/v1/files/${extractControlledFileId(path)}`;
}

/** Normalizes a controlled file path, returning null for missing or uncontrolled paths. */
export function tryNormalizeFileUrl(path: string | null | undefined): string | null {
  if (typeof path !== "string") return null;
  try {
    return normalizeFileUrl(path);
  } catch {
    return null;
  }
}
