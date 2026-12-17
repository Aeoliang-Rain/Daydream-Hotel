import { lstat } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { AppException } from "../../lib/http.js";

export type StorageBucket = "user_files" | "app_packages" | "chat_media";
export type StoragePathInput = {
  uploadDir: string;
  bucket: StorageBucket;
  blobId: string;
  storagePath?: string | null;
};

function invalid(): never {
  throw new AppException("FORBIDDEN_ROLE", "文件存储路径无效");
}

export function asStorageBucket(value: string): StorageBucket {
  if (value === "user_files" || value === "app_packages" || value === "chat_media") return value;
  return invalid();
}

export function normalizeStoragePath({
  bucket,
  blobId,
  storagePath,
}: Omit<StoragePathInput, "uploadDir">): string {
  if (typeof blobId !== "string" || !/^[\w-]{1,200}$/.test(blobId)) invalid();
  if (bucket === "user_files") {
    if (
      typeof storagePath !== "string" ||
      !/^\d{4}-(?:0[1-9]|1[0-2])\/[\w-]+\.[a-z0-9]+$/.test(storagePath)
    )
      invalid();
    const [month, file] = storagePath.split("/") as [string, string];
    if (!file.startsWith(`${blobId}.`)) invalid();
    return `${month}/${file}`;
  }
  if (bucket === "app_packages") {
    if (storagePath != null && storagePath !== blobId) invalid();
    return blobId;
  }
  if (bucket === "chat_media") {
    const expected = `chat/${blobId}`;
    if (storagePath != null && storagePath !== expected) invalid();
    return expected;
  }
  return invalid();
}

export async function resolveStoredPath(input: StoragePathInput): Promise<string> {
  if (!input.uploadDir) invalid();
  const relative = normalizeStoragePath(input);
  const root = resolve(input.uploadDir);
  const target = resolve(root, ...relative.split("/"));
  if (!target.startsWith(root.endsWith(sep) ? root : root + sep)) invalid();
  const parts = relative.split("/");
  for (let index = 0; index <= parts.length; index++) {
    const candidate = index === 0 ? root : resolve(root, ...parts.slice(0, index));
    const entry = await lstat(candidate).catch((error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return undefined;
      throw error;
    });
    if (entry?.isSymbolicLink()) invalid();
  }
  return target;
}
