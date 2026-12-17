import type { PickedFile, UploadedFileDto } from "@daydream/contracts";
import { decodeBase64, toArrayBuffer, toUint8Array } from "./bytes.js";
import { DaydreamError } from "./errors.js";
import { extractControlledFileId, normalizeFileUrl, tryNormalizeFileUrl } from "./file-url.js";
import { getRuntimeState, rpc } from "./runtime.js";

export interface FilePickOptions {
  accept?: string[];
  multiple?: boolean;
  maxBytes?: number;
}

const DEFAULT_MAX_UPLOAD_BYTES = 15 * 1048576;
const MAX_PICK_BYTES = 25 * 1048576;

function normalizeUploadedFile(raw: unknown): UploadedFileDto {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid upload response");
  }
  const record = raw as UploadedFileDto;
  if (typeof record.url !== "string") {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid upload response");
  }
  return {
    ...record,
    url: tryNormalizeFileUrl(record.url) ?? record.url,
  };
}

function toPickedFile(raw: unknown): PickedFile {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid picked file response");
  }
  const record = raw as Record<string, unknown>;
  if (typeof record.handleId !== "string" || record.handleId.length === 0) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid picked file response");
  }
  if (typeof record.name !== "string" || record.name.length === 0) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid picked file response");
  }
  const picked: PickedFile = {
    handleId: record.handleId,
    name: record.name,
    mimeType:
      typeof record.mimeType === "string" && record.mimeType.length > 0
        ? record.mimeType
        : "application/octet-stream",
    sizeBytes:
      typeof record.sizeBytes === "number" && Number.isFinite(record.sizeBytes)
        ? record.sizeBytes
        : 0,
  };
  if (typeof record.lastModified === "number") {
    picked.lastModified = record.lastModified;
  }
  if (typeof record.maxBytes === "number") {
    picked.maxBytes = record.maxBytes;
  }
  return picked;
}

function normalizePickedFiles(raw: unknown): PickedFile[] {
  if (raw === null || raw === undefined) return [];
  if (Array.isArray(raw)) return raw.map(toPickedFile);
  if (typeof raw === "object") {
    const record = raw as Record<string, unknown>;
    if (Array.isArray(record.files)) return record.files.map(toPickedFile);
    if (typeof record.handleId === "string") return [toPickedFile(record)];
  }
  throw new DaydreamError("VALIDATION_FAILED", "Invalid file picker response");
}

function blobFromHandleResponse(raw: unknown): Blob {
  if (typeof Blob !== "undefined" && raw instanceof Blob) return raw;
  const bytes = toUint8Array(raw);
  if (bytes) return new Blob([toArrayBuffer(bytes)]);
  if (typeof raw === "string") return new Blob([raw]);
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const record = raw as Record<string, unknown>;
    const mimeType =
      typeof record.mimeType === "string" && record.mimeType.length > 0
        ? record.mimeType
        : "application/octet-stream";
    if (typeof record.base64 === "string") {
      try {
        const decoded = decodeBase64(record.base64);
        return new Blob([toArrayBuffer(decoded)], { type: mimeType });
      } catch {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid handle encoding");
      }
    }
    if (typeof record.text === "string") {
      return new Blob([record.text], { type: mimeType });
    }
    return new Blob([], { type: mimeType });
  }
  throw new DaydreamError("VALIDATION_FAILED", "Invalid handle response");
}

function requireHandleId(handleId: string): string {
  if (typeof handleId !== "string" || handleId.length === 0 || handleId.length > 128) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid file handle id");
  }
  return handleId;
}

export interface FilesApi {
  upload(file: File): Promise<UploadedFileDto>;
  getAssetBlob(path: string): Promise<Blob>;
  pick(options?: FilePickOptions): Promise<PickedFile[]>;
  readHandle(handleId: string): Promise<Blob>;
  saveHandle(handleId: string, suggestedName?: string): Promise<PickedFile>;
  uploadHandle(handleId: string): Promise<UploadedFileDto>;
  maxUploadBytes(): number;
  extractControlledFileId(path: string): string;
  normalizeFileUrl(path: string): string;
  tryNormalizeFileUrl(path: string | null | undefined): string | null;
}

/** Controlled file upload, asset, picker and handle helpers. */
export const files: FilesApi = {
  async upload(file: File): Promise<UploadedFileDto> {
    if (typeof Blob === "undefined" || !(file instanceof Blob)) {
      throw new DaydreamError("VALIDATION_FAILED", "A file is required");
    }
    if (file.size > files.maxUploadBytes()) {
      throw new DaydreamError("PAYLOAD_TOO_LARGE", "File exceeds the upload limit");
    }
    const response = await rpc<unknown>("files.upload", { file });
    return normalizeUploadedFile(response);
  },

  async getAssetBlob(path: string): Promise<Blob> {
    const fileId = extractControlledFileId(path);
    const response = await rpc<unknown>("files.asset", { fileId });
    if (typeof Blob !== "undefined" && response instanceof Blob) return response;
    const bytes = toUint8Array(response);
    if (bytes) return new Blob([toArrayBuffer(bytes)]);
    if (response instanceof ArrayBuffer) return new Blob([response]);
    if (typeof response === "string") return new Blob([response]);
    throw new DaydreamError("VALIDATION_FAILED", "Invalid asset response");
  },

  async pick(options: FilePickOptions = {}): Promise<PickedFile[]> {
    const args: Record<string, unknown> = {
      multiple: options.multiple ?? false,
    };
    if (options.accept !== undefined) {
      if (
        !Array.isArray(options.accept) ||
        options.accept.length > 16 ||
        options.accept.some(
          (item) => typeof item !== "string" || item.length === 0 || item.length > 64,
        )
      ) {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid file picker filters");
      }
      args.accept = [...options.accept];
    }
    const maxBytes = options.maxBytes ?? MAX_PICK_BYTES;
    if (!Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_PICK_BYTES) {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid file picker size limit");
    }
    args.maxBytes = maxBytes;
    const response = await rpc<unknown>("files.pick", args);
    return normalizePickedFiles(response);
  },

  async readHandle(handleId: string): Promise<Blob> {
    const id = requireHandleId(handleId);
    const response = await rpc<unknown>("files.readHandle", { handleId: id });
    return blobFromHandleResponse(response);
  },

  async saveHandle(handleId: string, suggestedName?: string): Promise<PickedFile> {
    const id = requireHandleId(handleId);
    const args: Record<string, unknown> = { handleId: id };
    if (suggestedName !== undefined) {
      if (
        typeof suggestedName !== "string" ||
        suggestedName.trim().length === 0 ||
        suggestedName.length > 255
      ) {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid file name");
      }
      args.name = suggestedName.trim();
    }
    const response = await rpc<unknown>("files.saveHandle", args);
    return toPickedFile(response);
  },

  async uploadHandle(handleId: string): Promise<UploadedFileDto> {
    const id = requireHandleId(handleId);
    const response = await rpc<unknown>("files.uploadHandle", { handleId: id });
    return normalizeUploadedFile(response);
  },

  maxUploadBytes(): number {
    const limit = getRuntimeState().limits.maxUploadBytes;
    return typeof limit === "number" && Number.isFinite(limit) && limit > 0
      ? limit
      : DEFAULT_MAX_UPLOAD_BYTES;
  },

  extractControlledFileId,
  normalizeFileUrl,
  tryNormalizeFileUrl,
};
