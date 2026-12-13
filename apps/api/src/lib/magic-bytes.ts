import type { AllowedUploadMime } from "@daydream/contracts";
import { AppException } from "./http.js";

const FORBIDDEN_TEXT_PATTERNS = [/<!doctype\s+html/i, /<html[\s>]/i, /<svg[\s>]/i, /<script[\s>]/i];

function hasNullByte(buf: Buffer): boolean {
  const checkLen = Math.min(buf.length, 8192);
  for (let i = 0; i < checkLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * 严格校验文件二进制魔数（Magic Bytes）与白名单 MIME，拦截 HTML/SVG/可执行脚本伪装上传
 */
export function detectAndValidateMime(
  buf: Buffer,
  declaredMime: string,
  originalName: string,
): AllowedUploadMime {
  if (buf.length === 0) {
    throw new AppException("VALIDATION_FAILED", "上传文件内容为空");
  }

  const lowerName = originalName.toLowerCase();
  if (
    lowerName.endsWith(".html") ||
    lowerName.endsWith(".htm") ||
    lowerName.endsWith(".svg") ||
    lowerName.endsWith(".js") ||
    lowerName.endsWith(".mjs") ||
    lowerName.endsWith(".exe") ||
    lowerName.endsWith(".sh") ||
    lowerName.endsWith(".bat")
  ) {
    throw new AppException("VALIDATION_FAILED", "安全策略禁止上传 HTML、SVG 或可执行脚本文件");
  }

  // 1. JPEG: FF D8 FF
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }

  // 2. PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return "image/png";
  }

  // 3. GIF: GIF87a or GIF89a
  if (
    buf.length >= 6 &&
    buf[0] === 0x47 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x38 &&
    (buf[4] === 0x37 || buf[4] === 0x39) &&
    buf[5] === 0x61
  ) {
    return "image/gif";
  }

  // 4. WebP: RIFF....WEBP
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }

  // 5. PDF: %PDF-
  if (buf.length >= 5 && buf.subarray(0, 5).toString("ascii") === "%PDF-") {
    return "application/pdf";
  }

  // 6. Text / JSON validation (must be valid UTF-8 without null bytes and must NOT contain HTML/SVG/Script)
  const normalizedDeclared = declaredMime.split(";")[0]?.trim().toLowerCase() ?? "";
  if (
    normalizedDeclared === "application/json" ||
    normalizedDeclared === "text/plain" ||
    lowerName.endsWith(".json") ||
    lowerName.endsWith(".txt")
  ) {
    if (hasNullByte(buf)) {
      throw new AppException("VALIDATION_FAILED", "文本或 JSON 文件包含非法二进制字节");
    }
    const text = buf.toString("utf8");
    const head = text.slice(0, 4096);
    for (const pattern of FORBIDDEN_TEXT_PATTERNS) {
      if (pattern.test(head)) {
        throw new AppException(
          "VALIDATION_FAILED",
          "禁止上传包含 HTML、SVG 或脚本标签的富文本文件",
        );
      }
    }

    if (normalizedDeclared === "application/json" || lowerName.endsWith(".json")) {
      try {
        JSON.parse(text);
        return "application/json";
      } catch {
        throw new AppException("VALIDATION_FAILED", "JSON 文件语法无效");
      }
    }
    return "text/plain";
  }

  throw new AppException(
    "VALIDATION_FAILED",
    `不支持或魔数不匹配的文件类型：${declaredMime || "unknown"}`,
  );
}
