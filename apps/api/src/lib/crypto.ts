import { randomBytes, timingSafeEqual } from "node:crypto";
import { argon2idAsync } from "@noble/hashes/argon2";

// Argon2id 参数配置（遵循 RFC 9106 PHC 编码格式，跨平台兼容 Windows 与 Alpine Linux）
const DEFAULT_ARGON2_MEMORY_KIB = 8192;
const DEFAULT_ARGON2_ITERATIONS = 2;
const DEFAULT_ARGON2_PARALLELISM = 1;
const DEFAULT_HASH_LEN = 32;

export async function hashPasswordArgon2id(password: string): Promise<string> {
  const salt = randomBytes(16);
  const derived = await argon2idAsync(password, salt, {
    m: DEFAULT_ARGON2_MEMORY_KIB,
    t: DEFAULT_ARGON2_ITERATIONS,
    p: DEFAULT_ARGON2_PARALLELISM,
    dkLen: DEFAULT_HASH_LEN,
  });
  const saltB64 = Buffer.from(salt).toString("base64").replace(/=+$/, "");
  const hashB64 = Buffer.from(derived).toString("base64").replace(/=+$/, "");
  return `$argon2id$v=19$m=${DEFAULT_ARGON2_MEMORY_KIB},t=${DEFAULT_ARGON2_ITERATIONS},p=${DEFAULT_ARGON2_PARALLELISM}$${saltB64}$${hashB64}`;
}

export async function verifyPasswordArgon2id(
  password: string,
  phcString: string,
): Promise<boolean> {
  const parts = phcString.split("$");
  // ["", "argon2id", "v=19", "m=...,t=...,p=...", "<saltB64>", "<hashB64>"]
  if (parts.length !== 6 || parts[1] !== "argon2id") {
    return false;
  }
  const paramsPart = parts[3] ?? "";
  const saltPart = parts[4] ?? "";
  const hashPart = parts[5] ?? "";

  const paramMap = new Map<string, number>();
  for (const kv of paramsPart.split(",")) {
    const [k, v] = kv.split("=");
    if (k && v) {
      paramMap.set(k, Number(v));
    }
  }
  const m = paramMap.get("m");
  const t = paramMap.get("t");
  const p = paramMap.get("p");
  if (!m || !t || !p) {
    return false;
  }

  const salt = Buffer.from(saltPart, "base64");
  const expected = Buffer.from(hashPart, "base64");
  if (salt.length < 8 || expected.length < 16) {
    return false;
  }

  const computed = await argon2idAsync(password, salt, {
    m,
    t,
    p,
    dkLen: expected.length,
  });

  if (computed.length !== expected.length) {
    return false;
  }
  return timingSafeEqual(Buffer.from(computed), expected);
}

export function generateInviteCodeString(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = randomBytes(10);
  let body = "";
  for (let i = 0; i < 8; i++) {
    const idx = (bytes[i] ?? 0) % alphabet.length;
    body += alphabet[idx];
  }
  return `DH-${body.slice(0, 4)}-${body.slice(4, 8)}`;
}
