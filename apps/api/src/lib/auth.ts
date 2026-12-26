import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { Context } from "hono";
import { setCookie } from "hono/cookie";
import type { ApiEnv } from "../types.js";
import { recordPreservedHeader, setPreservedHeader } from "./response.js";

export const sessionCookie = "__Host-dh_session",
  transactionCookie = "__Host-dh_oidc_tx";
export const randomToken = () => randomBytes(32).toString("base64url");
export const digest = (s: string) => createHash("sha256").update(s).digest("hex");
export const mac = (secret: string, value: string) =>
  createHmac("sha256", secret).update(value).digest("base64url");
export function matches(a: string, b: string) {
  return timingSafeEqual(Buffer.from(digest(a)), Buffer.from(digest(b)));
}
export function browserContext(headers: Headers) {
  return [...headers.keys()].some((k) => /^(cookie$|origin$|referer$|sec-fetch-)/i.test(k));
}
export const nativeMarker = (h: Headers) => h.get("x-daydream-client") === "native-rust/2";
export function cookie(c: Context<ApiEnv>, name: string, value: string, seconds: number) {
  const maxAge = Math.max(0, Math.floor(seconds));
  const sameSite = name === sessionCookie ? "Strict" : "Lax";
  setCookie(c, name, value, {
    path: "/",
    secure: true,
    httpOnly: true,
    sameSite,
    maxAge,
  });
  recordPreservedHeader(
    c,
    "Set-Cookie",
    `${name}=${encodeURIComponent(value)}; Max-Age=${maxAge | 0}; Path=/; HttpOnly; Secure; SameSite=${sameSite}`,
    true,
  );
}
export function renew(c: Context<ApiEnv>, token: string, expiresAt: Date) {
  cookie(
    c,
    sessionCookie,
    token,
    Math.max(0, Math.floor((expiresAt.getTime() - Date.now()) / 1000)),
  );
  setPreservedHeader(c, "X-Daydream-CSRF", mac(c.get("config").authSecret, `csrf:${token}`));
}
