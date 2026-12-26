import { createHash } from "node:crypto";
import { type JWTPayload, jwtVerify } from "jose";
import { z } from "zod";
import type { AppConfig } from "../../config.js";
import { matches } from "../../lib/auth.js";
import { AppException } from "../../lib/http.js";
import { internalServiceUrl } from "../../lib/internal-url.js";
import {
  type OidcDiscoveryDocument,
  clearOidcCaches,
  getOidcDiscoveryCache,
  getRemoteJwks,
} from "./cache.js";

export { clearOidcCaches };
export const web = "daydream-web",
  native = "daydream-native";
export const rejected = () => new AppException("AUTH_REQUIRED", "无法验证身份凭据");
export function basic(id: string, secret: string) {
  if (!secret) throw rejected();
  return `Basic ${Buffer.from(`${id}:${secret}`).toString("base64")}`;
}
export async function request(url: string, init: RequestInit = {}) {
  try {
    const res = await fetch(url, { ...init, signal: AbortSignal.timeout(5000), redirect: "error" });
    if (res.status !== 200) throw rejected();
    return z.record(z.unknown()).parse(await res.json());
  } catch {
    throw rejected();
  }
}
export function authEndpoint(c: Pick<AppConfig, "authOrigin" | "authInternalOrigin">, url: string) {
  return internalServiceUrl(c.authOrigin, c.authInternalOrigin, url);
}

async function fetchDiscovery(c: AppConfig): Promise<OidcDiscoveryDocument> {
  const issuer = c.oidcIssuerUrl;
  const meta = z
    .object({
      issuer: z.literal(issuer),
      authorization_endpoint: z.string(),
      token_endpoint: z.string(),
      jwks_uri: z.string(),
      introspection_endpoint: z.literal(`${issuer}oidc/introspect`),
      userinfo_endpoint: z.string().optional(),
      end_session_endpoint: z.string().optional(),
      revocation_endpoint: z.string().optional(),
    })
    .safeParse(
      await request(
        authEndpoint(c, `${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`),
      ),
    );
  if (!meta.success) throw rejected();
  const endpoints = [
    meta.data.authorization_endpoint,
    meta.data.token_endpoint,
    meta.data.jwks_uri,
    meta.data.userinfo_endpoint,
    meta.data.end_session_endpoint,
    meta.data.revocation_endpoint,
  ].filter((url): url is string => url !== undefined);
  for (const url of endpoints) {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw rejected();
    }
    if (
      !url.startsWith(issuer) ||
      parsed.href !== url ||
      parsed.origin !== c.authOrigin ||
      parsed.search ||
      parsed.hash
    )
      throw rejected();
  }
  return meta.data;
}

export async function discover(c: AppConfig): Promise<OidcDiscoveryDocument> {
  const cacheKey = `${c.oidcIssuerUrl}|${c.authOrigin}|${c.authInternalOrigin ?? ""}`;
  return getOidcDiscoveryCache().getOrLoad(cacheKey, () => fetchDiscovery(c));
}

type Discovery = Awaited<ReturnType<typeof discover>>;
export type Proof = JWTPayload & { sub: string; iat: number; exp: number };
export async function verifyPair(
  meta: Discovery,
  client: string,
  idToken: string,
  accessToken: string,
  nonce?: string,
  c?: Pick<AppConfig, "authOrigin" | "authInternalOrigin">,
) {
  const jwksUrl = new URL(c ? authEndpoint(c, meta.jwks_uri) : meta.jwks_uri);
  const keys = getRemoteJwks(jwksUrl);
  async function verify(token: string, use: "Id" | "Bearer") {
    try {
      const { payload: p, protectedHeader } = await jwtVerify(token, keys, {
        algorithms: ["RS256", "EdDSA", "ES256"],
        issuer: meta.issuer,
        audience: client,
        requiredClaims: ["exp", "sub", "iat", "aud", "iss"],
      });
      if (
        p.typ !== use ||
        p.azp !== client ||
        !(
          p.aud === client ||
          (use === "Bearer" && Array.isArray(p.aud) && p.aud.length === 1 && p.aud[0] === client)
        ) ||
        typeof p.sub !== "string" ||
        !p.sub ||
        p.sub.length > 255 ||
        !Number.isSafeInteger(p.iat) ||
        p.iat! > Date.now() / 1000 + 30 ||
        !Number.isSafeInteger(p.exp) ||
        p.exp! <= p.iat! ||
        (p.jti !== undefined && (typeof p.jti !== "string" || !p.jti))
      )
        throw rejected();
      return { claims: p as Proof, alg: protectedHeader.alg };
    } catch {
      throw rejected();
    }
  }
  const [{ claims: id, alg }, { claims: access }] = await Promise.all([
    verify(idToken, "Id"),
    verify(accessToken, "Bearer"),
  ]);
  if (id.sub !== access.sub || (nonce !== undefined && id.nonce !== nonce)) throw rejected();
  const hash = createHash(alg === "EdDSA" ? "sha512" : "sha256")
    .update(accessToken, "ascii")
    .digest();
  if (
    typeof id.at_hash !== "string" ||
    !matches(hash.subarray(0, hash.length / 2).toString("base64url"), id.at_hash)
  )
    throw new AppException("TOKEN_PAIR_MISMATCH", "令牌配对失败");
  return { id, access };
}
export function checkTime(last: Date | null, ...issued: number[]) {
  if (last && issued.some((t) => t * 1000 <= last.getTime()))
    throw new AppException("STALE_PRE_DEACTIVATION_PROOF", "请重新授权");
}
export async function introspect(
  c: AppConfig,
  meta: Discovery,
  token: string,
  subject: string,
  last: Date | null,
) {
  const body = await request(authEndpoint(c, meta.introspection_endpoint), {
    method: "POST",
    headers: { authorization: basic(c.introspectionClientId, c.introspectionSecret) },
    body: new URLSearchParams({ token }),
  });
  if (
    !body ||
    body.active !== true ||
    body.client_id !== native ||
    body.sub !== subject ||
    typeof body.iat !== "number" ||
    !Number.isSafeInteger(body.iat) ||
    body.iat > Date.now() / 1000 + 30 ||
    ("iss" in body && body.iss !== c.oidcIssuerUrl)
  )
    throw rejected();
  checkTime(last, body.iat);
}
