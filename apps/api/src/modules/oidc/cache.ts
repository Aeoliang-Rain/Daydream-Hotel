import { createRemoteJWKSet } from "jose";

export interface OidcDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  introspection_endpoint: string;
  userinfo_endpoint?: string;
  end_session_endpoint?: string;
  revocation_endpoint?: string;
}

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

const DEFAULT_DISCOVERY_TTL_MS = 5 * 60_000;
const MAX_CACHE_ENTRIES = 64;
const JWKS_TIMEOUT_MS = 5000;
const JWKS_COOLDOWN_MS = 30_000;
const JWKS_CACHE_MAX_AGE_MS = 10 * 60_000;

export class OidcDiscoveryCache {
  private readonly entries = new Map<string, CacheEntry<OidcDiscoveryDocument>>();
  private readonly inflight = new Map<string, Promise<OidcDiscoveryDocument>>();

  constructor(
    private readonly ttlMs = DEFAULT_DISCOVERY_TTL_MS,
    private readonly nowFn = Date.now,
    private readonly maxEntries = MAX_CACHE_ENTRIES,
  ) {}

  async getOrLoad(
    key: string,
    loader: () => Promise<OidcDiscoveryDocument>,
  ): Promise<OidcDiscoveryDocument> {
    const now = this.nowFn();
    const cached = this.entries.get(key);
    if (cached) {
      if (cached.expiresAt > now) {
        this.entries.delete(key);
        this.entries.set(key, cached);
        return cached.value;
      }
      this.entries.delete(key);
    }

    const pending = this.inflight.get(key);
    if (pending) return pending;

    const promise = loader()
      .then((doc) => {
        if (this.entries.size >= this.maxEntries) {
          const oldest = this.entries.keys().next().value;
          if (oldest !== undefined) this.entries.delete(oldest);
        }
        this.entries.set(key, { value: doc, expiresAt: this.nowFn() + this.ttlMs });
        return doc;
      })
      .finally(() => {
        if (this.inflight.get(key) === promise) this.inflight.delete(key);
      });

    this.inflight.set(key, promise);
    return promise;
  }

  clear(): void {
    this.entries.clear();
    this.inflight.clear();
  }

  get size(): number {
    return this.entries.size;
  }
}

export type RemoteJwksResolver = ReturnType<typeof createRemoteJWKSet>;

const discoveryCache = new OidcDiscoveryCache();
const jwksCache = new Map<string, RemoteJwksResolver>();

export function getOidcDiscoveryCache(): OidcDiscoveryCache {
  return discoveryCache;
}

export function getRemoteJwks(jwksUrl: URL): RemoteJwksResolver {
  const key = jwksUrl.href;
  const cached = jwksCache.get(key);
  if (cached) {
    jwksCache.delete(key);
    jwksCache.set(key, cached);
    return cached;
  }
  if (jwksCache.size >= MAX_CACHE_ENTRIES) {
    const oldest = jwksCache.keys().next().value;
    if (oldest !== undefined) jwksCache.delete(oldest);
  }
  const resolver = createRemoteJWKSet(jwksUrl, {
    timeoutDuration: JWKS_TIMEOUT_MS,
    cooldownDuration: JWKS_COOLDOWN_MS,
    cacheMaxAge: JWKS_CACHE_MAX_AGE_MS,
  });
  jwksCache.set(key, resolver);
  return resolver;
}

export function jwksCacheSize(): number {
  return jwksCache.size;
}

export function clearOidcCaches(): void {
  discoveryCache.clear();
  jwksCache.clear();
}
