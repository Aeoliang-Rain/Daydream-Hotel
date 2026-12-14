// Server-to-service requests keep public origin checks while connecting to a trusted internal backend.
export function internalServiceUrl(
  publicOrigin: string,
  internalOrigin: string | null | undefined,
  rawUrl: string,
): string {
  if (!internalOrigin) return rawUrl;
  const url = new URL(rawUrl);
  if (url.origin !== publicOrigin) throw new Error("INVALID_SERVICE_ENDPOINT");
  const base = internalOrigin.endsWith("/") ? internalOrigin.slice(0, -1) : internalOrigin;
  return `${base}${url.pathname}${url.search}`;
}
