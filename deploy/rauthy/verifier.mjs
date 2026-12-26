import { createHash, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { createRequire } from "node:module";

const env = process.env;
const { Pool } = createRequire(new URL("./verifier.mjs", import.meta.url))("pg");
const key = env.RAUTHY_REVOCATION_VERIFIER_TOKEN;
if (!key || key.length < 32 || !env.PGPASSWORD) throw Error("Missing verifier credentials");
const db = new Pool({
  host: env.PGHOST ?? "/var/run/postgresql",
  port: Number(env.PGPORT ?? 5432),
  database: "rauthy",
  user: "rauthy_revocation_ro",
  // SHARE locks require a writable transaction. This role has EXECUTE only.
  options: "-c default_transaction_read_only=off",
  max: 4,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 900,
  statement_timeout: 2000,
  query_timeout: 2500,
});
db.on("error", (err) => {
  console.error("Verifier database pool error:", err?.code ?? "unknown");
});
const hash = (value) => createHash("sha256").update(value).digest();
const expected = hash(`Bearer ${key}`);
const fields = ["opId", "instanceId", "userId", "oidcIssuer", "targetUserEpoch"];
const server = createServer(async (req, res) => {
  const send = (code, data = {}) => {
    res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store" });
    res.end(JSON.stringify(data));
  };
  if (!timingSafeEqual(expected, hash(req.headers.authorization ?? ""))) return send(401);
  if (!req.url?.startsWith("/") || req.url.startsWith("//")) return send(400);
  const url = new URL(req.url, "http://localhost");
  const match = /^\/internal\/v1\/users\/([a-zA-Z0-9_-]{1,255})\/token-counts$/.exec(url.pathname);
  if (req.method !== "GET" || !url.pathname.startsWith("/internal/v1/users/")) return send(404);
  if (!match || url.hash) return send(400);
  const params = url.searchParams;
  const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
  const issuer = params.get("oidcIssuer");
  const targetUserEpoch = Number(params.get("targetUserEpoch"));
  if (
    ["opId", "instanceId", "userId"].some((k) => !uuid.test(params.get(k))) ||
    !issuer ||
    issuer.length > 512 ||
    !URL.canParse(issuer) ||
    new URL(issuer).protocol !== "https:" ||
    issuer !== `${new URL(issuer).origin}/auth/v1/` ||
    !Number.isSafeInteger(targetUserEpoch) ||
    targetUserEpoch < 1 ||
    String(targetUserEpoch) !== params.get("targetUserEpoch")
  )
    return send(400);
  if (
    params.size !== fields.length ||
    fields.some((f) => params.getAll(f).length !== 1 || !params.get(f).trim()) ||
    !/^\d+$/.test(params.get("targetUserEpoch"))
  )
    return send(400);
  try {
    const oidcSubject = match[1];
    const { rows } = await db.query("SELECT * FROM public.rauthy_count_active_tokens($1)", [
      oidcSubject,
    ]);
    if (rows.length !== 1) return send(409, { userDisabledInIdp: false });
    const {
      plain_count: plainRefreshTokensCount,
      device_count: deviceRefreshTokensCount,
      session_count: activeSessionsCount,
    } = rows[0];
    if (
      ![plainRefreshTokensCount, deviceRefreshTokensCount, activeSessionsCount].every(
        (n) => Number.isSafeInteger(n) && n >= 0,
      )
    )
      return send(503);
    const totalActiveRefreshTokensCount = plainRefreshTokensCount + deviceRefreshTokensCount;
    if (!Number.isSafeInteger(totalActiveRefreshTokensCount)) return send(503);
    send(200, {
      ...Object.fromEntries(params),
      targetUserEpoch,
      oidcSubject,
      userDisabledInIdp: true,
      activeSessionsCount,
      plainRefreshTokensCount,
      deviceRefreshTokensCount,
      totalActiveRefreshTokensCount,
      verifiedAt: new Date().toISOString(),
    });
  } catch {
    send(503);
  }
});
server.headersTimeout = 10_000;
server.requestTimeout = 15_000;
server.listen(Number(env.VERIFIER_PORT ?? 9091), "0.0.0.0");
const shutdown = () => {
  server.close(() => {
    void db.end().catch(() => {});
  });
};
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
