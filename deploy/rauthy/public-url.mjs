import assert from "node:assert/strict";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export function publicSettings(env) {
  const url = new URL(env.AUTH_ORIGIN);
  assert(
    url.protocol === "https:" &&
      url.origin === env.AUTH_ORIGIN &&
      url.hostname === env.AUTH_HOST &&
      /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]+$/.test(url.hostname) &&
      url.port !== "0" &&
      env.OIDC_ISSUER_URL === `${url.origin}/auth/v1/`,
    "Invalid identity origin or issuer",
  );
  return {
    RP_ID: url.hostname,
    PUB_URL: url.host,
    RP_ORIGIN: `https://${url.hostname}:${url.port || 443}`,
  };
}

export function writePublicSettings(env, file = "./data/rauthy-public.env") {
  const settings = publicSettings(env);
  mkdirSync(dirname(file), { recursive: true });
  const temp = `${file}.${process.pid}.tmp`;
  writeFileSync(
    temp,
    Object.entries(settings)
      .map(([k, v]) => `${k}=${v}\n`)
      .join(""),
    { flag: "wx", mode: 0o600 },
  );
  renameSync(temp, file);
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  writePublicSettings(process.env);
