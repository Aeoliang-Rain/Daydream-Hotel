import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { writePublicSettings } from "./public-url.mjs";
const env = process.env;
writePublicSettings(
  env,
  join(env.BOOTSTRAP_DIR ?? "./data/identity-bootstrap", "..", "rauthy-public.env"),
);
const folder = env.BOOTSTRAP_DIR ?? "./data/identity-bootstrap";
const platform = env.PLATFORM_ORIGIN ?? env.APP_ORIGIN;
if (!platform || !platform.startsWith("https://") || new URL(platform).origin !== platform)
  throw Error("Invalid platform origin");
const secret = env.OIDC_WEB_CLIENT_SECRET;
const [name, key, ...extra] = (env.RAUTHY_ADMIN_KEY ?? "").split("$");
if (!name || extra.length || !key || key.length !== 64 || !secret || secret.length !== 64)
  throw Error("Invalid bootstrap secrets");
mkdirSync(folder, { recursive: true, mode: 0o700 });
function save(file, value) {
  writeFileSync(join(folder, file), JSON.stringify(value), { flag: "wx", mode: 0o600 });
}
const common = {
  enabled: true,
  flows_enabled: ["authorization_code", "refresh_token"],
  access_token_alg: "RS256",
  id_token_alg: "RS256",
  auth_code_lifetime: 300,
  access_token_lifetime: 900,
  scopes: ["openid", "profile", "email"],
  default_scopes: ["openid", "profile", "email"],
  challenges: ["S256"],
  force_mfa: false,
};
save("clients.json", [
  {
    ...common,
    id: "daydream-native",
    secret: null,
    redirect_uris: [
      "http://127.0.0.1/oauth/callback",
      `${platform}/.well-known/daydream-native-oidc/callback`,
    ],
  },
  {
    ...common,
    id: "daydream-web",
    secret: { Plain: secret },
    redirect_uris: [`${platform}/api/v1/auth/oidc/callback`],
  },
]);
const policy = (env.RAUTHY_POLICY_KEY ?? "").split("$");
if (
  policy.length !== 2 ||
  !policy[0] ||
  policy[0] === name ||
  policy[1].length !== 64 ||
  policy[1] === key
)
  throw Error("Missing separate enrollment credential");
save("api_keys.json", [
  {
    name: policy[0],
    secret: { Plain: policy[1] },
    access: [{ group: "Secrets", access_rights: ["update"] }],
  },
  {
    name,
    secret: { Plain: key },
    access: [
      { group: "Users", access_rights: ["read", "update"] },
      { group: "Sessions", access_rights: ["read", "delete"] },
    ],
  },
]);
