import { lstatSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

function check(ok, key) {
  if (!ok) throw new Error(`Invalid or unverifiable ${key}`);
}
function port(value) {
  check(/^[1-9]\d{0,4}$/.test(value) && Number(value) <= 65535, "port");
  return Number(value);
}
function safePath(path) {
  check(
    typeof path === "string" &&
      /^(?:[A-Za-z]:)?\/[A-Za-z0-9_./ -]+$/.test(path) &&
      !path.includes("..") &&
      !path.endsWith("/"),
    "absolute path",
  );
  return path;
}
function secret(v) {
  check(
    typeof v === "string" &&
      /^[A-Za-z0-9_.+/=~-]{32,}$/.test(v) &&
      !/change_this|example|local-dev-secret/i.test(v),
    "secret",
  );
  return v;
}
function publicOrigin(raw, key = "INVALID_INSTANCE_TOPOLOGY") {
  const u = new URL(raw);
  check(
    u.protocol === "https:" &&
      u.origin === raw &&
      /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]+$/.test(u.hostname),
    key,
  );
  return u;
}
function internalOrigin(raw, key) {
  check(typeof raw === "string" && raw.length > 0, key);
  let u;
  try {
    u = new URL(raw);
  } catch {
    check(false, key);
  }
  const normalized = raw.endsWith("/") ? raw.slice(0, -1) : raw;
  check(
    ["http:", "https:"].includes(u.protocol) &&
      u.origin === normalized &&
      !u.username &&
      !u.password &&
      !u.search &&
      !u.hash,
    key,
  );
  return u;
}
export function render(env, { testPort } = {}) {
  const internal = secret(env.INTERNAL_PROXY_SECRET);
  check(internal !== secret(env.AUTH_SECRET), "distinct secrets");
  check((env.AUTH_CHANNEL_POLICY ?? "cookie_only") === "cookie_only", "policy");
  const mb = env.MAX_UPLOAD_SIZE_MB ?? "15";
  check(/^(?:[1-9]|1\d|2[0-5])$/.test(mb), "upload limit");
  const api = port(env.API_LISTEN_PORT ?? 13000);
  const mode = env.SINGLE_ORIGIN_NATIVE ?? "false";
  check(mode === "true" || mode === "false", "SINGLE_ORIGIN_NATIVE");
  const origin = publicOrigin(env.APP_ORIGIN, "APP_ORIGIN");
  const auth = publicOrigin(env.AUTH_ORIGIN);
  const git = publicOrigin(env.GIT_ORIGIN);
  if (mode === "false") {
    check(
      new Set([origin.hostname, auth.hostname, git.hostname]).size === 3 &&
        env.OIDC_ISSUER_URL === `${auth.origin}/auth/v1/`,
      "INVALID_INSTANCE_TOPOLOGY",
    );
  } else {
    check(
      env.APP_ORIGIN === env.AUTH_ORIGIN &&
        env.AUTH_ORIGIN === env.GIT_ORIGIN &&
        env.OIDC_ISSUER_URL === `${origin.origin}/auth/v1/` &&
        env.AUTH_ORIGIN === origin.origin &&
        env.GIT_ORIGIN === origin.origin &&
        (!env.AUTH_HOST || env.AUTH_HOST === origin.hostname),
      "INVALID_INSTANCE_TOPOLOGY",
    );
    if (env.AUTH_INTERNAL_ORIGIN) internalOrigin(env.AUTH_INTERNAL_ORIGIN, "AUTH_INTERNAL_ORIGIN");
    if (env.GIT_INTERNAL_ORIGIN) internalOrigin(env.GIT_INTERNAL_ORIGIN, "GIT_INTERNAL_ORIGIN");
  }
  const listen = (u) =>
    testPort
      ? `listen 127.0.0.1:${port(testPort)};`
      : `listen ${port(u.port || 443)} ssl;
    ssl_certificate "${safePath(env.TLS_CERT)}";
    ssl_certificate_key "${safePath(env.TLS_KEY)}";`;
  const common = {
    INTERNAL: internal,
    HOST: origin.hostname,
    PORT: api,
    SIZE: Number(mb) * 1024 + 64,
    LISTEN: listen(origin),
    AUTH_LISTEN: listen(auth),
    GIT_LISTEN: listen(git),
    AUTH_HOST: auth.hostname,
    GIT_HOST: git.hostname,
    AUTH_PORT: port(env.AUTH_LISTEN_PORT ?? 13001),
    GIT_PORT: port(env.GIT_LISTEN_PORT ?? 13002),
  };
  if (mode === "true") {
    const fields = { ...common };
    const template = readFileSync(
      new URL("../deploy/nginx/daydream-single-origin.conf.template", import.meta.url),
      "utf8",
    );
    const active = template.replace(/^\s*#.*$/gm, "");
    check(
      active.includes("proxy_hide_header X-Content-Type-Options;") &&
        active.includes('proxy_set_header X-Gateway-Route "";') &&
        active.includes("proxy_pass $daydream_backend$request_uri;") &&
        active.includes('map "$http_x_gateway_route:$daydream_path_route" $daydream_target {') &&
        active.includes('"~^auth:(?:git)?$" "auth";') &&
        /\$daydream_auth_cookie_ok(?![\w])/.test(active) &&
        /\$daydream_git_cookie(?![\w])/.test(active),
      "single origin routing",
    );
    return template.replace(/@@(\w+)@@/g, (_, k) => {
      check(Object.hasOwn(fields, k), k);
      return fields[k];
    });
  }
  const web = safePath(env.PLATFORM_ROOT);
  check(lstatSync(resolve(web, "index.html")).isFile(), "platform entry");
  const fields = { ...common, WEB: web };
  const template = readFileSync(
    new URL("../deploy/nginx/daydream-gateway.conf.template", import.meta.url),
    "utf8",
  );
  check(
    template.includes("location = /api/v1/chat/ws") &&
      template.includes("proxy_set_header Upgrade $http_upgrade;") &&
      template.includes('proxy_set_header Connection "upgrade";'),
    "chat upgrade",
  );
  return template.replace(/@@(\w+)@@/g, (_, k) => {
    check(Object.hasOwn(fields, k), k);
    return fields[k];
  });
}
// The only accepted site is the generated complete server, including internal redirects and logging.
export function verifySite(actual, env, options) {
  check(actual === render(env, options), "effective site");
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv[2] === "--check") verifySite(readFileSync(process.argv[3], "utf8"), process.env);
  else process.stdout.write(render(process.env));
}
