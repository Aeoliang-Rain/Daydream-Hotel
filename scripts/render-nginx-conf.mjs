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
function optionalPublicPort(value, key) {
  if (value === undefined || value === "") return "";
  check(typeof value === "string" || typeof value === "number", key);
  return String(port(String(value)));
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
const FORGE_CLEAR_DIRECTIVES = [
  'proxy_set_header X-WEBAUTH-USER "";',
  'proxy_set_header X-WEBAUTH-EMAIL "";',
  'proxy_set_header X-WEBAUTH-FULLNAME "";',
  'proxy_set_header X-Remote-User "";',
  'proxy_set_header X-Forwarded-User "";',
  'proxy_set_header X-Forgejo-Login-Ticket "";',
  'proxy_set_header X-Catalog-Service "";',
];
const FORGE_HEADER_CLEARS = FORGE_CLEAR_DIRECTIVES.join("\n        ");
const FORGE_HEADER_CLEARS_SERVER = FORGE_CLEAR_DIRECTIVES.join("\n    ");
function forgeLocations({ token, apiPort, gitPort, singleOrigin }) {
  const joined = (lines) => lines.join("\n    ");
  if (!token) {
    return {
      internal: joined(["location = /_internal/forgejo/window-auth {", "    return 404;", "}"]),
      login: joined(["location = /_daydream/forgejo/login {", "    return 404;", "}"]),
    };
  }
  const loginZone = singleOrigin ? "daydream_single_forge_login" : "daydream_forge_login";
  const clearLines = [
    '    proxy_set_header X-WEBAUTH-EMAIL "";',
    '    proxy_set_header X-WEBAUTH-FULLNAME "";',
    '    proxy_set_header X-Remote-User "";',
    '    proxy_set_header X-Forwarded-User "";',
    '    proxy_set_header X-Forgejo-Login-Ticket "";',
    '    proxy_set_header X-Catalog-Service "";',
  ];
  const internal = joined([
    "location = /_internal/forgejo/window-auth {",
    "    internal;",
    "    proxy_method POST;",
    "    proxy_pass_request_body off;",
    `    proxy_pass http://127.0.0.1:${apiPort}/internal/forgejo/window-auth;`,
    '    proxy_set_header Content-Length "";',
    "    proxy_set_header Host $host;",
    "    proxy_set_header X-Real-IP $remote_addr;",
    "    proxy_set_header X-Forwarded-For $remote_addr;",
    "    proxy_set_header X-Forwarded-Host $host;",
    "    proxy_set_header X-Forwarded-Proto $scheme;",
    '    proxy_set_header Forwarded "";',
    '    proxy_set_header Via "";',
    '    proxy_set_header Cookie "";',
    '    proxy_set_header X-WEBAUTH-USER "";',
    ...clearLines.filter(
      (line) => !line.includes("X-Forgejo-Login-Ticket") && !line.includes("X-Catalog-Service"),
    ),
    `    proxy_set_header X-Catalog-Service "${token}";`,
    "    proxy_set_header X-Forgejo-Login-Ticket $http_x_forgejo_login_ticket;",
    "}",
  ]);
  const login = singleOrigin
    ? joined([
        "location = /_daydream/forgejo/login {",
        `    limit_req zone=${loginZone} burst=15 nodelay;`,
        "    limit_except GET { deny all; }",
        "    client_max_body_size 1k;",
        '    if ($daydream_backend = "") { return 404; }',
        '    if ($daydream_allowed_target != "git") { return 404; }',
        "    auth_request /_internal/forgejo/window-auth;",
        "    auth_request_set $forge_user $upstream_http_x_forgejo_user;",
        "    proxy_http_version 1.1;",
        "    proxy_pass $daydream_backend/user/login;",
        "    proxy_set_header Host $daydream_host;",
        "    proxy_set_header X-Real-IP $remote_addr;",
        "    proxy_set_header X-Forwarded-For $remote_addr;",
        "    proxy_set_header X-Forwarded-Host $host;",
        "    proxy_set_header X-Forwarded-Proto $scheme;",
        '    proxy_set_header Forwarded "";',
        '    proxy_set_header Via "";',
        "    proxy_set_header Upgrade $http_upgrade;",
        "    proxy_set_header Connection $connection_upgrade;",
        '    proxy_set_header X-Internal-Proxy-Secret "";',
        '    proxy_set_header X-Gateway-Route "";',
        '    proxy_set_header X-Daydream-Route "";',
        "    proxy_set_header Cookie $daydream_cookie;",
        '    proxy_set_header Content-Length "";',
        "    proxy_set_header X-WEBAUTH-USER $forge_user;",
        ...clearLines,
        "}",
      ])
    : joined([
        "location = /_daydream/forgejo/login {",
        `    limit_req zone=${loginZone} burst=15 nodelay;`,
        "    limit_except GET { deny all; }",
        "    client_max_body_size 1k;",
        "    auth_request /_internal/forgejo/window-auth;",
        "    auth_request_set $forge_user $upstream_http_x_forgejo_user;",
        `    proxy_pass http://127.0.0.1:${gitPort}/user/login;`,
        "    proxy_http_version 1.1;",
        "    proxy_set_header Host $http_host;",
        "    proxy_set_header X-Real-IP $remote_addr;",
        "    proxy_set_header X-Forwarded-For $remote_addr;",
        "    proxy_set_header X-Forwarded-Host $host;",
        "    proxy_set_header X-Forwarded-Proto https;",
        '    proxy_set_header Forwarded "";',
        '    proxy_set_header Via "";',
        '    proxy_set_header X-Internal-Proxy-Secret "";',
        '    proxy_set_header Content-Length "";',
        "    proxy_set_header X-WEBAUTH-USER $forge_user;",
        ...clearLines,
        "}",
      ]);
  return { internal, login };
}
function forgeLocation(active, path) {
  const marker = `location = ${path} {`;
  check(active.indexOf(marker) === active.lastIndexOf(marker), "forge location");
  const start = active.indexOf(marker);
  check(start >= 0, "forge location");
  let depth = 0;
  let end = -1;
  for (let index = start; index < active.length; index++) {
    if (active[index] === "{") depth++;
    if (active[index] === "}") {
      depth--;
      if (depth === 0) {
        end = index + 1;
        break;
      }
    }
  }
  check(end > start, "forge location block");
  return active.slice(start, end);
}
function checkForge(active, { token, singleOrigin, gitPort, apiPort }) {
  const internal = forgeLocation(active, "/_internal/forgejo/window-auth");
  const login = forgeLocation(active, "/_daydream/forgejo/login");
  for (const line of [
    'proxy_set_header X-WEBAUTH-EMAIL "";',
    'proxy_set_header X-WEBAUTH-FULLNAME "";',
    'proxy_set_header X-Remote-User "";',
    'proxy_set_header X-Forwarded-User "";',
    'proxy_set_header X-Forgejo-Login-Ticket "";',
    'proxy_set_header X-Catalog-Service "";',
  ]) {
    check(active.includes(line), "forge header clears");
  }
  check(
    !/proxy_set_header\s+X-WEBAUTH-USER\s+\$http_/i.test(active) &&
      !/proxy_set_header\s+X-Forwarded-User\s+\$http_/i.test(active),
    "forge identity source",
  );
  if (!token) {
    check(
      /^location = \/_internal\/forgejo\/window-auth \{\s*return 404;\s*\}$/.test(internal) &&
        /^location = \/_daydream\/forgejo\/login \{\s*return 404;\s*\}$/.test(login),
      "forge disabled",
    );
    return;
  }
  for (const line of [
    'proxy_set_header X-WEBAUTH-EMAIL "";',
    'proxy_set_header X-WEBAUTH-FULLNAME "";',
    'proxy_set_header X-Remote-User "";',
    'proxy_set_header X-Forwarded-User "";',
  ]) {
    check(internal.includes(line) && login.includes(line), "forge location clears");
  }
  for (const line of [
    'proxy_set_header X-Forgejo-Login-Ticket "";',
    'proxy_set_header X-Catalog-Service "";',
  ]) {
    check(login.includes(line), "forge login clears");
  }
  check(
    internal.includes("internal;") &&
      internal.includes("proxy_method POST;") &&
      internal.includes("proxy_pass_request_body off;") &&
      internal.includes(`proxy_pass http://127.0.0.1:${apiPort}/internal/forgejo/window-auth;`) &&
      internal.includes('proxy_set_header Content-Length "";') &&
      internal.includes('proxy_set_header Cookie "";') &&
      internal.includes('proxy_set_header X-WEBAUTH-USER "";') &&
      internal.includes(`proxy_set_header X-Catalog-Service "${token}";`) &&
      internal.includes("proxy_set_header X-Forgejo-Login-Ticket $http_x_forgejo_login_ticket;") &&
      !internal.includes("auth_request"),
    "forge internal location",
  );
  const loginZone = singleOrigin ? "daydream_single_forge_login" : "daydream_forge_login";
  check(
    login.includes(`limit_req zone=${loginZone} burst=15 nodelay;`) &&
      /limit_except GET \{ deny all; \}/.test(login) &&
      !/limit_except\s+(?!GET\b)/.test(login) &&
      login.includes("auth_request /_internal/forgejo/window-auth;") &&
      login.includes("auth_request_set $forge_user $upstream_http_x_forgejo_user;") &&
      login.includes("proxy_set_header X-Forwarded-Host $host;") &&
      login.includes('proxy_set_header Via "";') &&
      login.includes("proxy_set_header X-WEBAUTH-USER $forge_user;") &&
      login.split("proxy_set_header X-WEBAUTH-USER").length === 2 &&
      login.includes('proxy_set_header Content-Length "";') &&
      login.includes("proxy_set_header Cookie $daydream_cookie;") === singleOrigin,
    "forge login location",
  );
  if (singleOrigin) {
    check(
      login.includes('if ($daydream_backend = "") { return 404; }') &&
        login.includes('if ($daydream_allowed_target != "git") { return 404; }') &&
        login.includes("proxy_pass $daydream_backend/user/login;") &&
        !login.includes(`127.0.0.1:${gitPort}/user/login`),
      "forge single origin login",
    );
  } else {
    check(
      login.includes(`proxy_pass http://127.0.0.1:${gitPort}/user/login;`),
      "forge gateway login",
    );
  }
}
export function render(env, { testPort } = {}) {
  const internal = secret(env.INTERNAL_PROXY_SECRET);
  check(internal !== secret(env.AUTH_SECRET), "distinct secrets");
  const forgeTokenRaw = env.FORGE_CATALOG_TOKEN;
  const forgeToken =
    forgeTokenRaw === undefined || forgeTokenRaw === "" ? "" : secret(String(forgeTokenRaw));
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
  const sharedPublicPort = optionalPublicPort(env.PUBLIC_PORT, "PUBLIC_PORT");
  const appPublicPort = optionalPublicPort(env.APP_PUBLIC_PORT, "APP_PUBLIC_PORT");
  const authPublicPort = optionalPublicPort(env.AUTH_PUBLIC_PORT, "AUTH_PUBLIC_PORT");
  const gitPublicPort = optionalPublicPort(env.GIT_PUBLIC_PORT, "GIT_PUBLIC_PORT");
  if (mode === "true") {
    const distinctPublicPorts = new Set(
      [sharedPublicPort, appPublicPort, authPublicPort, gitPublicPort].filter(Boolean),
    );
    check(distinctPublicPorts.size <= 1, "INVALID_INSTANCE_TOPOLOGY");
  }
  const singlePublicPort =
    sharedPublicPort || appPublicPort || authPublicPort || gitPublicPort || "$server_port";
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
    PUBLIC_PORT: singlePublicPort,
    APP_PUBLIC_PORT: appPublicPort || sharedPublicPort || "$server_port",
    AUTH_PUBLIC_PORT: authPublicPort || sharedPublicPort || "$server_port",
    GIT_PUBLIC_PORT: gitPublicPort || sharedPublicPort || "$server_port",
  };
  const forge = forgeLocations({
    token: forgeToken,
    apiPort: common.PORT,
    gitPort: common.GIT_PORT,
    singleOrigin: mode === "true",
  });
  const forgeFields = {
    FORGE_HEADER_CLEARS,
    FORGE_HEADER_CLEARS_SERVER,
    FORGE_INTERNAL_LOCATION: forge.internal,
    FORGE_LOGIN_LOCATION: forge.login,
  };
  if (mode === "true") {
    const fields = { ...common, ...forgeFields };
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
    const rendered = template.replace(/@@(\w+)@@/g, (_, k) => {
      check(Object.hasOwn(fields, k), k);
      return fields[k];
    });
    checkForge(rendered, {
      token: forgeToken,
      singleOrigin: true,
      gitPort: common.GIT_PORT,
      apiPort: common.PORT,
    });
    return rendered;
  }
  const web = safePath(env.PLATFORM_ROOT);
  check(lstatSync(resolve(web, "index.html")).isFile(), "platform entry");
  const fields = { ...common, WEB: web, ...forgeFields };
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
  const rendered = template.replace(/@@(\w+)@@/g, (_, k) => {
    check(Object.hasOwn(fields, k), k);
    return fields[k];
  });
  checkForge(rendered, {
    token: forgeToken,
    singleOrigin: false,
    gitPort: common.GIT_PORT,
    apiPort: common.PORT,
  });
  return rendered;
}
// The only accepted site is the generated complete server, including internal redirects and logging.
export function verifySite(actual, env, options) {
  check(actual === render(env, options), "effective site");
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv[2] === "--check") verifySite(readFileSync(process.argv[3], "utf8"), process.env);
  else process.stdout.write(render(process.env));
}
