import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { request as httpsRequest } from "node:https";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { parseEnv } from "node:util";
import { Client } from "../apps/api/node_modules/pg/esm/index.mjs";
import { publicSettings } from "../deploy/rauthy/public-url.mjs";
import { render } from "./render-nginx-conf.mjs";

const local = "127.0.0.1";
const secret = () => randomBytes(32).toString("hex");
const node = process.execPath;
const exec = (bin, args, options = {}) =>
  execFileSync(bin, args, { encoding: "utf8", stdio: "pipe", ...options });

// The executable is the linux/amd64 /app/rauthy from the pinned OCI image.
// Offline runners extract it from the verified release inputs.
function executable(dir) {
  const pin = JSON.parse(readFileSync("deploy/images.lock.json")).rauthy;
  const bin = join(dir, "rauthy");
  if (process.env.RELEASE_IMAGE_DIR) {
    const folder = join(process.env.RELEASE_IMAGE_DIR, "rauthy-dir");
    const manifest = readFileSync(join(folder, "manifest.json"));
    const sha = (b) => `sha256:${createHash("sha256").update(b).digest("hex")}`;
    assert.equal(sha(manifest), pin.manifestDigest);
    const layer = JSON.parse(manifest).layers.at(-4);
    const blob = readFileSync(join(folder, layer.digest.slice(7)));
    assert.equal(sha(blob), layer.digest);
    const bytes = execFileSync("tar", ["-xzOf", "-", "app/rauthy"], {
      input: blob,
      maxBuffer: 160 * 1024 * 1024,
    });
    writeFileSync(bin, bytes, { flag: "wx", mode: 0o700 });
  } else {
    const id = exec("docker", [
      "create",
      "--platform",
      "linux/amd64",
      `ghcr.io/sebadob/rauthy@${pin.manifestDigest}`,
    ]).trim();
    try {
      exec("docker", ["cp", `${id}:/app/rauthy`, bin]);
    } finally {
      exec("docker", ["rm", "-v", id]);
    }
  }
  assert.equal(
    createHash("sha256").update(readFileSync(bin)).digest("hex"),
    "d8c2bbae17c77c19bbd2ffaffb2fecef3456595645d74e55023ac5c9cb098c4c",
  );
  assert.equal(exec(bin, ["--version"], { cwd: dir }).trim(), "rauthy 0.38.3");
  return bin;
}

async function waitFor(child, endpoint, status = 200) {
  for (let i = 0; i < 450; i++) {
    if (child.failed || child.exitCode !== null || child.signalCode) break;
    if (
      await fetch(endpoint, { signal: AbortSignal.timeout(500) })
        .then(async (r) => {
          await r.body?.cancel();
          return r.status === status;
        })
        .catch(() => false)
    )
      return;
    await sleep(100);
  }
  throw Error(`Service did not become ready: ${endpoint}`);
}

async function waitForTls(child, { host, port, path, ca, status = 200 }) {
  for (let i = 0; i < 450; i++) {
    if (child.failed || child.exitCode !== null || child.signalCode) break;
    const ready = await new Promise((resolveReady) => {
      const req = httpsRequest(
        {
          host: local,
          port,
          path,
          method: "GET",
          ca,
          servername: host,
          headers: { host: `${host}:${port}` },
          timeout: 1000,
        },
        (res) => {
          res.resume();
          resolveReady(res.statusCode === status);
        },
      );
      req.on("timeout", () => {
        req.destroy();
        resolveReady(false);
      });
      req.on("error", () => resolveReady(false));
      req.end();
    });
    if (ready) return;
    await sleep(100);
  }
  throw Error(`TLS service did not become ready: https://${host}:${port}${path}`);
}

export async function withIdentity(dir, web, probe) {
  if (process.env.TLS_CERT && process.env.OIDC_ISSUER_URL)
    return probe({ ...process.env, TEST_LOCAL_IDENTITY: "false" });
  const db = new URL(process.env.STARTUP_TEST_URL);
  assert(
    db.protocol === "postgresql:" &&
      db.hostname === local &&
      db.port &&
      db.pathname === "/startup" &&
      !db.search &&
      !db.hash,
  );
  const base = Number(process.env.DAYDREAM_TEST_PORT_BASE ?? 42000);
  const port = Number(process.env.TEST_HTTPS_PORT ?? base + 10);
  const origin = (name) => new URL(`https://${name}.example.test:${port}`).origin;
  const auth = origin("auth");
  const app = origin("app");
  const clientSecret = secret();
  const binary = executable(dir);
  const cert = join(dir, "cert.pem");
  const key = join(dir, "key.pem");
  exec("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-days",
    "1",
    "-nodes",
    "-keyout",
    key,
    "-out",
    cert,
    "-subj",
    "/CN=app.example.test",
    "-addext",
    "subjectAltName=DNS:app.example.test,DNS:auth.example.test,DNS:git.example.test",
  ]);
  const env = {
    APP_ORIGIN: app,
    GIT_ORIGIN: origin("git"),
    AUTH_ORIGIN: auth,
    AUTH_HOST: "auth.example.test",
    OIDC_ISSUER_URL: `${auth}/auth/v1/`,
    INSTANCE_ID: randomUUID(),
    API_LISTEN_PORT: String(base + 11),
    AUTH_LISTEN_PORT: String(base + 12),
    GIT_LISTEN_PORT: String(base + 13),
    AUTH_SECRET: secret(),
    INTERNAL_PROXY_SECRET: secret(),
    OIDC_WEB_CLIENT_SECRET: clientSecret,
    OIDC_INTROSPECTION_SECRET: clientSecret,
    REGISTRATION_POLICY: "invite_only",
    RAUTHY_INVITE_SIGNUP_KEY: `signup$${secret()}`,
    RAUTHY_ADMIN_KEY: `sessionadmin$${secret()}`,
    RAUTHY_REVOCATION_VERIFIER_TOKEN: secret(),
    TLS_CERT: cert,
    TLS_KEY: key,
    PLATFORM_ROOT: web,
    TEST_LOGIN: secret(),
    TEST_LOGIN_EMAIL: "operator@example.test",
    NODE_EXTRA_CA_CERTS: cert,
    NODE_OPTIONS: `--import=${new URL("./test-hosts.mjs", import.meta.url)}`,
  };
  const policy = `policy$${secret()}`;
  const pg = {
    PGHOST: local,
    PGPORT: db.port,
    PGUSER: decodeURIComponent(db.username),
    PGPASSWORD: decodeURIComponent(db.password),
    PGDATABASE: "rauthy",
  };
  const password = secret();
  const reader = secret();
  const control = new Client({ connectionString: db.href });
  const apiDb = `sessions_${randomBytes(10).toString("hex")}`;
  const platform = new URL(db);
  platform.pathname = `/${apiDb}`;
  const identity = new URL(db);
  identity.pathname = "/rauthy";
  const children = [];
  const common = { PATH: process.env.PATH, HOME: dir, TMPDIR: dir, LANG: "C.UTF-8" };
  function start(bin, args, extra = {}, cwd = dir) {
    const child = spawn(bin, args, { env: { ...common, ...extra }, cwd, stdio: "ignore" });
    child.on("error", () => {
      child.failed = true;
    });
    children.push(child);
    return child;
  }
  const cleanup = [];
  await control.connect();
  try {
    const pgVersionNum = (await control.query("SHOW server_version_num")).rows[0]
      .server_version_num;
    assert.match(pgVersionNum, /^17\d{4}$/);
    assert.equal(
      (
        await control.query(
          "SELECT FROM pg_roles WHERE rolname IN ('rauthy','rauthy_revocation_ro')",
        )
      ).rowCount,
      0,
      "Fresh test cluster required",
    );
    for (const name of ["rauthy", apiDb]) {
      await control.query(`CREATE DATABASE ${name}`);
      cleanup.unshift(`DROP DATABASE ${name} WITH (FORCE)`);
    }
    cleanup.push("DROP ROLE IF EXISTS rauthy_revocation_ro,rauthy");
    exec("sh", ["deploy/rauthy/init.sh"], {
      env: {
        ...common,
        ...pg,
        POSTGRES_USER: pg.PGUSER,
        POSTGRES_DB: "rauthy",
        RAUTHY_DB_PASSWORD: password,
        RAUTHY_RO_PASSWORD: reader,
      },
    });
    exec(node, ["deploy/rauthy/bootstrap.mjs"], {
      env: { ...common, ...env, BOOTSTRAP_DIR: join(dir, "bootstrap"), RAUTHY_POLICY_KEY: policy },
    });
    const settings = parseEnv(readFileSync(join(dir, "rauthy-public.env"), "utf8"));
    assert.deepEqual(settings, publicSettings(env));
    assert.equal(settings.PUB_URL, new URL(auth).host);
    assert.equal(settings.RP_ORIGIN, `https://auth.example.test:${port}`);
    const upstream = `http://127.0.0.1:${base + 14}`;
    for (const sub of ["logs", "temp", "data", "uploads"]) mkdirSync(join(dir, sub));
    copyFileSync("deploy/rauthy/config.toml", join(dir, "config.toml"));
    const idp = start(binary, ["serve"], {
      ...settings,
      PG_HOST: local,
      PG_PORT: db.port,
      PG_PASSWORD: password,
      PG_TLS: "disable",
      LISTEN_ADDRESS: local,
      LISTEN_PORT_HTTP: String(base + 14),
      BOOTSTRAP_ADMIN_EMAIL: env.TEST_LOGIN_EMAIL,
      BOOTSTRAP_ADMIN_PASSWORD_PLAIN: env.TEST_LOGIN,
      ENC_KEYS: `test1/${randomBytes(32).toString("base64")}`,
      ENC_KEY_ACTIVE: "test1",
      HQL_SECRET_RAFT: secret(),
      HQL_SECRET_API: secret(),
      SSP_THRESHOLD: "1",
    });
    await waitFor(idp, `${upstream}/auth/v1/.well-known/openid-configuration`);
    console.log("Rauthy 0.38.3", settings, `PostgreSQL 17.${Number(pgVersionNum) % 100}`);
    exec(node, ["deploy/rauthy/password-guard.mjs", "--install-policy"], {
      env: { ...common, RAUTHY_HTTP_ADDRESS: upstream, RAUTHY_POLICY_KEY: policy },
    });
    const passwordGuard = start(node, [resolve("deploy/rauthy/password-guard.mjs")], {
      RAUTHY_HTTP_ADDRESS: upstream,
      IDENTITY_PORT: env.AUTH_LISTEN_PORT,
    });
    await waitFor(
      passwordGuard,
      `http://127.0.0.1:${env.AUTH_LISTEN_PORT}/auth/v1/.well-known/openid-configuration`,
    );
    const grants = () =>
      exec("psql", ["-X", "-v", "ON_ERROR_STOP=1", "-f", "deploy/rauthy/init-verifier.sql"], {
        env: { ...common, ...pg, PGUSER: "rauthy", PGPASSWORD: password },
      });
    grants();
    grants(); // Existing installations must be able to rerun the owner migration.
    const sub = exec(
      "psql",
      ["-XAtc", "SELECT id FROM users WHERE email='operator@example.test'"],
      { env: { ...common, ...pg } },
    ).trim();
    assert(/^[a-z0-9_-]+$/i.test(sub));
    const verifierPort = 9091;
    copyFileSync("deploy/rauthy/verifier.mjs", join(dir, "verifier.mjs"));
    const verifier = start(node, ["verifier.mjs"], {
      NODE_PATH: resolve("apps/api/node_modules"),
      PGHOST: local,
      PGPORT: db.port,
      PGPASSWORD: reader,
      VERIFIER_PORT: String(verifierPort),
      RAUTHY_REVOCATION_VERIFIER_TOKEN: env.RAUTHY_REVOCATION_VERIFIER_TOKEN,
    });
    const verifierAddress = `http://127.0.0.1:${verifierPort}`;
    await waitFor(verifier, verifierAddress, 401);
    const api = start(
      node,
      ["apps/api/dist/index.js"],
      {
        ...env,
        ALLOW_TEST_HOSTS: "true",
        NODE_ENV: "production",
        DATABASE_URL: platform.href,
        BOOTSTRAP_ADMIN_OIDC_SUBJECT: sub,
        API_PORT: env.API_LISTEN_PORT,
        UPLOAD_DIR: join(dir, "uploads"),
        BUILTIN_PLUGIN_DIR: resolve("dist-plugins"),
        PLUGIN_DIR: join(dir, "plugins"),
      },
      process.cwd(),
    );
    await waitFor(api, `http://127.0.0.1:${env.API_LISTEN_PORT}/api/v1/health`);
    const git = start(
      node,
      [
        "--input-type=module",
        "-e",
        'import {createServer} from "node:http"; createServer((req,res)=>res.writeHead(req.url==="/health"?200:404).end()).listen(Number(process.env.PORT),"127.0.0.1");',
      ],
      { PORT: env.GIT_LISTEN_PORT },
    );
    await waitFor(git, `http://127.0.0.1:${env.GIT_LISTEN_PORT}/health`);
    const site = render(env).replaceAll("listen ", "listen 127.0.0.1:");
    writeFileSync(
      join(dir, "nginx.conf"),
      `pid logs/nginx.pid;
error_log logs/error.log;
events {worker_connections 256;}
http {
include /etc/nginx/mime.types;
access_log off;
client_body_temp_path temp/body;
proxy_temp_path temp/proxy;
fastcgi_temp_path temp/fastcgi;
uwsgi_temp_path temp/uwsgi;
scgi_temp_path temp/scgi;
${site}
}`,
    );
    exec("nginx", ["-t", "-p", `${dir}/`, "-c", "nginx.conf"]);
    const gateway = start("nginx", ["-p", `${dir}/`, "-c", "nginx.conf", "-g", "daemon off;"]);
    const ca = readFileSync(cert);
    await waitForTls(gateway, { host: "app.example.test", port, path: "/api/v1/health", ca });
    await waitForTls(gateway, {
      host: "auth.example.test",
      port,
      path: "/auth/v1/.well-known/openid-configuration",
      ca,
    });
    await waitForTls(gateway, { host: "git.example.test", port, path: "/health", ca });
    await probe({
      ...process.env,
      TEST_LOCAL_IDENTITY: "true",
      ...env,
      TEST_PLATFORM_URL: platform.href,
      TEST_IDENTITY_URL: identity.href,
      TEST_IDENTITY_SUB: sub,
      TEST_VERIFIER_PORT: String(verifierPort),
    });
  } finally {
    for (const child of children.reverse()) {
      if (child.failed || child.exitCode !== null || child.signalCode) continue;
      const closed = once(child, "exit");
      child.kill();
      const timer = setTimeout(() => child.kill("SIGKILL"), 5000);
      await closed;
      clearTimeout(timer);
    }
    try {
      for (const statement of cleanup) await control.query(statement);
    } finally {
      await control.end();
    }
  }
}
