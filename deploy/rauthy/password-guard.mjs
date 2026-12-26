// Rauthy-only ingress. This process has no platform, database or API credentials.
import { readFileSync } from "node:fs";
import { Agent, createServer, request } from "node:http";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const dependencies = createRequire(
  new URL("../../packages/contracts/package.json", import.meta.url),
);
const { dictionary } = dependencies("@zxcvbn-ts/language-common");
const weak = new Set(dictionary.passwords.map((s) => s.toLowerCase()));
const MAX_HTML_BYTES = 2 * 1024 * 1024;
const UPSTREAM_TIMEOUT_MS = 15_000;
const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "upgrade",
]);

export function accepted(value) {
  if (typeof value !== "string" || !value.isWellFormed()) return false;
  const length = Array.from(value).length;
  if (length < 15 || length > 128) return false;
  const key = value.normalize("NFKC").toLowerCase();
  return (
    !weak.has(key) &&
    !/^(.{1,12})\1+$/su.test(key) &&
    !/^(?:password|qwerty|letmein|daydreamhotel|1234567890)[\d!@#$%._-]*$/u.test(key)
  );
}
const upstream = process.env.RAUTHY_HTTP_ADDRESS ?? "http://rauthy:8080";
const writes = new Set(["POST", "PUT", "PATCH"]);
const themePath = "/auth/v1/assets/miantsuki/";
const files = new Map(
  [
    "entry.css",
    "hotel.svg",
    "sky.svg",
    "icon.svg",
    "gate/layout.css",
    "gate/scene.mjs",
    "gate/identity.mjs",
  ].map((name) => [
    themePath + name,
    {
      type: name.endsWith(".mjs")
        ? "text/javascript"
        : name.endsWith("css")
          ? "text/css"
          : "image/svg+xml",
      data: readFileSync(new URL(name, import.meta.url)),
    },
  ]),
);

function sanitizeUpstreamHeaders(rawHeaders) {
  const headers = { ...rawHeaders };
  const connectionValue = headers.connection;
  if (typeof connectionValue === "string") {
    for (const token of connectionValue.split(",")) {
      const key = token.trim().toLowerCase();
      if (key) Reflect.deleteProperty(headers, key);
    }
  }
  for (const key of HOP_BY_HOP) Reflect.deleteProperty(headers, key);
  return headers;
}

export function guard(
  targetUpstream = process.env.RAUTHY_HTTP_ADDRESS ?? upstream,
  { timeoutMs = UPSTREAM_TIMEOUT_MS } = {},
) {
  const agent = new Agent({
    keepAlive: true,
    keepAliveMsecs: 30_000,
    maxSockets: 32,
    maxFreeSockets: 16,
  });
  const server = createServer(async (req, res) => {
    const reject = (status) => {
      if (res.headersSent || res.writableEnded || res.destroyed) return;
      res.writeHead(status, { "cache-control": "no-store", "content-type": "application/json" });
      res.end(JSON.stringify({ error: "invalid_request" }));
    };
    let body;
    try {
      const path = req.url.split("?", 1)[0];
      if (
        !path.startsWith("/") ||
        path.includes("\\") ||
        path.includes("//") ||
        path.split("/").some((part) => part === "." || part === "..") ||
        (writes.has(req.method) && path.includes("%"))
      )
        return reject(400);
      const asset = files.get(path);
      if (asset && (req.method === "GET" || req.method === "HEAD")) {
        res.writeHead(200, {
          "content-type": asset.type,
          "content-length": String(asset.data.length),
          "x-content-type-options": "nosniff",
          "cache-control": "no-cache",
        });
        return req.method === "HEAD" ? res.end() : res.end(asset.data);
      }
      if (writes.has(req.method) && path === "/auth/v1/password_policy") return reject(403);
      if (
        writes.has(req.method) &&
        /^\/auth\/v1\/users\/[^/]+(?:\/(?:self|reset))?\/?$/.test(path)
      ) {
        if (
          req.headers["content-encoding"] ||
          !/^application\/json(?:;|$)/i.test(req.headers["content-type"] ?? "")
        )
          return reject(415);
        const chunks = [];
        let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > 1024 * 1024) return reject(413);
          chunks.push(chunk);
        }
        body = Buffer.concat(chunks);
        const v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
        if (!v || typeof v !== "object" || Array.isArray(v)) return reject(400);
        for (const key of ["password", "password_new"])
          if (v[key] != null && !accepted(v[key])) return reject(400);
      }
      const headers = sanitizeUpstreamHeaders(req.headers);
      const page =
        req.method === "GET" &&
        path.startsWith("/auth/v1/") &&
        req.headers.accept?.includes("text/html");
      if (page) {
        headers["accept-encoding"] = "identity";
        Reflect.deleteProperty(headers, "if-none-match");
        Reflect.deleteProperty(headers, "if-modified-since");
      }
      if (body) {
        Reflect.deleteProperty(headers, "transfer-encoding");
        headers["content-length"] = String(body.length);
      }
      const dest = new URL(targetUpstream);
      let timedOut = false;
      const remote = request(
        {
          agent,
          hostname: dest.hostname,
          port: dest.port || 80,
          method: req.method,
          path: req.url,
          headers,
          timeout: timeoutMs,
        },
        (reply) => {
          // Theme only the public identity page. Preserve the original form,
          // scripts, CSP, cookies, validation, MFA and passkey challenge.
          if (
            page &&
            reply.headers["content-type"]?.includes("text/html") &&
            (!reply.headers["content-encoding"] ||
              ["none", "identity"].includes(reply.headers["content-encoding"]))
          ) {
            const parts = [];
            let size = 0;
            let aborted = false;
            reply.on("error", () => {
              if (aborted || res.writableEnded || res.destroyed) return;
              aborted = true;
              if (!res.headersSent) reject(502);
              else res.destroy();
            });
            reply.on("data", (chunk) => {
              if (aborted) return;
              size += chunk.length;
              if (size > MAX_HTML_BYTES) {
                aborted = true;
                reply.destroy();
                remote.destroy();
                if (!res.headersSent) reject(502);
                else res.destroy();
                return;
              }
              parts.push(chunk);
            });
            reply.on("end", () => {
              if (aborted || res.headersSent || res.destroyed) return;
              const login = path === "/auth/v1/oidc/authorize";
              const platform = process.env.PLATFORM_ORIGIN || process.env.APP_ORIGIN;
              const origin = platform ? new URL(platform).origin : "";
              const entry = login
                ? `<meta name="hotel-platform" content="${origin}"><link rel="modulepreload" href="${themePath}gate/scene.mjs"><script type="module" src="${themePath}gate/identity.mjs"></script>`
                : "";
              const html = Buffer.concat(parts)
                .toString("utf8")
                .replace(
                  "</head>",
                  `<link rel="stylesheet" href="${themePath}entry.css">${entry}</head>`,
                );
              const out = {
                ...reply.headers,
                "cache-control": "no-store",
                "content-length": Buffer.byteLength(html),
              };
              for (const key of [
                "connection",
                "keep-alive",
                "etag",
                "content-encoding",
                "transfer-encoding",
                "last-modified",
                "content-md5",
              ])
                Reflect.deleteProperty(out, key);
              res.writeHead(reply.statusCode, out);
              res.end(html);
            });
            return;
          }
          if (res.headersSent || res.destroyed) {
            reply.resume();
            return;
          }
          const out = { ...reply.headers };
          Reflect.deleteProperty(out, "connection");
          Reflect.deleteProperty(out, "keep-alive");
          res.writeHead(reply.statusCode, out);
          reply.on("error", () => {
            if (!res.writableEnded && !res.destroyed) res.destroy();
          });
          reply.pipe(res);
        },
      );
      remote.on("timeout", () => {
        timedOut = true;
        remote.destroy(new Error("upstream_timeout"));
      });
      remote.on("error", () => {
        if (res.writableEnded || res.destroyed) return;
        if (res.headersSent) res.destroy();
        else reject(timedOut ? 504 : 502);
      });
      req.on("error", () => remote.destroy());
      res.once("close", () => {
        if (!res.writableFinished) remote.destroy();
      });
      if (body) remote.end(body);
      else req.pipe(remote);
    } catch {
      if (!res.headersSent) reject(400);
      else res.destroy();
    }
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 65_000;
  server.on("close", () => agent.destroy());
  return server;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv[2] === "--install-policy") {
    // Rauthy 0.38.3 compares UTF-8 byte lengths. The ingress enforces Unicode scalar limits.
    const key = process.env.RAUTHY_POLICY_KEY;
    if (!key) throw Error("Missing identity policy credential");
    const r = await fetch(`${upstream}/auth/v1/password_policy`, {
      method: "PUT",
      redirect: "error",
      signal: AbortSignal.timeout(5000),
      headers: { authorization: `API-Key ${key}`, "content-type": "application/json" },
      body: JSON.stringify({ length_min: 15, length_max: 512 }),
    });
    if (r.status !== 200) throw Error("Identity policy update failed");
    const v = await r.json();
    if (v.length_min !== 15 || v.length_max !== 512) throw Error("Identity policy mismatch");
  } else guard().listen(Number(process.env.IDENTITY_PORT ?? 8080), "0.0.0.0");
}
