// Loopback-only HTTPS entry, two independent HTTPS CONNECT proxies and one
// certificate trusted by these test clients. Neither DNS nor OS trust changes.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFileSync, writeFileSync } from "node:fs";
import { request as forward } from "node:http";
import { Agent, createServer, request } from "node:https";
import { connect as dial } from "node:net";
import { join } from "node:path";
import { connect as secure } from "node:tls";

const ip = "127.0.0.1";

export function routeCertificate(dir, domain) {
  const cert = join(dir, "native.crt");
  const pem = join(dir, "native.key");
  const cfg = join(dir, "native.cnf");
  writeFileSync(cfg, "[req]\ndistinguished_name=subject\n[subject]\n");
  execFileSync(
    process.env.OPENSSL || "openssl",
    [
      "req", "-config", cfg, "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
      "-days", "1", "-subj", "/CN=" + domain,
      "-addext", "subjectAltName=DNS:" + domain + ",DNS:proxy.test",
      "-addext", "basicConstraints=critical,CA:FALSE",
      "-keyout", pem, "-out", cert,
    ],
    { stdio: "ignore", windowsHide: true },
  );
  return { cert, pem };
}

export async function nativeRoute(origin, upstream, credential) {
  const site = new URL(origin);
  assert.equal(site.protocol, "https:");
  assert.equal(new URL(upstream).hostname, ip);
  const server = { key: readFileSync(credential.pem), cert: readFileSync(credential.cert) };
  const listeners = [];
  const sockets = new Set();
  const track = (s) => {
    sockets.add(s);
    s.once("close", () => sockets.delete(s));
    s.on("error", () => s.destroy());
  };
  const listen = async (s) => {
    listeners.push(s);
    s.on("connection", track);
    s.listen(0, ip);
    await once(s, "listening");
    return s.address().port;
  };
  const paths = { a: [], b: [] };
  const proxyAuth = {};
  const proxies = {};
  for (const lane of ["a", "b"]) {
    proxyAuth[lane] = "Basic " + Buffer.from(lane + ":" + randomBytes(16).toString("hex")).toString("base64");
    const allowed = (req) => {
      assert(!req.headers["proxy-authorization"], "proxy credentials reached the product origin");
      const route = (req.headers.cookie ?? "").split(/;\s*/).filter((v) => v.startsWith("route="));
      if (req.headers.host !== site.host || req.headers["x-route"] !== lane ||
          route.length !== 1 || route[0] !== "route=" + lane ||
          !req.url.startsWith("/client/")) return false;
      paths[lane].push(req.url.split("?")[0]);
      return true;
    };
    const pass = (req) => {
      const headers = { ...req.headers };
      // Only the ingress consumes the lane. No proxy credentials go upstream.
      delete headers["x-route"];
      delete headers["proxy-authorization"];
      const cookies = headers.cookie.split(/;\s*/).filter((v) => !v.startsWith("route="));
      if (cookies.length) headers.cookie = cookies.join("; ");
      else delete headers.cookie;
      return forward(upstream + req.url, { method: req.method, headers, agent: false });
    };
    const entry = createServer(server, (req, res) => {
      if (!allowed(req)) return res.writeHead(403).end();
      const out = pass(req);
      out.once("error", () => res.destroy());
      out.once("response", (incoming) => {
        res.writeHead(incoming.statusCode, incoming.headers);
        incoming.pipe(res);
      });
      req.pipe(out);
    });
    entry.on("upgrade", (req, socket, head) => {
      if (!allowed(req) || req.headers.upgrade?.toLowerCase() !== "websocket")
        return socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      const out = pass(req);
      out.once("error", () => socket.destroy());
      out.once("response", (r) => {
        r.resume();
        socket.end("HTTP/1.1 " + r.statusCode + " Denied\r\nConnection: close\r\n\r\n");
      });
      out.once("upgrade", (r, raw, first) => {
        track(raw);
        assert.equal(r.headers.upgrade.toLowerCase(), "websocket");
        socket.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
          "Sec-WebSocket-Accept: " + r.headers["sec-websocket-accept"] + "\r\n\r\n");
        if (head.length) raw.write(head);
        if (first.length) socket.write(first);
        raw.pipe(socket).pipe(raw);
      });
      out.end();
    });
    const port = await listen(entry);
    const proxy = createServer(server, (_, res) => res.writeHead(405).end());
    proxy.on("connect", (req, socket, first) => {
      assert(!req.headers.cookie && !req.headers["x-route"] && !req.headers["x-hotel-interaction"]);
      if (req.headers["proxy-authorization"] !== proxyAuth[lane])
        return socket.end("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
      if (req.url !== site.hostname + ":" + (site.port || "443"))
        return socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      const raw = dial(port, ip, () => {
        socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (first.length) raw.write(first);
        raw.pipe(socket).pipe(raw);
      });
      track(raw);
    });
    proxies[lane] = await listen(proxy);
  }

  function agent(lane, { servername = site.hostname, ca = server.cert, auth = proxyAuth[lane] } = {}) {
    const client = new Agent({ keepAlive: false });
    client.createConnection = (_, done) => {
      const connect = request({
        host: ip, port: proxies[lane], method: "CONNECT",
        path: site.hostname + ":" + (site.port || "443"),
        headers: { "proxy-authorization": auth },
        ca: server.cert, servername: "proxy.test", rejectUnauthorized: true, agent: false,
      });
      connect.once("error", done);
      connect.once("connect", (r, socket, head) => {
        if (r.statusCode !== 200) {
          socket.destroy();
          return done(Error("CONNECT failed: " + r.statusCode));
        }
        assert.equal(head.length, 0);
        assert(socket.authorized);
        const entry = secure({ socket, servername, ca, rejectUnauthorized: true });
        entry.once("error", done);
        entry.once("secureConnect", () => {
          assert(entry.authorized);
          entry.removeListener("error", done);
          done(null, entry);
        });
      });
      connect.end();
    };
    return client;
  }

  function send(path, { method = "GET", headers = {}, body } = {}, lane = "a", via = lane, options) {
    assert(path.startsWith("/client/") && new URL(path, origin).origin === origin);
    return new Promise((resolve, reject) => {
      const h = {
        "x-route": lane,
        ...headers,
        cookie: ["route=" + lane, headers.cookie].filter(Boolean).join("; "),
      };
      const req = request(origin + path, { method, headers: h, agent: agent(via, options) });
      req.once("error", reject);
      req.once("response", async (r) => {
        try {
          const parts = [];
          for await (const chunk of r) parts.push(chunk);
          const headers = new Headers();
          for (let i = 0; i < r.rawHeaders.length; i += 2)
            headers.append(r.rawHeaders[i], r.rawHeaders[i + 1]);
          resolve(new Response(parts.length ? Buffer.concat(parts) : null, {
            status: r.statusCode, headers,
          }));
        } catch (e) {
          reject(e);
        }
      });
      req.once("upgrade", (r, socket, head) => {
        assert.equal(path, "/client/forge-socket");
        assert.equal(r.headers.upgrade.toLowerCase(), "websocket");
        const accept = createHash("sha1")
          .update(h["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
        assert(r.headers["sec-websocket-accept"] === accept);
        if (head.length) socket.unshift(head);
        resolve(socket);
      });
      req.end(body);
    });
  }
  return {
    send,
    paths,
    async rejectInvalidRoutes() {
      const path = "/client/info";
      const before = paths.a.length;
      await assert.rejects(send(path, {}, "a", "a", { ca: [] }), { code: "DEPTH_ZERO_SELF_SIGNED_CERT" });
      await assert.rejects(send(path, {}, "a", "a", { servername: "wrong.test" }),
        { code: "ERR_TLS_CERT_ALTNAME_INVALID" });
      await assert.rejects(send(path, {}, "a", "a", { auth: proxyAuth.b }), /CONNECT failed: 407/);
      for (const headers of [{ "x-route": "b" }, { cookie: "route=b" }, { cookie: "route=a" }])
        assert.equal((await send(path, { headers })).status, 403);
      assert.equal(paths.a.length, before);
    },
    close() {
      for (const listener of listeners) listener.close();
      for (const socket of sockets) socket.destroy();
    },
  };
}
