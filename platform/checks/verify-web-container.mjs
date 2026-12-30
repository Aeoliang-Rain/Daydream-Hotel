// Exercise an unpacked, single-host extension in a dedicated temporary
// Firefox profile. The only hotel is the HTTPS fixture on loopback. The
// fixture observes cookie boundaries without ever printing their values.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync } from "node:fs";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { withContainer } from "./firefox-container.mjs";

const firefox = resolve(process.argv[2] ?? "");
assert.match(
  basename(firefox),
  /^firefox(?:-bin)?(?:\.exe)?$/i,
  "Usage: node platform/checks/verify-web-container.mjs /path/to/firefox",
);
const root = mkdtempSync(join(tmpdir(), "ddh-container-"));
execFileSync(
  process.env.OPENSSL || "openssl",
  [
    "req",
    "-newkey",
    "rsa:2048",
    "-x509",
    "-nodes",
    "-days",
    "1",
    "-batch",
    "-subj",
    "/CN=127.0.0.1",
    "-addext",
    "subjectAltName=IP:127.0.0.1",
    "-keyout",
    "key.pem",
    "-out",
    "cert.pem",
  ],
  { cwd: root, stdio: "ignore", windowsHide: true },
);

const requests = [];
let product;
const site = createServer(
  {
    key: readFileSync(join(root, "key.pem")),
    cert: readFileSync(join(root, "cert.pem")),
  },
  (req, res) => {
    const p = "__Host-ddh-" + product + "-";
    const ck = (name, val, same = "Strict") =>
      p + name + "=" + val.repeat(43) + "; Path=/; Secure; HttpOnly; SameSite=" + same;
    const path = req.url.replace("/" + product + "/", "/product/");
    const origin = "https://127.0.0.1:" + site.address().port;
    const h = req.headers,
      proof = h["sec-daydream-isolated"] === "K".repeat(43);
    const cs = (h.cookie || "").replace(/=[a-zA-Z]{43}/g, "=set");
    requests.push([path, req.method, proof, h["sec-fetch-dest"], cs]);
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("referrer-policy", "no-referrer");
    res.setHeader("cross-origin-opener-policy", "same-origin");
    res.setHeader("cross-origin-resource-policy", "same-origin");
    if (path == "/product/") {
      if ((h.cookie || "").includes(p + "session=")) {
        const body =
          '<!doctype html><p>done</p><a href="/_ddh/manage/12345678-1111-2222-3333-444444444444">Manage</a><a href="/' +
          product +
          '/client/permissions">Local</a>';
        return res.end(body);
      }
      res.setHeader("set-cookie", [ck("pending", "P", "Lax"), ck("isolation", "K")]);
      return res.end(
        '<!doctype html><button id="ask">Ask</button><p id="reply"></p><script>window.onmessage=({data:d})=>{if(d.type==="ddh-container-result")reply.textContent=JSON.stringify(d)};ask.addEventListener("click",()=>window.postMessage({type:"ddh-container-login",id:crypto.randomUUID(),url:location.origin+"/_ddh/start/"+"t".repeat(43)},location.origin))</script>',
      );
    }
    if (path.startsWith("/_ddh/start/") && proof) {
      res.setHeader(
        "set-cookie",
        "__Host-ddh-identity=" + "I".repeat(43) + "; Path=/; Secure; HttpOnly; SameSite=Lax",
      );
      res.writeHead(303, { location: "/auth/v1/oidc/authorize" });
      return res.end();
    }
    if (path == "/auth/v1/oidc/authorize" && proof) {
      res.setHeader(
        "set-cookie",
        "__Host-ddh-privacy-000000000000000000000000=" +
          "Z".repeat(43) +
          "; Path=/; Secure; HttpOnly; SameSite=Lax",
      );
      return res.end('<!doctype html><a href="/' + product + '/client/callback">Login</a>');
    }
    if (path == "/product/client/callback" && proof && (h.cookie || "").includes(p + "pending=")) {
      res.setHeader("set-cookie", ck("confirmation", "C", "None"));
      res.writeHead(303, { location: "/" + product + "/client/confirmation" });
      return res.end();
    }
    if (path == "/product/client/confirmation" && proof) {
      res.setHeader(
        "content-security-policy",
        "sandbox allow-forms; default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; form-action " +
          origin +
          "; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
      );
      return res.end(
        '<!doctype html><form action="confirm" method="post" autocomplete="off"><input type="hidden" name="csrf" value="demo"><button type="submit" name="decision" value="allow">OK</button></form>',
      );
    }
    if (
      path == "/product/client/confirm" &&
      proof &&
      h.origin === "null" &&
      h["sec-fetch-user"] === "?1" &&
      h["sec-fetch-mode"] === "navigate" &&
      (h.cookie || "").includes(p + "confirmation=")
    ) {
      res.setHeader("set-cookie", [
        ck("session", "S"),
        ck("visit", "V"),
        ck("confirmation", "", "None") + "; Max-Age=0",
      ]);
      res.writeHead(303, { location: "/" + product + "/" });
      return res.end();
    }
    if (
      path.startsWith("/_ddh/manage/") &&
      proof &&
      (h.cookie || "").includes("__Host-ddh-privacy")
    )
      return res.end("<!doctype html><p>approval</p>");
    if (path == "/product/client/permissions" && proof && (h.cookie || "").includes(p + "visit="))
      return res.end("<!doctype html><p>permissions</p>");
    res.statusCode = 404;
    res.end("not allowed");
  },
);
site.listen(0, "127.0.0.1");
await once(site, "listening");
try {
  const origin = "https://127.0.0.1:" + site.address().port;
  await withContainer({ root, origin, firefox }, async ({ api, main, click, pause, switchTo }) => {
    for (product of ["traveler", "studio", "admin"]) {
      requests.length = 0;
      await api("Navigate", { url: origin + "/" + product + "/" });
      await click("button");
      await switchTo("/auth/v1/");
      await click("a");
      await switchTo("/client/confirmation");
      // A successful submit closes the tab while WebDriver is awaiting navigation.
      await click("button").catch(() => {});
      await pause(800);
      await api("SwitchToWindow", { handle: main });
      assert((await api("GetPageSource")).includes("done"));
      await click("a:first-of-type");
      await switchTo("/_ddh/manage/");
      assert((await api("GetPageSource")).includes("approval"));
      await api("CloseWindow");
      await api("SwitchToWindow", { handle: main });
      await click("a:last-of-type");
      await switchTo("/client/permissions");
      assert((await api("GetPageSource")).includes("permissions"));
      await api("CloseWindow");
      await api("SwitchToWindow", { handle: main });
      const p = "__Host-ddh-" + product + "-";
      const last = requests.filter((r) => r[0] === "/product/").at(-1);
      assert(last[4].includes(p + "session=set") && last[4].includes(p + "visit=set"));
      for (const [url, , proved, , jar] of requests) {
        if (url === "/product/" || url === "/favicon.ico") {
          assert(!proved && !jar.includes("ddh-identity") && !jar.includes("ddh-privacy"));
        } else {
          assert(proved);
          if (url.includes("/callback")) assert.equal(jar, p + "pending=set");
          if (url.includes("/manage/") || url.startsWith("/auth")) {
            assert(!jar.includes("-session=") && !jar.includes("-pending="));
          }
        }
      }
      console.log(product, "Firefox isolated login, local activation and approval windows OK");
    }
  });
} finally {
  site.closeAllConnections();
  site.close();
}
