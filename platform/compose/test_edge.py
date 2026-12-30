"""Local TLS and upgrade integration tests. Requires nginx, OpenSSL and Python 3.11+.

The edge and both TLS handshakes are real. The application and identity
listeners use in-memory fixtures. No credentials or running hotel are needed.
"""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import runpy
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest


HERE = Path(__file__).resolve().parent.parent / "transfer/deploy"
ENTRY = runpy.run_path(str(HERE / "entry.py"))
ROUTES = ENTRY["ROUTES"]
TOKEN = "a" * 43
METHODS = ["external", "internal"]


class Product(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def respond(self, status=200, body=None, **headers):
        data = json.dumps(body).encode("utf8") if isinstance(body, dict) else body or b""
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(data)

    def echo(self):
        self.respond(body=dict(path=self.path, headers=dict(self.headers.items())))

    def do_GET(self):
        if self.path == "/ready":
            return self.respond(body=self.server.policy)
        if self.path == "/client/versions":
            # The Rust listener first reserves a handshake slot for the
            # signed-in traveler, before consuming a ticket on frame one.
            expected = "__Host-ddh-traveler-session=" + TOKEN
            if self.headers.get("Cookie", "").strip("; ") != expected:
                return self.respond(401)
            if (self.server.site["product"] != "traveler"
                    or self.headers.get("Origin") != self.server.site["origin"]
                    or self.headers.get("Connection", "").lower() != "upgrade"
                    or self.headers.get("Upgrade") != "websocket"
                    or self.headers.get("Sec-WebSocket-Version") != "13"
                    or self.headers.get("Sec-WebSocket-Key") != "dGhlIHNhbXBsZSBub25jZQ=="
                    or any(name in self.headers for name in (
                        "Authorization", "X-Hotel-Visit", "X-Daydream-Context", "X-Hotel-Product"))):
                return self.respond(403)
            self.close_connection = True
            return self.respond(101, Connection="Upgrade", Upgrade="websocket",
                                Sec_WebSocket_Accept="s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        if self.path == "/device/device.js":
            return self.respond(body=b'import "./snippets/test/import.js";', Content_Type="text/javascript")
        if self.path == "/device/device_bg.wasm":
            return self.respond(body=b"\0asm", Content_Type="application/wasm")
        if self.path.endswith(".js") and self.path != "/index.html-runtime/browser-worker.js":
            return self.respond(body=b"export {};", Content_Type="text/javascript")
        if self.path == "/client/info":
            site = self.server.site
            modes = [m for m in site["methods"] if m in self.server.policy["modes"]]
            return self.respond(body=dict(
                instance=site["hotel"], product=site["product"], publicOrigin=site["origin"],
                approvalOrigin=site["approval"], publicPath=site["path"], native=True,
                connection=dict(entry=site["origin"], cookies=["ddh_route"]),
                nativeIdentityTransport="tunnel", modes=modes, nativeModes=modes,
                loginRevision=self.server.policy["loginRevision"], communityOrigin=site.get("community"),
                legal=dict(digest="a", agreementDigest="b", privacyDigest="c", terms="t"*65536),
                authenticated=False, hasAccounts=False, site=site["site"], architecture=site["runtime"],
            ))
        if self.path == "/client/identity-tunnel":
            expected = "__Host-ddh-" + self.server.site["product"] + "-pending=" + TOKEN
            if (self.headers.get("Upgrade") != ENTRY["UPGRADE"]
                    or self.headers.get("Cookie", "").strip("; ") != expected):
                return self.respond(401)
            self.send_response_only(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", ENTRY["UPGRADE"])
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True
            try:
                with self.server.tls.wrap_socket(self.connection, server_side=True) as conn:
                    data = b""
                    while b"\r\n\r\n" not in data and len(data) < 8192:
                        chunk = conn.recv(4096)
                        if not chunk:
                            return
                        data += chunk
                    if data.startswith(f"GET /_ddh/start/{TOKEN} HTTP/1.1\r\n".encode()):
                        conn.sendall((
                            "HTTP/1.1 303 See Other\r\nConnection: close\r\nContent-Length: 0\r\n"
                            f"Location: {self.server.redirect}\r\n"
                            f"Set-Cookie: __Host-ddh-identity={TOKEN}; Secure; HttpOnly; Path=/\r\n\r\n"
                        ).encode())
            except (ssl.SSLError, ConnectionError):
                # A client which rejects the second certificate closes here.
                pass
            return
        if self.path.startswith("/_ddh/start/"):
            return self.respond(303, Location=self.server.redirect,
                                Set_Cookie=f"__Host-ddh-identity={TOKEN}; Secure; HttpOnly; Path=/")
        if self.path == "/auth/v1/oidc/token":
            return self.respond(403)
        if self.path == "/":
            if self.server.community:
                return self.respond(401)
            return self.respond(body=f'<html data-product="{self.server.site["product"]}">'.encode())
        self.echo()

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path == "/client/connection":
            site = self.server.site
            draft = json.loads(body)
            if (self.headers.get("Origin") != site["origin"] or self.headers.get("X-Daydream") != "4"
                    or self.headers.get("Cookie") or draft["entry"] != site["origin"] or draft["proxy"]):
                return self.respond(400)
            if draft["headers"].get("Cookie") not in ("ddh_route=group-A", "ddh_route=group-B"):
                return self.respond(502, dict(error="CONNECTION_ROUTE"))
            return self.respond(body=dict(instance=site["hotel"], product=site["product"],
                                          modes=self.server.policy["modes"],
                                          loginRevision=self.server.policy["loginRevision"]))
        if self.path.startswith("/client/login?mode="):
            mode = self.path.split("=", 1)[1]
            site = self.server.site
            if (json.loads(body)["legal"]["issue"] != "a"
                    or self.headers.get("Origin") != site["origin"]
                    or self.headers.get("X-Daydream") != "4"
                    or self.headers.get("X-Loopback-Port") != "34978"):
                return self.respond(400)
            response = dict(mode=mode, nativeState=TOKEN, authorize=site["approval"] + "/_ddh/start/" + TOKEN)
            if mode == "internal":
                if self.headers.get("X-Identity-Transport") != "tunnel":
                    return self.respond(400)
                response["nativeIdentityTransport"] = "tunnel"
            return self.respond(body=response, Set_Cookie=f'__Host-ddh-{site["product"]}-pending={TOKEN}; Secure; Path=/')
        if self.path == "/client/logout":
            return self.respond(body=dict(signedOut=True))
        self.echo()


def openssl(folder, name):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=loopback", "-addext", "basicConstraints=critical,CA:FALSE",
                    "-addext", "subjectAltName=DNS:hotel.example.test,DNS:*.hotel.example.test",
                    "-keyout", folder / f"{name}.key", "-out", folder / f"{name}.crt"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class LiveEdge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        for d in ("logs", "temp", "conf"):
            (cls.root / d).mkdir()
        for name in ("inner", "outer"):
            openssl(cls.root, name)
        cls.outer = ENTRY["trust"](leaf=(cls.root / "outer.crt").read_bytes())
        cls.inner = ENTRY["trust"](leaf=(cls.root / "inner.crt").read_bytes())
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cls.root / "inner.crt", cls.root / "inner.key")
        cls.listeners = {}
        for p in (*ROUTES["PRODUCTS"], "auth", "community", "hotel"):
            listener = ThreadingHTTPServer(("127.0.0.1", 0), Product)
            cls.addClassCleanup(listener.server_close)
            listener.tls = server
            listener.community = p == "community"
            cls.listeners[p] = listener
            threading.Thread(target=listener.serve_forever, daemon=True).start()
            cls.addClassCleanup(listener.shutdown)

    @contextmanager
    def gateway(self, mode, modes=METHODS):
        cfg = json.loads((HERE / "entry.example.json").read_bytes())
        cfg["mode"] = mode
        cfg["extension"] = "firefox-container" if mode == "tunnel" else ""
        cfg["routeCookies"] = ["group-A", "group-B"] if mode == "tunnel" else []
        cfg["identityPort"] = self.listeners["auth"].server_port
        cfg["hotelPort"] = self.listeners["hotel"].server_port
        with socket.socket() as pick:
            pick.bind(("127.0.0.1", 0))
            cfg["publicPort"] = pick.getsockname()[1]
        for name, product in cfg["products"].items():
            product.update(port=self.listeners[name].server_port, methods=METHODS, runtime="browser")
        if mode == "direct":
            cfg["community"] = dict(origin=f'https://code.hotel.example.test:{cfg["publicPort"]}',
                                    port=self.listeners["community"].server_port)
        nodes = ROUTES["installation"](cfg)
        for name, listener in self.listeners.items():
            listener.policy = dict(id=cfg["hotel"], modes=modes, loginRevision=3)
            listener.site = nodes.get(name, nodes["admin"])
            listener.redirect = (listener.site["approval"] + "/auth/v1/oidc/authorize?state=" + TOKEN
                                 + "&code_challenge_method=S256&redirect_uri=http://127.0.0.1:34978/client/callback")
        body = ROUTES["render"](cfg)
        # Windows nginx has no /dev/null. Keep even critical diagnostics
        # within this disposable prefix. No access log is enabled.
        text = """daemon off;
master_process off;
worker_processes 1;
events { worker_connections 256; }
http {
ssl_certificate ../outer.crt;
ssl_certificate_key ../outer.key;
""" + body.replace("/dev/null", "logs/error.log") + "\n}\n"
        (self.root / "conf/nginx.conf").write_text(text, encoding="utf8")
        command = ["nginx", "-p", self.root.as_posix() + "/", "-c", "conf/nginx.conf"]
        options = dict(cwd=self.root, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        subprocess.run(command + ["-t"], **options, check=True)
        process = subprocess.Popen(command, **options)
        try:
            deadline = time.monotonic() + 8
            while process.poll() is None:
                try:
                    with socket.create_connection(("127.0.0.1", cfg["publicPort"]), timeout=1):
                        break
                except OSError:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
            self.assertIsNone(process.poll())
            yield ENTRY["Probe"](cfg, self.outer, self.inner)
        finally:
            if process.poll() is None:
                # This is a single foreground test child. Avoid service
                # control commands, machine-wide PID searches or a PID file.
                process.terminate()
                process.wait(timeout=5)

    def test_direct_products(self):
        with self.gateway("direct") as probe:
            probe.run(require_published=True, policy=ROUTES["hotel_policy"](probe.spec))
            portal = probe.spec["community"]["origin"]
            _, response = probe.request(portal, "/code", headers={
                "Cookie": "__Host-ddh-community=" + TOKEN + "; __Host-ddh-identity=" + TOKEN,
                "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "same-site",
            })
            headers = json.loads(response)["headers"]
            self.assertEqual(headers["Cookie"].strip("; "), "__Host-ddh-community=" + TOKEN)
            self.assertEqual(headers["Sec-Fetch-Dest"], "document")

    def test_updated_hotel_policy_can_restrict_product_methods(self):
        with self.gateway("direct", ["external"]) as probe:
            policy = ROUTES["hotel_policy"](probe.spec)
            probe.run(require_published=True, policy=policy)
            with self.assertRaisesRegex(RuntimeError, "policy"):
                probe.run(require_published=True, policy={**policy, "loginRevision": 1})
            with self.assertRaises(ValueError):
                ROUTES["probe"](probe.nodes["studio"], {**policy, "modes": METHODS})

    def test_traveler_version_watch_forwards_only_its_own_session(self):
        for mode in ("direct", "tunnel"):
            with self.subTest(mode=mode), self.gateway(mode) as probe:
                node = probe.nodes["traveler"]
                origin, path = node["origin"], node["path"] + "client/versions"
                session = "__Host-ddh-traveler-session=" + TOKEN
                unrelated = "; ".join((
                    "__Host-ddh-studio-session=" + TOKEN, "__Host-ddh-traveler-visit=" + TOKEN,
                    "__Host-ddh-identity=" + TOKEN, "ddh_route=group-B", "other=private",
                ))
                headers = {
                    "Origin": origin, "Connection": "keep-alive, Upgrade", "Upgrade": "websocket",
                    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13",
                    "Authorization": "discard", "X-Hotel-Visit": "discard",
                    "X-Daydream-Context": "discard", "X-Hotel-Product": "discard",
                }

                def handshake(cookie, status):
                    return probe.request(origin, path, status, headers={**headers, "Cookie": cookie})[0]

                handshake(unrelated, 401)
                handshake("; ".join((session, unrelated, session)), 401)
                reply = handshake(unrelated + "; " + session, 101)
                self.assertEqual(reply["Sec-WebSocket-Accept"], "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                probe.request(origin, path, 400, headers={"Cookie": session})
                probe.request(origin, path + "?extra=value", 400, headers=headers)

    def test_header_routing_and_pending_cookies(self):
        with self.gateway("tunnel") as probe:
            probe.run(require_published=True)
            origin = probe.nodes["studio"]["origin"]
            first = "__Host-ddh-privacy-" + "b" * 24 + "=" + TOKEN
            second = "__Host-ddh-privacy-" + "d" * 24 + "=" + TOKEN
            identity = "__Host-ddh-identity=" + TOKEN
            studio = "__Host-ddh-studio-session=" + TOKEN
            cookies = "; ".join([first, identity, "ddh_route=group-A", studio, second, "other=private"])
            headers = {"Cookie": cookies, "X-Identity-Key": "discard", "X-Hotel-Key": "discard",
                       "X-Hotel-Product": "studio", "Authorization": "discard",
                       "X-Daydream": "4", "X-Daydream-Worker": "worker",
                       "Sec-Fetch-User": "?1", "Sec-Fetch-Site": "same-origin",
                       "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Origin": "null",
                       "Sec-Daydream-Isolated": "context"}
            for path, allowed in [
                ("/client/rpc", [studio]), ("/studio/client/confirmation", [studio]),
                ("/auth/v1/session", [identity]), ("/_ddh/privacy/test", [first, second]),
            ]:
                method = "POST" if path.endswith("rpc") else "GET"
                value = json.loads(probe.request(origin, path, headers=headers, method=method)[1])
                actual = value["headers"]
                self.assertEqual(actual["Cookie"].strip("; ").split("; "), allowed)
                for field in ("X-Hotel-Product", "Authorization", "X-Hotel-Key", "X-Identity-Key"):
                    self.assertNotIn(field, actual)
                for field in ("Sec-Fetch-User", "Sec-Fetch-Mode", "Sec-Daydream-Isolated", "Origin"):
                    self.assertEqual(actual[field], headers[field])
            probe.request(origin, "/client/git", 403, method="POST", headers=probe.route("admin"))
            probe.request(origin, "/client/git", method="POST", headers=probe.route("studio"))
            probe.request(origin, "/client/forge-ui", 403, headers=probe.route("traveler"))
            probe.request(origin, "/client/identity-tunnel", 400, headers=probe.route("studio"))
            probe.request(origin, "/client/info", 403, headers={
                "Cookie": "ddh_route=other", "X-Hotel-Product": "studio"})
            for wrong in ("admin", "traveler"):
                probe.request(origin, "/studio/client/channel", 403, method="POST", headers=probe.route(wrong))
            _, channel = probe.request(origin, "/studio/client/channel", method="POST", headers=headers)
            self.assertEqual(json.loads(channel)["path"], "/client/channel")
            self.assertNotIn("Cookie", json.loads(channel)["headers"])
            probe.request(origin, "/studio/client/community", 404, headers=headers)
            probe.request(origin, "/admin/client/versions", 404, headers=headers)
            probe.request(origin, "/studio/index.html-runtime/browser-worker.js", headers=headers)
            probe.request(origin, "/traveler/client/browser-worker.js", 404, headers=headers)
            probe.identity_tls = self.outer
            info = json.loads(probe.request(origin, "/client/info", headers=probe.route("studio"))[1])
            with self.assertRaises(ssl.SSLCertVerificationError):
                probe.login(probe.nodes["studio"], info["legal"], "internal")


if __name__ == "__main__":
    unittest.main()
