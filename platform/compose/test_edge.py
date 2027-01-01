"""Local edge integration tests. Requires nginx, OpenSSL and Python 3.11+.

The edge is real. Private services use in-memory fixtures. Pass --kit with
the verified, extracted Linux kit to exercise packaged scripts and defaults.
"""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import runpy
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest


HERE = Path(__file__).resolve().parent.parent / "transfer/deploy"
if "--kit" in sys.argv:
    index = sys.argv.index("--kit")
    HERE = Path(sys.argv[index + 1]).resolve(strict=True)
    del sys.argv[index:index + 2]
ENTRY = runpy.run_path(str(HERE / "entry.py"))
ROUTES = ENTRY["ROUTES"]
TOKEN = "a" * 43
METHODS = ["external", "internal"]
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
WS = {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
      "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}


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
        if self.path == "/client/forge-socket":
            if (self.server.site["product"] != "studio"
                    or self.headers.get("X-Hotel-Community") != TOKEN
                    or self.headers.get("X-Hotel-Window") != "b" * 8192
                    or self.headers.get("Sec-WebSocket-Protocol") != "events"
                    or self.headers.get("Origin") != self.server.site["origin"]
                    or self.headers.get("Cookie", "").strip("; ") != "__Host-ddh-studio-session=" + TOKEN
                    or self.headers.get("X-Daydream") != "4"
                    or any(self.headers.get(k, "").lower() != v.lower() for k, v in WS.items())
                    or any(k in self.headers for k in ("X-Hotel-Product", "X-Forwarded-Host",
                                                       "X-Hotel-Interaction", "Authorization"))):
                return self.respond(403)
            self.close_connection = True
            return self.respond(101, Connection="Upgrade", Upgrade="websocket",
                                Sec_WebSocket_Accept="s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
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
        if self.server.site["runtime"] == "off" and not self.server.community and (
                self.path in ("/", "/index.html") or self.path.startswith(("/device/", "/assets/"))):
            return self.respond(404)
        if self.path == "/device/device.js":
            return self.respond(body=b'import "./snippets/test/import.js";', Content_Type="text/javascript")
        if self.path == "/device/device_bg.wasm":
            return self.respond(body=b"\0asm", Content_Type="application/wasm")
        if self.path.endswith(".js") and self.path != "/index.html-runtime/browser-worker.js":
            return self.respond(body=b"export {};", Content_Type="text/javascript")
        if self.path == "/client/info":
            site = self.server.site
            modes = [m for m in site["methods"] if m in self.server.policy["modes"]]
            info = dict(
                instance=site["hotel"], product=site["product"], publicOrigin=site["origin"],
                approvalOrigin=site["approval"], publicPath=site["path"], native=True,
                nativeClient="sample-" + site["product"], nativeIssuer=site["approval"] + "/auth/v1/",
                modes=modes, nativeModes=modes,
                loginRevision=self.server.policy["loginRevision"], communityOrigin=site.get("community"),
                legal=dict(digest="a", agreementDigest="b", privacyDigest="c", terms="t"*65536),
                authenticated=False, hasAccounts=False,
            )
            if site["runtime"] != "off":
                info.update(site=site["site"], architecture=site["runtime"],
                            connection=dict(entry=site["origin"], cookies=["ddh_route"]))
            return self.respond(body=info)
        if self.path.startswith("/_ddh/start/"):
            if self.path not in self.server.tickets or self.headers.get("Cookie"):
                return self.respond(403)
            return self.respond(303, Location=self.server.tickets[self.path],
                                Set_Cookie=f"__Host-ddh-identity={TOKEN}; Secure; HttpOnly; Path=/")
        if self.path == "/auth/v1/oidc/token":
            return self.respond(403)
        if self.path == "/":
            if self.server.community:
                return self.respond(401)
            return self.respond(body=f'<html data-product="{self.server.site["product"]}">'.encode())
        self.echo()

    def do_DELETE(self):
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
            if mode not in site["methods"] or mode not in self.server.policy["modes"]:
                return self.respond(403, {"error": "AUTH_METHOD_DISABLED"})
            if (json.loads(body)["legal"]["issue"] != "a"
                    or self.headers.get("Origin") != site["origin"]
                    or self.headers.get("X-Daydream") != "4"
                    or self.headers.get("X-Loopback-Port") != "34978"
                    or (mode == "internal" and self.headers.get("Sec-Daydream-Native") != "1")):
                return self.respond(400)
            path = "/_ddh/start/" + secrets.token_urlsafe(32)
            state = secrets.token_urlsafe(32)
            pending = f'__Host-ddh-{site["product"]}-pending=' + secrets.token_urlsafe(32)
            response = dict(mode=mode, nativeState=state, authorize=site["approval"] + path)
            if mode == "internal":
                response["nativeProof"] = secrets.token_urlsafe(32)
            self.server.pending[pending] = (path, response.get("nativeProof"))
            self.server.tickets[path] = (
                site["approval"] + "/auth/v1/oidc/authorize?state=" + state
                + "&response_type=code&client_id=sample-" + site["product"]
                + "&code_challenge_method=S256&code_challenge=" + "x" * 43 + "&nonce=" + "z" * 43
                + "&redirect_uri=http://127.0.0.1:34978/client/callback"
            )
            return self.respond(body=response, Set_Cookie=pending + "; Secure; HttpOnly; Path=/")
        pending = self.headers.get("Cookie", "").strip("; ")
        if self.path == "/client/identity":
            path, proof = self.server.pending.get(pending, (None, None))
            if (not proof or self.headers.get("X-Hotel-Interaction") != proof
                    or self.headers.get("X-Daydream") != "4"
                    or self.headers.get("Origin") != self.server.site["origin"]
                    or self.headers.get("Content-Type") != "application/octet-stream"):
                return self.respond(403)
            head, sep, payload = body.partition(b"\n")
            if not sep or payload or json.loads(head) != {"method": "GET", "path": path, "headers": []}:
                return self.respond(400)
            packet = dict(status=303, headers=[
                ["location", self.server.tickets[path]],
                ["set-cookie", f"__Host-ddh-identity={TOKEN}; Secure; HttpOnly; Path=/"],
            ])
            return self.respond(body=json.dumps(packet).encode() + b"\n", Content_Type="application/octet-stream")
        if self.path == "/client/logout":
            if pending not in self.server.pending:
                return self.respond(403)
            path, _ = self.server.pending.pop(pending)
            del self.server.tickets[path]
            self.server.cancelled += 1
            return self.respond(body=dict(signedOut=True))
        self.echo()


def openssl(folder, name):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=loopback", "-addext", "basicConstraints=critical,CA:FALSE",
                    "-addext", "subjectAltName=DNS:hotel.example.test,DNS:*.hotel.example.test",
                    "-keyout", folder / f"{name}.key", "-out", folder / f"{name}.crt"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=HIDDEN)


class LiveEdge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        for d in ("logs", "temp", "conf"):
            (cls.root / d).mkdir()
        openssl(cls.root, "outer")
        cls.outer = ENTRY["trust"](leaf=(cls.root / "outer.crt").read_bytes())
        cls.listeners = {}
        for p in (*ROUTES["PRODUCTS"], "auth", "community", "hotel"):
            listener = ThreadingHTTPServer(("127.0.0.1", 0), Product)
            cls.addClassCleanup(listener.server_close)
            listener.community = p == "community"
            cls.listeners[p] = listener
            threading.Thread(target=listener.serve_forever, daemon=True).start()
            cls.addClassCleanup(listener.shutdown)

    @contextmanager
    def gateway(self, mode=None, modes=METHODS, *, local=False, fixed=False):
        cfg = json.loads((HERE / "entry.example.json").read_bytes())
        if mode is None:
            # Check the shipped file before substituting ephemeral addresses.
            self.assertEqual(cfg["mode"], "direct")
            self.assertEqual((cfg["extension"], cfg["routeCookies"]), ("", []))
            self.assertEqual((cfg["domain"], cfg["publicPort"]), ("hotel.example.test", 16090))
            self.assertEqual((cfg["hotelPort"], cfg["identityPort"]), (4920, 4935))
            self.assertEqual(cfg["products"], {
                p: dict(port=4931+i, methods=["external"], site="hotel", runtime="off")
                for i, p in enumerate(("traveler", "studio", "admin"))
            })
            self.assertNotIn("community", cfg)
            self.assertNotIn("gateway", cfg)
            modes = ["external"]
        else:
            cfg["mode"] = mode
            if mode == "single-origin":
                cfg["extension"] = "firefox-container"
                cfg["routeCookies"] = ["group-A", "group-B"]
            for product in cfg["products"].values():
                product.update(methods=METHODS, runtime="browser")
        cfg["identityPort"] = self.listeners["auth"].server_port
        cfg["hotelPort"] = self.listeners["hotel"].server_port
        reserved = set()

        def port():
            while True:
                with socket.socket() as pick:
                    pick.bind(("127.0.0.1", 0))
                    number = pick.getsockname()[1]
                if number not in reserved:
                    reserved.add(number)
                    return number

        cfg["publicPort"] = port()
        for name, product in cfg["products"].items():
            product["port"] = self.listeners[name].server_port
        if mode == "direct":
            cfg["community"] = dict(origin=f'https://code.hotel.example.test:{cfg["publicPort"]}',
                                    port=self.listeners["community"].server_port)
        if local:
            cfg["gateway"] = dict(port=port())
            if fixed:
                cfg["gateway"]["productPorts"] = {p: port() for p in ROUTES["PRODUCTS"]}
        nodes = ROUTES["installation"](cfg)
        tickets = {}
        for name, listener in self.listeners.items():
            listener.policy = dict(id=cfg["hotel"], modes=modes, loginRevision=3)
            listener.site = nodes.get(name, nodes["admin"])
            listener.pending, listener.tickets, listener.cancelled = {}, tickets, 0
        settings = self.root / "entry.json"
        settings.write_text(json.dumps(cfg), encoding="utf8")
        routes = self.root / "entry.new"
        with routes.open("wb") as out:
            routes.chmod(0o600)
            subprocess.run([sys.executable, "-I", "-B", HERE / "routes.py", settings],
                           stdout=out, check=True, creationflags=HIDDEN)
        body = routes.read_text(encoding="utf8")
        tls = "" if local else "ssl_certificate ../outer.crt;\nssl_certificate_key ../outer.key;\n"
        # Windows nginx has no /dev/null. Keep even critical diagnostics
        # within this disposable prefix. No access log is enabled.
        text = """daemon off;
master_process off;
worker_processes 1;
pid logs/nginx.pid;
error_log logs/error.log crit;
events { worker_connections 256; }
http {
access_log off;
client_body_temp_path temp/client;
proxy_temp_path temp/proxy;
fastcgi_temp_path temp/fastcgi;
uwsgi_temp_path temp/uwsgi;
scgi_temp_path temp/scgi;
""" + tls + body.replace("/dev/null", "logs/error.log") + "\n}\n"
        (self.root / "conf/nginx.conf").write_text(text, encoding="utf8")
        (self.root / "conf/nginx.conf").chmod(0o600)
        command = ["nginx", "-p", self.root.as_posix() + "/", "-c", "conf/nginx.conf", "-e", "logs/error.log"]
        options = dict(cwd=self.root, creationflags=HIDDEN)
        subprocess.run(command + ["-t"], **options, check=True)
        process = subprocess.Popen(command, **options)
        try:
            deadline = time.monotonic() + 8
            while process.poll() is None:
                try:
                    listen = cfg["gateway"]["port"] if local else cfg["publicPort"]
                    with socket.create_connection(("127.0.0.1", listen), timeout=1):
                        break
                except OSError:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
            self.assertIsNone(process.poll())
            yield ENTRY["Probe"](cfg, None if local else self.outer)
            self.assertFalse(tickets, "an anonymous login was not cancelled")
        finally:
            if process.poll() is None:
                # This is a single foreground test child. Avoid service
                # control commands, machine-wide PID searches or a PID file.
                process.terminate()
                process.wait(timeout=5)

    def test_shipped_example(self):
        with self.gateway() as probe:
            probe.run(require_published=True)
            for name, node in probe.nodes.items():
                self.assertEqual(self.listeners[name].cancelled, 1)
                self.assertEqual(node["origin"], f'https://{name}.hotel.example.test:{probe.spec["publicPort"]}')
            with self.assertRaises(ssl.SSLCertVerificationError):
                ENTRY["Probe"](probe.spec, ENTRY["trust"]()).request(node["origin"], "/client/info")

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

    def test_local_gateway_and_public_authority(self):
        with self.gateway(local=True) as probe:
            probe.run(require_published=True)
            for name, node in probe.nodes.items():
                origin = node["origin"]
                _, info = probe.request(origin, "/client/info")
                self.assertFalse(json.loads(info)["authenticated"])
                for wrong in ("other.example.test", "localhost", origin[8:].split(":")[0],
                              f'hotel.example.test:{probe.local_port}'):
                    probe.request(origin, "/client/info", 421, headers={"Host": wrong})
                injected = {
                    "X-Hotel-Product": name, "Proxy-Authorization": "discard", "Forwarded": "discard",
                    "X-Real-IP": "discard", "X-Forwarded-For": "discard", "X-Forwarded-Proto": "http",
                    "X-Forwarded-Host": "discard", "X-Route-Group": "discard", "X-Hotel-Key": "discard",
                    "X-Hotel-Interaction": "discard", "X-Identity-Handle": "discard",
                    "X-Hotel-Community": "discard", "Authorization": "discard", "Cookie": "group=discard",
                }
                _, response = probe.request(origin, "/client/rpc", headers=injected, method="POST")
                actual = json.loads(response)["headers"]
                self.assertEqual(actual["Host"], origin[8:])
                self.assertEqual(actual["X-Real-IP"], "127.0.0.1")
                self.assertEqual(actual["X-Forwarded-Proto"], "https")
                self.assertFalse((injected.keys() & actual.keys()) - {"X-Forwarded-Proto", "X-Real-IP"})

    def test_shared_and_fixed_gateway_listeners(self):
        with self.gateway("single-origin", local=True, fixed=True) as probe:
            probe.run(require_published=True)
            for name, node in probe.nodes.items():
                self.assertEqual(self.listeners[name].cancelled, 6)
                origin = node["origin"]
                probe.request(origin, "/client/info", fixed=name, headers=probe.route(name))
                probe.request(origin, "/_ddh/start/abc", 404, fixed=name)
                probe.request(origin, f"/{name}/", 404, fixed=name)
                for bad in ("ddh_route=unknown", "ddh_route=group-a",
                            "ddh_route=group-A; ddh_route=group-B", "ddh_route="):
                    probe.request(origin, "/client/info", 403, fixed=name, headers={"Cookie": bad})
                _, raw = probe.request(origin, node["path"] + "client/channel", fixed=name, method="POST")
                self.assertEqual(json.loads(raw)["path"], "/client/channel")
                other = next(p for p in probe.nodes if p != name)
                probe.request(origin, f"/{other}/client/channel", 404, fixed=name, method="POST")
                probe.request(origin, "/client/identity", 403, fixed=name, method="POST", headers={
                    "Content-Type": "application/octet-stream", "Origin": origin,
                    "X-Daydream": "4", "X-Hotel-Interaction": TOKEN, "X-Forwarded-For": "127.0.0.1",
                })

    def test_repeated_route_fields_do_not_select_a_service(self):
        with self.gateway("single-origin", local=True, fixed=True) as probe:
            origin = probe.nodes["studio"]["origin"]
            expected = {**probe.headers(origin), **probe.route("studio")}
            for fixed in (None, "studio"):
                for field in ("X-Hotel-Product", "Cookie"):
                    with self.subTest(fixed=fixed, field=field):
                        connection = probe.connection(origin, fixed)
                        try:
                            connection.putrequest("GET", "/client/info", skip_host=True)
                            for key, value in expected.items():
                                connection.putheader(key, value)
                            connection.putheader(field.lower(), expected[field])
                            connection.endheaders()
                            with connection.getresponse() as response:
                                self.assertEqual(response.status, 403)
                        finally:
                            connection.close()

    def test_sensitive_post_routes_and_studio_websocket(self):
        with self.gateway("single-origin", local=True) as probe:
            origin = probe.nodes["studio"]["origin"]
            route = probe.route("studio")
            jar = route["Cookie"] + "; __Host-ddh-studio-session=" + TOKEN
            headers = {**route, "Cookie": jar, "Origin": origin, "X-Daydream": "4",
                       "X-Hotel-Interaction": TOKEN, "X-Hotel-Privacy": TOKEN, "X-Hotel-Prompt": TOKEN,
                       "X-Hotel-Community": TOKEN, "X-Hotel-Window": "discard",
                       "X-Forwarded-Host": "other.example.test", "X-Identity-Key": "discard"}
            credentials = {key for key in headers if key.startswith("X-Hotel-")}
            form = "application/x-www-form-urlencoded"
            binary = "application/octet-stream"
            for path, mime, allowed in (
                ("/client/native-callback", form, {"X-Hotel-Interaction"}),
                ("/client/privacy", binary, {"X-Hotel-Privacy", "X-Hotel-Prompt"}),
                ("/client/forge-ui", binary, {"X-Hotel-Community"}),
            ):
                arguments = dict(headers={**headers, "Content-Type": mime}, method="POST")
                _, raw = probe.request(origin, path, data=b"payload", **arguments)
                actual = json.loads(raw)["headers"]
                self.assertEqual(actual.keys() & credentials, allowed)
                self.assertNotIn("X-Identity-Key", actual)
                self.assertNotIn("X-Forwarded-Host", actual)
                self.assertEqual(actual["Cookie"].strip("; "), "__Host-ddh-studio-session=" + TOKEN)
                probe.request(origin, path, 415, method="POST", headers={**headers, "Content-Type": "text/plain"})
                probe.request(origin, path + "?arg=yes", 400, **arguments)
                probe.request(origin, path, 400, method="POST", headers={**arguments["headers"], **WS})
            for path in ("/client/identity", "/client/privacy", "/client/native-callback"):
                probe.request(origin, path, 405, headers=route)
            probe.request(origin, "/client/native-callback", 413, method="POST",
                          headers={**headers, "Content-Type": form}, data=b"x" * 8193)
            for field in ("X-Identity-Transport", "X-Hotel-Privacy-Transport"):
                probe.request(origin, "/client/login", 400, method="POST", headers={**route, field: "other"})
            probe.request(origin, "/client/forge-ui", method="DELETE", headers=headers)
            probe.request(origin, "/client/forge-ui", 400, method="DELETE", headers=headers, data=b"x")
            upgrade = {**headers, **WS, "Sec-WebSocket-Protocol": "events", "X-Hotel-Window": "b" * 8192}
            probe.request(origin, "/client/forge-socket", 101, headers=upgrade)
            probe.request(origin, "/client/forge-socket", 400, headers=route)
            probe.request(origin, "/client/forge-socket?arg=yes", 400, headers=upgrade)
            probe.request(origin, "/client/forge-socket", 403, headers={**upgrade, "X-Hotel-Product": "admin"})

    def test_updated_hotel_policy_can_restrict_product_methods(self):
        with self.gateway("direct", ["external"]) as probe:
            policy = ROUTES["hotel_policy"](probe.spec)
            probe.run(require_published=True, policy=policy)
            with self.assertRaisesRegex(RuntimeError, "policy"):
                probe.run(require_published=True, policy={**policy, "loginRevision": 1})
            with self.assertRaises(ValueError):
                ROUTES["probe"](probe.nodes["studio"], {**policy, "modes": METHODS})

    def test_traveler_version_watch_forwards_only_its_own_session(self):
        for mode in ("direct", "single-origin"):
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
        with self.gateway("single-origin") as probe:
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
            for old_path in ("/client/identity-tunnel", "/client/privacy-tunnel"):
                probe.request(origin, old_path, 404, headers={
                    **probe.route("studio"), "Connection": "Upgrade", "Upgrade": "ddh-identity-tls-v1",
                })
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


if __name__ == "__main__":
    unittest.main()
