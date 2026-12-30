#!/usr/bin/env python3
"""Check the installed HTTPS edge and native login path without any user credentials."""

import argparse
import hashlib
import http.client
import io
import json
from pathlib import Path
import re
import runpy
import socket
import ssl
import sys
from urllib.parse import parse_qs, urlsplit


ROUTES = runpy.run_path(str(Path(__file__).with_name("routes.py")))
UPGRADE = ROUTES["UPGRADE"]
TIMEOUT = 8


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def trust(ca=None, leaf=None):
    # The automatically installed loopback leaf is pinned explicitly. A
    # supplied CA never supplements, or falls back to, the operating system.
    if leaf is not None:
        require(ca is None, "conflicting certificate sources")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        context.load_verify_locations(cadata=leaf.decode("ascii"))
    else:
        context = ssl.create_default_context(cafile=ca)
    context.hostname_checks_common_name = False
    context.set_alpn_protocols(["http/1.1"])
    return context


class Loopback(http.client.HTTPConnection):
    def __init__(self, origin, context, local_port):
        hostname, port = ROUTES["listen"](origin)
        super().__init__(hostname, port, timeout=TIMEOUT)
        self.local_port = local_port or port
        self.context = context

    def connect(self):
        raw = socket.create_connection(("127.0.0.1", self.local_port), TIMEOUT)
        try:
            self.sock = self.context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def nested_start(outer, context, origin, path):
    """Run the second TLS handshake on the exact connection upgraded by nginx."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    inner = context.wrap_bio(incoming, outgoing, server_hostname=ROUTES["listen"](origin)[0])

    def perform(action):
        for _ in range(256):
            try:
                result = action()
                if outgoing.pending:
                    outer.sendall(outgoing.read())
                return result
            except ssl.SSLWantReadError:
                if outgoing.pending:
                    outer.sendall(outgoing.read())
                data = outer.recv(16384)
                require(data, "gateway closed the upgraded connection")
                incoming.write(data)
        raise RuntimeError("gateway exceeded the handshake limit")

    perform(inner.do_handshake)
    request = f"GET {path} HTTP/1.1\r\nHost: {origin[8:]}\r\nConnection: close\r\n\r\n".encode("ascii")
    require(perform(lambda: inner.write(request)) == len(request), "short identity request")
    block = bytearray()
    while b"\r\n\r\n" not in block:
        part = perform(lambda: inner.read(8192))
        require(part and len(block) + len(part) <= 65536, "invalid identity response")
        block.extend(part)
    status, headers = bytes(block).split(b"\r\n", 1)
    require(status.startswith(b"HTTP/1.1 303 "), "gateway did not launch the isolated login")
    return http.client.parse_headers(io.BytesIO(headers))


class Probe:
    def __init__(self, spec, edge_tls, identity_tls, local_port=None):
        self.spec = spec
        self.nodes = ROUTES["installation"](spec)
        self.edge_tls = edge_tls
        self.identity_tls = identity_tls
        self.local_port = local_port
        self.tunnel = spec["mode"] == "tunnel"

    def request(self, origin, path, expected=200, *, method="GET", headers=None, data=None):
        conn = Loopback(origin, self.edge_tls, self.local_port)
        try:
            conn.request(method, path, data, {"Host": origin[8:], **(headers or {})})
            with conn.getresponse() as response:
                # Never put the response, query string or a login path into a diagnostic.
                require(response.status == expected,
                        f"edge returned {response.status}, expected {expected}")
                body = response.read(8 * 1024 * 1024 + 1)
                require(len(body) <= 8 * 1024 * 1024, "response too large")
                return response.headers, body
        finally:
            conn.close()

    def route(self, name, account=0):
        headers = {}
        if self.tunnel:
            headers["X-Hotel-Product"] = name
            routes = self.spec["routeCookies"]
            if routes:
                headers["Cookie"] = "ddh_route=" + routes[account]
        return headers

    def check_asset(self, node, path, receipt):
        origin, name = node["origin"], node["product"]
        conn = Loopback(origin, self.edge_tls, self.local_port)
        try:
            conn.request("GET", node["path"] + path, headers={"Host": origin[8:]})
            with conn.getresponse() as response:
                require(response.status == 200, f"{name}: inaccessible Web asset {path}")
                mime = response.getheader("Content-Type", "").split(";")[0].strip().lower()
                if path.endswith(".js"):
                    require(mime in ("text/javascript", "application/javascript"),
                            f"{name}: unexpected JavaScript type for {path}")
                if path.endswith(".wasm"):
                    require(mime == "application/wasm", f"{name}: unexpected Wasm type")
                digest = hashlib.sha256()
                size = 0
                source = bytearray()
                while block := response.read(65536):
                    size += len(block)
                    require(size <= 512 * 1024**2, "oversized release asset")
                    digest.update(block)
                    if path == "device/device.js":
                        require(size <= ROUTES["MAX_INFO"], "oversized device loader")
                        source.extend(block)
                require(size, f"{name}: empty Web asset {path}")
                if receipt:
                    require(digest.hexdigest() == receipt["files"][name + "/" + path],
                            f"{name}: asset mismatch at {path}")
                return ROUTES["device_imports"](source.decode("utf8")) if source else []
        finally:
            conn.close()

    def check_web_route(self, node, info):
        # This public request is made as an anonymous browser. Only the
        # site's account connection should add routing data on its next hop.
        labels = self.spec["routeCookies"]
        origin = node["origin"]
        if not labels or info["connection"]["entry"] != origin:
            return
        require("ddh_route" in info["connection"]["cookies"], "missing Web channel route permission")
        if not info["modes"]:
            return
        headers = {"Origin": origin, "X-Daydream": "4", "Content-Type": "application/json"}
        path = node["path"] + "client/connection"
        draft = {"entry": origin, "proxy": "", "headers": {}}
        _, body = self.request(origin, path, 502, method="POST", headers=headers, data=json.dumps(draft))
        require(json.loads(body).get("error") == "CONNECTION_ROUTE",
                "Web channel did not enforce the required route")
        for label in labels[:2]:
            draft["headers"] = {"Cookie": "ddh_route=" + label}
            _, body = self.request(origin, path, method="POST", headers=headers, data=json.dumps(draft))
            reply = json.loads(body)
            require(all(reply[k] == info[k] for k in ("instance", "product", "modes", "loginRevision")),
                    "Web account channel reached a different hotel, product or login policy")

    def upgrade(self, node, headers, path):
        origin = node["origin"]
        conn = Loopback(origin, self.edge_tls, self.local_port)
        try:
            conn.request("GET", "/client/identity-tunnel", headers={
                **headers, "Host": origin[8:], "Connection": "Upgrade", "Upgrade": UPGRADE,
            })
            with conn.getresponse() as reply:
                require(reply.status == 101 and reply.getheader("Upgrade") == UPGRADE
                        and reply.getheader("Connection", "").lower() == "upgrade",
                        "missing authenticated protocol upgrade")
                return nested_start(conn.sock, self.identity_tls, node["approval"], path)
        finally:
            conn.close()

    def login(self, node, legal, method):
        name = node["product"]
        origin = node["origin"]
        headers = {**self.route(name), "Origin": origin, "X-Daydream": "4"}
        body = {}
        if legal is not None:
            body["legal"] = {"issue": legal["digest"], "accepted": legal["agreementDigest"],
                             "informed": legal["privacyDigest"]}
        login = {**headers, "X-Loopback-Port": "34978", "Content-Type": "application/json"}
        if method == "internal":
            login["X-Identity-Transport"] = "tunnel"
        result, raw = self.request(origin, "/client/login?mode=" + method, method="POST",
                                   headers=login, data=json.dumps(body))
        pending = f"__Host-ddh-{name}-pending="
        cookie = next((v.split(";", 1)[0] for v in result.get_all("Set-Cookie", [])
                       if v.startswith(pending)), "")
        require(cookie and re.fullmatch("[A-Za-z0-9_-]{43}", cookie[len(pending):]),
                "missing product-specific login cookie")
        headers["Cookie"] = "; ".join(filter(None, (headers.get("Cookie"), cookie)))
        try:
            response = json.loads(raw)
            require(response["mode"] == method, "login method changed")
            url = response["authorize"]
            path = urlsplit(url).path
            approval = node["approval"]
            require(url == approval + path and re.fullmatch(r"/_ddh/start/[A-Za-z0-9_-]{43}", path),
                    "unexpected login origin or ticket")
            if method == "internal":
                require(response["nativeIdentityTransport"] == "tunnel", "tunnel unavailable")
                result = self.upgrade(node, headers, path)
            else:
                require("nativeIdentityTransport" not in response, "unexpected transport")
                result, _ = self.request(approval, path, 303)
            location = result.get("Location", "")
            redirect = urlsplit(location)
            query = parse_qs(redirect.query)
            require(location.partition("?")[0] == approval + "/auth/v1/oidc/authorize"
                    and not redirect.fragment and query.get("state") == [response["nativeState"]]
                    and query.get("code_challenge_method") == ["S256"]
                    and query.get("redirect_uri") == ["http://127.0.0.1:34978/client/callback"],
                    "incorrect authorization destination or transaction")
            require(any(v.startswith("__Host-ddh-identity=") for v in result.get_all("Set-Cookie", [])),
                    "missing isolated identity cookie")
        finally:
            # Cancel the anonymous transaction. We never follow an OIDC link
            # to the provider, submit credentials, or bind an account.
            self.request(origin, "/client/logout", method="POST", headers=headers)

    def run(self, receipt=None, require_published=False, policy=None, check_site=None):
        published = True
        for name, node in self.nodes.items():
            origin = node["origin"]
            modes = [m for m in node["methods"] if not policy or m in policy["modes"]]
            checks = 2 if len(self.spec["routeCookies"]) > 1 else 1
            for account in range(checks):
                info = json.loads(self.request(origin, "/client/info", headers=self.route(name, account))[1])
                require(info["instance"] == node["hotel"] and info["product"] == name
                        and info["publicOrigin"] == origin and info["approvalOrigin"] == node["approval"]
                        and info.get("communityOrigin") == node.get("community")
                        and info["publicPath"] == node["path"] and info["native"] is True
                        and info["nativeIdentityTransport"] == (
                            "tunnel" if "internal" in node["methods"] else "direct")
                        and info["modes"] == info["nativeModes"] == modes and not info["authenticated"]
                        and (not policy or info["loginRevision"] == policy["loginRevision"])
                        and not info["hasAccounts"], f"{name}: mismatched product, instance or sign-in policy")
                if receipt:
                    require(info["version"] == receipt["version"] and info["channel"] == receipt["channel"],
                            "unexpected release identity")
            if self.tunnel:
                self.request(origin, "/client/info", 403)
                self.request(origin, "/client/info", 403, headers={"X-Hotel-Product": "unknown"})
                if self.spec["routeCookies"]:
                    self.request(origin, "/client/info", 403, headers={"X-Hotel-Product": name})
            else:
                self.request(origin, "/client/info", 403, headers={"X-Hotel-Product": "unknown"})
            if node["runtime"] == "off":
                require("architecture" not in info, f"{name}: Web is still enabled")
                prefix = f"/{name}/" if self.tunnel else "/"
                self.request(origin, prefix, 404)
                self.request(origin, prefix + "device/worker.js", 404)
            else:
                root = node["path"]
                require(info.get("architecture") == node["runtime"] and info.get("site") == node["site"],
                        f"{name}: unexpected Web deployment")
                require(f'data-product="{name}"'.encode() in self.request(origin, root)[1],
                        "incorrect website product")
                browser_info = json.loads(self.request(origin, root + "client/info")[1])
                require(browser_info["product"] == name and browser_info["instance"] == node["hotel"],
                        "wrong browser target")
                if check_site:
                    check_site(name, browser_info)
                self.check_web_route(node, browser_info)
                assets = self.check_asset(node, "device/device.js", receipt)
                assets.extend(["device/device_bg.wasm", "device/worker.js", "device/program.worker.js"])
                if name in ("traveler", "studio"):
                    assets.append("device/StudioWorker.js")
                if node["runtime"] == "browser":
                    assets.extend(["device/browser.worker.js", "browser-shell.js"])
                for path in assets:
                    self.check_asset(node, path, receipt)
            legal = info["legal"]
            if not modes:
                require(name != "admin", "no active administrator login method")
                print(name, "routing OK, disabled by current login policy")
            elif legal is None and name != "admin":
                published = False
                print(name, "routing OK, login needs published hotel terms")
            else:
                for method in modes:
                    self.login(node, legal, method)
                    print(name, method, "anonymous start, TLS and cancellation OK")
            for path in ("/private/status", "/ready", "/v2"):
                self.request(origin, path, 404, headers=self.route(name))
        approval = self.nodes["admin"]["approval"]
        if "community" in self.spec:
            self.request(self.spec["community"]["origin"], "/", 401)
        public_gateway = any("external" in n["methods"] or n["runtime"] != "off"
                             for n in self.nodes.values())
        if self.tunnel or public_gateway:
            self.request(approval, "/private/grant", 404)
            self.request(approval, "/auth/v1/oidc/token", 403 if public_gateway else 404)
        require(published or not require_published, "publish terms before testing all three products")
        print("No account login, callback, permission grant or business operation tested.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("config", type=Path)
    cli.add_argument("--edge-ca", type=Path)
    cli.add_argument("--identity-ca", type=Path)
    cli.add_argument("--require-published", action="store_true")
    args = cli.parse_args()
    probe = Probe(json.loads(args.config.read_bytes()), trust(args.edge_ca), trust(args.identity_ca))
    probe.run(require_published=args.require_published, policy=ROUTES["hotel_policy"](probe.spec))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, RuntimeError, OSError, http.client.HTTPException) as exc:
        sys.exit(str(exc) if isinstance(exc, RuntimeError) else "invalid deployment or TLS failure")
