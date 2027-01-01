#!/usr/bin/env python3
"""Verify installed routes and anonymous login without submitting user credentials."""

import argparse
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import socket
import ssl
import stat
import sys
import time
from urllib.parse import parse_qs, urlsplit


HERE = Path(__file__).resolve().parent
ROUTES = runpy.run_path(str(HERE / "routes.py"))
TIMEOUT = 8
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
HEX = re.compile(r"[0-9a-f]{64}")
SITE_FIELDS = {"connection", "hotels", "webCapabilities", "webIsolation"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def decode(raw):
    def unique(items):
        value = dict(items)
        require(len(value) == len(items), "duplicate JSON field")
        return value

    return json.loads(raw, object_pairs_hook=unique)


def private_settings(path):
    """Read a bounded operator-owned projection, never a service's credentials."""
    require(path.is_absolute() and path.resolve(strict=True) == path, "untrusted settings path")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 1048576,
                "invalid settings file")
        if os.name == "posix":
            require(info.st_uid in (0, os.geteuid()) and stat.S_IMODE(info.st_mode) in (0o400, 0o600),
                    "private settings required")
        return decode(stream.read(1048577))


def site_checker(nodes, path):
    active = {name for name, node in nodes.items() if node["runtime"] != "off"}
    require(path is not None or not active, "--site-settings required for enabled Web products")
    sites = private_settings(path) if path else {}
    require(isinstance(sites, dict) and set(sites) == active, "unexpected Web settings selection")
    for name, expected in sites.items():
        node = nodes[name]
        require(set(expected) == SITE_FIELDS and set(expected["connection"]) == {
            "entry", "headers", "cookies", "proxies"
        }, "incomplete Web settings")
        connection = expected["connection"]
        ROUTES["listen"](connection["entry"])
        isolation = "firefox-container" if node["origin"] == node["approval"] else "separate-origin"
        hotels = expected["hotels"]
        require(expected["webIsolation"] == isolation
                and all(isinstance(connection[k], list) for k in ("headers", "cookies", "proxies"))
                and expected["webCapabilities"] == sorted(set(expected["webCapabilities"]))
                and isinstance(hotels, list) and 1 <= len(hotels) <= 64
                and all(set(h) == {"instance", "entry", "name", "site"} for h in hotels)
                and sum(h["instance"] == node["hotel"] and h["entry"] == connection["entry"]
                        and h["site"] == node["origin"] + node["path"] for h in hotels) == 1,
                "invalid Web settings")

    def check(name, info):
        require(all(info[key] == value for key, value in sites[name].items()),
                f"{name}: unexpected Web policy, capabilities, isolation or hotel directory")

    return check


@contextmanager
def installed(root):
    """Hold the same shared guard as release.py while checking the active tree."""
    import fcntl

    release = runpy.run_path(str(HERE / "release.py"))
    root = release["directory"](root)
    require(root.stat().st_uid == os.geteuid() and not root.stat().st_mode & 0o077,
            "private release root required")
    guard = os.open(root / ".active", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stat.S_ISREG(os.fstat(guard).st_mode), "invalid release guard")
        fcntl.flock(guard, fcntl.LOCK_SH | fcntl.LOCK_NB)
        name = release["current"](root)
        require(name != "empty", "no active release")
        yield release["active"](root)
        require(release["current"](root) == name, "active release changed")
    finally:
        os.close(guard)


def check_receipt(receipt, nodes, health):
    """A release summary cannot attest to the files served by the edge."""
    files = receipt.get("files")
    enabled = {p for p, node in nodes.items() if node["runtime"] != "off"}
    require(isinstance(files, dict) and all(HEX.fullmatch(v) for v in files.values())
            and all("runtime/" + role in files for role in ("BUILD", "hotel", "identity", *nodes))
            and HEX.fullmatch(receipt["pin"]) and receipt["status"] in ("release", "candidate")
            and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", receipt["version"])
            and receipt["channel"] in ("development", "stable")
            and re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", receipt["commit"])
            and enabled <= set(receipt["web"]) <= nodes.keys()
            and all(name + "/index.html" in files for name in enabled), "incomplete release receipt")
    require(health["version"] == receipt["version"] and health["channel"] == receipt["channel"]
            and health["build"] == receipt["commit"], "hotel does not match the active release")


def hotel_health(config):
    conn = http.client.HTTPConnection("127.0.0.1", config.get("hotelPort", 4920), timeout=TIMEOUT)
    try:
        conn.request("GET", "/health")
        with conn.getresponse() as response:
            require(response.status == 200, "hotel health check failed")
            return decode(ROUTES["bounded"](response, 65536))
    finally:
        conn.close()


def account_route(config, nodes, item):
    """Limit optional account probes to the selected product and routing labels."""
    reason = "invalid account probe settings"
    require(isinstance(item, dict) and set(item) == {"product", "entry", "proxy", "headers"}, reason)
    product, proxy = item["product"], item["proxy"]
    require(product in nodes and item["entry"] == nodes[product]["origin"], "account destination changed")
    if proxy != "":
        require(re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", proxy)
                and urlsplit(proxy).port, "expected a loopback HTTP forward proxy")
    headers = item["headers"]
    require(isinstance(headers, dict) and len(headers) <= 16, reason)
    result = {}
    names = set()
    label = re.compile(r"[A-Za-z0-9_-]{1,64}")
    for name, value in headers.items():
        key = name.lower()
        require(key not in names and len(name) <= 64 and isinstance(value, str) and len(value) <= 2048,
                reason)
        names.add(key)
        if key == "x-hotel-product":
            require(value == product, "account product changed")
            result["X-Hotel-Product"] = product
        elif key == "cookie":
            cookies = {}
            for pair in value.split(";"):
                cookie, _, text = pair.strip(" ").partition("=")
                require(cookie not in cookies and label.fullmatch(text)
                        and ((cookie == "ddh_route" and text in config["routeCookies"])
                             or re.fullmatch(r"(?:route|public)_[A-Za-z0-9_-]{1,57}", cookie)), reason)
                cookies[cookie] = text
            result["Cookie"] = "; ".join(f"{key}={value}" for key, value in cookies.items())
        else:
            require(re.fullmatch(r"x-(?:route|public)-[a-z0-9-]+", key) and label.fullmatch(value), reason)
            result[name] = value
    return {"product": product, "proxy": proxy, "headers": result}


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
        self.local_port = local_port
        self.context = context

    def connect(self):
        raw = socket.create_connection(("127.0.0.1", self.local_port), TIMEOUT)
        try:
            self.sock = self.context.wrap_socket(raw, server_hostname=self.host) if self.context else raw
        except BaseException:
            raw.close()
            raise


def secure_cookie(headers, name):
    selected = [v.split(";") for v in headers.get_all("Set-Cookie", []) if v.startswith(name + "=")]
    require(len(selected) == 1, "missing or ambiguous login cookie")
    pair, *attributes = selected[0]
    flags = [v.strip().lower() for v in attributes]
    require(TOKEN.fullmatch(pair.split("=", 1)[1]) and {"secure", "httponly", "path=/"} <= set(flags)
            and not any(flag.startswith("domain=") for flag in flags)
            and sum(flag.startswith("path=") for flag in flags) == 1, "invalid login cookie")
    return pair


def identity_reply(raw):
    head, separator, _ = raw.partition(b"\n")
    require(separator and len(head) <= 65536, "invalid identity response")
    frame = decode(head)
    require(frame["status"] == 303 and isinstance(frame["headers"], list)
            and len(frame["headers"]) <= 100, "identity interaction did not start")
    result = http.client.HTTPMessage()
    for pair in frame["headers"]:
        require(isinstance(pair, list) and len(pair) == 2 and re.fullmatch(r"[a-zA-Z0-9-]+", pair[0])
                and re.fullmatch(r"[ -~]*", pair[1]), "invalid identity header")
        result[pair[0]] = pair[1]
    return result


def check_redirect(headers, node, state, client):
    locations = headers.get_all("Location", [])
    require(len(locations) == 1, "missing or ambiguous authorization location")
    location = locations[0]
    redirect = urlsplit(location)
    query = parse_qs(redirect.query, keep_blank_values=True, strict_parsing=True, max_num_fields=16)
    require(location.partition("?")[0] == node["approval"] + "/auth/v1/oidc/authorize"
            and "#" not in location and TOKEN.fullmatch(state) and query.get("state") == [state]
            and query.get("code_challenge_method") == ["S256"]
            and query.get("response_type") == ["code"] and query.get("client_id") == [client]
            and all(len(query[k]) == 1 and TOKEN.fullmatch(query[k][0]) for k in ("nonce", "code_challenge"))
            and query.get("redirect_uri") == ["http://127.0.0.1:34978/client/callback"],
            "incorrect authorization destination or transaction")
    secure_cookie(headers, "__Host-ddh-identity")


# Keep bursts below the edge's login budget, including back-to-back checks.
_next_start = 0.0


def pace():
    global _next_start
    now = time.monotonic()
    _next_start = max(_next_start, now - 3) + 0.55
    if _next_start > now:
        time.sleep(_next_start - now)


class Probe:
    def __init__(self, spec, edge_tls, *, local_port=None, gateway_key=None, product_ports=None,
                 public=False, account=None):
        self.spec = spec
        self.nodes = ROUTES["installation"](spec)
        self.shared = spec["mode"] == "single-origin"
        self.public = public
        self.edge_tls = edge_tls
        self.gateway_key = gateway_key
        self.profile = account
        if public:
            require(edge_tls is not None and gateway_key is None and local_port is None
                    and product_ports is None, "public checks require HTTPS through the public address")
            self.product_ports = {}
        else:
            require(account is None, "account settings belong to public HTTPS checks")
            gateway = spec.get("gateway")
            if gateway:
                require(edge_tls is None and gateway_key and HEX.fullmatch(gateway_key),
                        "authenticated loopback gateway required")
                self.local_port = gateway["port"] if local_port is None else local_port
                ports = gateway.get("productPorts", {})
                self.product_ports = ports if product_ports is None else product_ports
                require(self.product_ports.keys() == ports.keys(), "missing fixed product listener")
            else:
                require(edge_tls is not None and gateway_key is None and product_ports is None,
                        "self-managed edge requires HTTPS")
                self.local_port = spec["publicPort"] if local_port is None else local_port
                self.product_ports = {}
            ports = [self.local_port, *self.product_ports.values()]
            require(len(set(ports)) == len(ports) and all(type(p) is int and 1 <= p <= 65535 for p in ports),
                    "invalid local listener selection")

    def connection(self, origin, fixed=None, browser=False):
        if not self.public:
            port = self.product_ports[fixed] if fixed else self.local_port
            return Loopback(origin, self.edge_tls, port)
        hostname, port = ROUTES["listen"](origin)
        require(fixed is None, "no public listener override")
        if self.profile and not browser:
            require(origin == self.nodes[self.profile["product"]]["origin"], "account destination changed")
            if self.profile["proxy"]:
                proxy = urlsplit(self.profile["proxy"])
                conn = http.client.HTTPSConnection(proxy.hostname, proxy.port, context=self.edge_tls,
                                                   timeout=TIMEOUT)
                conn.set_tunnel(hostname, port, headers={"Host": f"{hostname}:{port}"})
                return conn
        return http.client.HTTPSConnection(hostname, port, context=self.edge_tls, timeout=TIMEOUT)

    def headers(self, origin, authenticate=True):
        headers = {"Host": origin[8:]}
        if self.gateway_key and authenticate:
            headers["X-Daydream-Gateway"] = self.gateway_key
        return headers

    def request(self, origin, path, expected=200, *, method="GET", headers=None, data=None,
                fixed=None, authenticate=True, browser=False):
        conn = self.connection(origin, fixed, browser)
        try:
            conn.request(method, path, data, {**self.headers(origin, authenticate), **(headers or {})})
            with conn.getresponse() as response:
                # Never put the response, query string or a login path into a diagnostic.
                require(response.status == expected,
                        f"edge returned {response.status}, expected {expected}")
                body = response.read(8 * 1024 * 1024 + 1)
                require(len(body) <= 8 * 1024 * 1024, "response too large")
                return response.headers, body
        finally:
            conn.close()

    def route(self, name, account=0, fixed=None):
        if self.profile:
            require(self.profile["product"] == name, "profile product changed")
            return self.profile["headers"].copy()
        headers = {}
        if self.shared and not fixed:
            headers["X-Hotel-Product"] = name
            routes = self.spec["routeCookies"]
            if routes:
                headers["Cookie"] = "ddh_route=" + routes[account]
        return headers

    def check_asset(self, node, path, receipt):
        origin, name = node["origin"], node["product"]
        conn = self.connection(origin)
        try:
            conn.request("GET", node["path"] + path, headers=self.headers(origin))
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
        require(decode(body).get("error") == "CONNECTION_ROUTE",
                "Web channel did not enforce the required route")
        for label in labels:
            pace()
            draft["headers"] = {"Cookie": "ddh_route=" + label}
            _, body = self.request(origin, path, method="POST", headers=headers, data=json.dumps(draft))
            reply = decode(body)
            require(all(reply[k] == info[k] for k in ("instance", "product", "modes", "loginRevision")),
                    "Web account channel reached a different hotel, product or login policy")

    def login(self, node, info, method, account=0, *, fixed=None):
        name = node["product"]
        origin = node["origin"]
        headers = {**self.route(name, account, fixed), "Origin": origin, "X-Daydream": "4"}
        body = {}
        legal = info["legal"]
        if legal is not None:
            body["legal"] = {"issue": legal["digest"], "accepted": legal["agreementDigest"],
                             "informed": legal["privacyDigest"]}
        login = {**headers, "X-Loopback-Port": "34978", "Content-Type": "application/json"}
        if method == "internal":
            login["Sec-Daydream-Native"] = "1"
        path = "/client/login?mode=" + method
        pace()
        if method not in info["modes"]:
            _, raw = self.request(origin, path, 403, method="POST", headers=login,
                                  data=json.dumps(body), fixed=fixed)
            require(decode(raw).get("error") == "AUTH_METHOD_DISABLED", "unexpected login denial")
            return
        result, raw = self.request(origin, path, method="POST", headers=login,
                                   data=json.dumps(body), fixed=fixed)
        cookie = secure_cookie(result, f"__Host-ddh-{name}-pending")
        headers["Cookie"] = "; ".join(filter(None, (headers.get("Cookie"), cookie)))
        try:
            response = decode(raw)
            require(response["mode"] == method, "login method changed")
            url = response["authorize"]
            path = urlsplit(url).path
            approval = node["approval"]
            require(url == approval + path and re.fullmatch(r"/_ddh/start/[A-Za-z0-9_-]{43}", path),
                    "unexpected login origin or ticket")
            if method == "internal":
                proof = response["nativeProof"]
                require(TOKEN.fullmatch(proof), "missing native interaction proof")
                data = json.dumps({"method": "GET", "path": path, "headers": []},
                                  separators=(",", ":")).encode() + b"\n"
                interaction = {**headers, "Content-Type": "application/octet-stream"}

                def start(expected):
                    return self.request(origin, "/client/identity", expected, method="POST",
                                        headers=interaction, data=data, fixed=fixed)[1]

                start(403)
                interaction["X-Hotel-Interaction"] = proof
                result = identity_reply(start(200))
            else:
                require("nativeProof" not in response, "unexpected native interaction proof")
                # The system browser has its own network path. Do not send it
                # account routing headers, product cookies or the chosen proxy.
                result, _ = self.request(approval, path, 303, browser=True)
            check_redirect(result, node, response["nativeState"], info["nativeClient"])
        finally:
            # Never follow the authorization redirect or submit credentials.
            _, logout = self.request(origin, "/client/logout", method="POST", headers=headers, fixed=fixed)
            require(decode(logout).get("signedOut") is True, "anonymous login cancellation failed")
        if method == "internal":
            start(403)

    def check_info(self, node, info, modes, policy, receipt, check_site):
        name = node["product"]
        require(info["instance"] == node["hotel"] and info["product"] == name
                and info["publicOrigin"] == node["origin"] and info["approvalOrigin"] == node["approval"]
                and info.get("communityOrigin") == node.get("community")
                and info["publicPath"] == node["path"] and info["native"] is True
                and info["nativeIssuer"] == node["approval"] + "/auth/v1/"
                and isinstance(info["nativeClient"], str) and 0 < len(info["nativeClient"]) <= 128
                and info["modes"] == info["nativeModes"] == modes and info["authenticated"] is False
                and type(info["loginRevision"]) is int and info["loginRevision"] == policy["loginRevision"]
                and info["hasAccounts"] is False, f"{name}: mismatched product, instance or sign-in policy")
        if receipt:
            require(info["version"] == receipt["version"] and info["channel"] == receipt["channel"],
                    "unexpected release identity")
        if node["runtime"] == "off":
            require("architecture" not in info, f"{name}: Web is still enabled")
        else:
            require(info.get("architecture") == node["runtime"] and info.get("site") == node["site"],
                    f"{name}: unexpected Web deployment")
            if check_site:
                check_site(name, info)

    def check_web(self, node, modes, policy, receipt, check_site):
        name, origin = node["product"], node["origin"]
        if node["runtime"] == "off":
            prefix = f"/{name}/" if self.shared else "/"
            for path in ("", "index.html", "device/worker.js", "device/device.js"):
                self.request(origin, prefix + path, 404)
            return
        root = node["path"]
        index = self.request(origin, root)[1]
        require(f'data-product="{name}"'.encode() in index, "incorrect website product")
        browser_info = decode(self.request(origin, root + "client/info")[1])
        self.check_info(node, browser_info, modes, policy, receipt, check_site)
        self.check_web_route(node, browser_info)
        assets = set(self.check_asset(node, "device/device.js", receipt))
        assets.update(["device/device_bg.wasm", "device/worker.js", "device/program.worker.js"])
        if name in ("traveler", "studio"):
            assets.add("device/StudioWorker.js")
        if node["runtime"] == "browser":
            assets.update(["device/browser.worker.js", "browser-shell.js"])
        if receipt:
            require(hashlib.sha256(index).hexdigest() == receipt["files"][name + "/index.html"],
                    f"{name}: HTML release mismatch")
            for item in receipt["files"]:
                product, _, path = item.partition("/")
                if product == name and re.fullmatch(ROUTES["ASSET"], path) and path != "device/device.js":
                    assets.add(path)
        for path in sorted(assets):
            self.check_asset(node, path, receipt)

    def check_guards(self, node, fixed):
        name, origin = node["product"], node["origin"]
        headers = self.route(name, fixed=fixed)
        if self.gateway_key:
            self.request(origin, "/client/info", 403, headers=headers, fixed=fixed, authenticate=False)
        if not self.profile:
            self.request(origin, "/client/info", 403, fixed=fixed,
                         headers={**headers, "X-Hotel-Product": "unknown"})
            if self.shared and not fixed:
                self.request(origin, "/client/info", 403)
                if self.spec["routeCookies"]:
                    self.request(origin, "/client/info", 403, headers={"X-Hotel-Product": name})
                    self.request(origin, "/client/info", 403, headers={
                        "X-Hotel-Product": name, "Cookie": headers["Cookie"] + "; " + headers["Cookie"],
                    })
            else:
                other = next(p for p in self.nodes if p != name)
                self.request(origin, "/client/info", 403, headers={"X-Hotel-Product": other}, fixed=fixed)
        for path in ("/private/status", "/ready", "/v2"):
            self.request(origin, path, 404, headers=headers, fixed=fixed)

    def run(self, receipt=None, require_published=False, policy=None, check_site=None):
        if policy is None:
            policy = ROUTES["hotel_policy"](self.spec)
        require(policy["id"] == self.spec["hotel"] and type(policy["loginRevision"]) is int
                and policy["loginRevision"] >= 0 and policy["modes"]
                and set(policy["modes"]) <= {"internal", "external"}
                and len(set(policy["modes"])) == len(policy["modes"]), "invalid hotel login policy")
        published = True
        for name, node in self.nodes.items():
            if self.profile and self.profile["product"] != name:
                continue
            modes = [m for m in node["methods"] if m in policy["modes"]]
            require(modes or name != "admin", "no active administrator login method")
            listeners = [None, name] if name in self.product_ports else [None]
            for fixed in listeners:
                self.check_guards(node, fixed)
                count = 1 if fixed or self.profile else max(1, len(self.spec["routeCookies"]))
                for account in range(count):
                    route = self.route(name, account, fixed)
                    info = decode(self.request(node["origin"], "/client/info", headers=route, fixed=fixed)[1])
                    self.check_info(node, info, modes, policy, receipt, check_site)
                    label = f"{name} fixed" if fixed else f"{name} route {account+1}"
                    if info["legal"] is None and name != "admin":
                        published = False
                        print(label, "routing OK, login needs published hotel terms")
                        continue
                    for method in ("external", "internal"):
                        self.login(node, info, method, account, fixed=fixed)
                        print(label, method, "anonymous start and cancellation OK" if method in modes
                              else "disabled by current login policy")
            if not self.profile:
                self.check_web(node, modes, policy, receipt, check_site)
        if not self.profile:
            approval = self.nodes["admin"]["approval"]
            if "community" in self.spec:
                self.request(self.spec["community"]["origin"], "/", 401)
            public_gateway = any("external" in n["methods"] or n["runtime"] != "off"
                                 for n in self.nodes.values())
            if self.shared or public_gateway:
                self.request(approval, "/private/grant", 404)
                self.request(approval, "/auth/v1/oidc/token", 403 if public_gateway else 404)
        require(published or not require_published, "publish terms before testing all three products")


def arguments(cli):
    cli.add_argument("--edge-ca", type=Path, help="CA bundle for HTTPS only")
    cli.add_argument("--public", action="store_true", help="also use the real public HTTPS origins")
    cli.add_argument("--accounts", type=Path, help="private list of public native routes to check")
    cli.add_argument("--require-published", action="store_true")


def verify(args, config, policy, receipt, health, check_site, *, local_port=None, product_ports=None,
           gateway_key=None, leaf=None):
    nodes = ROUTES["installation"](config)
    check_receipt(receipt, nodes, health)
    require(check_site or all(n["runtime"] == "off" for n in nodes.values()),
            "missing independent Web settings")
    profiles = [None]
    if args.accounts:
        require(args.public, "--accounts requires --public")
        routes = private_settings(args.accounts)
        require(isinstance(routes, list) and 1 <= len(routes) <= 64, "invalid account route list")
        profiles = [account_route(config, nodes, row) for row in routes]
    if "gateway" in config:
        require(leaf is None and (args.public or not args.edge_ca), "no local HTTPS in gateway mode")
        local = None
    else:
        local = trust(args.edge_ca, leaf=leaf)
    public = trust(args.edge_ca) if args.public else None
    checks = dict(receipt=receipt, require_published=args.require_published,
                  policy=policy, check_site=check_site)
    label = "Local gateway HTTP (loopback)" if local is None else "Local HTTPS (loopback)"
    print(label, "checking")
    Probe(config, local, local_port=local_port, product_ports=product_ports,
          gateway_key=gateway_key).run(**checks)
    print(label, "OK")
    if public:
        for index, profile in enumerate(profiles, 1):
            route = f"native route {index}" if profile else "all products"
            print("Public HTTPS", route, "checking")
            Probe(config, public, public=True, account=profile).run(**checks)
            print("Public HTTPS", route, "OK")
    else:
        print("Public HTTPS not checked. Use --public to verify the actual destination.")
    print("No account login, callback, permission grant or business operation tested.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("config", type=Path)
    cli.add_argument("--root", type=Path, required=True, help="absolute private installation root")
    cli.add_argument("--site-settings", type=Path, help="private effective settings for enabled websites")
    arguments(cli)
    args = cli.parse_args()
    config = decode(args.config.read_bytes())
    nodes = ROUTES["installation"](config)
    check = site_checker(nodes, args.site_settings)
    key = ROUTES["gateway_key"](config) if "gateway" in config else None
    with installed(args.root) as receipt:
        verify(args, config, ROUTES["hotel_policy"](config), receipt, hotel_health(config), check,
               gateway_key=key)


if __name__ == "__main__":
    if sys.version_info < (3, 11):
        sys.exit("Python 3.11 or newer required")
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, RuntimeError, OSError,
            http.client.HTTPException) as exc:
        sys.exit(str(exc) if isinstance(exc, RuntimeError) else "invalid deployment or connection failure")
