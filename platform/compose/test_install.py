"""Offline installation tests. All keys, roles and certificates are disposable."""

import copy
import io
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import ssl
import subprocess
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

HERE = Path(__file__).resolve().parent
INIT = runpy.run_path(str(HERE / "init.py"))
VERIFY = runpy.run_path(str(HERE / "verify.py"))
RUNTIME = runpy.run_path(str(HERE / "runtime.py"))
RT = INIT["ROUTES"]
INSTANCE = str(uuid.uuid4())
DEFAULTS = dict(DDH_SITE_MODE="direct", DDH_PUBLIC_PORT="18443", DDH_DOMAIN="localhost")


def configuration(**overrides):
    return INIT["configuration"]({**DEFAULTS, **overrides}, INSTANCE)


class Installation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.artifact = self.root / "artifact"
        self.artifact.mkdir()
        self.mounts = set()
        for name in INIT["OWNERS"]:
            folder = self.root / name
            folder.mkdir()
            self.mounts.add(str(folder))
        self.state = INIT["install"].__globals__
        self.key = self.root / "gateway.key"
        self.ca = self.root / "public.crt"
        clean = {k: v for k, v in os.environ.items() if not k.startswith("DDH_")}
        for mock in (patch.dict(self.state, ROOT=self.root, ARTIFACT=self.artifact, CHANNEL_CA=self.ca,
                                GATEWAY_KEY=str(self.key.resolve())),
                     patch.object(os, "chown", create=True), patch.object(os, "chmod"),
                     patch.dict(os.environ, clean, clear=True)):
            mock.start()
            self.addCleanup(mock.stop)
        for name in RT["PRODUCTS"]:
            path = self.artifact / name / "device"
            path.mkdir(parents=True)
            (path / "device.js").write_text("export const wasm = true;")
        self.receipt(list(RT["PRODUCTS"]))

    def receipt(self, products):
        (self.artifact / "RECEIPT").write_text(json.dumps({"web": products, "files": {}}))

    def config(self, role):
        return json.loads((self.root / role / (role + ".json")).read_bytes())

    def read(self, role, name):
        return (self.root / role / name).read_bytes()

    def gateway(self, *, fixed=False):
        with os.fdopen(os.open(self.key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
            f.write(secrets.token_hex(32).encode() + b"\n")
        env = dict(DDH_GATEWAY="shared", DDH_GATEWAY_PORT="26901",
                   DDH_DOMAIN="hotel.example.test", DDH_PUBLIC_PORT="443")
        if fixed:
            env.update(DDH_SITE_MODE="single-origin", DDH_GATEWAY="products",
                       DDH_TRAVELER_GATEWAY_PORT="26902", DDH_STUDIO_GATEWAY_PORT="26903",
                       DDH_ADMIN_GATEWAY_PORT="26904")
        return env

    def provision(self, **options):
        os.environ.update(DEFAULTS, **options)
        self.plan, self.nodes = configuration(**options)
        self.edge = INIT["prepare_edge"](self.plan, self.nodes)
        with patch("builtins.print"):
            INIT["install"](self.plan, self.nodes, self.edge, self.mounts)
        self.identity = self.config("identity")
        self.clients = {c["id"]: c["redirect_uris"] for c in
                        json.loads((self.root / "auth/bootstrap/clients.json").read_bytes())}
        self.provider = tomllib.loads((self.root / "auth/config.toml").read_text(encoding="utf8"))

    def test_default_external_and_no_site_even_with_all_archives(self):
        self.provision()
        explicit = dict(DDH_PORT="18443", DDH_ROUTE_COOKIES="", DDH_WEB_ISOLATED_EXTENSION="")
        for role in RT["PRODUCTS"]:
            explicit["DDH_" + role.upper() + "_LOGIN"] = "external"
            explicit["DDH_" + role.upper() + "_WEB"] = "off"
        self.assertEqual(configuration(**explicit), (self.plan, self.nodes))
        self.assertEqual(self.config("hotel")["HOTEL_INITIAL_LOGIN_MODES"], "external")
        self.assertEqual(len(list((self.root / "identity").iterdir())), 1)
        self.assertEqual(len(self.clients), 3)
        self.assertEqual(self.provider["server"]["pub_url"], "auth.localhost:18443")
        self.assertEqual(self.provider["server"]["listen_address"], "127.0.0.1")
        self.assertNotIn("device/", self.edge)
        self.assertNotIn("location = /client/identity ", self.edge)
        self.assertNotIn("127.0.0.1:8080", self.edge)
        for role in RT["PRODUCTS"]:
            env = self.config(role)
            self.assertEqual(env["PUBLIC_ORIGIN"], f"https://{role}.localhost:18443")
            self.assertEqual(env["AUTH_METHODS"], "external")
            self.assertEqual(env["OIDC_NATIVE_CLIENT"], "ddh-native-" + role)
            self.assertEqual(env["OIDC_ISSUER"], "https://auth.localhost:18443/auth/v1/")
            self.assertEqual(self.clients["ddh-native-" + role], ["http://127.0.0.1/client/callback"])
            self.assertNotIn("OIDC_CLIENT", env)
            self.assertNotIn("ENABLE_WEB", env)
            self.assertNotIn("IDENTITY_WEB_CALLBACK_" + role.upper(), self.identity)
        self.assertEqual((self.root / "files/daydream.volume").read_text(), INSTANCE)
        with patch.dict(self.state, read_installation_file=self.read):
            INIT["startup"](self.mounts)
        with self.assertRaisesRegex(SystemExit, "new empty"):
            INIT["install"](self.plan, self.nodes, self.edge, self.mounts)
        self.assertEqual(self.identity, self.config("identity"))

    def test_explicit_offline_site_switch_keeps_keys_and_can_resume(self):
        self.provision()
        state = INIT["install"].__globals__
        original = self.config("traveler")
        immutable = ("hotel/hotel.json", "auth/config.toml", "files/daydream.volume",
                     "pgdata/new-install", "builder/seed")
        saved = {f: (self.root / f).read_bytes() for f in immutable}
        # The fixture has no container Unix users. Keep the file semantics
        # separate from Docker's role-specific UID check.
        def read(role, name):
            return (self.root / role / name).read_bytes()

        def interrupted(role, name, data, **kwargs):
            if role == "identity":
                raise OSError("simulated interruption")
            INIT["save"](role, name, data, **kwargs)

        options = dict(DDH_SITE_MODE="direct", DDH_PUBLIC_PORT="18443", DDH_DOMAIN="localhost",
                       DDH_TRAVELER_WEB="browser")
        with patch.dict(state, read_installation_file=read), patch.dict(os.environ, options), patch("builtins.print"):
            INIT["update_sites"](self.mounts, False)
            self.assertEqual(original, self.config("traveler"))
            with patch.dict(state, save=interrupted), self.assertRaises(OSError):
                INIT["update_sites"](self.mounts, True)
            self.assertNotIn("proxy_pass", (self.root / "edge/sites.conf").read_text())
            INIT["update_sites"](self.mounts, True)
            self.assertEqual(self.config("traveler")["WEB_RUNTIME"], "browser")
            self.assertIn("IDENTITY_WEB_CALLBACK_TRAVELER", self.config("identity"))
            self.assertEqual(original["CLIENT_KEY"], self.config("traveler")["CLIENT_KEY"])
            os.environ["DDH_DOMAIN"] = "other.test"
            with self.assertRaises(SystemExit):
                INIT["update_sites"](self.mounts, True)
            os.environ.update(DDH_DOMAIN="localhost", DDH_TRAVELER_WEB="off")
            INIT["update_sites"](self.mounts, True)
        self.assertEqual(self.identity, self.config("identity"))
        self.assertEqual(original, self.config("traveler"))
        self.assertTrue(all((self.root / f).read_bytes() == saved[f] for f in immutable))

    def test_internal_login_can_be_provisioned_before_an_administrator_enables_it(self):
        self.provision(DDH_TRAVELER_WEB="browser")
        state = INIT["install"].__globals__
        traveler = self.config("traveler")
        admin = self.config("admin")
        saved = {f: (self.root / f).read_bytes() for f in (
            "hotel/hotel.json", "auth/config.toml", "auth/bootstrap/clients.json",
            "admin/admin.json", "studio/studio.json", "edge/key.pem", "files/daydream.volume",
        )}

        def read(role, name):
            return (self.root / role / name).read_bytes()

        def fail_once(role, name, data, **kwargs):
            if role == "identity" and name == "identity.json":
                raise OSError("interrupted before publishing the gateway")
            INIT["save"](role, name, data, **kwargs)

        env = dict(DDH_SITE_MODE="direct", DDH_PUBLIC_PORT="18443", DDH_DOMAIN="localhost",
                   DDH_TRAVELER_LOGIN="external,internal", DDH_TRAVELER_WEB="browser")
        with patch.dict(state, read_installation_file=read), patch.dict(os.environ, env), patch("builtins.print"):
            INIT["update_sites"](self.mounts, False, logins=True)
            self.assertEqual(self.config("traveler"), traveler)
            self.assertFalse((self.root / "identity/key.pem").exists())
            with self.assertRaises(SystemExit):
                INIT["update_sites"](self.mounts, False)
            with patch.dict(os.environ, DDH_TRAVELER_WEB="compatibility"), self.assertRaises(SystemExit):
                INIT["update_sites"](self.mounts, True, logins=True)
            with patch.dict(os.environ, DDH_TRAVELER_WEB_CAPABILITIES="dreams"), self.assertRaises(SystemExit):
                INIT["update_sites"](self.mounts, True, logins=True)
            with patch.dict(state, save=fail_once), self.assertRaises(OSError):
                INIT["update_sites"](self.mounts, True, logins=True)
            self.assertNotIn("proxy_pass", (self.root / "edge/sites.conf").read_text())
            self.assertFalse((self.root / "identity/key.pem").exists())
            INIT["update_sites"](self.mounts, True, logins=True)
            INIT["startup"](self.mounts)
            self.assertEqual(read("edge", "sites.conf").count(b"location = /client/identity "), 1)
            self.assertEqual(self.config("identity"), self.identity)
            self.assertEqual(self.config("traveler"), {**traveler, "AUTH_METHODS": "external,internal"})
            self.assertEqual(self.config("admin"), admin)
            self.assertEqual(self.config("hotel")["HOTEL_INITIAL_LOGIN_MODES"], "external")
            with patch.dict(os.environ, DDH_TRAVELER_LOGIN="internal"), self.assertRaises(SystemExit):
                INIT["update_sites"](self.mounts, True, logins=True)
            with patch.dict(os.environ, DDH_EDGE_CERT="mounted"), self.assertRaises(SystemExit):
                INIT["update_sites"](self.mounts, True, logins=True)
            INIT["update_sites"](self.mounts, True, logins=True)
            self.assertFalse((self.root / "identity/key.pem").exists())
            self.assertTrue(all((self.root / f).read_bytes() == content for f, content in saved.items()))

    def test_sites_and_logins_are_opted_in_per_product(self):
        hotels = [dict(instance=str(uuid.uuid4()), name="Second", entry="https://hotel-2.example.test",
                       site="https://studio-2.example.test/studio/")]
        self.provision(DDH_PUBLIC_PORT="443", DDH_DOMAIN="hotel.example.test",
                       DDH_STUDIO_LOGIN="external,internal",
                       DDH_TRAVELER_WEB="browser", DDH_STUDIO_WEB="compatibility",
                       DDH_STUDIO_WEB_SITE="universal", DDH_STUDIO_WEB_CAPABILITIES="studio",
                       DDH_STUDIO_WEB_HOTELS=json.dumps(hotels),
                       DDH_STUDIO_WEB_CONNECTION_POLICY=json.dumps(
                           dict(entry="https://studio.hotel.example.test", proxies=[],
                                cookies=["ddh_route"], headers=["X-Route-Group"])))
        self.assertEqual(self.config("hotel")["HOTEL_INITIAL_LOGIN_MODES"], "external,internal")
        self.assertEqual(self.provider["webauthn"]["rp_origin"], "https://auth.hotel.example.test:443")
        self.assertNotIn("ENABLE_WEB", self.config("admin"))
        self.assertNotIn("ddh-admin", self.clients)
        self.assertEqual(self.config("studio")["AUTH_METHODS"], "external,internal")
        self.assertEqual(self.config("studio")["WEB_CAPABILITIES"], "studio")
        self.assertEqual(json.loads(self.config("studio")["WEB_HOTELS"]), hotels)
        self.assertNotIn("WEB_HOTELS", self.config("traveler"))
        self.assertNotIn("WEB_HOTELS", self.config("admin"))
        self.assertEqual(self.config("studio")["WEB_CHANNEL_LOOPBACK_PORT"], "8443")
        self.assertEqual(self.config("studio")["WEB_CHANNEL_CA"], "/run/role/edge.crt")
        self.assertEqual((self.root / "studio/edge.crt").read_bytes(), (self.root / "edge/chain.pem").read_bytes())
        self.assertFalse((self.root / "studio/key.pem").exists())
        self.assertNotIn("WEB_CAPABILITIES", self.config("traveler"))
        self.assertEqual(self.config("traveler")["WEB_RUNTIME"], "browser")
        self.assertEqual(self.config("studio")["WEB_SITE"], "universal")
        for name in ("studio", "traveler"):
            uri = f"https://{name}.hotel.example.test/client/callback"
            self.assertEqual(self.identity["IDENTITY_WEB_CALLBACK_" + name.upper()], uri)
            self.assertEqual(self.clients["ddh-" + name], [uri])

    def test_single_origin_routing_by_itself_does_not_allow_internal_login(self):
        self.provision(DDH_SITE_MODE="single-origin", DDH_ROUTE_COOKIES="group-A,group-B")
        self.assertEqual(self.config("hotel")["HOTEL_INITIAL_LOGIN_MODES"], "external")
        self.assertFalse((self.root / "identity/key.pem").exists())
        self.assertNotIn("location = /client/identity ", self.edge)
        self.assertIn("/_ddh/start", self.edge)
        for product in RT["PRODUCTS"]:
            self.assertEqual(self.config(product)["AUTH_METHODS"], "external")

    def test_one_origin_internal_uses_only_one_outer_leaf(self):
        self.provision(DDH_SITE_MODE="single-origin", DDH_ROUTE_COOKIES="group-A,group-B",
                       DDH_TRAVELER_LOGIN="internal", DDH_STUDIO_LOGIN="internal", DDH_ADMIN_LOGIN="internal",
                       DDH_DOMAIN="hotel.example.test", DDH_PUBLIC_PORT="443")
        self.assertNotIn("/_ddh/start", self.edge)
        self.assertEqual(self.config("hotel")["HOTEL_INITIAL_LOGIN_MODES"], "internal")
        self.assertEqual(len({n["origin"] for n in self.nodes.values()}), 1)
        self.assertTrue(all(self.config(p)["AUTH_METHODS"] == "internal" for p in self.nodes))
        for op in ("identity", "privacy", "native-callback"):
            self.assertIn("location = /client/" + op + " ", self.edge)
        self.assertEqual(set(self.root.rglob("*.pem")), {self.root / "edge/key.pem", self.root / "edge/chain.pem"})
        chain, key = self.root / "edge/chain.pem", self.root / "edge/key.pem"
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(chain, key)

        def handshake(host):
            client = VERIFY["ENTRY"]["trust"](leaf=chain.read_bytes())
            inbound, outbound = ssl.MemoryBIO(), ssl.MemoryBIO()
            peer = client.wrap_bio(inbound, outbound, server_hostname=host)
            server = tls.wrap_bio(outbound, inbound, server_side=True)
            for _ in range(8):
                try:
                    peer.do_handshake()
                    server.do_handshake()
                    return
                except ssl.SSLWantReadError:
                    try:
                        server.do_handshake()
                    except ssl.SSLWantReadError:
                        pass
            self.fail("outer HTTPS handshake did not finish")

        handshake("hotel.example.test")
        with self.assertRaises(ssl.SSLCertVerificationError):
            handshake("other.example.test")
        with self.assertRaises(ssl.SSLError):
            tls.load_cert_chain(chain, chain)
        self.assertEqual(self.provider["webauthn"]["rp_id"], "hotel.example.test")

    @unittest.skipUnless(os.name == "posix", "Linux volume permissions")
    def test_private_volume_import_validates_format_and_never_overwrites(self):
        folder = self.root / "gateway-private"
        folder.mkdir()
        path = folder / "key"
        mounts = {str(folder)}
        secret = secrets.token_hex(32).encode()
        prepare = INIT["provision_gateway"]
        with patch.dict(prepare.__globals__, GATEWAY_KEY=str(path)):
            with self.assertRaises(SystemExit):
                prepare(io.BytesIO(secret), set())
            for raw in (secret[:-1], secret + b"1", b"X" * 64, secret + b"\n\n", secret + b"\nmore"):
                with self.assertRaises(SystemExit):
                    prepare(io.BytesIO(raw), mounts)
                self.assertFalse(path.exists())
            prepare(io.BytesIO(secret + b"\r\n"), mounts)
            self.assertEqual(path.stat().st_mode & 0o777, 0o400)
            spec = {"gateway": {"keyFile": str(path)}}
            self.assertEqual(RT["gateway_key"](spec).encode(), secret)
            with self.assertRaises(SystemExit):
                prepare(io.BytesIO(secrets.token_hex(32).encode()), mounts)
            self.assertEqual(path.read_bytes(), secret)

    def test_gateway_owns_only_the_filtered_http_listener(self):
        env = self.gateway()
        with patch.dict(self.state, local_certificate=None):
            self.provision(**env, DDH_ADMIN_LOGIN="external,internal",
                           DDH_TRAVELER_WEB="browser", DDH_STUDIO_WEB="compatibility",
                           DDH_STUDIO_WEB_CONNECTION_POLICY=json.dumps({
                               "entry": "https://studio.hotel.example.test",
                               "proxies": ["https://proxy.example.test"], "headers": ["X-Route-Group"],
                           }))
        self.assertEqual(INIT["published_ports"](env), {18080: 26901})
        self.assertEqual(set(re.findall(r"listen (\d+)", self.edge)), {"18080"})
        self.assertFalse(list(self.root.rglob("*.pem")))
        self.assertNotIn(b"ssl_", self.read("edge", "nginx.conf"))
        self.assertNotIn(" listen 8443", self.edge)
        for port in (3000, 4920, 5432, 8080):
            self.assertNotIn("127.0.0.1:" + str(port), self.edge)
        self.assertEqual(self.provider["server"]["pub_url"], "auth.hotel.example.test")
        self.assertEqual(self.provider["webauthn"]["rp_origin"], "https://auth.hotel.example.test:443")
        self.assertEqual(self.identity["IDENTITY_ORIGIN"], "https://auth.hotel.example.test")
        self.assertNotIn("WEB_CHANNEL_PUBLIC", self.config("admin"))
        for p in ("studio", "traveler"):
            self.assertEqual(self.config(p)["WEB_CHANNEL_PUBLIC"], "1")
            self.assertNotIn("WEB_CHANNEL_LOOPBACK_PORT", self.config(p))
            self.assertNotIn("WEB_CHANNEL_CA", self.config(p))
        for p in RT["PRODUCTS"]:
            self.assertEqual(self.config(p)["PUBLIC_ORIGIN"], f"https://{p}.hotel.example.test")
            self.assertEqual(self.config(p)["OIDC_ISSUER"], "https://auth.hotel.example.test/auth/v1/")
        key = self.key.read_bytes().strip()
        copies = [p.relative_to(self.root).as_posix() for p in self.root.rglob("*")
                  if p.is_file() and key in p.read_bytes()]
        self.assertCountEqual(copies, ["gateway.key", "edge/sites.conf"])
        with patch.dict(self.state, read_installation_file=self.read):
            INIT["startup"](self.mounts)
            for changed in ({"DDH_DOMAIN": "changed.example.test"}, {"DDH_TRAVELER_WEB": "off"},
                            {"DDH_STUDIO_WEB_CONNECTION_POLICY": ""}, {"DDH_ADMIN_LOGIN": "external"},
                            {"DDH_GATEWAY": ""}):
                with self.subTest(changed=next(iter(changed))), patch.dict(os.environ, changed), \
                        self.assertRaises(SystemExit):
                    INIT["startup"](self.mounts)
            with patch.dict(os.environ, DDH_GATEWAY=""), self.assertRaises(SystemExit):
                INIT["update_sites"](self.mounts, True)
            self.key.write_bytes(secrets.token_hex(32).encode())
            with self.assertRaises(SystemExit):
                INIT["startup"](self.mounts)
            with self.assertRaises(SystemExit):
                INIT["update_sites"](self.mounts, True, logins=True)
            with patch("builtins.print"):
                INIT["update_sites"](self.mounts, True)
            INIT["startup"](self.mounts)
            self.assertFalse(key in self.read("edge", "sites.conf"))
            (self.root / "edge/key.pem").write_bytes(b"unexpected")
            with self.assertRaises(SystemExit):
                INIT["startup"](self.mounts)

    def test_fixed_ports_close_together_on_interruption(self):
        env = self.gateway(fixed=True)
        self.provision(**env, DDH_ROUTE_COOKIES="north,south")
        self.assertEqual(INIT["published_ports"](env), {18080: 26901, 18081: 26902, 18082: 26903, 18083: 26904})
        self.assertEqual(self.config("hotel")["HOTEL_INITIAL_LOGIN_MODES"], "external")
        self.assertEqual(self.identity["IDENTITY_ORIGIN"], "https://hotel.example.test")
        self.assertFalse(list(self.root.rglob("*.pem")))

        def fail_after_close(role, name, data, **kwargs):
            if role == "traveler":
                raise OSError("interrupted")
            INIT["save"](role, name, data, **kwargs)

        with patch.dict(self.state, read_installation_file=self.read), patch("builtins.print"):
            INIT["startup"](self.mounts)
            with patch.dict(os.environ, DDH_GATEWAY="shared"), self.assertRaises(SystemExit):
                INIT["update_sites"](self.mounts, False)
            os.environ["DDH_ADMIN_LOGIN"] = "external,internal"
            with patch.dict(self.state, save=fail_after_close), self.assertRaises(OSError):
                INIT["update_sites"](self.mounts, True, logins=True)
            closed = self.read("edge", "sites.conf")
            self.assertNotIn(b"proxy_pass", closed)
            self.assertNotIn(b"8443", closed)
            for target in INIT["published_ports"](env):
                self.assertIn(f"listen {target} default_server".encode(), closed)
            with self.assertRaises(SystemExit):
                INIT["startup"](self.mounts)
            INIT["update_sites"](self.mounts, True, logins=True)
            INIT["startup"](self.mounts)
            self.assertEqual(self.config("admin")["AUTH_METHODS"], "external,internal")
            self.assertEqual(self.config("hotel")["HOTEL_INITIAL_LOGIN_MODES"], "external")
            self.assertFalse(list(self.root.rglob("*.pem")))

    def test_gateway_rejects_bad_ports_or_key_before_installation(self):
        env = self.gateway(fixed=True)
        for changes in (dict(DDH_GATEWAY="automatic"), dict(DDH_SITE_MODE="direct"),
                        dict(DDH_EDGE_CERT="mounted"), dict(DDH_GATEWAY_PORT="0"),
                        dict(DDH_STUDIO_GATEWAY_PORT="26902"), dict(DDH_ADMIN_GATEWAY_PORT="65536"),
                        dict(DDH_GATEWAY_PORT="192.0.2.7:1234"), dict(DDH_GATEWAY_PORT="20001-20002")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                configuration(**{**env, **changes})
        for data in (b"", b"abc", b"0" * 65, b"A" * 64, b"0" * 64 + b"\n\n"):
            self.key.write_bytes(data)
            with self.assertRaises(ValueError):
                INIT["prepare_edge"](*configuration(**env))
        self.key.unlink()
        with self.assertRaises(OSError):
            INIT["prepare_edge"](*configuration(**env))
        self.assertTrue(all(not list((self.root / n).iterdir()) for n in INIT["OWNERS"]))

    def test_external_ca_only_applies_to_matching_public_web_entry(self):
        env = self.gateway()
        INIT["local_certificate"]({"traveler.hotel.example.test"})
        self.ca.write_bytes(self.read("edge", "chain.pem"))
        for name in ("chain.pem", "key.pem"):
            (self.root / "edge" / name).unlink()
        self.provision(**env, DDH_WEB_CA="mounted", DDH_TRAVELER_WEB="compatibility",
                       DDH_STUDIO_WEB="browser",
                       DDH_STUDIO_WEB_CONNECTION_POLICY='{"entry":"https://other.example.test"}')
        self.assertEqual(self.config("traveler")["WEB_CHANNEL_CA"], "/run/role/edge.crt")
        self.assertEqual(self.read("traveler", "edge.crt"), INIT["channel_ca"](self.ca).encode())
        for p in ("studio", "admin"):
            self.assertNotIn("WEB_CHANNEL_CA", self.config(p))
            self.assertFalse((self.root / p / "edge.crt").exists())
        self.assertFalse(list(self.root.rglob("*.pem")))

    def test_mounted_outer_certificate_keeps_private_keys_out_of_role_volumes(self):
        self.provision(DDH_EDGE_CERT="mounted", DDH_ADMIN_LOGIN="internal", DDH_STUDIO_WEB="browser",
                       DDH_STUDIO_WEB_CONNECTION_POLICY='{"entry":"https://studio.localhost:18443"}')
        self.assertIn(b"/run/edge-tls/key.pem", self.read("edge", "nginx.conf"))
        self.assertEqual(self.config("studio")["WEB_CHANNEL_LOOPBACK_PORT"], "8443")
        self.assertNotIn("WEB_CHANNEL_PUBLIC", self.config("studio"))
        self.assertNotIn("WEB_CHANNEL_CA", self.config("studio"))
        self.assertFalse(list(self.root.rglob("*.pem")))
        with patch.dict(self.state, read_installation_file=self.read):
            INIT["startup"](self.mounts)
            with patch.dict(os.environ, DDH_EDGE_CERT=""), self.assertRaises(SystemExit):
                INIT["startup"](self.mounts)

    def test_single_origin_sites_require_isolated_browser_context(self):
        self.provision(DDH_SITE_MODE="single-origin", DDH_ADMIN_WEB="browser",
                       DDH_WEB_ISOLATED_EXTENSION="firefox-container")
        self.assertEqual(self.identity["WEB_ISOLATED_EXTENSION"], "firefox-container")
        self.assertEqual(self.identity["IDENTITY_WEB_CALLBACK_ADMIN"],
                         "https://localhost:18443/admin/client/callback")
        self.assertEqual(self.config("admin")["PUBLIC_PATH"], "/admin/")
        self.assertNotIn("WEB_ISOLATED_EXTENSION", self.config("studio"))
        self.assertIn("/_ddh/start", self.edge)
        self.assertNotIn("WEB_CONNECTION_POLICY", self.config("admin"))

    def test_required_labels_provision_only_the_web_account_channel(self):
        self.provision(DDH_SITE_MODE="single-origin", DDH_ROUTE_COOKIES="blue,green",
                       DDH_WEB_ISOLATED_EXTENSION="firefox-container",
                       DDH_TRAVELER_WEB="compatibility", DDH_STUDIO_WEB="browser")
        for product in ("traveler", "studio"):
            client = self.config(product)
            self.assertEqual(json.loads(client["WEB_CONNECTION_POLICY"]),
                             dict(entry=client["PUBLIC_ORIGIN"], headers=[], proxies=[], cookies=["ddh_route"]))
            self.assertEqual(client["WEB_CHANNEL_LOOPBACK_PORT"], "8443")
            self.assertEqual(client["WEB_CHANNEL_CA"], "/run/role/edge.crt")
            self.assertNotIn("WEB_CAPABILITIES", client)
        self.assertNotIn("WEB_CONNECTION_POLICY", self.config("admin"))
        self.assertNotIn("WEB_CHANNEL_LOOPBACK_PORT", self.config("admin"))
        _, nodes = configuration(
            DDH_SITE_MODE="single-origin", DDH_ROUTE_COOKIES="blue,green",
            DDH_WEB_ISOLATED_EXTENSION="firefox-container", DDH_ADMIN_WEB="compatibility",
            DDH_ADMIN_WEB_CONNECTION_POLICY='{"entry":"https://other.example.test"}',
        )
        self.assertEqual(json.loads(nodes["admin"]["WEB_CONNECTION_POLICY"])["cookies"], [])

    def test_all_web_combinations(self):
        for product in RT["PRODUCTS"]:
            for kind in ("browser", "compatibility"):
                for site in ("hotel", "universal"):
                    prefix = "DDH_" + product.upper() + "_WEB"
                    plan, nodes = configuration(**{prefix: kind, prefix + "_SITE": site})
                    self.assertEqual((nodes[product]["runtime"], nodes[product]["site"]), (kind, site))
                    config = INIT["prepare_edge"](plan, nodes)
                    self.assertEqual(config.count("index\\.html$"), 1)
                    self.assertEqual("/browser-worker" in config, kind == "browser")
                    self.assertEqual("client/versions" in config, product == "traveler")

    def test_community_only_reaches_the_optional_studio_portal(self):
        state = INIT["install"].__globals__
        (self.root / "forge").mkdir()
        self.mounts.add(str(self.root / "forge"))
        with patch.dict(state["OWNERS"], forge=1000):
            self.provision(DDH_FORGEJO="1", DDH_FORGEJO_UI_DOMAIN="code.example.test",
                           DDH_FORGEJO_WEB="1", DDH_STUDIO_WEB="compatibility")
        self.assertIn("127.0.0.1:4942", self.edge)
        self.assertNotIn("127.0.0.1:3000", self.edge)
        self.assertEqual(self.edge.count("community-open"), 1)
        self.assertEqual(self.config("studio")["FORGEJO_WEB_BIND"], "127.0.0.1:4942")
        self.assertNotIn("ENABLE_FORGEJO_WEB", self.config("traveler"))
        self.assertEqual(self.config("hotel")["FORGEJO_UI_ORIGIN"], "https://code.example.test:18443")
        self.assertNotIn("FORGEJO_UI_ORIGIN", self.config("builder"))
        self.assertEqual(self.config("hotel")["FORGEJO_ENDPOINT"], "http://127.0.0.1:3000")
        self.assertFalse((self.root / "hotel/key.pem").exists())
        with self.assertRaises(ValueError):
            INIT["channel_ca"](self.root / "edge/key.pem")

    def test_native_only_community_has_no_public_site_or_separate_certificate(self):
        (self.root / "forge").mkdir()
        self.mounts.add(str(self.root / "forge"))
        with patch.dict(self.state["OWNERS"], forge=1000):
            self.provision(**self.gateway(), DDH_SITE_MODE="single-origin",
                           DDH_STUDIO_LOGIN="internal", DDH_FORGEJO="1",
                           DDH_FORGEJO_UI_DOMAIN="code.example.test")
        self.assertFalse(list(self.root.rglob("*.pem")))
        self.assertNotIn("code.example.test", self.edge)
        self.assertNotIn("127.0.0.1:3000", self.edge)
        self.assertNotIn("ENABLE_FORGEJO_WEB", self.config("hotel"))
        self.assertNotIn("ENABLE_WEB", self.config("studio"))
        ini = self.read("forge", "app.ini")
        for setting in (b"HTTP_ADDR = 127.0.0.1", b"PROTOCOL = http",
                        b"ROOT_URL = https://code.example.test/", b"DISABLE_SSH = true"):
            self.assertTrue(setting in ini)

    def test_connections_only_accept_bounded_public_names_and_origins(self):
        cfg = dict(DDH_SITE_MODE="single-origin", DDH_ROUTE_COOKIES="blue,green",
                   DDH_WEB_ISOLATED_EXTENSION="firefox-container", DDH_ADMIN_WEB="compatibility")
        with self.assertRaisesRegex(ValueError, "ddh_route"):
            configuration(**cfg, DDH_ADMIN_WEB_CONNECTION_POLICY='{"entry":"https://localhost:18443"}')
        policy = dict(entry="https://localhost:18443/", cookies=["ddh_route"])
        _, nodes = configuration(**cfg, DDH_ADMIN_WEB_CONNECTION_POLICY=json.dumps(policy))
        self.assertEqual(json.loads(nodes["admin"]["WEB_CONNECTION_POLICY"])["cookies"], ["ddh_route"])
        entry = "https://stay.example.test"
        policy = INIT["connection_policy"]
        self.assertEqual(json.loads(policy(json.dumps({"entry": entry + "/"}))),
                         dict(entry=entry, headers=[], proxies=[], cookies=[]))
        valid = dict(entry=entry, proxies=["https://[::1]:9443", "http://127.0.0.1:9123"],
                     headers=["X-Route-Group", "X-Hotel-Product"], cookies=["ddh_route"])
        self.assertEqual(json.loads(policy(json.dumps(valid))), valid)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            policy('{"entry":"https://first.example.test","entry":"https://second.example.test"}')
        for item in (
                dict(entry="http://stay.example.test"), dict(entry="http://127.0.0.1"),
                dict(entry=entry + "/route"),
                dict(proxies=["https://proxy@hotel.test"]), dict(proxies=["http://proxy.example.test"]),
                dict(headers=["x-Daydream-other"]), dict(headers=["X-R", "x-r"]),
                dict(headers=["X-Forwarded-Host"]), dict(headers=["Authorization"]),
                dict(cookies=["__Host-ddh-traveler-visit"]), dict(cookies=["session"]),
                dict(cookies=["aa", "aa"]), dict(cookies=["route=person"]),
                dict(cookies=[f"c{i}" for i in range(33)])):
            with self.subTest(item=item), self.assertRaises(ValueError):
                policy(json.dumps({**valid, **item}))

    def test_universal_hotel_list_pins_current_and_other_entries(self):
        current = dict(instance=INSTANCE, entry="https://studio.localhost:18443",
                       site="https://studio.localhost:18443/", name="Home")
        other = dict(instance=str(uuid.uuid4()), entry="https://edge.hotel.test",
                     site="https://web.hotel.test/studio/", name="Away")
        env = dict(DDH_STUDIO_WEB="compatibility", DDH_STUDIO_WEB_SITE="universal")
        _, nodes = configuration(**env, DDH_STUDIO_WEB_HOTELS=json.dumps([current, other]))
        self.assertEqual(json.loads(nodes["studio"]["WEB_HOTELS"]), [current, other])
        for item in (dict(entry=current["entry"]), dict(site=current["site"]),
                     dict(site="https://studio.localhost:12345/other/"),
                     dict(instance=INSTANCE), dict(site="https://web.hotel.test/studio"),
                     dict(name="名" * 256), dict(site="https://web.hotel.test/" + "a" * 159 + "/"),
                     dict(site="https://web.hotel.test/not/?a=1"), dict(entry="http://127.0.0.1")):
            with self.subTest(item=item), self.assertRaises(ValueError):
                configuration(**env, DDH_STUDIO_WEB_HOTELS=json.dumps([{**other, **item}]))
        with self.assertRaises(ValueError):
            configuration(**env, DDH_STUDIO_WEB_HOTELS=json.dumps([current, current]))
        with self.assertRaises(ValueError):
            configuration(DDH_STUDIO_WEB="browser", DDH_STUDIO_WEB_HOTELS=json.dumps([other]))

    def test_directory_capacity_includes_the_automatic_current_hotel(self):
        env = dict(DDH_TRAVELER_WEB="browser", DDH_TRAVELER_WEB_SITE="universal")
        current = dict(instance=INSTANCE, entry="https://traveler.localhost:18443",
                       site="https://traveler.localhost:18443/", name="Home")
        guests = [dict(instance=str(uuid.uuid4()), entry=f"https://edge{i}.example.test",
                       site=f"https://stay{i}.example.test/", name="客" * 255) for i in range(64)]
        for valid in (guests[:63], [current, *guests[:63]]):
            _, nodes = configuration(**env, DDH_TRAVELER_WEB_HOTELS=json.dumps(valid))
            self.assertEqual(json.loads(nodes["traveler"]["WEB_HOTELS"]), valid)
        with self.assertRaises(ValueError):
            configuration(**env, DDH_TRAVELER_WEB_HOTELS=json.dumps(guests))

    def test_missing_asset_and_unapproved_settings_stop_before_provisioning(self):
        self.receipt([])
        with self.assertRaisesRegex(ValueError, "artifact"):
            INIT["prepare_edge"](*configuration(DDH_ADMIN_WEB="browser"))
        self.assertTrue(all(not list((self.root / n).iterdir()) for n in INIT["OWNERS"]))
        for kwargs in [
            dict(DDH_SITE_MODE="single-origin", DDH_TRAVELER_WEB="browser"),
            dict(DDH_ROUTE_COOKIES="hotel"),
            dict(DDH_SITE_MODE="single-origin", DDH_ROUTE_COOKIES="A,A"),
            dict(DDH_SITE_MODE="single-origin", DDH_ROUTE_COOKIES="A,$host"),
            dict(DDH_ADMIN_LOGIN="internal,internal"),
            dict(DDH_ADMIN_WEB="yes"), dict(DDH_ADMIN_WEB_CAPABILITIES="admin"),
            dict(DDH_ADMIN_WEB="compatibility", DDH_ADMIN_WEB_CAPABILITIES="admin,administration"),
            dict(DDH_ADMIN_WEB="browser", DDH_ADMIN_WEB_CAPABILITIES="studio,studio"),
            dict(DDH_DOMAIN="bad;host"), dict(DDH_PUBLIC_PORT="65536"),
            dict(DDH_TRAVELER_WEB="browser", DDH_TRAVELER_WEB_CONNECTION_POLICY="{}"),
            dict(DDH_SITE_MODE="tunnel"),
            dict(DDH_FORGEJO="1", DDH_FORGEJO_WEB="1"),
            dict(DDH_FORGEJO="1", DDH_FORGEJO_UI_DOMAIN="code.localhost"),
            dict(DDH_FORGEJO="1", DDH_FORGEJO_UI_DOMAIN="code.example.test", DDH_FORGEJO_WEB="1"),
            dict(DDH_FORGEJO="1", DDH_FORGEJO_UI_DOMAIN="auth.hotel.example.test", DDH_DOMAIN="hotel.example.test"),
        ]:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                configuration(**kwargs)


class DeploymentChecks(unittest.TestCase):
    def test_health_uses_live_policy_and_private_identity_status(self):
        config = dict(HOTEL_ID=INSTANCE, HOTEL_ENTRY="http://127.0.0.1:4920",
                      AUTH_METHODS="external,internal", PUBLIC_ORIGIN="https://admin.hotel.example.test",
                      OIDC_ISSUER="https://auth.hotel.example.test/auth/v1/", OIDC_NATIVE_CLIENT="ddh-native-admin")
        info = dict(instance=INSTANCE, product="admin", publicOrigin=config["PUBLIC_ORIGIN"], publicPath="/",
                    native=True, nativeClient=config["OIDC_NATIVE_CLIENT"], nativeIssuer=config["OIDC_ISSUER"],
                    approvalOrigin="https://auth.hotel.example.test", modes=["external"],
                    nativeModes=["external"], loginRevision=3)
        policy = dict(modes=["external"], loginRevision=3)
        check = RUNTIME["check"]
        with patch.dict(check.__globals__, config=lambda _: config,
                        request=lambda url: policy if url.endswith("/ready") else info):
            check("admin")
            for fields in (dict(nativeModes=["external", "internal"]), dict(loginRevision=0),
                           dict(architecture="browser"), dict(nativeIssuer="https://other.example.test/auth/v1/"),
                           dict(nativeClient="ddh-native-studio"), dict(native=False)):
                with self.subTest(fields=fields), patch.dict(info, fields), self.assertRaises(SystemExit):
                    check("admin")
            with patch.dict(policy, modes=["internal"]), patch.dict(info, modes=["internal"], nativeModes=["internal"]):
                check("admin")

        origin = info["approvalOrigin"]
        identity = dict(IDENTITY_ORIGIN=origin, IDENTITY_UPSTREAM="http://127.0.0.1:8080")
        for role in RT["PRODUCTS"]:
            identity["IDENTITY_KEY_" + role.upper()] = role
        status = dict(origin=origin, visitKeyConfigured=True, privacyEntryConfigured=True)

        def request(url, headers):
            if url.endswith("/private/status"):
                return {**status, "product": headers["x-identity-key"]}
            self.assertEqual(headers, {"Host": origin[8:], "X-Forwarded-Proto": "https"})
            return {"issuer": config["OIDC_ISSUER"]}

        with patch.dict(check.__globals__, config=lambda _: identity, request=request):
            check("identity")
            for fields in (dict(visitKeyConfigured=False), dict(privacyEntryConfigured=False),
                           dict(origin="https://other.example.test"), dict(webCallback="unexpected")):
                with self.subTest(fields=fields), patch.dict(status, fields), self.assertRaises(SystemExit):
                    check("identity")

    def test_network_roles_stay_with_the_current_edge_after_restart(self):
        roles = {"edge": {"Id": "current", "HostConfig": {"NetworkMode": "project_default"}},
                 "compiler": {"HostConfig": {"NetworkMode": "none"}}}
        for name in (*RT["PRODUCTS"], "hotel", "identity", "builder", "postgres", "rauthy", "forgejo"):
            roles[name] = {"HostConfig": {"NetworkMode": "container:current"}}
        VERIFY["check_network"](roles, set(roles))
        for name, mode in (("edge", "host"), ("compiler", "container:current"),
                           ("identity", "container:previous"), ("forgejo", "project_default")):
            with self.subTest(role=name), patch.dict(roles[name]["HostConfig"], NetworkMode=mode):
                with self.assertRaises(RuntimeError):
                    VERIFY["check_network"](roles, set(roles))

    def test_running_web_settings_must_match_the_declared_limits(self):
        _, sites = configuration(
            DDH_ADMIN_WEB="compatibility", DDH_ADMIN_WEB_SITE="universal",
            DDH_ADMIN_WEB_CAPABILITIES="admin",
            DDH_ADMIN_WEB_CONNECTION_POLICY='{"entry":"https://admin.localhost:18443","headers":["X-Test"]}',
        )
        site = sites["admin"]
        origin = site["origin"]
        info = dict(connection=dict(entry=origin, headers=["x-test"], cookies=[], proxies=[]),
                    webCapabilities=["admin"], webIsolation="separate-origin",
                    hotels=[dict(instance=INSTANCE, name=origin, entry=origin, site=origin + "/")])
        check = VERIFY["check_web_settings"]
        check(site, info)
        for stale in (dict(connection={**info["connection"], "cookies": ["private"]}),
                      dict(webCapabilities=["admin", "devices"]), dict(hotels=[]),
                      dict(webIsolation="firefox-container")):
            with self.subTest(changed=next(iter(stale))), self.assertRaises(RuntimeError):
                check(site, {**info, **stale})
        _, sites = configuration(DDH_STUDIO_WEB="compatibility", DDH_ADMIN_WEB="browser")
        for name, enabled in (("studio", []), ("admin", ["admin", "devices", "privacy"])):
            origin = sites[name]["origin"]
            check(sites[name], dict(
                connection=dict(entry=origin, headers=[], cookies=[], proxies=[]),
                webCapabilities=enabled, webIsolation="separate-origin",
                hotels=[dict(instance=INSTANCE, name=origin, entry=origin, site=origin + "/")],
            ))

    def test_linux_internal_does_not_depend_on_web_or_extra_certificates(self):
        # Test only the service selector. Use no installation or process.
        launch = runpy.run_path(str(HERE.parent / "transfer/deploy/release.py"))["run"]
        args = SimpleNamespace(root=HERE, service="studio", arguments=[])
        env = dict(ENABLE_WEB="1", AUTH_METHODS="external,internal", OIDC_NATIVE_CLIENT="studio")
        tools = Mock()
        with patch.dict(launch.__globals__, current=lambda _: "current", check_tools=tools,
                        reference=lambda *_: {"web": ["studio"], "tools": {}}), patch.dict(os.environ, env, clear=True), \
                patch.object(os, "set_inheritable"), patch.object(os, "execv") as execute:
            launch(args, 0)
            with patch.dict(os.environ, ENABLE_WEB="0"):
                launch(args, 0)
            del os.environ["OIDC_NATIVE_CLIENT"]
            launch(args, 0)
            with patch.dict(os.environ, ENABLE_WEB="0"), self.assertRaises(ValueError):
                launch(args, 0)
            self.assertEqual(execute.call_count, 3)
            self.assertEqual(tools.call_count, 4)


@unittest.skipUnless(shutil.which("docker"), "Docker CLI required for Compose rendering")
class ProjectSettings(unittest.TestCase):
    def settings(self, *overlays, **options):
        # Config rendering only. Never load a user's environment file, use a
        # running project, pull an image or create a container.
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            env_file = root / "empty.env"
            env_file.touch()
            env = {k: v for k, v in os.environ.items() if not k.startswith(("DDH_", "COMPOSE_", "DOCKER_"))}
            env.update(DOCKER_CONFIG=name, DDH_IMAGE="example.invalid/daydream:test",
                       DDH_GATEWAY_KEY=str(root / "gateway.key"), DDH_EDGE_KEY=str(root / "edge.key"),
                       DDH_EDGE_CHAIN=str(root / "edge.crt"), DDH_WEB_CA_FILE=str(root / "ca.crt"), **options)
            args = ["docker", "compose", "--env-file", str(env_file), "--project-name", "daydream-config-check",
                    "--profile", "setup", "--project-directory", name, "-f", str(HERE.parent.parent / "compose.yaml")]
            for overlay in overlays:
                args.extend(["-f", str(HERE / (overlay + ".yaml"))])
            output = subprocess.check_output([*args, "config", "--format", "json"],
                                             env=env, cwd=name, timeout=25)
        return json.loads(output)["services"]

    def test_actual_defaults_and_opt_in_bindings(self):
        for overlays, options, expected in (
            ((), {}, {8443: 18443}),
            (("certificates", "channel-ca"), {"DDH_PORT": "28443"}, {8443: 28443}),
            (("gateway", "forgejo", "channel-ca"), {"DDH_GATEWAY_PORT": "28080"}, {18080: 28080}),
            (("gateway-volume", "forgejo"), {}, {18080: 18080}),
            (("gateway-volume", "gateway-products"), {"DDH_SITE_MODE": "single-origin"},
             {18080: 18080, 18081: 18081, 18082: 18082, 18083: 18083}),
            (("gateway", "gateway-products"), {"DDH_SITE_MODE": "single-origin",
                                               "DDH_ADMIN_GATEWAY_PORT": "28083"},
             {18080: 18080, 18081: 18081, 18082: 18082, 18083: 28083}),
        ):
            with self.subTest(overlays=overlays):
                services = self.settings(*overlays, **options)
                ports, gateway = VERIFY["check_settings"](services)
                self.assertEqual(ports, expected)
                self.assertEqual(bool(gateway), "gateway" in overlays or "gateway-volume" in overlays)
                if "gateway-volume" in overlays:
                    self.assertEqual(gateway, "gateway-key")
                    with patch.dict(services["gateway-key"], network_mode="host"), self.assertRaises(RuntimeError):
                        VERIFY["check_settings"](services)
                    with patch.dict(services["gateway-key"], logging={"driver": "json-file"}), self.assertRaises(RuntimeError):
                        VERIFY["check_settings"](services)
                    leaked = dict(source=gateway, target="/tmp/leak", type="volume", read_only=True)
                    with patch.dict(services["hotel"], volumes=[leaked]), self.assertRaises(RuntimeError):
                        VERIFY["check_settings"](services)
                self.assertEqual(services["compiler"]["network_mode"], "none")
                config, nodes = INIT["configuration"](services["init"]["environment"], INSTANCE)
                self.assertTrue(all(n["runtime"] == "off" and n["methods"] == ["external"] for n in nodes.values()))
                if not overlays:
                    self.assertEqual((config, nodes), configuration())
                if gateway:
                    self.assertNotIn(8443, ports)
                    self.assertEqual(config["publicPort"], 443)
                    self.assertEqual([m["target"] for m in services["edge"]["volumes"]], ["/run/edge"])

    def test_settings_reject_excess_ports_or_ambient_gateway_trust(self):
        services = self.settings("gateway")
        for role, change in (
            ("edge", {"ports": [*services["edge"]["ports"],
                                dict(target=8443, published="18443", host_ip="127.0.0.1")]}),
            ("edge", {"ports": [dict(target=18080, published="18080", host_ip="0.0.0.0")]}),
            ("edge", {"ports": [dict(target=18080, published="18080", host_ip="::")]}),
            ("identity", {"ports": [dict(target=4935, published="4935", host_ip="127.0.0.1")]}),
            ("hotel", {"volumes": [{"target": INIT["GATEWAY_KEY"]}]}),
            ("startup", {"network_mode": "host"}),
        ):
            altered = copy.deepcopy(services)
            altered[role].update(change)
            with self.subTest(role=role, field=next(iter(change))), self.assertRaises(RuntimeError):
                VERIFY["check_settings"](altered)
        for overlays in (("gateway", "certificates"), ("gateway-products",)):
            with self.subTest(overlays=overlays), self.assertRaises(ValueError):
                VERIFY["check_settings"](self.settings(*overlays, DDH_SITE_MODE="single-origin"))


class IndependentSite(unittest.TestCase):
    def test_long_legal_info_and_explicit_studio_community(self):
        example = json.loads((HERE.parent / "transfer/deploy/routes.example.json").read_bytes())
        node = next(site for site in example["sites"] if site["product"] == "studio")
        node["community"] = "https://code.example.test"
        info = dict(instance=node["hotel"], product="studio", publicOrigin=node["origin"],
                    publicPath=node["path"], native=False, legal={"terms": "酒店" * 40000},
                    modes=["external"], architecture=node["runtime"], site="hotel",
                    approvalOrigin="https://login.example.test", communityOrigin=node["community"])
        with patch.object(RT["http"].client, "HTTPConnection") as factory:
            response = factory.return_value.getresponse.return_value
            response.status = 200
            response.getheader.side_effect = lambda n, *args: "text/javascript" if n == "Content-Type" else None
            data = [json.dumps(info).encode(), b'<html data-product="studio"></html>',
                    b"export {};", b"self;", b"export {};"]
            response.read.side_effect = lambda limit: data.pop(0)[:limit]
            output = RT["render"]({"mode": "single", "sites": [node]})
        edge = re.compile(re.search(r"^  location ~ (\S+) \{$", output, re.MULTILINE)[1])
        for op in ("community", "community-open", "connection", "confirm", "permissions"):
            self.assertTrue(edge.fullmatch("/studio/client/" + op))
        self.assertIn("location = /studio/client/channel", output)
        self.assertIn("proxy_set_header Sec-Fetch-User $http_sec_fetch_user;", output)
        self.assertNotIn("community-open", RT["browser_locations"](
            {**node, "community": None}, []))
        self.assertNotIn("community-open", RT["browser_locations"](
            {**node, "product": "traveler"}, []))
        with self.assertRaises(ValueError):
            RT["render"]({"mode": "single", "sites": [{**node, "product": "admin"}]})

    def test_missing_or_oversized_response_is_rejected(self):
        class Response:
            def getheader(self, _):
                return str(RT["MAX_INFO"] + 1)

            def read(self, _):
                raise AssertionError("oversized bodies must be rejected early")

        with self.assertRaises(ValueError):
            RT["bounded"](Response(), RT["MAX_INFO"])


if __name__ == "__main__":
    unittest.main()
