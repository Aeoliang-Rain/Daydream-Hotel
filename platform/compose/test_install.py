"""Offline installation tests. All keys, roles and certificates are disposable."""

import json
import os
from pathlib import Path
import re
import runpy
import ssl
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

HERE = Path(__file__).resolve().parent
INIT = runpy.run_path(str(HERE / "init.py"))
VERIFY = runpy.run_path(str(HERE / "verify.py"))
RT = INIT["ROUTES"]
INSTANCE = str(uuid.uuid4())


def configuration(**overrides):
    env = dict(DDH_SITE_MODE="direct", DDH_PUBLIC_PORT="18443", DDH_DOMAIN="localhost")
    return INIT["configuration"]({**env, **overrides}, INSTANCE)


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
        state = INIT["install"].__globals__
        for mock in (patch.dict(state, ROOT=self.root, ARTIFACT=self.artifact),
                     patch.object(os, "chown", create=True), patch.object(os, "chmod"),
                     patch.dict(os.environ, DDH_EDGE_CERT="", DDH_IDENTITY_CERT="")):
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

    def provision(self, **options):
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
        self.assertEqual(self.config("hotel")["HOTEL_INITIAL_LOGIN_MODES"], "external")
        self.assertNotIn("IDENTITY_TLS_CHAIN", self.identity)
        self.assertEqual(len(self.clients), 3)
        self.assertEqual(self.provider["server"]["pub_url"], "auth.localhost:18443")
        self.assertEqual(self.provider["server"]["listen_address"], "127.0.0.1")
        self.assertNotIn("device/", self.edge)
        self.assertNotIn("identity-tunnel", self.edge)
        self.assertNotIn("127.0.0.1:8080", self.edge)
        for role in RT["PRODUCTS"]:
            env = self.config(role)
            self.assertEqual(env["PUBLIC_ORIGIN"], f"https://{role}.localhost:18443")
            self.assertEqual(env["AUTH_METHODS"], "external")
            self.assertNotIn("OIDC_CLIENT", env)
            self.assertNotIn("ENABLE_WEB", env)
            self.assertNotIn("IDENTITY_WEB_CALLBACK_" + role.upper(), self.identity)
        self.assertEqual((self.root / "files/daydream.volume").read_text(), INSTANCE)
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
            key = read("identity", "key.pem")
            INIT["update_sites"](self.mounts, True, logins=True)
            self.assertEqual(key, read("identity", "key.pem"))
            self.assertIn("identity-tunnel", (self.root / "edge/sites.conf").read_text())
            self.assertEqual(self.config("identity"), {
                **self.identity, "IDENTITY_TLS_CHAIN": "/run/role/chain.pem", "IDENTITY_TLS_KEY": "/run/role/key.pem",
            })
            self.assertEqual(self.config("traveler"), {
                **traveler, "NATIVE_IDENTITY_TRANSPORT": "tunnel", "AUTH_METHODS": "external,internal",
            })
            self.assertEqual(self.config("admin"), admin)
            self.assertEqual(self.config("hotel")["HOTEL_INITIAL_LOGIN_MODES"], "external")
            with patch.dict(os.environ, DDH_TRAVELER_LOGIN="internal"), self.assertRaises(SystemExit):
                INIT["update_sites"](self.mounts, True, logins=True)
            with patch.dict(os.environ, DDH_IDENTITY_CERT="mounted"), self.assertRaises(SystemExit):
                INIT["update_sites"](self.mounts, True, logins=True)
            INIT["update_sites"](self.mounts, True, logins=True)
            self.assertEqual(key, read("identity", "key.pem"))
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
        self.assertEqual(self.config("studio")["NATIVE_IDENTITY_TRANSPORT"], "tunnel")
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
        self.provision(DDH_SITE_MODE="tunnel", DDH_ROUTE_COOKIES="group-A,group-B")
        self.assertEqual(self.config("hotel")["HOTEL_INITIAL_LOGIN_MODES"], "external")
        self.assertNotIn("IDENTITY_TLS_CHAIN", self.identity)
        self.assertNotIn("identity-tunnel", self.edge)
        self.assertIn("/_ddh/start", self.edge)
        for product in RT["PRODUCTS"]:
            self.assertEqual(self.config(product)["AUTH_METHODS"], "external")
            self.assertNotIn("NATIVE_IDENTITY_TRANSPORT", self.config(product))

    def test_one_origin_separate_gateway_key_and_tunnel(self):
        self.provision(DDH_SITE_MODE="tunnel", DDH_ROUTE_COOKIES="group-A,group-B",
                       DDH_TRAVELER_LOGIN="internal", DDH_STUDIO_LOGIN="internal", DDH_ADMIN_LOGIN="internal",
                       DDH_DOMAIN="hotel.example.test", DDH_PUBLIC_PORT="443")
        self.assertNotIn("/_ddh/start", self.edge)
        self.assertEqual(self.config("hotel")["HOTEL_INITIAL_LOGIN_MODES"], "internal")
        self.assertEqual(len({n["origin"] for n in self.nodes.values()}), 1)
        self.assertTrue(all(self.config(p)["NATIVE_IDENTITY_TRANSPORT"] == "tunnel"
                            for p in self.nodes))
        paths = dict(IDENTITY_TLS_KEY=str(self.root / "identity/key.pem"),
                     IDENTITY_TLS_CHAIN=str(self.root / "identity/chain.pem"))
        self.assertTrue(RT["identity_tls"]({**self.identity, **paths}))
        with self.assertRaises(ssl.SSLCertVerificationError):
            RT["identity_tls"]({**self.identity, **paths, "IDENTITY_ORIGIN": "https://other.test"})
        with self.assertRaises(ssl.SSLError):
            RT["identity_tls"]({**self.identity, **paths, "IDENTITY_TLS_KEY": str(self.root / "edge/key.pem")})
        with self.assertRaisesRegex(SystemExit, "both gateway"):
            RT["identity_tls"]({**self.identity, **paths, "IDENTITY_TLS_CHAIN": None})

    def test_single_origin_sites_require_isolated_browser_context(self):
        self.provision(DDH_SITE_MODE="tunnel", DDH_ADMIN_WEB="browser",
                       DDH_WEB_ISOLATED_EXTENSION="firefox-container")
        self.assertEqual(self.identity["WEB_ISOLATED_EXTENSION"], "firefox-container")
        self.assertEqual(self.identity["IDENTITY_WEB_CALLBACK_ADMIN"],
                         "https://localhost:18443/admin/client/callback")
        self.assertEqual(self.config("admin")["PUBLIC_PATH"], "/admin/")
        self.assertNotIn("WEB_ISOLATED_EXTENSION", self.config("studio"))
        self.assertIn("/_ddh/start", self.edge)
        self.assertNotIn("WEB_CONNECTION_POLICY", self.config("admin"))

    def test_required_labels_provision_only_the_web_account_channel(self):
        self.provision(DDH_SITE_MODE="tunnel", DDH_ROUTE_COOKIES="blue,green",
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
            DDH_SITE_MODE="tunnel", DDH_ROUTE_COOKIES="blue,green",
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
        self.assertNotIn("FORGEJO_UI_KEY", self.config("builder"))
        with self.assertRaises(ValueError):
            INIT["channel_ca"](self.root / "hotel/key.pem")

    def test_connections_only_accept_bounded_public_names_and_origins(self):
        cfg = dict(DDH_SITE_MODE="tunnel", DDH_ROUTE_COOKIES="blue,green",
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
        for item in (
                dict(entry="http://stay.example.test"), dict(entry=entry + "/route"),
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
            dict(DDH_SITE_MODE="tunnel", DDH_TRAVELER_WEB="browser"),
            dict(DDH_ROUTE_COOKIES="hotel"),
            dict(DDH_SITE_MODE="tunnel", DDH_ROUTE_COOKIES="A,A"),
            dict(DDH_SITE_MODE="tunnel", DDH_ROUTE_COOKIES="A,$host"),
            dict(DDH_ADMIN_LOGIN="internal,internal"),
            dict(DDH_ADMIN_WEB="yes"), dict(DDH_ADMIN_WEB_CAPABILITIES="admin"),
            dict(DDH_ADMIN_WEB="compatibility", DDH_ADMIN_WEB_CAPABILITIES="admin,administration"),
            dict(DDH_ADMIN_WEB="browser", DDH_ADMIN_WEB_CAPABILITIES="studio,studio"),
            dict(DDH_DOMAIN="bad;host"), dict(DDH_PUBLIC_PORT="65536"),
            dict(DDH_TRAVELER_WEB="browser", DDH_TRAVELER_WEB_CONNECTION_POLICY="{}"),
            dict(DDH_IDENTITY_CERT="mounted"),
            dict(DDH_FORGEJO="1", DDH_FORGEJO_WEB="1"),
            dict(DDH_FORGEJO="1", DDH_FORGEJO_UI_DOMAIN="code.localhost"),
            dict(DDH_FORGEJO="1", DDH_FORGEJO_UI_DOMAIN="code.example.test", DDH_FORGEJO_WEB="1"),
            dict(DDH_FORGEJO="1", DDH_FORGEJO_UI_DOMAIN="auth.hotel.example.test", DDH_DOMAIN="hotel.example.test"),
        ]:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                configuration(**kwargs)


class DeploymentChecks(unittest.TestCase):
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

    def test_linux_native_internal_requires_tunnel_even_with_web_enabled(self):
        # No process launch or filesystem activation. Linux-only locking is
        # irrelevant to this option check and unavailable on Windows.
        with patch.dict(sys.modules, fcntl=SimpleNamespace()):
            launch = runpy.run_path(str(HERE.parent / "transfer/deploy/release.py"))["run"]
        args = SimpleNamespace(root=HERE, service="studio", arguments=[])
        env = dict(ENABLE_WEB="1", AUTH_METHODS="external,internal", OIDC_NATIVE_CLIENT="studio")
        with patch.dict(launch.__globals__, current=lambda _: "current",
                        reference=lambda *_: {"web": ["studio"]}), patch.dict(os.environ, env, clear=True), \
                patch.object(os, "set_inheritable"), patch.object(os, "execv") as execute:
            with self.assertRaisesRegex(ValueError, "tunnel"):
                launch(args, 0)
            execute.assert_not_called()
            with patch.dict(os.environ, NATIVE_IDENTITY_TRANSPORT="tunnel"):
                launch(args, 0)
            del os.environ["OIDC_NATIVE_CLIENT"]
            launch(args, 0)
            self.assertEqual(execute.call_count, 2)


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
