"""Offline checks for the Linux entry example and shared edge renderer."""

import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


DEPLOY = Path(__file__).resolve().parent.parent / "transfer/deploy"
EDGE = runpy.run_path(str(DEPLOY / "routes.py"))


class Services:
    """Serve the current policy and the matching native-only announcements."""

    def __init__(self, config, modes=None, **changes):
        self.config = config
        self.sites = {node["port"]: node for node in EDGE["installation"](config).values()}
        self.modes = modes or ["external"]
        self.changes = changes

    def connect(self, host, port, timeout):
        assert host == "127.0.0.1" and timeout > 0
        self.port = port
        return self

    def request(self, method, path):
        assert method == "GET"
        self.status = 200
        if path == "/ready":
            assert self.port == self.config.get("hotelPort", 4920)
            data = dict(id=self.config["hotel"], modes=self.modes, loginRevision=7)
        elif path == "/client/info":
            site = self.sites[self.port]
            enabled = [m for m in site["methods"] if m in self.modes]
            data = dict(instance=site["hotel"], product=site["product"], native=True,
                        publicOrigin=site["origin"], publicPath=site["path"],
                        approvalOrigin=site["approval"], modes=enabled, nativeModes=enabled,
                        loginRevision=7)
            data.update(self.changes)
        else:
            assert path == "/" and self.sites[self.port]["runtime"] == "off"
            self.status, data = 404, None
        self.body = json.dumps(data).encode("ascii")

    def getresponse(self):
        return self

    def getheader(self, name):
        assert name == "Content-Length"
        return str(len(self.body))

    def read(self, limit):
        return self.body[:limit]

    def close(self):
        pass


class Routes(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((DEPLOY / "entry.example.json").read_bytes())

    def render(self, modes=None, **changes):
        services = Services(self.config, modes, **changes)
        with patch.object(EDGE["http"].client, "HTTPConnection", services.connect):
            return EDGE["render"](self.config)

    def test_unmodified_example_has_four_https_origins_and_no_web(self):
        cfg = self.config
        self.assertEqual(cfg["mode"], "direct")
        self.assertEqual((cfg["routeCookies"], cfg["extension"]), ([], ""))
        self.assertEqual((cfg["domain"], cfg["publicPort"]), ("hotel.example.test", 16090))
        self.assertEqual((cfg["hotelPort"], cfg["identityPort"]), (4920, 4935))
        self.assertNotIn("community", cfg)
        self.assertNotIn("gateway", cfg)
        self.assertEqual(cfg["products"], {
            product: dict(runtime="off", site="hotel", port=port, methods=["external"])
            for product, port in (("traveler", 4931), ("studio", 4932), ("admin", 4933))
        })
        for port, suffix in ((16090, ":16090"), (443, "")):
            with self.subTest(port=port):
                cfg["publicPort"] = port
                edge = self.render()
                self.assertEqual(edge.count("  server_name "), 4)
                for name in ("traveler", "studio", "admin", "auth"):
                    authority = f"{name}.hotel.example.test{suffix}"
                    self.assertIn(f"if ($http_host != {authority})", edge)
                self.assertIn(f"listen 127.0.0.1:{port} ssl;", edge)
                for path in ("device/", "/client/identity", "/client/privacy", "/client/native-callback"):
                    self.assertNotIn(path, edge)

    def test_announcement_and_current_policy_must_agree(self):
        self.config.pop("hotelPort")
        self.render()
        for change in ({"loginRevision": 6}, {"modes": ["internal"]}, {"nativeModes": []},
                       {"architecture": "browser"}, {"nativeIdentityTransport": "direct"},
                       {"publicOrigin": "https://other.example.test"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.render(**change)
        self.config["products"]["admin"]["methods"] = ["internal"]
        with self.assertRaises(ValueError):
            self.render()
        self.assertIn("location = /client/identity {", self.render(["internal"]))

    def test_single_origin_does_not_enable_internal_login_or_web(self):
        self.config["mode"] = "single-origin"
        text = self.render()
        self.assertEqual(text.count("  server_name "), 1)
        self.assertIn('map "$http_x_hotel_product:$ddh_label" $ddh_service', text)
        self.assertNotIn("/client/identity", text)
        self.assertNotIn("device/", text)
        self.config["routeCookies"] = ["Zone1", "zone1"]
        self.assertIn('"~^Zone1$" present;', self.render())

    def test_invalid_or_ambiguous_configuration_fails_before_network_access(self):
        with patch.object(EDGE["http"].client, "HTTPConnection") as connect:
            for change in ({"mode": "tunnel"}, {"routeCookies": ["blue"]},
                           {"extension": "firefox-container"}, {"hotelPort": 4931},
                           {"gateway": None}, {"gateway": {}},
                           {"domain": "hotel.example.test/path"}, {"publicPort": True},
                           {"mode": "single-origin", "routeCookies": ["a", "a"]},
                           {"mode": "single-origin", "routeCookies": ["$host"]}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    EDGE["render"]({**self.config, **change})
            self.config.pop("identityPort")
            with self.assertRaises(ValueError):
                EDGE["render"](self.config)
            connect.assert_not_called()

    def test_local_gateway_ports_are_explicit_and_filtered(self):
        fixed = dict(traveler=19001, studio=19002, admin=19003)
        gateway = dict(port=19000, productPorts=fixed)
        self.config["gateway"] = gateway
        with self.assertRaises(ValueError):
            EDGE["installation"](self.config)
        self.config["mode"] = "single-origin"
        nodes = EDGE["installation"](self.config)
        for bind in (None, "19000"):
            prefix = "127.0.0.1:" if bind is None else ""
            deny = EDGE["defaults"]([], bind=bind, gateway=gateway)
            rendered = EDGE["render_installation"](self.config, nodes, {}, bind=bind)
            self.assertTrue(rendered.startswith(deny))
            self.assertTrue(all(f"listen {prefix}{p} default_server;" in deny for p in range(19000, 19004)))
            for port in range(19000, 19004):
                self.assertIn(f"listen {prefix}{port};", rendered)
            self.assertEqual(rendered.count("if ($http_host != hotel.example.test:16090)"), 4)
            self.assertFalse(any(part in rendered for part in (
                " ssl;", "$ssl_server_name", "listen 8443")))
        for change in ({"port": 4932}, {"port": 19001}, {"port": True},
                       {"productPorts": {}}, {"productPorts": {**fixed, "studio": 19001}},
                       {"address": "0.0.0.0"}, {"port": "19000"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                EDGE["installation"]({**self.config, "gateway": {**gateway, **change}})

    def test_http_gateway_needs_only_a_loopback_port_for_all_public_origins(self):
        self.config["gateway"] = {"port": 18080}
        edge = self.render()
        self.assertEqual(edge.count("listen 127.0.0.1:18080;"), 4)
        self.assertIn("listen 127.0.0.1:18080 default_server;", edge)
        self.assertNotIn(" ssl;", edge)
        for name in (*EDGE["PRODUCTS"], "auth"):
            self.assertIn(f"if ($http_host != {name}.hotel.example.test:16090)", edge)
        for port in (0, 443, 65536, 4920, 4935, "0.0.0.0:18080"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                EDGE["installation"]({**self.config, "gateway": {"port": port}})


if __name__ == "__main__":
    unittest.main()
