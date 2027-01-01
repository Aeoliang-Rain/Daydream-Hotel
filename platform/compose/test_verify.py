"""Offline deployment verifier tests. No Docker daemon, DNS, or credentials needed."""

from copy import deepcopy
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import runpy
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch
import uuid


HERE = Path(__file__).resolve().parent
COMPOSE = runpy.run_path(str(HERE / "verify.py"))
ENTRY = COMPOSE["ENTRY"]
INIT = COMPOSE["INIT"]
ROUTES = ENTRY["ROUTES"]
TOKEN = "a" * 43
KEY = "b" * 64


def installation(**env):
    defaults = dict(DDH_DOMAIN="example.test", DDH_PUBLIC_PORT="443", DDH_SITE_MODE="direct")
    return INIT["configuration"]({**defaults, **env}, str(uuid.uuid4()))


def project(fixed=False):
    env = dict(DDH_SITE_MODE="direct", DDH_PORT="15200")
    edge = dict(source="edge", target="/install/edge", type="volume")
    if fixed:
        env.update(DDH_GATEWAY="products", DDH_SITE_MODE="single-origin", DDH_GATEWAY_PORT="15100",
                   DDH_TRAVELER_GATEWAY_PORT="15101", DDH_STUDIO_GATEWAY_PORT="15102",
                   DDH_ADMIN_GATEWAY_PORT="15103")
    ports = [dict(target=k, published=str(v), host_ip="127.0.0.1", protocol="tcp")
             for k, v in INIT["published_ports"](env).items()]
    return dict(init=dict(environment=env, volumes=[edge], network_mode="none"),
                startup=dict(command=["startup"], environment=env.copy(), network_mode="none",
                             read_only=True, volumes=[dict(edge, read_only=True)]),
                edge=dict(ports=ports, volumes=[dict(edge, target="/run/edge", read_only=True)],
                          depends_on=dict(startup=dict(condition="service_completed_successfully"))))


class DeploymentChecks(unittest.TestCase):
    def test_port_set_and_private_entry_mounts(self):
        for fixed in (False, True):
            spec = project(fixed)
            ports = COMPOSE["check_settings"](spec)
            self.assertEqual(ports, {18080: 15100, 18081: 15101, 18082: 15102, 18083: 15103}
                             if fixed else {8443: 15200})
            for mutation in (dict(host_ip="0.0.0.0"), dict(host_ip="::"), dict(protocol="udp"),
                             dict(target=4931), dict(published="15199")):
                with self.subTest(fixed=fixed, mutation=mutation), \
                        patch.dict(spec["edge"]["ports"][0], mutation), self.assertRaises(RuntimeError):
                    COMPOSE["check_settings"](spec)
            with patch.dict(spec["startup"], network_mode="host"), self.assertRaises(RuntimeError):
                COMPOSE["check_settings"](spec)
            with patch.dict(spec, studio={"ports": [spec["edge"]["ports"][0]]}), \
                    self.assertRaises(RuntimeError):
                COMPOSE["check_settings"](spec)
        spec = project(True)
        for mutation in (dict(source="other"), dict(read_only=False), dict(type="bind"), dict(target="/tmp")):
            with self.subTest(mutation=mutation), patch.dict(spec["edge"]["volumes"][0], mutation), \
                    self.assertRaises(RuntimeError):
                COMPOSE["check_settings"](spec)
        with patch.dict(spec, identity={"volumes": [dict(source="edge", target="/run/test")]}), \
                self.assertRaises(RuntimeError):
            COMPOSE["check_settings"](spec)
        spec["edge"]["ports"] += project()["edge"]["ports"]
        with self.assertRaises(RuntimeError):
            COMPOSE["check_settings"](spec)

    def test_live_ports_must_match_both_host_and_container(self):
        def container(ports):
            return dict(HostConfig=dict(PublishAllPorts=False, PortBindings=ports),
                        NetworkSettings=dict(Ports=deepcopy(ports)))

        published = {"18080/tcp": [dict(HostIp="127.0.0.1", HostPort="23456")]}
        roles = dict(edge=container(published), hotel=container({}), startup=container({}))
        check = COMPOSE["check_bindings"]
        check(roles, {18080: 23456})
        for role, source, field in [("edge", "NetworkSettings", "Ports"),
                                    ("edge", "HostConfig", "PortBindings"),
                                    ("hotel", "NetworkSettings", "Ports")]:
            with patch.dict(roles[role][source][field], {"8443/tcp": published["18080/tcp"]}), \
                    self.assertRaises(RuntimeError):
                check(roles, {18080: 23456})
        with patch.dict(roles["hotel"]["HostConfig"], PublishAllPorts=True), self.assertRaises(RuntimeError):
            check(roles, {18080: 23456})

    def test_startup_validates_the_private_edge_volume(self):
        def mount(dest, src):
            return dict(Destination=dest, Source=src, RW=False)

        roles = dict(startup=dict(Mounts=[mount("/install/edge", "edge")]),
                     edge=dict(Mounts=[mount("/run/edge", "edge")]), hotel=dict(Mounts=[]))
        env = {"DDH_GATEWAY": "shared"}
        COMPOSE["check_mounts"](roles, env)
        for dest, src in [("/vault", "edge"), ("/run/edge-tls/key.pem", "other")]:
            with patch.dict(roles["hotel"], Mounts=[mount(dest, src)]), self.assertRaises(RuntimeError):
                COMPOSE["check_mounts"](roles, env)
        with patch.dict(roles["edge"]["Mounts"][0], Source="old"), self.assertRaises(RuntimeError):
            COMPOSE["check_mounts"](roles, env)
        roles["edge"]["Mounts"].append(mount("/run/edge/nginx.conf", "other"))
        with self.assertRaises(RuntimeError):
            COMPOSE["check_mounts"](roles, env)

    def test_startup_rejects_extra_inputs_and_changed_channel_ca(self):
        spec = project(True)
        check = COMPOSE["check_settings"]
        ca = dict(target="/run/channel/ca.pem", source="/tmp/root.pem", type="bind", read_only=True)
        spec["startup"]["volumes"].append(ca)
        with self.assertRaises(RuntimeError):
            check(spec)
        for role in ("startup", "init"):
            spec[role]["environment"]["DDH_WEB_CA"] = "mounted"
        with self.assertRaises(RuntimeError):
            check(spec)
        spec["init"]["volumes"].append(ca.copy())
        check(spec)
        for mutation in ({"source": "other"}, {"read_only": False}, {"type": "volume"}):
            with self.subTest(mutation=mutation), patch.dict(ca, mutation), self.assertRaises(RuntimeError):
                check(spec)

    def test_full_receipt_and_independent_site_projection(self):
        _, nodes = installation(DDH_STUDIO_WEB="compatibility")
        files = {"runtime/" + name: KEY for name in ("hotel", "identity", "BUILD", *nodes)}
        files["studio/index.html"] = KEY
        receipt = dict(files=files, version="1.2.3", channel="stable", status="release",
                       web=["studio"], commit="1"*40, pin=KEY)
        health = dict(version="1.2.3", channel="stable", build=receipt["commit"])
        ENTRY["check_receipt"](receipt, nodes, health)
        summary = {k: v for k, v in receipt.items() if k != "files"}
        for changed in (summary, {**receipt, "web": []}, {**receipt, "commit": "2"*40},
                        {**receipt, "channel": "development"}, {**receipt, "version": "1.2.4"}):
            with self.assertRaises(RuntimeError):
                ENTRY["check_receipt"](changed, nodes, health)
        with self.assertRaises(RuntimeError):
            ENTRY["site_checker"](nodes, None)
        origin = nodes["studio"]["origin"]
        expected = dict(connection=dict(entry=origin, headers=[], cookies=[], proxies=[]),
                        webCapabilities=[], webIsolation="separate-origin",
                        hotels=[dict(instance=nodes["studio"]["hotel"], entry=origin, name=origin,
                                     site=origin + "/")])
        with tempfile.TemporaryDirectory() as folder:
            settings = Path(folder).resolve() / "web.json"
            settings.write_text(json.dumps({"studio": expected}), encoding="ascii")
            settings.chmod(0o600)
            check = ENTRY["site_checker"](nodes, settings)
            check("studio", expected)
            for field, value in [("webCapabilities", ["studio"]), ("hotels", []), ("connection", {}),
                                 ("webIsolation", "firefox-container")]:
                with self.assertRaises(RuntimeError):
                    check("studio", {**expected, field: value})
            settings.write_text('{"studio":{},"studio":{}}', encoding="ascii")
            with self.assertRaises(RuntimeError):
                ENTRY["site_checker"](nodes, settings)
            if os.name == "posix":
                settings.write_text("{}", encoding="ascii")
                settings.chmod(0o644)
                with self.assertRaises(RuntimeError):
                    ENTRY["private_settings"](settings)

    def test_asset_digest_checked_against_receipt(self):
        config, nodes = installation(DDH_ADMIN_WEB="browser")
        probe = ENTRY["Probe"](config, object())
        data = b"export const x=1;"
        key = "admin/device/device.js"
        receipt = {"files": {key: hashlib.sha256(data).hexdigest()}}
        with patch.object(probe, "connection") as connect:
            conn = connect.return_value
            reply = conn.getresponse.return_value.__enter__.return_value
            reply.status = 200
            reply.getheader.return_value = "text/javascript"
            reply.read.side_effect = [data, b"", data + b"x", b""]
            probe.check_asset(nodes["admin"], "device/device.js", receipt)
            with self.assertRaisesRegex(RuntimeError, "asset mismatch"):
                probe.check_asset(nodes["admin"], "device/device.js", receipt)


class AccountChecks(unittest.TestCase):
    def setUp(self):
        self.config, self.nodes = installation(DDH_SITE_MODE="single-origin", DDH_ROUTE_COOKIES="red,blue")
        self.origin = self.nodes["traveler"]["origin"]
        self.profile = dict(entry=self.origin, product="traveler", proxy="http://127.0.0.1:3128",
                            headers={"X-Hotel-Product": "traveler", "X-Route-Group": "red",
                                     "Cookie": "ddh_route=red; public_lane=one"})

    def test_reject_account_overrides_and_destination_drift(self):
        route = ENTRY["account_route"]
        self.assertEqual(route(self.config, self.nodes, self.profile)["headers"], self.profile["headers"])
        for change in (dict(proxy="http://other.example.test:3128"), dict(proxy="http://user@127.0.0.1:3128"),
                       dict(entry="https://other.example.test"), dict(product="studio"), dict(extra="x")):
            with self.assertRaises(RuntimeError):
                route(self.config, self.nodes, {**self.profile, **change})
        for field in ({"Authorization": "x"}, {"X-Daydream-Context": "x"}, {"X-Hotel-Interaction": "x"},
                      {"Cookie": "__Host-ddh-traveler-session=stale"}, {"Cookie": "ddh_route=other"},
                      {"Cookie": "ddh_route=blue; ddh_route=red"}, {"Cookie": "route_test=x\r\ny"},
                      {"x-route-group": "other"}, {"X-Hotel-Product": "admin"}):
            with self.assertRaises(RuntimeError):
                route(self.config, self.nodes, {**self.profile, "headers": {**self.profile["headers"], **field}})

    def test_no_direct_retry_or_local_listener_override_on_public_connection(self):
        profile = ENTRY["account_route"](self.config, self.nodes, self.profile)
        with self.assertRaises(RuntimeError):
            ENTRY["Probe"](self.config, object(), local_port=1234, public=True)
        with self.assertRaises(RuntimeError):
            ENTRY["Probe"](self.config, None, public=True)
        with self.assertRaises(RuntimeError):
            ENTRY["Probe"](self.config, None)
        probe = ENTRY["Probe"](self.config, object(), public=True, account=profile)
        with patch("http.client.HTTPSConnection") as connect, patch.object(ENTRY["Loopback"], "connect") as local:
            conn = connect.return_value
            conn.request.side_effect = OSError("proxy stopped")
            with self.assertRaises(OSError):
                probe.request(self.origin, "/client/info", headers=probe.route("traveler"))
            self.assertEqual(connect.call_count, 1)
            self.assertEqual(connect.call_args.args, ("127.0.0.1", 3128))
            conn.set_tunnel.assert_called_once_with("example.test", 443, headers={"Host": "example.test:443"})
            self.assertEqual(conn.request.call_args.args[3], {"Host": "example.test", **profile["headers"]})
            local.assert_not_called()
            probe.connection(self.origin, browser=True)
            self.assertEqual(connect.call_args.args, ("example.test", 443))
            with self.assertRaises(RuntimeError):
                probe.connection("https://other.example.test")

    def test_each_route_and_fixed_port_uses_its_own_login_and_cancellation(self):
        spec, nodes = installation(
            DDH_GATEWAY="products", DDH_SITE_MODE="single-origin", DDH_ROUTE_COOKIES="first,second,third",
            DDH_GATEWAY_PORT="14100", DDH_TRAVELER_GATEWAY_PORT="14101", DDH_STUDIO_GATEWAY_PORT="14102",
            DDH_ADMIN_GATEWAY_PORT="14103", DDH_TRAVELER_LOGIN="internal", DDH_STUDIO_LOGIN="internal",
            DDH_ADMIN_LOGIN="internal")
        probe = ENTRY["Probe"](spec, None)
        self.assertEqual(probe.headers(self.origin), {"Host": "example.test"})
        policy = dict(id=spec["hotel"], modes=["internal"], loginRevision=7)
        attempts, cancellations = [], []

        def reply(origin, path, expected=200, *, headers=None, method="GET", data=None,
                  fixed=None, **_):
            if expected == 421:
                self.assertEqual(headers["Host"], "127.0.0.1")
                return
            if expected == 404:
                return
            if expected == 403 and path != "/client/identity":
                return {}, b'{"error":"AUTH_METHOD_DISABLED"}'
            name = fixed or headers.get("X-Hotel-Product")
            self.assertEqual(origin, nodes[name]["origin"])
            label = headers.get("Cookie", "").split(";")[0] if not fixed else "fixed"
            if path == "/client/info":
                info = dict(instance=policy["id"], product=name, publicOrigin=origin, approvalOrigin=origin,
                            publicPath="/", native=True, nativeIssuer=origin + "/auth/v1/", nativeClient=name,
                            nativeModes=["internal"], modes=["internal"], loginRevision=7,
                            authenticated=False, hasAccounts=False,
                            legal=dict(digest="a", agreementDigest="b", privacyDigest="c"))
                return {}, json.dumps(info)
            self.assertEqual(method, "POST")
            cookie = f"__Host-ddh-{name}-pending={TOKEN}"
            if path == "/client/login?mode=internal":
                self.assertEqual(headers["Sec-Daydream-Native"], "1")
                attempts.append((name, label))
                response = http.client.HTTPMessage()
                response["Set-Cookie"] = cookie + "; HttpOnly; Path=/; Secure"
                return response, json.dumps(dict(mode="internal", nativeProof=TOKEN, nativeState=TOKEN,
                                                 authorize=origin + "/_ddh/start/" + TOKEN))
            self.assertIn(cookie, headers["Cookie"])
            if path == "/client/logout":
                cancellations.append((name, label))
                return {}, b'{"signedOut":true}'
            self.assertEqual(path, "/client/identity")
            if "X-Hotel-Interaction" not in headers or (name, label) in cancellations:
                self.assertEqual(expected, 403)
                return {}, b""
            self.assertEqual(headers["X-Hotel-Interaction"], TOKEN)
            self.assertEqual(expected, 200)
            self.assertEqual(data.split(b"\n"), [
                b'{"method":"GET","path":"/_ddh/start/' + TOKEN.encode() + b'","headers":[]}', b""])
            location = (origin + "/auth/v1/oidc/authorize?state=" + TOKEN
                        + "&response_type=code&client_id=" + name
                        + "&code_challenge_method=S256&code_challenge=" + TOKEN + "&nonce=" + TOKEN
                        + "&redirect_uri=http://127.0.0.1:34978/client/callback")
            frame = dict(status=303, headers=[
                ["location", location],
                ["set-cookie", f"__Host-ddh-identity={TOKEN}; Secure; HttpOnly; Path=/"]])
            return {}, json.dumps(frame).encode() + b"\n"

        with patch.object(probe, "request", side_effect=reply), \
                patch.dict(probe.login.__globals__, pace=lambda: None), patch("builtins.print"):
            probe.run(require_published=True, policy=policy)
        self.assertEqual(attempts, cancellations)
        self.assertEqual(attempts, [(p, tag) for p in nodes for tag in (
            "ddh_route=first", "ddh_route=second", "ddh_route=third", "fixed")])

    def test_login_failure_still_cancels_and_does_not_expose_ticket(self):
        probe = ENTRY["Probe"](self.config, object())
        node = self.nodes["traveler"]
        response = http.client.HTTPMessage()
        response["Set-Cookie"] = f"__Host-ddh-traveler-pending={TOKEN}; Secure; HttpOnly; Path=/"
        data = dict(authorize="https://other.example.test/_ddh/start/" + TOKEN, mode="external")
        info = dict(legal=None, modes=["external"])
        with patch.object(probe, "request", side_effect=[(response, json.dumps(data)),
                                                         ({}, b'{"signedOut":true}')]) as request, \
                patch.dict(probe.login.__globals__, pace=lambda: None):
            with self.assertRaisesRegex(RuntimeError, "unexpected login origin") as failure:
                probe.login(node, info, "external", account=1)
            self.assertNotIn(TOKEN, str(failure.exception))
            self.assertEqual(request.call_count, 2)
            self.assertEqual(request.call_args.args, (self.origin, "/client/logout"))
            self.assertIn("ddh_route=blue", request.call_args.kwargs["headers"]["Cookie"])

    def test_gateway_cannot_silently_use_local_tls_and_public_check_is_separate(self):
        config, sites = installation(DDH_GATEWAY="shared", DDH_GATEWAY_PORT="9911")
        args = SimpleNamespace(accounts=None, public=True, edge_ca=None, require_published=False)
        with self.assertRaises(RuntimeError):
            ENTRY["Probe"](config, object())
        run = ENTRY["verify"]
        output = io.StringIO()
        with patch.dict(run.__globals__, check_receipt=lambda *args: None, trust=lambda _: "public-ca"), \
                patch.object(ENTRY["Probe"], "run", autospec=True) as checks, patch("sys.stdout", output):
            run(args, config, {}, {}, {}, None)
        self.assertEqual(checks.call_count, 2)
        local, public = [call.args[0] for call in checks.call_args_list]
        self.assertEqual((local.public, local.edge_tls), (False, None))
        self.assertEqual((public.public, public.edge_tls), (True, "public-ca"))
        self.assertIn("Local gateway HTTP (loopback) OK", output.getvalue())
        self.assertIn("Public HTTPS all products OK", output.getvalue())


if __name__ == "__main__":
    unittest.main()
