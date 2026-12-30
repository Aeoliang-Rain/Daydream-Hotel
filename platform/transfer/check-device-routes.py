#!/usr/bin/env python3
"""Check a built Web package against its generated edge paths, without a server."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
from unittest.mock import patch


DEPLOY = Path(__file__).resolve().parent / "deploy"
SPEC = importlib.util.spec_from_file_location("web_routes", DEPLOY / "routes.py")
routes = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(routes)


class Site:
    """Local package bytes stand in for the response from the verified Web root."""

    def __init__(self, web, config):
        self.web = web
        self.info = {
            "instance": config["hotel"],
            "product": config["product"],
            "publicOrigin": config["origin"],
            "publicPath": config["path"],
            "native": False,
            "modes": ["external"],
            "architecture": config["runtime"],
            "site": "hotel",
            "approvalOrigin": "https://identity.example.test",
        }
        self.fetched = {}

    def request(self, method, path):
        assert method == "GET"
        self.name = path.removeprefix("/") or "index.html"

    def getresponse(self):
        self.status = 200
        if self.name == "client/info":
            self.body = json.dumps(self.info).encode()
        else:
            self.body = (self.web / self.name).read_bytes()
            self.fetched[self.name] = hashlib.sha256(self.body).hexdigest()
        return self

    def getheader(self, name, default=None):
        return "text/javascript" if name == "Content-Type" else default

    def read(self, limit):
        assert len(self.body) <= limit
        return self.body

    def close(self):
        pass


def check(web, device, product, version):
    notice = json.loads((web / "notice.json").read_bytes())
    assert (notice["app"], notice["version"]) == (product, version)
    example = json.loads((DEPLOY / "routes.example.json").read_bytes())
    node = next(item for item in example["sites"] if item["product"] == product)
    files = {
        p.relative_to(web).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for folder in ["assets", "device"]
        for p in (web / folder).rglob("*")
        if p.is_file()
    }
    assert "device/program.worker.js" in files
    assert "device/browser.worker.js" in files
    assert (web/"browser-shell.js").is_file()
    if product in ("traveler", "studio"):
        assert "device/StudioWorker.js" in files
    imports = routes.device_imports((web / "device/device.js").read_text("utf8"))
    assert set(imports) == {name for name in files if name.startswith("device/snippets/")}
    for name in ["device/device.js", "device/device_bg.wasm", "device/worker.js", *imports]:
        expected = (device / name.removeprefix("device/")).read_bytes()
        assert files[name] == hashlib.sha256(expected).hexdigest(), name
    for prefix in ["/", node["path"]]:
        site = {**node, "path": prefix}
        fixture = Site(web, site)
        with patch.object(routes.http.client, "HTTPConnection", return_value=fixture) as conn:
            assert "location" not in routes.render({"mode": "disabled"})
            conn.assert_not_called()
            config = routes.render({"mode": "single", "sites": [site]})
        edge = re.compile(re.search(r"^  location ~ (\S+) \{$", config, re.MULTILINE)[1])
        rewrite = re.compile(re.search(r"^    rewrite (\S+) /\$1 break;$", config, re.MULTILINE)[1])
        for name in ["device/device.js", *imports]:
            assert fixture.fetched[name] == files[name], name
        for name, expected in files.items():
            assert edge.fullmatch(prefix + name), name
            upstream = rewrite.fullmatch(prefix + name)[1]
            assert upstream == name, name
            fixture.request("GET", "/" + upstream)
            response = fixture.getresponse()
            assert hashlib.sha256(response.body).hexdigest() == expected, name
        assert bool(edge.fullmatch(prefix + "browser-shell.js")) == (site["runtime"] == "browser")
        assert bool(edge.fullmatch(prefix + "index.html-runtime/browser-worker.js")) == (site["runtime"] == "browser")
        assert not edge.fullmatch(prefix + "client/browser-worker.js")
        for name in ["device/snippets/other/unused.js", "device/snippets/other/data.json"]:
            assert not edge.fullmatch(prefix + name), name
        for name in imports:
            assert not edge.fullmatch(prefix + name + ".map")
            assert not edge.fullmatch(prefix + name.replace(".js", "-unused.js"))
    assert not routes.device_imports("export const ready = true;")
    manifest = {"product": product, "version": version, "scripts": imports, "sha256": files}
    print(json.dumps(manifest, sort_keys=True))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("web", type=Path)
    cli.add_argument("device", type=Path)
    cli.add_argument("product", choices=("traveler", "studio", "admin"))
    cli.add_argument("version")
    args = cli.parse_args()
    check(args.web, args.device, args.product, args.version)
