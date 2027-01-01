"""Offline archive checks and disposable Linux installations. No service or network."""

import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
RELEASE = runpy.run_path(str(HERE / "deploy/release.py"))
MANUAL = runpy.run_path(str(HERE.parent / "package-runtime-docs.py"))
VERSION = json.loads((HERE.parent / "release.json").read_bytes())["softwareVersion"]
COMMIT = "ac" * 32
KIT = f"daydream-deploy-linux-{VERSION}-candidate.tar.gz"


def members(kind):
    """Public templates, synthetic executable stubs and Web assets, without BUILD."""
    if kind == "tools":
        return {name: MANUAL["source_path"](src).read_bytes() for src, name in MANUAL["KIT"].items()}
    files = {name: b"example\n" for name in RELEASE["required"](kind) - {"BUILD"}}
    if kind == "runtime":
        for src, name in MANUAL["LOCAL"].items():
            if not name.endswith(".md"):
                files[name] = MANUAL["source_path"](src).read_bytes()
        files["README.md"] = b"Use edge.conf\n"
        for name in RELEASE["EXECUTABLES"]:
            files[name] = b'#!/bin/sh\nprintf "%s\\n" "${WEB_ROOT:-disabled}"\n'
    else:
        files["index.html"] = f'<html data-product="{kind}"></html>'.encode()
        files["notice.json"] = json.dumps({"app": kind, "version": VERSION + "-preview"}).encode()
    return files


def archive(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in files.items():
            item = tarfile.TarInfo("./" + name)
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
    return buffer.getvalue()


def sample(kind, **fields):
    result = members(kind)
    if kind in RELEASE["PRODUCTS"]:
        info = dict(revision=COMMIT, product=kind, version=VERSION + "-preview", status="candidate")
        result["notice.json"] = json.dumps({"app": kind, "version": fields.get("version", info["version"])}).encode()
    else:
        info = dict(commit=COMMIT, version=VERSION, status="candidate")
        if kind == "runtime":
            info["channel"] = "development"
    info.update(fields)
    result["BUILD"] = "".join(f"{k}={v}\n" for k, v in info.items()).encode("ascii")
    return result


def inspect(kind, files):
    return RELEASE["inspect_archive"](io.BytesIO(archive(files)), kind)


class Archives(unittest.TestCase):
    def test_kit_and_runtime_inputs_match_source(self):
        _, tools = inspect("tools", sample("tools"))
        _, runtime = inspect("runtime", sample("runtime"))
        MANUAL["check_sources"](tools, runtime)
        for files, name in [(tools, "entry.py"), (tools, "entry.example.json"), (runtime, "edge.conf")]:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "source mismatch"):
                MANUAL["check_sources"]({**tools, name: "0" * 64} if files is tools else tools,
                                        {**runtime, name: "0" * 64} if files is runtime else runtime)

    def test_missing_extra_duplicate_or_empty_file(self):
        for kind, name in [("runtime", "edge.conf"), ("runtime", "identity"),
                           ("tools", "entry.example.json"), ("tools", "routes.py"),
                           ("tools", "entry.py"), ("tools", "README.md"), ("studio", "notice.json")]:
            files = sample(kind)
            data = files.pop(name)
            for extra in [{}, {name: b""}, {name: data, "custom.env": b"extra"},
                          {name: data, "./" + name: data}, {name: data, "../escape": b"extra"}]:
                with self.subTest(kind=kind, name=name, added=list(extra)), self.assertRaises(ValueError):
                    inspect(kind, {**files, **extra})

    def test_default_config_is_usable_without_changing_login_or_routing(self):
        files = sample("tools")
        config = json.loads(files["entry.example.json"])
        sites = runpy.run_path(str(HERE / "deploy/routes.py"))["installation"](config)
        self.assertEqual(len({node["origin"] for node in sites.values()} | {sites["admin"]["approval"]}), 4)
        for edit in [dict(mode="single-origin"), dict(routeCookies=["sample"]), dict(extension="extension"),
                     dict(products={**config["products"], "admin": {**config["products"]["admin"],
                                                                  "methods": ["internal"]}})]:
            with self.subTest(field=next(iter(edit))), self.assertRaises(ValueError):
                inspect("tools", {**files, "entry.example.json": json.dumps({**config, **edit}).encode()})

    def test_template_and_chapter_links_are_local_in_the_runtime_manual(self):
        render = MANUAL["render"]
        text = "[edge](edge.conf) [recovery](src/recovery/README.md#section) [identity](identity.md#login)"
        for repo in (None, ("https://github.com/example/project", COMMIT)):
            self.assertEqual(render("platform/README.md", text, repo),
                             "[edge](edge.conf) [recovery](recovery.md#section) [identity](identity.md#login)")


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux permissions and deployment lock")
class Installation(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="release-test-")
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        self.source, self.root, self.tools = base / "incoming", base / "release", base / "tools"
        self.source.mkdir()
        self.root.mkdir(mode=0o700)
        self.backend = f"daydream-linux-x64-development-{VERSION}-candidate.tar.gz"
        self.put(KIT, sample("tools"))
        for channel in ("development", "stable"):
            self.put(self.backend.replace("development", channel), sample("runtime", channel=channel))
            web = VERSION + ("-preview" if channel == "development" else "")
            self.put(f"studio-web-{web}-candidate.tar.gz", sample("studio", version=web))
        RELEASE["install_tools"](self.source, self.pin, VERSION, True, self.tools)

    def put(self, name, files):
        (self.source / name).write_bytes(archive(files))
        data = "".join(f"{RELEASE['sha'](p)}  ./{p.name}\n" for p in sorted(self.source.glob("*.tar.gz"))).encode()
        (self.source / "SHA256SUMS").write_bytes(data)
        self.pin = hashlib.sha256(data).hexdigest()

    def cli(self, *args, ok=True, env=None):
        result = subprocess.run(
            [sys.executable, "-I", "-B", self.tools / "release.py", self.root, *args],
            env={"PATH": os.defpath, **(env or {})}, capture_output=True, text=True, timeout=15,
        )
        if not ok:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("release refused", result.stderr)
            return result.stderr
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip() if args[0] == "run" else json.loads(result.stdout)

    def stage(self, channel="development", *flags, ok=True):
        return self.cli("stage", self.source, "--pin", self.pin, "--version", VERSION,
                        "--channel", channel, "--candidate", *flags, ok=ok)

    def activate(self, target, previous="empty"):
        self.cli("activate", "--expect", previous, "--target", target, "--candidate")

    def test_shared_kit_switch_rollback_and_restart(self):
        previous = "empty"
        for channel in ("development", "stable"):
            summary = self.stage(channel, "--web", "studio")
            self.assertNotIn("files", summary)
            self.assertNotIn("tools", summary)
            self.assertEqual(summary["channel"], channel)
            self.cli("activate", "--expect", previous, "--target", summary["id"], ok=False)
            self.activate(summary["id"], previous)
            self.assertEqual(summary, self.cli("verify"))
            active = runpy.run_path(str(self.tools / "release.py"))["active"](self.root)
            self.assertEqual(active["tools"]["entry.py"], RELEASE["sha"](self.tools / "entry.py"))
            self.assertIn("runtime/edge.conf", active["files"])
            self.assertIn("studio/index.html", active["files"])
            env = {"AUTH_METHODS": "external,internal", "OIDC_NATIVE_CLIENT": "app", "WEB_ROOT": "unused"}
            for _ in range(2):
                self.assertEqual(self.cli("run", "studio", env=env), "disabled")
                self.assertEqual(self.cli("run", "identity"), "disabled")
                self.assertEqual(self.cli("run", "studio", env={**env, "ENABLE_WEB": "1"}),
                                 str(self.root / "releases" / summary["id"] / "studio"))
            self.cli("run", "admin", env={**env, "ENABLE_WEB": "1"}, ok=False)
            self.cli("run", "studio", ok=False)
            if previous != "empty":
                self.cli("rollback", "--expect", summary["id"], "--target", previous, "--candidate")
                self.assertEqual(self.cli("verify")["id"], previous)
            previous = summary["id"]

    def test_missing_kit_or_tampered_download_fails_before_activation(self):
        kit = self.source / KIT
        kit.write_bytes(b"changed")
        self.assertIn("digest mismatch", self.stage(ok=False))
        kit.unlink()
        self.stage(ok=False)
        self.assertEqual(self.cli("verify"), {"id": "empty"})

    def test_incomplete_or_mixed_kit_rejected_even_if_pinned(self):
        for edit in (dict(channel="development"), dict(commit="cd" * 32), dict(status="release"),
                     dict(version="8.9.10")):
            with self.subTest(edit=edit):
                self.put(KIT, sample("tools", **edit))
                self.stage(ok=False)
        for name in ("routes.py", "entry.example.json"):
            files = sample("tools")
            files.pop(name)
            self.put(KIT, files)
            self.assertIn(name, self.stage(ok=False))
        self.assertEqual(self.cli("verify"), {"id": "empty"})

    def test_mixed_runtime_or_missing_template_leaves_current_intact(self):
        identity = self.stage()["id"]
        self.activate(identity)
        files = sample("runtime")
        files.pop("edge.conf")
        self.put(self.backend, files)
        self.assertIn("edge.conf", self.stage(ok=False))
        for edit in (dict(commit="cd" * 32), dict(status="release"), dict(channel="stable")):
            with self.subTest(edit=edit):
                self.put(self.backend, sample("runtime", **edit))
                self.assertIn("identity mismatch", self.stage(ok=False))
        self.assertEqual(self.cli("verify")["id"], identity)
        self.assertEqual([p.name for p in (self.root / "releases").iterdir()], [identity])

    def test_installed_assets_and_tools_are_rechecked_before_use(self):
        identity = self.stage()["id"]
        self.activate(identity)
        for file in (self.tools / "entry.example.json", self.tools / "routes.py",
                     self.root / "current/runtime/edge.conf"):
            with self.subTest(file=file.name):
                data = file.read_bytes()
                for content in (b"changed", None):
                    file.unlink()
                    if content:
                        file.write_bytes(content)
                        file.chmod(0o400)
                    self.cli("verify", ok=False)
                    self.cli("run", "hotel", ok=False)
                    file.unlink(missing_ok=True)
                    file.write_bytes(data)
                    file.chmod(0o400)
                self.assertEqual(self.cli("verify")["id"], identity)


if __name__ == "__main__":
    unittest.main()
