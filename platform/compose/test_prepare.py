"""Offline checks for the context passed to BuildKit."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("prepare", Path(__file__).with_name("prepare.py"))
prepare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prepare)


class TestPreparation(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        base = Path(folder.name)
        self.source = base / "source"
        self.source.mkdir()
        self.context = base / "context"
        self.context.mkdir()
        self.version = json.loads((prepare.PLATFORM / "release.json").read_bytes())["softwareVersion"]
        self.names = [f"daydream-linux-x64-development-{self.version}-candidate.tar.gz",
                      f"daydream-deploy-linux-{self.version}-candidate.tar.gz"]
        self.names += [f"{p}-web-{self.version}-preview-candidate.tar.gz" for p in prepare.PRODUCTS]
        self.rows = []
        for name in self.names:
            content = name.encode()
            (self.source / name).write_bytes(content)
            self.rows.append(hashlib.sha256(content).hexdigest() + "  " + name)

    def build(self, *, pin=None, candidate=True, products=prepare.PRODUCTS):
        manifest = "\n".join(self.rows).encode()
        (self.source / "SHA256SUMS").write_bytes(manifest)
        return prepare.prepare(self.source, pin or hashlib.sha256(manifest).hexdigest(),
                               "development", candidate, self.context, products)

    def test_no_other_downloads_or_secrets(self):
        (self.source / ".env").write_text("not a build input")
        (self.source / "server.key").write_text("unrelated file")
        self.assertEqual(self.build(), self.version + "-preview")
        self.assertEqual({p.name for p in (self.context / "incoming").iterdir()},
                         {"SHA256SUMS", *self.names})
        self.assertEqual({p.name for p in self.context.iterdir()},
                         {"incoming", "Dockerfile", "release.py", "args.json", "runtime.py",
                          "init.py", "nginx.conf", "routes.py"})

    def test_manifest_pin(self):
        with self.assertRaisesRegex(ValueError, "manifest"):
            self.build(pin="0" * 64)

    def test_duplicate_entry(self):
        self.rows.append(self.rows[0])
        with self.assertRaisesRegex(ValueError, "duplicated"):
            self.build()

    def test_missing_digest(self):
        self.rows.pop()
        with self.assertRaisesRegex(ValueError, "untrusted"):
            self.build()

    def test_modified_archive(self):
        (self.source / self.names[0]).write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "untrusted"):
            self.build()

    def test_native_image_requires_matching_tools(self):
        (self.source / self.names[1]).write_bytes(b"altered deployment tools")
        with self.assertRaisesRegex(ValueError, "untrusted"):
            self.build(products=())

    def test_missing_tools(self):
        (self.source / self.names[1]).unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            self.build(products=())

    def test_preview_requires_explicit_opt_in(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            self.build(candidate=False)

    def test_original_manifest_is_checked_before_any_archive(self):
        with self.assertRaisesRegex(ValueError, "manifest"):
            self.build(pin="1" * 64)
        self.assertEqual(list((self.context / "incoming").iterdir()), [])

    def test_native_artifact_does_not_require_web(self):
        self.build(products=())
        self.assertEqual({p.name for p in (self.context / "incoming").iterdir()},
                         {"SHA256SUMS", *self.names[:2]})

    def test_only_the_requested_website_is_packaged(self):
        self.build(products=["admin"])
        self.assertEqual({p.name for p in (self.context / "incoming").iterdir()},
                         {"SHA256SUMS", *self.names[:2], self.names[-1]})

    def test_duplicate_web_opt_in(self):
        with self.assertRaisesRegex(ValueError, "duplicated"):
            self.build(products=["admin", "admin"])


if __name__ == "__main__":
    unittest.main()
