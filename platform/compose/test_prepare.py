"""Offline checks for the context passed to BuildKit."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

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
        self.names = ["daydream-linux-x64-development-0.3.1-candidate.tar.gz"]
        self.names += [p + "-web-0.3.1-preview-candidate.tar.gz" for p in prepare.PRODUCTS]
        self.rows = []
        for name in self.names:
            content = name.encode()
            (self.source / name).write_bytes(content)
            self.rows.append(hashlib.sha256(content).hexdigest() + "  " + name)

    def build(self, *, pin=None, candidate=True):
        manifest = "\n".join(self.rows).encode()
        (self.source / "SHA256SUMS").write_bytes(manifest)
        return prepare.prepare(self.source, pin or hashlib.sha256(manifest).hexdigest(),
                               "development", candidate, self.context)

    def test_no_other_downloads_or_secrets(self):
        (self.source / ".env").write_text("not a build input")
        (self.source / "server.key").write_text("unrelated file")
        self.assertEqual(self.build(), "0.3.1-preview")
        self.assertEqual({p.name for p in (self.context / "incoming").iterdir()},
                         {"SHA256SUMS", *self.names})
        self.assertEqual({p.name for p in self.context.iterdir()},
                         {"incoming", "Dockerfile", "release.py", "args.json", "runtime.py",
                          "init.py", "nginx.conf"})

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

    def test_preview_requires_explicit_opt_in(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            self.build(candidate=False)

    def test_download_checks_manifest_first(self):
        from io import BytesIO
        with patch.object(prepare.urllib.request, "urlopen", return_value=BytesIO(b"wrong")) as get:
            with self.assertRaisesRegex(ValueError, "manifest"):
                prepare.download_preview(self.context / "download")
            self.assertEqual(get.call_count, 1)


if __name__ == "__main__":
    unittest.main()
