"""Exercise the actual CLI against a synthetic build in a temporary directory."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).with_name("evidence.py").resolve()


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


class CommandLine(unittest.TestCase):
    def invoke(self, *args, raw=b"", code=0):
        result = subprocess.run(
            [sys.executable, "-I", "-B", CLI, *args],
            input=raw,
            capture_output=True,
            check=False,
            cwd=self.root,
            timeout=30,
        )
        self.assertEqual(result.returncode, code, result.stderr)
        if code == 2:
            self.assertEqual(result.stdout, b"")
            self.assertTrue(result.stderr.startswith(b"Rejected ("))
            self.assertNotIn(b"private-input", result.stderr)
            return result.stderr
        self.assertFalse(result.stderr)
        return result.stdout

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = self.root / "store"
        self.manifest = self.root / "candidate.json"
        (self.root / "release.json").write_bytes(
            b'{"softwareVersion":"0.0.0","previewVersion":"0.0.0-preview",'
            b'"sdkVersion":"0.0.1","protocolVersion":5}'
        )
        (self.root / "dependencies.lock").write_bytes(b"test-lock")
        (self.root / "server.bin").write_bytes(b"synthetic server")
        (self.root / "bundle.bin").write_bytes(b"synthetic web")
        self.snapshot = (
            "snapshot",
            "--scope",
            "candidate",
            "--channel",
            "preview",
            "--revision",
            sha("revision")[:40],
            "--release",
            "release.json",
            "--lock",
            "dependencies.lock",
            "--artifact",
            "server=server.bin",
            "--artifact",
            "web-traveler=bundle.bin",
        )
        self.manifest.write_bytes(self.invoke(*self.snapshot))
        self.pin = self.invoke("pin", "--manifest", self.manifest).decode().strip()
        self.opts = ("--manifest", self.manifest, "--pin", self.pin, "--store", self.store)
        self.partial = {
            "schema": 1,
            "candidate": self.pin,
            "case": "W02",
            "phase": "self",
            "operator": sha("alias"),
            "run": sha("run"),
            "conditions": sha("conditions"),
            "evidence": None,
            "architecture": "browser",
            "site": "universal",
            "device": {"kind": "harness", "runtime": "chromium"},
            "services": dict.fromkeys(("hotel", "identity", "route", "source"), "missing"),
            "artifacts": {"server": sha("synthetic server"), "W02": sha("synthetic web")},
            "events": [],
        }

    def collect(self, data, code=0):
        return self.invoke("collect", *self.opts, raw=json.dumps(data).encode(), code=code)

    def test_snapshot_hashes_artifacts_locks_and_channel(self):
        data = json.loads(self.manifest.read_bytes())
        self.assertEqual(set(data["artifacts"]), {"server", "W01", "W02", "W03", "W04"})
        self.assertEqual(data["artifacts"]["W02"], sha("synthetic web"))
        self.assertEqual(data["version"], "0.0.0-preview")
        self.assertEqual(data["sdk"], "0.0.1")
        self.assertEqual(data["protocol"], 5)
        self.invoke(*self.snapshot, "--artifact", "W03=bundle.bin", code=2)
        (self.root / "dependencies.lock").write_bytes(b"changed-lock")
        self.manifest.write_bytes(self.invoke(*self.snapshot))
        self.invoke("report", *self.opts, code=2)
        self.assertFalse(self.store.exists())

    def test_missing_and_partial_records(self):
        plan = json.loads(self.invoke("plan", "--case", "W02"))
        self.assertEqual(plan["target"]["site"], "universal")
        empty = json.loads(self.invoke("report", *self.opts, "--require-records", code=1))
        self.assertFalse(self.store.exists())
        self.assertEqual(len(empty["outstanding"]), 48)
        self.partial["events"] = [
            {
                "step": "invite.A.paste",
                "seq": 1,
                "product": "traveler",
                "result": "offline-empty-profile",
                "changes": 0,
                "actor": "A",
                "account": 7,
                "trace": 9,
                "hotel": 5,
                "origin": 6,
                "route": [1, 2, 3],
            }
        ]
        result = json.loads(self.collect(self.partial))
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(json.loads(self.collect(self.partial)), result)
        self.assertEqual(len(list(self.store.glob("*.json"))), 1)
        report = json.loads(self.invoke("report", *self.opts))
        self.assertEqual(report["rows"]["W02"]["self"]["attempts"], [result])
        self.assertIn("未验证", self.invoke("report", *self.opts, "--text").decode())

    def test_malformed_input_not_echoed_or_stored(self):
        self.invoke("collect", *self.opts, raw=b"private-input", code=2)
        self.invoke("collect", *self.opts, "--private-input", code=2)
        self.collect({**self.partial, "status": "passed", "url": "private-input"}, 2)
        self.collect({**self.partial, "operator": "private-input"}, 2)
        self.collect({**self.partial, "candidate": sha("other")}, 2)
        self.collect({**self.partial, "artifacts": {"W02": sha("other")}}, 2)
        self.assertFalse(self.store.exists())

    def test_record_tamper_and_mixed_archive(self):
        self.collect(self.partial)
        record = next(self.store.glob("*.json"))
        self.assertEqual(sha(record.read_text()), record.stem)
        saved = record.read_bytes()
        record.write_bytes(saved + b" ")
        self.invoke("report", *self.opts, code=2)
        self.collect({**self.partial, "run": sha("different")}, 2)
        record.write_bytes(saved)
        (self.root / "server.bin").write_bytes(b"other-server")
        self.manifest.write_bytes(self.invoke(*self.snapshot))
        other = self.invoke("pin", "--manifest", self.manifest).decode().strip()
        self.assertNotEqual(self.pin, other)
        args = ("--manifest", self.manifest, "--pin", other, "--store", self.store)
        self.assertIn(b"mixed-archive", self.invoke("report", *args, code=2))
        (self.store / "candidate.sha256").write_bytes(other.encode())
        self.assertIn(b"wrong-batch", self.invoke("report", *args, code=2))

    def test_invite_adapter_is_support_only(self):
        args = (
            "invite-ui",
            *self.opts,
            "--phase",
            "self",
            "--engine",
            "chromium",
            "--operator",
            sha("tester"),
            "--conditions",
            sha("harness"),
            "--run",
            sha("one"),
        )
        lines = [
            f"chromium {name} 5 offline connection-form checks passed".encode()
            for name in ("traveler", "studio", "admin")
        ]
        out = b"\r\n".join(lines) + b"\r\n"
        self.invoke(*args, raw=lines[0], code=2)
        self.invoke(*args, raw=out + b"private-input", code=2)
        self.invoke(*args, raw=out.replace(b"chromium", b"firefox"), code=2)
        self.assertFalse(self.store.exists())
        row = json.loads(self.invoke(*args, raw=out))
        self.assertEqual(row["status"], "support-only")
        report = json.loads(self.invoke("report", *self.opts, "--require-records", code=1))
        self.assertEqual(report["support"], [row])
        self.assertEqual(len(report["outstanding"]), 48)


if __name__ == "__main__":
    unittest.main()
