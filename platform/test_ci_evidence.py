"""Temporary synthetic exports only. No CI access, build, or Android device."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

SPEC = importlib.util.spec_from_file_location("ci_evidence", Path(__file__).with_name("ci_evidence.py"))
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)
HEAD, REPO = "a" * 64, "example/local-fixture"

# Files emitted by ci.sh and guest-kit.py, independent of the auditor's allowlist.
CANDIDATE_FILES = {
    "daydream-guest-0.7.0.zip", "daydream-guest-0.7.0.json", "daydream-sdk-0.7.0.tgz", "daydream-templates-0.1.1.zip",
    "daydream-deploy-linux-0.3.3-candidate.tar.gz", "runtime-dependencies.txt",
    "daydream-linux-x64-development-0.3.3-candidate.tar.gz",
    "daydream-linux-x64-stable-0.3.3-candidate.tar.gz",
    "daydream-rust-node-linux-x64-0.7.0-candidate.tar.gz",
    "daydream-studio-rust-windows-x64-0.7.0.zip",
    "admin-web-0.3.3-candidate.tar.gz", "admin-web-0.3.3-preview-candidate.tar.gz",
    "studio-web-0.3.3-candidate.tar.gz", "studio-web-0.3.3-preview-candidate.tar.gz",
    "traveler-web-0.3.3-candidate.tar.gz", "traveler-web-0.3.3-preview-candidate.tar.gz",
    "development-admin.ldd", "development-hotel.ldd", "development-hotel-transfer.ldd",
    "development-identity.ldd", "development-studio.ldd", "development-traveler.ldd",
    "stable-admin.ldd", "stable-hotel.ldd", "stable-hotel-transfer.ldd",
    "stable-identity.ldd", "stable-studio.ldd", "stable-traveler.ldd",
}


class Checks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_no_execution_from_empty_or_incomplete_suite(self):
        with self.assertRaises(ValueError):
            ci.record(ci.R1, ci.FINAL[ci.R1])
        with self.assertRaises(ValueError):
            ci.record(ci.WEB, "")
        with patch.object(ci, "ROOT", self.root):
            (self.root / ci.R1).write_text(ci.FINAL[ci.R1], "utf8")
            with self.assertRaises(ValueError):
                ci.discover(ci.R1)
            (self.root / ci.WEB).write_text(ci.FINAL[ci.WEB], "utf8")
            with self.assertRaises(ValueError):
                ci.discover(ci.WEB)

    def test_test_classes_cannot_ship(self):
        path = self.root / "fixture.apk"
        with ZipFile(path, "w") as out:
            out.writestr("classes.dex", b"placeholder")
            out.writestr("classes2.dex", ci.ANDROID.encode())
        with self.assertRaisesRegex(ValueError, "Host suite"):
            ci.android(path, "admin", ci.VERSIONS[0], "arm64-v8a", "")

    def test_empty_exports_cannot_pass(self):
        result = ci.audit(self.root, REPO, HEAD)
        self.assertFalse(result["complete"])
        self.assertTrue(all("issue" in gate for gate in result["gates"]))

    def fixture_zip(self, archive, files, *, changed=None, unhashed=None):
        lines = []
        with ZipFile(archive, "w") as out:
            for file in sorted(files):
                raw = (self.root / file).read_bytes() if file.endswith(".apk") else b"fixture"
                if file != unhashed:
                    lines.append(f"{ci.sha256(raw).hexdigest()}  ./{file}\n")
                out.writestr(file, b"changed" if file == changed else raw)
            out.writestr("SHA256SUMS", "".join(lines))
        return "sha256:" + ci.sha256(archive.read_bytes()).hexdigest()

    def test_candidate_guest_evidence(self):
        archive = self.root / "platform-candidates-1.zip"
        guest = "daydream-guest-0.7.0.json"
        digest = self.fixture_zip(archive, CANDIDATE_FILES)
        hashes = ci.inspect_zip(archive, "platform-candidates", digest, {})
        self.assertEqual(set(hashes), CANDIDATE_FILES)
        self.assertEqual(hashes[guest], ci.sha256(b"fixture").hexdigest())
        for files, options, error in [
            (CANDIDATE_FILES - {guest}, {}, "unexpected contents"),
            (CANDIDATE_FILES | {"unknown.json"}, {}, "unexpected contents"),
            (CANDIDATE_FILES, {"unhashed": guest}, "incomplete SHA256SUMS"),
            (CANDIDATE_FILES, {"changed": guest}, "file digest mismatch"),
        ]:
            with self.subTest(files=len(files), options=options):
                digest = self.fixture_zip(archive, files, **options)
                with self.assertRaisesRegex(ValueError, error):
                    ci.inspect_zip(archive, "platform-candidates", digest, {})

    def fixtures(self):
        # In-memory names and inert bytes exercise the parser, never accepted as real receipts.
        for index, (key, (name, event, jobs, stems)) in enumerate(ci.GATES.items(), 1):
            folder = self.root / key
            folder.mkdir()
            path = f".github/workflows/{key}.yml"
            run = dict(name=name, event=event, path=path, head_branch="dev", head_sha=HEAD,
                       id=index, workflow_id=index + 10, run_attempt=1, status="completed",
                       conclusion="success", repository=dict(full_name=REPO, id=9),
                       head_repository=dict(id=9))
            (folder / "run.json").write_text(json.dumps(run), "utf8")
            meta = []
            for number, (label, job) in enumerate(jobs.items(), 1):
                meta.append(dict(name=label, run_id=index, id=index * 10 + number,
                                 status="completed", conclusion="success"))
                binding = dict(run_id=str(index), run_attempt="1", head=HEAD)
                proof = dict(binding, sha=HEAD, event=event, ref="refs/heads/dev", job=job,
                             workflow=f"{REPO}/{path}@refs/heads/dev")
                reports = []
                if label == "milestone":
                    phases = "\n".join(f"R1 Phase {name} OK:" for name in ci.discover(ci.R1))
                    reports = [ci.record(ci.R1, phases + "\n" + ci.FINAL[ci.R1]),
                               ci.record(ci.WEB, ci.FINAL[ci.WEB])]
                if label == "android":
                    for product in ("traveler", "admin"):
                        for variant in (*ci.VERSIONS, "emulator"):
                            em = variant == "emulator"
                            prefix = variant if em else f"arm64-{variant}"
                            apk = self.root / f"{product}-{prefix}-unsigned.apk"
                            with ZipFile(apk, "w") as out:
                                out.writestr("classes.dex", b"fixture")
                            reports.append(ci.android(
                                apk, product, ci.VERSIONS[1] if em else variant,
                                "x86_64" if em else "arm64-v8a",
                                ci.FINAL[ci.ANDROID] if not em and product == "traveler" else "",
                            ))
                lines = [json.dumps(proof)] + [
                    "CI08 " + json.dumps(dict(binding, scope="github-actions", **r)) for r in reports
                ]
                (folder / (label + ".log")).write_text("\n".join(lines), "utf8")
            artifacts = []
            for i, stem in enumerate(stems, 1):
                archive = folder / (stem + "-1.zip")
                files = CANDIDATE_FILES if stem == "platform-candidates" else ci.expected_files(stem)
                digest = self.fixture_zip(archive, files)
                artifacts.append(dict(name=stem + "-1", id=i, expired=False,
                                      size_in_bytes=archive.stat().st_size, digest=digest,
                                      workflow_run=dict(id=index, head_sha=HEAD)))
            for kind, rows in (("jobs", meta), ("artifacts", artifacts)):
                page = {kind: rows, "total_count": len(rows)}
                (folder / (kind + ".json")).write_text(json.dumps(page), "utf8")

    def test_unexpected_artifacts_stop_acceptance(self):
        self.fixtures()
        path = self.root / "desktop-ci" / "artifacts.json"
        data = ci.read_json(path)
        data["artifacts"].append(dict(data["artifacts"][0], name="unreviewed-package-1", id=99))
        data["total_count"] += 1
        path.write_text(json.dumps(data), "utf8")
        result = ci.audit(self.root, REPO, HEAD)
        self.assertFalse(result["complete"])
        self.assertIn("Unexpected artifact", str(result["gates"][2]))

    def test_raw_archives_and_test_packages_are_separate(self):
        self.fixtures()
        mobile = self.root / "desktop-ci" / "platform-android-1.zip"
        emulator = mobile.with_name("platform-emulator-1.zip")
        self.assertEqual(len(ci.expected_files("platform-android")), 4)
        self.assertEqual(len(ci.expected_files("platform-windows")), 12)
        self.assertEqual(ci.expected_files("platform-candidates"), CANDIDATE_FILES)
        with self.assertRaisesRegex(ValueError, "unexpected contents"):
            ci.inspect_zip(emulator, "platform-android", "sha256:" + ci.sha256(emulator.read_bytes()).hexdigest(), {})
        mobile.write_bytes(emulator.read_bytes())
        self.assertFalse(ci.audit(self.root, REPO, HEAD)["complete"])

    def test_same_candidate_and_attempt_and_no_missing_results(self):
        self.fixtures()
        self.assertTrue(ci.audit(self.root, REPO, HEAD)["complete"])
        self.assertFalse(ci.audit(self.root, REPO, "b" * 64)["complete"])
        android_count = len(ci.discover(ci.ANDROID))
        preset_count = len(ci.discover(ci.R1))
        for file, before, after in [
            ("desktop-ci/android.log", '"run_attempt": "1"', '"run_attempt": "2"'),
            ("desktop-ci/android.log", f'"executed": {android_count}', '"executed": 0'),
            ("desktop-ci/artifacts.json", "platform-emulator-1", "platform-emulator-2"),
            ("ci/milestone.log", f'"passed": {preset_count}', f'"passed": {preset_count - 1}'),
            ("ci/milestone.log", 'github-actions', 'local-check'),
            ("ci/run.json", '"completed"', '"in_progress"'),
            ("dev/jobs.json", '"success"', '"skipped"'),
        ]:
            with self.subTest(file=file):
                target = self.root / file
                original = target.read_text("utf8")
                self.assertIn(before, original)
                target.write_text(original.replace(before, after), "utf8")
                self.assertFalse(ci.audit(self.root, REPO, HEAD)["complete"])
                target.write_text(original, "utf8")


if __name__ == "__main__":
    unittest.main()
