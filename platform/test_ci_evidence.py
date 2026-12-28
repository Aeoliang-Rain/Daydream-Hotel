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
                lines = []
                with ZipFile(archive, "w") as out:
                    for file in sorted(ci.expected_files(stem)):
                        raw = (self.root / file).read_bytes() if file.endswith(".apk") else b"fixture"
                        lines.append(f"{ci.sha256(raw).hexdigest()}  ./{file}\n")
                        out.writestr(file, raw)
                    out.writestr("SHA256SUMS", "".join(lines))
                artifacts.append(dict(name=stem + "-1", id=i, expired=False,
                                      size_in_bytes=archive.stat().st_size,
                                      digest="sha256:" + ci.sha256(archive.read_bytes()).hexdigest(),
                                      workflow_run=dict(id=index, head_sha=HEAD)))
            for kind, rows in (("jobs", meta), ("artifacts", artifacts)):
                page = {kind: rows, "total_count": len(rows)}
                (folder / (kind + ".json")).write_text(json.dumps(page), "utf8")

    def test_optional_legacy_entries_are_metadata_only(self):
        self.fixtures()
        path = self.root / "desktop-ci" / "artifacts.json"
        data = ci.read_json(path)
        data["artifacts"].append(dict(data["artifacts"][0], name="windows-preview-1", id=99))
        data["total_count"] += 1
        path.write_text(json.dumps(data), "utf8")
        result = ci.audit(self.root, REPO, HEAD)
        self.assertTrue(result["complete"])
        self.assertEqual(result["gates"][2]["artifacts"][-1]["scope"], "legacy-metadata-only")

    def test_raw_archives_and_test_packages_are_separate(self):
        self.fixtures()
        mobile = self.root / "desktop-ci" / "platform-android-1.zip"
        emulator = mobile.with_name("platform-emulator-1.zip")
        self.assertEqual(len(ci.expected_files("platform-android")), 4)
        self.assertEqual(len(ci.expected_files("platform-windows")), 12)
        self.assertEqual(len(ci.expected_files("platform-candidates")), 26)
        with self.assertRaisesRegex(ValueError, "unexpected contents"):
            ci.inspect_zip(emulator, "platform-android", "sha256:" + ci.sha256(emulator.read_bytes()).hexdigest(), {})
        mobile.write_bytes(emulator.read_bytes())
        self.assertFalse(ci.audit(self.root, REPO, HEAD)["complete"])

    def test_same_candidate_and_attempt_and_no_missing_results(self):
        self.fixtures()
        self.assertTrue(ci.audit(self.root, REPO, HEAD)["complete"])
        self.assertFalse(ci.audit(self.root, REPO, "b" * 64)["complete"])
        for file, before, after in [
            ("desktop-ci/android.log", '"run_attempt": "1"', '"run_attempt": "2"'),
            ("desktop-ci/android.log", '"executed": 11', '"executed": 0'),
            ("desktop-ci/artifacts.json", "platform-emulator-1", "platform-emulator-2"),
            ("ci/milestone.log", '"passed": 10', '"passed": 9'),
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
