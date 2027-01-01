"""Test the Preview preparation CLI against synthetic, independently hashed inputs."""

import hashlib
from io import BytesIO
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile


HERE = Path(__file__).resolve().parent
TOOL = HERE / "prepare_preview.py"
FIXTURE = runpy.run_path(str(HERE.parent / "transfer/test_release.py"))
SERVER_NAME = "Daydream-Server-0.3.3-preview-linux-x64.tar.gz"
SDK_NAME = "Daydream-SDK-0.7.0.zip"
TEMPLATES = "daydream-templates-0.1.1.zip"
MANIFEST = "SHA256SUMS"
COMMIT = "ab" * 32
LEGAL = ("LICENSE", "THIRD-PARTY-NOTICES.txt")
RELEASE_README = "README-0.3.3-preview.md"
SERVER = (
    "daydream-linux-x64-development-0.3.3-candidate.tar.gz",
    "daydream-deploy-linux-0.3.3-candidate.tar.gz",
    "traveler-web-0.3.3-preview-candidate.tar.gz",
    "studio-web-0.3.3-preview-candidate.tar.gz",
    "admin-web-0.3.3-preview-candidate.tar.gz",
)
RUST_NODE = "daydream-rust-node-linux-x64-0.7.0-candidate.tar.gz"
SDK = (
    "daydream-sdk-0.7.0.tgz",
    "daydream-guest-0.7.0.zip",
    RUST_NODE,
    "daydream-studio-rust-windows-x64-0.7.0.zip",
)
CLIENTS = {
    "traveler-win-x64-0.3.3-preview.exe": "Daydream-Hotel-0.3.3-preview-windows-x64.exe",
    "traveler-win-x64-0.3.3-preview.msi": "Daydream-Hotel-0.3.3-preview-windows-x64.msi",
    "studio-win-x64-0.3.3-preview.exe": "Daydream-Studio-0.3.3-preview-windows-x64.exe",
    "studio-win-x64-0.3.3-preview.msi": "Daydream-Studio-0.3.3-preview-windows-x64.msi",
    "admin-win-x64-0.3.3-preview.exe": "Daydream-Admin-0.3.3-preview-windows-x64.exe",
    "admin-win-x64-0.3.3-preview.msi": "Daydream-Admin-0.3.3-preview-windows-x64.msi",
    "traveler-arm64-0.3.3-preview.apk": "Daydream-Hotel-0.3.3-preview-android-arm64.apk",
    "admin-arm64-0.3.3-preview.apk": "Daydream-Admin-0.3.3-preview-android-arm64.apk",
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def checksum_text(files, prefix=""):
    return "".join(f"{sha(files[name])}  {prefix}{name}\n" for name in sorted(files)).encode("ascii")


def candidate(name, commit=COMMIT, channel="development", **edits):
    if name in SERVER[2:]:
        product = name.partition("-")[0]
        fields = (f"revision={commit}", f"product={product}", "version=0.3.3-preview", "status=candidate")
    else:
        fields = (f"commit={commit}", "version=0.3.3", "status=candidate")
        if name == SERVER[0]:
            fields = (*fields, f"channel={channel}")
    kind = "runtime" if name == SERVER[0] else "tools" if name == SERVER[1] else product
    members = FIXTURE["members"](kind)
    members["BUILD"] = ("\n".join(fields) + "\n").encode("ascii")
    members.update(edits)
    return FIXTURE["archive"]({key: data for key, data in members.items() if data is not None})


def rust_node(commit=COMMIT, version="0.7.0", status="candidate"):
    return build_archive((f"commit={commit}", f"version={version}", f"status={status}"))


def build_archive(fields):
    data = ("\n".join(fields) + "\n").encode("ascii")
    buffer = BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        entry = tarfile.TarInfo("./BUILD")
        entry.size = len(data)
        archive.addfile(entry, BytesIO(data))
    return buffer.getvalue()


class PreparePreviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="prepare-preview-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "signed-source"
        self.source.mkdir()
        self.output = self.root / "prepared"
        names = (*CLIENTS, *SERVER, *SDK, *LEGAL, TEMPLATES, RELEASE_README)
        self.inputs = {name: ("fixture for " + name + "\n").encode("ascii") for name in names}
        self.inputs.update({name: candidate(name) for name in SERVER})
        self.inputs[RUST_NODE] = rust_node()
        for name, payload in self.inputs.items():
            (self.source / name).write_bytes(payload)
        self.pin = self.write_manifest(self.inputs, prefix="./")

    def write_manifest(self, files, prefix=""):
        checksum = checksum_text(files, prefix)
        (self.source / MANIFEST).write_bytes(checksum)
        return sha(checksum)

    def call(self, pin=None, output=None):
        return subprocess.run(
            [
                sys.executable, "-I", "-B", str(TOOL),
                "--source", str(self.source),
                "--pin", self.pin if pin is None else pin,
                "--out", str(self.output if output is None else output),
            ],
            cwd=self.root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )

    def rejected(self, pin=None):
        result = self.call(pin)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(self.output.exists(), "failed verification left an output directory")
        return result

    def verify_inner(self, files, expected_payloads):
        self.assertEqual(set(files), {*expected_payloads, *LEGAL, "README.md", MANIFEST})
        for name in (*expected_payloads, *LEGAL):
            self.assertEqual(files[name], self.inputs[name], name)
        self.assertTrue(files["README.md"].strip())
        content = {name: payload for name, payload in files.items() if name != MANIFEST}
        self.assertEqual(files[MANIFEST], checksum_text(content))
        return sha(files[MANIFEST])

    def test_success_copies_clients_and_binds_every_archive_member(self):
        result = self.call()
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["version"], "0.3.3-preview")
        self.assertEqual(receipt["sdk"], "0.7.0")
        self.assertEqual(receipt["attachments"], 12)
        self.assertEqual(receipt["templates"], "0.1.1")

        output = {path.name: path.read_bytes() for path in self.output.iterdir()}
        self.assertEqual(set(output), {*CLIENTS.values(), SERVER_NAME, SDK_NAME, "Daydream-Templates-0.1.1.zip", MANIFEST})
        self.assertEqual(output["Daydream-Templates-0.1.1.zip"], self.inputs[TEMPLATES])
        self.assertEqual(output[MANIFEST], checksum_text({name: payload for name, payload in output.items()
                                                         if name != MANIFEST}))
        self.assertEqual(receipt["sha256sums"], sha(output[MANIFEST]))
        for original, public in CLIENTS.items():
            self.assertEqual(output[public], self.inputs[original])

        with tarfile.open(self.output / SERVER_NAME, mode="r:gz") as server:
            members = server.getmembers()
            self.assertTrue(all(member.isfile() for member in members))
            self.assertEqual(len(members), len({member.name for member in members}))
            files = {}
            for member in members:
                with server.extractfile(member) as stream:
                    files[member.name] = stream.read()
            self.assertEqual(receipt["server_pin"], self.verify_inner(files, SERVER))
            guide = files["README.md"].decode("utf-8")
            self.assertIn("0.3.3-preview", guide)
            self.assertIn('platform/compose/prepare.py --source "$A" --pin "$PIN" --channel development --candidate', guide)
            self.assertIn('release.py "$R" stage "$A" --pin "$PIN" --channel development --version 0.3.3 --candidate', guide)
            self.assertIn("单域名分流", guide)
            self.assertLess(guide.index("默认外置登录，网站关闭"), guide.index("单域名分流"))
            self.assertIn("entry.example.json", guide)
            self.assertIn("edge.conf", guide)
            self.assertIn("sha256sum -c - && sha256sum -c SHA256SUMS", guide)

        with zipfile.ZipFile(self.output / SDK_NAME) as sdk:
            members = sdk.infolist()
            self.assertTrue(all(not member.is_dir() for member in members))
            self.assertEqual(len(members), len({member.filename for member in members}))
            files = {member.filename: sdk.read(member) for member in members}
            self.assertEqual(receipt["sdk_pin"], self.verify_inner(files, SDK))

        self.assertEqual({path.name: path.read_bytes() for path in self.source.iterdir()},
                         {**self.inputs, MANIFEST: checksum_text(self.inputs, prefix="./")})

    def test_bad_pin_does_not_create_output(self):
        self.rejected("0" * 64)

    def test_tampered_asset_does_not_create_output(self):
        (self.source / SERVER[0]).write_bytes(b"changed after the manifest was pinned")
        self.rejected()

    def test_existing_output_is_not_overwritten(self):
        self.output.mkdir()
        marker = self.output / "keep.txt"
        marker.write_bytes(b"original user file")
        result = self.call()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(list(self.output.iterdir()), [marker])
        self.assertEqual(marker.read_bytes(), b"original user file")

    def test_stable_input_rejected_even_with_a_matching_pin(self):
        inputs = dict(self.inputs)
        stable = SERVER[0].replace("-development-", "-stable-")
        (self.source / SERVER[0]).rename(self.source / stable)
        inputs[stable] = inputs.pop(SERVER[0])
        self.rejected(self.write_manifest(inputs))

    def test_stable_build_under_the_expected_filename_is_rejected(self):
        name = SERVER[0]
        payload = candidate(name, channel="stable")
        (self.source / name).write_bytes(payload)
        self.rejected(self.write_manifest({**self.inputs, name: payload}))

    def test_web_build_from_another_commit_is_rejected(self):
        name = SERVER[2]
        payload = candidate(name, commit="cd" * 32)
        (self.source / name).write_bytes(payload)
        self.rejected(self.write_manifest({**self.inputs, name: payload}))

    def test_checked_contents_required_even_with_valid_build_and_pin(self):
        for index, filename, payload in [
            (0, "edge.conf", None),
            (0, "edge.conf", b"include entry.conf; # changed"),
            (0, "release.json", b'{"softwareVersion":"1.0.0","previewVersion":"1.0.0-preview"}'),
            (0, "unknown.txt", b"extra"),
            (1, "entry.example.json", None),
            (1, "routes.py", None),
            (1, "entry.py", b"raise SystemExit('never execute candidate scripts')"),
            (1, "README.md", b"instructions from another build"),
            (2, "index.html", b'<html data-product="admin"></html>'),
        ]:
            name = SERVER[index]
            with self.subTest(file=filename, package=name):
                data = candidate(name, **{filename: payload})
                (self.source / name).write_bytes(data)
                result = self.rejected(self.write_manifest({**self.inputs, name: data}))
                self.assertIn("preview refused", result.stderr)
                (self.source / name).write_bytes(self.inputs[name])

    def test_kit_commit_must_match_the_backend(self):
        name = SERVER[1]
        data = candidate(name, commit="cd" * 32)
        (self.source / name).write_bytes(data)
        self.rejected(self.write_manifest({**self.inputs, name: data}))

    def reject_rust_node(self, payload):
        (self.source / RUST_NODE).write_bytes(payload)
        pin = self.write_manifest({**self.inputs, RUST_NODE: payload})
        result = self.rejected(pin)
        self.assertIn("wrong Rust node identity", result.stderr)

    def test_rust_node_from_another_commit_is_rejected(self):
        self.reject_rust_node(rust_node(commit="cd" * 32))

    def test_rust_node_with_software_instead_of_sdk_version_is_rejected(self):
        self.reject_rust_node(rust_node(version="0.3.3"))

    def test_rust_node_with_non_candidate_status_is_rejected(self):
        self.reject_rust_node(rust_node(status="stable"))

    def test_link_cannot_stand_in_for_a_build_marker(self):
        name = SERVER[2]
        buffer = BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            marker = tarfile.TarInfo("./BUILD")
            marker.type = tarfile.SYMTYPE
            marker.linkname = "identity.txt"
            archive.addfile(marker)
            data = f"revision={COMMIT}\nproduct=traveler\nversion=0.3.3-preview\nstatus=candidate\n".encode("ascii")
            target = tarfile.TarInfo("identity.txt")
            target.size = len(data)
            archive.addfile(target, BytesIO(data))
        payload = buffer.getvalue()
        (self.source / name).write_bytes(payload)
        self.rejected(self.write_manifest({**self.inputs, name: payload}))

    def test_missing_input_rejected_even_with_a_matching_pin(self):
        inputs = dict(self.inputs)
        (self.source / SDK[0]).unlink()
        inputs.pop(SDK[0])
        self.rejected(self.write_manifest(inputs))

    def test_extra_input_rejected_with_or_without_a_manifest_entry(self):
        extra = "unrelated.zip"
        data = b"unrelated fixture"
        (self.source / extra).write_bytes(data)
        with self.subTest(manifest_entry=False):
            self.rejected()
        with self.subTest(manifest_entry=True):
            self.rejected(self.write_manifest({**self.inputs, extra: data}))

    def test_duplicate_alias_in_manifest_rejected(self):
        content = checksum_text(self.inputs)
        name = SERVER[0]
        matching_alias = f"{sha(self.inputs[name])}  ./{name}\n".encode("ascii")
        (self.source / MANIFEST).write_bytes(content + matching_alias)
        self.rejected(sha(content + matching_alias))

    def test_filesystem_link_rejected_even_with_the_expected_content(self):
        name = SERVER[0]
        target = self.root / "valid-but-outside-source.tgz"
        target.write_bytes(self.inputs[name])
        path = self.source / name
        path.unlink()
        try:
            path.symlink_to(target)
        except OSError as error:
            if getattr(error, "winerror", None) != 1314:
                raise
            # Ordinary Windows accounts can still create hard links on NTFS.
            path.hardlink_to(target)
        self.rejected()
        self.assertEqual(target.read_bytes(), self.inputs[name])


if __name__ == "__main__":
    unittest.main()
