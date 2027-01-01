#!/usr/bin/env python3
"""Exercise both Linux candidates and the actual deployment kit in a temporary root."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

PLATFORM = Path(__file__).resolve().parents[1]
TOOLS = runpy.run_path(str(PLATFORM / "transfer/deploy/release.py"))
DOCS = runpy.run_path(str(PLATFORM / "package-runtime-docs.py"))


def verify(source, commit, pin):
    """Only run the packaged commands after checking them against the checkout."""
    version = json.loads((PLATFORM / "release.json").read_text("utf-8"))["softwareVersion"]
    trusted = TOOLS["manifest"](source, pin)
    with tempfile.TemporaryDirectory(prefix="hotel-check-") as work:
        root = Path(work).resolve()
        kit = root / "kit"
        actual, tools = TOOLS["tool_archive"](source, trusted, version, True, kit)
        if actual != commit:
            raise ValueError("deployment kit commit mismatch")
        for channel in ("development", "stable"):
            name = f"daydream-linux-x64-{channel}-{version}-candidate.tar.gz"
            meta, runtime = TOOLS["extract"](source / name, trusted[name], "runtime")
            if meta != dict(commit=commit, channel=channel, version=version, status="candidate"):
                raise ValueError("runtime identity mismatch")
            DOCS["check_sources"](tools, runtime)
        home = root / "test"
        home.mkdir(mode=0o700)

        def invoke(*args):
            result = subprocess.run(
                [sys.executable, "-I", "-B", kit / "release.py", home, *args],
                cwd=root, check=True, text=True, stdout=subprocess.PIPE, timeout=120,
            )
            return json.loads(result.stdout)

        before = "empty"
        products = sorted(TOOLS["PRODUCTS"])
        websites = [arg for product in products for arg in ("--web", product)]
        for channel in ("development", "stable"):
            # First run the native-only path, then install every optional site.
            for selected in ([], websites):
                info = invoke("stage", source, "--pin", pin, "--version", version,
                              "--channel", channel, "--candidate", *selected)
                if info != dict(id=info["id"], commit=commit, channel=channel, version=version,
                                pin=pin, status="candidate", web=products if selected else []):
                    raise ValueError("installed receipt mismatch")
                result = invoke("activate", "--target", info["id"], "--expect", before, "--candidate")
                if result["after"] != info or invoke("verify") != info:
                    raise ValueError("candidate activation mismatch")
                before = info["id"]
                print(f"Linux {channel} {version} at {commit} with {len(selected)//2} sites verified")
        invoke("rollback", "--target", "empty", "--expect", before)
        if invoke("verify") != {"id": "empty"}:
            raise ValueError("temporary rollback failed")
        subprocess.run(
            [sys.executable, "-I", "-B", PLATFORM / "compose/test_edge.py", "--kit", kit],
            cwd=root, check=True, timeout=240,
        )
        if hashlib.sha256((source / "SHA256SUMS").read_bytes()).hexdigest() != pin:
            raise ValueError("candidate manifest changed during checks")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--pin", required=True)
    args = parser.parse_args()
    verify(args.source.resolve(strict=True), args.commit, args.pin)
