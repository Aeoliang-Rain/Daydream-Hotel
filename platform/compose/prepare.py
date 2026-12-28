"""Build a local Linux image from one authenticated Daydream release. Python 3.11+."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import urllib.request


HERE = Path(__file__).resolve().parent
PLATFORM = HERE.parent
PRODUCTS = ("traveler", "studio", "admin")


def prepare(source, pin, channel, candidate, context):
    version = json.loads((PLATFORM / "release.json").read_bytes())["softwareVersion"]
    preview = channel == "development"
    suffix = "-candidate" if candidate else ""
    web = version + ("-preview" if preview else "")
    archive = f"daydream-linux-x64-{channel}-{version}{suffix}.tar.gz"
    names = [archive] + [f"{p}-web-{web}{suffix}.tar.gz" for p in PRODUCTS]
    incoming = context / "incoming"
    incoming.mkdir()
    manifest = source / "SHA256SUMS"
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 1048576:
        raise ValueError("need the original release SHA256SUMS")
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("untrusted manifest")
    (incoming / "SHA256SUMS").write_bytes(raw)
    trusted = {}
    for line in raw.decode("ascii").splitlines():
        row = re.fullmatch(r"([a-f0-9]{64})  (?:\./)?([a-zA-Z0-9_.-]+)", line)
        if not row or row[2] in trusted:
            raise ValueError("invalid or duplicated manifest entry")
        trusted[row[2]] = row[1]
    for name in names:
        item = source / name
        if item.is_symlink() or not item.is_file() or item.stat().st_size > 512 * 1024**2:
            raise ValueError(f"missing or invalid archive: {name}")
        dst = incoming / name
        shutil.copyfile(item, dst)
        with dst.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != trusted.get(name):
                raise ValueError(f"untrusted {name}")
    # Keep the repository, local environment, other downloads and Docker credentials out.
    for file in (HERE / "Dockerfile", HERE / "runtime.py", HERE / "init.py",
                 HERE / "nginx.conf", PLATFORM / "transfer/deploy/release.py"):
        shutil.copyfile(file, context / file.name)
    (context / "args.json").write_text(json.dumps(
        ["--pin", pin, "--version", version, "--channel", channel]
        + (["--candidate"] if candidate else [])
        + [arg for p in PRODUCTS for arg in ("--web", p)]
    ), encoding="ascii")
    return web


PREVIEW_PIN = "4562c99f25bd7121c45f3ad9ea89472a5a299e936e10968ea69467f454a4d5c8"
PREVIEW_URL = "https://github.com/Aeoliang-Rain/Daydream-Hotel/releases/download/0.3.1-preview/"


def download_preview(dest):
    dest.mkdir()
    files = ["SHA256SUMS", "daydream-linux-x64-development-0.3.1-candidate.tar.gz"]
    files += [f"{p}-web-0.3.1-preview-candidate.tar.gz" for p in PRODUCTS]
    for name in files:
        print(f"Downloading {name}", flush=True)
        with urllib.request.urlopen(PREVIEW_URL + name, timeout=90) as r, (dest / name).open("xb") as f:
            remaining = 1048576 if name == "SHA256SUMS" else 128 * 1024**2
            for block in iter(lambda: r.read(256 * 1024), b""):
                remaining -= len(block)
                if remaining < 0:
                    raise ValueError(f"unexpected size: {name}")
                f.write(block)
        if name == "SHA256SUMS" and hashlib.sha256((dest / name).read_bytes()).hexdigest() != PREVIEW_PIN:
            raise ValueError("untrusted preview manifest")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--download-preview", action="store_true")
    parser.add_argument("--pin", help="independently trusted SHA256SUMS digest")
    parser.add_argument("--channel", choices=["development", "stable"])
    parser.add_argument("--candidate", action="store_true", help="explicitly accept a test build")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ddh-build-") as root:
        context = Path(root) / "context"
        context.mkdir()
        if args.download_preview:
            if not args.candidate or args.source or args.pin or args.channel:
                parser.error("use --download-preview --candidate alone")
            args.source = Path(root) / "download"
            args.pin, args.channel = PREVIEW_PIN, "development"
            download_preview(args.source)
        elif not (args.source and args.pin and args.channel):
            parser.error("supply --source, --pin and --channel")
        version = prepare(args.source, args.pin, args.channel, args.candidate, context)
        image = f"daydream-local/backend:{version}-{args.pin[:16]}"
        subprocess.run(["docker", "build", "--platform=linux/amd64", "--tag", image, context],
                       check=True)
        print(f"DDH_IMAGE={image}")


if __name__ == "__main__":
    main()
