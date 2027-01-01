"""Build a local Linux image from one authenticated Daydream release. Python 3.11+."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
PLATFORM = HERE.parent
PRODUCTS = ("traveler", "studio", "admin")


def prepare(source, pin, channel, candidate, context, products=()):
    if len(set(products)) != len(products) or not set(products) <= set(PRODUCTS):
        raise ValueError("invalid or duplicated product")
    version = json.loads((PLATFORM / "release.json").read_bytes())["softwareVersion"]
    preview = channel == "development"
    suffix = "-candidate" if candidate else ""
    web = version + ("-preview" if preview else "")
    archive = f"daydream-linux-x64-{channel}-{version}{suffix}.tar.gz"
    tools = f"daydream-deploy-linux-{version}{suffix}.tar.gz"
    names = [archive, tools] + [f"{p}-web-{web}{suffix}.tar.gz" for p in products]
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
    for file in (HERE / "Dockerfile", HERE / "runtime.py", HERE / "init.py", HERE / "nginx.conf",
                 PLATFORM / "transfer/deploy/release.py", PLATFORM / "transfer/deploy/routes.py"):
        shutil.copyfile(file, context / file.name)
    (context / "args.json").write_text(json.dumps(
        ["--pin", pin, "--version", version, "--channel", channel]
        + (["--candidate"] if candidate else [])
        + [arg for p in products for arg in ("--web", p)]
    ), encoding="ascii")
    return web


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--pin", required=True, help="independently trusted SHA256SUMS digest")
    parser.add_argument("--channel", choices=["development", "stable"], required=True)
    parser.add_argument("--web", action="append", default=[], choices=PRODUCTS)
    parser.add_argument("--candidate", action="store_true", help="explicitly accept a test build")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ddh-build-") as root:
        context = Path(root) / "context"
        context.mkdir()
        version = prepare(args.source, args.pin, args.channel, args.candidate, context, args.web)
        flavor = "-".join(sorted(args.web)) or "native"
        image = f"daydream-local/backend:{version}-{args.pin[:16]}-{flavor}"
        subprocess.run(["docker", "build", "--platform=linux/amd64", "--tag", image, context],
                       check=True)
        print(f"DDH_IMAGE={image}")


if __name__ == "__main__":
    main()
