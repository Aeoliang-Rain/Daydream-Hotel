#!/usr/bin/env python3
"""Verify, stage and switch complete CI outputs. Linux, Python 3.11+, no pip."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import tarfile
import tempfile

PRODUCTS = ("traveler", "studio", "admin")
EXECUTABLES = ("hotel", "identity", "hotel-transfer", *PRODUCTS)
DOCUMENTS = {
    "LICENSE",
    "BUILD",
    "release.json",
    "native-tunnel.conf",
    "README.md",
    "functions.md",
    "forgejo.md",
    "records.md",
    "identity.md",
    "versions.md",
    "storage.md",
    "transfer.md",
    "studio-data.md",
    "recovery.md",
    "rauthy-0.38.3.json",
    "forgejo-15.0.13.json",
    "SPOW-LICENSE.txt",
    "IDENTITY-NOTICE.md",
    "NotoSansSC-OFL.txt",
}
WEB_TEXT = {
    "BUILD",
    "index.html",
    "browser-shell.js",
    "notice.json",
    "NOTICE.txt",
    "LICENSE",
    "THIRD-PARTY-NOTICES.txt",
    "THREE-LICENSE.txt",
    "NotoSansSC-OFL.txt",
    "NotoSerifSC-OFL.txt",
    "JetBrainsMono-OFL.txt",
}
WEB_ASSET = re.compile(
    r"(?:assets|device)/[a-zA-Z0-9_-][a-zA-Z0-9._-]*\.(?:js|wasm|ttf|woff2?|css|svg|png|webp|ico|jpg)"
    r"|device/snippets/[a-zA-Z0-9_-][a-zA-Z0-9._-]*/[a-zA-Z0-9_-][a-zA-Z0-9._-]*\.js"
)
WEB_DIR = re.compile(
    r"(?:assets|device|device/snippets|device/snippets/[a-zA-Z0-9_-][a-zA-Z0-9._-]*)"
)
HEX = re.compile("[0-9a-f]{64}")
LIMIT = 512 * 1024 * 1024


def ensure(condition, message):
    if not condition:
        raise ValueError(message)


def sha(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def plain(path):
    mode = path.lstat()
    ensure(stat.S_ISREG(mode.st_mode) and mode.st_nlink == 1, "expected a regular file")
    return path


def directory(path):
    ensure(
        path.is_absolute() and path.resolve() == path and path.is_dir(),
        "expected absolute directory without symlinks",
    )
    return path


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_build(path):
    meta = {}
    for line in path.read_text(encoding="ascii").splitlines():
        key, value = line.split("=", 1)
        ensure(key not in meta and value, "invalid BUILD")
        meta[key] = value
    return meta


def permitted(name, web):
    if web:
        return name in WEB_TEXT or WEB_ASSET.fullmatch(name)
    return name in DOCUMENTS or name in EXECUTABLES


def extract(path, expected, dest, web):
    plain(path)
    ensure(path.stat().st_size <= LIMIT, "archive too large")
    dest.mkdir()
    seen = set()
    size = 0
    with path.open("rb") as src:
        ensure(
            hashlib.file_digest(src, "sha256").hexdigest() == expected,
            "archive digest mismatch",
        )
        src.seek(0)
        with tarfile.open(fileobj=src, mode="r|gz") as tar:
            for i, entry in enumerate(tar):
                ensure(i < 2048, "too many archive members")
                name = entry.name.removeprefix("./")
                if entry.isdir():
                    dir_name = name[:-1] if name.endswith("/") else name
                    ensure(
                        dir_name in (".", "")
                        or (web and bool(WEB_DIR.fullmatch(dir_name))),
                        "unexpected directory",
                    )
                    continue
                ensure(
                    entry.isfile()
                    and not entry.sparse
                    and name not in seen
                    and permitted(name, web),
                    "unexpected file, link or developer material",
                )
                seen.add(name)
                size += entry.size
                ensure(
                    0 <= entry.size <= LIMIT and size <= LIMIT, "expanded size exceeded"
                )
                target = dest / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(entry) as item, target.open("xb") as out:
                    for chunk in iter(lambda: item.read(262144), b""):
                        out.write(chunk)
                    ensure(out.tell() == entry.size, "truncated data")
                    out.flush()
                    os.fchmod(out.fileno(), 0o500 if name in EXECUTABLES else 0o400)
                    os.fsync(out.fileno())
        src.seek(0)
        ensure(
            hashlib.file_digest(src, "sha256").hexdigest() == expected,
            "archive changed while staging",
        )
    required = (
        {
            "BUILD",
            "index.html",
            "device/worker.js",
            "browser-shell.js",
            "device/browser.worker.js",
            "device/device.js",
            "device/device_bg.wasm",
            "device/program.worker.js",
            "LICENSE",
        }
        if web
        else {"BUILD", "LICENSE", "release.json", *EXECUTABLES}
    )
    if web and dest.name in ("traveler", "studio"):
        required.add("device/StudioWorker.js")
    ensure(required <= seen, "incomplete artifact")
    sync(dest)
    return read_build(dest / "BUILD")


def tree(root):
    files = {}
    for p in root.rglob("*"):
        ensure(not p.is_symlink(), "unexpected symlink in deployment")
        if p.is_dir() or p.name == "RECEIPT" and p.parent == root:
            continue
        key = p.relative_to(root).as_posix()
        first, name = key.split("/", 1)
        ensure(
            (first == "runtime" or first in PRODUCTS)
            and permitted(name, first != "runtime"),
            "unexpected runtime file",
        )
        ensure(
            p.stat().st_mode & 0o777 == (0o500 if name in EXECUTABLES else 0o400),
            "runtime mode changed",
        )
        files[key] = sha(plain(p))
    return files


def reference(root, name):
    ensure(HEX.fullmatch(name), "invalid release id")
    location = directory(root / "releases" / name)
    stamp = plain(location / "RECEIPT")
    ensure(sha(stamp) == name, "receipt changed")
    info = json.loads(stamp.read_bytes())
    ensure(tree(location) == info["files"], "runtime contents changed")
    return info


def stage(args):
    source = directory(args.source)
    sums = plain(source / "SHA256SUMS")
    ensure(
        sums.stat().st_size <= 1_048_576 and HEX.fullmatch(args.pin),
        "invalid SHA256SUMS or pin",
    )
    content = sums.read_bytes()
    ensure(
        hashlib.sha256(content).hexdigest() == args.pin, "untrusted artifact manifest"
    )
    trusted = {}
    for line in content.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (?:\./)?([A-Za-z0-9._-]+)", line)
        ensure(match and match[2] not in trusted, "invalid or repeated artifact")
        trusted[match[2]] = match[1]
    base = args.root / "releases"
    base.mkdir(exist_ok=True)
    directory(base)
    mode = "candidate" if args.candidate else "release"
    suffix = "-candidate" if args.candidate else ""
    ensure(
        re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version), "invalid release version"
    )
    channel, version = args.channel, args.version
    package = f"daydream-linux-x64-{channel}-{version}{suffix}.tar.gz"
    web_version = version + ("-preview" if channel == "development" else "")
    products = sorted(set(args.web))
    dest = Path(tempfile.mkdtemp(prefix=".unpublished-", dir=base))
    try:
        info = extract(source / package, trusted[package], dest / "runtime", False)
        commit = info.get("commit", "")
        ensure(re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit), "invalid commit")
        ensure(
            info == dict(commit=commit, version=version, channel=channel, status=mode),
            "backend identity mismatch",
        )
        for product in products:
            name = f"{product}-web-{web_version}{suffix}.tar.gz"
            web = dest / product
            meta = extract(source / name, trusted[name], web, True)
            ensure(
                meta
                == dict(
                    revision=commit, product=product, version=web_version, status=mode
                ),
                "mixed web versions, channels or revisions",
            )
            ensure(
                f'data-product="{product}"' in (web / "index.html").read_text(),
                "web identity mismatch",
            )
        entry = {**info, "pin": args.pin, "web": products, "files": tree(dest)}
        data = json.dumps(entry, sort_keys=True).encode()
        identity = hashlib.sha256(data).hexdigest()
        with (dest / "RECEIPT").open("xb") as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), 0o400)
            os.fsync(f.fileno())
        for child in dest.rglob("*"):
            if child.is_dir():
                sync(child)
        sync(dest)
        if not (base / identity).exists():
            os.rename(dest, base / identity)
            sync(base)
        return report(args.root, identity)
    finally:
        # Only unlink files written under this invocation's unlinked scratch
        # directory. Published releases and the currently running tree survive.
        if dest.exists() and directory(dest).parent == base:
            for p in sorted(dest.rglob("*"), reverse=True):
                ensure(not p.is_symlink(), "unexpected staging link")
                if p.is_dir():
                    p.rmdir()
                else:
                    plain(p).unlink()
            dest.rmdir()


def current(root):
    link = root / "current"
    if not link.is_symlink():
        ensure(not link.exists(), "unmanaged current directory")
        return "empty"
    value = os.readlink(link)
    ensure(re.fullmatch("releases/[0-9a-f]{64}", value), "invalid runtime pointer")
    return value.split("/")[1]


def report(root, name):
    if name == "empty":
        return {"id": name}
    info = reference(root, name)
    return {"id": name, **{k: v for k, v in info.items() if k != "files"}}


def switch(args):
    root = args.root
    before = current(root)
    ensure(before == args.expect, "current release changed")
    after = args.target
    ensure(before != after, "release unchanged")
    old = report(root, before)
    new = report(root, after)
    if before != "empty" and after != "empty":
        ensure(
            old["version"] == new["version"] and old["status"] == new["status"],
            "cross-version changes need independent schema validation",
        )
    if after != "empty":
        ensure(
            new["status"] != "candidate" or args.candidate,
            "candidate requires explicit test opt-in",
        )
        pending = root / f".next-{os.urandom(12).hex()}"
        pending.symlink_to(f"releases/{after}")
        os.replace(pending, root / "current")
    else:
        (root / "current").unlink()
    sync(root)
    return {"before": old, "after": new}


def run(args, lock):
    name = current(args.root)
    ensure(name != "empty", "no active release")
    info = reference(args.root, name)
    release = args.root / "releases" / name
    service = args.service
    if service == "identity":
        routes = runpy.run_path(str(Path(__file__).with_name("routes.py")))
        routes["identity_tls"](os.environ)
    if service in PRODUCTS:
        flag = os.environ.get("ENABLE_WEB", "0")
        ensure(flag in ("0", "1"), "invalid web opt-in")
        if flag == "1":
            ensure(service in info["web"], "web artifact not enabled for this product")
            os.environ["WEB_ROOT"] = str(release / service)
        else:
            os.environ.pop("WEB_ROOT", None)
            ensure(os.environ.get("OIDC_NATIVE_CLIENT"), "product listener disabled")
        if os.environ.get("OIDC_NATIVE_CLIENT"):
            methods = {m.strip() for m in os.environ.get("AUTH_METHODS", "external").split(",")}
            ensure("internal" not in methods or os.environ.get("NATIVE_IDENTITY_TRANSPORT") == "tunnel",
                   "native internal login requires an authenticated TLS tunnel")
    executable = release / "runtime" / service
    os.set_inheritable(lock, True)
    os.execv(executable, [str(executable), *args.arguments])


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path)
    operations = cli.add_subparsers(dest="action", required=True)
    add = operations.add_parser("stage")
    add.add_argument("source", type=Path)
    add.add_argument("--pin", required=True, help="trusted SHA-256 of SHA256SUMS")
    add.add_argument("--channel", required=True, choices=("development", "stable"))
    add.add_argument("--version", required=True)
    add.add_argument("--web", action="append", default=[], choices=PRODUCTS)
    add.add_argument("--candidate", action="store_true")
    operations.add_parser("verify")
    for op in ("activate", "rollback"):
        swap = operations.add_parser(op)
        swap.add_argument("--expect", required=True)
        swap.add_argument("--target", required=True)
        swap.add_argument("--candidate", action="store_true")
    launch = operations.add_parser("run")
    launch.add_argument("service", choices=EXECUTABLES)
    launch.add_argument("arguments", nargs=argparse.REMAINDER)
    args = cli.parse_args()
    root = directory(args.root)
    ensure(
        root.stat().st_uid == os.geteuid() and not root.stat().st_mode & 0o077,
        "private release root required",
    )
    lock = os.open(root / ".active", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    ensure(stat.S_ISREG(os.fstat(lock).st_mode), "invalid release guard")
    mode = fcntl.LOCK_EX if args.action in ("activate", "rollback") else fcntl.LOCK_SH
    fcntl.flock(lock, mode | fcntl.LOCK_NB)
    if args.action == "stage":
        return stage(args)
    if args.action == "run":
        return run(args, lock)
    if args.action == "verify":
        return report(root, current(root))
    return switch(args)


if __name__ == "__main__":
    try:
        print(json.dumps(main(), sort_keys=True))
    except BlockingIOError:
        sys.exit("release is busy, stop services before switching")
    except (ValueError, KeyError, OSError, tarfile.TarError) as exc:
        sys.exit(f"release refused: {exc}")
