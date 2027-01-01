#!/usr/bin/env python3
"""Verify, stage and switch complete CI outputs. Linux, Python 3.11+, no pip."""

import argparse
from contextlib import nullcontext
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
    "edge.conf",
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
TOOLS = {
    "BUILD", "LICENSE", "release.py", "routes.py", "entry.py", "entry.example.json",
    "README.md", "hotel.env.example", "daydream-hotel.service", "routes.disabled.json",
    "routes.example.json", "builder-role.sql", "builder.md", "forge-site.conf",
    "daydream-compiler.socket", "daydream-builder.service", "daydream-compiler@.service",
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
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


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


def read_build(data):
    meta = {}
    for line in data.decode("ascii").splitlines():
        key, value = line.split("=", 1)
        ensure(key not in meta and value, "invalid BUILD")
        meta[key] = value
    return meta


def permitted(name, kind):
    if kind == "tools":
        return name in TOOLS
    if kind == "runtime":
        return name in DOCUMENTS or name in EXECUTABLES
    return kind in PRODUCTS and (name in WEB_TEXT or WEB_ASSET.fullmatch(name))


def required(kind):
    if kind == "tools":
        return TOOLS
    if kind == "runtime":
        return {*DOCUMENTS, *EXECUTABLES}
    names = {
        "BUILD", "index.html", "notice.json", "device/worker.js", "browser-shell.js",
        "device/browser.worker.js", "device/device.js", "device/device_bg.wasm",
        "device/program.worker.js", "LICENSE",
    }
    if kind in ("traveler", "studio"):
        names.add("device/StudioWorker.js")
    return names


def check_content(kind, records):
    info = read_build(records["BUILD"])
    version = info.get("version", "")
    if kind == "tools":
        sample = json.loads(records["entry.example.json"])
        ensure(
            sample["mode"] == "direct" and sample["routeCookies"] == []
            and sample["extension"] == "" and not {"gateway", "community"}.intersection(sample)
            and set(sample["products"]) == set(PRODUCTS)
            and all(node["runtime"] == "off" and node["site"] == "hotel"
                    and node["methods"] == ["external"] for node in sample["products"].values()),
            "unexpected default entry configuration",
        )
        flags = [line for line in records["hotel.env.example"].splitlines()
                 if line.startswith(b"HOTEL_INITIAL_LOGIN_MODES=")]
        ensure(flags == [b"HOTEL_INITIAL_LOGIN_MODES=external"], "unexpected default login modes")
    elif kind == "runtime":
        config = json.loads(records["release.json"])
        ensure(config["softwareVersion"] == version and config["previewVersion"] == version + "-preview",
               "runtime version mismatch")
        ensure(b"edge.conf" in records["README.md"] and b"entry.conf" in records["edge.conf"],
               "missing edge template or instructions")
    else:
        notice = json.loads(records["notice.json"])
        ensure(notice["app"] == kind and notice["version"] == version
               and f'data-product="{kind}"' in records["index.html"].decode("utf-8"),
               "web identity mismatch")
    return info


def inspect_archive(src, kind, dest=None):
    """Inspect without executing members. Only Linux staging writes files."""
    ensure(kind in ("runtime", "tools", *PRODUCTS), "unexpected archive type")
    if dest is not None:
        dest.mkdir()
    files, records = {}, {}
    capture = {
        "runtime": ("edge.conf", "release.json", "README.md"),
        "tools": ("entry.example.json", "hotel.env.example"),
    }.get(kind, ("index.html", "notice.json"))
    size = 0
    with tarfile.open(fileobj=src, mode="r|gz") as tar:
        for i, entry in enumerate(tar):
            ensure(i < 2048, "too many archive members")
            name = entry.name.removeprefix("./")
            if entry.isdir():
                ensure(name == "." or (kind in PRODUCTS and WEB_DIR.fullmatch(name)),
                       "unexpected directory")
                continue
            ensure(
                entry.isfile() and entry.sparse is None and name not in files and permitted(name, kind),
                "unexpected file, link or developer material",
            )
            size += entry.size
            ensure(0 < entry.size <= LIMIT and size <= LIMIT and entry.offset_data + entry.size <= LIMIT,
                   "empty file or expanded size exceeded")
            if name == "BUILD" or name in capture:
                ensure(entry.size <= (4096 if name == "BUILD" else 1048576), "oversized metadata")
                records[name] = bytearray()
            output = nullcontext()
            if dest is not None:
                target = dest / name
                target.parent.mkdir(parents=True, exist_ok=True)
                output = target.open("xb")
            digest, count = hashlib.sha256(), 0
            with output as out, tar.extractfile(entry) as item:
                for chunk in iter(lambda: item.read(262144), b""):
                    count += len(chunk)
                    digest.update(chunk)
                    if name in records:
                        records[name].extend(chunk)
                    if out:
                        out.write(chunk)
                ensure(count == entry.size, "truncated data")
                if out:
                    out.flush()
                    os.fchmod(out.fileno(), 0o500 if name in EXECUTABLES else 0o400)
                    os.fsync(out.fileno())
            files[name] = digest.hexdigest()
    missing = required(kind) - files.keys()
    ensure(not missing, f"incomplete {kind} artifact: {', '.join(sorted(missing))}")
    info = check_content(kind, records)
    if dest is not None:
        sync(dest)
    return info, files


def extract(path, expected, kind, dest=None):
    plain(path)
    ensure(path.stat().st_size <= LIMIT, "archive too large")
    with path.open("rb") as src:
        ensure(hashlib.file_digest(src, "sha256").hexdigest() == expected, "archive digest mismatch")
        src.seek(0)
        result = inspect_archive(src, kind, dest)
        src.seek(0)
        ensure(hashlib.file_digest(src, "sha256").hexdigest() == expected, "archive changed while staging")
    return result


def tree(root):
    files = {}
    for p in root.rglob("*"):
        ensure(not p.is_symlink(), "unexpected symlink in deployment")
        key = p.relative_to(root).as_posix()
        first, _, name = key.partition("/")
        if p.is_dir():
            ensure(key in ("runtime", *PRODUCTS) or first in PRODUCTS and WEB_DIR.fullmatch(name),
                   "unexpected runtime directory")
            continue
        if key == "RECEIPT":
            continue
        ensure(first != "tools" and permitted(name, first), "unexpected runtime file")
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
    ensure(set(info) == {"version", "commit", "status", "channel", "web", "pin", "files", "tools"}
           and HEX.fullmatch(info["pin"]) and VERSION.fullmatch(info["version"])
           and COMMIT.fullmatch(info["commit"]) and info["status"] in ("release", "candidate")
           and info["channel"] in ("development", "stable")
           and set(info["web"]) <= set(PRODUCTS) and sorted(set(info["web"])) == info["web"],
           "invalid receipt")
    expected = {"runtime", *info["web"]}
    ensure({p.name for p in location.iterdir()} == expected | {"RECEIPT"}
           and all(f"{kind}/{file}" in info["files"] for kind in expected for file in required(kind))
           and tree(location) == info["files"], "runtime contents changed")
    return info


def check_tools(files):
    folder = directory(Path(__file__).absolute().parent)
    ensure(set(files) == TOOLS and {p.name for p in folder.iterdir()} == TOOLS,
           "unexpected or missing deployment tools")
    for name in sorted(TOOLS):
        ensure(sha(plain(folder / name)) == files[name], f"deployment tool changed: {name}")
    # Only load the local generator after verifying its complete kit.
    installation = runpy.run_path(str(folder / "routes.py"))["installation"]
    installation(json.loads((folder / "entry.example.json").read_bytes()))


def manifest(source, pin):
    directory(source)
    sums = plain(source / "SHA256SUMS")
    ensure(
        sums.stat().st_size <= 1_048_576 and HEX.fullmatch(pin),
        "invalid SHA256SUMS or pin",
    )
    content = sums.read_bytes()
    ensure(
        hashlib.sha256(content).hexdigest() == pin, "untrusted artifact manifest"
    )
    trusted = {}
    for line in content.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (?:\./)?([A-Za-z0-9._-]+)", line)
        ensure(match and match[2] not in trusted, "invalid or repeated artifact")
        trusted[match[2]] = match[1]
    return trusted


def tool_archive(source, trusted, version, candidate, dest=None):
    ensure(VERSION.fullmatch(version), "invalid release version")
    suffix = "-candidate" if candidate else ""
    name = f"daydream-deploy-linux-{version}{suffix}.tar.gz"
    ensure(name in trusted, "deployment kit missing from manifest")
    info, files = extract(source / name, trusted[name], "tools", dest)
    commit = info.get("commit", "")
    ensure(COMMIT.fullmatch(commit) and info == dict(
        commit=commit, version=version, status="candidate" if candidate else "release"
    ), "deployment kit identity mismatch")
    return commit, files


def install_tools(source, pin, version, candidate, dest):
    """Unpack in a disposable build directory before invoking any kit code."""
    directory(dest.parent)
    _, files = tool_archive(source, manifest(source, pin), version, candidate, dest)
    return files


def stage(args):
    source = args.source
    trusted = manifest(source, args.pin)
    kit_commit, tools = tool_archive(source, trusted, args.version, args.candidate)
    check_tools(tools)
    base = args.root / "releases"
    base.mkdir(exist_ok=True)
    directory(base)
    mode = "candidate" if args.candidate else "release"
    suffix = "-candidate" if args.candidate else ""
    channel, version = args.channel, args.version
    package = f"daydream-linux-x64-{channel}-{version}{suffix}.tar.gz"
    web_version = version + ("-preview" if channel == "development" else "")
    products = sorted(set(args.web))
    dest = Path(tempfile.mkdtemp(prefix=".unpublished-", dir=base))
    try:
        info, runtime = extract(source / package, trusted[package], "runtime", dest / "runtime")
        ensure(
            info == dict(commit=kit_commit, version=version, channel=channel, status=mode),
            "backend and deployment kit identity mismatch",
        )
        files = {"runtime/" + name: digest for name, digest in runtime.items()}
        for product in products:
            name = f"{product}-web-{web_version}{suffix}.tar.gz"
            web = dest / product
            meta, entries = extract(source / name, trusted[name], product, web)
            ensure(
                meta
                == dict(
                    revision=kit_commit, product=product, version=web_version, status=mode
                ),
                "mixed web versions, channels or revisions",
            )
            files.update({product + "/" + path: digest for path, digest in entries.items()})
        ensure(tree(dest) == files, "files changed while staging")
        entry = {**info, "pin": args.pin, "web": products, "files": files, "tools": tools}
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


def private_root(root):
    directory(root)
    ensure(root.stat().st_uid == os.geteuid() and not root.stat().st_mode & 0o077,
           "private release root required")
    return root


def active(root):
    """Return a complete verified receipt while the caller holds the deployment lock."""
    name = current(private_root(root))
    ensure(name != "empty", "no active release")
    info = reference(root, name)
    check_tools(info["tools"])
    return info


def report(root, name, *, target=True):
    if name == "empty":
        return {"id": name}
    info = reference(root, name)
    if target:
        check_tools(info["tools"])
    return {"id": name, **{k: v for k, v in info.items() if k not in ("tools", "files")}}


def switch(args):
    root = args.root
    before = current(root)
    ensure(before == args.expect, "current release changed")
    after = args.target
    ensure(before != after, "release unchanged")
    # A rollback is run with the target kit. The previous release can have
    # different tools, but its own receipt and staged files still must match.
    old = report(root, before, target=False)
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
    check_tools(info["tools"])
    release = args.root / "releases" / name
    service = args.service
    if service in PRODUCTS:
        flag = os.environ.get("ENABLE_WEB", "0")
        ensure(flag in ("0", "1"), "invalid web opt-in")
        if flag == "1":
            ensure(service in info["web"], "web artifact not enabled for this product")
            os.environ["WEB_ROOT"] = str(release / service)
        else:
            os.environ.pop("WEB_ROOT", None)
            ensure(os.environ.get("OIDC_NATIVE_CLIENT"), "product listener disabled")
    executable = release / "runtime" / service
    os.set_inheritable(lock, True)
    os.execv(executable, [str(executable), *args.arguments])


def main():
    import fcntl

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
    root = private_root(args.root)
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
    except (ValueError, KeyError, TypeError, OSError, EOFError, tarfile.TarError) as exc:
        sys.exit(f"release refused: {exc}")
