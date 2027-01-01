#!/usr/bin/env python3
"""Repackage a verified, signed Preview directory offline. Python 3.11+."""

import argparse
import ctypes
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import tarfile
import tempfile
import time
import zipfile


CONFIG = Path(__file__).resolve().parents[1] / "release.json"
PRODUCTS = {"traveler": "Hotel", "studio": "Studio", "admin": "Admin"}
LEGAL = {"LICENSE", "THIRD-PARTY-NOTICES.txt"}
SUMS = "SHA256SUMS"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checksums(hashes):
    return "".join(f"{hashes[k]}  {k}\n" for k in sorted(hashes)).encode("ascii")


def plain(path, directory=False):
    info = path.lstat()
    reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    check(valid and not reparse, f"unexpected file type or link: {path.name}")
    return path


def versions():
    release = json.loads(plain(CONFIG).read_bytes())
    software, preview, sdk = (release[k] for k in ("softwareVersion", "previewVersion", "sdkVersion"))
    check(all(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", v) for v in (software, sdk))
          and preview == software + "-preview", "invalid release.json preview versions")
    return software, preview, sdk


def templates_version():
    value = json.loads(plain(CONFIG.parent / "templates" / "release.json").read_bytes())["version"]
    check(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value), "invalid template version")
    return value


def inventory(software, preview, sdk):
    clients = {}
    for product, label in PRODUCTS.items():
        for ext in ("exe", "msi"):
            clients[f"{product}-win-x64-{preview}.{ext}"] = f"Daydream-{label}-{preview}-windows-x64.{ext}"
        if product != "studio":
            clients[f"{product}-arm64-{preview}.apk"] = f"Daydream-{label}-{preview}-android-arm64.apk"
    server = (
        f"daydream-linux-x64-development-{software}-candidate.tar.gz",
        f"daydream-deploy-linux-{software}-candidate.tar.gz",
        *(f"{key}-web-{preview}-candidate.tar.gz" for key in PRODUCTS),
    )
    tools = (
        f"daydream-sdk-{sdk}.tgz",
        f"daydream-guest-{sdk}.zip",
        f"daydream-rust-node-linux-x64-{sdk}-candidate.tar.gz",
        f"daydream-studio-rust-windows-x64-{sdk}.zip",
    )
    return clients, server, tools


def trusted_files(source, pin, expected):
    check({p.name for p in source.iterdir()} == expected | {SUMS}, "unexpected or missing source files")
    manifest = plain(source / SUMS)
    check(manifest.stat().st_size <= 1_048_576, "oversized checksum list")
    data = manifest.read_bytes()
    check(digest(data) == pin.lower(), "untrusted SHA256SUMS")
    hashes = {}
    for line in data.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (?:\./)?([A-Za-z0-9._-]+)", line)
        check(match and match[2] not in hashes, "invalid or repeated checksum")
        hashes[match[2]] = match[1]
    check(hashes.keys() == expected, "checksum list does not match preview inventory")
    files = {}
    for name, expected_hash in hashes.items():
        data = plain(source / name).read_bytes()
        check(data and digest(data) == expected_hash, f"empty or changed input: {name}")
        files[name] = data
    return files


def build_info(data):
    # Read only the short identity record. Never unpack or execute a candidate.
    record = None
    with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as archive:
        for index, entry in enumerate(archive):
            check(index < 2048 and entry.offset_data + entry.size <= 512 * 1024**2, "archive exceeds deployment limits")
            if entry.name not in ("BUILD", "./BUILD"):
                continue
            check(record is None and entry.isfile() and not entry.sparse and 0 < entry.size <= 4096, "invalid BUILD")
            record = {}
            with archive.extractfile(entry) as stream:
                for line in stream.read(4096).decode("ascii").splitlines():
                    key, _, value = line.partition("=")
                    check(key not in record and value, "invalid BUILD field")
                    record[key] = value
    check(record, "missing BUILD")
    return record


def verify_channel(files, server, software, preview, *, rust_node, sdk):
    # Use only the checkout's verifier. Candidate scripts and binaries are data.
    inspect = runpy.run_path(str(CONFIG.parent / "transfer/deploy/release.py"))["inspect_archive"]
    check_sources = runpy.run_path(str(CONFIG.parent / "package-runtime-docs.py"))["check_sources"]
    backend, deploy, *web = server
    runtime, runtime_files = inspect(io.BytesIO(files[backend]), "runtime")
    kit, kit_files = inspect(io.BytesIO(files[deploy]), "tools")
    commit = runtime.get("commit", "")
    check(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit), "invalid commit")
    base = dict(commit=commit, version=software, status="candidate")
    check(runtime == dict(base, channel="development") and kit == base,
          "wrong backend or deployment identity")
    check_sources(kit_files, runtime_files)
    check(build_info(files[rust_node]) == dict(base, version=sdk), "wrong Rust node identity")
    for product, name in zip(PRODUCTS, web, strict=True):
        expected = dict(revision=commit, product=product, version=preview, status="candidate")
        identity, _ = inspect(io.BytesIO(files[name]), product)
        check(identity == expected, f"wrong {product} web identity")


def server_guide(software, preview, server):
    return f"""# 白日梦酒店服务器 {preview}

本包供 Linux x86_64 隔离测试使用。需要 Python 3.11 或更高版本。
先从独立可信渠道确认服务器内层清单的 SHA-256，设为 PIN。在解压目录运行下列命令。
两项均通过后再使用包内文件。保持部署工具压缩包、开发通道后端、网站和清单同处此目录。

```sh
A="$(pwd -P)"
printf '%s  SHA256SUMS\\n' "$PIN" | sha256sum -c - && sha256sum -c SHA256SUMS
```

常规部署为旅者、造梦空间、后台和认证分别配置 HTTPS 来源。默认外置登录，网站关闭。

## Docker Compose（默认）

另取本次预发布标签 `{preview}` 对应的源码。按源码中的 `platform/compose/README.md`
准备 Docker 和全新实例。从源码根目录运行下列命令，再依照该指南配置入口、初始化和验证。

```sh
python3 -I -B platform/compose/prepare.py --source "$A" --pin "$PIN" --channel development --candidate
```

## Linux 原生部署

此方式需要 PostgreSQL。将已核验的 `{server[1]}` 解到单独的只读工具目录。
按其中的 `README.md` 将 `entry.example.json` 复制到工具目录外作为 `entry.json`，
填写实例、域名和端口。后端包的 `edge.conf` 是入口模板。
将私有部署根目录的绝对路径设为 R（权限 0700），在工具目录暂存开发通道候选版。

```sh
python3 -I release.py "$R" stage "$A" --pin "$PIN" --channel development --version {software} --candidate
```

暂存本身不会切换正在运行的服务。

两种方式均可按需追加 `--web traveler`、`--web studio` 或 `--web admin`。
按相应部署指南启用所需产品。单域名分流属于可选高级配置，内置登录需实例另行允许。

许可见 `LICENSE` 和 `THIRD-PARTY-NOTICES.txt`。
""".encode()


def sdk_guide(sdk, tools):
    return f"""# 白日梦酒店开发工具 {sdk}

请先核对发布者提供的本包摘要，再用 `SHA256SUMS` 校验解压后的各项文件。

- 在项目目录运行 `npm install ./{tools[0]}` 安装 SDK，按实际位置调整路径。
- 解压 `{tools[1]}` 获取公开 Rust SDK。基础模板单独下载，版本记录见模板包内的 release.json。
- Linux x86_64 可选 Rust 编译节点见 `{tools[2]}` 内的 `README.md`。
- Windows x64 造梦者的 Rust 环境见 `{tools[3]}` 内的 `Windows.md`。

许可见 `LICENSE` 和 `THIRD-PARTY-NOTICES.txt`。
""".encode()


def bundle(files, names, guide, *, server=False):
    members = {n: files[n] for n in (*names, *LEGAL)}
    members["README.md"] = guide
    members[SUMS] = checksums({n: digest(data) for n, data in members.items()})
    # Fixed metadata keeps local paths, owners and timestamps out of both bundles.
    buffer = io.BytesIO()
    if server:
        with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0, compresslevel=1) as gz:
            with tarfile.open(fileobj=gz, mode="w|") as archive:
                for name, data in sorted(members.items()):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
    else:
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in sorted(members.items()):
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    return buffer.getvalue(), digest(members[SUMS])


def publish(folder, out):
    # A plain POSIX rename can silently replace an empty directory.
    if os.name == "nt":
        for delay in (0, 0.1, 0.3, 0.7, 1.5):
            time.sleep(delay)
            try:
                folder.rename(out)
                return
            except PermissionError as error:
                if error.winerror not in (5, 32, 33) or delay == 1.5:
                    raise
    else:
        libc = ctypes.CDLL(None, use_errno=True)
        src, dst = os.fsencode(folder), os.fsencode(out)
        if sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
            result = libc.renameat2(-100, src, -100, dst, 1)  # AT_FDCWD, RENAME_NOREPLACE
        elif sys.platform == "darwin":
            result = libc.renamex_np(src, dst, 4)  # RENAME_EXCL
        else:
            raise OSError("atomic no-replace rename unavailable")
        if result:
            raise OSError(ctypes.get_errno(), "cannot publish directory")


def prepare(source, pin, out):
    source, out = source.absolute(), out.absolute()
    check(".." not in source.parts + out.parts and not out.is_relative_to(source), "overlapping or ambiguous paths")
    for folder in {source, *source.parents, *out.parents}:
        plain(folder, directory=True)
    check(not os.path.lexists(out), "output path already exists")
    software, preview, sdk = versions()
    clients, server, tools = inventory(software, preview, sdk)
    templates = templates_version()
    starter = f"daydream-templates-{templates}.zip"
    expected = {*clients, *server, *tools, *LEGAL, starter, f"README-{preview}.md"}
    files = trusted_files(source, pin, expected)
    verify_channel(files, server, software, preview, rust_node=tools[2], sdk=sdk)

    public = {name: files[original] for original, name in clients.items()}
    server_name = f"Daydream-Server-{preview}-linux-x64.tar.gz"
    public[server_name], server_pin = bundle(files, server, server_guide(software, preview, server), server=True)
    public[f"Daydream-SDK-{sdk}.zip"], sdk_pin = bundle(files, tools, sdk_guide(sdk, tools))
    public[f"Daydream-Templates-{templates}.zip"] = files[starter]
    public[SUMS] = checksums({name: digest(data) for name, data in public.items()})

    with tempfile.TemporaryDirectory(prefix=".preview-", dir=out.parent) as temporary:
        ready = Path(temporary) / "ready"
        ready.mkdir()
        for name, data in public.items():
            with (ready / name).open("xb") as stream:
                stream.write(data)
        check({p.name for p in ready.iterdir()} == public.keys(), "incomplete output directory")
        for name, data in public.items():
            with plain(ready / name).open("rb") as stream:
                check(hashlib.file_digest(stream, "sha256").hexdigest() == digest(data), f"output changed: {name}")
        publish(ready, out)
    return dict(version=preview, sdk=sdk, templates=templates, attachments=len(public), sha256sums=digest(public[SUMS]),
                server_pin=server_pin, sdk_pin=sdk_pin)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="verified flat directory with signed APKs")
    parser.add_argument("--pin", required=True, help="independently trusted SHA-256 of the source SHA256SUMS")
    parser.add_argument("--out", type=Path, required=True, help="new directory in an existing private parent")
    args = parser.parse_args()
    try:
        print(json.dumps(prepare(args.source, args.pin, args.out), sort_keys=True))
    except (ValueError, KeyError, TypeError, OSError, tarfile.TarError, EOFError) as error:
        sys.exit(f"preview refused: {error}")


if __name__ == "__main__":
    main()
