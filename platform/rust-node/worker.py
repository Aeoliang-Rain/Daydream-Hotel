"""One task on an optional Linux Rust node. No API, database or Git credentials."""

import base64
import hashlib
import json
from pathlib import Path
import re
import resource
import select
import struct
import subprocess
import sys
import tempfile
import time

LOCK = "6ad99102fd83b0c1cf69821b35e4a3f232d018f82de55213662971301712e00c"
TARGET = "wasm32-unknown-unknown"
HOST = "x86_64-unknown-linux-gnu"
LIMIT = 384 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def contents(src):
    if (
        set(src) - {"lock", "format", "sdk", "toolchain", "lib", "bindings"}
        or src["format"] != "daydream.rust/1"
        or src["lock"] != LOCK
        or src["sdk"] != "0.5.0"
        or src["toolchain"] != "1.100.1"
    ):
        raise ValueError("RUST_LOCK")
    files = {"lib.rs": src["lib"]}
    if "bindings" in src:
        files["bindings.rs"] = src["bindings"]
    for name, body in files.items():
        # Only one named helper. Supplemental lint; isolation does not rely on scanning text.
        if (
            not isinstance(body, str)
            or not 0 < len(body.encode()) <= 192 * 1024
            or "\0" in body
        ):
            raise ValueError("RUST_SOURCE")
        remainder = (
            re.sub(r'\binclude\s*!\s*\(\s*"bindings\.rs"\s*\)', "", body)
            if name == "lib.rs"
            else body
        )
        if re.search(
            r"\b(?:include|include_bytes|include_str|env|option_env)\s*!|\bpath\s*=|\b(?:link_arg|link_args|link_section)\b",
            remainder,
        ):
            raise ValueError("RUST_SOURCE")
    return files


def limits():
    for kind, value in [
        (resource.RLIMIT_AS, 2**31),
        (resource.RLIMIT_FSIZE, 32 * 1024**2),
        (resource.RLIMIT_CPU, 10),
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_NOFILE, 96),
    ]:
        resource.setrlimit(kind, (value, value))


def compile_module(cache, src, watch=True):
    files = contents(src)
    kit = json.loads((cache / "kit.json").read_bytes())
    if kit["lock"] != LOCK or not kit["files"]:
        raise ValueError("RUST_LOCK")
    root = Path(kit["root"])
    target = Path(kit["target"])
    cmd = [
        "/usr/bin/bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--setenv",
        "PATH",
        "/rust/bin",
        "--setenv",
        "TMPDIR",
        "/work",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--size",
        str(64 * 1024**2),
        "--tmpfs",
        "/work",
        "--dir",
        "/src",
    ]

    def readonly(path, dest):
        cmd.extend(["--ro-bind", str(path), dest])

    readonly("/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu")
    readonly("/usr/lib64", "/lib64")
    readonly(root / "bin/rustc", "/rust/bin/rustc")
    for lib in list((root / "lib").glob("librustc_driver*.so")) + list(
        (root / "lib").glob("libLLVM*.so*")
    ):
        readonly(lib, "/rust/lib/" + lib.name)
    readonly(
        root / "lib/rustlib" / HOST / "bin/rust-lld",
        "/rust/lib/rustlib/" + HOST + "/bin/rust-lld",
    )
    readonly(target / "lib/rustlib" / TARGET, "/rust/lib/rustlib/" + TARGET)
    for name, h in kit["files"].items():
        f = cache / "deps" / name
        if (
            not re.fullmatch(r"lib[a-zA-Z0-9_-]+\.rlib", name)
            or f.is_symlink()
            or sha(f.read_bytes()) != h
        ):
            raise ValueError("RUST_LOCK")
        readonly(f, "/deps/" + name)
    with (
        tempfile.TemporaryDirectory() as stage,
        tempfile.TemporaryFile() as out,
        tempfile.TemporaryFile() as err,
    ):
        for name, body in files.items():
            p = Path(stage) / name
            p.write_bytes(body.encode())
            readonly(p, "/src/" + name)
        cmd.extend(
            [
                "--chdir",
                "/work",
                "/rust/bin/rustc",
                "--sysroot",
                "/rust",
                "--crate-name",
                "dream",
                "--crate-type",
                "cdylib",
                "--edition",
                "2024",
                "--target",
                TARGET,
                "--extern",
                "daydream_guest=/deps/libdaydream_guest.rlib",
                "-L",
                "dependency=/deps",
                "-Copt-level=z",
                "-Cstrip=symbols",
                "-Ccodegen-units=1",
                "-Cpanic=abort",
                "--error-format=json",
                "/src/lib.rs",
                "-o",
                "-",
            ]
        )
        deadline = time.monotonic() + 14
        with subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            env={},
            preexec_fn=limits,
        ) as p:
            try:
                while p.poll() is None:
                    if time.monotonic() > deadline:
                        raise ValueError("RUST_TIMEOUT")
                    if watch:
                        if select.select([sys.stdin], [], [], 0.05)[0]:
                            raise ValueError("RUST_CANCEL")
                    else:
                        time.sleep(0.05)
            finally:
                if p.poll() is None:
                    p.kill()
            if p.returncode:
                err.seek(0)
                diag = "RUST_FAILED"
                for line in err.read(65536).splitlines():
                    try:
                        msg = json.loads(line)
                        code = msg["code"]["code"]
                        if re.fullmatch("E[0-9]{4}", code):
                            diag = code
                            break
                    except (ValueError, TypeError, KeyError):
                        pass
                raise ValueError(diag)
        out.seek(0)
        body = out.read(LIMIT + 1)
        if not body.startswith(b"\0asm\1\0\0\0") or len(body) > LIMIT:
            raise ValueError("RUST_OUTPUT")
        return dict(
            status="ok",
            lock=LOCK,
            sdk=kit["guest"],
            sha256=sha(body),
            wasm=base64.urlsafe_b64encode(body).decode().rstrip("="),
        )


def main():
    size = struct.unpack(">I", sys.stdin.buffer.read(4))[0]
    if size > 192 * 1024:
        return 1
    challenge = sys.stdin.buffer.read(64).decode("ascii")
    if not re.fullmatch("[0-9a-f]{64}", challenge):
        return 1
    raw = sys.stdin.buffer.read(size)
    if len(raw) != size:
        return 1
    try:
        cache = Path(sys.argv[1])
        if size:
            reply = compile_module(cache, json.loads(raw))
        else:
            kit = json.loads((cache / "kit.json").read_bytes())
            reply = {"status": "ready", "lock": kit["lock"], "sdk": kit["guest"]}
    except ValueError as e:
        status = str(e)
        reply = {
            "status": status
            if re.fullmatch(
                r"RUST_(?:SOURCE|LOCK|OUTPUT|TIMEOUT|CANCEL|FAILED)|E[0-9]{4}", status
            )
            else "RUST_FAILED"
        }
    except Exception:
        reply = {"status": "RUST_NODE"}
    data = json.dumps(
        dict(reply, challenge=challenge, input=sha(raw)), separators=(",", ":")
    ).encode()
    sys.stdout.buffer.write(struct.pack(">I", len(data)) + data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
