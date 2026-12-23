"""One task on an optional Linux Rust node. No API, database or Git credentials."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
try:
    import resource
except ImportError:  # Non-Linux unit testing
    resource = None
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
BANNED_IDENTIFIERS = frozenset(
    {
        "include",
        "include_bytes",
        "include_str",
        "env",
        "option_env",
        "path",
        "link",
        "link_section",
        "link_args",
        "link_arg",
        "macro_rules",
    }
)
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
BINDINGS_INCLUDE_RE = re.compile(r'\binclude\s*!\s*\(\s*"bindings\.rs"\s*\)')
ALLOWED_SYS_LIB_PREFIXES = (
    "/usr/lib/x86_64-linux-gnu/",
    "/lib/x86_64-linux-gnu/",
    "/usr/lib64/",
    "/lib64/",
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def strip_rust_comments(body, blank_strings=False):
    """Strip Rust // line comments and nested /* ... */ block comments.

    Respects normal strings, byte/c strings, raw strings (r#"..."#, br#"..."#,
    cr#"..."#), and character literals so comment delimiters inside literals are
    preserved rather than misparsed. When blank_strings is True, string and char
    literal contents are replaced with empty literals so code identifier scans
    do not false-positive on harmless string contents.
    """
    out = []
    n = len(body)
    i = 0
    while i < n:
        ch = body[i]
        # Line comment: //...
        if ch == "/" and i + 1 < n and body[i + 1] == "/":
            i += 2
            while i < n and body[i] != "\n":
                i += 1
            out.append(" ")
            continue
        # Nested block comment: /* ... /* ... */ ... */
        if ch == "/" and i + 1 < n and body[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if body[i] == "/" and i + 1 < n and body[i + 1] == "*":
                    depth += 1
                    i += 2
                elif body[i] == "*" and i + 1 < n and body[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth != 0:
                raise ValueError("RUST_SOURCE")
            out.append(" ")
            continue
        # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix = 0
        if ch == "r":
            raw_prefix = 1
        elif ch in ("b", "c") and i + 1 < n and body[i + 1] == "r":
            raw_prefix = 2
        if raw_prefix:
            prev_is_ident = i > 0 and (body[i - 1].isalnum() or body[i - 1] == "_")
            if not prev_is_ident:
                j = i + raw_prefix
                hashes = 0
                while j < n and body[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and body[j] == '"':
                    start = i
                    j += 1
                    closing = '"' + ("#" * hashes)
                    end = body.find(closing, j)
                    if end < 0:
                        raise ValueError("RUST_SOURCE")
                    i = end + len(closing)
                    out.append('""' if blank_strings else body[start:i])
                    continue
        # Normal / byte / c string literal: "...", b"...", c"..."
        str_prefix = 0
        if ch == '"':
            str_prefix = 0
        elif ch in ("b", "c") and i + 1 < n and body[i + 1] == '"':
            prev_is_ident = i > 0 and (body[i - 1].isalnum() or body[i - 1] == "_")
            if not prev_is_ident:
                str_prefix = 1
        if ch == '"' or str_prefix == 1:
            start = i
            j = i + str_prefix + 1
            closed = False
            while j < n:
                if body[j] == "\\":
                    j += 2
                    continue
                if body[j] == '"':
                    j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                raise ValueError("RUST_SOURCE")
            i = j
            out.append('""' if blank_strings else body[start:i])
            continue
        # Byte char literal b'...' or char literal '...' (not lifetime 'a)
        if ch == "b" and i + 1 < n and body[i + 1] == "'":
            prev_is_ident = i > 0 and (body[i - 1].isalnum() or body[i - 1] == "_")
            if not prev_is_ident:
                start = i
                j = i + 2
                if j >= n:
                    raise ValueError("RUST_SOURCE")
                if body[j] == "\\":
                    if j + 1 >= n:
                        raise ValueError("RUST_SOURCE")
                    esc = body[j + 1]
                    if esc in ("n", "r", "t", "\\", "0", "'", '"'):
                        j += 2
                    elif esc == "x":
                        if j + 3 >= n or not all(
                            c in "0123456789abcdefABCDEF" for c in body[j + 2 : j + 4]
                        ):
                            raise ValueError("RUST_SOURCE")
                        j += 4
                    else:
                        raise ValueError("RUST_SOURCE")
                elif body[j] not in ("'", "\n", "\r"):
                    j += 1
                else:
                    raise ValueError("RUST_SOURCE")
                if j >= n or body[j] != "'":
                    raise ValueError("RUST_SOURCE")
                i = j + 1
                out.append("''" if blank_strings else body[start:i])
                continue
        if ch == "'":
            if i + 1 < n and body[i + 1] == "\\":
                j = i + 2
                if j >= n:
                    raise ValueError("RUST_SOURCE")
                esc = body[j]
                if esc in ("n", "r", "t", "\\", "0", "'", '"'):
                    j += 1
                elif esc == "x":
                    if j + 2 >= n or not all(
                        c in "0123456789abcdefABCDEF" for c in body[j + 1 : j + 3]
                    ):
                        raise ValueError("RUST_SOURCE")
                    j += 3
                elif esc == "u":
                    if j + 2 >= n or body[j + 1] != "{":
                        raise ValueError("RUST_SOURCE")
                    k = j + 2
                    digits = 0
                    while k < n and body[k] != "}":
                        if body[k] in "0123456789abcdefABCDEF":
                            digits += 1
                        elif body[k] != "_":
                            raise ValueError("RUST_SOURCE")
                        k += 1
                    if k >= n or body[k] != "}" or not (1 <= digits <= 6):
                        raise ValueError("RUST_SOURCE")
                    j = k + 1
                else:
                    raise ValueError("RUST_SOURCE")
                if j >= n or body[j] != "'":
                    raise ValueError("RUST_SOURCE")
                out.append("''" if blank_strings else body[i : j + 1])
                i = j + 1
                continue
            elif (
                i + 2 < n
                and body[i + 1] not in ("'", "\n", "\r")
                and body[i + 2] == "'"
            ):
                out.append("''" if blank_strings else body[i : i + 3])
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_rust_source(body, allow_bindings_include=False):
    if (
        not isinstance(body, str)
        or not 0 < len(body.encode()) <= 192 * 1024
        or "\0" in body
    ):
        raise ValueError("RUST_SOURCE")
    no_comments = strip_rust_comments(body, blank_strings=False)
    if allow_bindings_include:
        no_comments = BINDINGS_INCLUDE_RE.sub(" ", no_comments)
    code_only = strip_rust_comments(no_comments, blank_strings=True)
    for token in IDENT_RE.findall(code_only):
        if token in BANNED_IDENTIFIERS:
            raise ValueError("RUST_SOURCE")


def contents(src):
    if (
        set(src) - {"lock", "format", "sdk", "toolchain", "lib", "bindings"}
        or src["format"] != "daydream.rust/1"
        or src["lock"] != LOCK
        or src["sdk"] != "0.5.1"
        or src["toolchain"] != "1.100.1"
    ):
        raise ValueError("RUST_LOCK")
    files = {"lib.rs": src["lib"]}
    has_bindings = "bindings" in src
    if has_bindings:
        files["bindings.rs"] = src["bindings"]
    for name, body in files.items():
        # Only one named helper. Supplemental lint; isolation does not rely on scanning text.
        check_rust_source(body, allow_bindings_include=(name == "lib.rs" and has_bindings))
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


def resolve_runtime_libs(binaries, rust_lib_dir):
    """Resolve the minimal set of system shared libraries required by rustc/lld."""
    mounts = {}
    env = {"LD_LIBRARY_PATH": str(rust_lib_dir)}
    for binary in binaries:
        proc = subprocess.run(
            ["/usr/bin/ldd", str(binary)],
            capture_output=True,
            text=True,
            env=env,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0:
            return None
        for line in proc.stdout.splitlines():
            for token in line.split():
                if not token.startswith(ALLOWED_SYS_LIB_PREFIXES):
                    continue
                if token.startswith(("/usr/lib64/", "/lib64/")):
                    dest = "/lib64/" + Path(token).name
                else:
                    dest = "/lib/x86_64-linux-gnu/" + Path(token).name
                mounts[dest] = token
    # Ensure unwinding runtime library is available when dynamically opened.
    for extra in (
        "/usr/lib/x86_64-linux-gnu/libgcc_s.so.1",
        "/lib/x86_64-linux-gnu/libgcc_s.so.1",
    ):
        if Path(extra).exists():
            mounts.setdefault("/lib/x86_64-linux-gnu/libgcc_s.so.1", extra)
            break
    if not any(dest.startswith("/lib64/ld-linux-") for dest in mounts):
        return None
    return sorted(mounts.items())


def build_bwrap_cmd(cache, kit, stage, files, runtime_libs=None):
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

    rustc_bin = root / "bin/rustc"
    rust_libs = list((root / "lib").glob("librustc_driver*.so")) + list(
        (root / "lib").glob("libLLVM*.so*")
    )
    lld_bin = root / "lib/rustlib" / HOST / "bin/rust-lld"
    resolved = (
        runtime_libs
        if runtime_libs is not None
        else resolve_runtime_libs([rustc_bin, lld_bin, *rust_libs], root / "lib")
    )
    if resolved:
        cmd.extend(["--dir", "/lib", "--dir", "/lib/x86_64-linux-gnu", "--dir", "/lib64"])
        for dest, src_path in resolved:
            readonly(src_path, dest)
    else:
        readonly("/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu")
        readonly("/usr/lib64", "/lib64")
    readonly(rustc_bin, "/rust/bin/rustc")
    for lib in rust_libs:
        readonly(lib, "/rust/lib/" + lib.name)
    readonly(lld_bin, "/rust/lib/rustlib/" + HOST + "/bin/rust-lld")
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
    return cmd


def compile_module(cache, src, watch=True):
    files = contents(src)
    kit = json.loads((cache / "kit.json").read_bytes())
    if kit["lock"] != LOCK or not kit["files"]:
        raise ValueError("RUST_LOCK")
    with (
        tempfile.TemporaryDirectory() as stage,
        tempfile.TemporaryFile() as out,
        tempfile.TemporaryFile() as err,
    ):
        cmd = build_bwrap_cmd(cache, kit, stage, files)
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
