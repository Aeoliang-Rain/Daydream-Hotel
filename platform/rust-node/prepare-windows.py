"""Prepare a Windows compiler kit from the verified SDK using only trusted operator input."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

TARGET = "wasm32-unknown-unknown"
HOST = "x86_64-pc-windows-msvc"
SDK = "2c44a5cbd85eab7d1283d110e9dd80874dce7f13f65757b1d5262032f5f73e26"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    if platform.system() != "Windows":
        raise RuntimeError("Requires Windows x64")
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", type=Path)
    parser.add_argument("--vendor", type=Path)
    opts = parser.parse_args()
    kit = opts.destination.resolve()
    if kit.exists():
        raise ValueError("use a fresh directory")
    if (
        subprocess.check_output(["rustc", "-V"], text=True).strip()
        != "rustc 1.100.1 (20ddd0171 2026-11-25)"
    ):
        raise ValueError("wrong toolchain")
    root = Path(
        subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    )
    base = Path(__file__).resolve().parent
    if sha((base / "src/lib.rs").read_bytes().replace(b"\r\n", b"\n")) != SDK:
        raise ValueError("guest mismatch")
    if (
        sha((base / "Cargo.lock").read_bytes().replace(b"\r\n", b"\n"))
        != "800ecfe2f929f3dcac5018ee4ae12f8cb034626c5d596efba4abe7c2d46c0e53"
    ):
        raise ValueError("unrecognized SDK dependency lock")
    with tempfile.TemporaryDirectory() as work:
        project = Path(work) / "sdk"
        (project / "src").mkdir(parents=True)
        for name in ["Cargo.toml", "Cargo.lock", "src/lib.rs"]:
            (project / name).write_bytes(
                (base / name).read_bytes().replace(b"\r\n", b"\n")
            )
        cmd = ["cargo", "build", "--frozen", "--target", TARGET, "--release"]
        if opts.vendor:
            cmd += [
                "--config",
                'source.crates-io.replace-with="operator"',
                "--config",
                "source.operator.directory=" + json.dumps(str(opts.vendor.resolve())),
            ]
        env = {
            k: v
            for k, v in os.environ.items()
            if k
            in (
                "RUSTUP_HOME",
                "RUSTUP_TOOLCHAIN",
                "CARGO_HOME",
                "PATH",
                "TMP",
                "TEMP",
                "USERPROFILE",
                "SYSTEMROOT",
                "COMSPEC",
                "PROGRAMFILES",
                "PROGRAMFILES(X86)",
                "PROGRAMW6432",
                "LIB",
                "INCLUDE",
                "WINDIR",
                "LOCALAPPDATA",
                "PROGRAMDATA",
                "VSINSTALLDIR",
                "VCTOOLSINSTALLDIR",
                "WINDOWSSDKDIR",
            )
        }
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
            [
                "--remap-path-prefix=" + str(project) + "=/sdk",
                "--remap-path-prefix="
                + str(env.get("CARGO_HOME", Path.home() / ".cargo"))
                + "=/cargo",
            ]
        )
        subprocess.run(cmd, cwd=project, env=env, check=True)
        deps = project / "target" / TARGET / "release"
        (kit / "deps").mkdir(parents=True)
        for file in deps.rglob("*.rlib"):
            if not file.name.startswith("libdaydream_guest"):
                shutil.copyfile(file, kit / "deps" / file.name)
        shutil.copyfile(
            deps / "libdaydream_guest.rlib", kit / "deps/libdaydream_guest.rlib"
        )
    for pattern in [
        "bin/rustc.exe",
        "bin/rustc_driver*.dll",
        f"lib/rustlib/{HOST}/bin/rust-lld.exe",
        f"lib/rustlib/{TARGET}/lib/*.rlib",
        f"lib/rustlib/{TARGET}/lib/*.rmeta",
    ]:
        for src in root.glob(pattern):
            dest = kit / src.relative_to(root)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
    data = {
        p.relative_to(kit).as_posix(): sha(p.read_bytes())
        for p in sorted(kit.rglob("*"))
        if p.is_file()
    }
    (kit / "kit.json").write_text(
        json.dumps({"sdk": SDK, "files": data}), encoding="utf8"
    )
    print("Prepared Windows Studio compiler kit", sha((kit / "kit.json").read_bytes()))


if __name__ == "__main__":
    main()
