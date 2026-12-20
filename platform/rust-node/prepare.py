"""Trusted setup, run before accepting connections. No project inputs."""

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import tomllib

P = pathlib.Path
LOCK = "6ad99102fd83b0c1cf69821b35e4a3f232d018f82de55213662971301712e00c"
TARGET = "wasm32-unknown-unknown"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cache", type=P)
    parser.add_argument("--target-root", type=P)
    parser.add_argument(
        "--vendor", type=P, help="Administrator-maintained cargo vendor directory"
    )
    args = parser.parse_args()
    base = P(__file__).resolve().parent
    cache = args.cache.resolve()
    if cache.exists():
        raise ValueError("prepare a fresh destination")
    if (
        subprocess.check_output(["rustc", "--version"], text=True).strip()
        != "rustc 1.100.1 (20ddd0171 2026-11-25)"
    ):
        raise ValueError("wrong toolchain")
    root = P(
        subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    )
    target = (args.target_root or root).resolve()
    if not (target / "lib/rustlib" / TARGET).is_dir():
        raise ValueError("missing Rust target")
    lock = (base / "Cargo.lock").read_bytes()
    pkgs = tomllib.loads(lock.decode())["package"]
    if (
        sha(
            "\n".join(
                sorted(
                    " ".join((p["name"], p["version"], p["checksum"]))
                    for p in pkgs
                    if "checksum" in p
                )
            ).encode()
        )
        != LOCK
    ):
        raise ValueError("wrong SDK lock")
    if [p["name"] for p in pkgs if "checksum" not in p] != ["daydream-guest"]:
        raise ValueError("unexpected local packages")
    env = {
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
        "RUSTFLAGS": f"--sysroot {target}",
        "CARGO_HOME": os.environ.get("CARGO_HOME", str(P.home() / ".cargo")),
    }
    with tempfile.TemporaryDirectory() as stage:
        stage = P(stage)
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
            [
                "--sysroot",
                str(target),
                "--remap-path-prefix=" + str(stage) + "=/sdk",
                "--remap-path-prefix=" + env["CARGO_HOME"] + "=/cargo",
            ]
        )
        del env["RUSTFLAGS"]
        if "RUSTUP_TOOLCHAIN" in os.environ:
            env["RUSTUP_TOOLCHAIN"] = os.environ["RUSTUP_TOOLCHAIN"]
        if "RUSTUP_HOME" in os.environ:
            env["RUSTUP_HOME"] = os.environ["RUSTUP_HOME"]
        for name in ["Cargo.toml", "Cargo.lock", "src/lib.rs"]:
            (stage / name).parent.mkdir(exist_ok=True)
            shutil.copyfile(base / name, stage / name)
        cmd = ["cargo", "build", "--frozen", "--target", TARGET, "--release"]
        if args.vendor:
            cmd += [
                "--config",
                'source.crates-io.replace-with="operator"',
                "--config",
                "source.operator.directory=" + json.dumps(str(args.vendor.resolve())),
            ]
        subprocess.run(cmd, cwd=stage, env=env, check=True)
        deps = stage / "target" / TARGET / "release"
        cache.mkdir(mode=0o755)
        (cache / "deps").mkdir()
        for file in deps.rglob("*.rlib"):
            if (
                file.name.startswith("libdaydream_guest-")
                or file.name == "libdaydream_guest.rlib"
            ):
                continue
            shutil.copyfile(file, cache / "deps" / file.name)
        shutil.copyfile(
            deps / "libdaydream_guest.rlib", cache / "deps/libdaydream_guest.rlib"
        )
        files = {
            file.name: sha(file.read_bytes())
            for file in sorted((cache / "deps").iterdir())
        }
        (cache / "kit.json").write_text(
            json.dumps(
                dict(
                    lock=LOCK,
                    root=str(root),
                    target=str(target),
                    files=files,
                    guest=sha((base / "src/lib.rs").read_bytes()),
                )
            )
        )
        print("Prepared dependency kit", LOCK, sha((cache / "kit.json").read_bytes()))


if __name__ == "__main__":
    main()
