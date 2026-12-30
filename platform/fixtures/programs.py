"""Extract protocol test cases from a checked-out example collection, offline.

Run only when refreshing reviewed contracts. Normal builds use the checked-in
cases and never depend on the example checkout. Only fixed entry names are read.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess

CASES = {
    "bulletin", "capture", "clipboard", "compass", "conductor", "courier", "keepsake",
    "location", "manual", "notes", "points", "pulse", "radio", "relay",
    "reminder", "report", "satchel", "tandem", "weather",
}
# These UI modules have behavior assertions in UI, worker and SDK tests.
# Retain only the exercised entrypoints. Other UI code is not a protocol input.
UI_CASES = {"keepsake", "report", "notes", "radio", "relay", "satchel", "points", "scan", "pulse"}
# The isolated Rust-node, binding and reproducibility tests recompile these.
REBUILD = {"notes", "points", "radio", "compass", "pulse", "scan"}
# Other cases need only the locked packages for Rust / JS verification.
SOURCE_CASES = REBUILD | UI_CASES | {"manual", "clipboard", "keepsake", "conductor", "report"}


def read(root, relative):
    path = root / relative
    if not path.is_file() or path.resolve() != path or path.stat().st_size > 786432:
        raise ValueError(f"Unexpected fixture input: {relative}")
    return path.read_bytes()


def put(root, relative, value):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(value)


def build(source, out, cli):
    source = source.resolve(strict=True)
    cli = cli.resolve(strict=True)
    out = out.absolute()
    if out.is_relative_to(source) or out.exists():
        raise ValueError("Choose a new directory outside the example collection")
    out.mkdir(parents=True)
    names = CASES | {"scan"}
    for name in sorted(names):
        root = source / name
        dest = out / name
        manifest = read(root, "manifest.json")
        entries = json.loads(manifest)["entries"]
        if name in SOURCE_CASES or name == "tandem":
            put(dest, "manifest.json", manifest)
        if name in SOURCE_CASES:
            paths = {value["entry"] for value in entries.values()}
            if name == "radio":
                paths.add("shared/controls.ts")
            for path in sorted(paths):
                if path not in {
                    "frontend/main.ts", "frontend/brief.ts", "frontend/regular.ts", "frontend/ledger.ts",
                    "frontend/large.ts", "shared/controls.ts", "local/bridge.policy.json",
                    f"local/{name}.wasm", "local/notes.wasm", "cloud/points.wasm",
                }:
                    raise ValueError(f"Review additional test input {name}/{path}")
                if name == "scan" and path.endswith(".wasm"):
                    continue
                if path.startswith("frontend/") and name not in UI_CASES:
                    # A deterministic UI probe. No business reads or implicit grants.
                    body = 'export function view() { return { title: "%s", text: "", actions: [] }; }\n' % name
                    put(dest, path, body.encode())
                else:
                    put(dest, path, read(root, path))
        if name in REBUILD:
            layer = "cloud" if name == "points" else "local"
            for item in ("src/lib.rs", "Cargo.toml", "Cargo.lock"):
                path = f"{layer}/{item}"
                data = read(root, path)
                if item == "Cargo.toml":
                    # Tests run directly against the published Rust SDK contract.
                    data = re.sub(br'path = "(?:\.\./)+sdk-rust"', b'path = "../../../../sdk-rust"', data)
                put(dest, path, data)
        if name != "scan":
            if name in SOURCE_CASES:
                subprocess.run(["node", cli, "build", dest], check=True, stdout=subprocess.DEVNULL)
            else:
                # Only the package, checksums and any separate schema input are retained.
                for item in ("dream.json", "dream.lock.json"):
                    put(dest, item, read(root, item))
            subprocess.run(["node", cli, "verify", dest], check=True, stdout=subprocess.DEVNULL)
            pkg = json.loads(read(dest, "dream.json"))
            if pkg.get("protocolVersion") != 5:
                raise ValueError("Current protocol required")
        print("checked", name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Root containing the example projects")
    parser.add_argument("--out", type=Path, required=True, help="New folder for comparing refreshed cases")
    parser.add_argument("--cli", type=Path, required=True, help="Installed public SDK bin/daydream.mjs")
    args = parser.parse_args()
    build(args.source, args.out, args.cli)
