"""Build two independent copies of the standalone project from the source kit."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED


def run(*args, **options):
    subprocess.run(args, check=True, **options)


def package(output, cli):
    base = Path(__file__).resolve().parent
    # Explicit source list. Never distribute a developer's target directory or local config.
    files = {
        "compass/sdk": ("sdk-rust", ["src/lib.rs", "Cargo.toml", "LICENSE"]),
        "compass": ("examples/compass", ["frontend/main.ts", "local/src/lib.rs", "local/Cargo.toml",
                                       "local/Cargo.lock", "manifest.json"]),
        "compass/docs": ("sdk", ["compute.md"]),
        "pulse/sdk": ("sdk-rust", ["src/lib.rs", "Cargo.toml", "LICENSE"]),
        "pulse": ("examples/pulse", ["frontend/main.ts", "local/src/lib.rs", "local/Cargo.toml",
                                     "local/Cargo.lock", "manifest.json"]),
        "pulse/docs": ("sdk", ["capture.md"]),
        "scan/sdk": ("sdk-rust", ["src/lib.rs", "Cargo.toml", "LICENSE"]),
        "scan": ("examples/scan", ["frontend/main.ts", "local/src/lib.rs", "local/Cargo.toml",
                                   "local/Cargo.lock", "manifest.json", "README.md"]),
        "radio/sdk": ("sdk-rust", ["src/lib.rs", "Cargo.toml", "LICENSE"]),
        "radio": ("examples/radio", ["frontend/regular.ts", "frontend/large.ts",
                  "shared/controls.ts", "local/src/lib.rs", "local/Cargo.toml",
                  "local/Cargo.lock", "manifest.json"]),
        "notes/sdk": ("sdk-rust", ["src/lib.rs", "Cargo.toml", "LICENSE"]),
        "notes": ("examples/notes", ["frontend/main.ts", "local/src/lib.rs",
                  "local/Cargo.toml", "local/Cargo.lock", "manifest.json"]),
        "manual": ("examples/manual", ["frontend/main.ts", "manifest.json"]),
        "relay/sdk": ("sdk-rust", ["src/lib.rs", "Cargo.toml", "LICENSE"]),
        "relay": ("examples/relay", ["frontend/main.ts", "frontend/brief.ts", "manifest.json", "README.md"]),
        "relay/local": ("examples/notes/local", ["src/lib.rs", "Cargo.toml", "Cargo.lock"]),
        "relay/cloud": ("examples/points/cloud", ["src/lib.rs", "Cargo.toml", "Cargo.lock"]),
        "": (".", ["README.md"]),
    }
    with ZipFile(output, "w") as z:
        with tempfile.TemporaryDirectory() as tmp:
            generated = Path(tmp) / "api"
            run("node", cli, "bind", base/"examples/scan", generated)
            for dest in ("frontend/bindings.ts", "local/src/bindings.rs", "actions.json"):
                z.writestr(ZipInfo("scan/"+dest), (generated/Path(dest).name).read_bytes(),
                           compress_type=ZIP_DEFLATED)
        for dest, (source, paths) in files.items():
            for item in paths:
                data = (base / source / item).read_bytes()
                if Path(item).name == "Cargo.toml":
                    data = data.replace(b"../../../sdk-rust", b"../sdk")
                name = (Path(dest) / item).as_posix()
                z.writestr(ZipInfo(name), data, compress_type=ZIP_DEFLATED)


def build(archive, cli, base):
    with ZipFile(archive) as z:
        z.extractall(base)
    data = []
    for name, output in [("radio", "cloud_radio"), ("notes", "field_notes")]:
        data.append(compile_guest(base, name, output))
    for project in [base/"manual", base/"radio", base/"notes"]:
        run("node", cli, "build", project, cwd=base)
        run("node", cli, "verify", project, cwd=base)
        data.extend((project / name).read_bytes() for name in ("dream.json", "dream.lock.json"))
    data.append(compile_guest(base, "relay", "field_notes", artifact="notes"))
    data.append(compile_guest(base, "relay", "cloud_points", layer="cloud", artifact="points"))
    project = base / "relay"
    run("node", cli, "build", project, cwd=base)
    run("node", cli, "verify", project, cwd=base)
    data.extend((project / name).read_bytes() for name in ("dream.json", "dream.lock.json"))
    project = base / "scan"
    run("node", cli, "bind", project, base/"regenerated", cwd=base)
    for dest in ("frontend/bindings.ts", "local/src/bindings.rs", "actions.json"):
        if (base/"regenerated"/Path(dest).name).read_bytes() != (project/dest).read_bytes():
            sys.exit("Generated binding drift")
    data.append(compile_guest(base, "scan", "sample_scan"))
    run("node", cli, "build", project, cwd=base)
    run("node", cli, "verify", project, cwd=base)
    run("node", Path(__file__).resolve().parent/"check-scan.mjs", project, cwd=base)
    data.extend((project / name).read_bytes() for name in ("dream.json", "dream.lock.json"))
    # Submit sources in a separate copy. The creator must be able to keep a
    # runnable build and a reviewable, non-executable node input side by side.
    source = base / "submission"
    shutil.copytree(project, source, ignore=shutil.ignore_patterns("*.wasm", "dream*.json", "target"))
    run("node", cli, "source", source, cwd=base)
    raw = (source / "dream.json").read_bytes()
    report = (source / "dream.source.lock.json").read_bytes()
    track = json.loads(report)
    if (track["sourceSha256"] != hashlib.sha256(raw).hexdigest()
            or track["rustLayers"] != ["scan"]
            or json.loads(raw)["layers"]["scan"]["kind"] != "rust"):
        sys.exit("Invalid Rust source submission")
    data.extend([raw, report])
    project = base / "pulse"
    data.append(compile_guest(base, "pulse", "sample_pulse"))
    run("node", cli, "build", project, cwd=base)
    run("node", cli, "verify", project, cwd=base)
    data.extend((project / name).read_bytes() for name in ("dream.json", "dream.lock.json"))
    run("node", Path(__file__).resolve().parent/"check-pulse.mjs", project, cwd=base)
    project = base / "compass"
    data.append(compile_guest(base, "compass", "sample_compass"))
    run("node", cli, "build", project, cwd=base)
    run("node", cli, "verify", project, cwd=base)
    data.extend((project / name).read_bytes() for name in ("dream.json", "dream.lock.json"))
    return data


def compile_guest(base, name, output, layer="local", artifact=None):
    root = base / name
    sdk = root / "sdk"
    target = base / ("build-" + name + "-" + layer)
    cargo = Path(os.environ.get("CARGO_HOME", Path.home()/".cargo")).resolve()
    env = {key: val for key, val in os.environ.items()
           if not key.startswith("CARGO_PROFILE_") and key != "RUSTFLAGS"}
    flags = [f"--remap-path-prefix={src}={dest}" for src, dest in
             ((cargo, "/cargo"), (sdk, "/sdk"), (root, "/project"))]
    flags.append("-Clink-arg=--threads=1")
    env.update(CARGO_TARGET_DIR=str(target), CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
    run("cargo", "build", "--manifest-path", root / layer / "Cargo.toml", "--target",
        "wasm32-unknown-unknown", "--locked", "--release", env=env, cwd=base)
    wasm = root / layer / f"{artifact or name}.wasm"
    shutil.copyfile(target / f"wasm32-unknown-unknown/release/{output}.wasm", wasm)
    return wasm.read_bytes()


if __name__ == "__main__":
    output, executable = [Path(name).resolve() for name in sys.argv[1:]]
    package(output, executable)
    with tempfile.TemporaryDirectory() as tmp:
        a = build(output, executable, Path(tmp)/"project")
        b = build(output, executable, Path(tmp)/"other-path")
        if a != b:
            sys.exit("Independent builds differ")
        original = Path(__file__).parent/"examples/manual/dream.lock.json"
        if json.loads(a[3]) != json.loads(original.read_bytes()):
            sys.exit("Manual lock differs")
        evidence = {"toolchain": subprocess.check_output(["rustc", "-Vv"], text=True),
                    "wasm": hashlib.sha256(a[0]).hexdigest(),
                    "notesWasm": hashlib.sha256(a[1]).hexdigest(),
                    "manual": json.loads(a[3]), "radio": json.loads(a[5]),
                    "notes": json.loads(a[7]),
                    "relayLocalWasm": hashlib.sha256(a[8]).hexdigest(),
                    "relayCloudWasm": hashlib.sha256(a[9]).hexdigest(),
                    "relay": json.loads(a[11]),
                    "scanWasm": hashlib.sha256(a[12]).hexdigest(),
                    "scan": json.loads(a[14]),
                    "scanSource": json.loads(a[16]),
                    "pulseWasm": hashlib.sha256(a[17]).hexdigest(),
                    "pulse": json.loads(a[19]),
                    "compassWasm": hashlib.sha256(a[20]).hexdigest(),
                    "compass": json.loads(a[22])}
        output.with_suffix(".json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
