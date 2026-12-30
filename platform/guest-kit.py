"""Publish only the Rust SDK. Run reproducibility checks against internal ABI fixtures."""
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


def package(output):
    base = Path(__file__).resolve().parent
    with ZipFile(output, "x") as z:
        for name in ("src/lib.rs", "Cargo.toml", "LICENSE"):
            z.writestr(ZipInfo("sdk-rust/" + name), (base / "sdk-rust" / name).read_bytes(),
                       compress_type=ZIP_DEFLATED)
        for name in ("compute.md", "capture.md"):
            z.writestr(ZipInfo("docs/" + name), (base / "sdk" / name).read_bytes(),
                       compress_type=ZIP_DEFLATED)


def build(archive, cli, base):
    with ZipFile(archive) as z:
        z.extractall(base)
    fixtures = Path(__file__).resolve().parent / "fixtures" / "programs"
    projects = ("manual", "notes", "radio", "relay", "scan", "pulse", "compass")
    for name in projects:
        project = base / name
        # Only approved contract files are inputs. No workspace hooks or local configuration.
        manifest = json.loads((fixtures / name / "manifest.json").read_bytes())
        ui = {v["entry"] for v in manifest["entries"].values() if v["role"] == "frontend"
              or v["entry"].endswith(".policy.json")}
        if name == "radio":
            ui.add("shared/controls.ts")
        for path in (*ui, "manifest.json"):
            if not path.startswith(("frontend/", "shared/", "local/")) and path != "manifest.json":
                sys.exit("Unexpected test input")
            if ".." in path or "\\" in path:
                sys.exit("Invalid test path")
            (project / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(fixtures / name / path, project / path)
        if name == "manual":
            continue
        shutil.copytree(base / "sdk-rust", project / "sdk")
        for layer in (("local", "cloud") if name == "relay" else ("local",)):
            case = ("notes" if layer == "local" else "points") if name == "relay" else name
            for path in ("src/lib.rs", "Cargo.toml", "Cargo.lock"):
                raw = (fixtures / case / layer / path).read_bytes()
                if path == "Cargo.toml":
                    raw = raw.replace(b"../../../../sdk-rust", b"../sdk")
                (project / layer / path).parent.mkdir(parents=True, exist_ok=True)
                (project / layer / path).write_bytes(raw)
    generated = base / "api"
    run("node", cli, "bind", base / "scan", generated, cwd=base)
    for dest in ("frontend/bindings.ts", "local/src/bindings.rs", "actions.json"):
        shutil.copyfile(generated / Path(dest).name, base / "scan" / dest)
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
    package(output)
    with tempfile.TemporaryDirectory() as tmp:
        a = build(output, executable, Path(tmp)/"project")
        b = build(output, executable, Path(tmp)/"other-path")
        if a != b:
            sys.exit("Independent builds differ")
        original = Path(__file__).parent/"fixtures/programs/manual/dream.lock.json"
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
