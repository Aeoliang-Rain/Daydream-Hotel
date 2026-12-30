"""Build the standalone template archive with an installed public SDK."""
import argparse
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parent
SOURCES = ("manifest.json", "frontend/main.ts", "dream.json", "dream.lock.json")
RUST = ("Cargo.toml", "Cargo.lock", "src/lib.rs")
GUEST = ("Cargo.toml", "src/lib.rs", "LICENSE")
LAYERS = {"notes": "local", "points": "cloud"}


def data(path):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or path.resolve() != path or not 0 < metadata.st_size <= 1048576:
        raise ValueError(f"Invalid template member {path.name}")
    return path.read_bytes()


def contents(release):
    if release["projects"] != ["manual", "notes", "points"]:
        raise ValueError("Unknown template")
    yield "release.json", data(ROOT / "release.json")
    yield "README.md", data(ROOT / "README.md")
    for name in release["projects"]:
        project = ROOT / name
        yield f"{name}/LICENSE", data(ROOT.parent.parent / "LICENSE")
        for item in SOURCES:
            yield f"{name}/{item}", data(project / item)
        if name not in LAYERS:
            continue
        layer = LAYERS[name]
        for item in (*RUST, f"{name}.wasm"):
            raw = data(project / layer / item)
            if item == "Cargo.toml":
                raw = raw.replace(b"../../../sdk-rust", b"../sdk-rust")
            yield f"{name}/{layer}/{item}", raw
        if name == "points":
            yield f"{name}/local/bridge.policy.json", data(project / "local/bridge.policy.json")
        for item in GUEST:
            yield f"{name}/sdk-rust/{item}", data(ROOT.parent / "sdk-rust" / item)


def check(project, cli, sdk):
    files = (project / "dream.json", project / "dream.lock.json")
    expected = [json.loads(data(path)) for path in files]
    if expected[0]["sdkVersion"] != sdk or expected[0]["protocolVersion"] != 5:
        raise ValueError("Update the public SDK or refresh the pinned package")
    for mode in ("check", "build", "verify"):
        subprocess.run(["node", cli, mode, project], cwd=project, check=True, stdout=subprocess.DEVNULL)
    if [json.loads(data(path)) for path in files] != expected:
        raise ValueError(f"Independent compilation drifted for {project.name}")


def reject_private_api(project, cli):
    # Only the scratch copy is edited. The release archive and source stay intact.
    main = project / "frontend/main.ts"
    main.write_text('import { rpc } from "@daydream/host/private";\n'
                    'export function view() { return rpc("me"); }\n', encoding="utf-8")
    result = subprocess.run(["node", cli, "check", project], cwd=project, capture_output=True)
    if result.returncode == 0 or b"UNDECLARED_IMPORT" not in result.stderr:
        raise ValueError("The public SDK must reject a private host import")


def package(out, cli):
    release = json.loads(data(ROOT / "release.json"))
    version = release["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Invalid template release version")
    out = out.resolve(strict=True) / f"daydream-templates-{version}.zip"
    cli = cli.resolve(strict=True)
    with tempfile.TemporaryDirectory() as temporary:
        scratch = Path(temporary).resolve()
        archive = scratch / out.name
        with ZipFile(archive, "x") as package:
            for path, raw in sorted(contents(release)):
                entry = ZipInfo(path)
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                package.writestr(entry, raw, compress_type=ZIP_DEFLATED)
        with ZipFile(archive) as package:
            package.extractall(scratch)
        for project in release["projects"]:
            check(scratch / project, cli, release["sdkVersion"])
        reject_private_api(scratch / "manual", cli)
        with archive.open("rb") as source, out.open("xb") as target:
            shutil.copyfileobj(source, target)
    print("Verified independent templates", out.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True, help="Installed public SDK daydream.mjs")
    parser.add_argument("--out", type=Path, required=True, help="Existing output directory")
    params = parser.parse_args()
    package(params.out, params.cli)
