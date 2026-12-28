"""Offline integration tests. Run after build:release with the same RELEASE_IMAGE_DIR."""
import copy
import gzip
import hashlib
import io
import json
import os
import shutil
from pathlib import Path
import subprocess
import tarfile
import tempfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def add(out, name, data):
    entry = tarfile.TarInfo(name)
    entry.size = len(data)
    out.addfile(entry, io.BytesIO(data))


def extra(name):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as out:
        add(out, name, b"")
    return buf.getvalue()


def replace(layers, predicate, operation):
    result = list(layers)
    for i, data in enumerate(layers):
        buf = io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(data)) as src:
            target = next((m for m in src if predicate(m)), None)
            if target is None:
                continue
            with tarfile.open(fileobj=buf, mode="w") as out:
                for entry in src.getmembers():
                    item = copy.deepcopy(entry)
                    if entry.name == target.name:
                        if operation == "remove":
                            continue
                        if operation == "link":
                            item.linkname = "different"
                            item.pax_headers.pop("linkpath", None)
                        else:
                            add(out, item.name, src.extractfile(entry).read() + b"\n")
                            continue
                    out.addfile(item, src.extractfile(entry) if entry.isfile() else None)
        result[i] = buf.getvalue()
        return result
    raise AssertionError("Missing test target")


def save(path, config, layers, tags):
    # Recompute the entire chain. Stale digests must not cause a false positive.
    cfg = copy.deepcopy(config)
    cfg["rootfs"]["diff_ids"] = ["sha256:" + sha(b) for b in layers]
    raw = json.dumps(cfg, separators=(",", ":")).encode()
    name = sha(raw) + ".json"
    with tarfile.open(path, "w") as out:
        paths = []
        for data in layers:
            paths.append(sha(data) + "/layer.tar")
            add(out, paths[-1], data)
        add(out, name, raw)
        index = [dict(Config=name, Layers=paths, RepoTags=tags)]
        add(out, "manifest.json", json.dumps(index).encode())


def main(tmp):
    original = Path(os.environ["RELEASE_IMAGE_DIR"]).resolve()
    pins = json.loads(Path("deploy/images.lock.json").read_bytes())
    release = Path("dist-release")
    verify = ["node", "scripts/image-plugins.mjs", "--verify-identity"]
    subprocess.run(verify, check=True)
    sample = tmp / "distribution"
    shutil.copytree(release / "deploy/rauthy", sample / "deploy/rauthy")
    shutil.copyfile(release / "identity-files.json", sample / "identity-files.json")
    subprocess.run([*verify, sample], check=True)
    for path in sorted((sample / "deploy/rauthy").iterdir()):
        raw = path.read_bytes()
        for case in ("missing", "substitute", "tamper"):
            path.unlink()
            if case == "substitute":
                path.write_bytes(b"substituted")
            if case == "tamper":
                path.write_bytes(raw + b"\\n")
            result = subprocess.run([*verify, sample], capture_output=True, check=False)
            print(path.name, case, result.returncode, flush=True)
            assert result.returncode == 1, path
            path.write_bytes(raw)
    for key in pins:
        src = original / (key + "-dir")
        dst = tmp / src.name
        dst.mkdir()
        for file in src.iterdir():
            if file.is_file():
                (dst / file.name).symlink_to(file)
    sums = (release / "SHA256SUMS.txt").read_text().splitlines()
    for name in ("rauthy", "postgres", "api", "forgejo", "runner", "signer", "builder"):
        subprocess.run(["node", "scripts/image-plugins.mjs", release / (name + ".tar"), name], check=True)
        assert sha((release / (name + ".tar")).read_bytes()) + "  " + name + ".tar" in sums
    for asset in ("init.sh", "config.toml", "bootstrap.mjs", "verifier.mjs",
                  "init-verifier.sql", "password-guard.mjs"):
        assert (Path("deploy/rauthy") / asset).is_file()
    for compose in ("docker-compose.legacy.yml", "docker-compose.dev.yml"):
        services = json.loads(subprocess.check_output([
            "node", "--input-type=module", "-e",
            'import {parse} from "yaml";import {readFileSync} from "node:fs";'
            'console.log(JSON.stringify(parse(readFileSync(process.argv[1],"utf8")).services))',
            compose,
        ]))
        assert services["rauthy"]["env_file"] == ["./data/rauthy-public.env"]
        assert not {"RP_ID", "PUB_URL", "RP_ORIGIN"}.intersection(services["rauthy"]["environment"])
        service = services["rauthy-revocation-verifier"]
        for name, source, mount in (
            ("rauthy", "config.toml", "/app/config.toml"),
            ("rauthy-db", "init.sh", "/docker-entrypoint-initdb.d/01-init.sh"),
            ("rauthy-password-guard", "password-guard.mjs", "/app/apps/api/password-guard.mjs"),
            ("rauthy-revocation-verifier", "verifier.mjs", "/app/apps/api/verifier.mjs"),
        ):
            assert f"./deploy/rauthy/{source}:{mount}:ro" in services[name]["volumes"]
        assert "./deploy/rauthy/init-verifier.sql:/verifier.sql:ro" in services["rauthy-verifier-grants"]["volumes"]
        assert service["networks"] == ["auth"] and service["user"] == "node"
        assert "ports" not in service and service["expose"] == ["9091"]
        assert set(service["environment"]) == {"PGPASSWORD", "RAUTHY_REVOCATION_VERIFIER_TOKEN"}
        assert "RAUTHY_RO_PASSWORD" in service["environment"]["PGPASSWORD"]
        assert service["depends_on"]["rauthy-verifier-grants"]["condition"] == "service_completed_successfully"
        assert "ports" not in services["rauthy-db"] and "ports" not in services["rauthy"]
        assert "identity-socket:/var/run/postgresql:ro" in service["volumes"]
        assert set(services["rauthy-db"]["networks"]).isdisjoint(services.get("api", {}).get("networks", []))
        assert not services["rauthy-password-guard"].get("environment")
    archive = tmp / "test.tar"

    def run(label, reason=None, platform="linux/amd64"):
        env = dict(os.environ, RELEASE_PLATFORM=platform, RELEASE_IMAGE_DIR=str(tmp))
        result = subprocess.run(["node", "scripts/image-plugins.mjs", archive],
                                env=env, capture_output=True, text=True, check=False)
        print(label, result.returncode, flush=True)
        assert result.returncode == int(reason is not None), result.stderr
        if reason:
            assert reason in result.stderr, result.stderr

    for key, pin in pins.items():
        if key != "postgres" and "image" not in pin:
            continue
        result = subprocess.run(["node", "scripts/image-plugins.mjs",
                                 str(release / (key + ".tar")), key],
                                env=dict(os.environ, RELEASE_IMAGE_DIR=str(tmp)), check=False)
        assert result.returncode == 0, key

    with tarfile.open(release / "api.tar") as src:
        item, = json.load(src.extractfile("manifest.json"))
        cfg = json.load(src.extractfile(item["Config"]))
        layers = []
        for path in item["Layers"]:
            data = src.extractfile(path).read()
            layers.append(gzip.decompress(data) if data.startswith(b"\x1f\x8b") else data)
    count = len(pins["node"]["diffIds"])
    base, app = layers[:count], layers[count:]
    save(archive, cfg, layers, item["RepoTags"])
    run("control")
    for key in pins:
        root = tmp / (key + "-dir")
        checks = [("manifest", "manifest.json"), ("config", pins[key]["configDigest"][7:])]
        if "indexDigest" in pins[key]:
            checks.append(("index", "index.json"))
        for label, name in checks:
            path = root / name
            target = path.readlink()
            raw = path.read_bytes()
            path.unlink()
            path.write_bytes(raw.replace(b"{", b"[", 1))
            run(key + " " + label, key + " " + label + " digest")
            path.unlink()
            path.symlink_to(target)
    run("platform", "linux/arm64", "linux/arm64")
    path = tmp / "node-dir/manifest.json"
    target = path.readlink()
    path.unlink()
    run("missing manifest", "ENOENT")
    path.symlink_to(target)

    def check(label, changed, reason):
        save(archive, cfg, base + changed, item["RepoTags"])
        run(label, reason)

    def js(m):
        return m.isfile() and "/node_modules/" in m.name and m.name.endswith(".js")

    def index(m):
        return m.name.removeprefix("./") == "app/apps/api/dist/index.js"

    check("unregistered JS", app + [extra("app/node_modules/extra.js")], "Unregistered path")
    check("modified JS", replace(app, js, "change"), "Content or type differs")
    check("missing JS", replace(app, js, "remove"), "Missing path")
    check("obsolete build", [extra("app/apps/api/dist/obsolete.js")] + app, "Unregistered path")
    check("masked fixture", [extra("app/plugins-builtin/sample/entry.js"),
                             extra("app/plugins-builtin/.wh.sample")] + app, "Unregistered path")
    check("wrong candidate", replace(app, index, "change"), "Content or type differs")
    check("whiteout", app + [extra("app/.wh.node_modules")], "Application whiteout")
    check("duplicate", app + [extra("app/apps/api/package.json")], "Duplicate path")
    check("symlink", replace(app, lambda m: m.issym(), "link"), "Content or type differs")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as sandbox:
        main(Path(sandbox))
