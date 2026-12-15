"""Build a reproducible docker-save archive using pinned OCI blobs only."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def put(archive, path, data):
    entry = tarfile.TarInfo(path)
    entry.size = len(data)
    archive.addfile(entry, io.BytesIO(data))


def layer(files, deps, prefix="app/"):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for expected in files:
            path = expected["path"]
            member = tarfile.TarInfo(path)
            if path == "data/uploads":
                member.uid = member.gid = 1000
            if expected["type"] == "dir":
                member.type, member.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(member)
            elif expected["type"] == "symlink":
                member.type, member.linkname = tarfile.SYMTYPE, expected["target"]
                archive.addfile(member)
            else:
                src = Path(path.removeprefix(prefix))
                if "node_modules" in src.parts:
                    src = deps / src
                elif path == "sign.mjs":
                    src = Path("deploy/forgejo/sign.mjs")
                data = src.read_bytes()
                if src.is_symlink() or digest(data)[7:] != expected["sha256"]:
                    raise ValueError(path)
                member.size = len(data)
                member.mode = 0o755 if src.stat().st_mode & 0o111 else 0o644
                archive.addfile(member, io.BytesIO(data))
    return output.getvalue()


def build(base, root, output, image, spec):
    pins = json.loads(Path("deploy/images.lock.json").read_bytes())[base]

    def blob(name):
        data = (root / name[7:]).read_bytes()
        if digest(data) != name:
            raise ValueError(name)
        return data

    raw = blob(pins["configDigest"])
    config = json.loads(raw)
    ids = config["rootfs"]["diff_ids"]
    if ids != pins["diffIds"] or len(ids) != len(pins["compressedLayers"]):
        raise ValueError("base layer count")
    paths = []
    with tarfile.open(output, "x") as out:
        for key, expected in zip(pins["compressedLayers"], ids, strict=True):
            data = gzip.decompress(blob(key))
            if digest(data) != expected:
                raise ValueError(key)
            paths.append(expected[7:] + "/layer.tar")
            put(out, paths[-1], data)
        if spec:
            prefix = spec.get("prefix", "app/")
            data = layer(spec["files"], Path(spec["deps"]), prefix)
            ids.append(digest(data))
            paths.append(ids[-1][7:] + "/layer.tar")
            put(out, paths[-1], data)
            config.setdefault("history", []).append({"created_by": "COPY application /"})
            config["config"].update(spec["runtime"])
            raw = encode(config)
        name = digest(raw)[7:] + ".json"
        put(out, name, raw)
        put(out, "manifest.json", encode([dict(Config=name, RepoTags=[image], Layers=paths)]))


if __name__ == "__main__":
    _, base, directory, dest, tag = sys.argv
    build(base, Path(directory), dest, tag, json.load(sys.stdin))
