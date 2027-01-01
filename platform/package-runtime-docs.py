#!/usr/bin/env python3
"""Prepare the offline manual for the flat Linux runtime archive."""

import hashlib
import os
from pathlib import Path
import posixpath
import re
import sys
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
# Only these source files may become new archive members. Following a link
# never adds a source file, repository directory or service configuration.
FILES = {
    "platform/README.md": "README.md",
    "platform/identity.md": "identity.md",
    "platform/forgejo.md": "forgejo.md",
    "platform/versions.md": "versions.md",
    "platform/storage.md": "storage.md",
    "platform/functions.md": "functions.md",
    "platform/records.md": "records.md",
    "platform/transfer/README.md": "transfer.md",
    "platform/src/studio_data/README.md": "studio-data.md",
    "platform/src/recovery/README.md": "recovery.md",
    "platform/transfer/rauthy-0.38.3.json": "rauthy-0.38.3.json",
    "platform/transfer/forgejo-15.0.13.json": "forgejo-15.0.13.json",
}
LOCAL = {
    **FILES,
    "platform/release.json": "release.json",
    "platform/edge.conf": "edge.conf",
    "LICENSE": "LICENSE",
}
KIT = {
    "LICENSE": "LICENSE",
    **{f"platform/transfer/deploy/{name}": name for name in (
        "release.py", "routes.py", "entry.py", "entry.example.json", "README.md",
        "hotel.env.example", "daydream-hotel.service", "routes.disabled.json", "routes.example.json",
    )},
    **{f"platform/{name}": name for name in (
        "builder-role.sql", "builder.md", "forge-site.conf",
        "daydream-compiler.socket", "daydream-builder.service",
    )},
    "platform/daydream-compiler.template.service": "daydream-compiler@.service",
}
LINK = re.compile(r"\[([^\]\n]+)\]\(([^)\s]+)\)")


def source_repo():
    # ci.yml fetches this repository and ci.sh verifies the checkout. A local
    # commit or an ephemeral PR merge may not have a public permalink.
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    sha = os.environ.get("GITHUB_SHA", "")
    if (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GITHUB_SERVER_URL") == "https://github.com"
        and os.environ.get("GITHUB_EVENT_NAME") in ("push", "workflow_dispatch")
        and re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_-][A-Za-z0-9_.-]*", repo)
        and re.fullmatch(r"[a-f0-9]{64}", sha)
        and sha != "0" * 64
    ):
        return f"https://github.com/{repo}", sha
    return None


def source_path(name):
    if "\\" in name or (
        name != "LICENSE" and not name.startswith(("platform/", "apps/", "docs/", ".github/"))
    ):
        raise ValueError(f"unexpected manual target: {name}")
    path = ROOT / name
    if path.resolve(strict=True) != path:
        raise ValueError(f"not a plain source path: {name}")
    return path


def check_sources(tools, runtime):
    """Compare the kit and unmodified runtime inputs with this trusted checkout."""
    if set(tools) != {"BUILD", *KIT.values()}:
        raise ValueError("deployment kit does not match the source inventory")
    for source, name in KIT.items():
        if tools[name] != hashlib.sha256(source_path(source).read_bytes()).hexdigest():
            raise ValueError(f"deployment source mismatch: {name}")
    for source, name in LOCAL.items():
        if name.endswith(".md"):
            continue  # The offline manual rewrites links when packaging.
        if runtime[name] != hashlib.sha256(source_path(source).read_bytes()).hexdigest():
            raise ValueError(f"runtime source mismatch: {name}")


def render(source, text, repo):
    def replace(match):
        label, url = match.groups()
        if url.startswith(("#", "https://", "http://", "mailto:")):
            return match[0]
        path, marker, anchor = url.partition("#")
        target = posixpath.normpath(posixpath.join(posixpath.dirname(source), path))
        location = source_path(target)
        if target in LOCAL:
            href = LOCAL[target]
        elif repo:
            origin, sha = repo
            kind = "tree" if location.is_dir() else "blob"
            href = f"{origin}/{kind}/{sha}/{quote(target)}"
        else:
            return f"{label}（同版源码 `{target}{marker}{anchor}`）"
        return f"[{label}]({href}{marker}{anchor})"

    lines = []
    fence = None
    for line in text.splitlines(keepends=True):
        if line.startswith(("```", "~~~")):
            if not fence:
                fence = line[:3]
            elif line.startswith(fence):
                fence = None
        elif not fence:
            line = LINK.sub(replace, line)
        lines.append(line)
    return "".join(lines)


def package(directory):
    repo = source_repo()
    for source, name in FILES.items():
        data = source_path(source).read_bytes()
        if name.endswith(".md"):
            data = render(source, data.decode("utf-8"), repo).encode("utf-8")
        with (directory / name).open("xb") as out:
            out.write(data)
    for name in LOCAL.values():
        if not (directory / name).is_file():
            raise ValueError(f"missing runtime document: {name}")


if __name__ == "__main__":
    package(Path(sys.argv[1]))
