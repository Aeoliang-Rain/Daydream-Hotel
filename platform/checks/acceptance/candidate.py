"""Canonical candidate manifest and strict, bounded JSON input."""

import hashlib
import json
import re
import stat
from pathlib import Path

from scenarios import CELLS, PRODUCTS

MAX_BYTES = 2 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
VERSION = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-preview)?")
ARTIFACTS = {"server", *CELLS}


class Invalid(ValueError):
    """Messages are fixed identifiers, never derived from submitted text."""


def require(condition, issue):
    if not condition:
        raise Invalid(issue)


def fields(data, required, optional=()):
    require(type(data) is dict, "expected-object")
    require(set(required) <= data.keys(), "missing-field")
    require(data.keys() <= set(required).union(optional), "unexpected-field")


def number(value, minimum=0, maximum=2**53 - 1):
    require(type(value) is int and minimum <= value <= maximum, "invalid-number")


def choice(value, allowed):
    require(type(value) is str and value in allowed, "invalid-code")


def digest(value, pattern=SHA256):
    require(type(value) is str and pattern.fullmatch(value), "invalid-digest")


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def fingerprint(data):
    return hashlib.sha256(canonical(data)).hexdigest()


def parse(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate-field")
            result[key] = value
        return result

    def invalid(_):
        raise Invalid("invalid-number")

    require(len(raw) <= MAX_BYTES, "input-too-large")
    try:
        return json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=unique,
            parse_constant=invalid,
            parse_float=invalid,
        )
    except Invalid:
        raise
    except (ValueError, RecursionError):
        raise Invalid("invalid-json") from None


def read(stream):
    return parse(stream.read(MAX_BYTES + 1))


def regular(path, directory=False):
    info = path.lstat()
    matches = stat.S_ISDIR if directory else stat.S_ISREG
    linked = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    require(matches(info.st_mode) and not linked, "unexpected-file-type")


def load(path):
    regular(path)
    with path.open("rb") as stream:
        return read(stream)


def file_hash(path):
    regular(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate(data):
    fields(
        data,
        (
            "schema",
            "scope",
            "revision",
            "channel",
            "version",
            "sdk",
            "protocol",
            "dependencies",
            "artifacts",
        ),
    )
    number(data["schema"], 1, 1)
    choice(data["scope"], ("workspace", "candidate"))
    choice(data["channel"], ("stable", "preview"))
    digest(data["revision"], REVISION)
    digest(data["dependencies"])
    for key in ("version", "sdk"):
        require(type(data[key]) is str and VERSION.fullmatch(data[key]), "invalid-version")
    require(data["version"].endswith("-preview") == (data["channel"] == "preview"), "wrong-channel")
    number(data["protocol"], 5, 5)
    fields(data["artifacts"], () if data["scope"] == "workspace" else ("server",), ARTIFACTS)
    for value in data["artifacts"].values():
        digest(value)
    return data


def snapshot(args):
    release = load(args.release)
    require(type(release) is dict, "invalid-release")
    version = "previewVersion" if args.channel == "preview" else "softwareVersion"
    files = {}
    for item in args.artifact:
        role, separator, path = item.partition("=")
        require(separator and path, "invalid-artifact")
        if role in {f"web-{name}" for name in PRODUCTS}:
            # Four deployment combinations can use the same web distribution.
            roles = [
                key
                for key, cell in CELLS.items()
                if cell.site != "native" and cell.product == role[4:]
            ]
        else:
            choice(role, ARTIFACTS)
            roles = [role]
        require(files.keys().isdisjoint(roles), "duplicate-artifact")
        files.update(dict.fromkeys(roles, file_hash(Path(path))))
    return validate(
        {
            "schema": 1,
            "scope": args.scope,
            "revision": args.revision,
            "channel": args.channel,
            "version": release.get(version),
            "sdk": release.get("sdkVersion"),
            "protocol": release.get("protocolVersion"),
            "dependencies": fingerprint([file_hash(path) for path in args.lock]),
            "artifacts": files,
        }
    )


def pinned(path, expected):
    digest(expected)
    manifest = validate(load(path))
    require(fingerprint(manifest) == expected, "candidate-mismatch")
    return manifest
