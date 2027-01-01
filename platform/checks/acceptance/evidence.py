"""Offline acceptance evidence inventory. Python 3.11+, no product access."""

import argparse
import re
import sys
from dataclasses import asdict
from pathlib import Path

# Keep isolated mode usable without importing project or user site packages.
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from candidate import (
    MAX_BYTES,
    Invalid,
    canonical,
    fingerprint,
    load,
    parse,
    pinned,
    read,
    regular,
    require,
    snapshot,
    validate,
)
from scenarios import CASES, PRODUCTS, artifacts, steps, target
from trials import OBSERVATION_SCHEMA, PHASES, evaluate


def plan(case):
    return {
        "schema": OBSERVATION_SCHEMA,
        "case": case,
        "artifacts": artifacts(case),
        "target": None if case == "defaults" else asdict(target(case)),
        "steps": [asdict(step) for step in steps(case)],
    }


def inventory(manifest, records):
    rows = {case: {phase: [] for phase in PHASES} for case in CASES}
    support, runs, evidence, roles = [], set(), {}, set()
    for data in records:
        item = evaluate(data, manifest)
        case, phase = item["case"], item["phase"]
        require(item["run"] not in runs, "duplicate-run")
        runs.add(item["run"])
        # Identical deterministic helper summaries can recur. Never repurpose them
        # as observed client journeys, regardless of the order of collection.
        proof = item["evidence"]
        if proof is not None:
            if proof in evidence:
                require(case == evidence[proof] == "support", "reused-evidence")
            evidence[proof] = case
        if case == "support":
            support.append(item)
            continue
        other = "self" if phase == "review" else "review"
        require((case, item["operator"], other) not in roles, "reviewer-not-independent")
        roles.add((case, item["operator"], phase))
        rows[case][phase].append(item)

    outstanding = []
    for case, row in rows.items():
        for phase, attempts in row.items():
            states = {item["status"] for item in attempts}
            # Never synthesize a completed run by joining two partial runs.
            # A failed observation stays visible even after an apparent success.
            status = next(
                (key for key in ("failed", "recorded", "blocked", "limited") if key in states),
                "unverified",
            )
            row[phase] = {"status": status, "attempts": attempts}
            if status != "recorded":
                outstanding.append(f"{case}/{phase}")
    return {
        "candidate": fingerprint(manifest),
        "scope": manifest["scope"],
        "rows": rows,
        "outstanding": outstanding,
        "support": support,
    }


def archive(path, pin):
    records = {}
    if not path.exists():
        return records
    regular(path, directory=True)
    for file in sorted(path.iterdir()):
        regular(file)
        if file.name == "candidate.sha256":
            with file.open("rb") as stream:
                require(stream.read(65) == pin.encode(), "mixed-archive")
            continue
        require(re.fullmatch(r"[0-9a-f]{64}\.json", file.name), "invalid-record-name")
        with file.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        data = parse(raw)
        require(canonical(data) == raw and fingerprint(data) == file.stem, "record-integrity")
        records[file.stem] = data
    require(not records or (path / "candidate.sha256").exists(), "missing-pin")
    return records


def collect(store, manifest, data):
    pin = fingerprint(manifest)
    item = evaluate(data, manifest)
    record = item["record"]
    records = archive(store, pin)
    if record not in records:
        inventory(manifest, [*records.values(), data])
        store.mkdir(parents=True, exist_ok=True)
        regular(store, directory=True)
        anchor = store / "candidate.sha256"
        if not anchor.exists():
            with anchor.open("xb") as stream:
                stream.write(pin.encode())
        with (store / f"{record}.json").open("xb") as stream:
            stream.write(canonical(data))
    else:
        inventory(manifest, records.values())
    return item


def invite_ui(args, raw):
    """A narrow adapter for verify-connection-invites.mjs, one engine per run."""
    expected = [
        f"{args.engine} {product} 5 offline connection-form checks passed".encode()
        for product in PRODUCTS
    ]
    require(raw.splitlines() == expected, "incomplete-invite-ui-summary")
    return {
        "schema": OBSERVATION_SCHEMA,
        "candidate": args.pin,
        "case": "support",
        "tool": "invite-ui",
        "phase": args.phase,
        "run": args.run,
        "operator": args.operator,
        "conditions": args.conditions,
        "result": "observed",
        "evidence": fingerprint([line.decode("ascii") for line in expected]),
        "device": {"kind": "harness", "runtime": args.engine},
        "services": dict.fromkeys(("hotel", "identity", "route", "source"), "unused"),
    }


def table(report):
    labels = {
        "recorded": "已记录待核",
        "failed": "失败",
        "blocked": "受阻",
        "unverified": "未验证",
        "limited": "仅局部验证",
    }
    print("候选摘要", report["candidate"], report["scope"])
    print("场景\t实施自测\t独立复验")
    for case, row in report["rows"].items():
        print(case, *(labels[row[phase]["status"]] for phase in PHASES), sep="\t")
    print("未齐全的场景阶段", len(report["outstanding"]))
    print("独立列出的辅助检查", len(report["support"]))
    print("记录齐全仍需人工复核。")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes the offending argument, possibly including a secret.
        raise Invalid("invalid-arguments")


def arguments():
    parser = Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    spec = commands.add_parser("plan", help="List expected observations")
    spec.add_argument("--case", choices=CASES)
    snap = commands.add_parser("snapshot", help="Hash a build and its dependency locks")
    snap.add_argument("--scope", choices=("workspace", "candidate"), default="workspace")
    snap.add_argument("--revision", required=True)
    snap.add_argument("--channel", choices=("stable", "preview"), required=True)
    snap.add_argument("--release", type=Path, required=True)
    snap.add_argument("--lock", action="append", type=Path, required=True)
    snap.add_argument("--artifact", metavar="ROLE=FILE", action="append", default=[])
    pin = commands.add_parser("pin", help="Print the canonical manifest digest")
    pin.add_argument("--manifest", type=Path, required=True)
    for name, help_text in (
        ("collect", "Collect one sanitized JSON observation from stdin"),
        ("invite-ui", "Collect one offline browser check as support only"),
        ("report", "Check provenance and print evidence gaps"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--manifest", type=Path, required=True)
        command.add_argument("--pin", required=True)
        command.add_argument("--store", type=Path, required=True)
        if name == "report":
            command.add_argument("--text", action="store_true")
            command.add_argument("--require-records", action="store_true")
        if name == "invite-ui":
            command.add_argument("--engine", choices=("chromium", "firefox"), required=True)
            command.add_argument("--phase", choices=PHASES, required=True)
            for key in ("operator", "conditions", "run"):
                command.add_argument(f"--{key}", required=True)
    return parser.parse_args()


def emit(data):
    sys.stdout.buffer.write(canonical(data) + b"\n")


def main():
    args = arguments()
    if args.action == "plan":
        emit(plan(args.case) if args.case else [plan(case) for case in CASES])
    elif args.action == "snapshot":
        emit(snapshot(args))
    elif args.action == "pin":
        print(fingerprint(validate(load(args.manifest))))
    else:
        manifest = pinned(args.manifest, args.pin)
        if args.action == "report":
            data = inventory(manifest, archive(args.store, args.pin).values())
            if args.text:
                table(data)
            else:
                emit(data)
            if args.require_records and data["outstanding"]:
                return 1
        elif args.action == "collect":
            emit(collect(args.store, manifest, read(sys.stdin.buffer)))
        else:
            data = invite_ui(args, sys.stdin.buffer.read(4096))
            emit(collect(args.store, manifest, data))
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.exit(main())
    except Invalid as error:
        print(f"Rejected ({error})", file=sys.stderr)
        sys.exit(2)
    except (OSError, UnicodeError, RecursionError):
        print("Rejected (invalid-input-or-storage)", file=sys.stderr)
        sys.exit(2)
