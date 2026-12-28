"""CI08. Check selection suites and reconcile exported dev milestone evidence offline."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parent
R1 = "verify-r1-presets.mjs"
WEB = "verify-web-external-choices.mjs"
ANDROID = "NativeAppSecurityAndUiTest"
FINAL = {
    R1: "R1 ALL PRESET & PROVENANCE E2E CHECKS PASSED!",
    WEB: "Web external custom+cloudPrivacyRead persistence,",
    ANDROID: ANDROID + ": all assertions passed",
}
VERSIONS = ("0.3.1", "0.3.1-preview")
GATES = {
    # key, display name, event, API job name -> receipt job name, expected artifact stems
    "dev": ("Development", "push", {"dev": "dev"}, ()),
    "ci": ("Compatibility", "workflow_dispatch", {"milestone": "full"}, ("platform-candidates",)),
    "desktop-ci": (
        "Desktop", "workflow_dispatch", {"windows": "windows", "android": "android"},
        ("platform-windows", "platform-android", "platform-emulator"),
    ),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def discover(suite):
    path = ROOT / suite
    if suite == ANDROID:
        path = ROOT / "android/app/src/test/java/org/daydream/nativeapp" / (suite + ".java")
    text = path.read_text("utf8")
    require(text.count(FINAL[suite]) == 1, f"{suite}: missing or ambiguous completion marker")
    if suite == R1:
        cases = re.findall(r'"R1 Phase (\w+) OK:', text)
        require(len(cases) >= 10, "R1: expected ten or more phases")
    elif suite == ANDROID:
        cases = re.findall(r"private static void (test\w+)\(\)", text)
        require(text.count("public static void main(String[] args)") == 1, "Missing Android host entry")
        main = text.split("public static void main(String[] args)", 1)[-1]
        calls = re.findall(r"^\s*(test\w+)\(\);", main.split(FINAL[suite])[0], re.M)
        require(len(cases) >= 11 and sorted(cases) == sorted(calls),
                "Android: each host test must be called exactly once from main")
    else:
        _, entry, body = text.partition("async function run()")
        require(entry and "await run();" in body and re.search(r"^\s*assert[.(]", body, re.M),
                "Missing external choices test entry")
        cases = ["external-choices"]
    require(cases and len(cases) == len(set(cases)), f"{suite}: empty or duplicate tests")
    return cases


def record(suite, output, reason=None, **extra):
    cases = discover(suite)
    if reason:
        require(not output.strip(), "Skipped suite also reported execution")
    else:
        require(output.count(FINAL[suite]) == 1, f"{suite}: incomplete execution")
        if suite == R1:
            require(re.findall(r"^R1 Phase (\w+) OK:", output, re.M) == cases,
                    "R1: incomplete phase output")
    done = 0 if reason else len(cases)
    return dict(suite=suite, discovered=len(cases), cases=cases, executed=done,
                passed=done, skipped=len(cases) - done, reason=reason, **extra)


def checksum(stream):
    digest = sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
    return digest.hexdigest()


def android(path, product, version, abi, output):
    # Test classes are compiled outside the D8 input. Also inspect the final APK.
    with ZipFile(path) as archive:
        require("classes.dex" in archive.namelist(), "Missing application dex")
        for name in archive.namelist():
            require(ANDROID not in name and "test-classes/" not in name,
                    "Unexpected host test member")
            if name.endswith(".dex"):
                require(ANDROID.encode() not in archive.read(name), "Host suite in dex")
    reason = None
    if abi == "x86_64":
        reason = "emulator-only package; host tests run on traveler arm64 builds"
    elif product != "traveler":
        reason = "traveler host suite only"
    with path.open("rb") as stream:
        return record(ANDROID, output, reason, file=path.name, version=version, product=product,
                      abi=abi, isolated=True, sha256=checksum(stream))


def emit(result):
    print("CI08 " + json.dumps(dict(
        scope="github-actions" if os.getenv("GITHUB_ACTIONS") == "true" else "local-check",
        run_id=os.getenv("GITHUB_RUN_ID"), run_attempt=os.getenv("GITHUB_RUN_ATTEMPT"),
        head=os.getenv("GITHUB_SHA"), **result,
    ), separators=(",", ":")))


def entries(log):
    # GitHub job log lines may have a UTC timestamp before the JSON value.
    for line in log.splitlines():
        match = re.fullmatch(r"(?:\d{4}-\S+Z\s+)?(CI08 )?(\{.*\})\s*", line.lstrip("\ufeff"))
        if match:
            try:
                item = json.loads(match[2])
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict) and "run_id" in item:
                yield bool(match[1]), item


def validate_tests(job, records):
    expected = {}
    if job == "milestone":
        expected = {R1: None, WEB: None}
    elif job == "android":
        for product in ("traveler", "admin"):
            for version in VERSIONS:
                expected[f"{product}-arm64-{version}-unsigned.apk"] = (product, version, "arm64-v8a")
            expected[f"{product}-emulator-unsigned.apk"] = (product, VERSIONS[1], "x86_64")
    require(len(records) == len(expected), f"{job}: missing or duplicate CI08 evidence")
    for item in records:
        suite = item["suite"]
        key = item.get("file", suite)
        require(key in expected, f"{job}: unexpected or duplicate suite or package")
        variant = expected.pop(key)
        if variant:
            require(suite == ANDROID and (item["product"], item["version"], item["abi"]) == variant,
                    "Android variant mismatch")
            require(item["isolated"] is True and re.fullmatch("[0-9a-f]{64}", item["sha256"]),
                    "Android isolation evidence missing")
        else:
            require(suite == key, "Selection suite mismatch")
        cases = discover(suite)
        skip = variant is not None and (variant[0] != "traveler" or variant[2] != "arm64-v8a")
        done = 0 if skip else len(cases)
        require(item["cases"] == cases and item["discovered"] == len(cases)
                and item["executed"] == item["passed"] == done
                and item["skipped"] == len(cases) - done and bool(item["reason"]) == skip,
                f"{key}: missing execution, skip reason, or passing assertions")


def read_json(path):
    return json.loads(path.read_text("utf-8-sig"))


def page(folder, key):
    data = read_json(folder / (key + ".json"))
    require(len(data[key]) == data["total_count"], f"Incomplete {key} page")
    return data[key]


def expected_files(stem):
    products = ("traveler", "studio", "admin")
    mobile = ("traveler", "admin")
    if stem == "platform-android":
        return {f"{p}-arm64-{v}-unsigned.apk" for p in mobile for v in VERSIONS}
    if stem == "platform-emulator":
        return {f"{p}-emulator-unsigned.apk" for p in mobile}
    if stem == "platform-windows":
        return {f"{p}-win-x64-{v}.{ext}" for p in products for v in VERSIONS
                for ext in ("exe", "msi")}
    require(stem == "platform-candidates", "Unrecognized package group")
    names = {"daydream-sdk-0.5.1.tgz", "daydream-guest-0.5.1.zip", "daydream-guest-0.5.1.json",
             "runtime-dependencies.txt",
             "daydream-deploy-linux-0.3.1-candidate.tar.gz",
             "daydream-rust-node-linux-x64-0.5.1-candidate.tar.gz",
             "daydream-studio-rust-windows-x64-0.5.1.zip"}
    names.update(f"{p}-web-{v}-candidate.tar.gz" for p in products for v in VERSIONS)
    for channel in ("development", "stable"):
        names.add(f"daydream-linux-x64-{channel}-0.3.1-candidate.tar.gz")
        names.update(f"{channel}-{binary}.ldd"
                     for binary in (*products, "hotel", "identity", "hotel-transfer"))
    return names


def inspect_zip(path, stem, digest, apk_hashes):
    with path.open("rb") as stream:
        require("sha256:" + checksum(stream) == digest, f"{stem}: ZIP digest mismatch")
        hashes = {}
        names = expected_files(stem)
        with ZipFile(stream) as archive:
            files = archive.namelist()
            require(len(files) == len(names) + 1 and set(files) == names | {"SHA256SUMS"},
                    f"{stem}: unexpected contents")
            for line in archive.read("SHA256SUMS").decode("ascii").splitlines():
                match = re.fullmatch(r"([0-9a-f]{64}) [ *](?:\./)?([\w.-]+)", line)
                require(match and match[2] in names and match[2] not in hashes, "Invalid SHA256SUMS")
                value, name = match.groups()
                with archive.open(name) as member:
                    require(checksum(member) == value, f"{name}: file digest mismatch")
                if name.endswith(".apk"):
                    require(apk_hashes.get(name) == value, f"{name}: APK receipt mismatch")
                hashes[name] = value
            require(set(hashes) == names, f"{stem}: incomplete SHA256SUMS")
        return hashes


def reconcile(folder, key, repo, head, result):
    name, event, jobs, artifacts = GATES[key]
    path = f".github/workflows/{key}.yml"
    run = read_json(folder / "run.json")
    result.update({field: run.get(field) for field in
                   ("id", "run_attempt", "status", "conclusion", "html_url", "workflow_id")})
    result["repo_id"] = run["repository"]["id"]
    require(run["repository"]["full_name"] == repo and result["repo_id"] == run["head_repository"]["id"]
            and run["name"] == name and run["path"] == path and run["event"] == event
            and run["head_branch"] == "dev" and run["head_sha"] == head,
            "Workflow, repository, event, branch or candidate mismatch")
    require(run["status"] == "completed", "Workflow is not complete")
    require(run["conclusion"] == "success", "Workflow did not succeed")
    attempt = run["run_attempt"]
    require(run["id"] > 0 and attempt > 0 and run["workflow_id"] > 0, "Invalid run identity")
    available = page(folder, "jobs")
    identity = dict(head=head, run_id=str(run["id"]), run_attempt=str(attempt))
    for label, job in jobs.items():
        matched = [j for j in available if j["name"] == label]
        require(len(matched) == 1, f"{label}: absent or duplicate job")
        meta = matched[0]
        require(meta["run_id"] == run["id"] and meta["status"] == "completed"
                and meta["conclusion"] == "success", f"{label}: not completed successfully")
        log = (folder / (label + ".log")).read_text("utf-8-sig")
        rows = list(entries(log))
        proof = [item for test, item in rows if not test and item.get("job") == job]
        needed = dict(identity, sha=head, ref="refs/heads/dev", event=event,
                      workflow=f"{repo}/{path}@refs/heads/dev")
        require(len(proof) == 1 and needed.items() <= proof[0].items(),
                f"{label}: workflow receipt mismatch")
        tests = [item for test, item in rows if test]
        require(all(item.get("scope") == "github-actions" and identity.items() <= item.items()
                    for item in tests), f"{label}: tests not from this CI attempt and candidate")
        validate_tests(label, tests)
        result["jobs"].append(dict(name=label, id=meta["id"], receipt=proof[0], tests=tests))
    apk_hashes = {item["file"]: item["sha256"] for job in result["jobs"]
                  for item in job["tests"] if item["suite"] == ANDROID}
    expected = {f"{stem}-{attempt}" for stem in artifacts}
    optional = {f"{p}-preview-{attempt}" for p in ("android", "windows")} if key == "desktop-ci" else set()
    for artifact in page(folder, "artifacts"):
        if not artifact["name"].endswith(f"-{attempt}"):
            continue
        name = artifact["name"]
        require(name in expected or name in optional, "Unexpected artifact for this attempt")
        expected.discard(name)
        optional.discard(name)
        require(artifact["id"] > 0 and not artifact["expired"] and artifact["size_in_bytes"] > 0
                and re.fullmatch("sha256:[0-9a-f]{64}", artifact["digest"])
                and artifact["workflow_run"]["id"] == run["id"]
                and artifact["workflow_run"]["head_sha"] == head, "Unavailable or unrelated artifact")
        entry = {k: artifact[k] for k in ("name", "id", "size_in_bytes", "digest")}
        result["artifacts"].append(entry)
        if name.startswith("platform-"):
            entry["files"] = inspect_zip(folder / (name + ".zip"), name.rsplit("-", 1)[0],
                                         artifact["digest"], apk_hashes)
        else:
            entry["scope"] = "legacy-metadata-only"
    require(not expected, "Missing artifacts: " + ", ".join(sorted(expected)))


def audit(root, repo, head):
    require(re.fullmatch("[0-9a-f]{64}", head) and head != "0" * 64, "Expected full candidate SHA")
    gates = []
    for key, (name, *_) in GATES.items():
        result = dict(name=name, status=None, conclusion=None, jobs=[], artifacts=[], verified=False)
        gates.append(result)
        try:
            reconcile(root / key, key, repo, head, result)
            result["verified"] = True
        except FileNotFoundError as err:
            result["issue"] = "Missing export: " + Path(err.filename).name
        except (KeyError, TypeError, ValueError, OSError, BadZipFile) as err:
            result["issue"] = str(err)
    issue = None
    if not all(g["verified"] for g in gates):
        issue = "Incomplete evidence; inspect individual workflow results"
    elif (len({g["repo_id"] for g in gates}) != 1 or len({g["id"] for g in gates}) != 3
          or len({g["workflow_id"] for g in gates}) != 3):
        issue = "Expected three distinct workflows and runs in the same repository"
    return dict(scope="offline-export-check", repo=repo, head=head, complete=issue is None,
                issue=issue, gates=gates)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="action", required=True)
    sub.add_parser("discover")
    sub.add_parser("node").add_argument("suite", choices=(R1, WEB))
    apk = sub.add_parser("apk")
    apk.add_argument("path", type=Path)
    apk.add_argument("product", choices=("traveler", "admin"))
    apk.add_argument("version", choices=VERSIONS)
    apk.add_argument("abi", choices=("arm64-v8a", "x86_64"))
    check = sub.add_parser("audit")
    check.add_argument("folder", type=Path)
    check.add_argument("repo")
    check.add_argument("head")
    args = cli.parse_args()
    if args.action == "discover":
        print(json.dumps(dict(scope="discovery-only", suites={s: discover(s) for s in FINAL})))
    elif args.action == "node":
        emit(record(args.suite, sys.stdin.read()))
    elif args.action == "apk":
        emit(android(args.path, args.product, args.version, args.abi, sys.stdin.read()))
    else:
        result = audit(args.folder, args.repo, args.head)
        print(json.dumps(result, indent=2))
        return 0 if result["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
