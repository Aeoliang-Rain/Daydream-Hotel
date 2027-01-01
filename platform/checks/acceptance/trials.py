"""Validate observations independently of the runner. Never infer a missing step."""

from hashlib import sha256

from candidate import REVISION, choice, digest, fields, fingerprint, number, require
from scenarios import CASES, CREATORS, PRODUCTS, artifacts, steps, target

OBSERVATION_SCHEMA = 2
PHASES = ("self", "review")
BROWSERS = ("chromium", "firefox", "webkit", "other-browser")
NATIVE = ("windows", "android")
TOOLS = (
    "invite-ui",
    "native-access",
    "web-confirm",
    "web-external",
    "web-invite-login",
    "web-invite-container",
    "creator-api",
    "catalog",
    "compose-install",
    "linux-install",
    "edge",
)
COMMON = (
    "schema",
    "candidate",
    "case",
    "phase",
    "operator",
    "run",
    "conditions",
    "evidence",
    "device",
    "services",
)
METRICS = ("startupMs", "peakRssBytes", "frames", "frameWindowMs", "updateMs")
PLANS = {
    case: {step.key: (index, step) for index, step in enumerate(steps(case))} for case in CASES
}
ACCESS = {step.access for plan in PLANS.values() for _, step in plan.values() if step.access}
ACCESS.add("public")
RESULTS = {step.result for plan in PLANS.values() for _, step in plan.values()}
RESULTS.update(
    (
        "wrong-account",
        "wrong-origin",
        "unexpected",
        "unavailable",
        "data-lost",
        "unauthorized",
        "replayed",
    )
)


def equipment(data, runtimes):
    fields(data, ("kind", "runtime"))
    kind, runtime = data["kind"], data["runtime"]
    choice(kind, ("physical", "emulator", "harness", "server", "missing"))
    choice(runtime, (*runtimes, "node", "missing"))
    require((runtime == "missing") == (kind == "missing"), "missing-device-mismatch")
    require(runtime != "node" or kind == "harness", "harness-mismatch")
    require((runtime == "server") == (kind == "server"), "server-mismatch")
    return kind


def environment(data):
    """Return limitations and missing prerequisites, not a single synthetic score."""
    case = data["case"]
    limits, gaps = [], []
    if case == "support":
        runtimes = (*NATIVE, *BROWSERS, "server")
        required = set()
    elif case == "defaults":
        runtimes = ("server",)
        required = {"hotel", "identity", "route"}
    else:
        cell = target(case)
        require(
            data["architecture"] == cell.runtime and data["site"] == cell.site,
            "wrong-runtime-or-site",
        )
        runtimes = (cell.runtime,) if cell.site == "native" else BROWSERS
        required = {"hotel", "identity", "route"}
        if cell.product == "studio" or case in CREATORS:
            required.add("source")

    def check_device(name, allowed):
        kind = equipment(data[name], allowed)
        if kind == "missing":
            gaps.append(name)
        elif kind in ("emulator", "harness"):
            limits.append(f"{name}-{kind}")

    check_device("device", runtimes)
    if case in CREATORS:
        check_device("publisher", ("windows",))
    fields(data["services"], ("hotel", "identity", "route", "source"))
    for name, mode in data["services"].items():
        choice(mode, ("real", "mock", "missing", "unused"))
        if mode == "mock":
            limits.append(f"mock-{name}")
        elif name in required and mode != "real":
            gaps.append(name)
    if data["evidence"] is None:
        gaps.append("evidence")
    else:
        proof = data["evidence"]
        digest(proof)
        require(
            proof != sha256(b"").hexdigest() and len(set(proof)) > 1,
            "empty-or-placeholder-evidence",
        )
        require(
            all(proof != data[key] for key in ("candidate", "operator", "run", "conditions")),
            "not-observation-evidence",
        )
    return sorted(limits), sorted(gaps)


def validate_route(route):
    require(type(route) is list and len(route) == 3, "invalid-route")
    for alias in route:
        number(alias, 1, 65535)


def validate_requests(event, expected, seen, bind, check):
    """Check each native authorization against the current operation and account."""
    requests = event["requests"]
    require(type(requests) is list, "invalid-requests")
    check(bool(requests), "missing-request")
    for request in requests:
        fields(
            request,
            ("id", "scope", "trace", "account", "route", "generation", "transport", "decision"),
        )
        for name in ("id", "trace", "account", "generation"):
            number(request[name], 1, 65535)
        validate_route(request["route"])
        choice(request["scope"], ACCESS)
        choice(request["transport"], ("entry-https-only", "nested-tls", "unverified", "plaintext"))
        choice(request["decision"], ("authorized", "denied", "skipped"))
        # IDs identify observed authorization decisions, never service credentials.
        check(request["id"] not in seen, "reused-request")
        seen.add(request["id"])
        check(request["scope"] == expected.access, "request-scope")
        for name in ("trace", "account", "route"):
            check(request[name] == event[name], f"request-{name}")
        bind("generation", expected.flow, request["generation"])
        check(request["transport"] == "entry-https-only", "request-transport")
        check(request["decision"] == "authorized", "request-authorization")


def validate_events(data, manifest):
    case = data["case"]
    plan = PLANS[case]
    events = data["events"]
    require(type(events) is list and len(events) <= len(plan), "invalid-events")
    previous, sequence = -1, 0
    observed, failures = set(), []
    bindings, inverse = {}, {}
    requests = set()
    for event in events:
        require(type(event) is dict, "invalid-event")
        key = event.get("step")
        choice(key, plan)
        index, expected = plan[key]
        names = ["step", "seq", "product", "result", "changes"]
        if expected.flow:
            names += ["actor", "account", "trace", "hotel", "origin", "route"]
        if expected.access:
            names += ["requests"]
        if expected.marker:
            names += ["marker", "owner"]
        if expected.release:
            names += ["dream", "package"]
        if expected.publish:
            names += ["revision", "protocol"]
        if expected.check_host:
            names += ["host"]
        fields(event, names)
        number(event["seq"], 1)
        require(index > previous and event["seq"] > sequence, "unordered-or-duplicate-step")
        previous, sequence = index, event["seq"]
        observed.add(key)

        def check(ok, reason, key=key):
            if not ok:
                failures.append(f"{key}/{reason}")

        def bind(kind, label, value, unique=False):
            check(bindings.setdefault((kind, label), value) == value, kind)
            if unique:
                check(inverse.setdefault((kind, value), label) == label, f"shared-{kind}")

        choice(event["product"], PRODUCTS)
        choice(event["result"], RESULTS)
        number(event["changes"])
        check(event["product"] == expected.product, "product")
        check(event["result"] == expected.result, "result")
        check(event["changes"] == expected.changes, "side-effects")
        if expected.flow:
            choice(event["actor"], ("A", "B"))
            check(event["actor"] == expected.actor, "actor")
            for name in ("hotel", "origin", "account", "trace"):
                number(event[name], 1, 65535)
            bind("hotel", "hotel", event["hotel"])
            bind("origin", "entry", event["origin"])
            bind("account", expected.actor, event["account"], True)
            bind("trace", expected.flow, event["trace"], True)
            route = event["route"]
            validate_route(route)
            for dimension, alias in zip(("proxy", "header", "cookie"), route, strict=True):
                bind(f"{expected.product}-{dimension}", expected.actor, alias, True)
            if expected.access:
                validate_requests(event, expected, requests, bind, check)
        if expected.marker:
            choice(event["owner"], ("A", "B"))
            check(event["owner"] == expected.actor, "owner")
            number(event["marker"], 1, 65535)
            bind("marker", expected.marker, event["marker"], True)
        if expected.release:
            number(event["dream"], 1, 65535)
            digest(event["package"])
            original = "first" if expected.release == "update" else expected.release
            bind("dream", original, event["dream"], True)
            bind("package", expected.release, event["package"])
            if expected.release == "update":
                check(bindings.get(("package", "first")) != event["package"], "unchanged")
        if expected.publish:
            digest(event["revision"], REVISION)
            number(event["protocol"])
            check(event["protocol"] == manifest["protocol"], "protocol")
        if expected.check_host:
            digest(event["host"])
            bind("host", "traveler", event["host"])
            pinned = manifest["artifacts"].get(CREATORS[case])
            if pinned is not None:
                check(event["host"] == pinned, "wrong-host")

    if "blocked" in data:
        block = data["blocked"]
        fields(block, ("step", "reason"))
        choice(block["step"], plan)
        choice(
            block["reason"],
            (
                "no-device",
                "no-service",
                "no-test-account",
                "no-artifact",
                "tool-unavailable",
                "other",
            ),
        )
        require(plan[block["step"]][0] > previous, "inconsistent-block")
    return [key for key in plan if key not in observed], failures


def evaluate(data, manifest):
    """Return a sanitized inventory for one run, without authorizing a release."""
    require(type(data) is dict, "invalid-run")
    case = data.get("case")
    choice(case, (*CASES, "support"))
    required = list(COMMON)
    if case == "support":
        fields(data, required + ["tool", "result"])
    else:
        if case != "defaults":
            required += ["architecture", "site"]
        if case in CREATORS:
            required += ["publisher"]
        fields(data, required + ["artifacts", "events"], ("blocked", "metrics"))
    number(data["schema"], OBSERVATION_SCHEMA, OBSERVATION_SCHEMA)
    require(data["candidate"] == fingerprint(manifest), "wrong-batch")
    choice(data["phase"], PHASES)
    for name in ("operator", "run", "conditions"):
        digest(data[name])
    limited, gaps = environment(data)
    if manifest["scope"] != "candidate":
        limited.append("workspace")
    item = {key: data[key] for key in (*required, "blocked", "metrics") if key in data}
    item.update(record=fingerprint(data), limited=limited, gaps=gaps)
    if case == "support":
        choice(data["tool"], TOOLS)
        choice(data["result"], ("observed", "failed", "blocked"))
        item.update(tool=data["tool"], result=data["result"], status="support-only")
        return item

    require(data["evidence"] not in manifest["artifacts"].values(), "artifact-as-evidence")
    roles = artifacts(case)
    fields(data["artifacts"], (), roles)
    for role in roles:
        value = data["artifacts"].get(role)
        if role not in data["artifacts"]:
            gaps.append(f"artifact-{role}")
        else:
            digest(value)
            require(manifest["artifacts"].get(role) == value, "artifact-mismatch")

    metrics = data.get("metrics", {})
    fields(metrics, (), METRICS)
    for key, value in metrics.items():
        number(value, 1 if key == "frameWindowMs" else 0)
    if case in CREATORS:
        gaps.extend(key for key in METRICS if key not in metrics)
    missing, failures = validate_events(data, manifest)
    if failures:
        status = "failed"
    elif "blocked" in data:
        status = "blocked"
    elif missing or gaps:
        status = "unverified"
    elif limited:
        status = "limited"
    else:
        status = "recorded"
    item.update(status=status, missing=missing, failed=failures, observed=len(data["events"]))
    return item
