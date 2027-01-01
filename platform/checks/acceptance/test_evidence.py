"""Only synthetic records in memory. These tests do not assess a product or sign off."""

import sys
import unittest
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from candidate import ARTIFACTS, Invalid, fingerprint, parse, validate
from evidence import inventory
from scenarios import CASES, CELLS, CREATORS, TRAVELERS, artifacts, steps, target
from trials import METRICS, PHASES, evaluate


def synthetic_manifest():
    return validate(
        {
            "scope": "candidate",
            "schema": 1,
            "revision": fingerprint("source")[:40],
            "channel": "preview",
            "version": "0.0.0-preview",
            "sdk": "0.0.0",
            "protocol": 5,
            "dependencies": fingerprint("locks"),
            "artifacts": {name: fingerprint(name) for name in ARTIFACTS},
        }
    )


def synthetic_run(case="N01", phase="self", attempt=1):
    """Populate the protocol for test mutations. No CLI or file export."""
    manifest = synthetic_manifest()
    seed = [case, phase, attempt]
    data = {
        "schema": 2,
        "case": case,
        "candidate": fingerprint(manifest),
        "phase": phase,
        "operator": fingerprint(phase),
        "run": fingerprint(seed),
        "conditions": fingerprint(["environment", *seed]),
        "evidence": fingerprint(["observations", *seed]),
        "device": {"kind": "server", "runtime": "server"},
        "services": dict.fromkeys(("hotel", "identity", "route", "source"), "real"),
        "artifacts": {key: manifest["artifacts"][key] for key in artifacts(case)},
        "events": [],
    }
    if case != "defaults":
        cell = target(case)
        runtime = cell.runtime if cell.site == "native" else "firefox"
        data.update(
            architecture=cell.runtime,
            site=cell.site,
            device={"kind": "physical", "runtime": runtime},
        )
    if case in CREATORS:
        data.update(
            publisher={"kind": "physical", "runtime": "windows"}, metrics=dict.fromkeys(METRICS, 10)
        )
    traces = {}
    for index, step in enumerate(steps(case), 1):
        event = {
            "seq": index,
            "step": step.key,
            "product": step.product,
            "result": step.result,
            "changes": step.changes,
        }
        if step.flow:
            actor = 1 if step.actor == "A" else 2
            event.update(
                actor=step.actor,
                account=actor,
                hotel=3,
                origin=4,
                trace=traces.setdefault(step.flow, index),
                route=[actor, actor + 2, actor + 4],
            )
        if step.access:
            event["requests"] = [
                {
                    "id": index,
                    "scope": step.access,
                    "trace": event["trace"],
                    "account": event["account"],
                    "route": event["route"].copy(),
                    "generation": actor + 20,
                    "transport": "entry-https-only",
                    "decision": "authorized",
                }
            ]
        if step.marker:
            event.update(owner=step.actor, marker=actor + 10)
        if step.release:
            event.update(
                dream=2 if step.release == "second" else 1, package=fingerprint(step.release)
            )
        if step.publish:
            event.update(revision=fingerprint(step.release)[:40], protocol=5)
        if step.check_host:
            event.update(host=data["artifacts"][CREATORS[case]])
        data["events"].append(event)
    return data


def observed(data, key):
    return next(event for event in data["events"] if event["step"] == key)


class Trials(unittest.TestCase):
    def setUp(self):
        self.manifest = synthetic_manifest()

    def test_matrix_is_complete_and_has_distinct_objectives(self):
        self.assertEqual(
            list(CELLS), [f"N{i:02}" for i in range(1, 6)] + [f"W{i:02}" for i in range(1, 13)]
        )
        self.assertEqual(len(set(CELLS.values())), 17)
        self.assertEqual(TRAVELERS, ("N01", "N02", "W01", "W02", "W03", "W04"))
        for case in CASES:
            keys = [step.key for step in steps(case)]
            self.assertEqual(len(set(keys)), len(keys))
        defaults = {step.key: step.result for step in steps("defaults")}
        for product in ("traveler", "studio", "admin"):
            for key, result in (
                ("direct", "separate-https-origins"),
                ("url-only", "public-config"),
                ("default-internal", "disabled"),
                ("default-site", "disabled"),
                ("default-external", "external-session"),
                ("external-failure", "no-fallback"),
                ("selected-site", "only-selected"),
                ("restart", "settings-kept"),
            ):
                self.assertEqual(defaults[f"{product}.{key}"], result)
        for case, cell in CELLS.items():
            keys = {step.key for step in steps(case)}
            for method in ("invite", "manual"):
                for actor in ("A", "B"):
                    flow = f"{method}.{actor}"
                    for name in ("probe", "identity", "cloud", "callback", "local", "activate"):
                        self.assertIn(f"{flow}.{name}", keys)
                for name in (
                    "wrong-product",
                    "missing-route",
                    "wrong-proxy",
                    "bad-certificate",
                    "wrong-origin",
                    "invalid-identity",
                    "cancel-login",
                    "expired-callback",
                    "stale-callback",
                    "local-cancel",
                    "local-timeout",
                    "local-disconnect",
                    "cross-account",
                    "target-change",
                    "reconnect",
                    "no-replay",
                ):
                    self.assertIn(f"{method}.{name}", keys)
            self.assertEqual("invite.active-only" in keys, cell.runtime == "android")
            self.assertEqual("invite.window-second" in keys, cell.runtime == "windows")
            self.assertEqual("invite.other-tab" in keys, case.startswith("W"))
            self.assertEqual("invite.outside-list" in keys, cell.site == "universal")
            self.assertEqual("invite.change-hotel" in keys, cell.site == "hotel")
            self.assertEqual("invite.git" in keys, cell.product == "studio")
            self.assertEqual(
                "invite.A.remote-takeover" in keys, cell.product == "admin" and case != "N04"
            )

    def test_native_access_for_both_accounts_including_publishers(self):
        for case in (*CELLS, *CREATORS):
            with self.subTest(case=case):
                plan = {step.key: step for step in steps(case)}
                for step in plan.values():
                    if not step.key.endswith(".identity"):
                        continue
                    native = (
                        target(case).site == "native"
                        or case in CREATORS
                        and step.product == "studio"
                    )
                    start = f"{step.flow}.native-access"
                    self.assertEqual(start in plan, native)
                    if not native:
                        self.assertFalse(step.access)
                        continue
                    self.assertEqual(plan[start].result, "in-app-without-inner-certificate")
                    for key, scope in (
                        ("native-access", "start"),
                        ("identity", "identity"),
                        ("cloud", "cloud"),
                        ("callback", "callback"),
                        ("summary", "summary"),
                        ("local", "confirm"),
                        ("activate", "activate"),
                    ):
                        self.assertEqual(plan[f"{step.flow}.{key}"].access, scope)
                    self.assertTrue(
                        any(
                            item.flow == step.flow and item.access in ("business", "publish")
                            for item in plan.values()
                        )
                    )
                if case not in CREATORS and target(case).site == "native":
                    for method in ("invite", "manual"):
                        for key in (
                            "missing-proof",
                            "foreign-proof",
                            "wrong-purpose",
                            "revoked-proof",
                            "proof-replay",
                            "policy-change",
                            "early-business",
                            "delivery-timeout",
                        ):
                            self.assertEqual(plan[f"{method}.{key}"].result, "no-session")
                        self.assertEqual(
                            plan[f"{method}.credential-isolation"].result, "trusted-ui-only"
                        )
                        for scope in ("background", "reconnect"):
                            self.assertEqual(plan[f"{method}.{scope}"].access, scope)

    def test_reject_obsolete_observations_even_if_schema_is_relabelled(self):
        for case in CASES:
            data = synthetic_run(case)
            self.assertRaises(Invalid, evaluate, {**data, "schema": 1}, self.manifest)
        data = synthetic_run()
        for key in ("invite.native-channel", "invite.no-channel"):
            stale = deepcopy(data)
            observed(stale, "invite.missing-proof")["step"] = key
            self.assertRaises(Invalid, evaluate, stale, self.manifest)
        observed(data, "invite.A.native-access")["result"] = "account-tunnel"
        self.assertRaises(Invalid, evaluate, data, self.manifest)
        data = synthetic_run()
        del observed(data, "invite.B.cloud")["requests"]
        self.assertRaises(Invalid, evaluate, data, self.manifest)

    def test_every_protected_request_needs_its_own_account_and_authorization(self):
        for name, value in (
            ("account", 2),
            ("trace", 999),
            ("route", [2, 4, 6]),
            ("generation", 999),
            ("scope", "identity"),
            ("scope", "public"),
            ("decision", "skipped"),
            ("decision", "denied"),
            ("transport", "unverified"),
            ("transport", "plaintext"),
            ("transport", "nested-tls"),
        ):
            with self.subTest(field=name, value=value):
                data = synthetic_run()
                requests = observed(data, "invite.A.callback")["requests"]
                requests.append({**requests[0], "id": 300})
                self.assertEqual(evaluate(data, self.manifest)["status"], "recorded")
                requests[1][name] = value
                result = evaluate(data, self.manifest)
                self.assertEqual(result["status"], "failed")
                self.assertTrue(any(s.startswith("invite.A.callback/") for s in result["failed"]))
        for key in ("invite.B.identity", "manual.B.claim-repeat", "manual.reconnect"):
            data = synthetic_run()
            observed(data, key)["requests"] = []
            self.assertIn(key + "/missing-request", evaluate(data, self.manifest)["failed"])
        data = synthetic_run("creators-W01")
        observed(data, "first.publish")["requests"][0]["id"] = observed(
            data, "studio.invite.A.cloud"
        )["requests"][0]["id"]
        self.assertIn("first.publish/reused-request", evaluate(data, self.manifest)["failed"])

    def test_request_shape_disallows_raw_data_and_non_native_substitution(self):
        for key, value in (
            ("proof", "example"),
            ("id", True),
            ("generation", 0),
            ("account", 65536),
            ("route", [True, 3, 5]),
            ("route", [1, 2, "cookie"]),
            ("decision", "passed"),
            ("scope", "example"),
            ("transport", "https://example.invalid"),
        ):
            data = synthetic_run()
            observed(data, "invite.A.cloud")["requests"][0][key] = value
            self.assertRaises(Invalid, evaluate, data, self.manifest)
        data = synthetic_run("creators-W01")
        observed(data, "traveler.invite.A.cloud")["requests"] = observed(
            data, "studio.invite.A.cloud"
        )["requests"]
        self.assertRaises(Invalid, evaluate, data, self.manifest)

    def test_every_case_and_phase_separate(self):
        report = inventory(self.manifest, [])
        self.assertEqual(len(report["outstanding"]), 48)
        records = [synthetic_run(case, phase) for case in CASES for phase in PHASES]
        report = inventory(self.manifest, records)
        self.assertEqual(report["outstanding"], [])
        self.assertNotIn("passed", report)
        for row in report["rows"].values():
            self.assertEqual([entry["status"] for entry in row.values()], ["recorded"] * 2)

    def test_no_scope_upgrade(self):
        for device, service in (("emulator", "real"), ("harness", "mock"), ("physical", "mock")):
            data = synthetic_run("N02")
            data["device"]["kind"] = device
            data["services"]["identity"] = service
            self.assertEqual(evaluate(data, self.manifest)["status"], "limited")
        data = synthetic_run("creators-W02")
        data["publisher"]["kind"] = "harness"
        self.assertEqual(evaluate(data, self.manifest)["status"], "limited")
        self.manifest["scope"] = "workspace"
        data = synthetic_run("W01")
        data["candidate"] = fingerprint(self.manifest)
        self.assertEqual(evaluate(data, self.manifest)["status"], "limited")

    def test_missing_proof_remains_unverified(self):
        defaults = synthetic_run("defaults")
        defaults["services"]["route"] = "unused"
        self.assertEqual(evaluate(defaults, self.manifest)["status"], "unverified")
        for key in ("evidence", "device", "source", "metrics", "artifacts"):
            data = synthetic_run("creators-N01")
            if key == "source":
                data["services"]["source"] = "missing"
            elif key == "device":
                data[key] = {"kind": "missing", "runtime": "missing"}
            elif key == "evidence":
                data[key] = None
            else:
                data[key] = {}
            result = evaluate(data, self.manifest)
            self.assertEqual(result["status"], "unverified")
            self.assertTrue(result["gaps"])

    def test_no_joining_of_partial_observations(self):
        left, right = synthetic_run(), synthetic_run(attempt=2)
        left["events"] = left["events"][:16]
        right["events"] = right["events"][16:]
        row = inventory(self.manifest, [left, right])["rows"]["N01"]
        self.assertEqual(row["self"]["status"], "unverified")
        self.assertEqual(row["review"]["status"], "unverified")
        left["blocked"] = {"step": "manual.A.identity", "reason": "no-service"}
        self.assertEqual(evaluate(left, self.manifest)["status"], "blocked")
        left["blocked"]["step"] = "invite.A.paste"
        self.assertRaises(Invalid, evaluate, left, self.manifest)

    def test_inconsistent_or_duplicate_events(self):
        for name in ("seq", "step", "changes"):
            data = synthetic_run("W04")
            first, second = data["events"][:2]
            second[name] = first[name] if name != "changes" else False
            self.assertRaises(Invalid, evaluate, data, self.manifest)
        data = synthetic_run("W04")
        data["architecture"] = "browser"
        self.assertRaises(Invalid, evaluate, data, self.manifest)

    def test_account_origin_product_trace_and_effects(self):
        for key, name, value in (
            ("invite.A.identity", "actor", "B"),
            ("invite.A.cloud", "hotel", 9),
            ("invite.A.callback", "trace", 999),
            ("invite.A.local", "product", "admin"),
            ("invite.A.module", "result", "unauthorized"),
            ("invite.A.claim-repeat", "changes", 1),
            ("invite.A.balance", "owner", "B"),
            ("invite.B.balance", "account", 1),
            ("invite.background", "origin", 8),
            ("invite.switch-back", "marker", 12),
            ("manual.A.claim-repeat", "changes", 1),
            ("manual.cancel-login", "changes", 1),
            ("manual.reconnect", "marker", 99),
        ):
            with self.subTest(key=key, field=name):
                data = synthetic_run()
                observed(data, key)[name] = value
                result = evaluate(data, self.manifest)
                self.assertEqual(result["status"], "failed")
                self.assertTrue(any(item.startswith(key + "/") for item in result["failed"]))

    def test_aliases_must_stay_distinct_and_stable(self):
        for name in ("account", "trace", 0, 1, 2):
            data = synthetic_run("W05")
            for event in data["events"]:
                if event["actor"] == "B":
                    if type(name) is int:
                        event["route"][name] = data["events"][0]["route"][name]
                    else:
                        event[name] = data["events"][0][name]
            self.assertEqual(evaluate(data, self.manifest)["status"], "failed")
        data = synthetic_run("N03")
        observed(data, "manual.git")["route"][2] += 10
        self.assertEqual(evaluate(data, self.manifest)["status"], "failed")

    def test_creator_updates_require_retained_data_and_same_host(self):
        for step, name, value in (
            ("traveler.invite.A.callback", "account", 9),
            ("second.publish", "dream", 1),
            ("first.open", "actor", "A"),
            ("first.operate", "package", fingerprint("second")),
            ("first.reopen", "marker", 13),
            ("update.publish", "dream", 2),
            ("update.publish", "package", fingerprint("first")),
            ("update.publish", "protocol", 4),
            ("update.cancel", "changes", 1),
            ("update.switch", "host", fingerprint("new-host")),
            ("update.reread", "marker", 99),
            ("second.unaffected", "package", fingerprint("update")),
            ("update.revoke", "changes", 1),
            ("update.unsupported-platform", "result", "authorized-open"),
        ):
            with self.subTest(step=step):
                data = synthetic_run("creators-W04")
                observed(data, step)[name] = value
                self.assertEqual(evaluate(data, self.manifest)["status"], "failed")

    def test_failure_not_hidden_by_another_attempt(self):
        first = synthetic_run()
        observed(first, "invite.A.balance")["owner"] = "B"
        second = synthetic_run(attempt=2)
        row = inventory(self.manifest, [first, second])["rows"]["N01"]
        self.assertEqual(row["self"]["status"], "failed")
        self.assertEqual(len(row["self"]["attempts"]), 2)

    def test_replay_and_self_review(self):
        first = synthetic_run()
        for key in ("run", "operator", "evidence"):
            second = synthetic_run(phase="review")
            second[key] = first[key]
            for pair in ([first, second], [second, first]):
                self.assertRaises(Invalid, inventory, self.manifest, pair)

    def test_observations_cannot_be_replaced_with_non_observation_digests(self):
        data = synthetic_run()
        for proof in (
            "0" * 64,
            sha256(b"").hexdigest(),
            data["candidate"],
            data["conditions"],
            data["artifacts"]["N01"],
        ):
            self.assertRaises(Invalid, evaluate, {**data, "evidence": proof}, self.manifest)
        helper = {
            key: value
            for key, value in data.items()
            if key not in ("artifacts", "events", "architecture", "site")
        }
        helper.update(
            case="support", tool="native-access", result="observed", run=fingerprint("helper")
        )
        self.assertRaises(Invalid, evaluate, {**helper, "tool": "native-tunnel"}, self.manifest)
        for tool in ("native-access", "web-invite-login", "web-invite-container", "linux-install"):
            report = inventory(self.manifest, [{**helper, "tool": tool}])
            self.assertEqual(report["support"][0]["status"], "support-only")
            self.assertEqual(len(report["outstanding"]), 48)
        for pair in ([helper, data], [data, helper]):
            self.assertRaises(Invalid, inventory, self.manifest, pair)

    def test_no_raw_values_unknown_keys_or_claimed_decisions(self):
        base = synthetic_run()
        for key, value in (
            ("operator", "tester@example.invalid"),
            ("status", "passed"),
            ("invitation", "not-an-invite"),
            ("pin", "123456"),
            ("conditions", "https://example.invalid"),
            ("candidate", fingerprint("foreign")),
        ):
            data = deepcopy(base)
            data[key] = value
            self.assertRaises(Invalid, evaluate, data, self.manifest)
        for key, value in (
            ("raw", "example"),
            ("origin", "https://example.invalid"),
            ("result", "passed"),
            ("account", True),
            ("account", 9999999999),
            ("route", [1, 2, "label"]),
        ):
            data = deepcopy(base)
            data["events"][0][key] = value
            self.assertRaises(Invalid, evaluate, data, self.manifest)
        data = deepcopy(base)
        data["artifacts"]["N01"] = fingerprint("other-build")
        self.assertRaises(Invalid, evaluate, data, self.manifest)

    def test_json_types_and_duplicate_keys(self):
        for raw in (
            b'{"test":1,"\\u0074est":1}',
            b'{"a":{"b":1,"b":1}}',
            b"0.2",
            b"NaN",
            b"1e14",
            b"\xff",
            b"{}{}",
            b"1" * (2**21 + 1),
        ):
            self.assertRaises(Invalid, parse, raw)


if __name__ == "__main__":
    unittest.main()
