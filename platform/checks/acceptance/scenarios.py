"""Observed steps for isolated client tests. Contains no credentials or service calls."""

from dataclasses import dataclass
from itertools import product as combinations


@dataclass(frozen=True)
class Cell:
    product: str
    runtime: str
    site: str


PRODUCTS = ("traveler", "studio", "admin")
CELLS = {
    "N01": Cell("traveler", "windows", "native"),
    "N02": Cell("traveler", "android", "native"),
    "N03": Cell("studio", "windows", "native"),
    "N04": Cell("admin", "windows", "native"),
    "N05": Cell("admin", "android", "native"),
}
web = combinations(PRODUCTS, ("browser", "compatibility"), ("hotel", "universal"))
for number, combination in enumerate(web, start=1):
    CELLS[f"W{number:02}"] = Cell(*combination)

TRAVELERS = tuple(key for key, cell in CELLS.items() if cell.product == "traveler")
CREATORS = {f"creators-{key}": key for key in TRAVELERS}
CASES = ("defaults", *CELLS, *CREATORS)


def target(case):
    return CELLS[CREATORS.get(case, case)]


def artifacts(case):
    if case == "defaults":
        return ["server"]
    if case in CREATORS:
        return ["server", "N03", CREATORS[case]]
    return ["server", case]


@dataclass(frozen=True)
class Step:
    key: str
    product: str
    actor: str
    flow: str
    result: str
    changes: int = 0
    marker: str = ""
    release: str = ""
    publish: bool = False
    check_host: bool = False
    access: str = ""


def defaults():
    """A separate clean installation, before enabling a product or internal login."""
    for product in PRODUCTS:
        for name, result in (
            ("direct", "separate-https-origins"),
            ("url-only", "public-config"),
            ("default-internal", "disabled"),
            ("default-site", "disabled"),
            ("default-external", "external-session"),
            ("external-failure", "no-fallback"),
            ("selected-site", "only-selected"),
            ("restart", "settings-kept"),
        ):
            yield Step(f"{product}.{name}", product, "-", "", result)


def login(product, actor, method, prefix="", *, native):
    flow = f"{prefix}{method}.{actor}"

    def observe(name, result, access=""):
        return Step(f"{flow}.{name}", product, actor, flow, result, access=access if native else "")

    if method == "invite":
        yield observe("paste", "offline-empty-profile")
    else:
        yield observe("enter", "manual-draft")
    yield observe("review", "confirmed")
    yield observe("probe", "single-https-origin")
    if native:
        yield observe("native-access", "in-app-without-inner-certificate", "start")
    yield observe("identity", "internal-verified", "identity")
    yield observe("cloud", "cloud-authorized", "cloud")
    yield observe("callback", "matched", "callback")
    if native:
        yield observe("summary", "one-time-summary", "summary")
    yield observe("local", "independent-choice", "confirm")
    yield observe("activate", "bound-after-confirm", "activate")


def operations(cell, method, actor):
    product = cell.product
    flow = f"{method}.{actor}"
    marker = f"owner.{actor}"

    def business(name, result, changes=0, read=False, *, request=False):
        return Step(
            f"{flow}.{name}",
            product,
            actor,
            flow,
            result,
            changes,
            marker if read else "",
            access="business" if request and cell.site == "native" else "",
        )

    if product == "traveler":
        yield business("open-points", "authorized-open")
        yield business("module", "local-origin-verified")
        yield business("page-only", "denied")
        if method == "invite":
            yield business("claim", "credited", 1, True, request=True)
        yield business("claim-repeat", "no-second-credit", read=True, request=True)
        # Balance is shown from the claim response, with no separate request.
        yield business("balance", "own-balance", read=True)
        yield business("studio-access", "denied")
        yield business("admin-access", "denied")
    elif product == "studio":
        yield business("source", "authorized-source", read=True, request=True)
        yield business("candidate", "build-inspected", read=True)
        yield business("publish-separate", "separate-grant")
        yield business("identity-management", "denied")
    else:
        yield business("operations", "authorized-settings", read=True, request=True)
        yield business("ordinary-traveler", "denied")
        if cell.runtime != "windows":
            yield business("remote-takeover", "denied")


def controls(cell, method, first, second):
    product = cell.product

    def audit(name, result, actor=first, read=False, *, access=""):
        return Step(
            f"{method}.{name}",
            product,
            actor,
            f"{method}.{actor}",
            result,
            marker=f"owner.{actor}" if read else "",
            access=access if cell.site == "native" else "",
        )

    if cell.runtime == "windows":
        yield audit("window-first", "concurrent-delivery", first, True)
        yield audit("window-second", "concurrent-delivery", second, True)
    elif cell.runtime == "android":
        yield audit("active-only", "one-active", second, True)
    else:
        yield audit("other-tab", "shared-active", second, True)
    yield audit("switch-back", "owner-restored", first, True)
    yield audit("background", "same-owner-route", first, True, access="background")
    if product == "studio":
        yield audit("git", "same-owner-route", first, True, access="git")

    for name, result in (
        ("wrong-product", "denied-unchanged"),
        ("missing-route", "denied-unchanged"),
        ("wrong-proxy", "denied-unchanged"),
        ("bad-certificate", "denied-unchanged"),
        ("wrong-origin", "denied-unchanged"),
        ("invalid-identity", "denied-unchanged"),
        ("cancel-login", "cancelled-unchanged"),
        ("expired-callback", "denied-unchanged"),
        ("stale-callback", "denied-unchanged"),
        ("local-cancel", "no-session"),
        ("local-timeout", "no-session"),
        ("local-disconnect", "no-session"),
        ("unselected", "ask-on-use"),
        ("cross-account", "denied-unchanged"),
        ("target-change", "no-credential-forward"),
        ("other-service", "available"),
    ):
        yield audit(name, result)
    yield audit("other-account", "available", second, True)
    yield audit("reconnect", "owner-restored", first, True, access="reconnect")
    yield audit("no-replay", "no-repeat", first, True)

    if cell.site == "native":
        # The second trial reverses the accounts. Exercise both directions.
        for name in (
            "missing-proof",
            "foreign-proof",
            "wrong-purpose",
            "revoked-proof",
            "proof-replay",
            "policy-change",
            "early-business",
            "delivery-timeout",
        ):
            yield audit(name, "no-session")
        yield audit("credential-isolation", "trusted-ui-only")

    if method == "invite":
        yield audit("cancel-draft", "cancelled-unchanged")
        yield audit("invalid-draft", "denied-unchanged")
        if cell.site != "native":
            if cell.site == "hotel":
                yield audit("change-hotel", "fixed-hotel")
            else:
                yield audit("listed-hotel", "listed-origin")
                yield audit("outside-list", "denied-no-forward")
            yield audit("locked-fields", "denied-no-forward")
            yield audit("trusted-choice", "independent-approval")
            if cell.runtime == "browser":
                yield audit("local-check", "browser-authority")
                yield audit("without-remote-local", "in-browser")
                if product == "traveler":
                    yield audit("radio-status", "local-module-in-browser")
                    yield audit("browser-device", "browser-only")
                    yield audit("cloud-disconnected", "offline-authorized-only")
                    yield audit("cloud-reconnect", "reauthorized-sync")
            else:
                yield audit("site-route-only", "site-to-hotel-only")
                yield audit("local-check", "restricted-server")
                yield audit("browser-disconnected", "unavailable-no-false-save")
                yield audit("hotel-disconnected", "offline-authorized-only")
                if product == "traveler":
                    yield audit("operator-off", "denied")
                    yield audit("traveler-refuses", "denied")
                    yield audit("browser-device", "browser-only")
                    yield audit("device-disabled", "denied")
                    yield audit("revoke", "stopped")
    yield audit("logout-first", "signed-out", first, access="logout")
    yield audit("logout-second", "signed-out", second, access="logout")


def client(cell):
    product = cell.product
    # Two independent trials. Invert the first active account in the second.
    for method, first, second in (("invite", "A", "B"), ("manual", "B", "A")):
        for actor in (first, second):
            yield from login(product, actor, method, native=cell.site == "native")
            yield from operations(cell, method, actor)
        yield from controls(cell, method, first, second)


def creators(cell):
    """One hotel, Windows Studio publishers, both readers on the named traveler target."""
    for actor in ("A", "B"):
        yield from login("studio", actor, "invite", "studio.", native=True)
        flow = f"studio.invite.{actor}"
        yield Step(f"creator.{actor}.grant", "studio", actor, flow, "ordinary-creator")
    for actor in ("A", "B"):
        yield from login("traveler", actor, "invite", "traveler.", native=cell.site == "native")

    def release(name, owner):
        return Step(
            f"{name}.publish",
            "studio",
            owner,
            f"studio.invite.{owner}",
            "published",
            1,
            release=name,
            publish=True,
            access="publish",
        )

    def use(name, reader, stage, result, *, write=0, read=False, host=False):
        return Step(
            f"{name}.{stage}",
            "traveler",
            reader,
            f"traveler.invite.{reader}",
            result,
            write,
            f"saved.{reader}" if read else "",
            name,
            check_host=host,
            access="business" if cell.site == "native" and stage == "operate" else "",
        )

    yield release("first", "A")
    yield release("second", "B")
    for name, reader in (("first", "B"), ("second", "A")):
        yield Step(
            f"{name}.maintenance",
            "studio",
            reader,
            f"studio.invite.{reader}",
            "denied",
            release=name,
        )
        yield use(name, reader, "terms", "accepted")
        yield use(name, reader, "grant", "authorized")
        yield use(name, reader, "open", "authorized-open", host=True)
        yield use(name, reader, "module", "local-origin-verified")
        yield use(name, reader, "operate", "stored", write=1, read=True)
        yield use(name, reader, "repeat", "no-repeat", read=True)
        yield use(name, reader, "close", "closed")
        yield use(name, reader, "reopen", "persisted", read=True)
    yield release("update", "A")
    yield use("update", "B", "review", "update-reviewed")
    yield use("update", "B", "cancel", "cancelled-unchanged")
    yield use("first", "B", "retained", "still-current", read=True, host=True)
    yield use("update", "B", "switch", "same-host", host=True)
    yield use("update", "B", "reread", "persisted", read=True)
    yield use("second", "A", "unaffected", "still-current", read=True, host=True)
    yield use("update", "B", "revoke", "denied-unchanged")
    yield use("update", "B", "unsupported-platform", "denied-unchanged")


def steps(case):
    if case == "defaults":
        return list(defaults())
    if case in CREATORS:
        return list(creators(target(case)))
    return list(client(CELLS[case]))
