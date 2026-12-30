"""Check an initialized local Compose installation without changing hotel data."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
INIT = runpy.run_path(str(HERE / "init.py"))
ENTRY = runpy.run_path(str(HERE.parent / "transfer/deploy/entry.py"))


def compose(*args, data=None):
    return subprocess.run(["docker", "compose", *args], input=data, check=True,
                          stdout=subprocess.PIPE, timeout=45).stdout


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def check_web_settings(site, info):
    """Compare the public effective limits with this project's selected settings."""
    name = site["product"]
    origin = site["origin"]
    expected = (json.loads(site["WEB_CONNECTION_POLICY"]) if "WEB_CONNECTION_POLICY" in site
                else dict(entry=origin, headers=[], cookies=[], proxies=[]))
    expected["headers"] = [h.lower() for h in expected["headers"]]
    require(info["connection"] == expected, f"{name}: unexpected Web connection policy")
    hotels = json.loads(site.get("WEB_HOTELS", "[]"))
    for hotel in hotels:
        hotel["entry"] = hotel["entry"].removesuffix("/")
    if not any(h["instance"] == site["hotel"] for h in hotels):
        hotels.insert(0, dict(instance=site["hotel"], entry=expected["entry"], name=expected["entry"],
                              site=origin + site["path"]))
    require(info["hotels"] == hotels, f"{name}: unexpected Web hotel directory")
    allowed = (INIT["CAPABILITIES"] - {"studio", "admin"} if name == "traveler"
               else {name, "devices", "privacy"})
    if "WEB_CAPABILITIES" in site:
        allowed &= set(site["WEB_CAPABILITIES"].split(","))
    elif site["runtime"] != "browser" or site["site"] != "hotel":
        allowed = set()
    require(info["webCapabilities"] == sorted(allowed), f"{name}: unexpected Web capabilities")
    isolation = "firefox-container" if origin == site["approval"] else "separate-origin"
    require(info["webIsolation"] == isolation, f"{name}: unexpected Web identity isolation")


def check_network(roles, required):
    edge = roles["edge"]
    require(edge["HostConfig"]["NetworkMode"] != "host", "host network is not permitted")
    require(roles["compiler"]["HostConfig"]["NetworkMode"] == "none", "compiler networking")
    for role in required - {"edge", "compiler"}:
        require(roles[role]["HostConfig"]["NetworkMode"] == "container:" + edge["Id"],
                f"{role} does not share the current edge network")


def check_compiler():
    sample = HERE.parent / "fixtures/programs/relay"
    manifest = (sample / "dream.json").read_bytes()
    digest = json.loads((sample / "dream.lock.json").read_bytes())["packageManifestDigest"]
    challenge = os.urandom(32).hex().encode()
    expected = hashlib.sha256(b"daydream-compile-v1" + challenge
                              + hashlib.sha256(manifest).hexdigest().encode()
                              + digest.encode()).digest()
    # Use the builder's normal read-only socket mount. No test key or database grant.
    probe = """
import socket, sys
with socket.socket(socket.AF_UNIX) as conn:
    conn.settimeout(22)
    conn.connect('/compile/task.sock')
    conn.sendall(sys.stdin.buffer.read())
    conn.shutdown(socket.SHUT_WR)
    sys.stdout.buffer.write(conn.makefile('rb').read(33))
"""
    result = compose("exec", "-T", "builder", "python", "-I", "-B", "-c", probe,
                     data=len(manifest).to_bytes(4, "big") + challenge + manifest)
    require(result == b"\x01" + expected, "relay compiler receipt mismatch")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--edge-ca", type=Path)
    cli.add_argument("--identity-ca", type=Path)
    cli.add_argument("--require-published", action="store_true")
    args = cli.parse_args()
    spec = json.loads(compose("--profile", "setup", "config", "--format", "json"))
    env = spec["services"]["init"]["environment"]
    ports = {p["target"]: int(p["published"]) for p in spec["services"]["edge"]["ports"]}
    require(len(spec["services"]["edge"]["ports"]) == 1 and set(ports) == {8443},
            "expected one loopback TLS port")

    ids = compose("ps", "-q").decode().split()
    require(ids, "no containers")
    containers = json.loads(subprocess.check_output(["docker", "inspect", *ids], timeout=20))
    roles = {c["Config"]["Labels"]["com.docker.compose.service"]: c for c in containers}
    required = {"edge", "hotel", "builder", "compiler", "identity", "rauthy", "postgres",
                "traveler", "studio", "admin"}
    if "forgejo" in spec["services"]:
        required.add("forgejo")
    require(required <= roles.keys(), "missing service")
    for role in required:
        c = roles[role]
        health = c["State"].get("Health")
        require(c["State"]["Running"] and (not health or health["Status"] == "healthy"),
                f"{role} unavailable")
        host = c["HostConfig"]
        require(not host["Privileged"] and host["ReadonlyRootfs"], f"{role} permissions")
        require(c["Config"]["User"].split(":")[0] not in ("", "root", "0"), f"{role} runs as root")
        bindings = host["PortBindings"] or {}
        if role == "edge":
            expected = {f"{target}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]
                        for target, port in ports.items()}
            require(bindings == expected, "check published ports")
        else:
            require(not bindings, f"{role} published a port")
    check_network(roles, required)
    require(len({roles[r]["Image"] for r in required - {"edge", "rauthy", "postgres", "forgejo"}}) == 1,
            "mixed backend images")
    if "forgejo" in required:
        probe = """import json,urllib.request as r
with r.urlopen('http://127.0.0.1:3000/api/v1/version',timeout=4) as x:
    if not json.load(x)['version']:
        raise SystemExit(1)
"""
        compose("exec", "-T", "hotel", "python", "-I", "-B", "-c", probe)
        print("Private Forgejo version and health OK")
    receipt = json.loads(compose("exec", "-T", "hotel", "cat", "/opt/ddh/RECEIPT"))
    # Read public readiness fields only. The database policy can legitimately
    # differ from first-install settings after a policy change and restart.
    command = """
import json, urllib.request
with urllib.request.urlopen("http://127.0.0.1:4920/ready",timeout=4) as r:
    v=json.load(r)
with open("/run/role/hotel.json", "rb") as local:
    initial = json.load(local)["HOTEL_INITIAL_LOGIN_MODES"].split(",")
print(json.dumps(dict(id=v["id"], modes=v["modes"], loginRevision=v["loginRevision"], initial=initial)))
"""
    policy = json.loads(compose("exec", "-T", "hotel", "python", "-I", "-B", "-c", command))
    instance = policy["id"]
    config, sites = INIT["configuration"](env, instance)
    if policy["loginRevision"] == 0:
        require(policy["modes"] == policy["initial"], "wrong initial login policy")
    for role, name, dest in (
        ("edge", "DDH_EDGE_CERT", "/run/edge-tls/"),
        ("identity", "DDH_IDENTITY_CERT", "/run/tls/"),
        ("hotel", "DDH_FORGEJO_CERT", "/run/forge-tls/"),
    ):
        paths = {m["Destination"] for m in roles[role]["Mounts"] if not m["RW"]}
        if env.get(name) == "mounted":
            require({dest + "chain.pem", dest + "key.pem"} <= paths,
                    f"missing read-only {role} TLS mounts")
        require(all(not m["Destination"].startswith(dest) for other in required - {role}
                    for m in roles[other]["Mounts"]), f"unexpected {role} TLS mount")

    def context(role, variable, folder, ca):
        if ca or env.get(variable) == "mounted":
            return ENTRY["trust"](ca)
        leaf = compose("exec", "-T", role, "cat", folder + "/chain.pem")
        return ENTRY["trust"](leaf=leaf)

    edge = context("edge", "DDH_EDGE_CERT", "/run/edge", args.edge_ca)
    identity = (context("identity", "DDH_IDENTITY_CERT", "/run/role", args.identity_ca)
                if INIT["needs_tunnel"](sites) else None)
    ENTRY["Probe"](config, edge, identity, ports[8443]).run(
        receipt, require_published=args.require_published, policy=policy,
        check_site=lambda name, info: check_web_settings(sites[name], info))
    check_compiler()
    print("Private routes and isolated compiler OK")
    print("Verified", receipt["version"], receipt["channel"], receipt["commit"], instance)


if __name__ == "__main__":
    if sys.version_info < (3, 11):
        sys.exit("Python 3.11 or newer required")
    try:
        main()
    except (ValueError, KeyError, TypeError, RuntimeError, OSError, http.client.HTTPException) as exc:
        sys.exit(str(exc) if isinstance(exc, RuntimeError) else "invalid configuration or TLS failure")
