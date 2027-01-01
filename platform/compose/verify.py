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


def docker(*args, data=None):
    return subprocess.run(["docker", *args], input=data, check=True, capture_output=True, timeout=45,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout


def compose(*args, data=None):
    return docker("compose", *args, data=data)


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


def key_target(env):
    return "/run/gateway" if env.get("DDH_GATEWAY_VOLUME") == "1" else INIT["GATEWAY_KEY"]


def check_settings(services):
    """Validate the final merged project before using any host loopback port."""
    init, startup, edge = (services[name] for name in ("init", "startup", "edge"))
    env = init["environment"]
    require(startup["environment"] == env and startup["network_mode"] == init["network_mode"] == "none"
            and startup["read_only"] and startup["command"] == ["startup"]
            and edge["depends_on"]["startup"]["condition"] == "service_completed_successfully",
            "missing offline startup validation")
    require((env.get("DDH_FORGEJO") == "1") == ("forgejo" in services), "unexpected Forgejo service")
    expected = INIT["published_ports"](env)
    actual = edge["ports"]
    require(len(actual) == len(expected) and all(p.get("host_ip") == "127.0.0.1"
            and p.get("protocol", "tcp") == "tcp" and type(p["target"]) is int
            and str(expected.get(p["target"])) == str(p["published"]) for p in actual)
            and {p["target"] for p in actual} == expected.keys(), "unexpected Compose edge bindings")
    require(all(not service.get("ports") for role, service in services.items() if role != "edge"),
            "only the filtering edge may publish ports")
    key = key_target(env)
    volume = key == "/run/gateway"
    require(("gateway-key" in services) == volume and (not volume or env.get("DDH_GATEWAY")),
            "unexpected gateway volume")
    inputs = {key} if env.get("DDH_GATEWAY") else set()
    if env.get("DDH_WEB_CA") == "mounted":
        inputs.add("/run/channel/ca.pem")
    mounts = startup["volumes"]
    require(len(mounts) == len(inputs) + 1
            and {m["target"] for m in mounts} == {"/install/edge", *inputs}
            and all(m.get("read_only") is True for m in mounts), "unexpected startup mounts")
    for target in inputs:
        selected = [m for m in mounts if m["target"] == target][0]
        source_type = "volume" if volume and target == key else "bind"
        require(selected["type"] == source_type and selected.get("source")
                and [m for m in init["volumes"] if m["target"] == target] == [selected],
                "inconsistent read-only entry settings")
    gateway_path = next((m["source"] for m in mounts if m["target"] == key), None)
    if volume:
        importer = services["gateway-key"]
        require(gateway_path == "gateway-key" and importer["network_mode"] == "none"
                and importer["read_only"] and importer["command"] == ["gateway-key"]
                and importer["image"] == init["image"] and not importer.get("entrypoint")
                and importer["logging"]["driver"] == "none" and importer["cap_drop"] == ["ALL"]
                and len(importer["volumes"]) == 1, "unsafe offline gateway import")
        dest = importer["volumes"][0]
        require(dest["type"] == "volume" and dest["source"] == gateway_path and dest["target"] == key,
                "gateway key importer does not match the installed volume")
    for name, service in services.items():
        for m in service.get("volumes", []):
            if m["target"] in ("/run/gateway", INIT["GATEWAY_KEY"]) or (
                    gateway_path and m.get("source") == gateway_path):
                require(gateway_path and name in ("init", "startup", "gateway-key")
                        and m["target"] == key and m["source"] == gateway_path,
                        "unexpected gateway key mount")
    return expected, gateway_path


def check_bindings(roles, ports):
    expected = {f"{target}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]
                for target, port in ports.items()}
    for name, c in roles.items():
        host = c["HostConfig"]
        bindings = host["PortBindings"] or {}
        live = {k: v for k, v in (c["NetworkSettings"]["Ports"] or {}).items() if v}
        allowed = expected if name == "edge" else {}
        require(not host["PublishAllPorts"] and bindings == live == allowed,
                "unexpected live host port bindings")


def check_mounts(roles, env):
    tls = "/run/edge-tls/"
    edge_files = {tls + "chain.pem", tls + "key.pem"} if env.get("DDH_EDGE_CERT") == "mounted" else set()
    local_inputs = {"/install/edge"}
    if env.get("DDH_GATEWAY"):
        local_inputs.add(key_target(env))
    if env.get("DDH_WEB_CA") == "mounted":
        local_inputs.add("/run/channel/ca.pem")
    startup = roles["startup"]["Mounts"]
    require({m["Destination"] for m in startup} == local_inputs and all(not m["RW"] for m in startup),
            "invalid offline startup mounts")
    mounted = {m["Destination"]: m["Source"] for m in startup}
    edge = roles["edge"]["Mounts"]
    require(any(m["Destination"] == "/run/edge" and not m["RW"]
                and m["Source"] == mounted["/install/edge"] for m in edge),
            "startup checked a different edge volume")
    actual = set()
    for role, c in roles.items():
        for mount in c["Mounts"]:
            dest = mount["Destination"]
            if dest == "/run/edge-tls" or dest.startswith(tls):
                require(role == "edge" and not mount["RW"], "unexpected edge TLS mount")
                actual.add(dest)
            if role != "startup":
                require(dest not in ("/run/gateway", INIT["GATEWAY_KEY"])
                        and mount["Source"] != mounted.get(key_target(env)),
                        "gateway key exposed to running service")
            if role not in ("startup", "edge"):
                require(mount["Source"] != mounted["/install/edge"], "unexpected edge volume access")
    require(actual == edge_files, "check read-only TLS mounts")


def check_containers(services, containers, ports):
    roles = {c["Config"]["Labels"]["com.docker.compose.service"]: c for c in containers}
    required = {"edge", "hotel", "builder", "compiler", "identity", "rauthy", "postgres",
                "traveler", "studio", "admin"}
    if "forgejo" in services:
        required.add("forgejo")
    require(len(containers) == len(roles) and roles.keys() == required | {"startup"},
            "missing, duplicate or unexpected service")
    startup = roles["startup"]
    require(startup["State"]["Status"] == "exited" and startup["State"]["ExitCode"] == 0
            and startup["HostConfig"]["NetworkMode"] == "none"
            and startup["HostConfig"]["ReadonlyRootfs"] and not startup["HostConfig"]["Privileged"],
            "offline startup validation did not complete")
    for role in required:
        c = roles[role]
        health = c["State"].get("Health")
        require(c["State"]["Running"] and (not health or health["Status"] == "healthy"),
                f"{role} unavailable")
        host = c["HostConfig"]
        require(not host["Privileged"] and host["ReadonlyRootfs"], f"{role} permissions")
        require(c["Config"]["User"].split(":")[0] not in ("", "root", "0"), f"{role} runs as root")
    check_bindings(roles, ports)
    check_network(roles, required)
    check_mounts(roles, services["init"]["environment"])
    require(len({roles[r]["Image"] for r in roles.keys() - {"edge", "rauthy", "postgres", "forgejo"}}) == 1,
            "mixed backend images")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--gateway-key", type=Path, help="operator key file for a volume-backed gateway")
    ENTRY["arguments"](cli)
    args = cli.parse_args()
    services = json.loads(compose("--profile", "setup", "config", "--format", "json"))["services"]
    env = services["init"]["environment"]
    ports, gateway_path = check_settings(services)
    require((args.gateway_key is not None) == (env.get("DDH_GATEWAY_VOLUME") == "1"),
            "use --gateway-key with gateway-volume.yaml only")
    if args.gateway_key is not None:
        gateway_path = str(args.gateway_key)
    if gateway_path:
        endpoint = docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}").decode().strip()
        require(endpoint.startswith(("unix:///", "npipe:////"))
                and (not os.getenv("DOCKER_HOST") or os.environ["DOCKER_HOST"] == endpoint),
                "loopback gateway requires a local Docker context")

    ids = compose("ps", "-q").decode().split()
    startup = compose("ps", "--all", "-q", "startup").decode().split()
    require(ids and len(startup) == 1, "expected running services and one startup check")
    containers = json.loads(docker("inspect", *ids, *startup))
    check_containers(services, containers, ports)
    if "forgejo" in services:
        probe = """import http.client,json
conn=http.client.HTTPConnection("127.0.0.1",3000,timeout=4)
conn.request("GET", "/api/v1/version")
with conn.getresponse() as response:
    if response.status != 200 or not json.load(response)["version"]:
        raise SystemExit(1)
"""
        compose("exec", "-T", "hotel", "python", "-I", "-B", "-c", probe)
        print("Private Forgejo version and health OK")
    receipt = ENTRY["decode"](compose("exec", "-T", "hotel", "cat", "/opt/ddh/RECEIPT"))
    # Read public fields only. The database policy can legitimately differ
    # from first-install settings after a policy change and restart.
    command = """
import http.client, json
def request(path):
    conn = http.client.HTTPConnection("127.0.0.1", 4920, timeout=4)
    conn.request("GET", path)
    with conn.getresponse() as r:
        if r.status != 200:
            raise SystemExit(1)
        return json.load(r)
v = request("/ready")
with open("/run/role/hotel.json", "rb") as local:
    installed = json.load(local)
if v["id"] != installed["HOTEL_ID"]:
    raise SystemExit(1)
initial = installed["HOTEL_INITIAL_LOGIN_MODES"].split(",")
print(json.dumps(dict(id=v["id"], modes=v["modes"], loginRevision=v["loginRevision"],
                      initial=initial, health=request("/health"))))
"""
    policy = json.loads(compose("exec", "-T", "hotel", "python", "-I", "-B", "-c", command))
    instance = policy["id"]
    config, sites = INIT["configuration"](env, instance)
    if policy["loginRevision"] == 0:
        require(policy["modes"] == policy["initial"], "wrong initial login policy")
    options = {}
    if gateway_path:
        gateway = config["gateway"]
        options["gateway_key"] = ENTRY["ROUTES"]["gateway_key"]({"gateway": {"keyFile": gateway_path}})
        options["local_port"] = ports[gateway["port"]]
        options["product_ports"] = {p: ports[target] for p, target in gateway.get("productPorts", {}).items()}
    else:
        options["local_port"] = ports[8443]
        if not args.edge_ca and env.get("DDH_EDGE_CERT") != "mounted":
            options["leaf"] = compose("exec", "-T", "edge", "cat", "/run/edge/chain.pem")
    ENTRY["verify"](args, config, policy, receipt, policy["health"],
                    lambda name, info: check_web_settings(sites[name], info), **options)
    check_compiler()
    print("Private routes and isolated compiler OK")
    print("Verified", receipt["version"], receipt["channel"], receipt["commit"], instance)


if __name__ == "__main__":
    if sys.version_info < (3, 11):
        sys.exit("Python 3.11 or newer required")
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, RuntimeError, OSError,
            http.client.HTTPException, subprocess.SubprocessError) as exc:
        sys.exit(str(exc) if isinstance(exc, RuntimeError) else "invalid configuration or connection failure")
