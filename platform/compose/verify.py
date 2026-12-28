"""Check an initialized local Compose installation without changing hotel data."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys


def compose(*args, data=None):
    return subprocess.run(["docker", "compose", *args], input=data, check=True,
                          stdout=subprocess.PIPE, timeout=45).stdout


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def check_compiler():
    sample = Path(__file__).resolve().parents[1] / "examples/relay"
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
    spec = json.loads(compose("--profile", "setup", "config", "--format", "json"))
    env = spec["services"]["init"]["environment"]
    domain = env["DDH_DOMAIN"]
    cert = compose("exec", "-T", "edge", "cat", "/run/edge/server.crt").decode()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cadata=cert)

    def get(product, path, status=200):
        name = f"{product}.{domain}"
        port = int(env["PORT_" + product.upper()])
        with socket.create_connection(("127.0.0.1", port), 5) as raw:
            with tls.wrap_socket(raw, server_hostname=name) as conn:
                request = f"GET {path} HTTP/1.1\r\nHost: {name}:{port}\r\nConnection: close\r\n\r\n"
                conn.sendall(request.encode("ascii"))
                with http.client.HTTPResponse(conn) as response:
                    response.begin()
                    require(response.status == status,
                            f"{name} {path} expected {status}, got {response.status}")
                    return response.read(4 * 1024 * 1024)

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
            require(len(bindings) == 4 and all(b["HostIp"] == "127.0.0.1"
                    for group in bindings.values() for b in group), "check published ports")
        else:
            require(not bindings, f"{role} published a port")
    require(roles["compiler"]["HostConfig"]["NetworkMode"] == "none", "compiler networking")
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
    instance = None
    for product in ("traveler", "studio", "admin"):
        port = env["PORT_" + product.upper()]
        info = json.loads(get(product, "/client/info"))
        instance = instance or info["instance"]
        require(info["instance"] == instance and info["product"] == product
                and info["publicOrigin"] == f"https://{product}.{domain}:{port}"
                and info["approvalOrigin"] == f'https://auth.{domain}:{env["PORT_AUTH"]}'
                and not info["authenticated"] and info["version"] == receipt["version"]
                and info["channel"] == receipt["channel"], "wrong instance, session or version")
        require(f'data-product="{product}"'.encode() in get(product, "/"), "wrong website")
        for path in ("device/device.js", "device/device_bg.wasm", "device/worker.js"):
            require(hashlib.sha256(get(product, "/" + path)).hexdigest()
                    == receipt["files"][product + "/" + path], f"asset mismatch at {path}")
        print(product, "TLS, website, device assets and client identity OK")
    for path in ("/private/status", "/ready", "/private/grant"):
        get("auth", path, 404)
    get("auth", "/auth/v1/oidc/token", 403)
    check_compiler()
    print("Private routes and isolated compiler OK")
    print("Verified", receipt["version"], receipt["channel"], receipt["commit"], instance)


if __name__ == "__main__":
    if sys.version_info < (3, 11):
        sys.exit("Python 3.11 or newer required")
    main()
