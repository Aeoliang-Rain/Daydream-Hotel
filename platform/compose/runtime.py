"""Launch one role per container. Never inject credentials through Compose metadata."""
import json
import os
from pathlib import Path
import runpy
import socket
import stat
import subprocess
import sys
import urllib.request

BIN = Path("/opt/ddh/runtime")
SOCK = Path("/compile/task.sock")
PRODUCTS = {"traveler": 4931, "studio": 4932, "admin": 4933}


def config(role):
    path = Path("/run/role") / (role + ".json")
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise SystemExit("invalid private configuration")
    return json.loads(path.read_bytes())


def request(url, headers=None):
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with client.open(urllib.request.Request(url, headers=headers or {}), timeout=3) as r:
        return json.load(r)


def identity_tls(env):
    if not env.get("IDENTITY_TLS_CHAIN") and Path("/run/tls").exists():
        raise SystemExit("unexpected gateway certificates")
    here = Path(__file__).resolve().parent
    source = here / "routes.py" if (here / "routes.py").is_file() else here.parent / "transfer/deploy/routes.py"
    return runpy.run_path(str(source))["identity_tls"](env)


def check(role):
    if role == "compiler":
        if not SOCK.is_socket() or SOCK.stat().st_mode & 7:
            raise SystemExit("compiler socket unavailable")
        return
    env = config(role)
    if role == "hotel":
        data = request("http://127.0.0.1:4920/ready")
        if data.get("id") != env["HOTEL_ID"]:
            raise SystemExit("instance mismatch")
    elif role == "identity":
        origin = env["IDENTITY_ORIGIN"]
        expected_tls = identity_tls(env)
        for product in PRODUCTS:
            status = request("http://127.0.0.1:4935/private/status",
                             {"x-identity-key": env["IDENTITY_KEY_" + product.upper()]})
            if not (status.get("product") == product and status.get("origin") == origin
                    and status.get("tls") is expected_tls
                    and status.get("webCallback") == env.get("IDENTITY_WEB_CALLBACK_" + product.upper())
                    and status.get("visitKeyConfigured") and status.get("privacyEntryConfigured")):
                raise SystemExit("gateway key, callback, TLS or privacy configuration mismatch")
        issuer = request(env["IDENTITY_UPSTREAM"] + "/.well-known/openid-configuration",
                         {"Host": origin[8:], "X-Forwarded-Proto": "https"})
        if issuer["issuer"] != origin + "/auth/v1/":
            raise SystemExit("issuer mismatch")
    elif role == "builder":
        if Path("/proc/1/comm").read_text().strip() != "hotel" or not SOCK.is_socket():
            raise SystemExit("builder unavailable")
    else:
        info = request(f"http://127.0.0.1:{PRODUCTS[role]}/client/info")
        policy = request(env["HOTEL_ENTRY"] + "/ready")
        expected = [m for m in env["AUTH_METHODS"].split(",") if m in policy["modes"]]
        if (info["instance"], info["product"], info["publicOrigin"]) != (
                env["HOTEL_ID"], role, env["PUBLIC_ORIGIN"]):
            raise SystemExit("unexpected product")
        if (info["modes"] != expected or info["nativeModes"] != expected
                or (role == "admin" and not expected) or info["loginRevision"] != policy["loginRevision"]
                or info["nativeIdentityTransport"] != env.get("NATIVE_IDENTITY_TRANSPORT", "direct")
                or info["approvalOrigin"] + "/auth/v1/" != env["OIDC_ISSUER"]
                or info.get("communityOrigin") != env.get("FORGEJO_WEB_ORIGIN")
                or info["publicPath"] != env.get("PUBLIC_PATH", "/")):
            raise SystemExit("login transport or policy mismatch")
        if env.get("ENABLE_WEB") and (
            info.get("architecture") != env["WEB_RUNTIME"] or info.get("site") != env["WEB_SITE"]
        ):
            raise SystemExit("web architecture mismatch")


def compiler():
    # The launcher holds no keys. Each compilation gets fresh stdin/stdout and a deadline.
    os.umask(0o117)
    if SOCK.is_socket():
        SOCK.unlink()
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(SOCK))
        listener.listen(4)
        while True:
            client, _ = listener.accept()
            with client:
                try:
                    subprocess.run([BIN / "hotel", "compiler"], stdin=client, stdout=client,
                                   env={"TOKIO_WORKER_THREADS": "1"}, timeout=20)
                except subprocess.TimeoutExpired:
                    print("compiler deadline expired", file=sys.stderr)


def main():
    role = sys.argv[1]
    if role == "auth-password":
        import tomllib
        if not sys.stdout.isatty():
            raise SystemExit("use a private interactive terminal")
        with Path("/config/config.toml").open("rb") as f:
            print(tomllib.load(f)["bootstrap"]["password_plain"])
        return
    if role in ("init", "sites", "site-plan", "logins", "login-plan"):
        os.execv(sys.executable, [sys.executable, "-I", "-B", "/opt/init.py", role])
    if role == "check":
        return check(sys.argv[2])
    if role == "compiler":
        return compiler()
    env = config(role)
    if role == "identity":
        identity_tls(env)
    if role == "hotel":
        if env.get("FORGEJO_UI_ORIGIN"):
            identity_tls({"IDENTITY_TLS_" + field: env["FORGEJO_UI_" + field] for field in ("CHAIN", "KEY")}
                         | {"IDENTITY_ORIGIN": env["FORGEJO_UI_ORIGIN"]})
        marker = Path(env["FILE_ROOT"]) / "daydream.volume"
        if marker.is_symlink() or marker.read_text().strip() != env["HOTEL_ID"]:
            raise SystemExit("missing or wrong attachment volume")
    cmd = [BIN / role] if role != "builder" else [BIN / "hotel", "builder"]
    os.execve(cmd[0], cmd, {**env, "TOKIO_WORKER_THREADS": "2"})


if __name__ == "__main__":
    main()
