"""Launch one role per container. Never inject credentials through Compose metadata."""
import json
import os
from pathlib import Path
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
        request("http://127.0.0.1:4935/private/status",
                {"x-identity-key": env["IDENTITY_KEY_ADMIN"]})
        origin = env["IDENTITY_ORIGIN"]
        issuer = request(env["IDENTITY_UPSTREAM"] + "/.well-known/openid-configuration",
                         {"Host": origin[8:], "X-Forwarded-Proto": "https"})
        if issuer["issuer"] != origin + "/auth/v1/":
            raise SystemExit("issuer mismatch")
    elif role == "builder":
        if Path("/proc/1/comm").read_text().strip() != "hotel" or not SOCK.is_socket():
            raise SystemExit("builder unavailable")
    else:
        info = request(f"http://127.0.0.1:{PRODUCTS[role]}/client/info")
        if (info["instance"], info["product"], info["publicOrigin"]) != (
                env["HOTEL_ID"], role, env["PUBLIC_ORIGIN"]):
            raise SystemExit("unexpected product")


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
    if role == "init":
        os.execv(sys.executable, [sys.executable, "-I", "-B", "/opt/init.py"])
    if role == "check":
        return check(sys.argv[2])
    if role == "compiler":
        return compiler()
    env = config(role)
    if role == "hotel":
        marker = Path(env["FILE_ROOT"]) / "daydream.volume"
        if marker.is_symlink() or marker.read_text().strip() != env["HOTEL_ID"]:
            raise SystemExit("missing or wrong attachment volume")
    cmd = [BIN / role] if role != "builder" else [BIN / "hotel", "builder"]
    os.execve(cmd[0], cmd, {**env, "TOKIO_WORKER_THREADS": "2"})


if __name__ == "__main__":
    main()
