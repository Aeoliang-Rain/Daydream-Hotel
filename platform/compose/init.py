"""Explicit, offline first installation. No automatic repair or secret regeneration."""
import base64
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import uuid

PRODUCTS = {"traveler": 4931, "studio": 4932, "admin": 4933}
OWNERS = {"hotel": 11001, "identity": 11002, "builder": 11003,
          "traveler": 11004, "studio": 11005, "admin": 11006,
          "compile": 11007, "files": 11001, "auth": 10001,
          "authdata": 10001, "edge": 101, "pgkeys": 70, "pgdata": 70, "grants": 11008}
ROOT = Path("/install")


def save(folder, name, value):
    path = ROOT / folder / name
    with path.open("xb") as out:
        out.write(value if isinstance(value, bytes) else value.encode())
    os.chmod(path, 0o400)
    os.chown(path, OWNERS[folder], OWNERS[folder])


def run(*args, data=None):
    return subprocess.check_output(["openssl", *args], input=data, stderr=subprocess.DEVNULL)


def edge(hosts):
    cert = ROOT / "edge"
    names = ",".join(f"DNS:{h.split(':')[0]}" for h in hosts.values())
    run("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "90",
        "-subj", "/CN=Daydream local preview", "-addext", f"subjectAltName={names}",
        "-keyout", cert / "server.key", "-out", cert / "server.crt")
    for name in ("server.key", "server.crt"):
        os.chown(cert / name, 101, 101)
        os.chmod(cert / name, 0o400)
    save("edge", "nginx.conf", Path("/opt/nginx.conf").read_bytes())
    sites = []
    for i, (product, host) in enumerate(hosts.items()):
        port = PRODUCTS.get(product, 4935)
        if product == "auth":
            routes = """
            location ~ ^/(auth/v1/|_ddh/) {
                proxy_pass http://127.0.0.1:4935;
            }
            location / { return 404; }"""
        else:
            routes = f"""
            location / {{
                proxy_pass http://127.0.0.1:{port};
            }}"""
        sites.append(f"""
        server {{
            listen {8443 + i} ssl;
            server_name {host.split(':')[0]};
            if ($http_host != "{host}") {{ return 421; }}
            {routes}
        }}""")
    save("edge", "sites.conf", "\n".join(sites))


def provider(hosts, password):
    host = hosts["auth"]
    key = base64.b64encode(os.urandom(32)).decode("ascii")

    save("auth", "config.toml", f"""
[server]
listen_address = "127.0.0.1"
scheme = "http"
pub_url = "{host}"
proxy_mode = true
trusted_proxies = ["127.0.0.1/32"]
http_workers = 2
metrics_enable = false
swagger_ui_enable = false
[database]
hiqlite = false
pg_host = "127.0.0.1"
pg_port = 5432
pg_db_name = "rauthy"
pg_user = "rauthy"
pg_password = "{password}"
pg_max_conn = 8
[cluster]
node_id = 1
nodes = ["1 localhost:8100 localhost:8200"]
secret_raft = "{secrets.token_hex(32)}"
secret_api = "{secrets.token_hex(32)}"
[encryption]
key_active = "hotel01"
keys = ["hotel01/{key}"]
[access]
rfc_8252_enable = true
token_revoke_on_logout = true
cookie_mode = "host"
[auth_headers]
enable = false
[dynamic_clients]
enable = false
[ephemeral_clients]
enable = false
[user_registration]
enable = false
[bootstrap]
bootstrap_dir = "bootstrap"
admin_email = "admin@localhost"
password_plain = "{secrets.token_hex(32)}"
generated_secrets_file = "/config/data/bootstrap.secrets.enc"
generated_secrets_ttl = "24h"
[webauthn]
rp_id = "{host.split(':')[0]}"
rp_origin = "https://{host}"
""")
    clients = []
    for product in PRODUCTS:
        for native in (False, True):
            uri = "http://127.0.0.1" if native else "https://" + hosts[product]
            clients.append(dict(id=("ddh-native-" if native else "ddh-") + product,
                                enabled=True, secret=None, redirect_uris=[uri + "/client/callback"],
                                flows_enabled=["authorization_code"], access_token_alg="RS256",
                                id_token_alg="RS256", auth_code_lifetime=300,
                                access_token_lifetime=900, scopes=["openid"], default_scopes=["openid"],
                                challenges=["S256"], force_mfa=False))
    (ROOT / "auth/data").mkdir(mode=0o700)
    bootstrap = ROOT / "auth/bootstrap"
    bootstrap.mkdir(mode=0o700)
    os.chown(bootstrap, 10001, 10001)
    save("auth", "bootstrap/clients.json", json.dumps(clients))
    operator = secrets.token_hex(12)
    save("pgkeys", "operator-id", operator)
    save("auth", "bootstrap/users.json", json.dumps([dict(
        id=operator, email="operator@hotel.test", given_name="Hotel Operator",
        password="generate", roles=["user"], enabled=True, email_verified=True
    )]))

def provision_forgejo():
    """Opt-in for a new private source volume, never reuse an old service identity."""
    service = str(uuid.uuid4())
    password = secrets.token_hex(32)
    save("pgkeys", "20-forgejo.sql", f"""
CREATE ROLE forgejo LOGIN PASSWORD '{password}';
CREATE DATABASE forgejo OWNER forgejo;
REVOKE CONNECT ON DATABASE forgejo FROM PUBLIC;
GRANT CONNECT ON DATABASE forgejo TO forgejo;
""")
    save("forge", "app.ini", f"""RUN_USER = git
RUN_MODE = prod
[server]
APP_DATA_PATH = /data/app
HTTP_ADDR = 127.0.0.1
HTTP_PORT = 3000
ROOT_URL = http://127.0.0.1:3000/
DISABLE_SSH = true
OFFLINE_MODE = true
[database]
DB_TYPE = postgres
HOST = 127.0.0.1:5432
NAME = forgejo
USER = forgejo
PASSWD = {password}
SSL_MODE = disable
[security]
INSTALL_LOCK = true
SECRET_KEY = {secrets.token_hex(32)}
DISABLE_GIT_HOOKS = true
[service]
DISABLE_REGISTRATION = true
ENABLE_REVERSE_PROXY_AUTHENTICATION = false
[repository]
ROOT = /data/repositories
[actions]
ENABLED = false
[packages]
ENABLED = false
[federation]
ENABLED = false
[log]
MODE = console
LEVEL = Warn
""")
    # Forgejo persists its own internal token during the first start.
    os.chmod(ROOT / "forge/app.ini", 0o600)
    return dict(FORGEJO_SERVICE_ID=service, FORGEJO_ENDPOINT="http://127.0.0.1:3000")



def main():
    os.umask(0o077)
    domain = os.environ.get("DDH_DOMAIN", "localhost")
    if (len(domain) > 230 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                                     for s in domain.split("."))):
        raise SystemExit("expected plain lowercase DNS suffix")
    hosts = {}
    ports = set()
    for name in [*PRODUCTS, "auth"]:
        port = int(os.environ["PORT_" + name.upper()])
        if not 1024 <= port <= 65535 or port in ports:
            raise SystemExit("use four unique unprivileged ports")
        ports.add(port)
        hosts[name] = f"{name}.{domain}:{port}"
    if os.getenv("DDH_FORGEJO") == "1":
        OWNERS["forge"] = 1000
    mounts = {line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()}
    for name in OWNERS:
        folder = ROOT / name
        if str(folder) not in mounts or any(folder.iterdir()):
            raise SystemExit(f"expected a new empty mounted volume for {name}")
    for name, uid in OWNERS.items():
        folder = ROOT / name
        os.chmod(folder, 0o700)
        os.chown(folder, uid, uid)
    os.chown(ROOT / "compile", 11007, 11003)
    os.chmod(ROOT / "compile", 0o750)
    instance = str(uuid.uuid4())
    save("files", "daydream.volume", instance)
    key = run("genpkey", "-algorithm", "ED25519", "-outform", "DER")
    pub = run("pkey", "-inform", "DER", "-pubout", "-outform", "DER", data=key)
    if len(key) != 48 or len(pub) != 44:
        raise SystemExit("unexpected Ed25519 encoding")
    save("builder", "seed", key[-32:])
    common = dict(HOTEL_ID=instance,
                  BUILDER_PUBLIC_KEY=base64.urlsafe_b64encode(pub[-32:]).decode().rstrip("="))
    db, build, auth = (secrets.token_hex(32) for _ in range(3))
    save("pgkeys", "root", secrets.token_hex(32))
    save("pgkeys", "10-roles.sql", f"""
CREATE ROLE daydream LOGIN PASSWORD '{db}';
CREATE ROLE daydream_builder LOGIN PASSWORD '{build}';
CREATE ROLE rauthy LOGIN PASSWORD '{auth}';
CREATE DATABASE daydream OWNER daydream;
CREATE DATABASE rauthy OWNER rauthy;
REVOKE CONNECT ON DATABASE daydream, rauthy, postgres, template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE daydream TO daydream, daydream_builder;
GRANT CONNECT ON DATABASE rauthy TO rauthy;
""")
    save("pgdata", "new-install", instance)
    save("grants", "pgpass", f"127.0.0.1:5432:daydream:daydream:{db}\n")
    visit = secrets.token_urlsafe(32)
    hotel = dict(**common, DATABASE_URL=f"postgresql://daydream:{db}@127.0.0.1:5432/daydream",
                 HOTEL_VISIT_KEY=visit, HOTEL_SYNC_KEY=secrets.token_urlsafe(32),
                 HOTEL_DATA_KEY=secrets.token_urlsafe(32), FILE_BACKEND="local", FILE_ROOT="/files")
    builder = dict(**common, BUILDER_COMPILE_SOCKET="/compile/task.sock",
                   DATABASE_URL=f"postgresql://daydream_builder:{build}@127.0.0.1:5432/daydream",
                   BUILDER_PRIVATE_FILE="/run/role/seed", BUILDER_WORKERS="1")
    if "forge" in OWNERS:
        source = provision_forgejo()
        builder.update(source)
        hotel.update(source)
    save("builder", "builder.json", json.dumps(builder))
    auth_origin = "https://" + hosts["auth"]
    issuer = auth_origin + "/auth/v1/"
    provider_url = "http://127.0.0.1:8080"
    entry = "http://127.0.0.1:4920"
    identity = dict(IDENTITY_ORIGIN=auth_origin, IDENTITY_UPSTREAM=provider_url,
                    HOTEL_ENTRY=entry, HOTEL_VISIT_KEY=visit)
    for product in PRODUCTS:
        site = "https://" + hosts[product]
        rpc = secrets.token_urlsafe(32)
        gate = secrets.token_urlsafe(32)
        hotel["KEY_" + product.upper()] = rpc
        identity["IDENTITY_KEY_" + product.upper()] = gate
        identity["IDENTITY_WEB_CALLBACK_" + product.upper()] = site + "/client/callback"
        client = dict(HOTEL_ID=instance, HOTEL_ENTRY=entry, CLIENT_KEY=rpc, PUBLIC_ORIGIN=site,
                      ENABLE_WEB="1", WEB_ROOT="/opt/ddh/" + product,
                      IDENTITY_GATEWAY="http://127.0.0.1:4935", IDENTITY_KEY=gate,
                      AUTH_METHODS="external,internal", OIDC_ISSUER=issuer,
                      OIDC_AUTHORIZE=issuer + "oidc/authorize", OIDC_CLIENT="ddh-" + product,
                      OIDC_NATIVE_CLIENT="ddh-native-" + product,
                      OIDC_TOKEN=provider_url + "/auth/v1/oidc/token",
                      OIDC_JWKS=provider_url + "/auth/v1/oidc/certs")
        save(product, product + ".json", json.dumps(client))
    save("hotel", "hotel.json", json.dumps(hotel))
    save("identity", "identity.json", json.dumps(identity))
    provider(hosts, auth)
    edge(hosts)
    print("Initialized new hotel", instance, *hosts.values())


if __name__ == "__main__":
    main()
