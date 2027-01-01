"""Explicit, offline first installation. No automatic repair or secret regeneration."""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import ssl
import stat
import subprocess
import sys
from urllib.parse import urlsplit
import uuid

PRODUCTS = {"traveler": 4931, "studio": 4932, "admin": 4933}
GATEWAY_PORT = 18080
PRODUCT_PORTS = {"traveler": 18081, "studio": 18082, "admin": 18083}
GATEWAY_KEY = "/run/gateway/key"
CHANNEL_CA = Path("/run/channel/ca.pem")
OWNERS = {"hotel": 11001, "identity": 11002, "builder": 11003,
          "traveler": 11004, "studio": 11005, "admin": 11006,
          "compile": 11007, "files": 11001, "auth": 10001,
          "authdata": 10001, "edge": 101, "pgkeys": 70, "pgdata": 70, "grants": 11008}
ROOT = Path("/install")
HERE = Path(__file__).resolve().parent
ARTIFACT = Path("/opt/ddh")
ROUTES = runpy.run_path(str(HERE / "routes.py" if (HERE / "routes.py").is_file()
                            else HERE.parent / "transfer/deploy/routes.py"))


def save(folder, name, value, *, replace=False):
    path = ROOT / folder / name
    target = path.with_name(".new-" + secrets.token_hex(16)) if replace else path
    with target.open("xb") as out:
        out.write(value if isinstance(value, bytes) else value.encode())
        out.flush()
        os.fsync(out.fileno())
    os.chmod(target, 0o400)
    os.chown(target, OWNERS[folder], OWNERS[folder])
    if replace:
        os.replace(target, path)


def run(*args, data=None):
    return subprocess.check_output(["openssl", *args], input=data, stderr=subprocess.DEVNULL)


def provider(sites, password):
    host = sites["admin"]["approval"][8:]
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
rp_origin = "https://{host if ':' in host else host + ':443'}"
""")
    clients = []
    for product, site in sites.items():
        for native in ((False, True) if site["runtime"] != "off" else (True,)):
            uri = "http://127.0.0.1/" if native else site["origin"] + site["path"]
            clients.append(dict(id=("ddh-native-" if native else "ddh-") + product,
                                enabled=True, secret=None, redirect_uris=[uri + "client/callback"],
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

def provision_forgejo(origin):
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
PROTOCOL = http
HTTP_ADDR = 127.0.0.1
HTTP_PORT = 3000
ROOT_URL = {origin or "http://127.0.0.1:3000"}/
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



CAPABILITIES = {
    "dreams", "localCompute", "localState", "mediaPlayback", "files", "fileUpload",
    "notifications", "backgroundRun", "camera", "microphone", "clipboard", "location",
    "screenCapture", "records", "functions", "delegation", "privacy", "network",
    "studio", "admin", "devices",
}


def channel_origin(value, *, proxy=False):
    """Check operator-supplied routes before writing any persistent secrets."""
    if not isinstance(value, str) or (proxy and len(value) > 512):
        raise ValueError("invalid connection origin")
    url = urlsplit(value)
    host = url.hostname or ""
    if url.scheme != "https" and not (proxy and url.scheme == "http" and host == "127.0.0.1"):
        raise ValueError("use HTTPS for remote connections")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not ROUTES["DNS"].fullmatch(host) or host.split(".")[-1].isdigit():
            raise ValueError("invalid connection host")
    else:
        if "%" in host:
            raise ValueError("scoped address is not an origin")
        host = f"[{ip}]" if ip.version == 6 else str(ip)
    port = url.port
    if port == 0:
        raise ValueError("invalid port")
    default = 443 if url.scheme == "https" else 80
    origin = f"{url.scheme}://{host}" + (f":{port}" if port and port != default else "")
    if value not in (origin, origin + "/"):
        raise ValueError("only canonical origins are allowed")
    return origin


def unique_keys(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate configuration key")
    return obj


def connection_policy(value):
    policy = json.loads(value, object_pairs_hook=unique_keys)
    if (not isinstance(policy, dict) or "entry" not in policy
            or not policy.keys() <= {"entry", "headers", "cookies", "proxies"}):
        raise ValueError("invalid web connection policy")
    policy["entry"] = channel_origin(policy["entry"])
    seen = set()
    for kind in ("proxies", "headers", "cookies"):
        items = policy.setdefault(kind, [])
        if not isinstance(items, list) or len(items) > 32:
            raise ValueError("invalid web connection allowlist")
        for item in items:
            if not isinstance(item, str):
                raise ValueError("expected a connection name")
            if kind == "proxies":
                key = channel_origin(item, proxy=True)
            elif kind == "headers":
                key = item.lower()
                if not re.fullmatch(r"x-[a-z0-9-]{1,62}", key) or (
                    key != "x-hotel-product" and key.startswith((
                        "x-forwarded", "x-daydream", "x-identity", "x-hotel", "x-native",
                        "x-loopback", "x-real-ip", "x-original", "x-rewrite", "x-csrf",
                        "x-http-method", "x-proxy", "x-client", "x-auth", "x-api-key",
                    ))
                ):
                    raise ValueError("reserved or invalid connection header")
            else:
                key = item
                if (not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", key)
                        or key.lower().startswith(("__host-", "__secure-", "ddh-", "rauthy",
                                                   "session", "auth", "token", "csrf"))):
                    raise ValueError("reserved or invalid connection cookie")
            if (kind, key) in seen:
                raise ValueError("duplicate connection setting")
            seen.add((kind, key))
    return json.dumps(policy, separators=(",", ":"))


def directory(value, site):
    hotels = json.loads(value, object_pairs_hook=unique_keys)
    if site["site"] != "universal" or not isinstance(hotels, list) or len(hotels) > 64:
        raise ValueError("invalid Web hotel list")
    entry = json.loads(site.get("WEB_CONNECTION_POLICY", "{}")).get("entry", site["origin"])
    current = site["hotel"], entry, site["origin"] + site["path"]
    entries = set()
    for hotel in hotels:
        if not isinstance(hotel, dict) or set(hotel) != {"instance", "entry", "site", "name"}:
            raise ValueError("invalid Web hotel entry")
        instance = hotel["instance"]
        if (not isinstance(instance, str) or str(uuid.UUID(instance)) != instance or uuid.UUID(instance).int == 0
                or not isinstance(hotel["name"], str) or not hotel["name"].strip()
                or len(hotel["name"]) > 255 or not hotel["name"].isprintable()
                or not isinstance(hotel["site"], str)):
            raise ValueError("invalid Web hotel identity")
        path = urlsplit(hotel["site"]).path
        if len(path) > 160 or not re.fullmatch(r"/(?:[a-zA-Z0-9_-]+/)*", path):
            raise ValueError("invalid public path")
        origin = channel_origin(hotel["site"][:-len(path)])
        entry = channel_origin(hotel["entry"])
        if (not origin.startswith("https://") or not entry.startswith("https://")
                or origin + path != hotel["site"]):
            raise ValueError("use HTTPS for the hotel list")
        row = instance, entry, hotel["site"]
        if row != current and (any(a == b for a, b in zip(row, current))
                               or urlsplit(origin).hostname == urlsplit(current[2]).hostname):
            raise ValueError("hotel entry conflicts with this deployment")
        if any(any(a == b for a, b in zip(row, known))
               or urlsplit(origin).hostname == urlsplit(known[2]).hostname for known in entries):
            raise ValueError("duplicate hotel identity or destination")
        entries.add(row)
    if len(entries | {current}) > 64:
        raise ValueError("Web hotel list must include space for the current hotel")
    return json.dumps(hotels, separators=(",", ":"), ensure_ascii=False)


def port_number(value):
    if (not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,4}", value)
            or int(value) > 65535):
        raise ValueError("invalid port")
    return int(value)


def published_ports(env):
    """Target ports inside the shared namespace are never operator-supplied."""
    mode = env.get("DDH_GATEWAY", "")
    if mode not in ("", "shared", "products"):
        raise ValueError("invalid gateway selection")
    if mode == "products" and env["DDH_SITE_MODE"] != "single-origin":
        raise ValueError("fixed gateway ports require single-origin")
    if not mode:
        return {8443: port_number(env.get("DDH_PORT", "18443"))}
    if env.get("DDH_EDGE_CERT"):
        raise ValueError("choose one HTTPS termination point")
    ports = {GATEWAY_PORT: port_number(env.get("DDH_GATEWAY_PORT"))}
    if mode == "products":
        for product, port in PRODUCT_PORTS.items():
            ports[port] = port_number(env.get("DDH_" + product.upper() + "_GATEWAY_PORT"))
    if len(set(ports.values())) != len(ports):
        raise ValueError("gateway ports must be distinct")
    return ports


def configuration(env, instance):
    mode = env["DDH_SITE_MODE"]
    routes = env.get("DDH_ROUTE_COOKIES", "")
    ports = published_ports(env)
    if any(env.get(key, "") not in ("", "mounted") for key in ("DDH_EDGE_CERT", "DDH_WEB_CA")):
        raise ValueError("invalid certificate selection")
    if env.get("DDH_FORGEJO", "0") not in ("0", "1"):
        raise ValueError("invalid Forgejo selection")
    config = dict(mode=mode, hotel=instance, domain=env["DDH_DOMAIN"],
                  publicPort=port_number(env["DDH_PUBLIC_PORT"]), identityPort=4935, products={},
                  extension=env.get("DDH_WEB_ISOLATED_EXTENSION", ""),
                  routeCookies=routes.split(",") if routes else [])
    if GATEWAY_PORT in ports:
        config["gateway"] = dict(port=GATEWAY_PORT, keyFile=GATEWAY_KEY)
        if env["DDH_GATEWAY"] == "products":
            config["gateway"]["productPorts"] = PRODUCT_PORTS.copy()
    for name, port in PRODUCTS.items():
        prefix = "DDH_" + name.upper() + "_"
        config["products"][name] = dict(
            runtime=env.get(prefix + "WEB") or "off",
            site=env.get(prefix + "WEB_SITE") or "hotel",
            port=port,
            methods=(env.get(prefix + "LOGIN") or "external").split(","),
        )
    community = env.get("DDH_FORGEJO_UI_DOMAIN")
    public = env.get("DDH_FORGEJO_WEB", "0")
    if public not in ("0", "1") or (public == "1" and not community):
        raise ValueError("Web community requires a dedicated domain")
    if community:
        if (env.get("DDH_FORGEJO") != "1" or "." not in community
                or community.endswith(".localhost") or not ROUTES["DNS"].fullmatch(community)):
            raise ValueError("invalid private Forgejo site")
        origin = "https://" + community
        if config["publicPort"] != 443:
            origin += ":" + env["DDH_PUBLIC_PORT"]
        ROUTES["listen"](origin)
        if public == "1":
            config["community"] = dict(origin=origin, port=4942)
    sites = ROUTES["installation"](config)
    if community:
        if any(origin in (node["approval"], node["origin"]) for node in sites.values()):
            raise ValueError("Forgejo must be isolated from login and products")
        sites["studio"]["forgeUI"] = origin
    for name, site in sites.items():
        prefix = "DDH_" + name.upper() + "_WEB_"
        for key in ("CONNECTION_POLICY", "CAPABILITIES", "HOTELS"):
            value = env.get(prefix + key)
            if (key == "CONNECTION_POLICY" and not value and config["routeCookies"]
                    and site["runtime"] != "off"):
                # A direct private call would skip the operator's route check.
                # Only the account channel needs this label, never page loads.
                value = json.dumps({"entry": site["origin"], "cookies": ["ddh_route"]})
            if value:
                if site["runtime"] == "off":
                    raise ValueError(f"enable {name} web before configuring {key}")
                if key == "CONNECTION_POLICY":
                    value = connection_policy(value)
                    policy = json.loads(value)
                    if (config["routeCookies"] and policy["entry"] == site["origin"]
                            and "ddh_route" not in policy["cookies"]):
                        raise ValueError("allow ddh_route when same-origin Web access needs route labels")
                elif key == "HOTELS":
                    value = directory(value, site)
                else:
                    names = [cap.strip() for cap in value.split(",")]
                    if not set(names) <= CAPABILITIES or len(set(names)) != len(names):
                        raise ValueError(f"invalid {name} web capability list")
                    value = ",".join(names)
                site["WEB_" + key] = value
    return config, sites


def local_certificate(hosts):
    # One disposable outer HTTPS leaf for an isolated test installation.
    names = ",".join("DNS:" + h for h in sorted(hosts))
    target = ROOT / "edge"
    run("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "90",
        "-subj", "/CN=Daydream loopback", "-addext", f"subjectAltName={names}",
        "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
        "-keyout", target / "key.pem", "-out", target / "chain.pem")
    for name in ("chain.pem", "key.pem"):
        os.chown(target / name, OWNERS["edge"], OWNERS["edge"])
        os.chmod(target / name, 0o400)


def channel_ca(path):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size < 65536:
        raise ValueError("expected a public Web channel CA certificate")
    data = path.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE-----", data):
        raise ValueError("expected a single public Web channel CA certificate")
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=data)
    return data + "\n"


def prepare_edge(config, sites):
    if os.getenv("DDH_WEB_CA") == "mounted":
        if "gateway" not in config and os.getenv("DDH_EDGE_CERT") != "mounted":
            raise ValueError("the local test leaf needs no additional CA")
        channel_ca(CHANNEL_CA)
    receipt = json.loads((ARTIFACT / "RECEIPT").read_bytes())
    scripts = {}
    for product, site in sites.items():
        if site["runtime"] != "off":
            if product not in receipt["web"]:
                raise ValueError(f"prepare the {product} Web artifact before installation")
            loader = (ARTIFACT / product / "device/device.js").read_text(encoding="utf8")
            scripts[product] = ROUTES["device_imports"](loader)
            if any(f"{product}/{name}" not in receipt["files"] for name in scripts[product]):
                raise ValueError("missing device dependency")
    if "gateway" in config:
        key = ROUTES["gateway_key"](config)
        return ROUTES["render_installation"](config, sites, scripts,
                                             bind=str(GATEWAY_PORT), gateway_key=key)
    return ROUTES["render_installation"](config, sites, scripts, bind="8443")


def edge_template(config):
    template = (HERE / "nginx.conf").read_text(encoding="utf8")
    transport = ""
    if "gateway" not in config:
        path = "/run/edge-tls" if os.getenv("DDH_EDGE_CERT") == "mounted" else "/run/edge"
        transport = (f"ssl_protocols TLSv1.2 TLSv1.3;\n"
                     f"    ssl_certificate {path}/chain.pem;\n"
                     f"    ssl_certificate_key {path}/key.pem;")
    return template.replace("# edge transport", transport)


def settings_digest(config, sites):
    # Only a digest of the effective site limits is needed at startup.
    # Private product settings and service credentials stay on their own volumes.
    ca = channel_ca(CHANNEL_CA) if os.getenv("DDH_WEB_CA") == "mounted" else None
    # Method limits are kept in deployment.json and may be extended separately.
    limits = {name: {k: v for k, v in site.items() if k != "methods"}
              for name, site in sites.items()}
    key = ROUTES["gateway_key"](config) if "gateway" in config else None
    settings = [limits, os.getenv("DDH_FORGEJO") == "1", ca, key]
    return hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()


def edge(config, sites):
    if "gateway" not in config and os.getenv("DDH_EDGE_CERT") != "mounted":
        hosts = {ROUTES["listen"](s["origin"])[0] for s in sites.values()}
        hosts.add(ROUTES["listen"](sites["admin"]["approval"])[0])
        if "community" in sites["studio"]:
            hosts.add(ROUTES["listen"](sites["studio"]["community"])[0])
        local_certificate(hosts)
    save("edge", "nginx.conf", edge_template(config))
    save("edge", "settings", settings_digest(config, sites))
    save("edge", "deployment.json", json.dumps(config))
    # A failed first installation must not leave a working proxy.
    save("edge", "sites.conf", closed_sites(config))


def closed_sites(config):
    if "gateway" in config:
        return ROUTES["defaults"]([], bind=str(GATEWAY_PORT), gateway=config["gateway"])
    return ROUTES["defaults"]([], bind="8443")


def startup(mounts):
    """Offline, read-only check of the mounted entry and current Compose overlays."""
    if str(ROOT / "edge") not in mounts:
        raise SystemExit("missing edge volume")
    installed = json.loads(read_installation_file("edge", "deployment.json"))
    config, sites = configuration(os.environ, installed["hotel"])
    if "gateway" in config or os.getenv("DDH_EDGE_CERT") == "mounted":
        if any(os.path.lexists(ROOT / "edge" / name) for name in ("chain.pem", "key.pem")):
            raise SystemExit("unexpected local edge certificate")
    if (installed != config or read_installation_file("edge", "nginx.conf") != edge_template(config).encode()
            or not hmac.compare_digest(read_installation_file("edge", "settings"),
                                       settings_digest(config, sites).encode())
            or not hmac.compare_digest(read_installation_file("edge", "sites.conf"),
                                       prepare_edge(config, sites).encode())):
        raise SystemExit("installed entry does not match the selected configuration")


def provision_gateway(stream, mounts):
    """One-way import into a fresh volume. Never print or replace a gateway credential."""
    path = Path(GATEWAY_KEY)
    if str(path.parent) not in mounts or any(path.parent.iterdir()) or path.parent.resolve() != path.parent:
        raise SystemExit("expected an empty, dedicated gateway key volume")
    raw = stream.read(67)
    if not re.fullmatch(rb"[0-9a-f]{64}(?:\r?\n)?", raw):
        raise SystemExit("expected one 32-byte gateway key in lowercase hexadecimal")
    os.chmod(path.parent, 0o700)
    with path.open("xb") as output:
        os.fchmod(output.fileno(), 0o400)
        output.write(raw[:64])
        output.flush()
        os.fsync(output.fileno())


def main():
    os.umask(0o077)
    operation = sys.argv[1] if len(sys.argv) > 1 else "init"
    mounts = {line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()}
    if operation == "gateway-key":
        if sys.stdin.isatty():
            raise SystemExit("provide a private gateway key file on standard input")
        return provision_gateway(sys.stdin.buffer, mounts)
    if operation == "startup":
        return startup(mounts)
    if operation in ("site-plan", "sites", "login-plan", "logins"):
        return update_sites(mounts, operation in ("sites", "logins"),
                            logins=operation in ("login-plan", "logins"))
    if operation != "init":
        raise SystemExit("unknown installation operation")
    instance = str(uuid.uuid4())
    config, sites = configuration(os.environ, instance)
    server_text = prepare_edge(config, sites)
    if os.getenv("DDH_FORGEJO") == "1":
        OWNERS["forge"] = 1000
    install(config, sites, server_text, mounts)


def install(config, sites, server_text, mounts):
    instance = config["hotel"]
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
    edge(config, sites)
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
        community = sites["studio"].get("forgeUI")
        source = provision_forgejo(community)
        builder.update(source)
        hotel.update(source)
        if community:
            hotel["FORGEJO_UI_ORIGIN"] = community
        if "community" in sites["studio"]:
            hotel["ENABLE_FORGEJO_WEB"] = "1"
    save("builder", "builder.json", json.dumps(builder))
    auth_origin = sites["admin"]["approval"]
    issuer = auth_origin + "/auth/v1/"
    provider_url = "http://127.0.0.1:8080"
    entry = "http://127.0.0.1:4920"
    identity = dict(IDENTITY_ORIGIN=auth_origin, IDENTITY_UPSTREAM=provider_url,
                    HOTEL_ENTRY=entry, HOTEL_VISIT_KEY=visit)
    initial = [m for m in ("external", "internal") if any(m in s["methods"] for s in sites.values())]
    hotel["HOTEL_INITIAL_LOGIN_MODES"] = ",".join(initial)
    for product, node in sites.items():
        site = node["origin"]
        rpc = secrets.token_urlsafe(32)
        gate = secrets.token_urlsafe(32)
        hotel["KEY_" + product.upper()] = rpc
        identity["IDENTITY_KEY_" + product.upper()] = gate
        client = dict(HOTEL_ID=instance, HOTEL_ENTRY=entry, CLIENT_KEY=rpc, PUBLIC_ORIGIN=site,
                      IDENTITY_GATEWAY="http://127.0.0.1:4935", IDENTITY_KEY=gate,
                      AUTH_METHODS=",".join(node["methods"]), OIDC_ISSUER=issuer,
                      OIDC_AUTHORIZE=issuer + "oidc/authorize",
                      OIDC_NATIVE_CLIENT="ddh-native-" + product,
                      OIDC_TOKEN=provider_url + "/auth/v1/oidc/token",
                      OIDC_JWKS=provider_url + "/auth/v1/oidc/certs")
        ca = web_settings(client, identity, node, config)
        if ca:
            save(product, "edge.crt", ca)
        save(product, product + ".json", json.dumps(client))
    save("hotel", "hotel.json", json.dumps(hotel))
    save("identity", "identity.json", json.dumps(identity))
    provider(sites, auth)
    save("edge", "sites.conf", server_text, replace=True)
    print("Initialized new hotel", instance)
    for product, node in sites.items():
        print(product, node["origin"], "Web:", node["runtime"], node["path"])


def web_settings(client, identity, node, config):
    product = node["product"]
    callback = "IDENTITY_WEB_CALLBACK_" + product.upper()
    identity.pop(callback, None)
    if config["extension"]:
        identity["WEB_ISOLATED_EXTENSION"] = config["extension"]
    else:
        identity.pop("WEB_ISOLATED_EXTENSION", None)
    for key in ("ENABLE_WEB", "WEB_ROOT", "WEB_RUNTIME", "WEB_SITE", "PUBLIC_PATH", "OIDC_CLIENT",
                "WEB_CONNECTION_POLICY", "WEB_CAPABILITIES", "WEB_HOTELS", "WEB_CHANNEL_LOOPBACK_PORT",
                "WEB_CHANNEL_CA", "WEB_CHANNEL_PUBLIC", "WEB_ISOLATED_EXTENSION", "ENABLE_FORGEJO_WEB",
                "FORGEJO_WEB_ORIGIN", "FORGEJO_WEB_BIND"):
        client.pop(key, None)
    if node["runtime"] == "off":
        return None
    identity[callback] = node["origin"] + node["path"] + "client/callback"
    client.update(ENABLE_WEB="1", WEB_ROOT="/opt/ddh/" + product,
                  WEB_RUNTIME=node["runtime"], WEB_SITE=node["site"],
                  PUBLIC_PATH=node["path"], OIDC_CLIENT="ddh-" + product)
    for key in ("WEB_CONNECTION_POLICY", "WEB_CAPABILITIES", "WEB_HOTELS"):
        if key in node:
            client[key] = node[key]
    if config["extension"]:
        client["WEB_ISOLATED_EXTENSION"] = config["extension"]
    if "community" in node:
        client.update(ENABLE_FORGEJO_WEB="1", FORGEJO_WEB_ORIGIN=node["community"],
                      FORGEJO_WEB_BIND="127.0.0.1:4942")
    policy = json.loads(node.get("WEB_CONNECTION_POLICY", "{}"))
    if "gateway" in config:
        # Even an empty account draft must cross the real HTTPS gateway.
        # Never resolve it to the private listener or bypass a chosen proxy.
        client["WEB_CHANNEL_PUBLIC"] = "1"
        if os.getenv("DDH_WEB_CA") == "mounted" and policy.get("entry", node["origin"]) == node["origin"]:
            client["WEB_CHANNEL_CA"] = "/run/role/edge.crt"
            return channel_ca(CHANNEL_CA)
    elif policy.get("entry") == node["origin"]:
        client["WEB_CHANNEL_LOOPBACK_PORT"] = "8443"
        if os.getenv("DDH_EDGE_CERT") != "mounted":
            client["WEB_CHANNEL_CA"] = "/run/role/edge.crt"
            return (ROOT / "edge/chain.pem").read_bytes()
        if os.getenv("DDH_WEB_CA") == "mounted":
            client["WEB_CHANNEL_CA"] = "/run/role/edge.crt"
            return channel_ca(CHANNEL_CA)
    return None


def read_installation_file(role, name):
    path = ROOT / role / name
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 1048576
            or st.st_uid != OWNERS[role] or st.st_mode & 0o077):
        raise SystemExit("unexpected private installation file")
    return path.read_bytes()


def update_sites(mounts, apply, *, logins=False):
    """Offline opt-in. No changes to the database, provider or service keys."""
    for role in ("hotel", "identity", "edge", "files", *PRODUCTS):
        if str(ROOT / role) not in mounts:
            raise SystemExit("missing role volume")
    hotel = json.loads(read_installation_file("hotel", "hotel.json"))
    instance = hotel["HOTEL_ID"]
    if read_installation_file("files", "daydream.volume").decode().strip() != instance:
        raise SystemExit("attachment volume mismatch")
    config, sites = configuration(os.environ, instance)
    previous = json.loads(read_installation_file("edge", "deployment.json"))
    if (any(config.get(k) != previous.get(k) for k in
            ("hotel", "mode", "domain", "publicPort", "identityPort", "gateway"))
            or ("FORGEJO_SERVICE_ID" in hotel) != (os.getenv("DDH_FORGEJO") == "1")):
        raise SystemExit("entry, gateway or repository selection changed")
    if logins:
        for product, node in sites.items():
            old = previous["products"][product]
            if old["methods"] != node["methods"] and not (
                old["methods"] == ["external"] and node["methods"] == ["external", "internal"]
            ):
                raise SystemExit("keep every existing login and only append internal")
            old["methods"] = node["methods"]
        if (config != previous or not any("internal" in s["methods"] for s in sites.values())
                or not hmac.compare_digest(read_installation_file("edge", "settings"),
                                           settings_digest(config, sites).encode())):
            raise SystemExit("login opt-in must preserve sites, routing and the instance")
    elif any(n["methods"] != previous["products"][p]["methods"] for p, n in sites.items()):
        raise SystemExit("use the login operation for login changes")
    server_text = prepare_edge(config, sites)
    identity = json.loads(read_installation_file("identity", "identity.json"))
    template = read_installation_file("edge", "nginx.conf")
    if (template != edge_template(config).encode()
            or identity["IDENTITY_ORIGIN"] != sites["admin"]["approval"]
            or identity["HOTEL_VISIT_KEY"] != hotel["HOTEL_VISIT_KEY"]
            or hotel.get("FORGEJO_UI_ORIGIN") != sites["studio"].get("forgeUI")
            or ("community" in config and hotel.get("ENABLE_FORGEJO_WEB") != "1")):
        raise SystemExit("site changes cannot replace an identity, TLS setup or repository")
    clients = {}
    for product, node in sites.items():
        role = json.loads(read_installation_file(product, product + ".json"))
        if logins:
            # Compare the entire effective Web configuration, including
            # route and capability limits, before adding a login method.
            candidate, gateway = role.copy(), identity.copy()
            ca = web_settings(candidate, gateway, node, config)
            if candidate != role or gateway != identity:
                raise SystemExit("use the site operation for Web changes")
            if ca and read_installation_file(product, "edge.crt") != (
                    ca.encode() if isinstance(ca, str) else ca):
                raise SystemExit("login opt-in cannot change the channel trust root")
            if role["AUTH_METHODS"] == "external" and node["methods"] == ["external", "internal"]:
                role["AUTH_METHODS"] = "external,internal"
        if (role["HOTEL_ID"] != instance or role["PUBLIC_ORIGIN"] != node["origin"]
                or role["CLIENT_KEY"] != hotel["KEY_" + product.upper()]
                or role["IDENTITY_KEY"] != identity["IDENTITY_KEY_" + product.upper()]
                or role["AUTH_METHODS"].split(",") != node["methods"]):
            raise SystemExit("unexpected product, instance, login policy or private credentials")
        ca = None if logins else web_settings(role, identity, node, config)
        clients[product] = role, ca
        if logins:
            print(product, "login methods", role["AUTH_METHODS"], "database policy unchanged")
        else:
            callback = identity.get("IDENTITY_WEB_CALLBACK_" + product.upper(), "disabled")
            print("ddh-" + product, node["runtime"], callback)
    if not apply:
        return
    # Keep all external traffic closed if an interrupted replacement leaves
    # a partial set of role files. Re-running this command is idempotent.
    save("edge", "sites.conf", closed_sites(config), replace=True)
    for product, (role, ca) in clients.items():
        if ca:
            save(product, "edge.crt", ca, replace=True)
        save(product, product + ".json", json.dumps(role), replace=True)
    save("identity", "identity.json", json.dumps(identity), replace=True)
    save("edge", "deployment.json", json.dumps(config), replace=True)
    save("edge", "settings", settings_digest(config, sites), replace=True)
    save("edge", "sites.conf", server_text, replace=True)


if __name__ == "__main__":
    main()
