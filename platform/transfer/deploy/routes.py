#!/usr/bin/env python3
"""Render a filtered product edge, with explicit browser and local HTTP opt-in."""

import argparse
import html
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from urllib.parse import urlsplit
from uuid import UUID


PRODUCTS = ("traveler", "studio", "admin")
MAX_INFO = 4 * 1024 * 1024
KEY = re.compile(r"[0-9a-f]{64}")
EXTENSION = "firefox-container"
DNS = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ASSET = r"(?:device|assets)/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.(?:js|wasm|ttf|woff2?|css|svg|png|webp|ico|jpg)"
SNIPPET = re.compile(
    r"device/snippets/[a-zA-Z0-9_-][a-zA-Z0-9._-]*/[a-zA-Z0-9_-][a-zA-Z0-9._-]*\.js"
)


def demand(ok):
    if not ok:
        raise ValueError("invalid or mismatched private deployment")


def listen(origin):
    u = urlsplit(origin)
    hostname = u.hostname or ""
    port = u.port or 443
    demand(
        u.scheme == "https"
        and origin == f"https://{hostname}" + (f":{port}" if port != 443 else "")
    )
    demand(
        len(hostname) <= 253 and DNS.fullmatch(hostname)
        and (hostname == "localhost" or "." in hostname)
        and not hostname.split(".")[-1].isdigit()
    )
    return hostname, port


def gateway_key(config):
    """Read the operator's local gateway credential, never a client setting."""
    path = Path(config["gateway"]["keyFile"])
    demand(path.is_absolute() and path.resolve(strict=True) == path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as file:
        info = os.fstat(file.fileno())
        demand(stat.S_ISREG(info.st_mode))
        if os.name == "posix":
            demand(info.st_uid in (0, os.geteuid()) and stat.S_IMODE(info.st_mode) in (0o400, 0o600))
        key = file.read(66).decode("ascii").removesuffix("\n")
        demand(KEY.fullmatch(key))
        return key


def bounded(response, limit):
    size = response.getheader("Content-Length")
    if size is not None:
        demand(0 < int(size) <= limit)
    data = response.read(limit + 1)
    demand(0 < len(data) <= limit and (size is None or int(size) == len(data)))
    return data


def device_imports(source):
    declarations = re.findall(
        r"""^[ \t]*import[ \t]+(?:[^;\r\n]*?\bfrom[ \t]+)?["']\./(snippets/[^"'\r\n]+)["']""",
        source,
        re.MULTILINE,
    )
    names = sorted({"device/" + name for name in declarations})
    demand(all(SNIPPET.fullmatch(name) for name in names))
    demand(names or "./snippets/" not in source)
    return names


def javascript(conn, name):
    conn.request("GET", "/" + name)
    response = conn.getresponse()
    demand(response.status == 200)
    mime = response.getheader("Content-Type", "").split(";")[0].strip().lower()
    demand(mime in ("text/javascript", "application/javascript"))
    return bounded(response, MAX_INFO).decode("utf8")


def hotel_policy(config):
    """Read the hotel's active login revision from a fixed loopback listener."""
    conn = http.client.HTTPConnection("127.0.0.1", config.get("hotelPort", 4920), timeout=4)
    try:
        conn.request("GET", "/ready")
        response = conn.getresponse()
        demand(response.status == 200)
        policy = json.loads(bounded(response, MAX_INFO))
        demand(policy["id"] == config["hotel"])
        demand(type(policy["loginRevision"]) is int and policy["loginRevision"] >= 0)
        modes = policy["modes"]
        demand(isinstance(modes, list) and 1 <= len(modes) <= 2
               and len(set(modes)) == len(modes) and set(modes) <= {"internal", "external"})
        return policy
    finally:
        conn.close()


def probe(node, policy=None):
    native = policy is not None
    conn = http.client.HTTPConnection("127.0.0.1", node["port"], timeout=4)
    try:
        conn.request("GET", "/client/info")
        response = conn.getresponse()
        demand(response.status == 200)
        info = json.loads(bounded(response, MAX_INFO))
        demand(info["instance"] == node["hotel"] and info["product"] == node["product"])
        demand(
            info["publicOrigin"] == node["origin"]
            and info["publicPath"] == node["path"]
            and info["native"] is native
            and info.get("communityOrigin") == node.get("community")
            and (native or info["modes"])
        )
        listen(info["approvalOrigin"])
        if native:
            demand(info["approvalOrigin"] == node["approval"])
            expected = [m for m in node["methods"] if m in policy["modes"]]
            demand(info["modes"] == info["nativeModes"] == expected)
            demand(info["loginRevision"] == policy["loginRevision"])
            demand(expected or node["product"] != "admin")
            demand("nativeIdentityTransport" not in info)
        conn.request("GET", "/")
        response = conn.getresponse()
        if node["runtime"] == "off":
            demand(response.status == 404 and "architecture" not in info)
            return info["approvalOrigin"], []
        demand(info["architecture"] == node["runtime"] and info["site"] == node["site"])
        demand(
            response.status == 200
            and f'data-product="{node["product"]}"' in bounded(response, 262144).decode()
        )
        scripts = device_imports(javascript(conn, "device/device.js"))
        for name in scripts:
            javascript(conn, name)
        if node["runtime"] == "browser":
            javascript(conn, "browser-shell.js")
            javascript(conn, "device/browser.worker.js")
        return info["approvalOrigin"], scripts
    finally:
        conn.close()


def server(origin, body, bind=None, dedicated=False, *, gateway=False):
    host, port = listen(origin)
    address = bind or f"127.0.0.1:{port}"
    trust = ('if ($ddh_gateway != 1) { return 403; }' if gateway else
             f'if ($ssl_server_name != {host}) {{ return 421; }}')
    return f"""server {{
  listen {address}{'' if gateway else ' ssl'};
  server_name {host};
  access_log off;
  error_log /dev/null crit;
  if ($host != {host}) {{ return 421; }}
  {trust}
  if ($http_host != {origin[8:]}) {{ return 421; }}
  if ($http_x_identity_transport != "") {{ return 400; }}
  if ($http_x_hotel_privacy_transport != "") {{ return 400; }}
  client_max_body_size 1m;
  client_header_timeout 10s;
  client_body_timeout 15s;
  limit_req_status 429;
  limit_conn_status 429;
  limit_conn ddh_connections 64;
  add_header Referrer-Policy no-referrer always;
  add_header X-Content-Type-Options nosniff always;
  add_header Cache-Control "no-store" always;
{body}
{'' if dedicated else '  location / { return 404; }'}
}}
"""


def defaults(ports, bind=None, gateway=None):
    if gateway is not None:
        # Only Compose passes a container bind. Native installations are
        # loopback-only, including the optional fixed product listeners.
        return "".join(
            f"server {{ listen {local_bind(p, bind)} default_server; server_name _; "
            "access_log off; error_log /dev/null crit; return 421; }\n"
            for p in (gateway["port"], *gateway.get("productPorts", {}).values())
        )
    addresses = [bind] if bind else [f"127.0.0.1:{p}" for p in sorted(ports)]
    return "".join(
        f"server {{ listen {a} ssl default_server; server_name _; access_log off; error_log /dev/null crit; ssl_reject_handshake on; return 421; }}\n"
        for a in addresses
    )


def local_bind(port, bind):
    return str(port) if bind is not None else f"127.0.0.1:{port}"


def cookie_map(name, variable):
    # Accept a single occurrence only. Never forward an account's routing
    # cookies or another product's credentials to the selected service.
    token = r"[a-zA-Z0-9_.~-]+"
    start = r"(?:^|;[[:blank:]]*)"
    return f"""map $http_cookie $ddh_{variable} {{
  default "";
  "~{start}{name}=[^;]*;(?:[^;]*;)*[[:blank:]]*{name}=" "";
  "~{start}({name}={token})(?:;|$)" "$1; ";
}}
"""


def maps(identity=False):
    text = """server_names_hash_bucket_size 512;
proxy_headers_hash_bucket_size 128;
large_client_header_buffers 4 16k;
limit_req_zone $binary_remote_addr zone=ddh_requests:10m rate=60r/s;
limit_req_zone $binary_remote_addr zone=ddh_login:10m rate=5r/s;
limit_conn_zone $binary_remote_addr zone=ddh_connections:10m;
map $http_upgrade $ddh_connection { default ""; websocket upgrade; }
"""
    for product in PRODUCTS:
        jar = ""
        for suffix in ("session", "pending", "route", "confirmation", "isolation", "staged", "confirm", "visit"):
            variable = f"{product}_{suffix}"
            text += cookie_map(f"__Host-ddh-{product}-{suffix}", variable)
            jar += "$ddh_" + variable
        text += f'map $http_cookie $ddh_{product}_jar {{ default "{jar}"; }}\n'
    if identity:
        text += cookie_map("__Host-ddh-identity", "identity")
        # Several logins can have a live privacy cookie at once. Strip
        # unrelated pairs; if the bounded cleanup cannot isolate them,
        # discard the header instead of forwarding a mixed jar.
        pair = r"[[:blank:]]*__Host-ddh-privacy-[0-9a-f]{24}=[a-zA-Z0-9_-]{43};"
        text += 'map $http_cookie $ddh_jar0 { default "$http_cookie;"; }\n'
        for index in range(32):
            text += f"""map $ddh_jar{index} $ddh_jar{index + 1} {{
  "~^((?:{pair})*+)[^;]*;(.*)$" "$1$2";
  default $ddh_jar{index};
}}
"""
        text += f'map $ddh_jar32 $ddh_privacy {{ "~^(?:{pair})+$" $ddh_jar32; default ""; }}\n'
    return text


# proxy_pass_request_headers off prevents ambient Authorization, private
# credentials and caller-supplied forwarding headers entering a service.
COMMON = ("Content-Type", "Origin", "Accept", "Sec-Fetch-Mode", "Sec-Fetch-Site",
          "Sec-Fetch-Dest", "Sec-Fetch-User", "Sec-Daydream-Isolated")
BROWSER = ("X-Daydream", "X-Daydream-Context", "X-Daydream-Route", "X-Daydream-Worker")
NATIVE = ("X-Hotel-Privacy", "X-Hotel-Visit", "X-Hotel-Automation")
COMMUNITY = ("X-Daydream", "X-Hotel-Community")
WEBSOCKET = ("Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol")
IDENTITY = ("Accept-Language", "User-Agent", "X-CSRF", "X-CSRF-Token",
            "X-Hotel-Identity", "X-Hotel-Approval")


def forwarding(upstream, cookie, headers, upgrade=False):
    lines = [
        f"proxy_pass http://{upstream};",
        "proxy_pass_request_headers off;",
        "proxy_http_version 1.1;",
        "proxy_set_header Host $http_host;",
        "proxy_set_header X-Forwarded-Proto https;",
        "proxy_set_header X-Real-IP $remote_addr;",
        f"proxy_set_header Cookie {cookie};",
        "proxy_set_header Connection " + ("$ddh_connection;" if upgrade else '"";'),
        *[f"proxy_set_header {name} $http_{name.lower().replace('-', '_')};"
          for name in (*COMMON, *headers)],
        "proxy_redirect off;",
        "proxy_cache off;",
        "proxy_buffering off;",
        "proxy_request_buffering off;",
        "proxy_next_upstream off;",
    ]
    if upgrade:
        lines += ["proxy_set_header Upgrade $http_upgrade;", "proxy_read_timeout 305s;",
                  "proxy_send_timeout 305s;"]
    return "\n    ".join(lines)


def channel_location(node, routed=False, guard=None):
    path = node["path"]
    product = node["product"]
    upstream = f"127.0.0.1:{node['port']}"
    if not guard:
        guard = (f'if ($ddh_service != "{upstream}") {{ return 403; }}' if routed else
                 f'if ($http_x_hotel_product !~ "^({product})?$") {{ return 403; }}')
    # Browser access to a fixed site and the account-specific site-to-hotel
    # connection are separate requests. Apply product routing to the latter.
    return f"""  location = {path}client/channel {{
    limit_req zone=ddh_requests burst=100 nodelay;
    {guard}
    if ($request_method != POST) {{ return 405; }}
    if ($http_upgrade != "") {{ return 400; }}
    if ($args != "") {{ return 400; }}
    rewrite ^{path}(.*)$ /$1 break;
    {forwarding(upstream, '""', BROWSER)}
    proxy_read_timeout 24s;
    proxy_send_timeout 24s;
  }}
"""


def browser_locations(node, scripts, mixed=False, routed=False):
    path = node["path"]
    product = node["product"]
    upstream = f"127.0.0.1:{node['port']}"
    demand(all(SNIPPET.fullmatch(name) for name in scripts))
    nested = "".join(name.replace(".", r"\.") + "$|" for name in scripts)
    ops = "connection|confirmation|confirm|cancel|permissions"
    if not mixed:
        ops += "|info|login|callback|logout|accounts|rpc|legal/[a-f0-9]+"
    if product == "studio" and node.get("community"):
        ops += "|community|community-open"
    if node["runtime"] == "browser":
        nested += r"browser-shell\.js$|index\.html-runtime/browser-worker\.js$|"
    body = f"""  location ~ ^{path}(?:$|index\\.html$|{ASSET}$|{nested}client/(?:{ops})$) {{
    limit_req zone=ddh_requests burst=100 nodelay;
    if ($http_upgrade != "") {{ return 400; }}
    rewrite ^{path}(.*)$ /$1 break;
    {forwarding(upstream, f'$ddh_{product}_jar', BROWSER)}
  }}
"""
    body += channel_location(node, routed)
    if product == "traveler":
        # The Rust listener reserves a slot for this traveler at handshake.
        # The one-use subscription ticket still belongs only in frame one.
        body += f"""  location = {path}client/versions {{
    limit_req zone=ddh_requests burst=60 nodelay;
    if ($request_method != GET) {{ return 405; }}
    if ($args != "") {{ return 400; }}
    if ($http_upgrade !~* "^websocket$") {{ return 400; }}
    if ($http_connection !~* "(^|,)[[:blank:]]*upgrade[[:blank:]]*(,|$)") {{ return 400; }}
    proxy_pass http://{upstream}/client/versions;
    proxy_http_version 1.1;
    proxy_pass_request_headers off;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $http_host;
    proxy_set_header Origin $http_origin;
    proxy_set_header Cookie $ddh_traveler_session;
    proxy_set_header Upgrade websocket;
    proxy_set_header Connection upgrade;
    proxy_set_header Sec-WebSocket-Key $http_sec_websocket_key;
    proxy_set_header Sec-WebSocket-Version $http_sec_websocket_version;
    proxy_read_timeout 75s;
    proxy_buffering off;
    proxy_cache off;
  }}
"""
    return body


def target(node, scripts):
    return server(node["origin"], browser_locations(node, scripts))


def render(config):
    mode = config["mode"]
    if mode == "disabled":
        demand(config == {"mode": mode})
        return "# Daydream browser ingress disabled.\n"
    if mode in ("direct", "single-origin"):
        nodes = installation(config)
        policy = hotel_policy(config)
        scripts = {p: probe(node, policy)[1] for p, node in nodes.items()}
        return render_installation(config, nodes, scripts)
    demand(mode in ("single", "allowlist"))
    fields = {"mode", "sites"}
    if mode == "allowlist":
        fields.add("directory")
    demand(set(config) == fields and 1 <= len(config["sites"]) <= 12)
    names, ports, pairs, upstream, communities = set(), set(), set(), set(), set()
    output = []
    links = []
    sites = []
    for given in config["sites"]:
        demand(set(given) - {"community"} == {"hotel", "product", "origin", "path", "port", "label", "runtime"})
        node = {**given, "site": "universal" if mode == "allowlist" else "hotel"}
        sites.append(node)
        demand(UUID(node["hotel"]).int != 0 and str(UUID(node["hotel"])) == node["hotel"])
        demand(node["product"] in PRODUCTS and node["runtime"] in ("browser", "compatibility"))
        demand(type(node["port"]) is int and 1024 <= node["port"] <= 65535)
        demand(len(node["path"]) <= 160 and re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)*", node["path"]))
        demand(1 <= len(node["label"]) <= 32 and node["label"].isprintable())
        host, port = listen(node["origin"])
        demand("." in host)
        pair = node["hotel"], node["product"]
        demand(host not in names and pair not in pairs and node["port"] not in upstream)
        if "community" in node:
            domain, _ = listen(node["community"])
            demand(node["product"] == "studio" and domain not in communities)
            communities.add(domain)
        names.add(host)
        pairs.add(pair)
        upstream.add(node["port"])
        ports.add(port)
        label = html.escape(node["label"]).replace("$", "&#36;").replace("\\", "&#92;")
        links.append(
            f'<li><a rel="noreferrer" href="{node["origin"]}{node["path"]}">{label}</a></li>'
        )
    if mode == "single":
        demand(len({p[0] for p in pairs}) == 1)
    else:
        host, port = listen(config["directory"])
        demand(host not in names)
        names.add(host)
        ports.add(port)
        page = (
            '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>白日梦酒店</title><h1>选择酒店</h1><ul>'
            + "".join(links)
            + "</ul>"
        )
        demand(len(page.encode()) < 3500)
        output.append(
            server(config["directory"], f"""  add_header Content-Security-Policy "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'" always;
  location = / {{ default_type text/html; return 200 '{page}'; }}""")
        )
    demand(not ports.intersection(upstream) and not names.intersection(communities))
    for node in sites:
        approval, scripts = probe(node)
        demand(urlsplit(approval).hostname not in names | communities)
        output.append(target(node, scripts))
    return defaults(ports) + maps() + "".join(output)


def installation(config):
    """Validate an entire native installation before creating any credentials."""
    demand(set(config) - {"community", "hotelPort", "gateway"} == {"mode", "hotel", "domain", "publicPort", "identityPort", "routeCookies",
                           "extension", "products"})
    demand(UUID(config["hotel"]).int != 0 and str(UUID(config["hotel"])) == config["hotel"])
    demand(config["mode"] in ("direct", "single-origin"))
    shared = config["mode"] == "single-origin"
    domain, port = config["domain"], config["publicPort"]
    demand(type(port) is int and 1 <= port <= 65535)
    demand(len(domain) <= 230 and DNS.fullmatch(domain))
    root = domain + (f":{port}" if port != 443 else "")
    listen("https://" + root)
    routes = config["routeCookies"]
    demand(isinstance(routes, list) and len(routes) <= 64 and len(set(routes)) == len(routes))
    demand(all(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value) for value in routes))
    demand(shared or not routes)
    demand(set(config["products"]) == set(PRODUCTS))
    sites = {}
    identity = config["identityPort"]
    demand(type(identity) is int and 1024 <= identity <= 65535)
    hotel = config.get("hotelPort", 4920)
    demand(type(hotel) is int and 1024 <= hotel <= 65535 and hotel != identity)
    ports = {identity, hotel}
    for product in PRODUCTS:
        site = config["products"][product]
        demand(set(site) == {"runtime", "site", "port", "methods"})
        listen_port = site["port"]
        demand(type(listen_port) is int and 1024 <= listen_port <= 65535)
        demand(listen_port not in ports)
        ports.add(listen_port)
        methods = site["methods"]
        demand(isinstance(methods, list) and 1 <= len(methods) <= 2
               and len(set(methods)) == len(methods)
               and set(methods) <= {"internal", "external"})
        web = site["runtime"] != "off"
        demand(not web or site["runtime"] in ("browser", "compatibility"))
        demand(site["site"] in ("hotel", "universal") and (web or site["site"] == "hotel"))
        sites[product] = dict(
            **site, hotel=config["hotel"], product=product,
            path=f"/{product}/" if shared and web else "/",
            origin="https://" + ("" if shared else f"{product}.") + root,
            approval="https://" + ("" if shared else "auth.") + root,
        )
    same_origin = shared and any(s["runtime"] != "off" for s in sites.values())
    demand(config["extension"] == (EXTENSION if same_origin else ""))
    if "community" in config:
        portal = config["community"]
        demand(set(portal) == {"origin", "port"})
        name, public = listen(portal["origin"])
        demand(not shared and sites["studio"]["runtime"] != "off" and public == port)
        demand("." in name and not name.endswith(".localhost"))
        demand(name not in {listen(n["origin"])[0] for n in sites.values()})
        demand(name != listen(sites["studio"]["approval"])[0])
        demand(type(portal["port"]) is int and 1024 <= portal["port"] <= 65535
               and portal["port"] not in ports)
        sites["studio"]["community"] = portal["origin"]
        ports.add(portal["port"])
    if "gateway" in config:
        gateway = config["gateway"]
        demand(isinstance(gateway, dict) and set(gateway) - {"productPorts"} == {"port", "keyFile"})
        key = gateway["keyFile"]
        demand(isinstance(key, str) and key.isprintable()
               and (PurePosixPath(key).is_absolute() or Path(key).is_absolute())
               and ".." not in Path(key).parts)
        if "productPorts" in gateway:
            demand(shared and isinstance(gateway["productPorts"], dict)
                   and set(gateway["productPorts"]) == set(PRODUCTS))
        for local in (gateway["port"], *gateway.get("productPorts", {}).values()):
            demand(type(local) is int and 1024 <= local <= 65535 and local not in ports)
            ports.add(local)
    return sites


def route_maps(nodes, routes):
    # Preserve the difference between a missing label on a gateway-selected
    # product and a conflicting or repeated label. Match tags case-sensitively.
    output = r"""map $http_cookie $ddh_route {
  default "";
  "~(?:^|;[[:blank:]]*)ddh_route[[:blank:]]*=[^;]*;(?:[^;]*;)*[[:blank:]]*ddh_route[[:blank:]]*=" "!";
  "~(?:^|;[[:blank:]]*)ddh_route=([a-zA-Z0-9_-]+)(?:;|$)" $1;
  "~(?:^|;[[:blank:]]*)ddh_route[[:blank:]]*=" "!";
}
map $ddh_route $ddh_label {
  default invalid;
  "" absent;
"""
    for route in routes:
        output += f'  "~^{route}$" present;\n'
    output += '}\nmap "$http_x_hotel_product:$ddh_label" $ddh_service {\n  default "";\n'
    label = "present" if routes else "absent"
    for p, site in nodes.items():
        output += f'  "~^{p}:{label}$" 127.0.0.1:{site["port"]};\n'
    output += '}\nmap $ddh_service $ddh_native_jar {\n  default "";\n'
    for p, site in nodes.items():
        output += f'  127.0.0.1:{site["port"]} $ddh_{p}_jar;\n'
    output += '}\nmap $ddh_service $ddh_internal {\n  default 0;\n'
    for site in nodes.values():
        if "internal" in site["methods"]:
            output += f'  127.0.0.1:{site["port"]} 1;\n'
    return output + "}\n"


def fixed_guard(product, check_label=False):
    guard = f'if ($http_x_hotel_product !~ "^({product})?$") {{ return 403; }}'
    if check_label:
        guard += '\n    if ($ddh_label = invalid) { return 403; }'
    return guard


def native_locations(nodes, product=None, *, check_label=False):
    shared = product is None
    studio = f"127.0.0.1:{nodes['studio']['port']}"
    if shared:
        upstream, jar = "$ddh_service", "$ddh_native_jar"
        guard = 'if ($ddh_service = "") { return 403; }'
    else:
        upstream = f"127.0.0.1:{nodes[product]['port']}"
        jar = f"$ddh_{product}_jar"
        guard = fixed_guard(product, check_label)
    normal = forwarding(upstream, jar, BROWSER + NATIVE)
    # Native URLs never depend on the optional browser path prefix.
    # The Rust handler enforces each method and validates legal digest lengths.
    text = f"""  location = /client/login {{
    limit_req zone=ddh_login burst=15 nodelay;
    {guard}
    if ($request_method != POST) {{ return 405; }}
    if ($http_upgrade != "") {{ return 400; }}
    {forwarding(upstream, jar, BROWSER + ("X-Loopback-Port", "X-Hotel-Login-Tool", "Sec-Daydream-Native"))}
  }}
  location ~ ^/client/(?:info|callback|logout|accounts|rpc|native-summary|native-confirm|legal/[0-9a-f]+)$ {{
    limit_req zone=ddh_requests burst=100 nodelay;
    {guard}
    if ($http_upgrade != "") {{ return 400; }}
    {normal}
  }}
"""
    selected = nodes.values() if shared else (nodes[product],)
    if any("internal" in node["methods"] for node in selected):
        ready = 'if ($ddh_internal != 1) { return 403; }' if shared else ""
        for operation, mime, size, headers in (
            ("identity", "application/octet-stream", "1088k", ("X-Hotel-Interaction",)),
            ("privacy", "application/octet-stream", "2m", ("X-Hotel-Privacy", "X-Hotel-Prompt")),
            ("native-callback", "application/x-www-form-urlencoded", "8192", ("X-Hotel-Interaction",)),
        ):
            text += f"""  location = /client/{operation} {{
    limit_req zone=ddh_requests burst=60 nodelay;
    {guard}
    {ready}
    if ($request_method != POST) {{ return 405; }}
    if ($args != "") {{ return 400; }}
    if ($http_upgrade != "") {{ return 400; }}
    if ($http_content_type !~* "^{mime}$") {{ return 415; }}
    client_max_body_size {size};
    {forwarding(upstream, jar, ("X-Daydream",) + headers)}
  }}
"""
    if shared or product == "studio":
        only_studio = f'if ($ddh_service != "{studio}") {{ return 403; }}' if shared else guard
        text += f"""  location = /client/git {{
    limit_req zone=ddh_requests burst=60 nodelay;
    {only_studio}
    if ($request_method != POST) {{ return 405; }}
    if ($http_upgrade != "") {{ return 400; }}
    client_max_body_size 16m;
    {forwarding(upstream, jar, BROWSER + NATIVE + ("X-Daydream-Git",))}
  }}
  location = /client/forge-ui {{
    limit_req zone=ddh_requests burst=60 nodelay;
    {only_studio}
    if ($request_method !~ "^(GET|POST|DELETE)$") {{ return 405; }}
    if ($args != "") {{ return 400; }}
    if ($http_upgrade != "") {{ return 400; }}
    set $ddh_community_type "$request_method:$http_content_type";
    if ($ddh_community_type !~* "^((GET|DELETE):.*|POST:application/octet-stream)$") {{ return 415; }}
    set $ddh_community_body "$request_method:$content_length:$http_transfer_encoding";
    if ($ddh_community_body !~ "^(POST:.*|(GET|DELETE):0?:)$") {{ return 400; }}
    client_max_body_size 16448k;
    {forwarding(upstream, jar, COMMUNITY)}
  }}
  location = /client/forge-socket {{
    limit_req zone=ddh_requests burst=60 nodelay;
    {only_studio}
    if ($request_method != GET) {{ return 405; }}
    if ($args != "") {{ return 400; }}
    if ($http_upgrade !~* "^websocket$") {{ return 400; }}
    if ($http_connection !~* "(^|,)[[:blank:]]*upgrade[[:blank:]]*(,|$)") {{ return 400; }}
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    {forwarding(upstream, jar, COMMUNITY + ("X-Hotel-Window",) + WEBSOCKET, upgrade=True)}
  }}
"""
    return text


def identity_locations(port):
    # Only the Rust gateway has access to the private provider. It checks
    # the interactive path and the short-lived grant again on every request.
    upstream = f"127.0.0.1:{port}"
    return f"""  location ~ ^(?:/auth/v1/.*|/_ddh/start/[A-Za-z0-9_-]+)$ {{
    limit_req zone=ddh_requests burst=60 nodelay;
    if ($http_upgrade != "") {{ return 400; }}
    {forwarding(upstream, "$ddh_identity", IDENTITY)}
  }}
  location ~ ^/_ddh/(?:privacy|manage|privacy-assets)/[^/]+$ {{
    limit_req zone=ddh_requests burst=60 nodelay;
    if ($http_upgrade != "") {{ return 400; }}
    {forwarding(upstream, "$ddh_privacy", IDENTITY)}
  }}
"""


def community_server(portal, bind, gateway=False):
    # Only the dedicated Studio listener can consume the one-use handoff.
    # The Forgejo provider port is never a target of this reverse proxy.
    upstream = f"127.0.0.1:{portal['port']}"
    extra = ("Accept-Language", "User-Agent", "X-CSRF", "X-CSRF-Token", "X-Requested-With",
             "Range", "If-Range", "If-None-Match", "If-Modified-Since", "Referer",
             "Service-Worker", *WEBSOCKET)
    controls = cookie_map("__Host-ddh-community", "community_jar")
    body = f"""  location / {{
    limit_req zone=ddh_requests burst=100 nodelay;
    if ($http_upgrade !~* "^(websocket)?$") {{ return 400; }}
    if ($http_authorization != "") {{ return 403; }}
    if ($http_proxy_authorization != "") {{ return 403; }}
    client_max_body_size 16m;
    {forwarding(upstream, "$ddh_community_jar", extra, upgrade=True)}
  }}
"""
    return controls + server(portal["origin"], body, bind, dedicated=True, gateway=gateway)


def gateway_access(config, key):
    if key is None:
        key = gateway_key(config)
    demand(KEY.fullmatch(key))
    return f'map $http_x_daydream_gateway $ddh_gateway {{ default 0; "~^{key}$" 1; }}\n'


def render_installation(config, nodes, scripts, bind=None, *, gateway_key=None):
    port = config["publicPort"]
    identity_port = config["identityPort"]
    # Compose also stores service-only settings on each node. Render the
    # validated route fields exclusively, rejecting stale service targets.
    validated = installation(config)
    demand(set(nodes) == set(validated) and all(
        nodes[p].get(k) == value for p, node in validated.items() for k, value in node.items()
    ))
    nodes = validated
    gateway = config.get("gateway")
    local = gateway is not None
    if local:
        demand(bind is None or bind == str(gateway["port"]))
        address = local_bind(gateway["port"], bind)
        fixed = gateway.get("productPorts", {})
    else:
        demand(gateway_key is None)
        demand(bind or (port not in (identity_port, config.get("hotelPort", 4920))
                        and all(n["port"] != port for n in nodes.values())))
        address, fixed = bind, {}
    identity = any("external" in n["methods"] or n["runtime"] != "off" for n in nodes.values())
    text = defaults({port}, bind, gateway) + maps(identity)
    if local:
        text += gateway_access(config, gateway_key)
    auth = nodes["admin"]["approval"]
    if config["mode"] == "single-origin":
        text += route_maps(nodes, config["routeCookies"])
        body = native_locations(nodes)
        for product, site in nodes.items():
            if site["runtime"] != "off":
                body += browser_locations(site, scripts[product], routed=True)
        if identity:
            body += identity_locations(identity_port)
        text += server(auth, body, address, gateway=local)
        for product, local_port in fixed.items():
            body = native_locations(nodes, product, check_label=True)
            if nodes[product]["runtime"] != "off":
                body += channel_location(nodes[product], guard=fixed_guard(product, True))
            text += server(auth, body, local_bind(local_port, bind), gateway=True)
    else:
        for product, site in nodes.items():
            body = native_locations(nodes, product)
            if site["runtime"] != "off":
                body += browser_locations(site, scripts[product], mixed=True)
            text += server(site["origin"], body, address, gateway=local)
        if identity:
            text += server(auth, identity_locations(identity_port), address, gateway=local)
        if "community" in config:
            demand(bind or local or config["community"]["port"] != port)
            text += community_server(config["community"], address, gateway=local)
    return text


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("config", type=Path)
    try:
        config = json.loads(cli.parse_args().config.read_bytes())
        if "gateway" in config:
            # The generated configuration contains the gateway credential.
            output = os.fstat(sys.stdout.fileno())
            demand(stat.S_ISREG(output.st_mode) and
                   (os.name != "posix" or (output.st_uid == os.geteuid()
                                            and stat.S_IMODE(output.st_mode) == 0o600)))
        sys.stdout.write(render(config))
    except (ValueError, KeyError, AttributeError, TypeError, OSError, http.client.HTTPException):
        sys.exit("invalid edge configuration or inactive/mismatched product service")
