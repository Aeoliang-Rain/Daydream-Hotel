#!/usr/bin/env python3
"""Generate a fixed local TLS edge for opted-in browser clients."""

import argparse
import html
import http.client
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
from uuid import UUID


def demand(ok):
    if not ok:
        raise ValueError("invalid or mismatched private web deployment")


def listen(origin):
    u = urlsplit(origin)
    hostname = u.hostname or ""
    port = u.port or 443
    demand(
        u.scheme == "https"
        and origin == f"https://{hostname}" + (f":{port}" if port != 443 else "")
    )
    demand(
        len(hostname) <= 253
        and re.fullmatch(
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", hostname
        )
    )
    return hostname, port


# The release archive accepts one generated package and one .js filename.
# Only imports actually declared in this site's wasm-bindgen loader get routes.
SNIPPET = re.compile(
    r"device/snippets/[a-zA-Z0-9_-][a-zA-Z0-9._-]*/[a-zA-Z0-9_-][a-zA-Z0-9._-]*\.js"
)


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
    script = response.read(4 * 1024 * 1024 + 1)
    demand(0 < len(script) <= 4 * 1024 * 1024)
    return script.decode("utf8")


def probe(node):
    conn = http.client.HTTPConnection("127.0.0.1", node["port"], timeout=4)
    try:
        conn.request("GET", "/client/info")
        response = conn.getresponse()
        demand(response.status == 200)
        info = json.loads(response.read(16384))
        demand(info["instance"] == node["hotel"] and info["product"] == node["product"])
        demand(
            info["publicOrigin"] == node["origin"]
            and info["publicPath"] == node["path"]
            and info["native"] is False
        )
        conn.request("GET", "/")
        response = conn.getresponse()
        demand(
            response.status == 200
            and f'data-product="{node["product"]}"' in response.read(262144).decode()
        )
        listen(info["approvalOrigin"])
        scripts = device_imports(javascript(conn, "device/device.js"))
        for name in scripts:
            javascript(conn, name)
        return info["approvalOrigin"], scripts
    finally:
        conn.close()


def server(origin, body):
    host, port = listen(origin)
    return f"""server {{
  listen 127.0.0.1:{port} ssl;
  server_name {host};
  access_log off;
  error_log /dev/null crit;
  if ($host != {host}) {{ return 421; }}
  if ($ssl_server_name != {host}) {{ return 421; }}
  if ($http_host != {origin[8:]}) {{ return 421; }}
  client_max_body_size 1m;
  add_header Referrer-Policy no-referrer always;
  add_header X-Content-Type-Options nosniff always;
  add_header Cache-Control "no-store" always;
{body}
}}
"""


def target(node, scripts):
    path = node["path"]
    host = node["origin"][8:]
    # Only web assets and the six browser operations are exposed. Native
    # forwarding and identity routes cannot be reached through this edge.
    nested = "".join(re.escape(name) + "$|" for name in scripts)
    body = f"""  location ~ ^{path}(?:$|index\\.html$|(?:device|assets)/[a-zA-Z0-9_.-]+$|{nested}client/(?:info|login|callback|logout|accounts|rpc)$) {{
    rewrite ^{path}(.*)$ /$1 break;
    proxy_pass http://127.0.0.1:{node["port"]};
    proxy_pass_request_headers off;
    proxy_http_version 1.1;
    proxy_set_header Host {host};
    proxy_set_header Content-Type $http_content_type;
    proxy_set_header Origin $http_origin;
    proxy_set_header Cookie $http_cookie;
    proxy_set_header X-Daydream $http_x_daydream;
    proxy_set_header X-Daydream-Context $http_x_daydream_context;
    proxy_set_header Accept $http_accept;
    proxy_set_header Connection "";
    proxy_redirect off;
    proxy_cache off;
    proxy_buffering off;
    proxy_request_buffering off;
  }}
  location / {{ return 404; }}"""
    if node["product"] == "traveler":
        # Restrict upgrades to this exact path. Only the first WebSocket
        # frame carries the one-use ticket. Never forward session cookies.
        body = f"""  location = {path}client/versions {{
    if ($request_method != GET) {{ return 405; }}
    if ($args != "") {{ return 400; }}
    if ($http_upgrade !~* "^websocket$") {{ return 400; }}
    proxy_pass http://127.0.0.1:{node["port"]}/client/versions;
    proxy_http_version 1.1;
    proxy_pass_request_headers off;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host {host};
    proxy_set_header Origin $http_origin;
    proxy_set_header Upgrade websocket;
    proxy_set_header Connection upgrade;
    proxy_set_header Sec-WebSocket-Key $http_sec_websocket_key;
    proxy_set_header Sec-WebSocket-Version $http_sec_websocket_version;
    proxy_read_timeout 75s;
    proxy_buffering off;
    proxy_cache off;
  }}
""" + body
    return server(node["origin"], body)


def render(config):
    mode = config["mode"]
    if mode == "disabled":
        demand(config == {"mode": mode})
        return "# Daydream browser ingress disabled.\n"
    demand(mode in ("single", "allowlist"))
    fields = {"mode", "sites"}
    if mode == "allowlist":
        fields.add("directory")
    demand(set(config) == fields and 1 <= len(config["sites"]) <= 12)
    names, ports, pairs, upstream = set(), set(), set(), set()
    output = []
    links = []
    for node in config["sites"]:
        demand(set(node) == {"hotel", "product", "origin", "path", "port", "label"})
        demand(
            UUID(node["hotel"]).int != 0 and str(UUID(node["hotel"])) == node["hotel"]
        )
        demand(node["product"] in ("traveler", "studio", "admin"))
        demand(type(node["port"]) is int and 1024 <= node["port"] <= 65535)
        demand(
            len(node["path"]) <= 160
            and re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)*", node["path"])
        )
        demand(1 <= len(node["label"]) <= 32 and node["label"].isprintable())
        host, port = listen(node["origin"])
        pair = node["hotel"], node["product"]
        demand(host not in names and pair not in pairs and node["port"] not in upstream)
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
            server(
                config["directory"],
                f"""  add_header Content-Security-Policy "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'" always;
  location = / {{ default_type text/html; return 200 '{page}'; }}
  location / {{ return 404; }}""",
            )
        )
    demand(not ports.intersection(upstream))
    for node in config["sites"]:
        approval, scripts = probe(node)
        demand(urlsplit(approval).hostname not in names)
        output.append(target(node, scripts))
    defaults = "".join(
        f"server {{ listen 127.0.0.1:{port} ssl default_server; server_name _; access_log off; ssl_reject_handshake on; return 421; }}\n"
        for port in sorted(ports)
    )
    return defaults + "".join(output)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("config", type=Path)
    try:
        sys.stdout.write(render(json.loads(cli.parse_args().config.read_bytes())))
    except (ValueError, KeyError, TypeError, OSError, http.client.HTTPException):
        sys.exit("invalid edge configuration or inactive/mismatched product service")
