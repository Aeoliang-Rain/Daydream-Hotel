# Nginx Gateway Templates

Both templates are rendered and verified byte-for-byte by `scripts/render-nginx-conf.mjs`:

- `daydream-gateway.conf.template`: default three-origin browser + native gateway (`SINGLE_ORIGIN_NATIVE=false`), serving separate `server` blocks for App (`@@HOST@@`), Auth (`@@AUTH_HOST@@`), and Git (`@@GIT_HOST@@`).
- `daydream-single-origin.conf.template`: single-origin native gateway (`SINGLE_ORIGIN_NATIVE=true`), routing on the exact `X-Gateway-Route` header.

## External Port Validation (`PUBLIC_PORT`)

Each `server` block validates `Host` port syntax and enforces the expected public port:

- **Malformed `Host` port** (e.g. `:0`, `:0443`, `:65536`, `:99999`, `:abc`, trailing `:`) returns **`400`**.
- **Bare `Host` without explicit `:port`**: because all public origins are strictly `https://`, an omitted port implies **`443`**. It is accepted only when `$daydream_allowed_port` is `443` (direct HTTPS `:443` or upstream TLS termination with `PUBLIC_PORT=443`) and rejected with **`421`** on any non-443 port (e.g. `:8443`, `:9443`, or a non-443 `$server_port`), preventing port-stripping bypasses toward Rauthy/Forgejo.
- **Unauthorized / forged `Host` port** (any valid port `1..65535` other than `$daydream_allowed_port`, including `:80` on HTTPS or the raw internal `$server_port` when mapped) returns **`421`**.
- **Default behavior (direct TLS)**: when `PUBLIC_PORT` (and per-server overrides) are unset, `@@PUBLIC_PORT@@` / `@@APP_PUBLIC_PORT@@` / `@@AUTH_PUBLIC_PORT@@` / `@@GIT_PUBLIC_PORT@@` default to `$server_port`, so requests matching the Nginx listening port pass without extra configuration.
- **Container port mapping & upstream TLS termination**: when clients reach a different public port than Nginx's local `$server_port`, set the explicit allowed external port (`1..65535`) before running `scripts/render-nginx-conf.mjs` (and keep the same environment when running `--check`):
  - Example — container port mapping (external `:8443` mapped to Nginx `:443`): set `PUBLIC_PORT=8443`. Only `Host: host:8443` is allowed; bare `Host: host`, `:80`, `:443`, and `:65534` all return `421`.
  - Example — upstream TLS termination / CDN / load balancer (external `https://host` on `:443` forwarded to Nginx `:8080`): set `PUBLIC_PORT=443`. Requests with `Host: host` or `Host: host:443` are allowed; forged ports (including `:80`, `:8080`, or `:65534`) return `421`.
  - In three-origin mode (`daydream-gateway.conf.template`), you can set `APP_PUBLIC_PORT`, `AUTH_PUBLIC_PORT`, and `GIT_PUBLIC_PORT` independently (each falls back to `PUBLIC_PORT`, then `$server_port`). In single-origin mode, all origins share `PUBLIC_PORT`.

## Verification

Run `node scripts/test-gateway.mjs` to validate rendering, `verifySite`, and live Nginx handling across both templates (same-port allow, explicitly configured mapped external port allow for container mapping and upstream TLS termination, forged port `421`, and malformed port `400`).
