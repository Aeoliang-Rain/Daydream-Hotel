# 同域单入口原生部署

> **历史部署记录**　本文记录旧版 Web 宿主与原生入口的域名和网关配置。核对 0.3.1 的身份网关与路由时，请查阅[登录接入与验收](../platform/identity.md)及 [Linux 部署与回退](../platform/transfer/deploy/README.md)。

旧版默认部署使用平台、身份服务和 Git 三个不同 HTTPS 主机，浏览器 Web 前端继续在该模式下工作。同域单入口原生模式需要显式开启，供原生客户端在一个共同 HTTPS 入口后访问三类服务；同域模式不提供平台 Web 页面，平台 Web 登录与 Cookie 会话被禁止。原生客户端在应用内完成 Rauthy 授权与登录，并通过本机回环地址 127.0.0.1 的回调接收结果，不依赖外部浏览器。三个服务各自使用独立的浏览器配置、Cookie 存储或原生会话环境，不得依赖或共享 Cookie。

## 配置

将三个公开源设为同一个规范 HTTPS 源，`AUTH_HOST` 为其主机名，`OIDC_ISSUER_URL` 固定为 `<源>/auth/v1/` 并保留尾斜杠。公开入口优先使用 HTTPS 443；渲染工具要求三个公开源均为规范 HTTPS 源，不得包含路径、查询、片段或尾斜杠。`SINGLE_ORIGIN_NATIVE=true` 为显式开关，缺省或 `false` 保持原有三域部署。

```sh
APP_ORIGIN=https://hotel.example.test
AUTH_HOST=hotel.example.test
AUTH_ORIGIN=https://hotel.example.test
GIT_ORIGIN=https://hotel.example.test
OIDC_ISSUER_URL=https://hotel.example.test/auth/v1/
SINGLE_ORIGIN_NATIVE=true
AUTH_INTERNAL_ORIGIN=http://127.0.0.1:13001
GIT_INTERNAL_ORIGIN=http://127.0.0.1:13002
API_LISTEN_PORT=13000
AUTH_LISTEN_PORT=13001
GIT_LISTEN_PORT=13002
MAX_UPLOAD_SIZE_MB=15
TLS_CERT=/etc/nginx/tls/hotel.crt
TLS_KEY=/etc/nginx/tls/hotel.key
```

`INTERNAL_PROXY_SECRET` 与 `AUTH_SECRET` 必须是两个不同的高熵秘密，由受保护的进程环境或部署秘密机制提供，不提交到仓库。生成的 Nginx 配置含内部代理密钥，应限制文件读取权限。`MAX_UPLOAD_SIZE_MB` 取 1 至 25，并与构建配置一致。`API_LISTEN_PORT`、`AUTH_LISTEN_PORT`、`GIT_LISTEN_PORT` 分别是平台、身份服务与 Git 的内部监听端口，只绑定回环或受限内部网络。`TLS_CERT`、`TLS_KEY` 是生产 HTTPS 监听的证书与私钥文件路径；测试监听端口不读取它们。若公开源带显式端口，证书监听使用该端口。当 Nginx 位于容器端口映射（如外部 `:8443 -> Nginx :443`）或前置反代/CDN TLS 终结（如外部 `https://host:443 -> Nginx :8080`）之后时，可显式设置 `PUBLIC_PORT` 为客户端所见的对外端口（`1..65535`）；未设置时默认校验 `$server_port`，并始终对畸形 `Host` 端口返回 `400`、对未授权端口返回 `421`。

`AUTH_INTERNAL_ORIGIN` 与 `GIT_INTERNAL_ORIGIN` 是服务端到身份源和 Git 服务使用的受信内部后端源，允许 `http` 或 `https`，不得包含路径、凭据、查询或片段。裸机部署指向回环监听端口；Compose 中 API 使用 `http://rauthy-password-guard:8080` 与 `http://forgejo:3000`，通过受限内部网络连接身份入口，并为 Forgejo 发布回环 Git 端口。旧三域模式仍可不设置这两个变量。

身份库初始化仍使用 `node deploy/rauthy/bootstrap.mjs`。`PUB_URL`、`RP_ID` 与 `RP_ORIGIN` 由共同的 HTTPS 源生成；原生客户端登录回调使用 `http://127.0.0.1` 上的本机随机端口加 `/oauth/callback`，配合 PKCE，不依赖 `APP_LINK_HOST`。生产网关使用 HTTPS。原生客户端也允许配置 HTTP，在使用前会提示通信可能被窃听或篡改。

## 部署建议

为 Rauthy 容器设置不低于 `320m` 的内存上限，以覆盖真实登录提交密码时的内存峰值并保留余量。

## 网关

使用同一渲染工具生成配置：`SINGLE_ORIGIN_NATIVE=true` 时输出单入口站点，不读取或提供 `PLATFORM_ROOT` 静态文件；未开启时保持原三主机模板。每个请求只转发到一个目标服务，且只接受下列显式路由值：

| 路由请求头 | 值 | 目标 |
| --- | --- | --- |
| `X-Gateway-Route` | `platform` | 平台 API |
| `X-Gateway-Route` | `auth` | 身份服务 |
| `X-Gateway-Route` | `git` | Git 服务 |

路由请求头必须精确匹配上述三个小写值；缺失、未知、大小写不符或组合值一律返回 404。`X-Daydream-Route` 不再作为路由别名；客户端保留的其它 `X-Daydream-*` 扩展请求头原样传递，`X-Gateway-Route` 与 `X-Daydream-Route` 不转发给上游。为兼容 Git Actions，仅缺少路由请求头的 `/api/actions` 与 `/api/actions/...` 路径转发至 Git；这些路径携带未知路由请求头时同样返回 404，携带合法请求头时按请求头指定的目标转发。`/auth/v1/` 不提供无请求头的路径回退：身份服务的登录、页面、静态资源和 POST 请求都必须携带 `X-Gateway-Route: auth`。重复的路由请求头不会合并路由或扇出到多个服务，最多只会命中一个目标。

网关覆盖客户端 IP、协议、主机与内部代理密钥，删除 `Forwarded`、`Via`、`X-Gateway-Route` 与 `X-Daydream-Route`；内部代理密钥只发送给平台，不向身份服务和 Git 服务传递。来源 Cookie 按服务严格隔离：

- 平台不接受也不转发任何 Cookie，请求携带的 Cookie 全部移除。
- Git 只转发显式会话白名单 `i_like_gitea`、`_csrf`、`_flash`、`lang`、`gitea_*`、`forgejo_*` 中的 Cookie；平台、Rauthy 及其他非白名单 Cookie 即使与合法 Git Cookie 同时出现也会全部移除，绝不转发，且不会因 Cookie 数量超过四个而绕过。
- 身份服务保留 Rauthy 登录、CSRF、MFA 等全部合法 Cookie；只要 Cookie 中混入任意数量的已知平台 Cookie（`__Host-dh_*`、`__Secure-dh_*`、`dh_*`）或 Git 白名单 Cookie，整个请求返回 404 且不转发，不存在只移除前四个 Cookie 后被更多 Cookie 绕过的限制。

三个服务各自使用独立的浏览器配置或原生会话环境，不应共享 Cookie；网关在混入 Cookie 时仍按上述白名单或整请求拒绝规则执行。`/api/v1/internal/`、`/internal/` 与 `/.well-known/daydream-native-oidc/callback` 直接返回 404，`/_share-target` 返回 405。上游目标端口使用 `API_LISTEN_PORT`、`AUTH_LISTEN_PORT` 与 `GIT_LISTEN_PORT`，上传大小限制和 `/api/v1/chat/ws` 升级代理保持与原网关一致。

```sh
node scripts/preflight.mjs
node scripts/render-nginx-conf.mjs --check /path/to/site.conf
nginx -t
```

## 原生客户端

在原生客户端中把平台、身份与 Git 三个服务源填写为共同 HTTPS 源，发行者填写 `<源>/auth/v1/`，并为三个服务分别配置网关扩展请求头：`X-Gateway-Route` 的值分别是 `platform`、`auth`、`git`。客户端必须在发往对应服务的所有请求上附加该请求头，包括身份服务的页面、静态资源和 POST 请求；不存在依赖 `/auth/v1/` 路径的自动回退。原生客户端在应用内完成 Rauthy 授权流程，授权结果通过本机回环地址 `http://127.0.0.1:<随机端口>/oauth/callback` 回调并配合 PKCE 完成兑换，不跳转外部浏览器，也不使用已移除的 `.well-known` 回调路径。三个服务各自使用独立的会话存储与 Cookie 环境，不能共享 Cookie；除网关会移除的 `X-Daydream-Route` 外，`X-Daydream-*` 扩展请求头可随请求携带。部署端可把客户端入口映射到规范 HTTPS 源；原生客户端对入口的 HTTP/HTTPS、IP、端口和路径前缀解析由部署映射负责。

同域模式下，平台 API 对 `/api/v1/auth/oidc/login`、`/api/v1/auth/oidc/callback` 返回 403，拒绝基于 Web Cookie 的受保护接口，并保留 `/api/v1/auth/native/session`、Bearer 原生会话及平台 API。服务端校验并返回的 issuer 始终是公开的 `<源>/auth/v1/`。

## 服务端内部请求

平台校验公开发现文档的 issuer、授权、令牌、JWKS、注销、吊销与内省地址后，把这些请求映射到 `AUTH_INTERNAL_ORIGIN`；管理 API 的停用、注销与撤销确认同样使用内部地址。Rediscovery、JWKS 与内省响应中的 `iss` 仍按公开 issuer 校验。平台到 Git 服务的 API、Actions 令牌发现与 JWKS、软件包发布及镜像提升使用 `GIT_INTERNAL_ORIGIN`，而返回给客户端的 `cloneUrlHttps`、`gitSmartHttpOrigin` 和 Actions issuer 保持公开的 `GIT_ORIGIN`。部署脚本中的 Git 守护端也可通过同名 `GIT_INTERNAL_ORIGIN` 使用内部地址。

## 验证

`node scripts/test-gateway.mjs` 同时覆盖旧三主机网关与同域单入口网关，包括正向路由、身份静态资源与 POST 头路由、Git Actions 路径兼容、缺失/未知/重复路由头拒绝或单目标转发、`X-Daydream-Route` 别名移除、平台无 Cookie、Git 白名单筛选与混合 Cookie 清除、身份服务保留多枚合法 Cookie 并拒绝任意数量混入的平台或 Git Cookie、代理密钥隔离、WebSocket 转发和上传限制，并检查上游已返回 `X-Content-Type-Options: nosniff` 时单入口网关对外只发送一条同名响应头。`node scripts/test-startup.mjs` 覆盖同域开关、缺省内部地址、混合源和非法内部地址的拒绝启动，以及旧模式可用性。
