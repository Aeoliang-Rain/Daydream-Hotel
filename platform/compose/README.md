# 用 Docker Compose 搭建测试酒店

Compose 是默认部署方式，另有 [Linux 原生部署](../transfer/deploy/README.md)。本页适用于全新隔离实例。默认只开放原生客户端和外置登录，三个网站、内置认证和 Forgejo 都需要明确启用。酒店、数据库、Rauthy、可选的 Forgejo 和签名服务均不向宿主发布端口。唯一发布的入口是回环 HTTPS。

## 首次安装

准备 Python 3.11 以上、Linux 容器模式的 Docker Engine 28 以上、BuildKit 和支持 `up --wait` 的 Compose。Windows 可用 Docker Desktop。执行 `docker context show` 核实目标为自己的测试机。在仓库根目录操作，每个实例使用独立项目名和数据卷。

1. 从同一构建取得原始 `SHA256SUMS`、Linux x64 后端及打算启用的网站包。通过独立可信渠道核对清单 SHA-256，并设置 `PIN`。下面使用开发通道候选，正式产物按对应通道去掉 `--candidate`。本地目录只需包含选中的原始归档和清单。
2. 在受控环境运行以下命令。准备网站时，给该命令追加 `--web traveler`、`--web studio` 或 `--web admin`，可分别指定多项。打包网站不会自动开放访问。

```sh
python -I -B platform/compose/prepare.py --source ./incoming --pin "$PIN" --channel development --candidate
```

3. 将输出的 `DDH_IMAGE=...` 原样写入此项目私有的环境文件，或设置同名环境变量。镜像名包含版本、清单摘要前缀及所选产品。请保留现有设置，切勿提交环境文件。Linux 也可用 `python3`。镜像构建上下文限于指定归档、清单和部署工具，构建阶段再次核对摘要、版本、通道、构建提交及产品。应用镜像只取本地版本，基础镜像按摘要固定。
4. 如需更改入口或开启网站，先阅读下节并在初始化前配置。每次调用 Compose 和验证脚本都要使用相同的项目名、环境和文件组合。仅在首次使用全新空卷时执行第一行。

```sh
docker compose run --rm --no-deps init
docker compose up -d --wait --wait-timeout 180
python -I -B platform/compose/verify.py
```

`init` 断网运行，独立建立实例 ID、各服务秘密、签名材料、附件标记和测试证书。重复初始化、缺少卷或网站未打包都会停止。启动时先准备边缘网关和 PostgreSQL 17，再建表、授权并启动各角色。一次性任务 `grants` 以 0 退出属于正常情况。

## 入口和登录

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `COMPOSE_PROJECT_NAME` | `daydream` | 同机测试不同实例时使用不同项目名 |
| `DDH_DOMAIN` | `localhost` | 小写 DNS 名称，不含协议、端口或路径 |
| `DDH_PORT` | `18443` | 宿主机 `127.0.0.1` 上的 HTTPS 端口，映射到容器内 `8443` |
| `DDH_PUBLIC_PORT` | 跟随 `DDH_PORT` | 客户端实际访问的 HTTPS 端口，443 在 URL 中省略 |
| `DDH_SITE_MODE` | `direct` | `direct` 每产品独立来源，`tunnel` 在同一域名和端口按产品分流 |
| `DDH_ROUTE_COOKIES` | 空 | 单域模式可填 `blue,green`，要求 `ddh_route` 命中一个公开标签。为空时只检查产品头 |
| `DDH_TRAVELER_LOGIN`、`DDH_STUDIO_LOGIN`、`DDH_ADMIN_LOGIN` | `external` | 每产品可选 `external`、`internal`、`external,internal`。只要一款启用内置，身份网关就需要独立 TLS |

**常规模式**下只填对应的产品 URL。默认端口时旅者使用 `https://traveler.localhost:18443`，造梦空间使用 `https://studio.localhost:18443`，后台使用 `https://admin.localhost:18443`。外置认证经 `https://auth.localhost:18443` 的受控身份网关。网站未开启时产品根路径返回 404，可用 `/client/info` 探测。自定义域名时为这四个主机名配置指向入口的解析。

**单域名模式**只需一个对外的酒店 HTTPS 入口。以下是一个独立实例的可公开示例。请替换示例域名，并把外部端口按原 Host、SNI 和 TLS 安全转发到 `127.0.0.1:18443`。外部端口与宿主端口不同时，需要运营者配置这一步网络转发。部署工具不会更改外部网关。

```dotenv
DDH_SITE_MODE=tunnel
DDH_DOMAIN=hotel.example.test
DDH_PORT=18443
DDH_PUBLIC_PORT=443
DDH_ROUTE_COOKIES=blue,green
DDH_TRAVELER_LOGIN=internal
DDH_STUDIO_LOGIN=internal
DDH_ADMIN_LOGIN=internal
```

三款产品均填 `https://hotel.example.test`，请求头 `X-Hotel-Product` 分别为 `traveler`、`studio`、`admin`。一个账号可用 `Cookie: ddh_route=blue`，另一个用 `Cookie: ddh_route=green`。标签用于选路，服务仍分别核对实例、产品、会话、权限和当前账号。入口不向身份服务传递这些路由值。缺少必需条件时请求失败。外置认证失败不会自动改用内置。

单域名环境建议显式使用原生内置登录。只设置 `DDH_SITE_MODE=tunnel` 改变入口分流，登录仍默认外置。系统浏览器不会自动继承客户端的账号代理、请求头和 Cookie。外置浏览器能够完成登录，也不能据此确认同域的云端隐私审批可用。原生同域审批须使用受信的内层身份隧道。

公开入口只连接三个固定的 Rust 产品服务，以及需要外部认证或网站时的 Rust 身份网关。原生内置登录、云隐私确认和造梦空间社区的 HTTP/1.1 升级分别走 `/client/identity-tunnel`、`/client/privacy-tunnel` 和 `/client/forge-ui`，使用 `ddh-identity-tls-v1`。仅造梦空间可以转发 `/client/git`。使用现有前置网关时须保留原 Host、Origin、按账号的分流条件、合法的升级请求和 101 响应，空闲超时应覆盖五分钟认证窗口。建议受控网络层做 TLS 透传。如在外层终止 TLS，回源仍须启用 HTTPS 并校验该主机证书。禁记查询串、令牌、请求头、Cookie 和正文。参见 [Nginx 升级转发](https://nginx.org/en/docs/http/websocket.html) 和 [代理头设置](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)。

各产品 `AUTH_METHODS` 与酒店数据库登录策略取交集。首装把明确配置的方式写入 `HOTEL_INITIAL_LOGIN_MODES`，仅首次创建酒店行时使用。之后管理员可通过后台修改实例策略，重启不会恢复已撤销方式。原生内置保持 `NATIVE_IDENTITY_TRANSPORT=tunnel`。若内层 TLS 不可用，原生不得改走直连。改变来源、实例 ID 或签发者需要独立部署和身份核验。

### 为已安装的酒店增开内置登录

已有酒店可保留实例、账号、产品来源和外置方式，先为指定产品增设内层 TLS，再由管理员决定何时开放。以下操作用于原本只有 `external` 的产品。不要重跑首次初始化，也不要把站点变更放进同一次操作。

1. 在隔离副本核对备份和回退点，暂停入口流量并等待写入完成。执行 `docker compose down`，保留全部命名卷。保持原有网站、产品、域名、路由、镜像和其他环境配置。
2. 例如给旅者增开通路，将 `DDH_TRAVELER_LOGIN` 改为 `external,internal`。其他产品同理。若首次引入内层 TLS，可按下节追加 `tunnel.yaml` 和对应证书文件。已有内层证书时保持原来的来源。
3. 先运行第一行，核对每个产品允许的登录方式上限。确认无误后再执行其余命令。

```sh
docker compose run --rm --no-deps init login-plan
docker compose run --rm --no-deps init logins
docker compose up -d --wait --wait-timeout 180
python -I -B platform/compose/verify.py
```

4. 离线操作仅添加所选产品的认证通路，不更改酒店数据库中的策略和修订号。此前仅允许外置的酒店此时仍只能外置登录。请核对身份网关健康、内层证书和原有外置登录，在后台登录策略中显式开启内置。保持已验证的后台登录方式。
5. 重新运行 `verify.py --require-published`，用原账号完成内置认证、云端授权、本地确认和业务访问。撤销时先通过后台关闭对应登录方式，再验证新登录及旧事务回调都被拒绝。重启后核对撤销仍有效。若安装中断，保持停机，排除原因后使用相同参数重试 `logins`，不要手动替换密钥。

## 证书

首次安装默认生成只供本机测试的自签名终端证书，期限 90 天。外层边缘网关和内层身份网关分别使用独立私钥。测试脚本从各自容器读取公有证书，并校验对应名称和握手。受控测试客户端也必须信任所选入口和内层身份服务的证书。不要禁用证书校验或把测试证书配成通用根。

```sh
docker compose exec -T edge cat /run/edge/chain.pem
# 仅在使用自动生成的内层证书时
docker compose exec -T identity cat /run/role/chain.pem
```

使用自备证书时，初始化前设置 `COMPOSE_FILE`，按需追加下列文件。Linux 文件分隔符为冒号，Windows 为分号。例如 `compose.yaml:platform/compose/certificates.yaml:platform/compose/tunnel.yaml`。

| 文件 | 要求 |
| --- | --- |
| `platform/compose/certificates.yaml` | `DDH_EDGE_CHAIN` 和 `DDH_EDGE_KEY` 指向边缘证书链及匹配私钥，覆盖实际使用的所有入口域名。边缘服务 UID 101 只读挂载 |
| `platform/compose/tunnel.yaml` | `DDH_IDENTITY_CHAIN` 和 `DDH_IDENTITY_KEY` 分别指向内层证书链与私钥。须开启内置方式，证书覆盖 `approvalOrigin` 的主机，仅身份网关 UID 11002 只读挂载 |
| `platform/compose/channel-ca.yaml` | 自建 CA 且配置 Web 受控连接时，设置 `DDH_WEB_CA_FILE` 指向签发外层证书的单份公有 CA 证书。安装程序拒绝私钥及拼接内容 |

路径相对仓库根目录或使用绝对路径。私钥留在服务账号专用目录，禁止将内容放进环境变量或版本库。检查证书有效期、SAN、私钥匹配、服务 UID 的读取权限和两条完整信任链。外层证书不能替代内层证书。私有 CA 测试给 `verify.py` 分别传 `--edge-ca` 和 `--identity-ca`。使用挂载证书时，更换后重建相应容器并重新验证。仅供预览的临时证书不自动续期。

## 按产品开放 Web

每个网站都要使用同一构建的对应包。下表以旅者端为例，造梦空间和后台分别使用 `DDH_STUDIO_` 和 `DDH_ADMIN_` 前缀。

| 变量 | 作用 |
| --- | --- |
| `DDH_TRAVELER_WEB` | 默认为 `off`。`browser` 在同一浏览器运行酒店前端和独立的酒店本地后端。`compatibility` 在站点服务器运行受限的酒店本地后端 |
| `DDH_TRAVELER_WEB_SITE` | `hotel` 固定本酒店。`universal` 对应运营者准入目录中的一个独立产品与酒店条目。多酒店按[独立目录部署](../transfer/deploy/README.md#可选浏览器入口)隔离实例与服务 |
| `DDH_TRAVELER_WEB_CAPABILITIES` | 可开放能力的逗号列表。未设置时，兼容性 Web 和通用站点不开放额外能力，浏览器内的本酒店站点由用户选择。运营者开放后旅者仍须独立确认。浏览器和系统设备权限另行申请 |
| `DDH_TRAVELER_WEB_HOTELS` | 仅适用于 `universal`，指定受信任的酒店及其对应产品网站。总共最多 64 家，含自动列入的本店。每个名称最多 255 个字符，路径最多 160 个字符 |
| `DDH_TRAVELER_WEB_CONNECTION_POLICY` | JSON 格式的站点连接允许范围。配置可信酒店入口、可用代理地址、可调请求头名称与 Cookie 名称。禁止填入实际账号凭据 |

例如独立开放旅者浏览器版与造梦空间兼容版，后台保持关闭。

```dotenv
DDH_TRAVELER_WEB=browser
DDH_STUDIO_WEB=compatibility
DDH_STUDIO_WEB_CAPABILITIES=studio
DDH_STUDIO_WEB_CONNECTION_POLICY='{"entry":"https://studio.hotel.example.test","proxies":[],"headers":["X-Route-Group"],"cookies":["ddh_route"]}'
```

示例的 `entry` 适用于常规模式、`DDH_DOMAIN=hotel.example.test`、公开端口 443。兼容性 Web 的用户可调整站点到酒店的账号连接，浏览器访问网站的地址保持固定。启用站点内同源连接时，站点到酒店在没有账号代理的情况下使用固定回环端口，保留公开 Host 并检查证书名。指定代理时必须经该代理到达真实入口。代理、路由头和 Cookie 不复制给 Rauthy。

`proxies`、`headers`、`cookies` 可以省略，每类最多 32 项。远端代理使用不带用户名、密码或路径的 HTTPS 地址。请求头只接受运营者批准的 `X-` 自定义名称，不能覆盖转发元数据、身份凭据或私有协议。Cookie 不得指定会话名或令牌名。

例如为通用旅者站点另加一家已准入的酒店。各站点分别持有独立凭据，`site` 为对应网站的完整 HTTPS 根路径，末尾保留 `/`。不能复用其他酒店的实例、入口或网站主机名。首次启动无需填写尚未创建的当前实例。

```dotenv
DDH_TRAVELER_WEB_SITE=universal
DDH_TRAVELER_WEB_HOTELS='[{"instance":"78c3c853-6cac-4db7-b5f0-e46f87f3a8f1","entry":"https://hotel-b.example.test","site":"https://stay-b.example.test/traveler/","name":"云海酒店"}]'
```

常规模式的 Web 入口为对应产品 URL 的根路径。单域名模式下，分别使用 `/traveler/`、`/studio/` 和 `/admin/`，并设置 `DDH_WEB_ISOLATED_EXTENSION=firefox-container`，向受信浏览器配置配套隔离扩展。没有匹配的受信容器时停止认证。不同路径本身无法隔离来源，Cookie 也不会按端口自动隔离，见 [RFC 6265 第 8.5 节](https://www.rfc-editor.org/rfc/rfc6265.html#section-8.5)。Web 页面与静态资源按固定产品路径加载。经单域入口的账号通道还会检查产品头和运营者配置的路由标签。

沿用上面的单域名示例，开放兼容性旅者站点时，可把以下配置附加到同一环境文件。

```dotenv
DDH_WEB_ISOLATED_EXTENSION=firefox-container
DDH_TRAVELER_WEB=compatibility
DDH_TRAVELER_WEB_SITE=hotel
DDH_TRAVELER_WEB_CONNECTION_POLICY='{"entry":"https://hotel.example.test","cookies":["ddh_route"]}'
```

浏览器始终访问 `https://hotel.example.test/traveler/`。在登录前的站点到酒店连接设置中，为当前账号填写 `ddh_route=blue`，另一账号填写 `ddh_route=green`。站点后端为旅者自动附加 `X-Hotel-Product: traveler`，经固定的 `/traveler/client/channel` 验证该账号可达。配置了 `DDH_ROUTE_COOKIES` 后，未单独设置连接策略的网站默认使用本入口，且仅允许账号填写 `ddh_route`。如需开放其他字段，可显式设置连接策略。指向本入口时仍须允许 `ddh_route`。标签仅用于站点到酒店的账号通道，浏览器访问页面无须手动设置 Cookie。

### 在同一实例停用或调整网站

先在隔离副本演练。核对备份、目标镜像和同款网站包，在外层暂停对外流量并排空业务写入。先保留私有 Rauthy 和数据库运行，确认能通过私有管理渠道操作身份服务。保留原环境文件的副本，仅修改目标网站配置，运行以下只读预检。不要再次执行首次初始化。

```sh
docker compose run --rm --no-deps init site-plan
```

核对输出的每个 `ddh-产品名`、运行位置和完整回调。首次为已存在的酒店开站时，在私有 Rauthy 中为对应客户端登记唯一 HTTPS 回调，使用公开客户端、授权码、S256 和 `openid`。停站时禁用该网站客户端。保留独立的 `ddh-native-产品名` 及其回环回调。`site-plan` 不修改身份数据库。没有私有管理通道时，先保持原配置，不要将管理端暴露到公网。

确认身份配置保存成功，并记录原有回调以便回退。此时再停机，保留命名卷。执行 `sites` 写入已核对的配置，启动并复核后再恢复外层流量。

```sh
docker compose down
docker compose run --rm --no-deps init sites
docker compose up -d --wait --wait-timeout 180
python -I -B platform/compose/verify.py
```

`sites` 核对实例、角色密钥、附件标记、来源、产品登录方式及可用归档，只调整网站、网站回调与边缘路由。替换期间先关闭所有入口。中断后保持停机，排除原因，再执行相同命令。单纯修改首次安装用的环境变量不会覆写现有卷。停站后核对根路径、资源和回调已拒绝，并确认其他产品仍可登录。

## 第一次登录

1. 默认关闭公开注册。在私有终端执行 `docker compose exec -T postgres sh /first-operator.sh`。首轮核对预留 ID 和已验证邮箱后应返回一行。已有管理员或账号冲突时不会覆盖。此用户没有造梦权限或 Rauthy 管理权。
2. 在私密终端使用以下命令领取 `operator@hotel.test` 的随机初始口令。首次启动后 24 小时内领取，放入密码管理器。过期后初始凭据记录将被清除，已发口令继续有效。独立身份维护账号 `admin@localhost` 的初始口令由离线安装程序生成，需要时在私密终端执行 `docker compose run --rm --no-deps auth-password`。首次维护后更换。勿将口令放进日志、聊天、工单或 Git。

```sh
docker compose exec -T rauthy /app/rauthy bootstrap get --kind user --id operator@hotel.test --field password --format raw
```

3. 先用酒店后台登录，发布酒店协议和隐私说明，按[身份与准入说明](../identity.md)开通旅者和造梦者。未发布条款时只允许后台登录。随后运行 `python -I -B platform/compose/verify.py --require-published`，要求三个产品的匿名启动均可检查。

## 可选 Forgejo

从新实例的初始化开始，将 `platform/compose/forgejo.yaml` 加入 `COMPOSE_FILE`。仓库有独立数据库、数据卷和服务 ID，只监听私有回环，关闭公开注册、SSH 和 Actions。默认只读取匿名可读的来源。更换或恢复仓库时，先按[仓库接入说明](../forgejo.md)核对服务标识、账号和私仓授权。禁用仓库不会影响已发布版本的运行。

指定 `DDH_FORGEJO_UI_DOMAIN=code.example.test` 时，造梦空间可使用独立的代码协作界面。原生通过账号的 `/client/forge-ui` 隧道访问，源站不发布。默认生成独立测试证书，公有部分可在 `hotel` 容器的 `/run/role/chain.pem` 取得。使用外部签发证书时另加 `platform/compose/forgejo-tls.yaml`，提供 `DDH_FORGEJO_CHAIN`、`DDH_FORGEJO_KEY`，只读挂载给 `hotel`。

在常规多来源部署中，可在已启用造梦空间网站后显式设 `DDH_FORGEJO_WEB=1`。社区域名须独立于所有产品和认证来源，外层边缘证书也要覆盖它。只有此时造梦空间网站开放 `community` 与 `community-open`。专用域名仅连到 Rust 站点端口，保留浏览器导航元数据。票据、当前账号、创作者权限和会话均由 Rust 服务重验。此可选社区网站需要独立 HTTPS 来源，单域名模式仍可使用原生私有隧道。

## 重启与验收

- 使用 `docker compose ps -a` 检查状态。停机使用 `docker compose down`，普通重启只执行 `up` 和验证脚本。保留所有命名卷。每次更换网站资产时通过 `site-plan` 与 `sites` 刷新精确资源路由。
- 验证脚本核对共享网络是否仍指向当前边缘容器、端口、镜像、实例 ID、当前登录策略、网站的实际连接范围、能力、准入目录、设备文件摘要和隔离编译回执。单域名同源网站要求路由标签时，再检查站点到酒店的匿名连接。缺少标签应失败，使用前两个已登记标签（只有一个时用该项）应取得本店和本产品的策略。使用匿名临时事务检查外置入口或专用 HTTPS 升级、内层 TLS 证书和授权跳转，随后取消。脚本不提供用户密码，不提交身份授权。首次未发布条款时会明确标注尚未检查的产品。
- 正式验收另用两个独立测试账号，按真实客户端的连接配置分别完成登录、云授权、回调、本地确认、业务访问和切号。复查拒绝、取消、证书错误、未配置路由和撤销方式的行为。对已启用的网站逐一检查受信窗口、浏览器设备能力、站点权限收紧和跨账号隔离。另在旅者网站登录并订阅版本通知，核对 `client/versions` 返回 101，首帧票据生效，梦境更新后收到提示。
- 使用实际存储卷写入一条受管记录和一份测试附件，保存摘要。重启后核对记录、数据库引用与附件内容，确认 DB 暂不可用或错误的附件卷会阻止服务或写入。签名由独立数据库角色执行，编译器无网络及密钥卷。各业务角色共用网关网络命名空间，以独立密钥、最小数据库权限及独立卷隔离。
- 同机停写快照须配套保留卷和密钥。异机接管请按[恢复说明](../transfer/README.md)使用同一构建和独立保管的恢复材料，在隔离空目标执行 `hotel-transfer prepare` 和获准的恢复。不要对接管目标运行首装 `init`、创建新的酒店身份或复制源机的活动登录与同步密钥。恢复提交后确认源端封装已撤销，目标机独立生成 `HOTEL_SYNC_KEY`。远程入口默认关闭。程序回退不会还原数据库，未经验证的实例保持停写。
