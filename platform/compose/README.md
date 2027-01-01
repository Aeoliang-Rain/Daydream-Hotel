# 用 Docker Compose 搭建测试酒店

Compose 是默认部署方式，另有 [Linux 原生部署](../transfer/deploy/README.md)。本页适用于全新隔离实例。默认只开放原生客户端和外置登录，三个网站、内置认证和 Forgejo 都需要明确启用。酒店、数据库、Rauthy、可选的 Forgejo 和签名服务均不向宿主发布端口。默认只向宿主发布过滤入口的回环 HTTPS。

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

`init` 断网运行，独立建立实例 ID、各服务秘密、签名材料和附件标记。仅自管 HTTPS 且未提供证书时生成测试叶证书。重复初始化、缺少卷或网站未打包都会停止。每次启动先由断网的 `startup` 核对已安装配置，再启动边缘网关和 PostgreSQL 17，再建表、授权并启动各角色。一次性任务 `grants` 以 0 退出属于正常情况。

## 常规入口与登录

为实例设置独立的 `COMPOSE_PROJECT_NAME` 和准备步骤输出的 `DDH_IMAGE`。以下是其余入口、登录与网站选项的完整默认值。在新的私有环境文件中可省略这些行。

```dotenv
DDH_DOMAIN=localhost
DDH_PORT=18443
DDH_PUBLIC_PORT=18443
DDH_SITE_MODE=direct
DDH_ROUTE_COOKIES=
DDH_WEB_ISOLATED_EXTENSION=
DDH_TRAVELER_LOGIN=external
DDH_STUDIO_LOGIN=external
DDH_ADMIN_LOGIN=external
DDH_TRAVELER_WEB=off
DDH_STUDIO_WEB=off
DDH_ADMIN_WEB=off
```

| 用途 | 公开来源示例 |
| --- | --- |
| 旅者 | `https://traveler.localhost:18443` |
| 造梦空间 | `https://studio.localhost:18443` |
| 酒店后台 | `https://admin.localhost:18443` |
| 外置登录 | `https://auth.localhost:18443` |

每款客户端只需填写自己的产品入口。网站未开启时根路径返回 404，`/client/info` 仍可用。`DDH_DOMAIN` 是不含协议和端口的小写 DNS 名称，`DDH_PORT` 是宿主回环的 HTTPS 端口，`DDH_PUBLIC_PORT` 用于构造公开来源，默认跟随前者。实际部署请替换域名，为四个来源设置解析和受信 HTTPS。系统浏览器不继承应用的账号代理、请求头或 Cookie。外置登录需要浏览器独立到达身份入口。

### HTTPS 与公开来源

使用自管 HTTPS 时，默认只向宿主发布 `127.0.0.1:18443`。首次安装未提供证书会生成短期测试叶证书。可用 `docker compose exec -T edge cat /run/edge/chain.pem` 取得公有部分。本机探测仅核对该测试入口。它不表示正式客户端或系统浏览器已信任这些域名。原生回环测试构建的额外信任仅限裸 `localhost` 或 `127.0.0.1`，不包括上表子域。不得关闭证书验证或把测试叶证书设为系统根。

要使用自备 HTTPS，在初始化前通过 `COMPOSE_FILE` 追加 `platform/compose/certificates.yaml`。例如 Linux 使用 `compose.yaml:platform/compose/certificates.yaml`，Windows 的默认分隔符为分号。`DDH_EDGE_CHAIN` 和 `DDH_EDGE_KEY` 指向受信完整链和私钥，覆盖所有公开来源，边缘 UID 101 只读。核对密钥配对、SAN、有效期和访问权限，更换后重建相关容器并复验。若前置代理回源到此 HTTPS 端口，须保留 SNI 和公开 Host 并核验回源证书。

网站需信任自建 CA 时，可追加 `platform/compose/channel-ca.yaml`，用 `DDH_WEB_CA_FILE` 指定单份公有 CA 证书。预检可用 `--edge-ca /path/to/ca.pem` 补充对公开 HTTPS 的信任。账号代理和私有服务凭据各自独立。请勿将真实环境文件、私钥、令牌或配置转储入库。

### 可选内置登录

在所选产品设置 `DDH_TRAVELER_LOGIN`、`DDH_STUDIO_LOGIN` 或 `DDH_ADMIN_LOGIN`。可选 `external`、`internal` 或 `external,internal`。首装时写入初始策略，之后各产品允许方式与当前酒店策略取交集。重启不会恢复已撤销的方式。更改来源、实例 ID 或签发者前须独立核验身份。

内置认证仅向已确认的产品入口发送受限操作。身份请求、授权确认和回调分别使用 `/client/identity`、`/client/privacy` 和 `/client/native-callback`。不再配置额外的身份或原生社区证书。需要启用内置时，请先核对[信任边界及嵌入式授权的标准差异](../identity.md)。无可用方式时停止，不能改走私有服务。

### 为已安装的酒店增开内置登录

已有酒店可保留实例、账号、产品来源和外置方式，先为指定产品增加受控登录方式，再由管理员决定何时开放。以下操作用于原本只有 `external` 的产品。不要重跑首次初始化，也不要把站点变更放进同一次操作。

1. 在隔离副本核对备份和回退点，暂停入口流量并等待写入完成。执行 `docker compose down`，保留全部命名卷。保持原有网站、产品、域名、路由、镜像和其他环境配置。
2. 例如给旅者增开通路，将 `DDH_TRAVELER_LOGIN` 改为 `external,internal`。其他产品同理。保持原公开来源、回源方式和入口密钥不变。
3. 先运行第一行，核对每个产品允许的登录方式上限。确认无误后再执行其余命令。

```sh
docker compose run --rm --no-deps init login-plan
docker compose run --rm --no-deps init logins
docker compose up -d --wait --wait-timeout 180
python -I -B platform/compose/verify.py
```

4. 离线操作仅添加所选产品的认证通路，不更改酒店数据库中的策略和修订号。此前仅允许外置的酒店此时仍只能外置登录。请核对身份网关健康、公开 HTTPS 和原有外置登录，在后台登录策略中显式开启内置。保持已验证的后台登录方式。
5. 重新运行 `verify.py --require-published`，用原账号完成内置认证、云端授权、本地确认和业务访问。撤销时先通过后台关闭对应登录方式，再验证新登录及旧事务回调都被拒绝。重启后核对撤销仍有效。若安装中断，保持停机，排除原因后使用相同参数重试 `logins`，不要手动替换密钥。

## 高级配置 · 单域名

在常规配置上只改以下各项即可共用一个公开来源。登录方式和网站不会随之改变。域名、端口须与实际 HTTPS 入口一致。

```dotenv
DDH_SITE_MODE=single-origin
DDH_DOMAIN=hotel.example.test
DDH_PUBLIC_PORT=443
```

三款原生产品均使用 `https://hotel.example.test`。共享入口的账号连接设置中填写 `X-Hotel-Product`，值分别为 `traveler`、`studio`、`admin`。如需额外标签，可选 `DDH_ROUTE_COOKIES=blue,green`，此时账号还须发送匹配的 `Cookie: ddh_route=blue` 或 `Cookie: ddh_route=green`。标签只选路，不授予身份或业务权限。重复、缺失必填项、冲突或未知值均拒绝。账号的路由信息不会作为上游身份凭据。

## 高级配置 · 同机网关终止 HTTPS

仅用于可信的同机回源。网关负责公开证书和私钥，过滤入口只向宿主回环发布 HTTP。按实际外层地址指定 `DDH_DOMAIN` 和 `DDH_PUBLIC_PORT`（此模式默认 443）。不要同时使用 `certificates.yaml`。不要求单域名或内置登录。

1. 外层网关与过滤入口共用独立的回源密钥。使用安全随机源生成 32 字节，保存为 64 个小写十六进制字符，与用户路由参数分开。限制到运维账号和网关的读取权限。用本机 Docker 上下文，选择下列一种方式追加到 `COMPOSE_FILE`。
   - 支持 Linux 权限的文件系统使用 `platform/compose/gateway.yaml`。`DDH_GATEWAY_KEY` 指向密钥文件的绝对路径，容器内属主为 root、权限为 `0400` 或 `0600`，仅离线安装和启动检查只读挂载。
   - Docker Desktop 等无法保留私有文件权限的环境使用 `platform/compose/gateway-volume.yaml`。在运行首次 `init` 之前，确保密钥源文件由操作系统访问控制保护。通过标准输入一次性导入独立空卷。Linux 可执行 `docker compose run --rm --no-deps -T gateway-key < /private/gateway.key`。PowerShell 可执行 `Get-Content -LiteralPath $KeyFile | docker compose run --rm --no-deps -T gateway-key`，其中 `$KeyFile` 是受保护文件的绝对路径。检查退出码。导入服务断网、禁日志并拒绝覆盖，常驻服务不挂载该卷。验证命令须另传 `--gateway-key` 和同一文件的绝对路径。
2. 默认共享监听 `127.0.0.1:18080`，宿主端口由 `DDH_GATEWAY_PORT` 调整。单域名场景可再追加 `platform/compose/gateway-products.yaml`，额外提供旅者、造梦空间和后台的固定监听。宿主回环端口依次默认 18081、18082、18083，可分别通过 `DDH_TRAVELER_GATEWAY_PORT`、`DDH_STUDIO_GATEWAY_PORT`、`DDH_ADMIN_GATEWAY_PORT` 修改。固定入口已选产品，客户端可省略产品头，显式冲突则拒绝。外置登录和网站流量仍走共享端口。
3. 外层核对公开域名及端口，固定上游地址并重设公开 Host。必须覆盖 `X-Daydream-Gateway` 为专用密钥，不能信任外来值。清除外部转发元数据、代理凭据和仅用于外层的选路值。保留合法 Origin、产品选择、必要的路由 Cookie 和业务所需的 WebSocket 升级。身份服务、Forgejo、数据库和产品裸端口均不对外转发。
4. 核对 `docker compose config` 和实际端口归属，只有过滤入口可以发布上述回环端口，不能同时暴露默认 8443 映射或通配地址。配置主机访问控制以限制回源双方，后端停机或监听归属改变时须停止转发。密钥只用于验证网关，不能保护遭截获的明文。跨机或无法隔离本机进程时使用受校验的 HTTPS。处理凭据的两侧均关闭敏感请求日志、调试转储和落盘缓冲，保护临时目录。
5. 先用 `verify.py` 检查回环，再加 `--public` 单独检查实际 HTTPS。只有后者使用公开证书。可追加 `--accounts` 指定独立的匿名账号选路文件，格式见 [Linux 部署说明](../transfer/deploy/README.md)。网站到酒店的账号连接会经过真实 HTTPS 网关，须保证容器能按公开域名连接并验证证书。不得把此连接改为明文回环。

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

示例的 `entry` 适用于常规模式、`DDH_DOMAIN=hotel.example.test`、公开端口 443。兼容性 Web 的用户可调整站点到酒店的账号连接，浏览器访问网站的地址保持固定。使用自管 HTTPS 且启用站点内同源连接时，站点到酒店在没有账号代理的情况下使用固定 HTTPS 回环端口，保留公开 Host 并检查证书名。指定代理时必须经该代理到达真实入口。代理、路由头和 Cookie 不复制给 Rauthy。

`proxies`、`headers`、`cookies` 可以省略，每类最多 32 项。远端代理使用不带用户名、密码或路径的 HTTPS 地址。请求头只接受运营者批准的 `X-` 自定义名称，不能覆盖转发元数据、身份凭据或私有协议。Cookie 不得指定会话名或令牌名。

例如为通用旅者站点另加一家已准入的酒店。各站点分别持有独立凭据，`site` 为对应网站的完整 HTTPS 根路径，末尾保留 `/`。不能复用其他酒店的实例、入口或网站主机名。首次启动无需填写尚未创建的当前实例。

```dotenv
DDH_TRAVELER_WEB_SITE=universal
DDH_TRAVELER_WEB_HOTELS='[{"instance":"78c3c853-6cac-4db7-b5f0-e46f87f3a8f1","entry":"https://hotel-b.example.test","site":"https://stay-b.example.test/traveler/","name":"云海酒店"}]'
```

常规模式的 Web 入口为对应产品 URL 的根路径。单域名模式下，分别使用 `/traveler/`、`/studio/` 和 `/admin/`，并设置 `DDH_WEB_ISOLATED_EXTENSION=firefox-container`，向受信浏览器配置配套隔离扩展。没有匹配的受信容器时停止认证。不同路径本身无法隔离来源，Cookie 也不会按端口自动隔离，见 [RFC 6265 第 8.5 节](https://www.rfc-editor.org/rfc/rfc6265.html#section-8.5)。Web 页面与静态资源按固定产品路径加载。经单域入口的账号通道还会检查产品头和运营者配置的路由标签。

沿用上面的单域名示例并设置 `DDH_ROUTE_COOKIES=blue,green` 后，开放兼容性旅者站点时，可把以下配置附加到同一环境文件。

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

指定 `DDH_FORGEJO_UI_DOMAIN=code.example.test` 时，造梦空间可在独立受控窗口使用原版社区界面。该主机名须与产品及身份来源隔离。仅原生使用时，逻辑来源不要求公网解析或另配 HTTPS 证书。客户端按账号从原产品入口访问 `/client/forge-ui`，实时消息使用受控 `/client/forge-socket`，Git 独立使用 `/client/git`。酒店登录、社区账号和 Git 凭据相互独立。

在常规多来源部署中，可在已启用造梦空间网站后显式设 `DDH_FORGEJO_WEB=1`。社区域名须独立于所有产品和认证来源，外层边缘证书也要覆盖它。只有此时造梦空间网站开放 `community` 与 `community-open`。专用域名仅连到 Rust 站点端口，保留浏览器导航元数据。票据、当前账号、创作者权限和会话均由 Rust 服务重验。此可选社区网站需要独立 HTTPS 来源，单域名模式仍可使用原生社区窗口。

## 重启与验收

- 使用 `docker compose ps -a` 检查状态。停机使用 `docker compose down`，普通重启只执行 `up` 和验证脚本。保留所有命名卷。每次更换网站资产时通过 `site-plan` 与 `sites` 刷新精确资源路由。
- 验证脚本核对共享网络是否仍指向当前边缘容器、端口、镜像、实例 ID、当前登录策略、网站的实际连接范围、能力、准入目录、设备文件摘要和隔离编译回执。单域名同源网站要求路由标签时，再检查站点到酒店的匿名连接。缺少标签应失败，使用前两个已登记标签（只有一个时用该项）应取得本店和本产品的策略。使用匿名临时事务检查外置跳转或内置认证的受限操作，随后取消。默认只验证本机，另加 `--public` 检查公开 HTTPS。脚本不提供用户密码，不提交身份授权。首次未发布条款时会明确标注尚未检查的产品。
- 正式验收另用两个独立测试账号，按真实客户端的连接配置分别完成登录、云授权、回调、本地确认、业务访问和切号。复查拒绝、取消、证书错误、未配置路由和撤销方式的行为。对已启用的网站逐一检查受信窗口、浏览器设备能力、站点权限收紧和跨账号隔离。另在旅者网站登录并订阅版本通知，核对 `client/versions` 返回 101，首帧票据生效，梦境更新后收到提示。
- 使用实际存储卷写入一条受管记录和一份测试附件，保存摘要。重启后核对记录、数据库引用与附件内容，确认 DB 暂不可用或错误的附件卷会阻止服务或写入。签名由独立数据库角色执行，编译器无网络及密钥卷。各业务角色共用网关网络命名空间，以独立密钥、最小数据库权限及独立卷隔离。
- 同机停写快照须配套保留卷和密钥。异机接管请按[恢复说明](../transfer/README.md)使用同一构建和独立保管的恢复材料，在隔离空目标执行 `hotel-transfer prepare` 和获准的恢复。不要对接管目标运行首装 `init`、创建新的酒店身份或复制源机的活动登录与同步密钥。恢复提交后确认源端封装已撤销，目标机独立生成 `HOTEL_SYNC_KEY`。远程入口默认关闭。程序回退不会还原数据库，未经验证的实例保持停写。
