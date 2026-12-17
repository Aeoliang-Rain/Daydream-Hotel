# 0.2.1 登录接入与验收

这套流程需要更新客户端和酒店侧程序。已经安装 原 2.0.0 候选包的酒店无法仅通过配置启用内置认证。未通过平台实机和独立隔离复核前使用测试身份。

## 最小部署

1. 私有 Rauthy 配置唯一的 HTTPS 签发方，例如 `https://hotel.example/auth/v1/`。保留末尾斜线。只让受信的 Rust 服务访问上游。给每款软件分别注册公共客户端，启用授权码、openid 和 S256。原生回调注册 `http://127.0.0.1/client/callback`，运行时在同一路径使用随机回环端口。Web 回调注册该产品的独立 HTTPS 来源加 `/client/callback`。两者分别使用自己的客户端 ID。
2. 运行同一发布包内的 `identity`，默认监听 `127.0.0.1:4935`。设置 `IDENTITY_ORIGIN=https://hotel.example` 与 `IDENTITY_UPSTREAM=http://127.0.0.1:端口`。前者只填浏览器所见的认证来源，后者只填私有代理或 Rauthy 的来源，不带路径或末尾斜线。若私有代理按请求头分流，设置 `IDENTITY_ROUTE_HEADER` 与 `IDENTITY_ROUTE_VALUE`。不从浏览器接收该路由值。上游只允许名单内的登录接口，禁止跟随未知来源跳转。
3. 每个启用的产品各生成一个独立的至少 32 字节随机密钥。为 `identity` 注入 `IDENTITY_KEY_TRAVELER`、`IDENTITY_KEY_STUDIO` 或 `IDENTITY_KEY_ADMIN`。只给对应的客户端后端注入其自身的 `IDENTITY_KEY`。不得与酒店 RPC 密钥、数据库口令或路由值共用。让进程管理器从受保护的配置读取，禁止写进前端构建、命令行、仓库或访问日志。
4. 在对应的 Rust 客户端后端上配置 `IDENTITY_GATEWAY=http://127.0.0.1:4935`、`OIDC_ISSUER=https://hotel.example/auth/v1/`、`OIDC_AUTHORIZE=https://hotel.example/auth/v1/oidc/authorize`。令牌和公钥地址仍是后端可访问的私有 `OIDC_TOKEN` 和 `OIDC_JWKS`。设置 `OIDC_NATIVE_CLIENT` 或 Web 的 `OIDC_CLIENT`。还须按 README 设置酒店地址、实例标识、产品凭据和对外来源。每个监听器只绑定回环地址。
5. `AUTH_METHODS` 设置本进程具备的方式，支持 `internal`、`external` 或两者按默认顺序用逗号隔开。省略时仅外部。内置认证缺少网关时启动失败。白日梦酒店后台的酒店管理页配置实例允许的方式，最终取交集。调整前核对各端已部署能力，保持至少一个可用后台方法。修改要求近期认证，记录修订与操作者，旧请求须重新发起。
6. 无 Web 业务页面的原生入口可与认证窗口使用同一域名。Web 部署必须将业务站点和认证站点分在独立可信来源，不得共享业务脚本、Service Worker 或登录文档。不要在认证来源托管不受信的内容。

## Windows 单域名和账号代理

酒店只提供内置认证、所有入口都校验自定义头或 Cookie、或者酒店只能通过该账号的代理访问时，可使用专用的 TLS 通道。保持登录方式为 `internal`。此选项只改变 Windows 原生客户端连接身份网关的路径。默认值 `direct` 保留直接访问受保护的身份页面。

| 进程 | 设置 |
| --- | --- |
| 三款 Windows 对应的产品后端 | `NATIVE_IDENTITY_TRANSPORT=tunnel`、`AUTH_METHODS=internal`、`PUBLIC_ORIGIN=https://hotel.example.test:16090`，分别设置 `OIDC_NATIVE_CLIENT`，按上文配置实例、产品和身份密钥。仅供原生端时不设置 `ENABLE_WEB`。 |
| 身份网关 | `IDENTITY_ORIGIN=https://hotel.example.test:16090`。`IDENTITY_TLS_CHAIN` 指向 PEM 证书链，`IDENTITY_TLS_KEY` 指向与之匹配的 PEM 私钥。文件只允许网关服务账号读取。证书须覆盖认证域名，且由终端信任。更换证书时重启网关，未完成的认证要重新发起。 |
| Rauthy 和产品 OIDC 配置 | 保持同一个签发地址 `https://hotel.example.test:16090/auth/v1/`，对应的授权地址为 `https://hotel.example.test:16090/auth/v1/oidc/authorize`。令牌、公钥、产品控制接口和 Rauthy 均保持私有。 |
| HTTPS 入口 | 参考 [Nginx 示例](native-tunnel.conf)，向产品后端转发 `/client/identity-tunnel`。全链路对该路径支持 HTTP/1.1 Upgrade 协议 `ddh-identity-tls-v1` 并透传 Origin。登录超过 60 秒时要调整代理的空闲超时。该样例不需要在公开入口转发 `/_ddh/start/` 和 `/auth/v1/`。 |

例中监听 `127.0.0.1:16090` 供隔离验证。替换域名和证书路径，外层入口保留配置的外部 Host 和端口。三款产品分别绑定 `127.0.0.1:4931`、`127.0.0.1:4932` 和 `127.0.0.1:4933`。示例在「高级连接设置」使用以下路由参数。分流值只负责选择产品，权限由后端核验。

| 产品 | 自定义请求头与 Cookie |
| --- | --- |
| 白日梦酒店 | `{"X-Hotel-Product":"traveler","Cookie":"ddh_route=hotel"}` |
| 造梦空间 | `{"X-Hotel-Product":"studio","Cookie":"ddh_route=hotel"}` |
| 白日梦酒店后台 | `{"X-Hotel-Product":"admin","Cookie":"ddh_route=hotel"}` |

Windows 认证窗口通过现有的回环监听端口向本机内核请求 [HTTP CONNECT](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6)。内核仅在本次内置登录有效时接受指定的认证域名和端口，不按浏览器传入的目标建立任意外连。外层 HTTP 请求由相应账号的连接发送给既定酒店产品。内层 TLS 由独立的 Edge 进程和 Rust 身份网关建立。业务界面不会得到启动票据或密码。网关为内层 TLS 单独挂载登录路由，登录票据及认证 Cookie 绑定同一个产品和本次登录。取消、完成或超时使通道失效。每次最多同时打开八条浏览器连接，有效期最多五分钟。

测试时应同时验证无代理、错误分流、不同账号、错误证书、取消、重放与超时。禁止在认证窗口关闭证书校验。外层代理要限制请求速率和并发数，日志排除登录路径、URL 参数、凭据及正文。示例为避免记录敏感内容关闭了该服务的访问和错误日志，部署时另设脱敏指标和告警。

Android Custom Tabs 和 Web 不支持此专用通道。需要同时服务这些设备时请提供可达的受控认证入口，并分别配置产品实例。原生设备不会在通道失败时自动切换到外部登录。如果同时启用外部认证，仍须按下节提供可达的外部认证路由。

## 直接访问受保护的认证入口

下表是反向代理规则边界。酒店域名的 HTTPS 终止层只向指定的回环端口转发。身份服务和产品后端均在受信网络中。公网不提供直接的 Rauthy、数据库、后台控制端口或通用代理。

| 请求 | 入口行为 |
| --- | --- |
| `/client/` | 按旅者配置的请求头及 Cookie 选择对应的 Rust 产品后端。固定外部 Host 与 TLS 来源，清除调用者的内部鉴权标头。不要把原始路由密钥传给身份服务。 |
| `/_ddh/start/` 加一次性随机串 | 独立转到 `identity`。禁止访问日志、缓存、埋点与 Referer 传播。服务只接受未消费且未过期的登录请求。 |
| `/auth/v1/` | 转到 `identity`。只允许有有效匿名登录窗口票据的请求。按真实外部域名传递 Host 和 Origin。禁止将这些路径直接代理到 Rauthy。 |
| `/private/` 及其它未声明路径 | 拒绝。签发与撤销接口只允许相应 Rust 客户端后端私下访问。 |

在直接连接模式下，浏览器窗口不会继承应用 HTTP 库的自定义标头、Cookie 或代理。若入口在所有路径上一律要求自定义标头，需先配置上表两条窄范围的认证路由。认证路由靠单次票据准入，后续会话最多五分钟。只有 Rust 进程向固定私有上游注入分流标头。仅通过客户端代理可达、系统浏览器完全不可达的认证站点仍不能使用。

## 隔离与验收

- 外部认证保留系统浏览器导航。内置认证在 Windows 使用独立的 Edge 进程和临时 InPrivate 配置，Android 要求默认浏览器提供系统 Custom Tabs，Web 通过禁止 opener 的独立窗口打开另一来源。不得退回业务 WebView 收集口令。参见 [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html#section-8.12)。
- 网关为每次登录分配独立 Cookie 容器，认证请求随服务端授权码事务一起失效。客户端后端校验回调、签发人、受众、签名、随机数和有效期。转发服务终止上游连接时能看到认证内容，因此须信任该服务，不记录请求正文、Query、标头和凭据。任何登录页面都不得接入业务调试工具。
- 在每次升级后逐端核对正常登录、错误密码、多因素、取消、超时、重复访问、跨账号并发、退出和策略变更。另测恶意来源、链接拦截、浏览器不可达与回调端口被占。公开上线前仍需完成原生实机、完整 Rauthy 功能与身份管理界面、绕过路径和独立复核。
