# Rauthy 0.38.3 初始化

默认部署中平台、代码托管与身份服务各自使用独立 HTTPS 主机，证书应覆盖三个主机。显式开启 `SINGLE_ORIGIN_NATIVE=true` 时，三个公开源可共用一个 HTTPS 主机并由网关按路由请求头分流；身份服务的 `AUTH_ORIGIN` 等于共同源，`OIDC_ISSUER_URL` 为其后追加 `/auth/v1/`，内部后端源为 `AUTH_INTERNAL_ORIGIN`。平台和客户端的 issuer 必须与发现文档逐字一致，保留 `/auth/v1/`。先核对 `deploy/images.lock.json` 中的架构、清单、配置和各层，再导入离线归档。

## 首次启动

1. 用安全的秘密管理工具载入部署变量。分别生成 64 位随机字母数字串作为 Web 客户端密钥、管理 API 密钥和一次性策略密钥。两种 API 凭据格式为名称、美元符号和 64 位密钥。在 Compose 环境文件中使用单引号以保留美元符号。平台受鉴权内省使用 `daydream-web` 的机密客户端凭据，原生客户端是公共客户端。核验器的 Bearer 密钥独立随机生成，至少 32 字节。
2. 配置独立 PostgreSQL 17 数据目录和三个不同的数据库口令。Rauthy 加密密钥使用标识、斜线和 32 字节密钥的 Base64 编码，活动标识与之对应。分别设置集群内部秘密。将 `RAUTHY_TRUSTED_PROXY` 限定在受控身份代理地址范围。内网的身份服务端口禁止从宿主机直接发布。
3. 在部署根目录运行 `node deploy/rauthy/bootstrap.mjs`。该命令以独占方式写入 `data/identity-bootstrap`。让容器内 UID 10001 可读取其内容并可写 `data/identity-cache`。保持引导文件私有，切勿将数据目录纳入源码或构建上下文。首次启动 Rauthy 时通过受保护的运维通道设置并保管其管理员凭据。
4. 先运行 `docker compose up -d rauthy rauthy-verifier-grants rauthy-revocation-verifier`，等待迁移完成。在持有临时策略凭据的运维终端执行 `docker compose run --rm -e RAUTHY_POLICY_KEY rauthy-password-guard --install-policy`。该命令只在初始化时使用 Secrets 更新权限。独立入口按 15 至 128 个 Unicode 码点检查新口令，原样保留空格和非 BMP 字符，按整串核对弱口令。Rauthy 0.38.3 后端按 UTF-8 字节计数，故其字节限制设为 15 至 512。开启身份入口并从 Rauthy 管理界面撤销临时策略密钥，再清除环境中的临时凭据和引导目录内的明文文件。已初始化的实例无需重新生成引导文件。
5. 核对两个客户端仅允许 S256 和登记的回调。Windows 用无端口的回环登记，授权与兑换使用同一随机端口。Android 在平台主机发布与正式包及签名指纹相符的 Digital Asset Links，在系统确认链接验证成功后使用 `/.well-known/daydream-native-oidc/callback`。禁止以自定义 URI 作为回退。
6. 在身份源确认首位管理员的稳定主体或旧库逐人绑定清单。配置好平台后运行 `docker compose up -d --pull never`。部署多节点时为每个 API 设置唯一持久节点 ID。启动前确认网关能正确路由三个主机（同域模式确认 `auth` 路由值与 `/auth/v1/` 路径规则、浏览器授权跳转和 127.0.0.1 随机端口回环回调），且仅身份入口可访问 Rauthy 用户接口。

## 撤权与恢复

核验服务以非特权 node 用户复用 API 镜像中的 PostgreSQL 驱动，只挂载核验程序，既不载入平台代码也不接收平台数据库配置。`auth` 内网 9091 端口不得转发。身份数据库只接入独立的 `rauthy-store` 网络，核验器以只读挂载的 Unix 套接字和 SCRAM 密码访问它。`rauthy_revocation_ro` 仅能调用受限聚合函数。身份数据库升级后重跑 `rauthy-verifier-grants` 并核对底表权限。

停用先提交平台禁用及撤权单，再独立确认身份源、节点及代码托管回执。出现 503 时保持停用，修复故障后重试原接口。禁止手改纪元、回执或通过清除同意记录核验令牌。备份时同步保护身份数据库、加密密钥、平台数据库与上传文件。恢复到隔离环境后逐项复核主体绑定及会话撤销。

## 身份域名与端口

两份 Compose 文件均从 `data/rauthy-public.env` 加载三个公开参数。首次引导和 `node scripts/preflight.mjs` 会生成该文件。开发环境或仅变更地址时，在部署根目录先执行 `node --env-file=.env deploy/rauthy/public-url.mjs`，再启动 Compose。勿手工覆盖生成值。`AUTH_HOST` 仅填写主机名，`AUTH_ORIGIN` 使用规范 HTTPS 源，`OIDC_ISSUER_URL` 在该源后追加 `/auth/v1/`；同域模式使用共同公开源时上述规则不变。身份代理的内部监听端口独立配置。

| AUTH_ORIGIN | RP_ID | PUB_URL | RP_ORIGIN |
| --- | --- | --- | --- |
| https://auth.example.test | auth.example.test | auth.example.test | https://auth.example.test:443 |
| https://auth.example.test:8443 | auth.example.test | auth.example.test:8443 | https://auth.example.test:8443 |

冷启动后检查发现文档与两种令牌的 issuer 和登记的回调地址。升级已有身份库时，暂停入口流量，等 Rauthy 完成表迁移后运行 `docker compose run --rm rauthy-verifier-grants`，再同步更新核验器和 API，验证后恢复流量。旧版核验器缺少会话计数时，新版 API 会保留待确认状态。

身份库所有者安装三个写入触发器。普通刷新、设备刷新和已绑定主体的非登出会话在写入时对用户行加 `FOR SHARE` 锁，直到事务结束。禁用后只允许匿名会话、登出状态和删除。核验函数在 READ COMMITTED 事务中对三表加 SHARE 锁，等在途写入结束后再次检查禁用状态，统计该主体的两类刷新记录和所有非 `logged_out` 会话。核验角色仅有计数函数执行权。表锁可能等待其他用户的写入，超时后保持停用并重试原请求。

三项均为零后，平台再遍历四种会话状态的全部管理页，最后读回用户禁用状态。等待外部确认和节点应答后重复核验。任何一次无法确认都不保存身份回执。
