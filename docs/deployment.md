# 自托管部署与恢复

> **历史部署记录**　下文保留旧版 Web 宿主、API、镜像与恢复流程，不能作为 0.3.1 的安装或上线步骤。根目录 `pnpm build` 仅供兼容回归，旧版 `docker-compose.legacy.yml` 与 `docker-compose.dev.yml` 的基础服务需要显式选择 `legacy-compatibility` 配置，Forge 组件保留各自开关。验证 0.3.1 候选时，请首选 [Docker Compose](../platform/compose/README.md)，另见源码仓库中的[平台说明](../platform/README.md)和 [Linux 部署与回退](../platform/transfer/deploy/README.md)。

## 构建与来源

使用 Node.js 24、Git SHA-256 工作树、pnpm 12.26.0 和经核验的 Linux amd64 基础镜像。构建前审查全部受控文件和暂存区，确保工作树干净。只从没有实例配置、私钥和运行数据的受审源码构建。模板可以留在 templates，正式发布时 miniapps 必须为空。插件开发和运行目录均独立于正式仓库。

1. 在具有依赖缓存的构建机运行 `pnpm install --frozen-lockfile --offline` 和 `pnpm build`。按需在构建前设置 `VITE_ENABLE_PWA=true`。默认普通 Web 不安装 Service Worker。PWA 只预缓存静态资源，API 禁止导航回退。生产网站不启用原生桥。
2. `apps/api/dist/source.json` 记录版本、许可、索引根树号与归档 SHA-256。归档位于 `corresponding-source/<rootTreeOid>.tar`，只包含受控文件，包含配置示例。用独立的源码目录保存当前版本和需要回滚的版本。任何本地修改都必须重新审查并重新构建。
3. 在 Linux x64 glibc 构建机上使用项目指定的 pnpm 版本，提前备好冻结锁所需的本地 store。旧版发布命令 `pnpm build:release` 现已默认关闭。当时的常规路径用 Skopeo 按 `deploy/images.lock.json` 的平台清单摘要执行 `copy --preserve-digests`，然后由 Docker 构建 API、拉取固定摘要的 PostgreSQL 和 Rauthy 并保存归档。禁止在运行主机现场安装构建依赖。
   - 离线模式将 `RELEASE_IMAGE_DIR` 指向独立目录，包含同一候选生成的 `api.tar`、`postgres.tar` 和 `rauthy.tar`（Docker save 格式）以及 `node-dir/`、`postgres-dir/` 和 `rauthy-dir/` 三份原始 OCI 输入。每个子目录必须有 `manifest.json`、以摘要十六进制命名的原始 config 和每个 gzip 层 blob。联网备料时分别用 `skopeo --override-os linux --override-arch amd64 copy --preserve-digests docker://docker.io/library/镜像名@清单摘要 dir:子目录`，镜像名为 `node` 与 `postgres`。Rauthy 的输入使用 `docker://ghcr.io/sebadob/rauthy@清单摘要`。不能用重新序列化的 JSON 或从 Docker save 反推的清单。
   - 两条路径都先核摘要、描述符、平台和解压层。校验器在空目录用根锁和 API、contracts 包描述离线安装生产依赖，禁用脚本和硬链接导入，仅移除安装器的 `.modules.yaml` 和 `.pnpm-workspace-state-v1.json`。逐层检查路径、类型、链接目标和文件字节，最终以 `application-files.json` 记录预期集合。换版须同步调整 Dockerfile、平台锁和第三方清单。
   - `pnpm check:notices` 对账构建安装，制包同时对账生产安装。制包后在相同离线环境运行 `python3 scripts/test-images.py`，验证正常归档和损坏输入。
4. 交付 `dist-release/` 与相邻的 `corresponding-source/`，保留平台许可和第三方声明。独立核验交付清单摘要，在 dist-release 下运行 `sha256sum -c SHA256SUMS.txt`。核验源码归档与原始树的路径、模式及字节。导入三个镜像并核对 images.json 中的 ID、标签和架构。保持源码归档只读，API 启动前会核对摘要。源码目录不由静态服务器直接提供。

## 初始化实例

使用 Docker Engine 28 或更新版本及 Compose v2。将 .env.example 复制为仅部署账号可读的 .env。配置以下字段。

- 默认三域部署下 `APP_ORIGIN`、`GIT_ORIGIN`、`AUTH_ORIGIN` 使用三个不同的 HTTPS 主机。`AUTH_HOST` 等于身份服务的主机名。`OIDC_ISSUER_URL` 必须完整保留路径和尾斜杠，例如 `https://auth.example.test/auth/v1/`。固定 `INSTANCE_ID` 为实例 UUID，账日按 `INSTANCE_TIMEZONE` 划分，默认 UTC。显式设置 `SINGLE_ORIGIN_NATIVE=true` 可启用同域单入口原生模式，此时三个公开源相同、服务端使用 `AUTH_INTERNAL_ORIGIN` 与 `GIT_INTERNAL_ORIGIN` 访问内部后端，浏览器 Web 登录与 Cookie 会话被禁止，详见[同域单入口原生部署](same-origin-deployment.md)。
- 数据库、代理、认证、Web 客户端和只读核验器分别使用独立的高熵秘密。将数据库口令按 URL 编码填入连接串。平台与 Rauthy 使用独立 PostgreSQL 17 数据卷及账号。新实例先按 [身份服务初始化](../deploy/rauthy/README.md) 建立身份源和两个客户端。
- 空库启动时提供 `BOOTSTRAP_ADMIN_USERNAME` 与受控的 `BOOTSTRAP_ADMIN_OIDC_SUBJECT`，完成后移除引导主体。旧库升级前先完整备份。`OIDC_SUBJECT_BINDINGS` 是平台用户 UUID 到已核实 OIDC 主体字符串的 JSON 对象，必须逐人提供。升级会清空旧会话、凭据和邀请码。迁移在同一事务内锁定用户表，检查映射覆盖所有用户、无未知用户、主体有效且唯一、存在活动管理员后才清空旧认证数据。前检失败时原表和迁移记录保留，修正后重试。迁移已提交后的引导重试只补做绑定。如需回退整个数据库，停止服务，恢复升级前同批数据库、上传卷和原版应用，在隔离环境核对后再接流量。
- `REGISTRATION_POLICY` 取 `closed`、`invite_only` 或 `open`。仅开放注册时启用 `RAUTHY_OPEN_REGISTRATION`。邀请绑定已在身份源登记的主体，默认 72 小时有效。每台网关设置稳定且唯一的 `API_NODE_ID`。
- 创建 data/uploads 并赋给 UID/GID 1000，创建 data/plugins 并只读挂载。上传上限为 1 至 25 MiB，构建 MAX_UPLOAD_SIZE_MB 与运行时一致。生产保持 ENABLE_API_DOCS=false。服务仅在回环映射 API_LISTEN_PORT，数据库无外部端口。设置数据库、上传和插件卷的磁盘监控、备份与日志轮换。

## HTTPS 网关

在宿主机配置 Nginx 的 mime.types、日志目录、证书和密钥。PLATFORM_ROOT 指向 web-dist 的绝对路径（旧三域模式）。使用受保护的进程环境加载渲染变量，设置 umask 077。以 1000:1000 执行 `node scripts/preflight.mjs` 检查上传目录和网关参数。执行 `node scripts/render-nginx-conf.mjs` 将标准输出重定向至受限站点配置，作为 http 上下文下的完整 server 引入。配置内含代理密钥，禁止输出到日志。用 `node scripts/render-nginx-conf.mjs --check <配置文件>`、`nginx -t` 校验，确认没有其他转发入口后重载。同域单入口模式渲染单站点配置，不提供平台 Web 静态文件，按 `X-Gateway-Route` 请求头将原生请求分别转发到平台、身份和 Git 服务，详见[同域单入口原生部署](same-origin-deployment.md)。

Nginx 模板默认要求请求 `Host` 端口与本地监听端口 `$server_port` 一致，畸形端口返回 `400`、未授权伪造端口返回 `421`。若经由容器端口映射（例如外部 `:8443 -> Nginx :443`）或前置反代/CDN 终结 TLS（例如外部 `https://host:443 -> Nginx :8080`），在渲染与 `--check` 环境中显式设置 `PUBLIC_PORT`（三域模式下也可分别设置 `APP_PUBLIC_PORT`、`AUTH_PUBLIC_PORT`、`GIT_PUBLIC_PORT`）为对外暴露的合法端口（`1..65535`），避免合法流量被误判 `421`，详见 [Nginx 模板说明](../deploy/nginx/README.md)。

反代覆盖客户端 IP、协议、主机和内部代理密钥，删除 Forwarded 与 Via，保留真实 Cookie 和 Origin。API 独立校验代理、来源、请求体和限流。除本机健康探针外，禁止直接连接容器端口。普通页面与 PWA 一律使用同源 Cookie。会话 Cookie 使用 Strict，限时 300 秒的授权事务 Cookie 使用 Lax。两者均带 HttpOnly、Secure、Path=/，不设 Domain。Web 写入要求精确来源和当前会话的 CSRF 校验。Windows 和 Android 在应用内的独立登录窗口完成授权码与 PKCE 流程。客户端只在登录期间监听本机随机端口，凭据由原生宿主保管。

旧版启动记录中的命令为 `docker compose up -d --pull never`。三域部署通过浏览器验证顶层 OIDC 跳转、上传下载与注销。同域部署请在原生客户端验证登录、上传下载与注销。检查 `/api/v1/meta/source` 与其中的相对归档路径，确认匿名访问可以获取当前构建的对应源码。

## 插件与恢复

活动目录为 data/plugins。先在空的可写暂存目录通过 `node scripts/miniapp-cli.mjs build --all` 生成开发清单，核实版本及内容后再按部署者的发布策略装载。增量发布使用 `pnpm miniapp:publish <slug> --dir <活动目录> --expected-registry-sha256 <旧清单摘要>`，首次发布按需指定 --seed-from 指向已审核的有效清单目录。需要签名时只在离线构建机配置 PLUGIN_SIGNING_PRIVATE_KEY_FILE，运行时配置 PLUGIN_SIGNING_PUBLIC_KEY。保留不可变版本目录，回滚时一并核验清单与签名。

备份前冻结写入，停止 API。保存两个 PostgreSQL 库的一致性转储、上传卷、活动插件、镜像摘要、同版本源码与配置，密钥单独保管。恢复到隔离环境验证迁移、文件完整性、会话撤销和插件清单后再恢复服务。回退数据库迁移时使用同批数据库及文件快照。

## 身份域名与端口

两份 Compose 文件均从 `data/rauthy-public.env` 加载三个公开参数。首次引导和 `node scripts/preflight.mjs` 会生成该文件。开发环境或仅变更地址时，在部署根目录先执行 `node --env-file=.env deploy/rauthy/public-url.mjs`，再启动 Compose。勿手工覆盖生成值。`AUTH_HOST` 仅填写主机名，`AUTH_ORIGIN` 使用规范 HTTPS 源，`OIDC_ISSUER_URL` 在该源后追加 `/auth/v1/`。身份代理的内部监听端口独立配置。

| AUTH_ORIGIN | RP_ID | PUB_URL | RP_ORIGIN |
| --- | --- | --- | --- |
| https://auth.example.test | auth.example.test | auth.example.test | https://auth.example.test:443 |
| https://auth.example.test:8443 | auth.example.test | auth.example.test:8443 | https://auth.example.test:8443 |

冷启动后检查发现文档与两种令牌的 issuer 和登记的回调地址。升级已有身份库时，暂停入口流量，等 Rauthy 完成表迁移后运行 `docker compose run --rm rauthy-verifier-grants`，再同步更新核验器和 API，验证后恢复流量。旧版核验器缺少会话计数时，新版 API 会保留待确认状态。

身份库所有者安装三个写入触发器。普通刷新、设备刷新和已绑定主体的非登出会话在写入时对用户行加 `FOR SHARE` 锁，直到事务结束。禁用后只允许匿名会话、登出状态和删除。核验函数在 READ COMMITTED 事务中对三表加 SHARE 锁，等在途写入结束后再次检查禁用状态，统计该主体的两类刷新记录和所有非 `logged_out` 会话。核验角色仅有计数函数执行权。表锁可能等待其他用户的写入，超时后保持停用并重试原请求。

三项均为零后，平台再遍历四种会话状态的全部管理页，最后读回用户禁用状态。等待外部确认和节点应答后重复核验。任何一次无法确认都不保存身份回执。

## 浏览器集成测试

在隔离的 Linux amd64 作业中提供 PostgreSQL 17.12 的空白测试集群、Chrome、Edge、OpenSSL、Nginx、psql 和 Docker。`STARTUP_TEST_URL` 指向 `127.0.0.1` 上的 `startup` 测试库，测试账号须能建库和建角色。执行 `pnpm build` 后运行 `node scripts/test-sessions.mjs` 或 `pnpm test:browser-sandbox`。两条命令都创建临时证书、身份库、测试主体和三主机网关，使用同一组浏览器断言。仅使用一次性集群。在线作业从锁定镜像提取 Rauthy，离线作业可复用 `RELEASE_IMAGE_DIR/rauthy-dir`。默认 HTTPS 端口为 `DAYDREAM_TEST_PORT_BASE + 10`。在允许绑定 443 的隔离网络中设置 `TEST_HTTPS_PORT=443` 可复验默认端口。
