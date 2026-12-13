# 自托管部署与恢复

## 构建与来源

使用 Node.js 24、Git SHA-256 工作树、pnpm 12.26.0 和经核验的 Linux amd64 基础镜像。构建前审查全部受控文件和暂存区，确保工作树干净。只从没有实例配置、私钥和运行数据的受审源码构建。模板可以留在 templates，正式发布时 miniapps 必须为空。插件开发和运行目录均独立于正式仓库。

1. 在具有依赖缓存的构建机运行 `pnpm install --frozen-lockfile --offline` 和 `pnpm build`。按需在构建前设置 `VITE_ENABLE_PWA=true`。默认普通 Web 不安装 Service Worker。PWA 只预缓存静态资源，API 禁止导航回退。生产网站不启用原生桥。
2. `apps/api/dist/source.json` 记录版本、许可、索引根树号与归档 SHA-256。归档位于 `corresponding-source/<rootTreeOid>.tar`，只包含受控文件，包含配置示例。用独立的源码目录保存当前版本和需要回滚的版本。任何本地修改都必须重新审查并重新构建。
3. 在 Linux x64 glibc 构建机上使用项目指定的 pnpm 版本，提前备好冻结锁所需的本地 store。运行 `pnpm build:release`。常规路径用 Skopeo 按 `deploy/images.lock.json` 的平台清单摘要执行 `copy --preserve-digests`，然后由 Docker 构建 API、拉取固定摘要的 PostgreSQL 并保存归档。禁止在运行主机现场安装构建依赖。
   - 离线模式将 `RELEASE_IMAGE_DIR` 指向独立目录，包含同一候选生成的 `api.tar` 和 `postgres.tar`（Docker save 格式）以及 `node-dir/`、`postgres-dir/` 两份原始 OCI 输入。每个子目录必须有 `manifest.json`、以摘要十六进制命名的原始 config 和每个 gzip 层 blob。联网备料时分别用 `skopeo --override-os linux --override-arch amd64 copy --preserve-digests docker://docker.io/library/镜像名@清单摘要 dir:子目录`，镜像名为 `node` 与 `postgres`。不能用重新序列化的 JSON 或从 Docker save 反推的清单。
   - 两条路径都先核摘要、描述符、平台和解压层。校验器在空目录用根锁和 API、contracts 包描述离线安装生产依赖，禁用脚本和硬链接导入，仅移除安装器的 `.modules.yaml` 和 `.pnpm-workspace-state-v1.json`。逐层检查路径、类型、链接目标和文件字节，最终以 `application-files.json` 记录预期集合。换版须同步调整 Dockerfile、平台锁和第三方清单。
   - `pnpm check:notices` 对账构建安装，制包同时对账生产安装。制包后在相同离线环境运行 `python3 scripts/test-images.py`，验证正常归档和损坏输入。
4. 交付 `dist-release/` 与相邻的 `corresponding-source/`，保留平台许可和第三方声明。独立核验交付清单摘要，在 dist-release 下运行 `sha256sum -c SHA256SUMS.txt`。核验源码归档与原始树的路径、模式及字节。导入两个镜像并核对 images.json 中的 ID、标签和架构。保持源码归档只读，API 启动前会核对摘要。源码目录不由静态服务器直接提供。

## 初始化实例

使用 Docker Engine 28 或更新版本及 Compose v2。将 .env.example 复制为仅部署账号可读的 .env。配置以下字段。

- `APP_ORIGIN` 是不带尾斜杠的规范 HTTPS 源。将 `APP_RP_ID` 设为该主机或有效父域。TRUSTED_ORIGINS、PASSKEY_ORIGINS 默认仅包含站点源。如需扩展，逐个填写精确来源。禁止通配符。
- `AUTH_CHANNEL_POLICY=cookie_only`。AUTH_SECRET 和 INTERNAL_PROXY_SECRET 各使用独立的至少 32 字节高熵随机值。数据库密码单独生成，在 DATABASE_URL 中使用 URL 编码。生产禁用测试种子。
- 必填 `BOOTSTRAP_ADMIN_USERNAME`。显示名可通过 `BOOTSTRAP_ADMIN_DISPLAY_NAME` 设置，缺省使用用户名。首次空库需提供强引导口令 `BOOTSTRAP_ADMIN_INIT_PASSWORD`，首次登录后清除它并重建 API 容器，保留用户名。用管理员账号签发邀请码。阶段 0 支持 Argon2id 口令和 WebAuthn Passkey，独立 OIDC 与三态注册属于阶段 1 路线。
- 创建 data/uploads 并赋给 UID/GID 1000，创建 data/plugins 并只读挂载。上传上限为 1 至 25 MiB，构建 MAX_UPLOAD_SIZE_MB 与运行时一致。生产保持 ENABLE_API_DOCS=false。服务仅在回环映射 API_LISTEN_PORT，数据库无外部端口。设置数据库、上传和插件卷的磁盘监控、备份与日志轮换。

## HTTPS 网关

在宿主机配置 Nginx 的 mime.types、日志目录、证书和密钥。PLATFORM_ROOT 指向 web-dist 的绝对路径。使用受保护的进程环境加载渲染变量，设置 umask 077。以 1000:1000 执行 `node scripts/preflight.mjs` 检查上传目录和网关参数。执行 `node scripts/render-nginx-conf.mjs` 将标准输出重定向至受限站点配置，作为 http 上下文下的完整 server 引入。配置内含代理密钥，禁止输出到日志。用 `node scripts/render-nginx-conf.mjs --check <配置文件>`、`nginx -t` 校验，确认没有其他转发入口后重载。

反代覆盖客户端 IP、协议、主机和内部代理密钥，删除 Forwarded 与 Via，保留真实 Cookie 和 Origin。API 独立校验代理、来源、请求体和限流。除本机健康探针外，禁止直接连接容器端口。普通页面与 PWA 一律使用同源 Cookie。会话和 Passkey 关联 Cookie 均带 HttpOnly、Secure、SameSite=Strict、Path=/，不设 Domain。注销物理删除会话。只有开发环境提供模拟令牌通道。

运行 `docker compose up -d --pull never`。检查健康状态并通过浏览器登录、注册 Passkey、上传下载、注销。检查 `/api/v1/meta/source` 与其中的相对归档路径，确认匿名访问可以获取当前构建的对应源码。

## 插件与恢复

活动目录为 data/plugins。先在空的可写暂存目录通过 `node scripts/miniapp-cli.mjs build --all` 生成开发清单，核实版本及内容后再按部署者的发布策略装载。增量发布使用 `pnpm miniapp:publish <slug> --dir <活动目录> --expected-registry-sha256 <旧清单摘要>`，首次发布按需指定 --seed-from 指向已审核的有效清单目录。需要签名时只在离线构建机配置 PLUGIN_SIGNING_PRIVATE_KEY_FILE，运行时配置 PLUGIN_SIGNING_PUBLIC_KEY。保留不可变版本目录，回滚时一并核验清单与签名。

备份前冻结写入，停止 API。保存 PostgreSQL 一致性转储、上传卷、活动插件、镜像摘要、同版本源码与配置，密钥单独保管。恢复到隔离环境验证迁移、文件完整性、会话撤销和插件清单后再恢复服务。回退数据库迁移时使用同批数据库及文件快照。
