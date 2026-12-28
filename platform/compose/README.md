# 用 Docker Compose 搭建测试酒店

这是当前平台的默认部署方式。下文面向全新的隔离测试酒店，使用已经发布的 0.3.1-preview Linux x64 和三份 Web 候选包。容器化不会自动迁移旧版数据库。已有 Linux 服务可以继续使用[原生部署与回退](../transfer/deploy/README.md)。正式上线仍需单独验收。

## 首次安装

在仓库根目录执行。需要 Python 3.11 以上、Docker Engine 28 以上的 Linux 容器、BuildKit 和支持 `up --wait` 的 Docker Compose。Windows 可用 Docker Desktop 的 Linux 引擎，命令中的 `python` 在 Linux 上通常写作 `python3`。无需在宿主机安装 Rust、PostgreSQL 或 Node。先用 `docker context show` 确认目标是本机。已有同名项目时先改项目名，勿共用数据卷。

```sh
python -I -B platform/compose/prepare.py --download-preview --candidate
docker compose run --rm --no-deps init
docker compose up -d --wait --wait-timeout 180
python -I -B platform/compose/verify.py
```

第一步只下载固定版本的清单、后端和三份网站。脚本按[已核对的清单摘要](../../docs/releases.md)验证文件，构建上下文仅收录指定文件。镜像构建时再由原生 `release.py` 离线验证归档、版本、通道、提交和产品。所有业务进程复用该本地镜像，无需向镜像仓库推送。基础镜像按摘要固定。首次构建和拉取依赖需要网络。

第二步仅在空卷上执行一次，生成新实例、应用凭据、附件标记、构建私钥和本机测试证书。初始化进程没有网络。重复运行会被拒绝。第三步先启动网关和 PostgreSQL 17，再完成迁移、签名角色授权与服务启动。一次性任务 `grants` 退出码为 0 属于正常状态。第四步核对 TLS、产品、设备文件摘要、访问边界和真实编译回执，不改酒店数据。

## 第一次登录

| 产品 | 本机地址 |
| --- | --- |
| 酒店后台 | [admin.localhost](https://admin.localhost:18445/) |
| 旅者 | [traveler.localhost](https://traveler.localhost:18443/) |
| 造梦空间 | [studio.localhost](https://studio.localhost:18444/) |
| 身份网关 | `https://auth.localhost:18446`，仅从登录跳转进入 |

这四个地址使用同一张仅供本实例使用、有效期 90 天的自签名证书。验证脚本从本机容器读取公有证书并单独验证每个主机名。浏览器不会自动信任它。在自己管理的测试浏览器中核对证书，按本机管理要求为这张证书建立限定信任。不要全局禁用证书检查。可用 `docker compose exec -T edge cat /run/edge/server.crt` 获取公有证书。原生客户端也要求受信的 HTTPS。

1. 初始化只创建测试身份，默认关闭公开注册。要为这家新酒店绑定首名管理员，在私有终端运行 `docker compose exec -T postgres sh /first-operator.sh`。脚本要求登录账号的已验证邮箱和预留的随机 ID 同时匹配。首轮应返回一行，已有管理员或账号冲突时不会覆盖。该用户没有造梦者权限和 Rauthy 管理权。
2. 在自己的私密终端运行下方命令领取 `operator@hotel.test` 的随机初始口令。输出是秘密，只放入密码管理器。首次启动后 24 小时内领取，逾期加密的初始凭据将被清除，已有口令继续有效。独立的 Rauthy 维护账号 `admin@localhost` 使用另一份随机初始口令。它由离线安装程序写入只有身份服务账号可读的私有配置，避免 Rauthy 在首次启动日志里打印口令。确需维护时在私密交互终端执行 `docker compose run --rm --no-deps auth-password`，保管口令并在首次维护时更换。此命令只显示初始值。禁止把输出放入聊天、工单、日志或 Git。
3. 由后台登录，先配置并发布酒店协议和隐私说明，再按[身份说明](../identity.md)开通旅者及造梦者。初始库没有已发布协议时，其他产品会拒绝登录。管理员登录本身不会放开准入。

```sh
docker compose exec -T rauthy /app/rauthy bootstrap get --kind user --id operator@hotel.test --field password --format raw
```

## 运行与隔离

- 使用 `docker compose ps -a` 检查状态。停止使用 `docker compose down`，保留所有命名卷。再次启动只执行 `up` 和 `verify.py`。不要在有价值的实例上添加 `-v` 或清理数据卷。
- 同机并行测试时，在启动前指定独立的 `COMPOSE_PROJECT_NAME` 和四个独立端口 `DDH_TRAVELER_PORT`、`DDH_STUDIO_PORT`、`DDH_ADMIN_PORT`、`DDH_AUTH_PORT`。可写入根目录本机专用的 `.env`，勿覆盖已有配置。默认依次为 18443 至 18446。可另设 `DDH_DOMAIN`，四个子域名需在本机解析到回环。端口与来源会写入凭据、授权客户端及 TLS 配置，初始化后保持不变。每次管理同一实例时使用同一组环境变量。
- 仅 Nginx 向宿主机的 `127.0.0.1` 发布四个 HTTPS 端口。酒店、身份、三个产品、签名及私有依赖共享网关的网络命名空间，因此保持原有回环限制。它们能在该命名空间互相连接，访问控制还依靠独立凭据、数据库角色和各自可见的卷。不要把无关进程加入该网络命名空间。数据库、Rauthy、酒店 RPC 与签名端口均不向宿主发布。
- 签名者使用受限数据库角色。一次性编译进程只接收 Unix 套接字传入的任务，独立用户，无外网或密钥卷，限 1 核、384 MiB 和 20 秒。API 只取得签名公钥。应用容器以非 root 用户运行，根文件系统只读。普通服务启动不会补建附件标记。出现卷错配、缺失或数据库异常时先停写，核对酒店 ID 和备份。
- 请把全部卷视为同一恢复单元。PostgreSQL、附件、身份数据、各角色配置和密钥分卷保存。备份需停写、加密并单独保管密钥。按[恢复说明](../transfer/README.md)在独立环境验证，切勿将初始化口令或签名私钥打入发布包。90 天证书到期前应安排受控换证。当前本地模板没有自动续期或公网入口。

## 可选 Forgejo

默认可从公开 GitHub 获取已固定提交的梦境。若需独立的本机 Forgejo，从**新项目的初始化**开始一直使用两个文件。下面的示例沿用默认端口，如有现有酒店需先设置不同项目名及端口。

```sh
docker compose -f compose.yaml -f platform/compose/forgejo.yaml run --rm --no-deps init
docker compose -f compose.yaml -f platform/compose/forgejo.yaml up -d --wait --wait-timeout 180
```

后续所有命令都要使用相同的文件组合。运行验证脚本前设置环境变量 `COMPOSE_FILE`，值为 `compose.yaml:platform/compose/forgejo.yaml`，Windows 下把分隔符改成分号。该组合为 Forgejo 分配单独数据库、仓库卷和服务 ID。只开放内部回环接口，关闭注册、Actions 和 SSH。默认只读取匿名可读的来源。个人私仓授权、Git 写入和社区界面需要按[可选仓库说明](../forgejo.md)另行配置和验收。新建、替换或恢复仓库时必须核对服务 ID 与仓库数据的对应关系。

## 使用已下载的候选包或升级

把同批原始 `SHA256SUMS`、Linux x64 后端和三份 Web 包放进一个目录。独立核实清单 SHA-256。以下示例使用本版开发候选。离线环境还需提前导入所有固定摘要对应的基础镜像。

```sh
python -I -B platform/compose/prepare.py --source ./incoming --pin 4562c99f25bd7121c45f3ad9ea89472a5a299e936e10968ea69467f454a4d5c8 --channel development --candidate
```

镜像名包含版本和清单摘要前缀。其他批次须先确认代码、数据库结构和配置兼容，再把脚本输出的 `DDH_IMAGE` 写入该项目的环境。停写备份并记录旧镜像 ID、清单和证书摘要。用 `docker compose down` 停止原服务，保留卷，按新配置执行 `up` 和验证，再实测登录、签名与恢复。程序回退不会逆转数据迁移。没有兼容性证据时保持停写，使用已验证的备份恢复。旧 Node 兼容回归单独指定 `docker-compose.legacy.yml` 或 `docker-compose.dev.yml` 与 `legacy-compatibility`，勿复用新版项目名。
