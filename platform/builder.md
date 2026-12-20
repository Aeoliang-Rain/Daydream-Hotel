# Linux 梦境构建和签名部署

## 升级要求

此版将 HTTP 酒店、签名协调进程和一次性编译进程分离。三者都使用 CI 同一修订的 `hotel` 可执行文件。Linux 业务服务器只安装最终产物，不安装 Git、Rust 工具链、Node.js、仓库工作树或开发依赖。部署工具包附带数据库最小授权和 systemd 配置。生产模板以 Ubuntu 24.04、systemd 255、PostgreSQL 17 为例。

1. 暂停排队并等待在建任务结束，保留已验证的数据库备份和密钥备份。停止旧进程，防止旧签名进程与新队列并行。保留旧公钥和配对私钥以便验证已发布包，单独规划轮换。切勿复用软件发行签名密钥。
2. 从普通酒店进程环境移除 `BUILDER_PRIVATE_FILE`，包括环境文件、容器注入和服务管理器的继承配置。普通酒店检测到该变量将拒绝启动。仅给普通酒店配置 `BUILDER_PUBLIC_KEY`，格式为 32 字节 Ed25519 公钥的无填充 base64url。未启用构建也可保留此公钥验证已有包。
3. 升级酒店并先启动 API，完成数据库迁移。旧的未绑定排队和在建任务转为已阻止，造梦者须复核来源并重新提交。已签名候选和已发布包继续校验原签名。
4. 按下文部署签名及编译进程。三个进程均通过自检后恢复排队。切换版本和回退时同步切换三个进程、权限及数据结构。不要把旧的内联签名配置直接放回新酒店。整机迁移后重新配置密钥、角色授权、来源凭据和服务单元。

## 进程身份与文件

使用普通酒店专属的无登录用户，并为另外两类进程创建不同的系统用户。以下管理命令在已核验的部署工具目录执行。示例中的 `HOTEL_BIN` 应指向独立校验通过的 CI 后端文件，`SEED` 应指向安全离线准备的 32 字节原始 Ed25519 私钥种子。仅在首次安装且对应账号和文件不存在时初始化。

```sh
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin daydream-builder
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin daydream-compiler
install -d -o root -g root -m 0755 /opt/daydream/build
install -o root -g root -m 0755 "$HOTEL_BIN" /opt/daydream/build/hotel
cmp "$HOTEL_BIN" /opt/daydream/build/hotel
install -d -o root -g root -m 0700 /etc/daydream/signer
install -o root -g root -m 0400 "$SEED" /etc/daydream/signer/dream-key
install -o root -g root -m 0644 daydream-compiler.socket daydream-compiler@.service daydream-builder.service /etc/systemd/system/
```

普通酒店和编译用户不得加入签名组。私钥源文件仅 root 可读，systemd 以 `LoadCredential` 只向签名进程提供私有运行时副本。清理部署时的额外种子副本，保留加密的离线恢复材料。禁止将种子、密码和数据库连接串放入命令行、发布包或构建日志。

## 独立数据库角色

连接到已迁移的酒店库。以下 psql 示例使用默认 `public` 架构。自定义架构时同步修改授权目标和连接的搜索路径。全库应只允许受信管理角色创建对象。确认现有账户不依赖 PUBLIC 的建表权限后再按需调整。

```sql
CREATE ROLE daydream_builder LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
\password daydream_builder
GRANT USAGE ON SCHEMA public TO daydream_builder;
\i builder-role.sql
```

如撤销了默认数据库连接权，单独授予该角色连接此酒店数据库的权限。不要授予其他角色成员资格、建表权、旅者身份或业务记录读取权限、上架权、授权策略编辑权。服务启动会拒绝过宽的角色。行锁所需的列级更新权仅对受限的空值列 `builder_lock` 开放。签名进程读取固定来源、版本和必要策略，写入构建状态、原始清单和候选签名。签名进程不能更新大厅生效摘要。

## 签名配置和服务

以 root 创建 `/etc/daydream/builder.env` 并限制为 0600。只放以下设置。酒店、签名进程的实例与公钥必须一致。

- `HOTEL_ID` 和 `BUILDER_PUBLIC_KEY` 使用普通酒店对应值。
- `DATABASE_URL` 使用独立的 `daydream_builder` 登录，使用本机 PostgreSQL 或私有加密隧道。密码经 URL 编码。
- `BUILDER_WORKERS` 限 1 至 4，默认 2。多进程共享数据库时最多同时保留 4 个有效租约。
- 使用受信的额外公开 Git 源时，与普通酒店同步 `PUBLIC_GIT_ORIGIN`。公开 GitHub 无需配置 Forgejo。
- 启用 Forgejo 时，同步 `FORGEJO_ENDPOINT` 和 `FORGEJO_SERVICE_ID`。私仓另配置签名账号专属 `FORGEJO_READERS`，为对应旅者提供与普通酒店一致的个人只读授权并同步撤销。目录 0700，文件 0600。不得共享管理员凭据。不要复制登录、Git 推送、社区、业务数据密钥或 API 环境文件。

```sh
systemd-analyze verify daydream-compiler.socket daydream-compiler@.service daydream-builder.service
systemctl daemon-reload
systemctl enable --now daydream-compiler.socket daydream-builder.service
systemctl is-active daydream-compiler.socket daydream-builder.service
```

编译器只通过受限 Unix 套接字接收一次性任务，每次启动独立用户进程，无网络、数据库配置及密钥，限 20 秒、384 MiB、1 核。它读取最多 768 KiB 的固定提交 `dream.json`，验证执行层组合、模块摘要、导入导出和资源约束，使用宿主相同的 WebAssembly 引擎编译。不会执行仓库代码、安装依赖或调用仓库工作流。造梦者应先用 SDK 打包并提交完整的协议 5 清单和执行层。酒店不接受任意源码构建脚本。Windows 本机开发验证通过清空环境的子进程走同一协议，生产权限验证使用 Linux 部署。

## 上线自检

使用实际普通酒店用户替换下面的 `daydream-api`。确认身份存在、进程无额外特权，再分别核验源文件和运行时副本。下列命令以 root 执行，不输出密钥。

```sh
set -eu
seed=/etc/daydream/signer/dream-key
runtime=/run/credentials/daydream-builder.service/dream-key
test "$(stat -c %s "$seed")" -eq 32
test "$(stat -c %s "$runtime")" -eq 32
for user in daydream-api daydream-compiler
do
  id "$user"
  runuser -u "$user" -- test ! -r "$seed"
  runuser -u "$user" -- test ! -r "$runtime"
  runuser -u "$user" -- test ! -w /run/daydream-build/compiler.sock
done
runuser -u daydream-builder -- test -w /run/daydream-build/compiler.sock
```

确认 `journalctl -u daydream-builder.service` 中出现 `Build coordinator ready`。由独立造梦者提交固定修订，核对来源和摘要，验证未上架候选无法进入大厅。每位造梦者最多拥有 10 个排队或在建任务。通过 `jobs` 获取阶段、尝试次数和本次 `runId`，在造梦空间原任务详情取消，或调用 `cancelBuild(dream, id, runId)`。过期取消不得影响重新排队的任务。来源读取阶段上限 45 秒，编译上限 20 秒，90 秒过期的失联租约最多自动领取 3 次，耗尽后显示超时。排错后重新提交会重新验证资格和来源。每个阶段的凭据只对同一酒店、同一旅者、梦境、来源、修订、本轮尝试及对应快照有效。旧进程、重复结果和换包不能推进当前任务。

对经授权的候选显式执行发布，再从旅者客户端打开。关闭签名服务后，新任务保持排队，旧版继续按已发布记录和签名校验。配置错误或编译服务不可用时先排查服务状态并重新提交，禁止回退到 API 进程加载私钥。

## 可选 Rust 源码构建

默认允许提交 WASM，不安装 Rust 编译节点。酒店后台在梦境编译方式下分别开启或关闭两条路径，造梦空间展示节点状态与构建详情。SDK 的 daydream source DIRECTORY 命令将 local 或 cloud 下带有 Cargo.lock 的 src/lib.rs 及可选 src/bindings.rs 生成源码输入 dream.json。请在专用工作副本操作，该命令会更新 dream.json 和 dream.source.lock.json。只有显式提交并在造梦空间申请构建才进入酒店流水线。禁止直接把源码清单当作可运行的梦境发布。daydream build 保留预编译 WASM 路径。

节点部署、隔离配置、依赖来源、故障诊断与验收见独立的 daydream-rust-node-linux-x64 包内 README.md。BUILDER_RUST_SOCKET 仅配置于签名协调器，绝不向 API 或用户开放。
