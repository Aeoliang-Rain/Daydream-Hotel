# 白日梦酒店平台

`platform/` 包含酒店云服务、身份网关、三款产品服务、原生客户端与梦境 SDK。[客户端界面](../apps/web/v2/)与[浏览器本地后端](../apps/web/v2/browser/)位于 `apps/web/v2/`。软件、预览通道、SDK 及协议取值见 [release.json](release.json)。构建候选仅供隔离测试。

| 需要做什么 | 阅读入口 |
| --- | --- |
| 使用酒店 | [原生客户端](#原生客户端) · [网站与账号](#网站与账号) · [邀请预填](connection-invites.md) · [窗口与快捷方式](#宿主窗口和快捷方式) |
| 编写梦境 | [独立项目](#创建与构建梦境) · [基础模板](templates/README.md) · [SDK](sdk/README.md) · [业务请求](sdk/business.md) · [云函数](functions.md) |
| 开发客户端 | [运行职责](#运行职责) · [源码构建](#从源码构建) · [临时身份预览](#临时身份预览) · [多端调试](../apps/web/v2/EnvironmentPreview.md) |
| 运行酒店 | [Docker Compose](compose/README.md) · [Linux 原生部署](transfer/deploy/README.md) · [身份网关](identity.md) · [构建与签名](builder.md) |
| 检查候选 | [验证入口](#验证入口) · [验收指南](acceptance.md) · [持续集成](ci.md) · [版本规则](versions.md) · [发布流程](../docs/releases.md) |

本页也随 Linux 后端包分发。离线阅读时先查看 `BUILD` 中的提交、通道、版本和候选状态。包内附 `release.json`、`versions.md`、`identity.md`、`native-tunnel.conf`、`forgejo.md`、`storage.md`、`functions.md`、`records.md`、`transfer.md`、`studio-data.md`、`recovery.md` 和身份及仓库服务的表结构清单。Linux 部署工具包另附 `README.md` 和 `builder.md`。包内文档可离线互查。仅在源码中提供的资料会标注对应提交的链接或仓库内路径。下文带 `platform/` 的命令从仓库根目录执行。

## 运行职责

| 酒店一侧 | 梦境一侧 | 职责 |
| --- | --- | --- |
| 酒店前端，含宿主 | 梦境前端 | 提供窗口、输入与展示环境。梦境页面表达用户意图，展示收到的结果 |
| 酒店本地后端 | 梦境本地后端 | 运行获准的本地模块。梦境模块决定业务操作、输入与展示内容。酒店本地后端核验本次实际执行的模块和请求，检查本机权限，按需转发 |
| 酒店云后端 | 梦境云后端 | 核对实例、产品、旅者、签名包、授权、数据代次和额度。按声明执行受限云函数并管理共享数据 |

宿主与酒店本地后端承担不同的信任职责。当前页面、清单依赖和包摘要可以帮助选择模块，无法单独证明模块发起了某次操作。例如读取日记时，梦境本地后端可以决定把全文原样交给前端展示。酒店本地后端核验调用来源，酒店云后端对云端读取另行鉴权。详情见[业务调用与身份依据](sdk/business.md)。

| 运行方式 | 酒店本地后端的位置 | 设备和数据边界 |
| --- | --- | --- |
| 原生应用 | 随 Windows 或 Android 应用在本机运行 | 由本机服务、系统授权和对应账号的数据区共同约束 |
| 真正的 Web | 与前端同一浏览器中的独立 Worker | 浏览器执行本地模块，按站点、酒店及旅者隔离本地数据。受保护的云请求还需核验本次 Worker 与账号 |
| 兼容性 Web | 站点服务器上的受限服务，浏览器远程连接 | 运营者先开放能力，旅者在允许范围内授权。设备操作仍在浏览器执行，服务器不能代取旅者设备数据 |

两种 Web 都可选择酒店自带站点或独立通用站点。自带站点固定本酒店，通用站点只允许访问运营者登记的酒店。原生与两种 Web 通过对应的产品入口连接酒店。`traveler`、`studio`、`admin` 分别处理本产品的访问、会话和转发。不要把产品服务持有的 `CLIENT_KEY` 或身份服务凭据发给终端。

`hotel` 使用 Rust，负责成员、目录、版本、签名核验、授权、记录与恢复点。PostgreSQL 管理结构化数据和文件引用，文件正文另存[本地卷或 S3 兼容存储](storage.md)。`identity` 提供独立登录、注册、恢复、回调与[身份管理](identity-management.md)。Rauthy 和可选的 Forgejo 保持私有。`hotel builder`、`hotel compiler` 分别处理签名和受限编译。`hotel-transfer` 只执行明确授权的备份、核验和接管任务。

## 部署与回退

默认使用[仓库根目录的 Docker Compose](compose/README.md)。先在受控环境核实 CI 构建的后端和选定网站包，默认只发布一个回环 HTTPS 入口，原生使用外置登录，网站关闭。按需设置单域名分流、内置认证与每个产品的网站。请另查[证书与网关配置](compose/README.md#证书)，保持酒店、数据库、身份提供方、代码服务与签名服务的内部端口私有。

Linux 原生部署按[部署工具指南](transfer/deploy/README.md)操作。业务服务器只部署最终产物和运行配置。

1. **选取同批文件。** Linux x86_64 使用 Python 3.11 以上和 PostgreSQL 17。按 `development` 或 `stable` 选择 Linux 后端，配同一提交的部署工具。开发后端配 `0.3.1-preview` 网站，稳定通道配 `0.3.1` 网站。
2. **先核验再启用。** 独立核实 `SHA256SUMS` 的摘要，使用 `release.py` 的 `stage`、`verify`、`activate` 和 `run`。候选包暂存和切换时显式传入 `--candidate`。`stage` 只展开和核验。
3. **按进程配置。** 先准备数据库、身份提供方和存储，再配置酒店、身份网关、所需产品以及[签名服务](builder.md)。检查 `/health` 的通道与修订、`/ready` 的酒店编号、登录回调和实际业务请求。
4. **先验证恢复。** 计划切换前先停写，保留同一时点的数据库、文件卷、运行产物和独立恢复材料。直接切换限同软件版本与同发布状态。`rollback` 只切换程序指针。新站收到写入或权限发生变化时，保持隔离，核对最新状态后再决定切回。只允许一处可写。

### 隔离实例配置

下面是手工搭建时需要对照的设置。仅调试界面可直接使用[临时身份预览](#临时身份预览)。Compose 由初始化程序建立独立的实例材料，不要重复初始化已有卷。

- 给 `hotel` 设置 `DATABASE_URL`、新的 `HOTEL_ID` 和所需产品各自的 `KEY_TRAVELER`、`KEY_STUDIO`、`KEY_ADMIN`。各产品使用独立随机密钥，至少配置一个。重启时保留该酒店编号。按[存储配置](storage.md)准备本实例专用卷。按[开通旅者身份](identity.md#开通旅者身份)绑定身份和产品资格。
- `HOTEL_VISIT_KEY` 用于身份网关与酒店核实本次登录选择。`HOTEL_SYNC_KEY` 仅由 `hotel` 用于封装云端隐私对象的自动同步密钥。两者各自使用独立的 32 字节随机值，以无填充 Base64URL 编码。不得与数据、产品、签名或 TLS 密钥复用。以受保护的凭据设施注入，排除在备份清单、普通日志、前端及构建环境之外。
- 缺少 `HOTEL_SYNC_KEY` 时酒店仍可启动，自动同步不可用。常规轮换前暂停同步写入并按[身份配置](identity.md)撤销活动封装。同版异机恢复在提交事务内撤销源端封装，目标端另行生成新密钥，再登录并核验同步。请查[接管复验](transfer/README.md#内部恢复点与接管复验)。
- 按产品分别配置 `CLIENT_KEY`、`HOTEL_ID`、私有 `HOTEL_ENTRY` 和[身份网关](identity.md#最小部署)。原生端登记 `OIDC_NATIVE_CLIENT` 与可变回环端口的 `/client/callback`。Web 另配置 `OIDC_CLIENT`，确保公开 HTTPS 来源、路径前缀与产品回调在两端完全匹配。令牌与公钥服务仅经受控路径访问。
- Linux 原生服务使用 `HOTEL_BIND` 绑定回环。常用端口为 `hotel` 的 4920、旅者 4931、造梦空间 4932、后台 4933。前置代理必须保留合法的路由和升级请求，限制请求速率和大小，避免记录查询串、凭据、Cookie、授权回调与正文。托管网站时按 `PUBLIC_PATH` 剥离精确前缀。

## 原生客户端

Windows x64 有三款产品。每个产品和通道分别提供 NSIS 的 EXE 与 Windows Installer 的 MSI，选一种安装格式。更新时关闭应用，核对同产品、通道和格式的安装版本。Android ARM64 提供旅者和后台，核对包名、证书和递增的 `versionCode`。CI 安装器及 APK 是未签名的候选原件。下载和分发前查[签名与安装规则](versions.md#产物与签名核验)。手动里程碑生成的回环测试程序与模拟器包单独保管。

Windows 应用需要 Edge，启动后本机 Rust 服务监听随机回环端口。Android 随包运行本地服务。账号资料按产品和通道隔离，分别借助 Windows DPAPI 或 Android Keystore 保护。首次启动默认选择最早保留的账号，可在账号管理器调整。桌面后端已运行时，再次启动打开账号管理器。关闭最后一个窗口可选择留在托盘或完全退出。

常规部署先填写服务入口 URL。高级连接按账号分别设置代理、请求头和路由 Cookie。可用[连接邀请](connection-invites.md)预填，核对后再连接。原生内置方式通过 `NATIVE_IDENTITY_TRANSPORT=tunnel` 和独立身份 TLS 处理登录与云端授权。Android 使用独立认证进程与 WebView 配置，需支持代理覆盖。系统浏览器不能自动沿用应用内路由。内置或外置方式失败时，不得擅自改用另一种方式。详见[内置登录和单域名配置](identity.md)。

## 网站与账号

网站按产品显式启用。Linux 原生服务需 `ENABLE_WEB=1`、配套 `WEB_ROOT`、`PUBLIC_ORIGIN` 和准确回调。`WEB_RUNTIME` 选择 `browser` 或 `compatibility`，`WEB_SITE` 选择 `hotel` 或 `universal`。兼容性 Web 调整的是站点到酒店的账号连接。真正的 Web 由浏览器本地后端管理账号与运行状态，受浏览器限制的选路经受控通道处理。两者均受站点准入限制。

常规模式隔离业务与认证来源。共用单个公开 HTTPS 域名时另按[单域名隔离容器](web-container/README.md#单域名隔离容器)核对受信扩展、产品路径和 Cookie 隔离。仅更换路径不足以保证隔离。上线前用同一账号的实际连接完成探测、内置登录、云端授权、回调、本地确认和业务访问，再切号复验。

同一浏览器会话组一次只使用一个活动账号。切号、恢复标签页或重新获得焦点后先读取 `me`。后续请求用会话 Cookie 和 `X-Daydream-Context` 核对当前账号。添加、切换、移除或退出账号后重新读取。切换前先保留草稿。过期页面应收到 `ACCOUNT_CHANGED` 或 `SIGNED_OUT`，不得把原写入转给新账号。记住账号和保持登录分别确认。站点进程重启可能丢失其内存会话，设备本地保存的资料另按保留策略管理。参见[Web 站点与独立确认](web-container/README.md)。

## 从源码构建

本地调试使用 Node.js 24、根 `package.json` 指定的 pnpm、Rust 1.100.1 及系统编译工具。以下以 Linux x86_64 的 Bash 为例，从仓库根目录运行。设备脚本安装 `wasm32-unknown-unknown` 目标、核验固定版本的 wasm-bindgen 并生成 `platform/device/dist/device/`。首次构建需要相应依赖来源。

```sh
pnpm install --frozen-lockfile
pnpm build:sdk
export RUSTUP_TOOLCHAIN=1.100.1
export CARGO_TARGET_DIR="$PWD/platform/target"
export RUNNER_TEMP="$(mktemp -d)"
bash platform/device/build.sh
pnpm typecheck
cargo build --locked --manifest-path platform/Cargo.toml --bins
```

调试程序输出到 `platform/target/debug/`。自定义 `CARGO_TARGET_DIR` 时同步调整后面的路径。只修改界面时先安装依赖并编译 SDK，再运行 `pnpm dev`。登录需要所选产品服务，设备功能需要上面的设备模块。生成旅者静态资源可运行下列命令，切换 `VITE_PRODUCT` 可分别生成造梦空间和后台。

```sh
VITE_PRODUCT=traveler VITE_BUILD_VERSION=0.3.1 pnpm build
```

根目录 `pnpm build` 编译 SDK、检查类型并构建指定产品的 Web 界面。完整候选由 [ci.sh](ci.sh) 和 [native.sh](native.sh) 在受控构建环境生成，包含额外的产品、通道、设备、依赖、许可与摘要检查。

## 临时身份预览

仅使用可丢弃的回环 PostgreSQL 17 测试库。通过本机受保护环境设置 `TEST_DATABASE_URL`，连接串需含测试用户、`127.0.0.1`、显式端口和库名 `daydream_test`，不带查询参数。与普通实例的 `DATABASE_URL` 分开。禁止使用真实账号、生产身份或生产资料。

```sh
node platform/verify.mjs platform/target/debug --preview traveler
```

可将 `traveler` 换为 `studio` 或 `admin`。脚本在独立数据库模式准备集成环境，再启动本机 Vite。看到 `TEST ISSUER` 后，使用专用浏览器配置访问 [测试入口](http://127.0.0.1:5173/) 和[调试画布](http://127.0.0.1:5173/lab.html)。测试身份会自动完成认证，服务仅供本机使用。按回车停止，按测试安排回收临时库和专用目录。

画布载入实际应用。可模拟布局、输入提示、密度、窗口、安全区、尺寸与缩放，模拟操作不会创造硬件或授予权限。切换主题、调整尺寸或热更新样式后核对草稿、焦点、账号和运行实例。真实独立窗口与设备输入另测。详见[多端调试](../apps/web/v2/EnvironmentPreview.md)。

使用真实隔离身份服务时，为产品和身份网关分别登记 HTTPS 测试来源。按 [Vite 配置](../apps/web/v2/vite.config.mjs)设置 `VITE_PRODUCT`、以 `.test` 或 `.localhost` 结尾的 `DDH_UI_HOST`、`DDH_UI_KEY`、`DDH_UI_CERT`、`DDH_UI_PORT` 与 `DDH_CLIENT_PORT`。私钥保存在仓库外，不得写入 `VITE_` 变量。`DDH_UI_BIND` 默认 `127.0.0.1`，也可使用 `127.0.0.2`。`/client` 和 `/index.html-runtime/` 转发到指定回环产品服务。测试站点不要对外开放。

## 创建与构建梦境

在独立目录安装打包的公开 SDK。以下命令创建 `MyDream`。也可以单独解压 `daydream-templates-0.1.0.zip`，跳过 `init`，将项目目录改为 `manual`、`notes` 或 `points`。模板与 SDK 各自有[版本记录](templates/release.json)。

```sh
npm install --ignore-scripts ./daydream-sdk-0.5.1.tgz
npx --no-install daydream init MyDream
npx --no-install daydream check MyDream
npx --no-install daydream build MyDream
npx --no-install daydream verify MyDream
```

- `manifest.json` 声明页面、依赖接口、运行条件、动作和资源。前端可从 `@daydream/sdk/guest` 静态导入公开接口，项目内按层引用同层或 `shared` 下的模块。构建工具不执行项目安装脚本。
- `dream.json` 保存发布包，`dream.lock.json` 记录编译器、输入与组合摘要。`verify` 核对本地包与锁文件。提交前检查源文件、清单和两个生成文件。预编译包的签名本身不能证明公开源码产生了相同字节。
- 前端在独立 QuickJS 工作线程中运行。`view` 返回标题、正文与动作，`interact` 接收交互，`receive` 处理本地模块交付的结果。前端没有直接访问 DOM、网络或系统文件的接口。当前[前端执行器](../apps/web/v2/program.worker.ts)采用 8 MiB 堆、256 KiB 栈、每次调用 150 ms 中断预算及外层超时。
- [本地业务规则](sdk/business.md)或 WASM 模块决定受保护请求。模块执行、设备访问、云函数、后台任务和隐私分别核准。云端执行代码保留在酒店，旅者只接收云模块描述与摘要。
- Windows 造梦空间可选择运行包与锁文件进行隔离预览。调试使用临时数据，按真实运行环境另行核验。开发工具、CLI、MCP 和官方 Agent Skill 的可用操作见[造梦工具](sdk/studio.md)。读取代码、获准操作工具、构建和上架分别授权。

### 固定来源与独立签名

公开 Git 来源和可选私有 Forgejo 的准入规则见[代码来源](forgejo.md)。在造梦空间指定仓库及完整修订，按需走私库审批。独立的签名协调器使用受限数据库角色和签名凭据。业务进程只接收构建公钥。Linux 一次性编译器经私有 Unix 套接字接收任务，禁止加载酒店密钥或执行仓库构建脚本。见[构建服务部署](builder.md)。

Rust 层可提交预编译 WASM。若酒店开放源码构建，在独立项目副本执行 `daydream source DIRECTORY`，检查生成的 `dream.json` 与 `dream.source.lock.json`。包内包含源码，仓库读者可以查看。受控构建仅接受指定层的 `src/lib.rs`、可选 `src/bindings.rs` 与锁定依赖。详见 [Windows 工具包](rust-node/Windows.md)及[独立编译节点](rust-node/README.md)。

每名造梦者最多有 10 个排队或在建任务。`jobs` 返回运行编号、尝试次数、阶段和结果。可在造梦空间取消任务。失联租约 90 秒到期，每轮最多领取 3 次。重新提交时复核来源与权限。构建完成后，造梦者仍需核对候选、权限、用途、条款和影响，明确执行上架。

### 模板、源码和测试样本

[基础模板](templates/README.md)单独打包。`manual` 提供无需权限的计数器，`notes` 通过本地 WASM 操作列表，`points` 通过签名规则请求云函数。`daydream-guest-0.5.1.zip` 包含公开 Rust SDK 及 `docs/compute.md`、`docs/capture.md`。教学项目在独立示例仓库维护，正式应用各自建仓。

用模板包重编译本地模块时，在解压目录使用 Rust 1.100.1。若已自定义 Cargo 输出目录，请调整复制路径。

```sh
rustup target add wasm32-unknown-unknown
cargo build --manifest-path notes/local/Cargo.toml --locked --target wasm32-unknown-unknown --release
cp notes/local/target/wasm32-unknown-unknown/release/field_notes.wasm notes/local/notes.wasm
npx --no-install daydream build notes
npx --no-install daydream verify notes
```

核心仓的[协议测试样本](fixtures/README.md)只用于合约与隔离验证。[模板打包脚本](templates/package.py)在新目录中使用已安装的公开 SDK 检查、构建并核验模板。[Rust SDK 打包脚本](guest-kit.py)用独立目录比较 WASM、运行包和锁文件。完整示例及正式应用的构建、签名、上架与实际使用需在各自项目另验。

### 本地计算与媒体

[设备计算](sdk/compute.md)按动作和模块核验声明。当前 [Rust 执行器](device_runtime.rs)对单个 WASM 模块限制为 384 KiB、线性内存 1 至 16 MiB、每次调用 200 万燃料单位。每次调用使用新的线性内存，只保留通过校验的显式状态。每条通道保存最近 32 个成功结果，更早的已完成请求拒绝重放，累计 8192 个成功请求后需重新连接。并发和驻留额度还受具体运行环境限制。

旅者选择媒体文件，梦境本地模块按许可请求播放或暂停。获准的前端可从环境快照查看 `playback.playing` 和 `playback.plays`，分别表示实际播放状态和本次运行中开始播放的次数。解码失败不计次。切换界面时复查音频与模块状态，避免自动恢复暂停的播放。后台播放、持续采集和设备文件访问分别申请。

## 数据、策略与额度

[受管数据](records.md)区分 KV、表、附件与隐私资源。新表默认采用严格结构与本人读写。四档表权限为本人读写、全员读本人改、全员只读和仅管理端。普通成员不得修改或删除他人的记录。结构模式与共享范围分开检查。云函数默认关闭，启用后默认仍禁止对外联网。按调用者权限执行，额外表操作需单独声明并获准。详见[函数与授权](functions.md)。

酒店后台管理实例范围，造梦空间管理本梦境的规则及获准委派。可用 `@daydream/sdk/client` 或 `@daydream/sdk/developer` 的 `manage(transport, dreamId?)` 读取和修改策略。先调用 `get()` 核对修订，过期则重新读取并确认。实例和梦境两层都要允许。强制禁止优先，普通规则按个人、角色与组、默认依次判断，同级冲突取禁止。已有授权无法覆盖当前拒绝。

`sdk.capabilities()` 可查询可用能力和限制原因。`sdk.env.getLimits()` 返回可用额度，实际操作时重新核对。`recordBytes` 限制单条值，`storageBytes` 与 `remainingBytes` 反映共享存储约束。按全酒店、旅者、梦境和梦境内成员分别扣除用量与有效预留，取最紧限制。调低上限保留已提交内容。物理卷、历史记录及设备空间另查。参见[策略与额度](src/control/README.md)。

## 离线运行

梦境省略 `requirements.offline` 或选择 `online` 时需要联网。`verified` 接受酒店规定的复验期，默认自上次成功联网核验对应账号、梦境和版本起七天。`unlimited` 仅在酒店明确允许时可用。强制更新截止可缩短有效期。离线启动、目录刷新或网络恢复本身不会续期。到期保留本地数据，待联网验证通过。断网时无法即时得知撤销，敏感操作应要求在线。

- 原生旅者端按保留账号、本机数据与登录状态的要求授权下载。`requirements.localState` 指定本机库。本地写入不会自动上传。移除运行包和清理本机数据分别处理。普通云端 KV 的[缓存读取权](sdk/record-cache.md)另有范围和期限。
- 真正的 Web 由浏览器内的酒店本地后端核验运行包、账号和离线状态。依赖当前浏览器的存储、设备密钥及离线资源。清除站点数据或更换浏览器配置可能失去访问能力，应在目标浏览器实测下载、断网、重启及重连。
- 兼容性 Web 只允许明确声明 `temporaryState: true`、在线运行且满足[本地状态限制](sdk/business.md)的项目使用获准的临时普通数据。账号切换、退出或会话结束后不保留。需要持久本地库、本机隐私对象或离线执行的梦境不能改用服务器临时存储。

环境快照的 `deviceOnline` 表示设备联网状态，`hotelReachable` 表示最近已知的酒店连接结果，未知时可省略。保存表单时先核对当前修订，确认写入成功后再清空输入。重连后重新核对版本、授权、数据代次与冲突，不自动重复有副作用的请求。

## 宿主窗口和快捷方式

[客户端目录、窗口与验证](client-surfaces.md) 介绍收藏与榜单分页、按编号查询、手机梦境方向、跨端分类及三款产品的界面测试。

旅者端切换窗口时在同一个运行实例中保留草稿、滚动位置和 SDK 订阅。桌面端可以拖动分隔线、切换全屏、将两个梦境并排显示，或将标签拖出标签栏。键盘操作可使用“弹出为独立窗口”。关闭独立系统窗口或点“合并到主窗口”会将梦境放回酒店。胶囊中的“关闭梦境”会结束运行。关闭酒店会结束附属窗口，请先保存。浏览器阻止弹窗时原窗口仍可使用，浏览器和操作系统可能限制应用主动抢占焦点。

手机全屏显示梦境。平板在横屏时优先分栏，竖屏时优先全屏。空间不足时保留运行状态，仍可通过右上角的胶囊退出。每个梦境按内容区的实际宽高重排。SDK 的 `getEnvSnapshot()` 和 `subscribeEnv()` 返回真实及生效环境。尺寸与胶囊坐标使用梦境容器的 CSS 像素，原点为左上角。触控笔在首次真实笔输入后识别。

- 原生 Windows 端创建快捷方式需要在系统提示中确认。客户端通过 [Windows Shell](https://learn.microsoft.com/en-us/windows/win32/shell/links) 写入桌面，目录已有同名文件会中止。目标为本机安装程序所在目录里的客户端可执行文件。参数仅含梦境 UUID 与账号匹配摘要。启动通知仅请求聚焦，接收窗口用现有会话向酒店复查。
- 网页桌面端可以下载 Windows 网址快捷方式，地址指向酒店根路径，片段中有梦境 UUID 和账号匹配摘要。文件可透露酒店地址并关联同一账号，请妥善保管。使用已登录该酒店的浏览器打开。跨标签协调使用同源 [Web Locks](https://developer.mozilla.org/en-US/docs/Web/API/Web_Locks_API) 和 BroadcastChannel。浏览器配置文件之间、浏览器与原生程序之间分别运行。
- 快捷方式不保存密码、会话、访问令牌和授权。需要重新登录时，先连接对应的酒店并核对旅者。未授权时从详情页确认。撤权、下架、签名检查失败和强制更新均不能借快捷方式绕过。Android 在支持的启动器中请求添加到桌面，由系统确认。启动请求用 Android Keystore 密封酒店与旅者的摘要和梦境编号，冷启动与已打开应用都先核对当前账号、上架和授权状态。
- 在本机调试画布中可强制切换宿主窗口、输入、密度、布局和安全区。选择“顶部与手势区”可以复现手机顶部留白和底部手势区。模拟状态不增加权限。选择“自动”和桌面布局可测试实际弹窗。

## 登录选项与隐私确认

云端和本地分别确认。身份服务在独立可信页面提供个人、临时、无痕、脚本（含 AI）、自定义五种预设，列出本产品可申请的云端选项。认证后在独立本地设置页核对账号保留方式和本机权限。未完成确认前不启用业务会话。

脚本预设只推荐勾选普通本机能力，包括通知、后台运行、前台摄像、前台麦克风、单次定位和剪贴板写入。调整后按用户实际选择执行。所有预设的高风险项和云端、本地隐私读取默认关闭。未勾选表示本次未预允许，必要时按需询问。登录预允许仅限该产品的本次交互登录，可分别撤回。登录、设备管理、权限管理与强制本人验证仍需本人操作。

本地隐私由酒店本地后端判断，云端隐私由酒店云后端判断。云端确认默认使用独立可信来源。仅当酒店允许且本次使用内置方式时，才可在隔离的内置认证环境确认。单次确认限一次逻辑读取，单运行确认跟随该前端实例。长期选择可撤销，升级、用途扩大和跨代次回档需重审。加强保护区的解锁期限另按[本机验证规则](sdk/verification.md)处理。

## 加密会话与附件

酒店使用 `/v2` 的 MLS 控制面处理设备密钥包、建组、提交、欢迎消息和确认。`mlsPublishKeyPackages`、`mlsClaimKeyPackage`、`mlsCreateGroup`、`mlsSubmitCommit`、`mlsFetchCommits`、`mlsFetchWelcomes` 和 `mlsAckWelcome` 分别处理对应步骤。[设备模块](device/README.md)负责设备密钥状态。遇到 `MLS_EPOCH_CONFLICT` 时复核当前代次与提交记录。设备私钥不进入酒店备份，也不得交给兼容性 Web 的远端本地后端。

梦境本地模块声明所需的加密操作并发起业务请求。酒店本地后端核对调用身份，酒店服务端另行核对酒店、旅者、已签名包、模块、设备与会话范围。酒店前端负责呈现授权界面。旅者选定会话并确认用途后，本次运行的梦境只能使用临时引用。测试请使用虚拟身份和合成内容。

平台管理的会话与造梦者自行管理的群组都通过 MLS 投递。前者由会话所有者的设备维护成员和设备名单，固定采用 `after_join`，平台按会话登记消息、附件和撤回状态，密文保存在 MLS 信箱。后者可在业务路由上按获准范围补发历史。两类群组各自鉴权，不能互换接口。兼容性 Web 的业务模块在站点服务器运行，获准展示的内容可能包含设备解密的全文。设备密钥留在本机。见 [SDK 隐私读取与 MLS 密信](sdk/privacy.md)。

| 操作 | 行为 |
| --- | --- |
| `devices.status()`、`devices.requestVerification()` | 在旅者档案核对指纹。申请核验后重新查状态。首次登记和新设备的批准是不同步骤。 |
| `sessions.open(purpose, access)` | 必须显式选择 `send` 或 `read`，分别申请发送和读取权限。由旅者在宿主界面选择会话，签名确认授权，五分钟内有效。返回本次运行的临时 `ref`。`managerAvailable` 提示房主是否还有可用的管理设备。没有时可核对本机待确认项，不能继续投递。 |
| `sessions.watch(ref, callback)`、`sessions.close(ref)` | 轮询状态变化，回调只给出是否生效与是否有变化。关闭会话清除本设备上当前包、当前模块在该会话的临时许可。 |
| `messages.list(ref, after)` | `after` 取上一页最后一项的序号字符串，从 `"0"` 开始，每页至多 20 条。列表不含正文。 |
| `messages.send(ref, text, id)` | 须有本次会话的发送许可。旅者确认后，在许可有效期内不逐条询问。发送前重新核对设备名单。酒店确认收存后返回 `id` 和十进制序号 `sequence`。 |
| `messages.retry(ref, id)`、`messages.retract(ref, id)` | 显式重试同一条待确认密文。撤回限制后续获取，已被保存的副本可能仍然存在。 |
| `messages.pending(ref)` | 需发送许可和本设备已入群。按编号列出当前设备在该会话的待确认项，只有消息编号和附件标记。断网或收存结果不明时，重连并重新授权后核对。 |
| `messages.discard(ref, id)` | 明确确认后仅移除本机重试副本。酒店可能已收存，放弃重试不会撤回该消息。 |
| `messages.read(ref, id)` | 仅返回本次会话列表中可核验的文本。明文读取默认禁用，需实例管理员开放能力、单独核准已签名发布包的摘要，并由旅者授权。授权版本可以保存已经取得的内容。梦境本地模块决定向展示层交付的内容。 |
| `attachments.prepare(ref)` | 在受信界面选择并确认文件，设备分别加密原件和基本缩略图。加密后总大小最多 16 MiB。保留原始文件的元数据。上传时仅暂存，MLS 消息与文件同时生效。回执格式与文本消息相同。 |
| `attachments.open(ref, id)` | 传入本页附件消息编号。宿主在本机展示文件信息、图片缩略图和按需生成的大图。Web 可另传 `"export"` 请求导出，须开启独立导出权限并由旅者确认，下载文件带 `.bin` 后缀。原生文件导出尚不可用。 |
| `history.status(ref, after)` | 核对这一页在本机能解密的消息数并返回下一页游标。缓存上限为 512 条与 1 MiB 中先达到的限制。设备信任恢复不会补齐缺失的历史密钥。`history.requestRecovery()` 只介绍恢复前提，未导入恢复材料时返回未完成。 |

酒店可见会话与成员标识、设备公钥、操作时间、顺序、大小和收发关系。正文与图片在设备处理。密文文件沿用现有存储、保护、额度和回档机制，普通记录及附件接口不能用来读取它们。酒店备份不包含设备私钥。网页依赖可信的同源代码交付。设备被控制、修改宿主程序或使用系统录屏均超出此隔离范围。

## 验证入口

在仓库根目录完成[源码构建](#从源码构建)后，按改动选择测试。最后一条需要[临时身份预览](#临时身份预览)中指定的 `TEST_DATABASE_URL`。请只使用专用测试库。

```sh
pnpm test
cargo test --locked --manifest-path platform/Cargo.toml
node platform/verify.mjs platform/target/debug
```

- `platform/verify.mjs` 组织集成用例，使用临时数据库模式和合成身份。附加 `--test-push-adapters` 可核对推送适配器。真实供应商投递、操作系统许可和实体设备分别复验。
- 加密会话与附件联调覆盖设备核验、获准版本、成员范围、并发重试、撤回与密文附件。MLS 专项按 [ci.sh](ci.sh) 中的独立数据库配置调用 [verify-mls.mjs](verify-mls.mjs)。浏览器展示与实际授权另用 [check-sealed-ui.py](check-sealed-ui.py) 验证。
- 核对窗口与快捷方式时，启动旅者临时预览，等到 `TEST ISSUER` 后在另一终端执行 `python -B platform/check-workspace.py`。需要 Python Playwright 和 Chromium，使用 Chrome 时可设置 `DDH_TEST_BROWSER=chrome`。核查跨标签防重、输入、滚动位置、分栏、回并与授权。按回车停止预览。
- 测试签名运行包前先生成旅者静态资源。运行 `node platform/verify.mjs platform/target/debug --preview traveler --test-program`，看到 `Signed local project` 后另开终端执行 `python -B platform/check-program-ui.py`。该流程只使用临时签名和模拟身份。
- 设备密码模块测试见[设备模块](device/README.md)。WASI 专项按 [ci.sh](ci.sh) 构建 `wasm32-wasip1` 的反应器和时钟测试模块，单独执行标记为忽略的受限导入用例。常规 `cargo test` 不包含该项。
- [造梦数据维护](src/studio_data/README.md)、[内部回档](src/recovery/README.md)和[同版异机恢复](transfer/README.md)分别验收。内部恢复点只覆盖规定的数据范围。同库副本无法应对整库丢失，异机接管需同一构建、通道、数据库主版本与结构。先隔离核验，再考虑切换。
- 按[验收指南](acceptance.md)分别记录产品、系统、浏览器、设备、服务、操作与实际证据。测试工具自检、单项构建和局部模拟各自记录范围。
