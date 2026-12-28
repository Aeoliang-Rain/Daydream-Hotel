# 白日梦酒店 · 实施基线与验收边界

适用于软件 0.3.1 和 0.3.1-preview，SDK 0.5.1、通信协议 5、清单格式 1。旧功能对照使用 `e1533cf`。`c49bc03` 是原 SDK 0.4.1 候选的复验起点。`0.2.1`（含 `af5504f`）保留为历史测试候选与升级演练起点。合入前按合并结果重建，记录提交、配置、通道、签名和散列。[版本规则](versions.md)分别管理软件、包、协议、清单格式与安装编号。

## 旧功能、用例与实现去向

旧模块相对于 `apps/api/src/modules`。括号中是原用例名或脚本名。新实现相对于 `platform`，页面相对于 `apps/web/v2`。保留旧代码供比对时，不能把旧测试通过计为新实现验收。

| 原功能与用例 | 处置 | 当前实现和可复验入口 |
| --- | --- | --- |
| auth、oidc、网关、会话（authority、topology、test-identity、test-gateway、test-sessions、test-ports） | 复用上游 Rauthy，重写网关、会话和客户端 | `src/identity`、`src/client.rs`、`host`，用 `check-identity.mjs`、`check-tunnel.mjs`、`verify-sessions.mjs` 和 `verify.mjs` 验证两种认证、代理、冷启动与撤销 |
| catalog、详情、收藏、评论（api.integration、routes、feed-state） | 重写。旅者按“我的美梦、梦境大厅、旅者档案”进入 | `src/listing.rs`、`src/edition_watch.rs`，用 `platform/checks/verify-listing.mjs`、`platform/checks/verify-editions.mjs`、`EditionStream.test.ts` 检查。目录刷新不能重挂载运行包 |
| social、资料、成员、邀请、临时选人（api.integration、app） | 重写，成员身份按梦境隔离 | `src/members.rs`、`src/dream_identity.rs`，用 `verify-dream-identity.mjs`、`MemberPicker.test.ts`。跨梦境委托另核 `PeerBridge.test.ts` |
| chat、设备信任、消息和附件（crypto、recovery、test-chat-browser） | 重写为宿主和标准 SDK 能力。撤下首发内置聊天产品 | `src/devices.rs`、`src/secure.rs`、`src/vault`，用 `check-devices.mjs`、`platform/checks/check-sealed.mjs`、`check-sealed-ui.py`。未来官方梦境走相同准入流程 |
| files、quota、图片（budgets、test-images） | 重写。本地默认，兼容 S3 可选 | `src/files.rs`、`src/volume.rs`、`src/control/budget.rs`，用 `platform/checks/check-files.mjs`、`verify-storage.mjs`、`platform/checks/verify-attachment-access.mjs` 覆盖原件、预览、引用上限与配额 |
| miniapps、集合、KV、隐私、冲突与撤权（collection、test-revocation） | 重写。集合与受管表共享定义，KV 保留独立接口 | `src/records`、`src/privacy`、`src/functions`，用 `verify-records.mjs`、`verify-privacy.mjs`、`verify-functions.mjs` 与 `platform/checks/verify-tandem.mjs` |
| snapshots、备份、代次（v120-non-ui、v120-r4） | 重写。内部恢复点和 Windows 后台异机备份分别验收 | `src/history.rs`、`src/recovery`、`transfer`，用 `transfer/check.mjs`、`verify-storage.mjs`。时间桶、部分回档和异机接管分别取证 |
| forgejo、Git、源码、流水线（test-forgejo-pipeline） | 复用可选私有 Forgejo，重写构建与上架 | `src/forge`、`src/git_relay.rs`、`src/builder`、`src/studio.rs`，用 `check-forge.mjs`、`check-builds.mjs`、`platform/checks/verify-source.mjs`。公开来源不要求部署 Forgejo |
| packages/contracts、packages/sdk、旧插件与沙箱（contracts、host-security、sdk-boundary、test-contracts、test-sdk、test-plugins、test-browser-sandbox） | 重写并分层，保留协议 4 受支持的书库路径 | `sdk/src`、`sdk-rust`、`src/program.rs`、`device_runtime.rs`，用 `platform/checks/verify-protocol.mjs`、`verify-layer-releases.mjs`、`sdk/program.test.mjs`、`guest-kit.py` 核对编译、签名与宿主 |
| 计算、媒体、设备与资源（test-heap、test-plugin-heap、test-wasi-supervisor） | 重写为受控模块和宿主服务 | `computation.rs`、`module_calls.rs`、`src/capture.rs`，用 Rust 单测、`ServiceBridge.test.ts`、`ModuleAccess.test.ts`、`platform/checks/verify-capture.mjs` 和 pulse、compass 检查授权、资源、暂停与撤销 |
| apps/desktop、apps/web、packages/ui（ui-track、check-web、test-startup、test-hosts） | 重写三款前端和宿主。复用 Fluent 2 与品牌设计资产 | `host`、`check-workspace.py`、`EnvironmentPreview.test.ts`、`ArrivalScene.test.tsx`。模拟布局、安装包、原生窗口、实体设备分开记录 |
| 构建、通告、合并（test-ci、test-isolation-gate、check-guards、check-notices、verify-merge） | 复用仓库守卫，改为按里程碑和合并候选做完整构建 | 见 [CI](ci.md)。dev 推送只执行轻量检查，手动完整检查不能代替待合入版本的必需检查 |

### 取消、收窄与待确认

- 旧界面、旧入口、旧插件执行方式和旧版本直接降级安装不在本轮承诺内。跨编号安装先备份本地数据，再由旅者手动卸载重装。不得自动清理用户文件或关闭防降级保护。
- 不单发 SDK 0.4.1，不独立分发备份工具。造梦空间原生版仅 Windows。安卓后台明确异机操作不可用，通用网页版默认不部署。除系统回调外没有第三种本地代理登录方式。
- 仅桌面端支持多账号并行。按酒店、账号、localAppUuid 聚焦同一梦境。内置身份无额外权限。设备信任、端到端通信与自选存储加密保留。强制受保护输入与显示、客户端保存密码、预览自制控件指认工具均取消。
- 待复核项包括各平台真实设备与可信页面隔离、外部服务的实际支持矩阵、独立异机的规模演练和最终签名版升级。任何未经实测的组合保持待验。

## 请求路径、权限与信任关系

1. 官方页面使用本产品同源客户端后端。Web 请求经 `/client/rpc`，原生请求先经过本机宿主的会话与账号边界。产品后端从已认证会话确定产品与旅者，使用私有酒店接口 `/v2`。酒店核实实例、产品、旅者资格、策略和业务对象，最后才访问数据库或文件。三款产品分别使用自己的客户端凭据。独立部署不得共用前端来源或把服务密钥交给终端。
2. [登录](identity.md)由客户端后端按实例策略引导至外部可信授权页或官方隔离认证环境，身份网关访问私有 Rauthy。核对发行者、受众、回调、PKCE S256、一次性状态与会话绑定。检查来源与 Cookie 作用域、注销和撤销。可信 TLS 终止点可能看到转发内容，必须隔离日志和业务脚本。外部失败不得切换为内置。
3. 梦境前端只构造调用。宿主从已签名运行包和当前连接补齐身份、版本、摘要、协议与代次。宿主实际环境决定能力。设备模块由本地运行时执行，酒店业务调用须逐次检查版本和授权。第三方联网走声明过的服务，禁止附带酒店身份。检查版本时拒绝的写入不得自动重放。
4. 造梦空间登记公开来源或经许可的私库。构建进程按固定修订取源码，在受约束的环境构建并校验，酒店复核发布资格后上架。Forgejo 原生界面、Git 读写和 AI 仓库会话走受控转发。构建作业不得持有酒店运行密钥。
5. [内部恢复](src/recovery/README.md)先核范围、影响和权限，发布新数据代次后旧写入不能穿透。[异机接管](transfer/README.md)另外核对主机、设备、独立恢复材料和一次性操作，先隔离验证再切换，切机后新增写入需单独处理。

| 资产与主体 | 允许的最小操作 | 风险试验与停止条件 |
| --- | --- | --- |
| 旅者设备、凭据和账号 | 可信页面处理凭据，独立账号保存登录状态与网络配置 | 双账号、冷启动、退出、重置、回调重用和签发方不符。任何账号串用或凭据进入业务页面都阻止放行 |
| 普通梦境和内置梦境 | 已声明、宿主可用、策略放行且旅者授权的操作 | 测试签名不符、运行中撤权、切换设备与旧包撤销。拒绝时不得写入、泄漏回执或交给其他模块 |
| 云端隐私库与文件夹 | 酒店裁决，独立可信域或实例允许的隔离内置认证页展示 | 日记与健康库分别读取，验证来源隔离、代答拒绝、单次与持久偏好、登录结束。私有授权不产生解密资格 |
| 本机隐私数据和设备 | 本机 Rust 后端裁决，本机客户端独立展示。设备访问另需系统许可 | 断网确认、切换旅者与换包。两阶段登录预设与细粒度云端/本机高风险权限默认关闭，按高一级独立管理页逐项撤销与一键全关独立验证。模拟环境或 AI 不得改变实际权限 |
| 造梦者与维护者 | 只管理获授权梦境的源码、上架、结构与数据任务 | 私库发版权与读码权分离。验证无权限维护者、超出范围的回档和签名发布变更 |
| 酒店管理员 | 实例策略、用户或全服回档。异机操作只由有资格的 Windows 后台发起 | 关闭功能、撤销、误选目标、缺卷、空间不足和切回旧机。验证删除限制、旧会话与待发任务不会复活 |
| 工具、Git 会话与自动化 | 分开签发范围和期限，只执行获准操作 | 同名不同来源工具、切换账号、撤销和跨产品调用。不得取得登录材料或代替旅者确认 |

### 最小调用

在已登录的官方应用中调用共用请求函数。路径相对于 `apps/web/v2`。宿主绑定与会话头沿用客户端实现，调用者不提交旅者 ID。

```ts
import { rpc } from "./connection";
const traveler = await rpc("me");
```

在已声明的梦境前端中，可由交互返回一次调用，再在 `receive` 中处理结果。以下两例分开触发。第二例使用 [旅途罗盘](examples/compass/frontend/main.ts) 的签名声明，无须提交设备凭据。

```ts
import { limitsRequest, compute } from "@daydream/sdk/guest";
export function interact(id: string) {
  if (id === "limits") return { call: limitsRequest() };
  if (id === "weather")
    return { call: compute.access("compass", "check.weather", "net.status", "weather") };
  return {};
}
```

无匹配声明返回 `UNDECLARED`。`CONSENT_REQUIRED` 只提示还需确认。`POLICY_DISABLED` 应显示相应限制，不能改走其他入口。SDK 策略、物理设备条件和设备系统许可须在实际调用时重查。

## 性能与恢复验收

这是首轮工程预算。面向中小型自建实例，作为复验条件，不承诺容量。负载变化或预算修改须保留原结果与原因，先复核新口径再测。

| 档位 | 同时发起的旅者数 | 每次写入的值 | 持续一小时的请求数 | 随后的十分钟峰值 |
| --- | ---: | ---: | ---: | ---: |
| small | 4 | 1 KiB | 14,400 | 8 个并发 |
| medium | 16 | 4 KiB | 57,600 | 32 个并发 |
| large | 48 | 8 KiB | 172,800 | 96 个并发 |

每位旅者每秒一次，每五次有一次写入。固定一本已发布的协议 4 书库，每人一个持续更新的键。载荷为独立随机标识和定长填充。写入用新请求编号和上次修订号，读取核对内容与代次，结尾全部回读。这个场景覆盖存储读写和同一热门梦境的并发，其他负载另测。`soak` 按小档持续 24 小时，`smoke` 只检查工具链。外部身份、文件传输和异步任务使用下表单独记录，不能由短测推算通过。

- 读 p95 ≤ 300 ms，写 p95 ≤ 600 ms，意外错误率 < 0.1%。按每阶段独立计算。延迟从发起请求到读完整响应并核对，漏发单列并判失败。另查进程 RSS、CPU、数据库大小、磁盘可用量、锁等待和任务队列趋势，数据不一致、越权、持续积压或无界增长均阻止放行。
- 注入依赖超时、重启、撤权、限流和空间不足。核对背压、重试间隔、优雅停止与恢复后的内容。遇到业务拒绝不得自动重复有副作用的操作。验证结束后清理专用测试库。
- 只在独立回环 PostgreSQL 测试集群设置 `TEST_DATABASE_URL`，数据库名必须是 `daydream_test`。从仓库根目录运行 `node platform/verify.mjs <已编译程序目录> --load small`，依次替换档位。脚本按分钟输出 JSON，另由运行环境按 PID 采集内存和 CPU。专用卷低于 8 GiB 可用空间或测试库超过 16 GiB 时中止该负载。保留服务二进制、SDK、脚本与配置摘要。

| 专项 | 初始预算与测量范围 |
| --- | --- |
| 文件 | 同千兆网，32 MiB 随机文件，四个并发，上传完成和下载完成各计 p95 ≤ 30 秒，每个方向至少 20 份。逐字节校验，S3 与本机文件分列 |
| 身份 | 同网私有身份服务，冷、热各 20 次。剔除旅者输入与外部验证等待，启动授权到页面可交互及回调到可用会话分别测 p95 ≤ 5 秒。区分外部与内置 |
| 异步 | 预热构建环境并固定依赖，四个并发各五轮。最小样例入队到领取 p95 ≤ 30 秒，领取到验签完成 p95 ≤ 180 秒。外部依赖下载和人工审批另计。失败后不得重复发布 |
| 接管 | 停写目标 5 秒，硬上限 30 秒。100 GiB、新机与恢复材料就绪，还原和自动校验合计目标一小时。传输耗时单列，保留端到端总耗时。另列人工决策、切换、丢失窗口与新增写入回迁。缩小样本不签收全量指标 |

### 样机与复验记录

建议最低验证档为 4 核、8 GiB、SSD 的 Windows 11 桌面，4 GiB 的 ARM64 Android 手机和 6 GiB 的 Android 平板。Web 覆盖 Chromium 和独立浏览器引擎，另验键鼠、触控笔、真实触摸和混合输入。服务基准使用 4 vCPU、8 GiB、SSD、PostgreSQL 17 和千兆局域网，记录实际 CPU、内存、版本、链路、同机任务及硬件加速状态。该配置是测试起点。更强机器、模拟器和强制渲染只报告实际测试范围。

接管演练分别记录还原前的完整性检查、密包传输、目标端还原与自动验证的起止时间。仅扣除可独立测量的传输时段，保留独立校验的时间。操作授权到期、撤销、目标不符或校验不完整都要停止。重新审批后用空目标独立复验，保留前次中止记录。新一轮使用已送达的完整密包时，仍需在还原前重新验证，单独标注本次测试覆盖的路径。

对每项记录修订、产品、平台、通道、证据路径、操作人、结果与缺口。首轮本地持续测试仅使用 Windows 上独立的服务和 PostgreSQL 进程，在同一开发机上并行运行，受其他计算任务影响。Linux 生产候选仍需单独复测。首次声明与酒店协议、登录与设备、离线与权限、数据与恢复、签名与升级需在最终合入版本关联复验，不能跨修订套用结果。
