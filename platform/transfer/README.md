# 白日梦酒店异机备份与接管

`hotel-transfer` 随酒店后端构建。命令均须显式执行，不设定时任务，重启和重新联网均不会自动发起任务。备份、验包、见证、还原和传输默认关闭，须逐次取得授权。生成离线密钥和建立隔离空模板是本机准备步骤，不授予读取或传输酒店数据的权限。异机副本暴露内部历史、私有仓库和服务密钥，按最高敏感级别保护。

## 同版恢复边界

云函数策略、授权、每日发奖记录、联网范围和服务扣费均进入独立限制证明。权限、撤销或额度策略变更后，重新导出并核对证明。切机时保留已结算账单和待核对的预占额度，丢弃尚未使用的一次性付款许可。恢复和回档都不会代为重发外部写入。遇到结果未知的请求，请先按原请求编号向服务提供方核账，避免重复扣款。

接管要求源和目标使用同一构建、渠道、数据库主版本与结构。工具核对完整表定义，包括不复制临时数据的表，并核验当前签名包、记录和旅者资料两类版本边界。遇到不匹配时保持隔离，核对归档及同版运行产物。梦境业务数据的导入导出和显式结构转换见[造梦空间数据维护](../src/studio_data/README.md)。

单次上传同意仅适用于当次登录、指定梦境、文件夹和已确认的文件。每份文件使用独立请求号，许可最长一小时。异机恢复不会导入临时上传许可。恢复后需要重新登录并确认未完成的上传，已确认保存的文件按恢复点核验。

## 上线准备

1. 在受控离线环境运行 `hotel-transfer keygen /absolute/new-directory`。将 `recovery.key` 另存到独立保管处，导出和校验期间按需挂载。`source.pk8` 仅供源端签名。`restrictions.pk8` 由独立限制证明签发流程持有。分别把 `source.pub` 和 `restrictions.pub` 的可信副本交给目标管理员，核对指纹。前两种公钥均为 32 字节原始值。不要从待恢复包读取可信公钥。
2. 为操作准备独占目录、绝对路径、只允许所有者访问的配置、票据、密钥和公钥。Linux 用 `0700` 目录与 `0600` 文件。密钥、连接串和票据不放在命令行或日志中。用服务管理器注入 `MIGRATE_HOTEL_DATABASE_URL`、`MIGRATE_RAUTHY_DATABASE_URL` 和启用时的 `MIGRATE_FORGEJO_DATABASE_URL`。只接受服务器本机 PostgreSQL 回环地址或 Unix 套接字。禁止环境间共享写入凭据。
3. 本地存储配置 `FILE_BACKEND=local` 与绝对 `FILE_ROOT`，卷根的 `daydream.volume` 内容为实例 UUID。S3 设置 `FILE_BACKEND=s3` 与 `FILE_S3_ENDPOINT`、`FILE_S3_BUCKET`、`FILE_S3_PREFIX`、`FILE_S3_REGION`、`FILE_S3_ACCESS_KEY`、`FILE_S3_SECRET_KEY`。每次恢复使用全新隔离目录或前缀。禁止让目标凭据访问源存储，工具还会拒绝同一存储指纹。
4. 为对应发布版审核 `databases` 映射。`hotel` 只填 `schema`。Rauthy 与可选 Forgejo 优先用下文对应版本的 `profile`。其他实现需单独评审并填写 `schema` 及两份完整的表名数组 `persistent`、`transient`。逐表确认用户、凭据绑定、权限、许可、社区内容及撤销记录，划出会话、令牌、密钥缓存、队列和临时确认。混放长期和短期秘密的表需先提供经过脱敏验证的适配。缺表、未分类、新表、分区表、外部表或循环依赖等不受支持的情况会拒绝操作。测试中的 people 和 sessions 是合成样本，不能当真实 Rauthy 清单。数据库账号需要读表、锁表和核查权限的能力，目标另需写隔离表及设置序列的权限。
5. 在独立只读资产目录内准备以下内容。不要用开发目录、整机配置、运行中可写的仓库目录或符号链接。检查模板及附带文件的内容，文件名检查无法识别随意命名的秘密。

| 路径 | 内容 |
| --- | --- |
| `runtime/` | CI 的 hotel、traveler、studio、admin、identity、hotel-transfer 最终产物及 BUILD，版本、渠道与提交须匹配。另含依赖服务的受信部署产物及校验记录。 |
| `templates/deployment.json` 及同目录 | 无秘密配置、同版建表与授权脚本、扩展清单、存储映射、域名与证书要求、外部服务版本及退回流程 |
| `legal/versions.json` 及同目录 | 条款、历史版本、法务与授权依据 |
| `keys/` | 原始 32 字节 builder.seed、必要的 rauthy.key，启用时附 forgejo.key。按需附 data-keys.json 保存数据加密密钥版本。启用过[造梦空间数据维护](../src/studio_data/README.md)时，同样提供 `studio.key`（将 `HOTEL_DATA_KEY` 按无填充 Base64URL 解码所得的 32 字节）。备份和恢复双向核对数据库指纹。待执行任务和分片不随迁，完成后的数据修订、审计、身份映射和委派随迁。禁止导出终端私钥、备份签名和恢复材料。 |
| `forgejo/` | 仅启用 Forgejo 时提供 repositories、lfs、attachments，同一时点的完整仓库及对象。 |

启用 Forgejo 时配置受信的绝对路径 `forgeHook`，工具清空环境变量并关闭标准输入（Windows 仅保留系统目录变量），然后调用 `pause <generation>` 和 `resume <generation>`。前者排空任务、暂停写入并挂载只读文件系统快照，后者恢复写入并保留挂载到导出结束。每次调用须在 3 秒内完成。部署方应实现幂等和独立的 30 秒超时解锁，即使导出进程崩溃也能解冻。上线前用实际版本演练，不满足即保持关闭。

## 授权与审计

生产服务管理器为同一酒店的所有操作固定设置 `TRANSFER_POLICY_PATH`，指向同一受保护策略文件的绝对路径。统一停用该策略并轮换 epoch 可阻断全实例所有在途及新任务。本地单目录演练未设置该变量时才使用 `permit` 同目录的 `transfer-policy.json`。下方仅示意字段，UUID 每次重新生成。

```json
{
  "enabled": false,
  "instance": "<酒店 UUID>",
  "epoch": "<启用批次 UUID>",
  "scopes": ["backup", "serve"]
}
```

由本机管理员独立审核、重新认证后按最小范围启用。`backup`、`serve`、`verify`、`witness`、`restore` 分权，目标独立配置 `target` UUID，禁止把源端策略搬到目标。每次发放一个独立 `permit`，字段有 `enabled=true`、`instance`、`epoch`、`actor`（管理员 UUID）、`scope`、`generation`（全新 UUID）、`issuedAt`、`expiresAt`（Unix 秒，最长两小时）。源库会核验当前管理员资格。此处的本机控制文件是高权限接口，绝不可让下载账户或业务前端写入。

每个 generation 独占 `.claimed`，结果写 `.receipt`。中断时只有前者，不算成功。单项撤销在同目录创建 `<generation>.revoked`。禁用时原子替换策略为关闭状态并轮换 epoch，撤销所有在途票据。重新启用必须使用新 epoch。工具逐块复核策略和票据，停用后拒绝继续服务。已下载的副本无法回收。审计文件另行送至只增不删的受控存储。禁止为复用票据而删除标记。

导出过程中如主动撤销或校验失败，进程正常退出前会尝试清除本次新建、尚未发布的密文块和临时索引。已发布的包、上一次增量基线和接收端的续传目录各自独立。若断电、强制结束进程、目录被替换或看到 `INCOMPLETE_EXPORT_REQUIRES_REVIEW`，管理员应先核对任务编号、目录所有者、审计记录和磁盘占用。确认任务已停止、目录仅属于失败的导出，且没有正式 `index.json` 或受保护副本后，再按实例保留策略清理。禁止根据目录名批量清除。存在正式索引时先独立验包，不能仅凭文件存在宣告成功。

## 手工导出、验包与恢复

通用命令为 `hotel-transfer 操作 /absolute/config.json`。下面列出每种操作的配置差异。所有操作均有 `instance`、`permit`、`package`，后两项为绝对路径。

1. `backup` 使用不存在的包目录、`assets`、`databases`、`authority`（source.pub）、`signing`（source.pk8）、`recovery`（recovery.key），可附 `previous` 指向旧包。复用旧包时校验并复制密文块，每份成功包独立完整。只在建立各库一致读视图期间阻塞写入，目标 5 秒，快照阶段限时 20 秒，另加钩子，总上限 30 秒。禁止在此期间做结构迁移。导出全程用独立连接固定历史对象，保留所有恢复点与修复数据。压缩后逐块认证加密，成功标记为原子发布的 `index.json`。每块明文最多 1 MiB，目录密文索引上限 64 MiB，解密清单 256 MiB，最多 700000 个唯一块，逻辑总量 2 TiB。超限应另行评估格式和容量。
2. `verify` 指向现有包，附 `authority` 与 `recovery`。在隔离环境逐块验签、解密、解压并核对总量及每个文件摘要。可脱离源库和源存储运行。只验证密文签名与块摘要不能替代此操作。
3. `witness` 使用独立 `signing`（restrictions.pk8）、`databases` 和启用时的 `forgeHook`。`package` 此处指新的证明文件。每次导出后及限制、撤销、删除等记录变化时同步到独立保管处，保留最新 `receiptSha256`。若源已离线，需有经可信独立渠道确认的最新证明，不能回退到随旧包存在的旧证明。任一受保护状态变化会阻断旧包，需要受控对账后重新生成一致副本。工具不会自动合并差异。
4. `restore` 先在空白隔离机准备与源相同的产物、渠道、PostgreSQL 主版本、扩展、角色与授权。按下文「建立隔离空模板」准备酒店库。身份和代码服务库按各自已核对的同版模板创建独占空 schema。目标 `databases` 指向这些隔离 schema。禁止选择线上连接。`assets` 为不存在的新目录，另附 `authority`、`recovery`、`target`、`witness`（最新证明文件）、`witnessKey`（restrictions.pub）。目标票据额外绑定 `target`、`package`（源包 UUID）、`restrictionsHash`（独立保管的最新证明 SHA-256）。目标策略绑定同一个 target。先预留数据库、WAL、展开后资产和对象空间，配额与存储池需要管理员独立核算。
5. 核实 `RESTORED-QUARANTINED.json`、`.receipt` 以及恢复点数量与范围。多库提交和对象写入没有全局事务，中断后必须保留失败证据，废弃整套隔离目标并用另一套空目标重做。禁止将半成品接入业务。恢复期间禁止出站通知、队列执行、发布和公网入口。预置只访问目标 schema 的服务账号，重新绑定域名、证书、存储和身份服务配置，轮换连接、登录及临时材料。核验旧会话失效，登录、设备解密、附件、应用包、私有仓库及许可，没有高清缓存时的基础缩略图，五档历史的全服、单人和单梦境回档及下一小时备份。记录恢复点、缺口、停写、传输、验证和人工等待耗时。确认旧机不可写，人工批准后才切流。回退前隔离新机并核对新增写入。

## 限制传输通道

`serve` 仅在 `127.0.0.1` 监听单个已签名包。配置另需 `authority`、`deviceKey`（独立设备原始公钥文件）、`hotelSchema`、`port`（1024 以上）、`ticketHash`。票据额外绑定 `package` UUID、`deviceHash`（原始设备公钥 SHA-256）和 `ticketHash`（32 字节随机票据的无填充 Base64URL 文本的 SHA-256）。设备授权与 SSH 主机指纹分别核对。专用 SSH 账号禁用 shell、代理和其他转发，只允许本地转发到指定回环端口。服务不应接入公网反向代理。参见 [OpenSSH 转发范围](https://man.openbsd.org/sshd_config#PermitOpen)及[主机验证](https://man.openbsd.org/ssh_config#StrictHostKeyChecking)。

`GET /v1/index` 返回签名索引，`GET /v1/blocks/<小写密文摘要>` 返回一个块，`POST /v1/cancel` 撤销当前任务。每次请求提供 Bearer 票据和 `X-Transfer-Nonce`（全新 UUID）、`X-Transfer-Time`（Unix 秒，允许 30 秒偏差）、`X-Transfer-Signature`（无填充 Base64URL Ed25519 签名）。依次签入 `daydream/transfer/request/1`、generation、包 UUID、方法、路径、nonce、时间、ticketHash，以 LF 分隔，末尾无 LF。断开后须由人发起续传，使用同一在有效期内的任务并更换请求 nonce。

## 建立隔离空模板

1. 只在隔离目标准备全新的独立酒店数据库。先配置本机 `MIGRATE_HOTEL_DATABASE_URL`，确认数据库名称、角色和授权。保持酒店服务关闭。准备仅限当前用户读取的 `/srv/approval/prepare.json`，内容仅含 `schema`。以 `restore_` 开头，后接至少八位随机字符，使用小写字母、数字和下划线，总长不超过 63 字节。

   ```json
   { "schema": "restore_67a2df67d085" }
   ```

2. 数据库管理员在本机执行 `hotel-transfer prepare /srv/approval/prepare.json`。该命令只接受尚不存在的隔离 schema。目标库已有 `hotel_instance` 时拒绝。它与酒店启动共用 `src/schema.rs` 中的 SQL 清单和执行顺序，只在新建模板中移除初始化默认行并确认每张表都为空。核对回执中的 `schema`、`empty`、`tables`、`version` 和 `build`。失败时保留证据，换新数据库重做，不要自行清空已建表。
3. 用同一名称填写 `databases.hotel.schema` 与目标审批的 `hotelSchema`。恢复角色须有权在事务内停用和重新启用派生触发器。业务服务账号只连接恢复库和目标 schema。准备步骤不接触来源库、不开启远程通道，也不代替人工批准恢复。

## 专项演练

在独立测试机准备全新可丢弃的本机 PostgreSQL、已安装依赖并构建本版 SDK 的工作区和仅用于此次测试的临时目录。设置 `TRANSFER_TEST_DISPOSABLE=isolated` 与 `TRANSFER_TEST_URL` 指向回环地址上的测试集群 postgres 库，账号须能创建数据库。将同构建的 `hotel` 与 `hotel-transfer` 放在同一目录，或用 `TRANSFER_TEST_HOTEL` 指向同版酒店可执行文件。运行 `node platform/transfer/check.mjs <hotel-transfer 绝对路径>`。分别设置 `TRANSFER_STORAGE=source-s3` 与 `target-s3`，覆盖本地和 S3 两个方向。CI 产物须传同构建的 `HOTEL_REVISION` 与 `HOTEL_CHANNEL`。结束后销毁专属集群与测试目录。样本使用合成身份表与回环 S3 接口，实际 Rauthy、Forgejo、对象存储权限、百 GiB 千兆网络接管和再切流须另行演练。

## Windows 后台实际操作

1. 仅 Windows 原生白日梦酒店后台提供此入口。备份时先登录对应酒店的管理员账号。源酒店已离线时，在后台登录前展开「异机备份与接管」，只能使用目标机独立恢复授权和本地验包。Android、浏览器内运行本地后端的 Web 和远程连接受限本地后端的兼容性 Web 均无传输入口，不能代发。
2. 在 Windows 后台查看设备公钥，交给管理员独立核对。私钥由 Windows 当前用户的 DPAPI 保护，稳定版与预览版分开。Windows 须安装系统 OpenSSH 客户端，提前将专用 SSH 身份加入该用户的 ssh-agent。将相应公钥授权给服务器上仅限转发的专用账号。SSH 登录公钥、服务器公钥和应用设备公钥用途各自独立。
3. 服务器管理员在可信环境重新验证身份，为每次动作创建受保护的新目录，放入 `approval.json`。生产环境沿用统一策略文件，单目录演练同时放入 `transfer-policy.json`。手动发起新导出或隔离恢复时另备 `job.json`，对应上文 backup 或 restore 配置。`job.json` 中的 `permit` 须指向本目录尚未创建的 `permit.json`，`package` 与下方同一绝对路径。策略必须同时允许 `serve` 和本次动作，源端再次核验酒店管理员身份。
4. 在服务器本机执行 `hotel-transfer issue /srv/approval/current/approval.json`。检查返回的授权编号、包编号、SSH 与源签名指纹，另行传递指纹。工具独占创建 `device.pub`、`permit.json`、`serve.json` 和含短期秘密的 `windows.json`。只有最后一份通过受控渠道交给接收人，禁止发给 AI 或粘贴到聊天。不要把这些文件放入资产目录。部分失败时撤销该目录的授权或停用策略，改用全新审批目录。
5. 运行 `hotel-transfer serve /srv/approval/current/serve.json`。Windows 后台选择「添加服务器授权」，用原生选择器打开 `windows.json`，粘贴从独立渠道核对的 SSH 指纹，选择本机保存目录或待恢复的副本目录。再在原生确认框核对来源、目标、操作人、签名指纹和路径。连接使用 `ssh -W 127.0.0.1:端口`，没有本机监听端口，固定指定的 Ed25519 主机密钥并仅允许已指定的登录身份。SSH 不能替代设备签名、源包签名或独立审批。剩余传输量小于 64 MiB 时只使用这一条连接。大包另开分块通道，最多同时下载 4 块或上传 8 块，最多同时新建 4 条连接。请为同一受限身份预留最多 9 条 SSH 连接（含控制连接）。各通道固定相同的主机指纹和目标网关，使用同一代授权，逐请求独立签名。首次上传前最多 8 个线程并行校验本地全部分块，通过后才发送索引。
6. 传输中可暂停，导出或还原等服务器操作可能继续。手动续传会重建 SSH 连接并查询同一 generation，不会再次生成快照或重复执行恢复。断线重开后台时重新选择同一有效票据和原目录。已下载分块逐一复核，上传方向由目标返回已收块。取消会向服务端请求撤销。收不到确认时必须另行在服务器本地撤销。禁用、过期、服务端进程异常退出或关机后需重新审批。已生成的完整源包可用 serve 新授权再次接收。半成品不记入成功历史。
7. 每代都独立保存。保留记录显示已签名的覆盖时点、恢复点数量和范围。可逐份校验密文，复制到独立离线介质另行保管。保留数量用于区分优先保留及可归档的旧副本，下载账号不具有删除历史的功能。在隔离机上解密演练前不能将密文校验视作业务恢复成功。

### 本机审批字段

示例仅展示结构。时间替换为未来两小时内的 Unix 秒。`device` 为后台显示的无填充 Base64URL。`hostKey` 与 `identity` 分别取 OpenSSH Ed25519 主机公钥和授权登录公钥的第二列 Base64，均不含首列类型和尾部注释。

```json
{
  "action": "backup",
  "instance": "<酒店 UUID>",
  "epoch": "<本次启用批次 UUID>",
  "actor": "<管理员 UUID>",
  "expiresAt": 0,
  "package": "/srv/encrypted/new-export",
  "authority": "/srv/trusted/source.pub",
  "operation": "/srv/approval/current/job.json",
  "hotelSchema": "public",
  "host": "backup.example",
  "port": 22,
  "user": "backup",
  "gateway": 9046,
  "hostKey": "<SSH 主机公钥正文>",
  "identity": "<SSH 受限登录公钥正文>",
  "device": "<接收端设备公钥>"
}
```

- `backup` 自动分配包 UUID。`serve` 仅下载已生成包，删除 `operation` 并指定 `packageId`。`restore` 指定 `packageId`、`target` 与 `restrictionsHash`。目标策略也须声明 `target`，`hotelSchema` 填新机独占隔离 schema，`package` 为尚不存在的接收目录，`job.json` 还需填写独立恢复材料。
- 所有网络操作须携带前文设备签名。客户端先核对 `GET /v1/status` 返回的操作者、实例、包、任务、动作和目标。导出与恢复通过 `POST /v1/start` 幂等启动。恢复先 `PUT /v1/index` 核对签名和已收块，再按需 `PUT /v1/blocks/<摘要>`。两端校验通过后 `POST /v1/finish` 确认。目标机只接收指定签名包，外部不能指定服务器路径、数据库连接或命令。
- 在 Windows 演练时可将 `TRANSFER_WINDOWS_TEST` 设为 `cargo test --lib --no-run` 构建的 daydream_native 测试可执行文件绝对路径。需 Python 的 AsyncSSH 和 Windows OpenSSH。`check.mjs` 将启动仅在回环监听的临时 SSH 服务器，用一次性测试身份验证错误主机密钥、重连、原生下载、上传和真实隔离恢复。该测试不接触用户的 SSH 私钥，不弹出原生选择器，不替代人工界面及真实服务器验收。

## 经结构核对的 PostgreSQL 身份与代码服务

内置清单来自 Rauthy 0.38.3 和 Forgejo 15.0.13 的 PostgreSQL 17 元数据。配置示例如下，没有启用 Forgejo 时删除对应项及 `forgeHook`。源、目标与限制证明使用相同 profile。目标更换为各自的 `restore_` 隔离 schema。

```json
{
  "databases": {
    "hotel": { "schema": "public" },
    "rauthy": { "schema": "public", "profile": "rauthy-0.38.3" },
    "forgejo": { "schema": "public", "profile": "forgejo-15.0.13" }
  }
}
```

- 工具内置 [身份表清单](rauthy-0.38.3.json) 和 [代码服务表清单](forgejo-15.0.13.json)。数组逐列记录名称、PostgreSQL 类型、非空、标识列与生成列表记。导出及恢复核对所有表、列、序列名、主键、唯一约束和外键。结构漂移将阻断操作，不能自行把新表当普通内容加入。清单仅含结构和分类，无生产行数据、连接串、默认值、用户密码或密钥。升级时需重新核对敏感字段、队列语义、迁移版本与真实启动。
- 每个 profile 还要求 `runtime/rauthy` 或 `runtime/forgejo` 对应的可验证产物，以及 `templates/rauthy.sql` 或 `templates/forgejo.sql` 对应的同版部署模板。目标从可信发布材料独立准备空库。模板须包括正确的默认值、索引、扩展与角色授权，不能拿测试脚本生成的结构代用。工具不会从迁移包执行 SQL 或运行程序。以同一时点的只读备份准备 `rauthy/pictures`、`forgejo/avatars`、`forgejo/repo-avatars` 和 `forgejo/packages`，未使用的目录也预先创建为空。恢复时另行审核 Git 钩子和外部连接。
- Rauthy 共 55 表，跳过 17 表。保留用户、登录绑定、已激活多因素验证、通行密钥、角色与用户组、同意记录、静态客户端和必要配置。只迁移已启用的 OTP 绑定。动态客户端禁用并清除原秘密。审计事件保留结构化字段，清除自由文本。拒绝带回会话、刷新票据、登录链接、临时撤销码、旧令牌签名私钥、API 密钥、邮件队列和 SCIM 任务。切流前重新生成令牌签名密钥，确认旧签名与会话失效，按需重发机器身份、同步凭据和动态客户端。独立保管并检查原数据加密密钥各版本。
- Forgejo 共 128 表，跳过 33 表。保留身份映射、仓库与可见性、成员权限、社区、议题及长期身份凭据。外部登录绑定排除原始授权载荷、访问和刷新令牌。二次验证保留已绑定秘密，丢弃应急代码摘要和上次使用代码。按用户重新生成链接随机值，清除可能带凭据的原始仓库 URL，禁用登录源自动同步。排除旧会话、令牌、临时授权、Actions 任务与秘密、队列、待执行自动合并、镜像和 Webhook。目标机单独重新配置和授权必要集成，旧任务不补跑。Forgejo 服务 ID 与仓库 ID 绑定规则见[代码来源说明](../forgejo.md)。
- 另在隔离目录对 Forgejo 15.0.13 新建的 SQLite 与 PostgreSQL 比较，128 表名和列名顺序相同。此工具的服务 profile 仅接收 PostgreSQL。SQLite 站点应先独立完成受验证的数据库转换与应用验收，不可仅凭列名相同将数据库文件改名、替换驱动或直接接管。
- 在前述专用集群中增设 `TRANSFER_SERVICE_PROFILES=1` 执行 `check.mjs`，可组合 Windows OpenSSH 演练。测试覆盖两份结构清单、约束与序列、未评审新增列拒绝、活跃和未激活认证绑定、私有仓库权限、外部身份去令牌、50 张排除表、钩子调用与独立还原。数据行、服务运行文件及冻结钩子为测试样本。真实身份登录、签名轮换、仓库克隆推送和文件系统冻结仍须用对应服务在隔离机另行验收。

## 内部恢复点与接管复验

- 同版副本保留显示名和收藏版本、恢复点与双份目录、锁定和保护范围、受托人、压缩回执、当前表权限、文件授权、加密版本、成员映射和撤权限制。云端登录、运行期许可、待答提示、单次付款许可、设备与操作挑战、暂存、清理队列和卷水位不带入新机。核对独立见证，见证不一致时保持隔离。
- 恢复提交时推进数据代次，撤销源端仍活动的对象同步密钥封装。目标端单独生成 `HOTEL_SYNC_KEY`，不得将该密钥放进归档。再次登录并按当前权限重建同步。核对已撤回、删除、过期或已消费状态未恢复有效。
- `check.mjs` 使用真实酒店进程在专用测试库发布协议 5 签名包，写入受管记录与图片，建立恢复点。测试仅调整隔离档位的时间和锁定状态以覆盖五个留存档位，同时保留手动保护点。源进程及代码源停止、源库和对象离线后，逐一比对恢复出的目录与版本边界，启动目标酒店核验身份、重新打开作品、读取记录、原图和基础缩略图，并检查自动备份、手动保护及三种范围回档。另见[回档与容量专项](../src/recovery/README.md)。
