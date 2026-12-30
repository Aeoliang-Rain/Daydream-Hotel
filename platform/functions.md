# 酒店云函数 · SDK 0.5.1

云函数在实例中默认关闭。实例管理员在 `functionPolicy` 读取开关与修订号，使用 `setFunctionPolicy` 提交当前修订号、`enabled`、`network` 和 `perMinute`。开启后默认禁止外联。关闭会清空已有的函数授权。每个旅者在同一梦境中的调用共享每分钟限额，另受动作自己的 `maxCalls` 限制。复用写操作回执不消耗新的执行额度。记录读取每次重查权限和内容，并重新计量。

## 构建每日签到模板

[基础模板](templates/README.md)中的 `points` 包含 TypeScript 前端、[梦境本地业务规则](templates/points/local/bridge.policy.json)和使用 `daydream-guest` 的 Rust 云模块。前端提出 `visit.checkIn`，本地规则只允许以固定输入请求 `points.claim`，并限定可交付的展示字段。积分计算与发放仍由云模块完成。已构建的 `cloud/points.wasm` 对应 `cloud/src/lib.rs`。按项目构建说明安装 SDK 与 Rust 的 `wasm32-unknown-unknown` 目标后，在此目录执行以下操作。

1. 在 `cloud` 中用 `cargo build --locked --release --target wasm32-unknown-unknown` 生成 `cloud_points.wasm`。对公开构建使用 `--remap-path-prefix` 映射本机目录，将产物放回 `cloud/points.wasm`。
2. 在模板项目目录执行 `daydream build .` 与 `daydream verify .`。通过酒店验证的完整包保存在酒店。目录和 `open` 的返回体不会包含云模块字节。需要保密源代码的项目还应独立控制源仓库的可见性。
3. 实例管理员启用云函数后，旅者打开已批准版本，由官方宿主依据活动前端、动作、版本、所需权限和影响独立显示确认。梦境只能请求调用，不能代答。

`points.claim` 每个 UTC 自然日每位有效成员可领取一次。同一酒店、梦境、旅者、动作在不同前端、设备与版本共享同一领取记录。积分数量由已签名动作的 `cloud.amount` 给出。本地模块给该云动作的输入固定为 `{}`。只读计算可使用 `cloud.operation = "compute"` 和 `sideEffect = "none"`，不获得任何表权限。

```ts
// 此处为酒店适配器。酒店本地后端已核验模块和本次请求，context 含对应调用凭据。
const points = cloudFunctions(call, context, activeFrontend)
const access = await points.access("points.claim", 1)
// 仅可信确认页能够调用 functionApproval。未获批准时停止。
if (access.enabled && access.allowed) {
  // 按操作留存编号。网络结果不明时须使用原编号和相同参数。
  const reply = await points.invoke<DailyAward>("points.claim", 1, {}, requestId)
  render(reply.value)
}
```

同一个请求编号只能绑定一个包、前端、动作版本、数据代次和参数集合。旅者再次点击时使用新编号，同日已领会返回 `awarded: false`、零新增和当时的余额。原编号重试返回原结果及 `replay: true`。先核验权限与数据代次，再读取结果。变更授权后，旧回执本身无法重新获得权限。

## 执行与数据

酒店本地后端核验实际执行的梦境模块和本次操作。酒店云后端复查本次调用凭据、旅者、梦境、实例、成员、版本、包摘要、动作版本、前端声明和生效策略。宿主属于酒店前端，仅凭当前页面或依赖声明无法证明发起方。详见[业务请求](sdk/business.md)。私有函数数据库不赋予前端通用读写权限。`daily` 只可使用同一梦境声明的 `cloud/function/ordinary` 非加密键值库，按当前旅者和动作隔离。云端隐私读取、加密资源明文、跨梦境写入一律不开放给此操作。酒店在分配资源前再次检查 `cloudCompute` 和适用的 `read`、`write` 策略。

执行引擎在独立工作线程使用没有主机导入的 Wasm 实例。禁止启动段、文件系统、套接字和任意数据库接口。单次线性内存最多 16 MiB，输入最多 16 KiB，结果最多 8 KiB，指令燃料上限 2,000,000，超时不超过 3 秒。每进程最多四个并发执行槽。超时后的剩余解释器工作占用原槽，无法提交业务效果。无定时触发、出站网络或客户端下发云模块的隐式路径。

酒店在同一数据库事务中保留日领取记录、核对返回契约、更新带配额和双副本的余额日志、写入回执和审计。执行陷阱、超额度或返回值与领取规则不符时整笔回滚。数据回档恢复日志，不回放动作。日领取防重记录与权限独立于数据快照，回档不会再次发放已领的奖励。

## 记录云函数

普通非加密受管库可声明单表云动作。例子见酒店公告栏。`news.post` 的动作版本为 1，在 `cloud` 中指定以下范围。

```json
{
  "operation": "record",
  "resource": "news",
  "table": "stories",
  "verb": "create",
  "elevate": ["create"]
}
```

`verb` 固定一次业务效果。省略 `elevate` 时只按调用者持有的表权限执行。请求额外权限时，只能列出这个动作所需的操作。发布时酒店自动核对函数开关、实例准入、表结构与声明，在版本摘要、动作名及版本、数据库、表和操作均相符时生效。无须另提表权限审批。旧包即使仍可运行，也不能继续使用已退出当前版本的额外表权限。旅者的程序授权、函数调用同意、隐私和运行时限额独立检查，额外权限不能用于直接数据请求。

| `verb` | 必填输入 | 签名模块返回 | 酒店返回的 `value` |
| --- | --- | --- | --- |
| `create` | 按业务声明 | `{values: {...}}` | 新记录的 `id` 和 `revision` |
| `read` | `id` | `{value: {...}}`，与 `output` 一致 | 本次核准的结果 |
| `update` | `id`、`revision` | `{values: {...}}` | 原 `id` 和新 `revision` |
| `delete` | `id`、`revision` | `{delete: true}` | 原 `id` 和新 `revision` |

读取时，模块可检查 `state.current` 和 `state.revision`。写操作不隐含读取。需要读取当前字段后合并时使用 `merge`，可分别声明 `read`、`update`，其余操作由酒店拒绝。云函数无法在输出里变更调用者、表、行编号或目标操作。新增记录的创建者仍是当前旅者。额外更新不会改变创建者或转移存储额度。

酒店向 `record` 和 `merge` 模块提供梦境内的 `identity.member`、`identity.roles`，包括直接角色和用户组授权的角色编号，不传全店角色和真实账号。造梦者在签名业务代码内检查编辑资格，可以返回 `{"error":"BUSINESS_DENIED"}`。客户端输入的角色不能替代该身份。提交前酒店重新检查身份和权限。`FUNCTION_SCOPE_DENIED` 表示声明未获准或已失效，`BUSINESS_IDENTITY_CHANGED` 表示执行期间身份发生变化。调用方应重新核对状态再操作。

## 代旅者向固定服务发送内容

零费用代发使用 `cloud.operation = "connector"` 和 `sideEffect = "external"`。只允许面向界面的高风险、不可取消、幂等动作。声明中填写服务、固定 HTTPS 目标、POST、用途、内容类别和每日预计次数，`payers` 为空数组，`ceiling` 为零。输入必须符合声明且序列化后不超过 4096 字节。云模块只能返回 `{accepted:boolean}`。

运营者须按下节配置目标，并同时设置 `outboundSend: true`、`whitelist: true`、`maxCost: 0`。付费服务和代发服务不得共享同一目标。实例禁网时不能发送，审批模式还要检查梦境和动作的审批范围与每日次数。设备联网、通知和付款权限都不能批准代发。

旅者先允许当前界面使用该版本的云函数和固定目标。梦境本地后端发起业务操作，酒店本地后端核验动作、版本和输入。宿主使用 `cloudFunctions(...).access(name, version)` 核对 `enabled` 和 `allowed`。当 `outboundPreallowed` 为 `false` 时，调用 `requestSend(name, version, request, input)`，等待独立页面的 `checkManagePrompt` 返回 `actionTaken.confirmed` 为 `outboundSend` 且请求编号一致。取消或过期即停止。当前登录已预允许代发时可省略这一次询问。实际执行仍须用本地模块凭据和同一请求调用 `invoke(name, version, input, request)`。

酒店云后端独立核对授权，执行云模块，并在发送前复查登录、云动作授权、版本、策略、目标和额度。撤回登录预允许后，新请求需要单次确认。撤销云动作授权后，登录预允许和旧的单次确认都不能继续执行。每次发送消耗外联额度，不读取付费密钥或占用费用预算。

提供方接收带酒店生成的 `Idempotency-Key` 的 POST，请求体为 `{id,input}`，应按编号去重并只返回 `{id,accepted}`。不转发登录凭据，不允许重定向。请求发出前先持久记录编号。结果不明时返回 `OUTBOUND_RESULT_UNKNOWN`，原编号不会再次投递。请先向收件方核实，避免另建请求造成重复发送。

## 管理付费调用

付费的 `cloud.operation = "connector"` 动作采用 `payment` 副作用、高风险、不可取消和幂等声明。云 Wasm 只返回 `{accepted:boolean}`。它不能指定支付目标、请求头、方法、凭据或额度。酒店使用已验证的动作声明和旅者确认时绑定的原始参数，不发送账户标识和运行会话。

1. 部署方在 `FUNCTION_CONNECTORS_FILE` 指向的私有 JSON 文件中维护服务数组。每项使用 `id`、`endpoint`、`address`、`maxCost` 和 `whitelist`。`endpoint` 必须与声明的 HTTPS 域名、端口、路径完全一致，`address` 固定公网 IPv4，禁用环境代理、重定向和 HTTP 自动重试。若使用部署方控制的回环 HTTPS 中继，`address` 只能为 `127.0.0.1`，并需在 `relayCa` 提供独立 PEM 根证书。此时只信任这一根证书，仍强制验证服务域名。
2. `FUNCTION_MASTER_FILE` 指向权限受限的独立文件，内容为 32 个随机原始字节。由实例运维与数据库分开保管、分开备份。缺少后不会读取明文替代。密钥在数据库中使用 AES-256-GCM 加密，绑定酒店、梦境、来源、成本账户、接口范围、服务地址、预算与授权记录。改变出口或主密钥前先完成待结算核对与换钥。
3. `off` 全部拒绝。`whitelist` 要求服务目录中的白名单标志。`declared` 允许目录内的声明目标。`approval` 还要求造梦者按目标、动作、用途、字段种类和预计用量申请并经管理员审批，审批可缩小 UTC 日调用上限、退回、拒绝或撤销。改变目标、动作版本或扩大范围需重新审批。以上所有策略均需持钥者授权和旅者逐次确认。
4. `connectorAdministration` 按 `dream/digest/name/actionVersion` 选中动作。造梦者用 `apply` 提交，管理员用 `decide` 处理，双方通过 `status` 读取当前修订。`grant`、`revoke` 与 `charges` 分别在管理员、造梦者或旅者自己的软件授权环境中使用。调用时必须明确选择 `instance`、`creator` 或 `traveler`，全程不切换付款来源，撤销需要指定密钥记录编号。停止使用的历史版本仍可查账和撤销。
5. 酒店本地后端核验梦境本地模块的调用。通过 `cloudFunctions(...).requestCharge(name, version, { payer, request, input })` 打开独立管理页，展示已签名的操作、目标、成本账户、费用上限与请求内容。`checkManagePrompt` 返回的 `actionTaken.confirmed` 必须是 `payment`，且 `actionTaken.request` 必须与本次编号相同，随后才能调用 `charge`。云端执行时复核同一登录会话、完整参数和当前审批范围，事务内消费短期授权。禁止用普通动作同意代替付款确认。

### 提供方协议与恢复

第三方或自管中继必须支持固定最高单价、请求去重和查账。`POST` 接受 `{id,ceiling,input}` 与酒店生成的 `Idempotency-Key`，授权头由酒店设置。`GET` 在同一路径以相同请求头查询原交易。两者都只能返回 `{id,state,cost}`，其中 `state` 为 `charged` 或 `declined`，拒绝时费用必须为零。费用使用服务定义的最小整数计量单位。未提供硬上限或查账能力的服务不能直接接入。

酒店在云模块返回后复核操作、目标、出口、付款来源、密钥和用户确认参数。预留最高费用、建立账单与检查各层日上限在同一事务中完成。发送前再次检查授权并占用本分钟的外联次数。此时已知未发送的失败会释放该笔预留。发送后收到有效回执时释放预留并计入实际费用。超时、重定向、回执异常或无法确定结果时保留预留，原编号重试只查账。凭据、权限或出口变化时停止自动核对，持钥者需与提供方核实。恢复数据不会重新发送旧账单。

实例可为全酒店、单个账号和单个梦境设置每分钟外联次数与每日费用上限，梦境管理员可进一步限制本梦境成员。费用按发起交易的 UTC 日期归集，待核对时按最高金额占用。跨服务的费用总额直接相加，管理员应在服务目录中约定一致的计费单位。此上限不能替代各持钥者授权的账户余额。详情见[动态额度](src/control/README.md)。

去重设计参考 [Stripe 的幂等请求](https://docs.stripe.com/api/idempotent_requests)。酒店额外要求提供方支持按交易号查账，首次提交后只允许发送查询。云端出站、云端代发、设备联网与付款资格分别核准，任何一项都不能自动开放其余权限。

## 验收

`verify-r1-presets.mjs` 在隔离 HTTPS 对端核对普通云函数授权、登录代发预允许、撤销后按次确认、付费隔离、重复请求和拒绝重定向。测试服务独立于酒店的真实出口配置。

`verify-functions.mjs` 用临时构建签名和真实酒店验证入口覆盖并发领取、重放、身份隔离、变更包、伪造输入、撤权、配额失败回滚与燃料审计。`cargo test --lib functions::` 覆盖导入拒绝、燃料耗尽与资源边界。非预览联调还会使用 OpenSSL 动态生成的测试 CA、固定回环的 HTTPS 测试服务和隔离成本账户，复验三类来源、四种策略、并发预算与查账。上述测试不代表宿主界面或真机验收。
