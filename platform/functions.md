# 酒店云函数 · SDK 0.5.1

云函数在实例中默认关闭。实例管理员在 `functionPolicy` 读取开关与修订号，使用 `setFunctionPolicy` 提交当前修订号、`enabled`、`network` 和 `perMinute`。开启后默认禁止外联。关闭会清空已有的函数授权。每个旅者在同一梦境中的调用共享每分钟限额，另受动作自己的 `maxCalls` 限制。重复读取同一请求的结果不消耗新的执行额度。

## 构建晨光积分

`examples/points` 包含一个 TypeScript 前端和一个使用 `daydream-guest` 的 Rust 云模块。它用本地转发声明限定可请求的积分操作。积分计算与发放仍由云模块完成。已构建的 `cloud/points.wasm` 对应 `cloud/src/lib.rs`。按项目构建说明安装 SDK 与 Rust 的 `wasm32-unknown-unknown` 目标后，在此目录执行以下操作。

1. 在 `cloud` 中用 `cargo build --locked --release --target wasm32-unknown-unknown` 生成 `cloud_points.wasm`。对公开构建使用 `--remap-path-prefix` 映射本机目录，将产物放回 `cloud/points.wasm`。
2. 在示例项目目录执行 `daydream build .` 与 `daydream verify .`。通过酒店验证的完整包保存在酒店。目录和 `open` 的返回体不会包含云模块字节。需要保密源代码的项目还应独立控制源仓库的可见性。
3. 实例管理员启用云函数后，旅者打开已批准版本，由官方宿主依据活动前端、动作、版本、所需权限和影响独立显示确认。梦境只能请求调用，不能代答。

`points.claim` 每个 UTC 自然日每位有效成员可领取一次。同一酒店、梦境、旅者、动作在不同前端、设备与版本共享同一领取记录。积分数量由已签名动作的 `cloud.amount` 给出。前端唯一有效输入为 `{}`。只读计算可使用 `cloud.operation = "compute"` 和 `sideEffect = "none"`，不获得任何表权限。

```ts
// 在可信宿主内绑定真实包上下文和当前生效的前端。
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

酒店按当前旅者、梦境、实例、成员、版本、包摘要、动作版本、前端声明和生效策略构造调用上下文。私有函数数据库不赋予前端通用读写权限。`daily` 只可使用同一梦境声明的 `cloud/function/ordinary` 非加密键值库，按当前旅者和动作隔离。云端隐私读取、加密资源明文、跨梦境写入一律不开放给此操作。酒店在分配资源前再次检查 `cloudCompute` 和适用的 `read`、`write` 策略。

执行引擎在独立工作线程使用没有主机导入的 Wasm 实例。禁止启动段、文件系统、套接字和任意数据库接口。单次线性内存最多 16 MiB，输入最多 16 KiB，结果最多 8 KiB，指令燃料上限 2,000,000，超时不超过 3 秒。每进程最多四个并发执行槽。超时后的剩余解释器工作占用原槽，无法提交业务效果。无定时触发、出站网络或客户端下发云模块的隐式路径。

酒店在同一数据库事务中保留日领取记录、核对返回契约、更新带配额和双副本的余额日志、写入回执和审计。执行陷阱、超额度或返回值与领取规则不符时整笔回滚。数据回档恢复日志，不回放动作。日领取防重记录与权限独立于数据快照，回档不会再次发放已领的奖励。

## 管理付费调用

`cloud.operation = "connector"` 的动作采用 `payment` 副作用、高风险、不可取消和幂等声明。云 Wasm 只返回 `{accepted:boolean}`。它不能指定支付目标、请求头、方法、凭据或额度。酒店使用已验证的动作声明和旅者确认时绑定的原始参数，不发送账户标识和运行会话。

1. 部署方在 `FUNCTION_CONNECTORS_FILE` 指向的私有 JSON 文件中维护服务数组。每项使用 `id`、`endpoint`、`address`、`maxCost` 和 `whitelist`。`endpoint` 必须与声明的 HTTPS 域名、端口、路径完全一致，`address` 固定公网 IPv4，禁用环境代理、重定向和 HTTP 自动重试。若使用部署方控制的回环 HTTPS 中继，`address` 只能为 `127.0.0.1`，并需在 `relayCa` 提供独立 PEM 根证书。此时只信任这一根证书，仍强制验证服务域名。
2. `FUNCTION_MASTER_FILE` 指向权限受限的独立文件，内容为 32 个随机原始字节。由实例运维与数据库分开保管、分开备份。缺少后不会读取明文替代。密钥在数据库中使用 AES-256-GCM 加密，绑定酒店、梦境、来源、成本账户、接口范围、服务地址、预算与授权记录。改变出口或主密钥前先完成待结算核对与换钥。
3. `off` 全部拒绝。`whitelist` 要求服务目录中的白名单标志。`declared` 允许目录内的声明目标。`approval` 还要求造梦者按目标、动作、用途、字段种类和预计用量申请并经管理员审批，审批可缩小 UTC 日调用上限、退回、拒绝或撤销。改变目标或扩大范围需重新审批。以上所有策略均需持钥者授权和旅者逐次确认。
4. `connectorAdministration` 按 `dream/digest/name/actionVersion` 选中动作。造梦者用 `apply` 提交，管理员用 `decide` 处理，双方通过 `status` 读取当前修订。`grant`、`revoke` 与 `charges` 分别在管理员、造梦者或旅者自己的软件授权环境中使用。调用时必须明确选择 `instance`、`creator` 或 `traveler`，全程不切换付款来源，撤销需要指定密钥记录编号。停止使用的历史版本仍可查账和撤销。
5. 可信宿主按已签名内容展示目标、成本账户、费用上限与请求内容。只有在旅者确认后，才能使用 `functionApproval` 传入 `{payer,input,request}`。批准绑定完整参数及权限修订，90 秒有效，调用 `cloudFunctions(...).charge` 时只消费一次。仅在参数和请求号完全一致时重试。宿主未实现该确认流程时保持禁用，不能用普通动作同意替代。

### 提供方协议与恢复

第三方或自管中继必须支持固定最高单价、请求去重和查账。`POST` 接受 `{id,ceiling,input}` 与酒店生成的 `Idempotency-Key`，授权头由酒店设置。`GET` 在同一路径以相同请求头查询原交易。两者都只能返回 `{id,state,cost}`，其中 `state` 为 `charged` 或 `declined`，拒绝时费用必须为零。费用使用服务定义的最小整数计量单位。未提供硬上限或查账能力的服务不能直接接入。

酒店先在事务内占用最高费用并保存账单，提交后才发送一次。跨旅者并发会共享所选成本账户的真实余额。有效回执释放预留并记录实际费用。超时、重定向、回执异常或数据库中断后返回待核对状态，重新调用只查账。凭据、权限或出口已变更时停止自动核对，保留占用，需由持钥者和服务提供方核实。恢复数据不会重新发送旧账单。

## 验收

`verify-functions.mjs` 用临时构建签名和真实酒店验证入口覆盖并发领取、重放、身份隔离、变更包、伪造输入、撤权、配额失败回滚与燃料审计。`cargo test --lib functions::` 覆盖导入拒绝、燃料耗尽与资源边界。非预览联调还会使用 OpenSSL 动态生成的测试 CA、固定回环的 HTTPS 测试服务和隔离成本账户，复验三类来源、四种策略、并发预算与查账。上述测试不代表宿主界面或真机验收。
