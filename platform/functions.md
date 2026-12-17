# 酒店云函数 · SDK 0.5.0

云函数在实例中默认关闭。实例管理员在 `functionPolicy` 读取开关与修订号，使用 `setFunctionPolicy` 提交当前修订号、`enabled`、`network` 和 `perMinute`。开启后默认禁止外联。关闭会清空已有的函数授权。每个旅者在同一梦境中的调用共享每分钟限额，另受动作自己的 `maxCalls` 限制。重复读取同一请求的结果不消耗新的执行额度。

## 构建晨光积分

`examples/points` 包含一个 TypeScript 前端和一个使用 `daydream-guest` 的 Rust 云模块。它无需本地梦境模块。已构建的 `cloud/points.wasm` 对应 `cloud/src/lib.rs`。按项目构建说明安装 SDK 与 Rust 的 `wasm32-unknown-unknown` 目标后，在此目录执行以下操作。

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

## 验收

`verify-functions.mjs` 用临时构建签名和真实酒店验证入口覆盖并发领取、重放、身份隔离、变更包、伪造输入、撤权、配额失败回滚与燃料审计。`cargo test --lib functions::` 覆盖导入拒绝、燃料耗尽与资源边界。上述测试不代表宿主界面或真机验收。
