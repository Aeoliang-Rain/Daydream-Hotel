# 设备计算

SDK 0.5.0，协议 5。梦境前端从 `@daydream/sdk/guest` 导入 `compute`，返回的操作交给宿主执行。构建器只从当前 SDK 包解析这个入口，不从项目的依赖目录加载任何包。生成的锁文件记录实际打包的帮助模块摘要。

## 调用与结果

每次交互可以返回一个 `{call}`。宿主以 `{name, value}` 通知 `receive`，失败时检查 `value.error`。先用 `compute.status()` 检查可用性、已核验模块摘要、活动任务数、缓冲占用与生效的各项上限。额度不足时由梦境自行决定下一步。

```ts
import { compute } from "@daydream/sdk/guest";
import { request } from "./bindings.ts";

export function interact(id, state) {
  const begin = request("scan.begin", { file: "YQo" }).call;
  if (id === "once") return { call: compute.run(begin) };
  if (id === "load") return { call: compute.load("stream") };
  if (id === "send") return { call: compute.step(state.id, state.steps, begin) };
  if (id === "read") return { call: compute.read(state.id, state.steps) };
  if (id === "stop") return { call: compute.cancel(state.id) };
  return {};
}
```

示例沿用潮汐读数的操作声明。文件参数是静态示例数据。真实文件要使用宿主的临时选取界面。不要把任意路径、账号、令牌或系统句柄放入调用参数。

- 单次运行使用空初始状态，返回 `value`、`fuel` 和 `revision`，完成后立即释放。
- 持续计算用 `load("session")`。将返回的 `id` 和 `steps` 交给 `step`，成功时用返回的 `task` 更新这两个值，从 `result` 读取动作结果。两个任务的状态相互独立。
- 流式计算用 `load("stream")`。每次 `step` 成功都返回最新任务信息。等 `ready` 为真时以新步号调用 `read`，读完才可继续写。未读结果会触发 `BACKPRESSURE`，过期步号会触发 `STEP_CONFLICT`。收到网络错误先查 `status(id)`，不要盲目重复写入。
- `pause(id)` 和 `resume(id)` 控制后续步骤。`cancel(id)` 丢弃结果，`release(id)` 正常释放任务。两者都在步骤边界生效。运行中的单步另有 Wasm 指令、内存、时间和输入输出限制。闲置计时在暂停期间有效，查询不会续期。

## 生命周期与边界

同一签名模块可以复用已编译的代码。每次执行都重新隔离线性内存，只保留经过大小和结构校验的显式 JSON 状态。计算任务不挂接梦境的持久化数据库。使用持久化状态的模块继续通过普通动作入口访问账本。计算操作仅接受当前前端声明并有权执行的低风险 `compute` 动作，操作名、版本、输入与输出需符合发布清单。

任务归属于当前客户端会话、酒店、旅者、梦境、包、数据代次和前端连接。会话结束、授权失效、断开前端或计算额度改变会使任务失效。兼容更新通知本身不修改当前任务。重新连接后请查询当前额度。没有长期后台授权时，切到后台不再推进计算。独立 Web 的 Rust 服务运行在部署方，相关输入会交给该服务处理。

`limits` 返回并发槽位、内存（MiB）、总缓冲字节数、单步时限和闲置时限（毫秒）、单步输入输出字节数、单步指令预算、最大步数。状态中的 `elapsedMicros` 为已完成步骤的累计耗时（微秒），`fuelUsed` 为累计消耗的指令预算。任务编号仅用于选中当前连接内的任务，不具备授权能力。
