# 设备计算

SDK 0.5.1，协议 5。梦境前端从 `@daydream/sdk/guest` 导入 `compute`，返回的操作交给宿主执行。构建器只从当前 SDK 包解析这个入口，不从项目的依赖目录加载任何包。生成的锁文件记录实际打包的帮助模块摘要。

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

## 一个梦境使用多个本机模块

每个本地层须有独立名称、版本、接口和包内摘要。前端在 `requires` 指定要使用的层与接口，在 `allow` 中列出动作。动作名在整个梦境内唯一。宿主依据已验证的动作声明查找接收模块，前端不能改派其他模块。部署者仍可关闭本机计算。

`compute.status()` 的 `modules` 只列出当前前端获准调用计算动作的本机模块及其摘要。恰好可见一个时，同时返回顶层 `module` 和 `digest`。多个或零个时这两个字段为 `null`。检查 `available` 和实时额度后再启动。

```ts
import { compute } from "@daydream/sdk/guest";

export function interact(id: string) {
  if (id === "list") return { call: compute.status() };
  if (id === "load") return { call: compute.load("session", "notebook") };
  return {};
}
```

多个模块可见时，`load` 的第二个参数必须指定模块名称。会话创建后不能换模块。`run` 由动作绑定的层决定接收方。受管采集使用签名中的 `processor`，前端只调用 `capture.process`，无需选择模块。

各层的常驻状态和修订号互相隔离，流和会话的临时状态各自独立。并发和缓冲额度由整个梦境共享。使用 `requirements.localState` 的包只允许一个本地层，避免多个模块自动共享一份数据库。需要多个模块时请去掉这一自动持久化声明。

## 本机模块请求宿主服务

参考工具包中的 `compass`（旅途罗盘）。使用配套 Rust SDK 的 `request_service` 发出一次请求，使用 `service_result` 处理本步骤的答复。示例分别检查额度、天气服务配置、设备信任和定位状态。实例未配置天气服务时，查询可能返回不可用。此例不定位、不读取聊天消息。

在本地模块的 `services` 中声明调用来源、动作、SDK 操作、范围和用途。每个声明只关联一个前端和一个动作。动作须为低风险、仅供界面使用的计算动作。上级梦境、前端和相应业务权限仍分别生效。使用麦克风、摄像或录屏的有序媒体流另见 `capture.md` 的处理器规则。

```json
{
  "services": [
    {
      "source": "main",
      "action": "check.capacity",
      "operation": "env.getLimits",
      "scope": "",
      "purpose": "查看本机任务的并发额度"
    }
  ]
}
```

```rust
use daydream_guest::{Value, json, module, request_service, service_result};

fn inspect(call: Value) -> Value {
    let Some(result) = service_result(&call) else {
        return request_service("env.getLimits", json!({}));
    };
    let Some(slots) = result["computeSlots"].as_u64() else {
        return json!({"error":"UNAVAILABLE"});
    };
    json!({"value":{"slots":slots}})
}
module!(inspect);
```

- 用 `compute.status()` 读取可见模块及其 `services`。清单列出申请资格。系统授权、实例开关、可用额度、登录状态和业务范围由宿主按实际操作复核。
- 用 `compute.access("compass", "check.weather", "net.status", "weather")` 查询当前前端下单项声明。第四项为声明的作用域，没有时省略。采集处理传 `capture.process` 和设备名。宿主只查询平台条件和当前策略，不打开设备、不取记录、不请求第三方，也不弹出确认。
- `UNDECLARED` 表示没有匹配的模块声明，`UNSUPPORTED_HOST` 表示当前宿主缺少执行条件，`POLICY_DISABLED` 附带受限能力和原因，`CONSENT_REQUIRED` 表示实际操作仍需用户授权。`UNKNOWN` 时无法确认条件。查询失败、离线或收到旧结果均不能代替当前授权。地址、房间、记录范围、设备系统授权与精确额度在操作时再检查。
- 旅者在前台操作触发 `step`。在已安装客户端中，宿主核对声明并单次询问。旅者确认后，宿主重新校验当前任务，执行标准 SDK 调用。相应隐私、设备、联网、跨梦境及加密会话仍走原授权流程。独立 Web 服务无法接收本机答复。
- 一个步骤至多请求一次服务。第一次返回请求描述，宿主携结果重新调用同一动作。两次都消耗执行额度。再次调用前，模块应先检查 `service_result`，避免重复请求。两次之间只保留原参数和此前已提交的任务状态。交给前端的结果仍须符合动作输出定义。
- 网络状态或单次请求的范围是服务 ID。通知使用类别 ID，记录和文件用资源 ID，剪贴板用 `text` 或 `rich`，加密会话打开用 `read` 或 `send`，跨梦境发现用已声明的动作名，跨梦境执行使用已批准的目标调用编号。定位状态、单次定位、成员选择和额度等无额外参数范围时填空字符串。范围不得使用通配符。
- 拒绝、过期、关闭窗口、撤权或切换版本后不可补交旧答复。遇到 `MODULE_UNDECLARED` 请核对清单，`NATIVE_REQUIRED` 表示需要本机宿主，`FOREGROUND_REQUIRED` 表示需要重新回到前台操作，`ACCESS_DECLINED` 表示旅者拒绝。出错后重新检查任务状态。涉及写入时先核对实际结果，不能自动重放。

## 运行许可与更新

开启梦境时，受控计算和普通本机存储可分别选择仅本次运行。此选择只适用于当前账号、本次登录、梦境、签名包和数据代次。酒店只用一次待确认记录启动一次在线运行。停止该运行、登出、撤回对应权限或登录过期后失效。临时许可不能下载离线包，也不能解锁加强保护区。仅关闭前台而已获准的后台任务仍在运行时，仍要遵守后台任务的独立期限。

客户端查询 `permissions` 时可传 `detail: true` 查看尚待复核的本地模块。签名包更新后，保留未变模块和范围未扩大的许可。新增、扩大或改动的模块会单列。使用 `allowProgram` 时，`allow` 为完整能力清单，`review` 为旅者看到的待确认能力，`reviewModules` 为具体待确认模块，`temporary` 只可包含其中尚未授予的 `localCompute` 和 `localState`。若另一窗口变更了待确认范围，请刷新授权页。临时许可与隐私内容免提醒分别管理。

## 生命周期与边界

同一签名模块可以复用已编译的代码。每次执行都重新隔离线性内存，只保留经过大小和结构校验的显式 JSON 状态。计算任务不挂接梦境的持久化数据库。使用持久化状态的模块继续通过普通动作入口访问账本。计算操作仅接受当前前端声明并有权执行的低风险 `compute` 动作，操作名、版本、输入与输出需符合发布清单。

任务归属于当前客户端会话、酒店、旅者、梦境、包、数据代次和前端连接。会话结束、授权失效、断开前端或计算额度改变会使任务失效。兼容更新通知本身不修改当前任务。重新连接后请查询当前额度。普通计算会话在切到后台后不再推进。需要继续执行时，单独声明并申请[限时或长期后台计算](background.md)。真正 Web 的酒店本地后端与前端在同一浏览器中运行。兼容性 Web 的限权本地后端运行在部署方，相关计算输入会交给该服务处理，设备采集分片不得经此通路发送。

`limits` 返回并发槽位、内存（MiB）、总缓冲字节数、单步时限和闲置时限（毫秒）、单步输入输出字节数、单步指令预算、最大步数。状态中的 `elapsedMicros` 为已完成步骤的累计耗时（微秒），`fuelUsed` 为累计消耗的指令预算。任务编号仅用于选中当前连接内的任务，不具备授权能力。
