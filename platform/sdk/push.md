# 梦境通知与提醒

适用于 `@daydream/sdk` 0.5.1、协议 5。通知只传达“哪个梦境有新动态”。如需显示正文，请在打开梦境并重新确认访问权后读取。平台不会向梦境返回设备登记信息、推送地址或酒店会话。

## 造梦者

在发布清单的顶层加入如下声明。完整示例见源码仓库 `platform/examples/reminder`。

```json
{
  "notifications": [
    {
      "id": "timer",
      "label": "休息一下",
      "path": "/break",
      "layers": ["main"],
      "kinds": ["instant", "scheduled", "remote"]
    }
  ]
}
```

- 一个包最多声明 12 个不同类别。`id` 长度为 1 至 36 个字符，限英文字母、数字、短横线和下划线。保留的 `secure` 类别由平台为加密通信生成。
- `layers` 只能引用此包里的前端层。`path` 是梦境内部路径，最长 128 字节，从 `/` 开始，各段遵守 `id` 的字符和长度限制。外部 URL、查询串、空路径段及父目录均不接受。
- 旅者在梦境内打开「通知偏好」，为每个类别选择种类、静音、每小时上限和免打扰时间。起止时间相同表示全天不设免打扰。计算使用保存时的 UTC 偏移，跨时区或切换夏令时后请重新保存。保存会清除该类别的待收提醒，并请求原生客户端清理该梦境旧的系统计划。新签名包需按新摘要授权。
- 实例策略对应 `notifyInstant`、`notifyScheduled`、`notifyRemote`。实例开放后仍需旅者授权，并满足系统通知权限。两种远程授权需分开考虑，分别是允许某个梦境提醒、允许本次登录采用某条通道。

SDK 的 `notifications` 方法生成一次调用描述，由交互函数返回给宿主执行。直接填写调用描述的例子见 `examples/reminder/frontend/main.ts`。以下写法适合已打包 SDK 的前端。

```ts
import { notifications } from "@daydream/sdk"

export function interact(action: string, state: { due: number; reminderId: string; member: string }) {
  switch (action) {
    case "inspect": return { call: notifications.status("timer") }
    case "now": return { call: notifications.send("timer") }
    case "later": return { call: notifications.schedule("timer", state.due) }
    case "list": return { call: notifications.listScheduled() }
    case "cancel": return { call: notifications.cancel(state.reminderId) }
    case "remote": return { call: notifications.send("timer", state.member) }
  }
}
```

| 调用 | 结果与边界 |
| --- | --- |
| `status` | 每种已声明的能力分别返回状态。`CONSENT_REQUIRED` 需要旅者同意，`MUTED` 为静音，`SYSTEM_DENIED` 表示系统阻止，`SYSTEM_PROMPT` 尚待浏览器授权，`UNSUPPORTED` 或 `UNAVAILABLE` 表示缺少设备能力。`SYSTEM_MANAGED` 表示 Windows 尚未明确返回开关状态。酒店拒绝可返回具体策略原因。`AUTHORIZED` 代表当前授权，投递仍受频率、时段、连接和系统限制。 |
| `send(category)` | 请求立即提醒。`sent` 表示已交给本机接口，不能证明用户看过。 |
| `schedule` | `due` 是 Unix 秒，原生端要求距当前至少 10 秒、最多 365 天。只有系统接受后才返回 `scheduled`、`id` 和 `at`。当前安排速率和目标时段均受限制，取消或系统拒绝后也可能占用本次预约额度。 |
| `listScheduled`、`cancel` | 只操作本酒店、本账号、本梦境的系统计划。取消后可通过列表复查。 |
| `send(category, member)` | 目标为本梦境的成员标识。跨账号接收需收件人明确允许该发送成员。`accepted` 只表示服务已接收请求，不透露收件人是否存在或是否同意。 |

从提醒进入时，宿主会将清单声明的 `{path, category}` 作为 `view(state, environment, notice)` 的第三个参数一次性提供。字段缺失时应打开默认页。Windows 和 Android 的系统通知使用一次性设备票据。点击后复核酒店、账号、当前包、授权和数据代次，校验成功后才交给梦境处理。需要联网重新核验。请勿根据提醒推断用户拥有数据访问权。

## 系统行为

Windows 用系统 Toast 负责定时提醒，Android 使用 AlarmManager 非精确闹钟。网页支持浏览器允许的即时通知，不提供离线定时计划。设置新计划需要在线核验，已接受的计划可以脱离梦境进程和网络执行。系统休眠、勿扰、应用强制停止等均可能延迟或阻止送达。设备离线时不能即时得知其他设备撤权。系统通知只带来源标识和通用提醒，不附消息正文。

Windows 在旅者允许后台在线、酒店连接已登记且系统可通知时，可在关闭窗口后由托盘内核继续订阅。完全退出、账号登出或设备暂停网络时不承诺远程即时送达。网页与 Android 的酒店连接依赖客户端处于可运行状态。不同设备可分别选择推送通道。恢复连接后只拉取仍有效的事件，按本次登录和事件标识去重，不重放已读或过期事件。

部署与验收步骤见源码仓库 `platform/src/push/README.md`。
