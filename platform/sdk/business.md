# 由梦境本地后端发起业务请求

同一次打卡有三段不同的判断。梦境前端说明旅者想做什么。梦境本地后端决定申请哪一个云动作、用什么输入，并在结果回来后选择给界面看的字段。酒店本地后端在这个模块实际执行时记录身份和请求，逐步复核运行、权限及设备条件。酒店云后端另行核对账号、运行包、动作、数据权限及额度。拒绝或超时时，界面不得改走通用云接口。

## 三个接入层

| 酒店的接入层 | 梦境的实现 | 谁作决定 |
| --- | --- | --- |
| 酒店前端，含宿主 | 展示、交互、选择页面 | 宿主检查窗口、手势和设备是否可用。梦境前端不持有账号凭据或服务票据 |
| 酒店本地后端 | 受限的 JS 业务规则或 WASM 模块 | 梦境本地模块发起操作。酒店本地后端验证实际模块，执行本机鉴权，必要时转发云请求 |
| 酒店云后端 | 已发布的受控云函数 | 酒店核验云权限，执行受限动作，按原调用者权限或另行批准的附加权限访问数据 |

宿主能看到当前打开的包、页面和声明的依赖。依赖只用于选择可执行的模块。页面名称、目标模块声明、控制面授权甚至一张先前成功的收据都不能证明模块已经发起当前操作。内置梦境和普通梦境遵守同一约束。没有本地层的界面可以显示随包提供的静态内容、查询自身版本，不具备读取日记、申请设备或调用云函数的入口。

原生客户端由随应用启动的酒店本地后端管理运行。真正的 Web 在同一浏览器的独立后端 Worker 内做相同判断，授权云请求由站点复核。兼容性 Web 由站点上受限的酒店本地后端执行，依次要求运营者开放和旅者授权，设备操作还要在旅者的浏览器得到许可。酒店自带站点和独立站点各自可以采用这两种架构。

## 梦境前端

前端从 `@daydream/sdk/guest` 导入 `intent`。它只构造交互消息。由本地层发起的 `points.claim` 在这里对应 `visit.checkIn`。界面收到的是原意图名和本地模块交付的值。

```ts
import { intent } from "@daydream/sdk/guest"

export function interact(id: string) {
  if (id === "claim") return { call: intent("visit.checkIn") }
  return {}
}

export function receive({ name, value }: { name: string, value: unknown }) {
  if (name === "visit.checkIn") return { state: value }
  return {}
}
```

前端仍可调用自己获准使用的本地 WASM 动作，例如 `notes.list`。酒店调用该动作的真实实现后才能得到输出。显式的计算任务可以用 `compute.load`、`compute.step` 和任务控制方法。标准 SDK 里的服务描述工具可用于构造模块请求和测试载荷，前端直接返回服务请求不会取得权限。

## 受控 JS 规则

造梦者在项目中的 `local/bridge.policy.json` 声明意图、固定操作、输入和展示字段。构建器只允许固定的 JS 构造器与规范化 JSON，禁止任意脚本。酒店本地后端验证模块摘要后解释签名规则。

```json
{
  "routes": [
    {
      "intent": "visit.checkIn",
      "operation": "points.claim",
      "input": {},
      "display": ["balance", "amount", "day", "awarded"]
    },
    {
      "intent": "open.journal",
      "operation": "records.request",
      "input": {
        "resource": "journal",
        "operation": {"kind": "get", "object": "48120eef-b50a-429d-b8ff-23822b14fd3b"}
      },
      "display": ["revision", "value"]
    }
  ]
}
```

本例假定包中已声明本人可用的日记库和云函数。前端需要声明对本地层的接口依赖和可用动作。本地层另行声明对云层的依赖。不同页面可以用规则的 `source` 区分。一个页面上的同名意图必须唯一。

输入可以含固定值和引用，例如 `{"$":"text"}` 只取意图参数里的 `text`。模块固定资源、操作种类和设备范围。改变参数无法把 `open.journal` 改成删除，或换成通讯录。展示时只保留 `display` 列出的现有顶层字段和错误码。明确指定 `"all"` 可完整交付结果。造梦空间可以从 `@daydream/sdk/developer` 导入 `BusinessRoute`、`BusinessIntent` 和 `localPolicySource` 检查规则并生成相同的规范文本。

酒店本地后端在读取本地对象时鉴权。读取云对象时酒店云后端独立鉴权。同一次逻辑读取的提醒和批准轮询沿用同一个请求标识，提醒不授予业务读写、附件或解密权限。梦境本地后端可以让前端显示完整日记正文，也可以只交付标题。隐私对象的内容和用途都要写明，例如“旅行日记正文”和“旅者回顾当天的行程”。用途不同且不应一同读取的内容请分库或分文件夹。

## WASM 模块

本地层在 `intents` 声明可发起的操作，每项包含 `intent`、`operation`、`source`、`scope` 和 `purpose`。例如测量声音分段大小的模块允许 `meter.begin` 请求 `capture.process`，限定 `source` 为 `main`，`scope` 为 `microphone`。同包的其他处理器不能使用这份声明。

* `dispatch` 阶段收到 `{phase, source, intent}`。模块检查意图和参数，通过 `daydream_guest::issue` 返回一次精确的服务请求。报错、超限、范围不符或模块未获准时不会发起采集。
* `present` 阶段收到 `{phase, source, intent, call, value}`。模块返回 `{"value":...}`，也可以用 `daydream_guest::present_fields` 选择字段。展示结果不能触发下一次服务调用。
* 私密 `localState` 的动作在取出状态前还需通过 `openState` 阶段。模块核实 `source`、`resource` 和 `action`，用 `daydream_guest::request_state` 确认要读的资源。酒店认证和提醒随后独立进行。
* 流式或持续计算中的额外服务请求继续走 `services` 声明、交互确认和独立的 `compute.authorize`。下一步只交给发起请求的计算任务。任务终止或切换页面后，旧请求失效。

计算沿用运行时的内存、执行预算、输入输出和时限约束。模块没有环境凭据或任意操作系统接口。一次意图最多 32 KiB，单次服务描述和展示输入最多 64 KiB。超过显示上限时应改用较小的查询、分页或受控附件接口。

## 酒店客户端接入

在 `@daydream/sdk/client` 使用 `businessSession`。先通过本地接口附加已打开的界面，取得 `session` 和 `channel`。酒店前端只把真实交互交给 `dispatch`。需要分步调用的服务由各自适配器接收精确的 `call`，在本地 RPC 顶层携带相应的 `dreamCall`。普通设备检查、分片、同一读取的提醒轮询各有独立的阶段限制。完成后用 `present` 取得展示值，提前退出用 `cancel` 释放请求。

```ts
const surface = businessSession(rpc, identity, {session, channel}, stillAttached)
const issued = await surface.dispatch(interaction)
try {
  const value = await runCheckedService(issued.call, issued.ticket)
  const display = await surface.present(issued.ticket, value)
  return {name: interaction.name, value: display}
} catch (error) {
  await surface.cancel(issued.ticket).catch(() => {})
  throw error
}
```

这里的 `runCheckedService` 代表客户端的相应服务适配器。云函数把通过输出校验的业务值交给 `present`。设备、授权和付费沿用各自独立的确认界面。票据由酒店本地后端在执行模块时创建，限定当前账号、实例、包摘要、数据代次、前端通道、模块、动作和输入。重新附加、撤权、换包、超时和关闭都会使相应请求失效。禁止向梦境前端或外部服务发送原票据，禁止将其保存为长期授权。

兼容性 Web 不提供旅者设备的持久文件系统。仅当项目明确声明 `requirements.temporaryState: true`、`offline: "online"`，且本地对象只有指定的普通 `localState` 数据库时，运营者和旅者才可允许本次会话使用受限内存账本。切换账号、退出或会话结束时不保留这份临时状态。持久账本、私密对象和离线数据不会降级为临时存储。

## 连续事件

持续定位和采集各有自己的展示范围。JS 的 `location.watch` 和 `capture.start` 复用本次规则的 `display`。WASM 执行这两个操作时返回 `{call,events}`，`events` 可以是字段名数组或 `"all"`。酒店按本次启动成功的 `watch` 或 `session` 关联连续事件，每次复核设备授权后再按字段交付。`location` 示例不交付 `fix`，`capture` 示例仅交付设备和会话号。界面可以据此计数，无需读取坐标或原始音视频。需要事先处理的音频可见 `pulse`，采集交给已验证的本地 WASM 处理器，只有计算结果交给界面。

## 设计依据与验证

[Chrome 扩展消息的安全注意事项](https://developer.chrome.com/docs/extensions/develop/concepts/messaging#security-considerations)建议校验低信任一侧发来的输入并限制高权限操作。[Tauri 的能力边界](https://v2.tauri.app/security/capabilities/)说明多个作用域可以共同影响窗口的权限。这里将界面依赖用于调度，另按实际执行的本地模块逐次核验授权，避免同包模块自动继承权限。

SDK 的 `program.test.mjs` 对 JS 和 WASM 执行相同的打卡、日记、设备和月报正反例。共享运行时测试另验证实际票据、过期、重新附加、模块替换、越权和撤销。真实设备授权、付费和云端数据权限仍需在对应产品环境中验证。
