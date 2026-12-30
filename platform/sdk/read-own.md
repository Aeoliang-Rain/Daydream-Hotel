# 只读旅者本人的阅读进度

协议 5 的云函数支持 `readOwn`。酒店以当前旅者身份从梦境的个人云端数据库取出一个固定键，将值交给签名中的 Wasm 模块。适合从个人阅读进度计算展示信息。仅需显示原始进度时，直接使用本人数据库的 `kvGet` 即可。

## 声明

在清单中定义 `journal` 云端数据库，设置 `access` 为 `owner`、`encrypted` 为 `false`，并在 `schema` 启用 `kv`。个人阅读记录有隐私要求时，声明 `classification` 为 `private`，分别说明用途、具体内容和修订号。

```json
{
  "name": "reading.progress",
  "version": 1,
  "layer": "reader",
  "audience": ["ui"],
  "permission": "reading.progress",
  "sideEffect": "none",
  "risk": "medium",
  "input": {},
  "output": { "progress": "integer" },
  "cloud": { "operation": "readOwn", "resource": "journal", "key": "page" },
  "idempotent": true,
  "cancelable": false,
  "maxCalls": 30,
  "timeoutMs": 2000,
  "errors": ["FUNCTION_DISABLED", "FUNCTION_CONSENT_REQUIRED", "COMPUTE_LIMIT"]
}
```

`reader` 是云端 Wasm 层，`bridge` 是梦境本地后端。前端的 `requires` 声明 `bridge` 的接口版本，`allow` 包含 `reading.progress`。`bridge.requires` 声明 `reader` 的接口版本。按[业务模块接入](business.md)配置本地层。风险只能是中或高，受众为 `ui`。键长为 1 至 96 个 UTF-8 字节，不能含控制字符或以 `@` 开头。云函数只读当前旅者在声明库中的固定键，不接收旅者、数据库、键或其他选择条件，不能读取本地或自行加密的数据库。

## 写入和读取

前端用两个意图分别请求首次保存和查看进度。保存时，`page` 是用户选定的页码。

```ts
import { intent } from "@daydream/sdk/guest";

export function interact(id: string, state: { page: number }) {
  if (id === "save") return { call: intent("progress.create", { page: state.page }) };
  if (id === "read") return { call: intent("progress.show") };
  return {};
}
```

在 `local/bridge.policy.json` 中分别发起写入和云端读取。此示例只展示首次保存。再次保存应另设意图，在 `kvSet` 中传回上一次提交结果 `changes` 中的 `revision`。冲突后重新读取并让旅者选择如何合并。

```json
{
  "routes": [
    {
      "intent": "progress.create",
      "operation": "records.request",
      "input": {
        "resource": "journal",
        "operation": {
          "kind": "commit",
          "actions": [{ "kind": "kvSet", "key": "page", "value": { "$": "page" } }]
        }
      },
      "display": ["changes", "replay"]
    },
    {
      "intent": "progress.show",
      "operation": "reading.progress",
      "input": {},
      "display": ["progress"]
    }
  ]
}
```

写权限单独核对。`readOwn` 不具备写入能力。酒店本地后端核实模块身份和实际发起的操作，云端另行核对当前旅者、运行版本、读权限和云函数授权。涉及隐私时还要遵循酒店独立授权页及提醒偏好。关闭授权后，已弹出但尚未交付的读取也会重新检查。

Wasm 收到 `identity`、空 `input` 和 `state.value`，没有记录时值为 `null`。例如返回 `{"value":{"progress":3}}`，前端的 `receive` 会收到 `{ name:"progress.show", value:{progress:3} }`。执行环境不提供数据库句柄或联网能力。酒店记录函数名、版本、请求号和计算用量，不把个人进度保存为函数回执。
