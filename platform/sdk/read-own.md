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

`reader` 是云端 Wasm 层。前端须在 `requires` 声明所需接口版本，在 `allow` 列出 `reading.progress`。风险只能是中或高，调用者仅限获准的前端。键长为 1 至 96 个 UTF-8 字节，不能含控制字符或以 `@` 开头。禁止传入旅者、数据库、键或其他选择条件。云端函数不能读取本地或加密数据库。

## 写入和读取

旅者首次保存阅读进度时，前端可返回以下普通记录调用。再次保存须在 `kvSet` 动作中带上一次提交返回的 `revision`，遇到冲突先重新读取，再交给旅者决定如何合并。记录写权限和私密数据规则单独生效。云函数本身无写入能力。

```ts
const save = {
  name: "records.request", version: 1,
  input: {
    resource: "journal",
    operation: { kind: "commit", actions: [{ kind: "kvSet", key: "page", value: 3 }] }
  }
};
const read = { name: "reading.progress", version: 1, input: {} };
```

在梦境交互中按需返回 `{ call: save }` 或 `{ call: read }`。宿主执行读取前检查酒店是否开放云函数、当前旅者是否允许这项函数、是否具有读取权限。涉及隐私时还要遵循酒店独立授权页及提醒偏好。直接发送 `callFunction` 会收到 `PRIVACY_REQUIRED`。关闭授权后，已弹出但尚未交付的读取也会重新检查。

Wasm 收到 `identity`、空 `input` 和 `state.value`，没有记录时值为 `null`。例如返回 `{"value":{"progress":3}}`，前端的 `receive` 会收到 `{ name:"reading.progress", value:{progress:3} }`。执行环境不提供数据库句柄或联网能力。酒店记录函数名、版本、请求号和计算用量，不把个人进度保存为函数回执。
