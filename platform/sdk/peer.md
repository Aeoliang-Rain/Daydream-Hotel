# 在两个梦境之间传递任务

SDK 0.5.0 使用协议 5。造梦者把跨梦境操作写入发布清单，由旅者在客户端的「梦境委托」里核对授权。整个过程需要联网。调用方读取不到其他梦境的控件、截图、凭据、数据库或密钥。

## 先跑示例

在开发实例中构建并上架 `examples/radio`、`examples/report` 和 `examples/conductor`，分别授权旅者运行。前两个示例使用本地 WebAssembly 模块。要重新生成报表模块，在 `examples/report/local` 执行以下命令，再把 `target/wasm32-unknown-unknown/release/report.wasm` 放到同目录的 `report.wasm`。

```sh
cargo build --locked --release --target wasm32-unknown-unknown
```

1. 打开梦境助手（conductor），选择「发现已授权操作」。初始结果为空。
2. 展开「梦境委托」，选择播放器，核对 `music.status` 第 1 版。确认后允许此操作。尝试 `music.export` 时酒店会拒绝。自动化专用动作不会开放给其他梦境。
3. 为报表示例授权 `report.show` 和 `report.inspect`。重新发现后，读取播放状态或打开月报。切回助手可看到播放次数或目标返回的页面标识。
4. 在助手中选择报表文件，经旅者确认后读取文件大小。重复使用、等待超过 30 秒或撤销授权后重试都会失败。
5. 在已授权列表选择或取消默认处理梦境。该操作不延长有效期，不授予新权限。若存在多个处理者，调用者应先匹配默认项或请求旅者选择。

## 声明与调用

来源界面在 `entries.main.imports` 中声明所需操作名称，最多 16 个。目标在 `actions` 声明名称、正整数版次、输入输出字段、层、权限、风险、时限、调用上限及受众。只有 `audience` 包含 `dream` 的低风险无副作用操作可用。支持两类目标。

* `compute` 对应本地 WebAssembly 的只读计算，使用与旅者界面相同的操作实现。宿主按权限启动尚未运行的目标。带私有状态存储或资源的包不能作为本版委托目标。
* `navigate` 对应默认前端的指定页面。路由只向梦境开放。它在独立的干净模块里处理 `visit({source,name,version,input})`，返回 `{state,value}`。宿主校验一次性票据和输出结构后，用 `state` 更新目标页面，只把 `value` 传回调用者。该入口无法透传调用、读取既有页面状态或获得同一旅者的其他权限。

从 SDK 导出 `peers`。下列函数分别构造一次 `interact` 返回的 `call`。运行在隔离环境的界面也可直接构造相同结构，参考助手示例。每次通过 `receive({name,value}, state)` 接收一个结果，不能从 `receive` 再次调用。

```ts
peers.discover({ name: "report.show" }) // value.choices 只含当前获准的目标
peers.discover({ target: localAppUuid }) // 当前酒店内的平台 UUID
peers.invoke(choice.id, { topic: "十二月" })
peers.file(fileAction.id)                // value.handle 只能传给同一操作
peers.invoke(fileAction.id, {}, handle)
```

文件目标应声明 `input.file` 为 `string`。旅者每次选择一份文件并确认。Web 会上传至客户端后端，需满足上传策略。目标收到无填充的 base64url 内容，来源仅取得短期句柄。单文件最多 8192 字节，实例可以进一步收紧。没有原始文件路径、修改权或转授权。目标返回值可能包含处理后的文件信息，旅者需要信任所选目标与来源。

## 边界与失败

宿主按账号、酒店、来源界面、批准的目标包、数据代次、操作与版次绑定授权。选择 1 分钟、5 分钟或 1 小时。退出或撤销会提前结束授权。允许单跳，拒绝回路和继续委托。每次操作都复核两端包及策略。每分钟调用数取双方预算与操作声明的较小值，另有每分钟 60 次的上限。界面启动等待最多 15 秒，路由票据最多有效 30 秒，模块另受声明执行时限约束。

结果错误位于 `value.error`。授权过期时重新发现，未开放或不匹配时请旅者核对，限流或超时后提示稍后再试。不要自动重试或更换其他梦境。