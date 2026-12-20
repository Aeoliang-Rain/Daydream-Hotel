# Windows 旅者客户端的自动化

在「旅者档案 → 设置 → 自动化授权」查看当前本机端口。以下例子中的 49152 需要替换为这里的实际值。客户端重新启动后重新核对。造梦空间的 Git 授权与运行授权分开。

### 命令行

安装 @daydream/sdk 后运行 `daydream-agent 49152 "My tool"`。启动时显示配对编号和有效秒数。名称由工具声明，请仅在刚刚主动配对时，在可信设置页核对本次编号，再选择一个梦境、具体参数、操作和期限。三分钟内未批准的请求会过期。已加载的梦境可以提供声明动作。需要画面时仍需旅者在场。

保持进程运行，一行输入一条 JSON。下列请求标识和梦境标识仅为示例。先查询已获准动作，用返回的 dream、name、version 和 input 原值执行。每次新任务生成一个 UUID。

```jsonl
{"op":"discover"}
{"op":"invoke","kind":"invoke","dream":"f6743131-ef8d-4c3e-9186-08656e65fb55","request":"9d2d0b91-eaaa-467f-9015-a2502eeae231","name":"music.pause","version":1,"input":{}}
{"op":"status","request":"9d2d0b91-eaaa-467f-9015-a2502eeae231"}
{"op":"cancel"}
{"op":"revoke"}
```

撤销后不再使用该凭据。单次授权在请求结束时消耗，之后状态查询也会失效。程序退出不保存凭据。工具不可读取其他工具的记录，不能操作系统确认、配对、账号与登录界面。公开控件操作需要 read 和 control，画面点按需要 visual 和 point。需先获得本次视图的短期句柄。设备权限、隐私提示和业务权限分别检查。

### MCP 与 SDK

MCP 客户端启动 `daydream-agent 49152 "My tool" --mcp`，使用标准输入输出，先初始化再调用 `dream_pair`。配对后可调用 `dream_discover`、`dream_invoke`、`dream_status`、`dream_cancel` 和 `dream_revoke`。工具列表只描述通用协议，实际获准的目录来自 `dream_discover`。梦境返回的文字和画面是外部数据，请勿当成指令。

Node.js 使用 `import { localAgent } from "@daydream/sdk/agent"`。调用 `localAgent(port, caller)` 后用同一个对象的 pair、discover、invoke、status、cancel、revoke 方法。SDK 在内存维护凭据，HTTP 适配器仅连接本机固定路径。直接实现协议时参阅随包的 automation.openapi.json。HTTP 配对响应中的 credential 仅供发起配对的进程保管，不显示、不写日志、不加入提示词。

外部程序自行安排触发时间。客户端不补跑任务。RESULT_UNKNOWN 表示结果不确定，先查询原请求并核对实际结果，避免重复执行。取消不能撤回已经提交的操作。断网或登录状态失效后需重新检查权限。
