# 媒体采集

下文的 examples/ 路径均以独立示例仓库为根目录。

协议 5 的梦境可分别申请麦克风、摄像头和屏幕共享。参考 `examples/capture`。示例只统计片段数量，不保存录音、画面或共享内容。

## 声明与授权

在梦境发布清单的 `capture` 数组中逐项声明。每个前端与设备只允许一条，填写具体用途。

```json
{
  "capture": [
    { "layer": "main", "device": "microphone", "background": true, "purpose": "语音会议期间向参会者传送声音" },
    { "layer": "main", "device": "camera", "background": false, "purpose": "会议前台展示本人视频" }
  ]
}
```

`device` 可选 `microphone`、`camera`、`screen`。后台指切换到酒店中的其他梦境。隐藏酒店页面、关闭载体窗口或退出账号会停止采集。实例可分别控制六项策略，默认只允许申请后台麦克风。后台播放、后台运行、跨梦境调用均不能申请采集。

## 发起与停止

旅者在前台点击后，梦境前端只提交此次操作的意图。梦境本地后端决定实际设备和展示字段。酒店本地后端依据已加载模块、页面、输入与当前会话核验，酒店云后端复核声明、实例和梦境规则、运行包与数据代次。宿主不能用页面名代替这次调用的身份凭据。

未预选时允许按需申请。预允许普通前台麦克风或摄像头，可免去对应的应用内询问。后台延续须在前台单独确认。屏幕共享每次重新选择系统共享目标。后台音乐只覆盖播放会话，不能授权采集。浏览器或系统拒绝时不会自动重试。

下面是 `examples/capture` 的前端交互和配套本地后端路由片段。

```ts
export function interact() {
  return { call: { name: "share.microphone", version: 1, input: { background: true } } };
}
```

```json
{
  "routes": [{
    "intent": "share.microphone",
    "operation": "capture.start",
    "input": { "device": "microphone", "background": { "$": "background" } },
    "display": ["device", "session"]
  }]
}
```

每次开始只批准一段连续采集。切换前后台和持续采集期间重新核对同一范围。撤销后立即恢复策略也会使旧会话失效。只修改摄像头权限不会停止仍获准的麦克风。申请时未使用登录预允许的独立会话，撤回预允许后仍依自己的授权运行。

`status` 仅检查当前宿主接口、清单和服务端策略，不能保证系统最终授权。Android 客户端通过系统运行时权限检查麦克风和摄像头。屏幕共享需要宿主支持 `getDisplayMedia`。不支持的设备返回 `DEVICE_UNAVAILABLE`。

## 接收事件

- `capture.start` 成功返回 `session`、`device` 和 `mime`。一个前端对同一设备只可同时持有一个会话。
- `capture.chunk` 通过 `receive` 发送。按 `session` 区分流，`sequence` 从 0 开始，`bytesBase64` 每次解码至多 12 KiB。多个片段构成同一媒体流，单个片段未必可独立播放。不要把片段塞入界面状态或日志。
- `capture.ended` 返回 `session`、`device` 和 `reason`。旅者可以分别停止或一键停止。停止时立即释放设备，丢弃未交付片段。会话不会自动重启。
- `FOREGROUND_REQUIRED` 表示需回到前台主动发起，`CAPTURE_DECLINED` 表示旅者取消，`DEVICE_PERMISSION_DENIED` 表示系统或浏览器拒绝。确认超时、设备结束、策略撤销或积压超过 1 MiB 时终止会话。

酒店只核对设备类别、前端与前后台范围。客户端不向酒店传输录音、画面或设备名称。梦境如需保存、上传或转发媒体，须单独处理数据披露、隐私声明和相应授权。

## 将采集交给本机模块

`examples/pulse` 演示有序音频处理。示例模块检查序号、累计编码字节数，不做语音识别。仅在支持相应采集接口的已安装客户端上使用。独立 Web 服务无法代替旅者的设备接收原始媒体。

```json
{
  "layer": "main",
  "device": "microphone",
  "background": false,
  "purpose": "前台测量麦克风编码流量，不保存录音",
  "processor": {
    "layer": "meter",
    "action": "meter.packet",
    "purpose": "在本机校验音频片段顺序并累计字节数"
  }
}
```

前端在 `requires` 中指定 `meter` 接口版本，在 `allow` 中列出 `meter.packet`。接收方必须是当前包的本地 WASM 层。使用版本 1、`permission: "compute"`、`risk: "low"`、`audience: ["ui"]` 的动作，输入限定为 `{ mime: "string", sequence: "integer", bytesBase64: "string" }`。带本地持久化状态要求的包不能使用此通路。

旅者主动开始后，梦境本地后端请求 `capture.process`。酒店本地后端按签名声明核对处理器，不能在调用时更换。原生和真正 Web 在用户设备上处理。兼容性 Web 禁止发送采集分片到服务器上的处理器。每个会话独立占用计算额度，逐段处理。前端收到 `capture.result`，其中 `value` 含 `session`、`device`、`sequence` 和模块声明的输出 `result`。前端不会同时收到 `capture.chunk`。同一声明不能改用 `capture.start` 取得原始媒体。未声明处理器时也不能调用 `capture.process`。

请将输出限制在任务所需的最小范围。模块生成的文字和其他结果仍可能包含个人信息，须按实际内容与去向披露。重新开始需要新的用户操作。不可在处理失败时自动改用前端接收原始片段。
