# 媒体采集

协议 5 的前端可分别申请麦克风、摄像头和屏幕共享。参考 `platform/examples/capture`。示例只统计片段数量，不保存录音、画面或共享内容。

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

在旅者主动点击产生的 `interact` 中返回调用，按次选择是否申请后台延续。开始前会核对已签名的前端、设备、实例与梦境策略、登录状态和数据代次。登录选择设备权限后，普通前台麦克风和摄像头可免除本次应用内询问。后台延续始终单独确认。每次屏幕共享均需重新选择系统共享目标。浏览器或系统拒绝时不会自动重试。

```ts
import { capture } from "@daydream/sdk";

export function interact(id: string, state: { session?: string }) {
  if (id === "start") return { call: capture.start("microphone", true) };
  if (id === "stop" && state.session) return { call: capture.stop(state.session) };
  return { call: capture.status("microphone", true) };
}
```

`status` 仅检查当前宿主接口、清单和服务端策略，不能保证系统最终授权。Android 客户端通过系统运行时权限检查麦克风和摄像头。屏幕共享需要宿主支持 `getDisplayMedia`。不支持的设备返回 `DEVICE_UNAVAILABLE`。

## 接收事件

- `capture.start` 成功返回 `session`、`device` 和 `mime`。一个前端对同一设备只可同时持有一个会话。
- `capture.chunk` 通过 `receive` 发送。按 `session` 区分流，`sequence` 从 0 开始，`bytesBase64` 每次解码至多 12 KiB。多个片段构成同一媒体流，单个片段未必可独立播放。不要把片段塞入界面状态或日志。
- `capture.ended` 返回 `session`、`device` 和 `reason`。旅者可以分别停止或一键停止。停止时立即释放设备，丢弃未交付片段。会话不会自动重启。
- `FOREGROUND_REQUIRED` 表示需回到前台主动发起，`CAPTURE_DECLINED` 表示旅者取消，`DEVICE_PERMISSION_DENIED` 表示系统或浏览器拒绝。确认超时、设备结束、策略撤销或积压超过 1 MiB 时终止会话。

酒店只核对设备类别、前端与前后台范围。客户端不向酒店传输录音、画面或设备名称。梦境如需保存、上传或转发媒体，须单独处理数据披露、隐私声明和相应授权。

## 将采集交给本机模块

`platform/examples/pulse` 演示有序音频处理。示例模块检查序号、累计编码字节数，不做语音识别。仅在支持相应采集接口的已安装客户端上使用。独立 Web 服务无法代替旅者的设备接收原始媒体。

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

旅者主动开始时调用 `capture.process("microphone")`。宿主按签名声明选择处理器，不能在调用时更换。每个会话独立占用计算额度，逐段处理。前端收到 `capture.result`，其中 `value` 含 `session`、`device`、`sequence` 和模块声明的输出 `result`。前端不会同时收到 `capture.chunk`。同一声明不能改用 `capture.start` 取得原始媒体。未声明处理器时也不能调用 `capture.process`。

请将输出限制在任务所需的最小范围。模块生成的文字和其他结果仍可能包含个人信息，须按实际内容与去向披露。重新开始需要新的用户操作。不可在处理失败时自动改用前端接收原始片段。
