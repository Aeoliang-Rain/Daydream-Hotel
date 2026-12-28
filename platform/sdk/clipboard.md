# 梦境剪贴板

适用于 `@daydream/sdk` 0.5.1 与通信协议 5。每次粘贴只提供一种格式。梦境无法监听剪贴板，也无法由自动化、云端函数、启动脚本或后台任务代粘贴。完整例子在仓库 `platform/examples/clipboard`。

## 声明与调用

在发布清单顶层声明实际使用的前端层。每个前端只写一次。只做复制时将 `read` 设为空数组。

```json
{
  "clipboard": [
    { "layer": "main", "read": ["text", "rich", "image", "file"], "write": ["text"] }
  ]
}
```

前端的 `interact` 在旅者主动操作后返回一个调用。宿主完成后通过 `receive({ name, value }, state, environment)` 交付结果。以下示例只显示字节数，不把粘贴的正文写入日志或持久化状态。

```ts
import { clipboard } from "@daydream/sdk";

export function interact(action: string) {
  if (action === "paste") return { call: clipboard.read("text") };
  if (action === "copy") return { call: clipboard.write("text", "晚安，旅者") };
  return { call: clipboard.status("read", "text") };
}

export function receive({ value }: {
  value: { error?: string; bytes?: number; maximum?: number; available?: boolean }
}) {
  const status = value.error ?? (value.available === false
    ? "此环境暂不可用"
    : value.bytes === undefined
      ? `本次最多 ${value.maximum} 字节`
      : `本次 ${value.bytes} 字节`);
  return { state: { status } };
}
```

| 调用 | 宿主行为 |
| --- | --- |
| `clipboard.status(direction, format)` | 检查声明、当前政策、动态大小上限及宿主接口。方向为 `read` 或 `write`。返回 `available`、`maximum` 和 `requiresGesture`。不探查剪贴板上实际有哪些数据 |
| `clipboard.read(format)` | 旅者在宿主提示框内主动粘贴一次。文本返回 `format`、`bytes`、`text`。图片和文件只返回 `format`、`bytes`、`handle` 和毫秒时间戳 `expires` |
| `clipboard.write(format, text)` | 支持 `text` 和 `rich`，旅者预览并确认后覆盖剪贴板 |
| `clipboard.copy(format, handle)` | 用当前运行中同类型的图片或文件句柄复制，必须另有该格式写权限及本次确认 |
| `clipboard.upload(format, handle, resource)` | 请求单独上传到本梦境中已签名声明、归旅者所有且未启用梦境存储加密的云端文件夹，受文件上传权限和额度约束。确认后该句柄即被消费，失败不会自动重试 |
| `clipboard.release(handle)` | 提前释放不再需要的句柄 |

## 边界与反馈

- 读和写分别检查，方向及对应的格式策略都须允许。每次读取仍需旅者主动粘贴，登录时的预允许不能代替该动作。授权只覆盖当次操作。策略检查只发送身份上下文、来源前端、方向、格式与大小，不发送正文、句柄和设备路径。读取检查会在交付结果前重做，复制会在写入前重做。
- `text` 只读纯文本。`rich` 只读 HTML，保留段落、基本文字格式、列表和引用等，剔除脚本、属性、图片和链接目标。两种文本以 UTF-8 计量，上限均为 8192 字节，富文本过滤前后都检查。造梦者仍应将返回的内容视为不可信输入。
- `image` 从粘贴项中取第一张可用的 PNG、JPEG 或 WebP。`file` 只取一个非图片文件。宿主不交付原始路径和文件名，句柄限当前运行、两分钟内有效，切换前端、退出、策略修订后均须重新粘贴。每次运行最多保留 16 个句柄，总计 8 MiB。内容本身可能带有元数据，上传前请向旅者说明用途。
- 实际大小取上述上限和 `clipboardBytes` 中更小的值。管理员可以设为零。超额返回 `CLIPBOARD_LIMIT`，不会切断文字或压缩图片。
- 复制图片要求 PNG 写入支持，文件要求 `application/octet-stream` 写入支持。许多宿主不能将任意文件写入系统剪贴板。接口检测通过仍可能因系统限制、实际数据格式、写入时失去焦点或授权过期而失败。梦境应处理 `DEVICE_UNSUPPORTED`、`CLIPBOARD_FORMAT_UNAVAILABLE`、`CLIPBOARD_WRITE_DENIED` 和 `FOREGROUND_REQUIRED`，提示旅者手动操作，不要暗中改用其他格式。
- 对 `CLIPBOARD_DECLINED` 保留当前内容并结束请求。`CLIPBOARD_POLICY_CHANGED` 或 `CLIPBOARD_HANDLE_EXPIRED` 需要重新操作。酒店不可达或拒绝时不会使用缓存许可。不要在 `receive` 中自动发起第二次操作。

## 隔离验收

在仓库构建 SDK 后，平台验收入口 `platform/verify.mjs` 使用独立测试库运行 `platform/checks/verify-clipboard.mjs`。前端可在 `apps/web` 执行 `pnpm exec vitest run v2/ClipboardBridge.test.ts v2/ClipboardTransfer.test.ts`。两组前端测试以合成粘贴事件、内存 Blob 和模拟传输验证，不触碰操作系统剪贴板。实际宿主可用格式需在与个人数据隔离的测试设备上另验。
