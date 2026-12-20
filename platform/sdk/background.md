# 后台计算与生命周期

SDK 0.5.0 · 协议 5

后台计算用于让已签名的本地 Wasm 模块定期执行一项独立、有限的计算。例如在切换梦境时继续推演棋局。每一步都用相同输入，延续本次任务自己的状态。对需要服务回调的模块、使用本机持久状态的旧式程序、采集处理器，不开放这条通道。系统定时提醒、通知、播放、摄像头、麦克风、屏幕、定位、联网和 AI 操作另行授权。

## 声明与使用

在包描述中声明每种运行模式，申请限时和长期分别填一项，最多 16 项。用途会直接展示给旅者。前端必须在 `allow` 中声明操作，动作须由相应本地层提供，权限为 `compute`，可供界面调用。

```json
{
  "background": [
    {
      "source": "main",
      "module": "board",
      "action": "board.advance",
      "version": 1,
      "mode": "limited",
      "purpose": "在旅者查看其他梦境时，继续推演当前棋局"
    }
  ]
}
```

从 `@daydream/sdk/guest` 导入 `background`。下面各行供独立的交互回合使用，每次只返回一个 `call`。

```ts
const target = { module: "board", action: "board.advance", version: 1, mode: "limited" } as const;
background.lifecycle(true);
background.limits(target);
background.start(target, { board: currentPosition });
background.status();
background.stop();
```

通过 `receive({name, value}, state, env)` 处理返回值，失败时检查 `value.error`。`limits` 返回 `platform`、最短间隔 `intervalMs`、时限 `seconds`、`requiresConnection`、`survivesWindowClose` 和 `survivesHostExit`。再用 `compute.status()` 查看现有并发槽位、内存、步数、调用与输入输出等限制。是否降级由造梦者决定。`start` 必须来自旅者在可见前端的当前操作。每次都需本次确认，审批过期、作用域改变或拒绝后不得自动重试。同一旅者的同一梦境一次只有一个任务。`status` 返回当前前端发起的任务状态、已完成步数和最近一次通过复核的结果，不返回授权凭据。新前端不能继承旧前端通道，旅者仍可在客户端查看、停止当前任务或禁止今后运行。

## 运行边界

- 实例默认允许申请 `backgroundTask`（限时，默认 180 秒），`backgroundLong`（长期）默认关闭。酒店和梦境策略、成员设置、旅者逐次同意、运行环境、现有计算授权和动态预算共同决定能否启动。后台时限 `backgroundSeconds` 在 0 至 3600 秒间设置，0 停用两种计算。最短间隔 `backgroundIntervalMs` 在 1000 至 60000 毫秒间设置，默认 2500 毫秒。长期模式 `seconds` 为 `null`，仍受计算步数、资源配额、连接和平台调度限制。
- Windows 原生宿主可在旅者允许后台在线且本次确认说明可关窗时接管计算。关闭界面后，任务由仍在线的客户端内核继续，无需隐藏网页。退出客户端、登出、切换账号、强制撤销、到期或失联会终止相应任务。断网重连、重启或恢复权限后不会自动续跑。休眠可能导致租约到期。普通本地计算与后台计算共用槽位、限额和指令预算。
- Android 和浏览器只能在客户端与梦境视图仍存在且系统允许调度时继续计算。关闭视图会停止。系统挂起可能延迟后续步骤或导致到期。独立网页版的计算由部署方运行的客户端后端处理，输入会提交该后端。酒店服务只收到运行身份、任务授权、步骤和字节数等核验信息。
- 用 `background.lifecycle(true)` 订阅，`false` 取消。`app.lifecycle` 的 `value.event` 包括 `background`、`foreground`、`pause`、`resume` 和 `terminating`，在没有继续运行任务时，退到后台和返回前台会分别伴随暂停与恢复。可预知的视图退出在前端可用时先通知，回调只能返回状态，不能发起新操作。订阅后还可收到 `background.stopped`。系统杀进程、紧急撤销或前端异常时不能依赖最后一次回调。及时保存工作。
- `FOREGROUND_REQUIRED` 说明需要旅者在前台操作。`BACKGROUND_BLOCKED` 表示旅者已禁止该梦境。`BACKGROUND_LIMIT` 表示各项限制无法满足任务。`BACKGROUND_CHANGED` 表示本次确认已过期或策略发生变化。`BACKGROUND_BUSY` 表示已有任务。`BACKGROUND_EXPIRED` 和 `BACKGROUND_STOPPED` 终止本次执行，结果不得自动重放。

## 验收

酒店集成入口 `platform/verify.mjs` 调用 `verify-background.mjs`。Windows 原生的 `computation::`、`background::tests::native_job` 验证关窗运行、撤销、复开和隔离。前端运行 `BackgroundBridge.test.ts` 及 `BackgroundActivity.test.tsx`。系统休眠、退出、恢复网络和多窗口仍需结合各端发布包验证。
