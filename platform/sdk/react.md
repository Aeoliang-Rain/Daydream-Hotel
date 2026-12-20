# 为 React 界面接入梦境环境

已持有标准宿主桥的 React 18 或 19 客户端，可以在挂载时为每个运行实例分别建立一组 Hook。桥由可信宿主提供。接入方使用自己的 React，无需在 SDK 内重复安装。示例在浏览器挂载后执行，快照按只读数据处理。

```tsx
import * as React from "react";
import { dream, type Bridge, type Update } from "@daydream/sdk";
import { createDreamHooks } from "@daydream/sdk/react";

export function createReader(bridge: Bridge, saveDraft: (update: Update) => void) {
  const sdk = dream(bridge);
  const { useEnv, useVisibility, useUpdateRequired } = createDreamHooks(React, sdk);
  return function Reader() {
    const { effectiveEnvironment: view } = useEnv();
    const visible = useVisibility();
    useUpdateRequired(saveDraft);
    return visible ? <p>{view.width} × {view.height}</p> : null;
  };
}
```

`useEnv()` 同时提供真实环境与当前生效环境。用后者安排界面，用前者排查设备差异。`useVisibility()` 读取生效环境中的可见性。`useUpdateAvailable(fn)` 与 `useUpdateRequired(fn)` 分别订阅后续的兼容更新和必须更新，卸载时释放订阅。初始状态由 `sdk.app.checkUpdate()` 主动查询。请在宿主期限内保存草稿，再调用 `sdk.app.restart()`。不能依赖紧急撤销时仍有保存机会。

组件需要在更换账号或运行包时卸载并重新绑定。模拟不会增加权限。此入口没有接管网络、用户凭据或付费操作。使用协议 5 的声明式前端时，在隔离环境内按 `@daydream/sdk/guest` 的转换接口返回视图和请求。React 组件运行在已有桥的界面层，不能将 DOM、React 实例或桥对象传给计算模块。
