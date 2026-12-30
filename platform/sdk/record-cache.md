# 旅者端云数据缓存

Windows、Android 和采用浏览器内本地后端的旅者 Web 可缓存已下载梦境的普通云端键值。酒店须允许离线使用，梦境在清单中声明 `verified` 或 `unlimited`，旅者选择保留登录、保留本地数据并下载梦境。兼容性 Web 的本地后端运行在站点服务器，不代存设备离线副本，调用返回 `UNSUPPORTED_HOST`。两种 Web 都可部署为酒店自带或独立站点。

## 读取主题色

梦境前端声明对本地模块 `bridge` 的依赖。它只发送查看或清理主题色的意图，在 `receive` 中按意图名接收展示结果。

```ts
import { intent } from "@daydream/sdk/guest";

export function interact(id: string) {
  if (id === "theme") return { call: intent("theme.load") };
  if (id === "clear") return { call: intent("theme.clear") };
  return {};
}
```

在 `local/bridge.policy.json` 中固定库名、键名和操作。酒店本地后端执行这份规则后验证业务请求。`recordCache.get` 和 `recordCache.clear` 构造的是服务请求，不能从前端直接发出。分层声明见[业务模块接入](business.md)。

```json
{
  "routes": [
    {
      "intent": "theme.load",
      "operation": "records.request",
      "input": { "resource": "prefs", "operation": { "kind": "cacheGet", "key": "accent" } },
      "display": ["value", "revision", "cache"]
    },
    {
      "intent": "theme.clear",
      "operation": "records.request",
      "input": { "resource": "prefs", "operation": { "kind": "cacheClear" } },
      "display": ["cleared"]
    }
  ]
}
```

prefs 需要声明为云端、普通、仅所有者访问、未启用梦境自行加密的数据库，且 schema.kv 为 true。隐私库、跨用户共享记录、附件、查询结果与密钥不进入该缓存。梦境不得用普通字段存放应归入隐私库或凭据存储的内容。

在线时读取酒店的最新结果。返回 value、可选 revision 和 cache。cache.source 为 hotel 或 device，updatedAt 与 validUntil 是 Unix 秒。未找到时返回空值并移除旧副本。离线使用最后一次成功取得的版本，最长一小时，受酒店离线策略、更新期限和本地包有效期共同约束。断网期间无法即时获知远端撤权。重新连接和在线冷启动会先清除旧副本，重新读取由梦境按需发起。

每个梦境在当前旅者配置下最多缓存 256 项、序列化后合计 256 KiB。缓存装满返回 CACHE_LIMIT，清理可重新获取的快照。CACHE_MISS 表示当前没有可用副本，CACHE_DENIED 表示内容不符合范围，CACHE_DISABLED 表示账户不保留离线数据。普通在线读取、云端提交或权限收紧也可能使快照失效。

clear 只清除指定库在当前设备、酒店、旅者和梦境的缓存。独立本地库、未上传草稿和云端记录均保留。恢复网络时没有自动上传。确需同步时由梦境读取当前数据代次和版本，处理冲突后明确提交。
