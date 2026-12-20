# 旅者端云数据缓存

协议 5 的 Windows 与 Android 旅者客户端可为已下载的梦境保留普通云数据库中的个人键值。管理员须允许离线使用，梦境在清单中声明 verified 或 unlimited，旅者选择保留登录、保留本地数据并下载梦境。独立 Web 部署不在远端后端代存设备离线副本，调用返回 UNSUPPORTED_HOST。

```ts
import { recordCache } from "@daydream/sdk/guest";

export function interact(id: string) {
  if (id === "theme") return { call: recordCache.get("prefs", "accent") };
  if (id === "clear") return { call: recordCache.clear("prefs") };
  return {};
}
```

prefs 需要声明为云端、普通、仅所有者访问、未启用梦境自行加密的数据库，且 schema.kv 为 true。隐私库、跨用户共享记录、附件、查询结果与密钥不进入该缓存。梦境不得用普通字段存放应归入隐私库或凭据存储的内容。

在线时读取酒店的最新结果。返回 value、可选 revision 和 cache。cache.source 为 hotel 或 device，updatedAt 与 validUntil 是 Unix 秒。未找到时返回空值并移除旧副本。离线使用最后一次成功取得的版本，最长一小时，受酒店离线策略、更新期限和本地包有效期共同约束。断网期间无法即时获知远端撤权。重新连接和在线冷启动会先清除旧副本，重新读取由梦境按需发起。

每个梦境在当前旅者配置下最多缓存 256 项、序列化后合计 256 KiB。缓存装满返回 CACHE_LIMIT，清理可重新获取的快照。CACHE_MISS 表示当前没有可用副本，CACHE_DENIED 表示内容不符合范围，CACHE_DISABLED 表示账户不保留离线数据。普通在线读取、云端提交或权限收紧也可能使快照失效。

clear 只清除指定库在当前设备、酒店、旅者和梦境的缓存。独立本地库、未上传草稿和云端记录均保留。恢复网络时没有自动上传。确需同步时由梦境读取当前数据代次和版本，处理冲突后明确提交。
