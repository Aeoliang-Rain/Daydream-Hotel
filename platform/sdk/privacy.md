# 隐私读取与 MLS 密信

## 谁负责读取

梦境前端提交业务意图。梦境本地后端生成具体请求并决定返回哪些展示内容，可按业务需要交付日记全文。宿主属于酒店前端，它知道当前页面和声明的依赖。酒店本地后端凭实际运行模块为这次操作签发的票据核实身份，核对梦境、包摘要、数据代次、操作和参数。声明依赖只能用于检查调用关系。

读取本地对象由酒店本地后端鉴权，读取云端对象由酒店云后端鉴权。隐私提醒、文件权限、读写范围和解密资格分别核对。建议按用途分库或分文件夹，声明具体内容和用途，并在实际读取时说明需求，参见 [Android 按使用场景申请权限的建议](https://developer.android.com/training/permissions/requesting)。

| 选择 | 适用范围 |
| --- | --- |
| 单次 | 一次逻辑读取，包括为完成同一读取所需的分页。下一次读取重新核对授权 |
| 单运行 | 同一个梦境前端实例。切换布局不重问，换前端、退出或登出失效。无前端时只覆盖本次调用 |
| 永久免提醒 | 按酒店、旅者、梦境、业务模块和对象记录。升级、扩大用途、回档或主动撤销后重新确认 |

本次交互登录的预允许按本地和云端分别勾选，可覆盖登录期间新装或升级的梦境。撤销或退出后不再生效，也不会恢复升级前的免提醒偏好。保护存储可另选加密和用户密码，密码丢失可能导致数据无法恢复。使用加强验证时另见 [本机加密仓加强验证](verification.md)。

## 云端授权提示

SDK 0.7.0 的 `CloudPrompt` 与 `CloudManagePrompt` 不再返回 `transport`，`url` 为可选字段。原生内置模式由酒店本地后端打开独立授权窗口。宿主收到不带地址的提示时只展示进度、取消或查询结果，不能根据提示 ID 自行拼接网址。外置和 Web 流程仍按其已核准入口展示独立页面。仅凭 `mode` 不能判断地址是否存在。

`startCloudSession` 的 `open` 回调负责呈现等待状态或交由受信界面打开已核准地址。回调成功仅表示已呈现。实际读取由服务端按本次会话、梦境、对象和操作核验。取消、到期和账号切换后丢弃结果。登录时未勾选预允许仍可按需申请，明确的拒绝与撤销始终有效。

接口设计参考[微信小程序登录接口声明](https://github.com/wechat-miniprogram/api-typings/blob/master/types/wx/lib.wx.api.d.ts)、[抖音登录](https://developer.open-douyin.com/docs/resource/zh-CN/mini-app/develop/api/open-interface/log-in/tt-login)和[支付宝授权](https://idocs.alipay.com/miniprogram/miniprogram/mpdev/api_openapi_getauthcode)。沿用平台承载认证、调用方等待结果的分工。这里授权的是特定对象的业务操作，梦境无需取得酒店的登录凭证，因此只交付本次获准的业务结果。账号认证边界见[身份与登录](../identity.md)。

## 自动同步云端隐私对象

自动缓存适用于未另选存储加密、仅本人访问的云端隐私数据库和文件夹。原生客户端以及获准持久化的浏览器内酒店本地后端可用。兼容性 Web 的酒店本地后端在服务器运行，不能将该服务器当作旅者设备保存这份缓存。普通云库的快照接口见 [旅者端云数据缓存](record-cache.md)。

梦境本地后端使用 `records.request`。下面是签名业务规则中的两个独立意图。不要让前端自由拼装对象名或读取范围。

```json
{
  "routes": [
    {
      "intent": "journal.refresh",
      "operation": "records.request",
      "input": { "resource": "journal", "operation": { "kind": "syncPull" } },
      "display": ["itemCount", "epoch"]
    },
    {
      "intent": "journal.open",
      "operation": "records.request",
      "input": { "resource": "journal", "operation": { "kind": "syncCachedRead", "authorize": true } },
      "display": ["items"]
    }
  ]
}
```

1. `sync.pull("journal")` 对应 `syncPull`。后台也可自动拉取。酒店云后端按对象分别加密，缓存以当前包、数据代次、对象和密钥版本为界。每页最多 128 条数据库记录或 64 个文件，并受字节上限约束。使用同一次拉取的游标继续，收到末页后才发布完整缓存。可对照 [Firestore 查询游标](https://firebase.google.com/docs/firestore/query-data/query-cursors) 和 [离线缓存](https://firebase.google.com/docs/firestore/manage-data/enable-offline) 了解分页和离线结果的区别。
2. `sync.readCached("journal")` 对应 `syncCachedRead`。没有可用授权时，客户端以同一业务票据请求 `authorizeCacheRead`。云端明确批准该对象后，将短期密钥交给酒店本地后端。宿主与梦境代码都不接收同步密钥。一次批准只打开本次请求的完整对象。`authorize: false` 只试用现有依据，缺少授权时返回 `SYNC_KEY_REQUIRED`。
3. 密文拉取不会取得读取授权。召回云端授权时，客户端丢弃相应密钥，云端轮换后续密钥。冷启后仅存的密文不能自行解密。离线启动默认允许七天，从酒店最近一次联网核验当前账号、运行版本和使用资格成功时算起。实例可设为仅在线或指定离线天数。只有实例与梦境都允许不限时离线时，才不受天数限制。包或授权提前失效时以较早时间为准。到期后保留本地草稿，重新联网先核对包、代次和修订冲突。

单个对象限 4096 项。单次完整拉取最多 64 个对象、256 页、16 MiB 缓存预算，先到上限为准。`SYNC_CACHE_EMPTY` 表示没有匹配的完整副本。`SYNC_PULL_INCOMPLETE`、`SYNC_ITEM_LIMIT` 或 `SYNC_CACHE_LIMIT` 需检查数据范围、重试或改用逐项在线读取。业务返回内容还受消息大小限制，大量资料应由业务层挑选展示内容。

## 通过 MLS 投递密文

平台使用 [RFC 9420 的 MLS 群组和应用消息](https://www.rfc-editor.org/rfc/rfc9420.html)。酒店协调设备、密钥包、邀请和成员变更。梦境本地模块声明所需 `secure` 能力。酒店同时核对当前包审批、成员和可信设备。两种使用方式都依赖 MLS。设备密钥留在获准设备上。酒店的本地后端通过实际执行的梦境本地模块，逐次核验设备操作、收件结果和投递回执。宿主负责交互。获准读取的本地模块可以交付消息全文供梦境前端展示。

**兼容性 Web 的信任范围**　设备在浏览器内解密，梦境本地模块在站点服务器执行。获准交给该模块的内容会到达站点，可能包含消息全文、投递正文和待确认编号。请先确认信任站点。该模式拒绝 `mls.exportSnapshotKey`。在原生端和真正的 Web 中，该操作限于本地业务授权的群组和对应纪元。浏览器的设备授权还需要站点应答。站点与酒店断开和浏览器与站点断开应分别验证。

- **平台管理的会话**。用 `sessions.open` 取得旅者同意，再按临时引用使用 `members`、`messages` 和 `attachments`。会话绑定一个 MLS 群组和固定的 `room` 路由，不能借自主管理的接口读写它。所有者负责同步可信设备，移除旧资格后才允许新增。新设备只接收加入后的新信。酒店核验收件名单，投递时保存一份 MLS 密文及会话索引。文件通过独立的加密存储传输。
- **造梦者管理的群组**。在本地模块绑定业务路由，例如 `mail`。造梦者选择历史模式，负责邀请、移除、同步及补发。下表是使用酒店信箱时的操作。

会话的 `messages.send` 和 `attachments.prepare` 成功时返回消息编号 `id` 和十进制字符串 `sequence`。设备验证酒店回执后再清除待确认的密文。回执仅确认酒店已收存。重试须沿用原编号与原密文，并重新检查权限。成员变更、回执丢失或网络中断时先核对同步结果，避免重复发送。会话索引每页至多 20 项，翻页传上一页最后一项的 `sequence`。

房主的另一台可信设备完成加入后，也可以管理名单。仅同账号登录不取得旧信。房主管理设备均不可用时，`managerAvailable` 为假，`ROOM_MANAGER_UNAVAILABLE` 阻止新投递。仍获准的设备可以读取其有资格的旧信。若没有可接续的设备，请另建会话。遇到已确认的成员变更与现有名单冲突时，由仍在群内的房主设备核对名单和同步结果。普通拒绝和临时失联不会自动丢弃待确认的变更。`history.requestRecovery()` 仅说明条件，返回 `{completed:false}`，不会恢复历史。

### 处理投递结果

| 结果 | 下一步 |
| --- | --- |
| `{id, sequence}` | 核对本次收存编号和序号。收件人是否阅读另行判断。 |
| `DELIVERY_UNCONFIRMED` 并附 `retryId` | 发送中断后已重新确认会话和名单。可在该会话调用 `messages.retry(ref, retryId)`，重投原密文。 |
| `DELIVERY_STATUS_UNKNOWN` | 暂时无法复核。恢复连接后先同步，检查原会话的本机队列。 |
| `CANCELLED` 或明确拒绝 | 不显示成功，不从错误中提取重试编号。若本机已经排队，重新获准后可单独核对。 |

在原设备上重新取得发送许可后，`messages.pending(ref)` 返回 `{pending:[{id,attachment}]}`。列表只含所选会话，按编号排列，不代表投递先后。每个设备库的待确认队列合计最多 32 条、1 MiB，先达到的限制生效。选择原编号重试可在核对回执后释放位置。也可调用 `messages.discard(ref,id)`，旅者明确确认后仅清除本机相符的重试副本。若酒店未收存，放弃后可能无法找回。若已收存，放弃不会撤回。取消放弃返回 `{completed:false}`。

### 自主管理群组

| 业务操作 | 结果 |
| --- | --- |
| `mls.post(groupId, route, text)` | 设备加密并投递。只有回执的消息编号、群组、路由、传输群组和代次匹配，且含有效序号及 `stored: true`，才报告已收存 |
| `mls.fetch(groupId, route, after)` | 从序号 `after` 之后读取。每页至多 16 封，展示页预算 56 KiB。按返回的 `cursor` 和 `hasMore` 继续。只处理当前群及本页补发所需的邀请。设备核对发件人与路由后解密 |
| `mls.syncWelcomes()` | 处理本梦境中属于该设备的群组邀请。返回新加入的 `groupId`、`epoch` 及待重试和隔离数量。重新邀请时先核验群组、设备、模式和更高的加入纪元。失败保留之前的本机状态 |
| `mls.shareHistory(groupId, route, sourceId, targetDeviceId)` | 管理者为特定加入批次的目标设备补发选定的原信。准备和提交都会核对权限与历史策略 |

邀请设备时，`after_join` 只允许加入后的新信。`current_snapshot` 允许管理者补发该路由加入前最后一封原信。`approved_history` 允许管理者逐封批准。后两种都由获准设备通过独立的双设备 MLS 群组重新加密，目标设备不会得到原群旧密钥。移除设备后不得继续投递或读取，先前保存的明文仍可能保留。

酒店信箱每个群组最多保存 4096 封、总计 4 MiB，每封密文最多 64 KiB，另受酒店单条与存储额度约束。酒店可观察成员、群组、路由、时间、大小与补发关联。需要自选存储时可使用 `mls.encrypt` 与 `mls.decrypt`，并自行实现密文收存、路由、回执和历史范围。仅生成密文不能说明对方已收到信件。
