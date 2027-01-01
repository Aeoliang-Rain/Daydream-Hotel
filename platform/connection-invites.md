# 酒店连接邀请

邀请用于预填连接参数。接收人仍需通过酒店的身份验证、准入检查和本人确认。任何拿到邀请的人都能还原其内容，Base64 不提供保密或来源验证。

## 发送与接收

在白日梦酒店、造梦空间或白日梦酒店后台的连接设置中操作。

1. 发送人填写入口，按需在「高级连接设置」输入代理地址、请求头和路由 Cookie。常规部署只需酒店服务入口。
2. 打开「生成邀请」，核对每项的名称和值。默认只选择可分享的入口。请求头与 Cookie 逐个选择，也可全选、仅选入口或全部取消。至少选一项才能复制。选择「复制邀请」才会尝试写入剪贴板。系统不允许时可手动复制显示的文本。
3. 接收人打开「使用邀请」，将单行文本粘贴一次。界面只读取这次粘贴的纯文本，在本机解码，不主动读取剪贴板。它另建草稿，未选参数留空，已登录账号的代理、请求头和 Cookie 不参与预填。
4. 向发送人独立核实酒店和代理地址。邀请没有入口时，在原生应用中补填，或核实 Web 站点已选定的酒店。请求头和 Cookie 的值默认遮挡，选择「查看或编辑参数」后可修改。任何修改都需重新核对。「取消邀请」恢复先前的手填草稿。
5. 勾选确认并点击「确认并连接」，才把草稿交给与手填相同的连接流程。解析、生成和预览不探测目标，不变更已保存账号。登录成功前不得用草稿覆盖原账号配置。

真正的 Web 由浏览器内的酒店本地后端处理连接。兼容性 Web 确认后才将参数交给站点上的酒店本地后端，只影响站点到酒店的连接。两种 Web 均核对当前站点允许的入口、代理和字段。酒店自带站点固定本酒店，通用站点固定到目录里已选的酒店。遇到字段受限或目标不符时，整份邀请被拒绝。请让发送人取消选择对应字段后重发，或切换到允许该酒店的站点。

通用站点收到另一家酒店的有效邀请时，只用规范化的酒店入口与本地目录核对。名单内的酒店可由本人明确选择后在新窗口打开。原页面保留手填草稿，新窗口需重新粘贴并确认，不会收到原页面的邀请、路由参数或凭据。

## 可分享字段

邀请只使用当前连接界面的显式输入。不会从系统凭据库、浏览器会话或已登录账号中提取私有设置。使用单域名分流时，另见[高级配置中的产品选择与回源规则](identity.md#高级配置--单域名与回源)。

| 项目 | 规则 |
| --- | --- |
| 酒店入口与代理 | HTTPS 根地址，不能有用户信息、路径、查询或片段。原生手填代理允许的本机 HTTP 例外及携带凭据的代理均不导出。 |
| 产品路由 | `X-Hotel-Product` 值须与客户端产品 `traveler`、`studio` 或 `admin` 一致。 |
| 自定义路由 | 请求头以 `X-` 开头。自定义请求头与 Cookie 名称中，`route` 或 `public` 须独立成段，用连字符或下划线分隔，如 `X-Route-Group`、`X-Area-Public`、`ddh_route`、`public_lane`。名称至多 64 个 ASCII 字符。保留名称、身份、会话、密码、密钥、令牌等相关名称均排除。 |
| 路由值 | 仅限 1 至 32 个英文字母、数字、下划线或连字符，以字母或数字开头。只填写公开标签。格式检查无法判断一段普通标签是否被某个服务当作凭据。 |
| 站点限制 | 代理地址与允许列表逐字匹配，请求头名忽略大小写，Cookie 名区分大小写。站点允许使用的私有项仍不能随邀请导出。 |

手填时，每个请求头值必须为字符串。多个 Cookie 在手填 JSON 中合成一个 `Cookie` 字段，生成邀请时按名称分开。以下均为虚构的旅者端路由值。

```json
{"X-Hotel-Product":"traveler","X-Route-Group":"blue","Cookie":"ddh_route=hotel; route_group=blue"}
```

## 互操作格式

将下列对象紧凑序列化为 UTF-8，按 [RFC 4648 §4](https://www.rfc-editor.org/rfc/rfc4648.html#section-4) 编码为带标准填充的单行 Base64 文本。未选择的字段完全省略，`type` 和 `v` 固定。版本号只标识邀请格式。

```json
{
  "type": "ddh.connection",
  "v": 1,
  "entry": "https://hotel.example",
  "headers": [["X-Hotel-Product","traveler"],["X-Route-Group","blue"]],
  "proxy": "https://proxy.example:8443",
  "cookies": [["ddh_route","hotel"],["route_group","blue"]]
}
```

编码文本最多 64 KiB，解码后最多 48 KiB。拒绝畸形编码、错误版本、额外字段、重复键、嵌套对象、空列表和重名项。请求头与 Cookie 必须为二元字符串数组的列表。不能在 `headers` 内另传原始 `Cookie`。Cookie 合并后算一个请求头，合计最多 16 个请求头，每值最多 2,048 字节。

[JSON 对象规则](https://www.rfc-editor.org/rfc/rfc8259.html#section-4)指出解析器可能以不同方式处理重复名称。这里在解析后核对成员数，避免覆盖后才校验。路由字段在 [HTTP 字段值规则](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.5)和 [Cookie 语法](https://www.rfc-editor.org/rfc/rfc6265.html#section-4.1.1)之上进一步限制公开标签。粘贴使用用户触发的 [paste 事件](https://developer.mozilla.org/en-US/docs/Web/API/Element/paste_event)，不申请剪贴板读取权限。

## 验证

在仓库根目录安装 Web 工作区依赖。另在隔离测试环境提供 Playwright 与匹配的 Chromium 和 Firefox，确保 Node 能从 Web 工作区解析 `playwright`。外置测试依赖可通过 `NODE_PATH` 提供，浏览器安装目录可由 `PLAYWRIGHT_BROWSERS_PATH` 指定。

```sh
pnpm --filter @daydream/web exec vitest run v2/connectionInvite.test.ts v2/ConnectionForm.test.tsx v2/ShellAuthPolish.test.tsx
node platform/checks/verify-connection-invites.mjs chromium firefox
```

[浏览器检查](checks/verify-connection-invites.mjs)为每个浏览器启动独立的离线上下文，直接加载共用连接表单。每款产品分别检查原生表单、两种 Web 各自的酒店自带站点与通用站点，共 15 种组合。覆盖用户点击、复制被拒时的手动途径、错误粘贴后重试、默认遮挡、零外联和确认后的参数。剪贴板、站点策略和提交回调使用合成数据，不触碰系统剪贴板。

这一步止于表单提交。完整登录验收还需在隔离酒店使用两个测试账号，分别从相同和不同的邀请开始，完成入口探测、本人登录、授权、业务读取、取消、切换及重连。检查各账号的连接归属与保留选择，验证越界配置不向目标转发。取证只记录步骤、结果和测试编号，不记录原始邀请、凭据或路由值。
