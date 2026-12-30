# 云上信使受管会话 Web 验收

`check-sealed-ui.py` 只用于一次性合成数据。它会登记三台浏览器设备，提交恢复申请，批准新设备，撤销其中一台并清除该浏览器中的本机密钥，还会移出会话成员。测试结束后由启动夹具的进程销毁隔离库、对象存储和证书。每次重跑使用干净的实例或全新账号。

## 启动前准备

1. 在独立 PostgreSQL 库、独立附件目录或对象存储中启动本次构建的酒店云后端。使用配套的旅者服务、身份网关、发布校验密钥和同一实例的访问确认密钥。酒店协议、梦境协议均须已发布，旅者可正常登录。不要复用部署中的密钥、账号或存储。
2. 用可信构建产物发布协议 5 的 `courier`，标题为「云上信使」。可沿用 [verify-sessions.mjs](verify-sessions.mjs) 的 `signedExample` 和当前测试构建产物。核对 `chat.letter`、`chat.photo` 的 `display` 含 `id`、`sequence`，`chat.body` 交付 `text`。用管理员策略开放 `e2eeSend`、`e2eeRead`，再对这次发布的梦境 UUID 和摘要执行 `trustReader`。不要预填设备信任、房间成员、会话凭据或投递回执。
3. 用回环 HTTPS 提供构建版旅者站点和独立认证站点，分别使用不同的 127/8 地址。旅者端启用 `ENABLE_WEB=1`、`WEB_RUNTIME=browser`、`AUTH_METHODS=internal`，`WEB_CAPABILITIES` 至少包含 `dreams,localCompute,devices,privacy`。用站点自身的 HTTPS 源作连接入口，默认直连配置须可用。配置 Web 回调、`client/channel`、Worker 资源与确认页；`client/info` 应返回匹配的 `instance`、`publicOrigin`、`publicPath`、`approvalOrigin` 和 `webIsolation=separate-origin`。测试仅覆盖本地后端在浏览器内运行的 Web，站点准入方式另行配置。
4. 隔离签发器提供两个无设备、无会话的合成旅者。接口沿用 [verify-web-invite-login.mjs](checks/verify-web-invite-login.mjs) 的内置登录界面，邮箱限定在 `example.test`，测试专用固定密码为 `synthetic-test-only`。每人映射到独立的酒店旅者 UUID，收件人允许两次独立登录。确认窗口必须能以当前登录访问认证源的 `/_ddh/manage/<申请编号>`。脚本通过界面核对实例、本人账号、签署设备、目标设备和完整指纹后逐次确认。
5. 准备带 Python Playwright 同步 API 和 Chromium 的隔离解释器。不要用 `-O`。可用 `DDH_TEST_BROWSER` 选择已安装的 Chromium 通道。仅当两个回环源使用临时自签证书时加 `--test-certificate`。

## 运行

从产品仓根目录执行。以下端口为示例，变量取自上一步启动的同一测试实例。`$senderId`、`$readerId` 为酒店内的旅者 UUID，与登录邮箱和梦境内的成员编号分别核对。

```powershell
python -B platform/check-sealed-ui.py `
  --base-url https://127.0.0.1:44001/traveler/ `
  --approval-origin https://127.0.0.2:44002 `
  --instance $instance --dream $dream --digest $digest `
  --sender first@example.test --sender-id $senderId `
  --reader second@example.test --reader-id $readerId `
  --test-certificate
```

脚本使用三个全新浏览器上下文。每次投递核对页面回执和酒店返回的同一消息编号及序号，收件人再同步并解密。收件人的第二台设备在附件预览中被撤销，预览必须关闭，继续读取必须遭拒，剩余设备仍能在更新后的群组中收信。脚本检查正文、文件名和原图的明文及 Base64 标记，检查附件与独立缩略图的密文长度。通知、台账计量、历史资格和撤回另由 [verify-sessions.mjs](verify-sessions.mjs) 与 [check-sealed.mjs](checks/check-sealed.mjs) 联测。

## 现有夹具需要补足的连接

- `verify.mjs --preview traveler --test-reader` 为书库设置阅读审批。该入口没有为本脚本发布和审批云上信使，也没有提供独立的 HTTPS 本人确认流程。
- [invite-site.mjs](checks/invite-site.mjs) 可参考其回环证书、前缀转发、身份网关和独立认证流程。现有业务回调使用合成目录和单个活动连接池。启动器须将三个上下文各自的业务请求送往同一个真实测试酒店，并让认证网关向该酒店执行 `manage_show` 与 `manage_apply`。测试签发器可以提供合成身份，设备批准、会话授权、名单、存储及收发都须走真实产品服务。
- 脚本不启动服务。缺少个人确认、发布审批、浏览器 Worker、设备授权或实际收件人解密时应失败。设备操作沿用酒店的近期登录要求，会话授权沿用五分钟时限。无需从脚本生成或注入登录 Cookie、业务票据、设备签名或确认结果。
