# 客户端连接与双创作者互用验收

`evidence.py` 用 Python 3.11 以上版本的标准库整理离线证据。它核对同批产物、逐步观察、两位账号的身份归属和业务结果，分列实施自测与独立复验。工具不会连接酒店、读取凭据、操作产品或代替人工签收。

在仓库根目录运行。先查看要观察的动作，再接实际测试环境。没有证据就保留空白。

```powershell
$Tool = "platform/checks/acceptance/evidence.py"
python -I -B $Tool plan --case defaults
python -I -B $Tool plan --case N01
python -I -B $Tool plan --case W02
python -I -B $Tool plan --case creators-N02
python -I -B -m unittest discover -s platform/checks/acceptance -p 'test_*.py' -v
```

## 核准候选

工作树的本机验证可以先建 `workspace` 清单。以下命令使用专用临时目录，清单与归档分开保存。

```powershell
$Work = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString("N")))
$Manifest = Join-Path $Work.FullName "manifest.json"
$Archive = Join-Path $Work.FullName "records"
$Revision = git --no-optional-locks rev-parse HEAD
$Build = @("--revision", $Revision, "--channel", "preview", "--release", "platform/release.json",
           "--lock", "pnpm-lock.yaml", "--lock", "platform/Cargo.lock")
python -I -B $Tool snapshot @Build | Set-Content -LiteralPath $Manifest -Encoding utf8
$Pin = python -I -B $Tool pin --manifest $Manifest
$Batch = @("--manifest", $Manifest, "--pin", $Pin, "--store", $Archive)
python -I -B $Tool report @Batch --text
```

工作树结果只作局部记录。未提交源码、运行条件与实际依赖另放在脱敏条件材料中。每次变更单独留档。

里程碑由受信构建方在同一干净提交上指定 `snapshot --scope candidate`，以 `--channel stable` 或 `--channel preview` 区分交付通道。每个锁文件按固定顺序重复输入 `--lock`。对实际待交付文件逐一给出 `--artifact 角色=文件`。工具只保留摘要。缺少产物的角色无法取得完整记录。

| 角色 | 固定的内容 |
| --- | --- |
| `server` | 酒店服务包或覆盖该批服务的受信交付清单 |
| `N01` 至 `N05` | 旅者 Windows、旅者 Android、造梦空间 Windows、酒店后台 Windows、酒店后台 Android |
| `W01` 至 `W04` | 旅者的浏览器本地后端自带站、通用站，兼容性远端本地后端自带站、通用站 |
| `W05` 至 `W08` | 造梦空间，顺序同上 |
| `W09` 至 `W12` | 酒店后台，顺序同上 |

同一款产品的四个 Web 组合共用文件时，可用 `web-traveler`、`web-studio` 或 `web-admin` 各写一次。多个站点配置不同的情况在 `conditions` 中区分。每个组合仍要单独运行。

`pin` 是按键排序、无额外空白的 UTF-8 清单 JSON 的 SHA-256，包含完整提交、通道、软件与 SDK 版本、协议 5、锁文件摘要列表的摘要及各产物摘要。复验方从独立可信渠道取得这个值作为 `--pin`，核准提交与签名，并对实测文件重新散列。不得用待核材料自行给出可信来源。清单变更后另开一批，禁止移动旧记录来补齐。

## 采集与复核

`collect` 从标准输入接收一份 UTF-8 JSON，最多 2 MiB。每次仅包含一个场景、一次连续试验和一个执行角色。按单写者顺序导入。工具复查原归档后，将规范化 JSON 保存为 `<内容摘要>.json`，相同记录重复导入不会覆盖原件。

`plan` 给出观察记录的 `schema`，当前为 2。候选清单的 `schema` 仍为 1。采集、辅助检查和归档复查只接受当前观察格式。涉及原生登录的观察需要逐请求授权记录和无内层证书的实测结果。请在新目录收集同一候选上的新证据，禁止改写旧记录的版本或动作名称后复用。

```powershell
Get-Content -LiteralPath $SanitizedRunFile -Raw -Encoding utf8 | python -I -B $Tool collect @Batch
python -I -B $Tool report @Batch --text
python -I -B $Tool report @Batch --require-records
```

`$SanitizedRunFile` 由实际执行方按下文协议生成。也可从自动化用例直接向标准输入写入相同 JSON。`plan` 输出的步骤是预期，不可当作观察值导入。报告默认输出 JSON。每一栏都列出所有尝试、证据摘要、缺项、限制及失败位置。用 `record` 定位相应归档文件。

- `unverified` 表示未测、记录不全或缺少证据。`blocked` 表示在明确步骤受阻。
- `limited` 表示在工作树、模拟器、测试驱动或模拟服务上跑通了所列断言。`support-only` 只列辅助检查。
- `failed` 表示实际结果违背断言。同批其他尝试不会遮住失败。修复后以新候选重跑受影响组合和对照。
- `recorded` 表示连续记录齐全，仍待人工复核。不得把两次残缺观察拼为一次完整结果。
- `report --require-records` 发现任一场景或阶段未齐全就返回 1。记录不合法、清单不符或档案损坏返回 2。普通 `report` 成功生成报告时返回 0。退出码只表达记录状态。

默认部署、17 个客户端组合、6 个旅者目标上的双创作者场景各有 `self` 与 `review` 两栏，共 48 栏。人工签收分别注明通过、失败、未验证或受阻。Android 模拟器和物理设备分别采集，真机以实际持机者的观察为准。双创作者场景按 `creators-N01`、`creators-N02`、`creators-W01` 至 `creators-W04` 分列。示例作品只声明部分平台时保留其他目标未测，单独检查未声明平台会被拒绝。不得把完整性检查当成产品必须支持额外平台的要求。

## 一次观察的字段

只向工具提供脱敏后的值。全部摘要使用 64 位小写十六进制 SHA-256，提交允许 40 或 64 位完整小写十六进制。不得传入邀请原文、链接、实际账号、设备标识、头值、Cookie、令牌、密钥或自由文本。账号与路由使用本次试验内稳定的整数代号（1 到 65535），不要直接散列低熵个人信息。归档只接受约定字段，拒绝重复键、浮点数、未知枚举和自行填写的通过结论。

| 字段 | 采集内容 |
| --- | --- |
| `schema`、`candidate`、`case`、`phase` | 整数 2、可信清单摘要、场景编号、`self` 或 `review` |
| `operator`、`run` | 匿名执行者代号的摘要、独立试验编号的摘要。同场景两阶段执行者不同。每次尝试使用独立编号 |
| `conditions`、`evidence` | 脱敏前提与测量条件材料的摘要、本次独立观察材料的摘要。后者缺失填 `null`。实测材料单独保管，不得在多个场景或阶段复用同一份，也不能以清单、产物、条件或辅助检查摘要充当实测证据 |
| `device` | 对象，`kind` 为 `physical`、`emulator`、`harness`、`missing` 或默认部署的 `server`。`runtime` 为 `windows`、`android`、`chromium`、`firefox`、`webkit`、`other-browser`、`node`、`missing` 或 `server`。`node` 仅用于测试驱动 |
| `services` | 对象，`hotel`、`identity`、`route`、`source` 各标 `real`、`mock`、`missing` 或 `unused`。分别表示酒店、身份服务、路由、仓库来源。需要但未使用的服务仍算缺项 |
| `architecture`、`site` | 客户端实际观测到的运行方式及准入。原生填 `windows` 或 `android` 与 `native`，Web 填 `browser` 或 `compatibility` 与 `hotel` 或 `universal`。`defaults` 不传这两项 |
| `artifacts` | 本次实测文件摘要对象。`defaults` 核对 `server`，客户端再核对对应组合，双创作者同时核对 `server`、`N03` 和指定旅者端。缺项可省，禁止填入别批文件 |
| `events` | 顺序观察数组。未执行时为空数组，缺项保留缺失 |
| `blocked` | 可选对象。`step` 为尚未完成的受阻步骤，`reason` 为 `no-device`、`no-service`、`no-test-account`、`no-artifact`、`tool-unavailable` 或 `other` |
| `publisher` | 双创作者专用，格式同 `device`，登记 Windows 造梦空间设备。主 `device` 登记旅者目标 |
| `metrics` | 实测非负整数对象。双创作者记录 `startupMs`、`peakRssBytes`、`frames`、`frameWindowMs`、`updateMs`。动画观测窗口大于零，未测项目省略。未规定性能门槛 |

条件材料写明环境版本、设备类别、服务组成、准入设置、合成账号与初始业务对象、测量起止点和采样方法。两阶段按相同前提各自实际重跑。摘要只能校验一致性，无法证明材料真实、别名独立或一串十六进制绝非密钥。执行人先审查脱敏，独立复验方保留可信摘要并逐项核对原始受控材料。请在归档之外独立保管每批的记录摘要清单，防止删除或整体替换后无法追溯。

### 步骤观察

以 `plan --case 编号` 的 `steps` 为逐步约定。选择对应的 `key` 写入 `step`。`seq` 为脱敏观察材料中严格递增的事件编号，可跳号。`product` 记录实际产品。`changes` 为实际生效的目标业务变更次数，拒绝、取消和重复动作应为零。`result` 记录观察到的事实代码。结果偏离时可用其他事实代码，或 `wrong-account`、`wrong-origin`、`unexpected`、`unavailable`、`data-lost`、`unauthorized`、`replayed`。

例如一次实际看到空档案离线粘贴后的事件可以写为

```json
{"step":"invite.A.paste","seq":7,"product":"traveler","result":"offline-empty-profile","changes":0,"actor":"A","account":11,"trace":6,"hotel":3,"origin":4,"route":[2,5,8]}
```

- `defaults` 在常规多来源配置 `direct` 下逐产品从干净状态核对只填 URL、默认外置登录、内置及网站关闭、外置失败不切换方式、显式开站和重启。每步仅含 `step`、`seq`、`product`、`result`、`changes`。分别保留 Compose 与 Linux 原生部署的观察。
- 其他场景使用另行启用的 `single-origin` 高级配置，增加 `actor`（A 或 B）、`account`、`trace`、`hotel`、`origin` 和 `route`。`hotel` 与 `origin` 分别表示同一酒店实例和同一个 HTTPS 酒店入口。不能混淆浏览器站点来源与酒店入口。`trace` 关联一次登录及后续操作。同一 `flow` 的编号保持一致，另一次登录另编。两账号的 `account` 不同，跨产品仍对应同一酒店账号。
- `route` 依次记录代理、请求头、路由 Cookie 三个匿名代号。同产品下甲乙三项分别不同。核准前记录本地草稿，核准后依据实际探测、身份、云端、回调、独立本地确认、业务、后台及适用的 Git 观察核对。拒绝或取消后记录保留下来的账号与连接。兼容性 Web 只核对站点到酒店的连接。
- `marker` 非空的预期步骤还要写 `owner` 和 `marker`，分别是实际业务归属 A 或 B、本人业务标记的匿名编号。切换、重连和更新后复查同一标记。旅者的首次邀请领取生效一次，手填复验沿用同一对象，不再加分。
- `release` 非空的步骤写 `dream` 匿名作品编号和 `package` 运行包摘要。`publish` 为真时加来源 `revision` 和 `protocol`。`check_host` 为真时加 `host` 旅者宿主实测文件摘要。两人各自发布不同作品，相互使用，落盘后关闭再打开。甲更新自己的包，乙取消后保留旧包，再切换并读回先前结果。乙的作品保持原包。
- 判定 `local-origin-verified` 要有梦境本地后端发起、酒店本地后端验证的观察。宿主属于酒店前端，页面当前打开的梦境、模块依赖和收到的展示数据都不能替代这条证据。

### 原生请求的授权观察

`plan` 中 `access` 非空的步骤须附 `requests` 数组。按两位账号各自的授权记录采集，覆盖邀请、手填和双创作者登录。双创作者的发布端始终为原生造梦空间，旅者端按实际目标检查。Web 的浏览器隔离和站点路由另按[验收指南](../../acceptance.md#web-连接自动复验)复验。

下例只演示一次回调的脱敏字段。用服务端和客户端的实际观察填写，禁止从计划生成证据。

```json
{
  "step": "invite.A.callback", "seq": 14, "product": "traveler", "result": "matched",
  "changes": 0, "actor": "A", "account": 11, "trace": 6, "hotel": 3,
  "origin": 4, "route": [2, 5, 8],
  "requests": [
    {
      "id": 24, "scope": "callback", "trace": 6, "account": 11,
      "route": [2, 5, 8], "generation": 10,
      "transport": "entry-https-only", "decision": "authorized"
    }
  ]
}
```

- `id` 是本次试验内唯一的请求授权观察代号。逐个记录受保护请求。同一请求同时处理身份与云授权时，两个用途分别记录各自的授权依据和代号。`scope` 取实际用途，须与该步骤的 `access` 一致。公开查询填 `public`，不能抵充任何受保护操作。不得把登录时多出的检查移到回调、激活、业务或重连步骤。
- `account`、`trace` 和 `route` 来自该请求的实际归属，应与外层步骤一致。`generation` 表示已确认的账号连接配置代次，同一次登录及其后续业务应保持一致。数值代号均为 1 到 65535 的整数。
- `transport` 为 `entry-https-only` 时，须观察到入口证书和主机名校验成功，无第二层 TLS、专用升级或额外终端信任。`nested-tls`、`unverified`、`plaintext` 分别记录嵌套连接、未核验或明文入口，均会判失败。普通正向代理不改变酒店入口的校验要求。
- `decision` 记录实际授权判定，分别为 `authorized`、`denied`、`skipped`。原生正例的每个请求都须取得当时有效的授权。已观察到操作却无相应请求时填 `[]`，工具会判失败。没有执行的步骤直接留缺，缺少设备、服务或账号时可填 `blocked`。
- `native-access` 需要实际在应用内启动登录。`summary` 核对一次性摘要，`local` 由酒店本地后端独立确认，`activate` 核对确认后的首次 `me`。另查缺少证明、跨账号、错用用途、撤销、重放、策略变化和提前访问。分别验证本地确认 120 秒及交付后首次接收 30 秒的截止时间，重试不能续期。`no-session` 要求未完成的本次登录在产品与云端均不可用。`credential-isolation` 单独核对业务前端、宿主、梦境、自动化与其他应用的凭据可见范围。

## 复用已有检查

[离线邀请检查](../../connection-invites.md)可以直接输入固定摘要。每次只跑一个浏览器。先由执行方分配 `$OperatorDigest`、`$ConditionsDigest` 和 `$RunDigest`，按本次材料与匿名代号取值。

```powershell
$Lines = node platform/checks/verify-connection-invites.mjs chromium
if ($LASTEXITCODE -ne 0) { throw "邀请检查未完成" }
$Identity = @("--operator", $OperatorDigest, "--conditions", $ConditionsDigest, "--run", $RunDigest)
$Lines | python -I -B $Tool invite-ui @Batch --phase self --engine chromium @Identity
```

该入口仅接受同一浏览器三款产品各五项离线检查的三行完整摘要，保留为 `support-only`。覆盖范围止于提交回调。

其他自动化检查可经 `collect` 单独入档。`case` 填 `support`，保留 `schema`、`candidate`、`phase`、`operator`、`run`、`conditions`、`evidence`、`device`、`services`，另加 `tool` 和 `result`（`observed`、`failed` 或 `blocked`）。严禁直接传原始脚本日志。

| `tool` | 观察入口 | 仍须单独核对 |
| --- | --- | --- |
| `native-access` | `platform/check-native-access.mjs` | 真实身份服务、实际桌面与手机上的应用内登录及本人确认 |
| `web-confirm`、`web-external` | `platform/checks/web-confirm.mjs`、`verify-web-external-choices.mjs` | 浏览器实际执行地点、设备授权及多标签归属 |
| `web-invite-login`、`web-invite-container` | `platform/checks/verify-web-invite-login.mjs`、`platform/checks/verify-invite-container.mjs` | 分离来源与单域名隔离容器分别留证，另验真实身份、业务服务和正式扩展 |
| `creator-api` | `platform/check-builds.mjs` 的双创作者检查 | 两个真实客户端的授权、保存、重开和换包 |
| `catalog` | `platform/checks/verify-catalog.mjs` | 旅者实际打开和业务操作 |
| `compose-install`、`linux-install`、`edge` | `platform/compose` 和 `platform/transfer/deploy` 的安装与路由检查 | 真实隔离实例的常规配置、公开 HTTPS、内置登录及高级单域名业务请求 |

只有从客户端到酒店与服务的实测观察才能逐步填入对应场景。辅助检查结果不进入 48 个验收栏。
