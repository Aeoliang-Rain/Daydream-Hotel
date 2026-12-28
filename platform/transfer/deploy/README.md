# 白日梦酒店 Linux 部署与回退

适用 x86_64 Linux、Python 3.11 以上和 PostgreSQL。仅当启用独立网站时需要浏览器入口和可信 TLS 代理。独立网站默认关闭。Rauthy、可选 Forgejo、数据库、对象存储管理接口、酒店 RPC 和异机备份监听器都留在私有网络。应用服务仅监听回环。单域名专用请求头分流见后端包内 `identity.md` 和 `native-tunnel.conf`，独立网站仍应每个产品和酒店使用隔离的 HTTPS 来源。

## 梦境构建升级

本版普通酒店进程检测到 `BUILDER_PRIVATE_FILE` 会拒绝启动。先从 API 环境移除该变量，保留 `BUILDER_PUBLIC_KEY`。按部署工具包中的 `builder.md` 迁移签名密钥，创建独立进程和数据库角色，核验 API、编译器和签名服务的文件访问权限。部署工具包附带 `builder-role.sql` 及三个 systemd 单元。每次升级或回退须同步更换对应版本的只读 `hotel` 文件，并检查新旧队列状态。停止签名服务不会让候选自动上架。

## 取得和核验产物

1. 以专用无登录服务账号运行。将通过审批的部署工具放在只读目录。独立取得 CI 清单 `SHA256SUMS` 的可信 SHA-256，例如由发布负责人核对签名的发布证明和提交后交付。先独立验证工具包自身。仅从同一未认证下载位置取得包和摘要无法建立信任。
2. 将该清单、选定的后端压缩包和所需网站压缩包放进无其他写入者的绝对路径。生产机无需代码仓库、包管理器、编译器、开发工具、构建缓存或测试工具。准备不同的私有目录保存不可变运行产物、持久化数据、密钥、备份。部署根须由本账号独占，权限 `0700`，路径中不应有软链接。
3. 在工具所在目录执行以下命令。`PIN` 由独立核实的值提供。记录每次输出的 `id`、修订、渠道、网站清单与时间。`stage` 仅验证和展开，不切换服务。以下以正式稳定产物为例。候选包仅供测试，文件名额外带 `-candidate`，暂存与切换都必须显式传 `--candidate`。开发后端用 `--channel development`，其配套网站文件名包含 `-preview`。

```sh
umask 077
R=/srv/daydream/install
A=/srv/daydream/incoming
install -d -m 700 "$R"
python3 -I release.py "$R" stage "$A" --pin "$PIN" --channel stable --version 0.3.1
python3 -I release.py "$R" verify
python3 -I release.py "$R" activate --expect empty --target "$RELEASE_ID"
python3 -I release.py "$R" verify
```

每次运行前重新计算文件摘要。启动期间持有共享锁，阻止活动进程被切换。`activate`、`rollback` 校验旧指针、目标收据与所有文件再原子切换。只允许同软件版本与同发布状态直接互切。跨版本需要独立部署根和验证过的数据升级或恢复计划。不要修改展开的产物，激活后可在 `$R/current/runtime` 阅读后端的 `README.md`、`storage.md`、`identity.md` 和 `transfer.md`。

## 运行

按每个服务的说明独立注入配置。凭据由服务管理器从受保护的文件或密钥设施读取，切勿放入命令行、网站、日志或发布包。各命令分别作为受监管的前台进程运行，先启动数据库、身份提供方和选定的存储，确认其健康后再启动使用它们的服务。所有启停应通过同一个受控入口，禁止绕过运行锁直接执行二进制。根目录持有者必须可信。

```sh
python3 -I release.py "$R" run hotel
python3 -I release.py "$R" run identity
python3 -I release.py "$R" run traveler
python3 -I release.py "$R" run studio
python3 -I release.py "$R" run admin
```

各进程使用独立的 `HOTEL_BIND`，只绑定 `127.0.0.1`。`hotel` 要连接隔离授权的数据库和实例自己的卷。默认本地卷要按 `storage.md` 初始化身份标记。可选 S3 使用本实例专用私有桶或前缀，限制读取、写入、分段和清理权限，启用 TLS 与证书验证。启动后检查 `/ready` 的实例 ID、`/health` 的渠道和修订。真实写入测试文件并重启读回核对 SHA-256。管理后台的异机备份继续使用独立 SSH 通道和原有人工审批。

### 酒店进程环境模板与 `HOTEL_SYNC_KEY`

首次部署 `hotel` 前，按本目录的 [`hotel.env.example`](hotel.env.example) 与 [`daydream-hotel.service`](daydream-hotel.service) 准备 `0600` 受保护环境文件（例如 `/etc/daydream/hotel.env`），由 systemd 或受控凭据存储注入。每项高熵密钥都须使用密码学安全随机源独立生成，严禁跨用途、跨实例复用：

```sh
# 分别执行生成互不相同的 32 字节无填充 Base64URL 密钥（43 字符，不含 "="）
python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())'
# 或使用 OpenSSL：
openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=\n'
```

- **`HOTEL_SYNC_KEY`（云端隐私自动同步主封装密钥）**：
  - **格式**：32 字节密码学随机数，无填充 Base64URL 编码，仅注入 `hotel` 进程。
  - **严格隔离**：必须独立于 `HOTEL_VISIT_KEY`、`HOTEL_DATA_KEY`、产品 RPC 密钥（`KEY_TRAVELER` / `KEY_STUDIO` / `KEY_ADMIN`）、`IDENTITY_KEY_*`、TLS 密钥、数据库口令及包签名密钥。`hotel` 启动时校验格式及分离约束：若编码错误、长度不足/超出 32 字节，或与 `HOTEL_VISIT_KEY` 相同，进程直接拒绝启动（`SYNC_KEY_INVALID`）。
  - **禁止泄露与排除备份**：严禁下发给 `identity`、产品客户端后端、构建/编译服务、原生客户端或浏览器，亦严禁写入备份或迁移清单（`hotel-transfer` 的 `keys/` 不含 `HOTEL_SYNC_KEY`；异机接管在目标机重新生成，并在启动目标机 `hotel` 前对恢复后的目标库执行 `UPDATE sync_object_key SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;`，以免读取源机密钥封装的活动行时报错 `SYNC_KEY_CORRUPT`）。
  - **缺失行为**：未设置或为空时，`hotel` 仍可启动且不会回退复用 `HOTEL_VISIT_KEY`，但自动同步功能不可用——云端隐私授权不再签发对象同步密钥，`syncPull` 返回 `409 SYNC_KEY_UNAVAILABLE`，主密钥读取返回 `503 SYNC_KEY_UNCONFIGURED`。新部署实例应在首次启动前填入该密钥，避免开箱后自动同步静默失效。
  - **轮换步骤**：在维护窗口停止 `hotel`；在酒店库撤销现有活动封装行（`UPDATE sync_object_key SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;`）；将 `/etc/daydream/hotel.env` 中的 `HOTEL_SYNC_KEY` 替换为全新生成的 32 字节独立无填充 Base64URL 密钥；启动 `hotel` 并核查 `/ready`。切勿在未撤销旧活动记录前直接换钥，否则读取旧封装密钥会返回 `SYNC_KEY_CORRUPT`。
- **`HOTEL_VISIT_KEY`**：同样为独立 32 字节无填充 Base64URL 密钥，仅注入 `hotel` 与 `identity` 两端，不进备份清单，详见 `identity.md`。
- **`HOTEL_DATA_KEY`（可选）**：启用造梦空间数据维护时独立生成 32 字节无填充 Base64URL 密钥，原始 32 字节需按 `studio-data.md` / `transfer.md` 归档至 `keys/studio.key`。

## 可选浏览器入口

1. `routes.disabled.json` 对应默认状态，不生成任何监听。仅部署原生客户端服务时省略 `--web` 且不设置 `ENABLE_WEB`。只配置相应的 `OIDC_NATIVE_CLIENT`。禁用独立网站时也应从代理撤下旧配置并停止旧网站进程，核对原 URL 已不可达。
2. 需要网站时，暂存命令追加 `--web traveler`、`--web studio` 或 `--web admin`，可按需重复选项。为每对酒店与产品分配独立进程，设置 `ENABLE_WEB=1`，不得复用原生监听器。`WEB_ROOT` 由启动器按已验包产品设置。每个进程只配一个固定的 `HOTEL_ID`、`HOTEL_ENTRY` 和该产品专用的 `CLIENT_KEY`。`PUBLIC_ORIGIN` 为独立 HTTPS 来源，例如 `https://stay.example.test:9443`。`PUBLIC_PATH` 默认为 `/`，非根路径必须以斜线开头和结尾，例如 `/hotel/`。
3. Rauthy 注册的 S256 授权码回调、网关 `IDENTITY_WEB_CALLBACK_TRAVELER` 与该产品 `PUBLIC_ORIGIN` 拼接 `PUBLIC_PATH`、`client/callback` 的结果必须完全一致。上例为 `https://stay.example.test:9443/hotel/client/callback`。造梦空间与后台分别设置 `IDENTITY_WEB_CALLBACK_STUDIO`、`IDENTITY_WEB_CALLBACK_ADMIN`。各产品使用不同来源，不得与登录或隐私授权域名共用。令牌及公钥接口仅允许受信的服务调用。
4. 复制并修改 `routes.example.json`，该文件仅含演示域名和 UUID。单酒店设置 `mode` 为 `single`，移除 `directory`，所有站点的 `hotel` 必须一致。白名单模式 `allowlist` 允许登记多家酒店，`directory` 必须为独立 HTTPS 来源。每个站点使用不同域名与唯一的本地上游端口。只输出管理员录入的固定链接，不接受请求提供的目标。域名和端口使用浏览器规范化形式，默认 HTTPS 端口省略。
5. 启动对应的 Web 进程后，以下命令先探测服务实例、产品、来源、路径、独立授权域名及首页标识，再为专用 Nginx 实例生成只监听本机回环的 TLS 配置。输出为 `http` 内的 `include`，证书与私钥在该级另行指定。专用端口不可与其他默认站点共用。上游负载均衡只转发获批域名，保持原 Host、SNI、路径和端口，校验 TLS。入口启用访问速率和连接数限制，屏蔽查询串与认证数据日志。仅暴露应用静态资源和六个 Web 客户端接口。登录与隐私入口须按 `identity.md` 单独配置，禁止整个身份服务、原生隧道或任意 URL 穿透。

```sh
python3 -I routes.py /srv/daydream/config/routes.json > /srv/daydream/config/edge.new
```

独立网站默认关闭。启用时，`routes.py` 还会读取每个产品的 `device/device.js`，逐一核对其中静态导入的 `device/snippets/<包名>/<脚本>.js`。只为该产品实际引用的脚本生成匹配规则。加载器和每份嵌套脚本均需返回 JavaScript 内容类型，且内容为 1 字节至 4 MiB 的 UTF-8 文本。更换 Web 包后重新生成路由，再确认根路径或指定前缀下的脚本与已验包文件逐一相符。若升级后文件名改变，旧配置无法覆盖新路径。

先检查命令返回码。将新文件放入候选配置，用 `nginx -t` 校验候选主配置，通过后再原子更新活动配置并重载。失败时保留旧站点和旧配置。逐站点检查页面、字体、工作线程、登录、取消、隐私确认、登出和会话隔离。普通客户端还要检查站点前缀下的 `client/versions` 长连接。只允许同源升级，凭据通过认证接口领取，在首帧一次性消费。不要向该路径转发 Cookie、登录令牌或自定义鉴权头。造梦空间、酒店后台和原生隧道均不开放这个网页入口。错域名、错回调、错误产品、未列出的酒店及外部直连均应拒绝。切换或停用前先停止入口新访问并等待操作完成。

## 变更与回退

1. 先在隔离环境实测新旧服务对同一份恢复副本的读写兼容性。保存旧版 `verify` 信息和入口配置。执行 `transfer.md` 里的备份与恢复预检，确认可用的副本、最新权限限制、密钥材料和替代恢复点。如启用了外部身份或仓库，记录它们的精确版本和恢复顺序。
2. 暂停流量和新写入，排空作业，停止受管服务。以当前收据为 `--expect`、新收据为 `--target` 运行 `activate`。依次重新启动服务，验证版本、健康、登录、附件、已发布包、历史与访问权限后恢复流量。保留上次可用产物和数据恢复点。
3. 若新站未收到写入且已确认模式兼容，隔离新站并停止进程，运行下列命令，恢复旧入口配置并再次验收。锁冲突时核查仍在运行的进程，不能移除锁文件。

```sh
python3 -I release.py "$R" rollback --expect "$NEW_ID" --target "$OLD_ID"
python3 -I release.py "$R" verify
```

4. 切换指针只替换程序，不回滚数据库或文件。若新站已接受写入或权限发生变化，继续隔离新站，先保留最新数据和审计记录，完成逆向迁移或使用已验证兼容的旧程序接管同一份数据。若需还原，必须在独立空目标验证，重放最新撤销和权限限制，核对新写入、密钥、身份、仓库和附件。未达成一致时保持停写，不得让旧站带着过期状态直接恢复服务。人工批准后只允许一台写入。

## 0.3.1 升级与异步校验说明

0.3.1 候选采用 5 项合一预设登录、RFC 9420 MLS 控制面（含 `mls/schema.sql` 与 `sync_object_key_one_active`）以及异步分批恢复点校验（`verify_job`、`startVerifyPoint`、`verifyPointStatus`、`cancelVerifyPoint`），可在保持 25 秒全局请求超时下避免大库空响应 HTTP 408。新部署与升级到 0.3.1 时请确认 `hotel` 已独立配置 `HOTEL_SYNC_KEY`（见上文模板），确保自动同步可用。切换与回退期间绝不放宽超时或跳过撤销见证核对。
