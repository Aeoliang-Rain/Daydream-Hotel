# 白日梦酒店 Linux 部署与回退

适用 x86_64 Linux、Python 3.11 以上和 PostgreSQL。应用服务只监听回环，经受信的 HTTPS 入口为三款产品提供服务。默认外置登录，网站按产品分别开启。Rauthy、可选 Forgejo、数据库、对象存储管理接口、酒店 RPC 和异机备份监听器均留在私有网络。单域名分流见本页和后端包内的 `identity.md`、`native-tunnel.conf`。

## 梦境构建服务

普通酒店进程只配置 `BUILDER_PUBLIC_KEY`。检测到 `BUILDER_PRIVATE_FILE` 会拒绝启动。按部署工具包中的 `builder.md` 分离签名密钥、进程和数据库角色，核验 API、编译器和签名服务的文件访问权限。部署工具包附带 `builder-role.sql` 及三个 systemd 单元。每次切换或回退须同步更换对应构建的只读 `hotel` 文件并检查待处理队列。停止签名服务不会让候选自动上架。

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

每次运行前重新计算文件摘要。启动期间持有共享锁，阻止活动进程被切换。`activate`、`rollback` 校验活动指针、目标收据与所有文件再原子切换。只允许同软件版本与同发布状态直接互切。独立备份和接管须使用归档对应的同一构建。不要修改展开的产物，激活后可在 `$R/current/runtime` 阅读后端的 `README.md`、`storage.md`、`identity.md` 和 `transfer.md`。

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
  - 只允许 `hotel` 读取该密钥。禁止下发给身份、客户端后端、编译、签名或前端进程，禁止写入备份清单。异机接管在目标机独立生成新密钥。`hotel-transfer restore` 会在恢复事务内撤销源端活动的同步密钥封装。启动目标酒店后，重新登录并核对当前授权下的对象同步。
  - **缺失行为**：未设置或为空时，`hotel` 仍可启动且不会回退复用 `HOTEL_VISIT_KEY`，但自动同步功能不可用——云端隐私授权不再签发对象同步密钥，`syncPull` 返回 `409 SYNC_KEY_UNAVAILABLE`，主密钥读取返回 `503 SYNC_KEY_UNCONFIGURED`。新部署实例应在首次启动前填入该密钥，避免开箱后自动同步静默失效。
  - **轮换步骤**：在维护窗口停止 `hotel`；在酒店库撤销现有活动封装行（`UPDATE sync_object_key SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;`）；将 `/etc/daydream/hotel.env` 中的 `HOTEL_SYNC_KEY` 替换为全新生成的 32 字节独立无填充 Base64URL 密钥；启动 `hotel` 并核查 `/ready`。切勿在未撤销旧活动记录前直接换钥，否则读取旧封装密钥会返回 `SYNC_KEY_CORRUPT`。
- **`HOTEL_VISIT_KEY`**：同样为独立 32 字节无填充 Base64URL 密钥，仅注入 `hotel` 与 `identity` 两端，不进备份清单，详见 `identity.md`。
- **`HOTEL_DATA_KEY`（可选）**：启用造梦空间数据维护时独立生成 32 字节无填充 Base64URL 密钥，原始 32 字节需按 `studio-data.md` / `transfer.md` 归档至 `keys/studio.key`。

## 三款产品的 HTTPS 入口

先阅读后端包内 `identity.md`，分别配置酒店、Rust 身份网关、私有 Rauthy 及三个产品进程。`hotel.env.example` 的 `HOTEL_INITIAL_LOGIN_MODES=external` 只在第一次创建酒店行时生效。要启用内置登录，按实际部署改成 `internal` 或 `external,internal`。每个产品 `AUTH_METHODS` 与数据库当前策略取交集。管理员撤销后，重启不会恢复旧策略，登录时也会复核 `loginRevision`。请始终保留一条经验证的后台登录通路。

1. 从同一部署工具包复制 `entry.example.json` 为 `entry.json`。用实际实例 UUID 和公开域名替换示例。`hotelPort` 和 `identityPort` 是本机私有端口，默认值分别为 4920 和 4935。`products` 中的 `port` 为产品本机端口，`methods` 按顺序对应 `AUTH_METHODS`。原生启用 `OIDC_NATIVE_CLIENT`，设置独立回环回调。所有产品默认关闭网站，`runtime` 填 `off`、`site` 填 `hotel`，`PUBLIC_PATH` 保持 `/`。
2. 常规部署将 `mode` 改为 `direct`，`routeCookies` 清空为 `[]`。`PUBLIC_ORIGIN` 分别使用 `https://traveler.hotel.example.test:16090`、`https://studio.hotel.example.test:16090`、`https://admin.hotel.example.test:16090`。`IDENTITY_ORIGIN` 使用独立的 `https://auth.hotel.example.test:16090`。纯外置部署各产品只列 `external`。使用实际域名及 `publicPort`，HTTPS 默认端口 443 省略。
3. 单域名示例使用 `mode=tunnel`。三个产品和认证共用 `https://hotel.example.test:16090`。原生从根路径的 `/client/` 进入。按账号设置请求头 `X-Hotel-Product`，值分别为 `traveler`、`studio` 或 `admin`。示例另要求 `Cookie: ddh_route=hotel`。可在 `routeCookies` 登记多个分流标签，例如 `["blue","green"]`，或清空列表以只检查产品头。路由标签只用于选路，不能替代账号身份。
4. 任一产品开放原生内置登录时，设置该产品 `NATIVE_IDENTITY_TRANSPORT=tunnel`，在身份网关设置独立的 `IDENTITY_TLS_CHAIN`、`IDENTITY_TLS_KEY`。证书覆盖 `IDENTITY_ORIGIN` 的主机名。运行 `release.py` 的 `run identity` 子命令时会验证证书主机名与密钥。每个产品用自己的 `IDENTITY_KEY` 通过私有 `IDENTITY_GATEWAY` 访问网关。`HOTEL_VISIT_KEY` 只在酒店和网关间共享，网关的 `HOTEL_ENTRY` 或 `PRIVACY_HOTEL_ENTRY` 指向私有酒店服务。缺少必要的内层 TLS 时，不可改为直连或放宽校验。
5. 用后端包内 `native-tunnel.conf` 作为专用 Nginx 的 `http` 段模板。准备边缘证书和私钥，替换模板中的文件路径。边缘转发到固定的回环 Rust 服务，身份提供方、Forgejo 及酒店业务接口不作公开目标。上游网络入口应保持 SNI、Host、Origin、分流条件、HTTP/1.1 升级和 101 响应，检查回源证书。不要记录查询串、凭据、请求头或正文。

单域名原生部署建议只启用 `internal`。外置系统浏览器不会自动继承客户端的账号代理、头和 Cookie。原生同域云隐私审批需要独立的内层 TLS 隧道，不能以外置登录成功代替审批验证。

为已经安装且只允许外置登录的酒店增开原生内置时，保留签发者、实例、密钥及外置回调。先为身份网关准备内层证书，把选定产品的 `AUTH_METHODS` 改为 `external,internal`，配置 `NATIVE_IDENTITY_TRANSPORT=tunnel` 并同步更新 `entry.json` 中的 `methods`。停写、排空并重启受管进程，重新生成入口。此时数据库原策略仍生效。验证外置登录和身份网关健康后，由管理员在后台开启内置，复查同一账号的真实业务访问。撤销后检查未完成的回调被拒，重启后不恢复旧策略。

在各服务运行后，先从同机读取酒店当前策略和各产品 `/client/info`。生成器会核对实例、产品、运行方式、网站资产和登录能力。

```sh
python3 -I -B routes.py entry.json > entry.new
```

检查退出状态。生成成功后将 `entry.new` 引入隔离候选配置，用 `nginx -t -c /absolute/path/to/candidate-nginx.conf` 核对整个配置。校验成功后再原子更新 `/etc/daydream/nginx/entry.conf` 并重载。操作失败时保留原配置。专用入口只监听本机回环，端口不能与其他站点或上游重合。

```sh
python3 -I -B entry.py entry.json --edge-ca /path/to/edge-ca.pem --identity-ca /path/to/identity-ca.pem
```

系统已信任证书时可省略对应参数。预检只连接本机回环，保留公开主机名，先核对匿名登录、外置跳转或隧道升级、内层 TLS 和授权跳转，然后取消。新酒店须先用后台发布协议和隐私说明，再加 `--require-published` 复查三款产品。另用两个独立的测试账号核对各自的代理、头和 Cookie，逐一完成真实登录、回调、本机确认、业务访问、切号和撤销。预检不会提交凭据、代办授权或代替上述验收。

## 可选浏览器入口

### 选择运行方式和站点

暂存时按需追加 `--web traveler`、`--web studio` 或 `--web admin`，可指定多项。在对应产品配置 `ENABLE_WEB=1`，启动器按已验收的网站包设置 `WEB_ROOT`。停用时撤下公开路由并停止相应网站进程，或重启保留的原生产品进程，核对原页面、资产和网站回调已不可达。

- `WEB_RUNTIME=browser` 表示酒店本地后端和酒店前端均在同一浏览器运行，由独立的本地后端执行所获授权。`WEB_RUNTIME=compatibility` 把严格受限的酒店本地后端放在站点服务器，设备能力仍须经浏览器及用户许可。两者都把酒店前端宿主与酒店本地后端分开。
- `WEB_SITE=hotel` 固定本酒店，`WEB_SITE=universal` 对应运营者准入目录中的一个产品和酒店条目。站点准入与运行位置分别配置。兼容性 Web 和通用站点默认不开放额外能力，运营者通过 `WEB_CAPABILITIES` 逐项限定后，旅者还须独立确认。浏览器内的本酒店站点未配置此项时由用户选择。可用 `WEB_CONNECTION_POLICY` 声明站点到酒店的 HTTPS 入口、代理、允许的请求头和 Cookie 名称。账号只在给定范围内选路，浏览器连接站点的地址固定。示例为 `{"entry":"https://studio.hotel.example.test:16090","proxies":[],"headers":["X-Route-Group"],"cookies":["ddh_route"]}`。
- Rauthy 使用网站独立的授权码客户端 `OIDC_CLIENT` 和 S256。回调须精确等于产品 `PUBLIC_ORIGIN`、`PUBLIC_PATH` 和 `client/callback` 的拼接结果，并与身份网关 `IDENTITY_WEB_CALLBACK_TRAVELER`、`IDENTITY_WEB_CALLBACK_STUDIO` 或 `IDENTITY_WEB_CALLBACK_ADMIN` 一致。令牌和公钥接口只允许受信服务访问。

### 酒店自带入口

在 `entry.json` 的目标产品中设置 `runtime` 为 `browser` 或 `compatibility`，`site` 与 `WEB_SITE` 保持一致。常规部署使用产品来源根路径。单域名部署使用 `/traveler/`、`/studio/` 或 `/admin/`，在 `extension` 填入 `firefox-container`，并在对应网站和身份网关同时设置 `WEB_ISOLATED_EXTENSION=firefox-container`。使用受信的配套浏览器扩展和隔离容器完成认证。不同路径不能建立独立来源。更改后重新生成并验证入口。登录和授权只走受控认证窗口，浏览器不能访问原生身份隧道来绕过容器要求。

单域名已配置 `routeCookies`、网站的账号通道也指向本入口时，在每个已开通的产品进程设置 `WEB_CONNECTION_POLICY`，例如 `{"entry":"https://hotel.example.test:16090","cookies":["ddh_route"]}`。设置 `WEB_CHANNEL_LOOPBACK_PORT=16090`，使用本机边缘监听的实际端口，保留原 Host 和证书校验。若使用私有 CA，设置 `WEB_CHANNEL_CA` 为对应公有证书文件的受保护路径。这样无标签的新账号不能通过内部直连绕开入口。标签仅填写在站点到酒店的账号设置中。`entry.py` 会尝试缺失标签和前两个已登记标签，核对匿名连接取得的酒店、产品和登录策略。

常规部署还可为造梦空间网站启用独立的协作界面。按 `forgejo.md` 配置酒店和造梦空间的 `ENABLE_FORGEJO_WEB=1`，在 `entry.json` 顶层加入 `"community":{"origin":"https://code.example.test:16090","port":4942}`，设置造梦空间 `FORGEJO_WEB_ORIGIN` 与 `FORGEJO_WEB_BIND=127.0.0.1:4942`。使用独立域名及受信证书。边缘仅访问专门的 Rust 监听器。保持 Forgejo 不对外发布。

### 独立网站和多酒店目录

`routes.disabled.json` 默认不生成监听。复制 `routes.example.json`，每个酒店与产品组合使用独立网站进程、独立 HTTPS 域名、唯一回环端口和专用密钥。不要在这些进程设置 `OIDC_NATIVE_CLIENT`。固定 `HOTEL_ID`、`HOTEL_ENTRY` 和该产品的 `CLIENT_KEY`。每个 `runtime` 必须与 `WEB_RUNTIME` 一致。站点、目录、代码协作界面和登录域名分别隔离。非根路径必须以斜线开头和结尾，例如 `/hotel/`。上例中旅者回调为 `https://stay.example.test:9443/hotel/client/callback`。

- 单酒店使用 `mode=single`、`WEB_SITE=hotel`。去掉 `directory`，所有站点 `hotel` 相同。
- 多酒店使用 `mode=allowlist`、`WEB_SITE=universal`。`directory` 使用独立 HTTPS 来源。目录只包含管理员批准的固定链接，请求不能指定后端地址。通用产品站点还可设置 `WEB_HOTELS`，例如 `[{"instance":"78c3c853-6cac-4db7-b5f0-e46f87f3a8f1","entry":"https://hotel-b.example.test","site":"https://stay-b.example.test/traveler/","name":"云海酒店"}]`。当前酒店自动列入，总计最多 64 项。实例 ID、酒店入口和网站主机名各自唯一，名称最多 255 个字符，路径最多 160 个字符。`site` 包含 `PUBLIC_PATH` 的末尾斜线。
- 独立协作界面可在造梦空间节点加 `"community":"https://code.example.test:9443"`，并按 `forge-site.conf` 另外配置受信边缘。只有开启时才转发 `community` 和 `community-open`。保留 `Sec-Fetch-Dest`、`Sec-Fetch-Mode`、`Sec-Fetch-Site` 和 `Sec-Fetch-User`，不得允许身份提供方、Forgejo 或任意 URL 穿透。

```sh
python3 -I -B routes.py routes.json > routes.new
```

按前述步骤检查退出状态，在有证书配置的独立 `http` 段中核验候选再重载。生成器限制 `client/info` 和每份设备脚本为 1 字节至 4 MiB。逐个检查 `device/device.js` 静态导入的 `device/snippets/<包名>/<脚本>.js`，只为实际使用的嵌套脚本建立匹配规则。脚本必须是有效的 UTF-8 JavaScript 且内容类型正确。浏览器版还会检查 `browser-shell.js` 和 `device/browser.worker.js`。更换网站包后重新生成路由，再检查根路径或指定前缀的文件摘要。

逐站点检查页面、字体、工作线程、登录、取消、隐私确认、登出和会话隔离。浏览器版的临时工作线程入口 `index.html-runtime/browser-worker.js` 禁止缓存。旅者站点另查 `client/versions` 同源长连接。握手时边缘只向本站 Rust 旅者服务转交唯一的 `__Host-ddh-traveler-session` Cookie，用于核实当前会话并限制并发。不得透传其他 Cookie、授权头或路由信息。首帧一次性消费已领取的票据，核对梦境版本变更能送达。其他产品不开放此入口。错域名、错回调、错产品、未列出的酒店及外部直连应拒绝。切换或停用前先停止新访问并等待操作完成。

## 变更与回退

1. 在隔离环境用同一构建验证备份和接管。保存当前 `verify` 结果、入口配置，独立保管最新权限限制和恢复材料。按 `transfer.md` 用 `hotel-transfer prepare` 在全新酒店数据库中建立独占空模板，核对恢复点和备用副本。外部身份和仓库服务分别记录精确版本与恢复顺序。
2. 暂停流量和新写入，排空作业，停止受管服务。以当前收据为 `--expect`、新收据为 `--target` 运行 `activate`。依次重新启动服务，验证版本、健康、登录、附件、已发布包、历史与访问权限后恢复流量。保留上次可用产物和数据恢复点。
3. 若新站未收到写入，且上一个部署与本次软件版本、发布状态和数据结构一致，隔离新站并停止进程，运行下列命令，恢复先前入口配置并再次验收。锁冲突时核查仍在运行的进程，不能移除锁文件。

```sh
python3 -I release.py "$R" rollback --expect "$NEW_ID" --target "$OLD_ID"
python3 -I release.py "$R" verify
```

4. 切换指针只替换程序，数据库和文件保持原状。若新站已接受写入或权限发生变化，继续隔离新站，保全最新数据和审计记录。需要还原时，在独立空目标用同版副本验证最新撤销和权限限制，核对新写入、密钥、身份、仓库、附件和五档恢复点。未达成一致时保持停写。人工批准后只允许一台写入。

## 接管后的恢复点校验

在隔离目标逐一检查恢复点的记录和旅者资料边界。后台通过 `startVerifyPoint` 建立分批校验任务，`verifyPointStatus` 查询状态，`cancelVerifyPoint` 取消。接管前未完成的任务须重新发起。核对五档和额外保护点、同步授权、撤权见证、消息成员资格、基础缩略图和下一次自动备份。保留请求超时和各项限制检查，完成实际业务验收并确认源端不可写后再批准接管。
