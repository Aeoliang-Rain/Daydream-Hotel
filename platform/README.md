# Daydream Hotel 0.3.1 · integration candidates

See the [teaching examples](examples/README.md) for the package matrix, declarative local policies and end-to-end verification.

These binaries are for isolated testing. Both channels are built and tested from one revision. Neither channel is approved for a production installation. No automatic deployment or migration of an existing hotel is performed.

See the [feature map, trust boundaries and acceptance budgets](acceptance.md), [version history and protocol support](versions.md) and [attachment storage setup](storage.md).

## Scope

The hotel process owns the PostgreSQL schema, memberships, application catalog, publication checks, reviews, revisioned records and recovery points. Each client backend serves one product. See [identity gateway and login methods](identity.md) for the isolated authorization window, single-domain routing and deployment checks. The automated compatibility test uses a synthetic signing issuer. Use an isolated origin per product. All services bind to loopback. Only a trusted TLS proxy may reach a web process. Keep the hotel RPC and identity services private. Do not distribute CLIENT_KEY to a browser, native client or user. Its holder is a trusted authentication service for that product.

The identity gateway serves its own isolated login, registration and recovery UI by default. It uses a private Rauthy 0.38.3 provider. Additional authentication factors and consent may require reopening the provider interface in the same window. Configure IDENTITY_UI=provider to serve the provider interface from the start. This selection cannot change the instance's authentication policy. Keep the identity origin isolated and disable logging for credentials, email links, query strings and authorization callbacks. See [deployment checks](identity.md). The independent UI is under test.

Windows and Android native clients can use an account-specific proxy, routing headers and cookies even when the identity origin is unreachable from an ordinary browser. Set `NATIVE_IDENTITY_TRANSPORT=tunnel` on the product service and configure the identity service certificate as described in [identity.md](identity.md). Web and external authentication require a reachable trusted origin. Android internal authentication uses a separate non-exported process with its own WebView profile. The tunnel requires WebView proxy override support. The gateway accepts TLS inside the verified login session. No generic proxy or additional local login page is required. [Example configuration](native-tunnel.conf) for a native test entry.

## Test configuration

- Use an empty PostgreSQL 17 test database bound to 127.0.0.1. Set DATABASE_URL and a new HOTEL_ID UUID, plus distinct randomly generated KEY_TRAVELER, KEY_STUDIO and KEY_ADMIN values of at least 32 random bytes each. Omit unused keys. Start hotel. The default address is 127.0.0.1:4920. Read /health and /ready before starting the product processes. The schema is embedded. Restart with the same instance ID.
- Configure an independent `HOTEL_SYNC_KEY` on the `hotel` process before first start so automatic sync of cloud private resources works out of the box: generate 32 cryptographically random bytes encoded as unpadded Base64URL (43 chars, no `=`, e.g. `python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())'` or `openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=\n'`). Keep it distinct per hotel and distinct from `HOTEL_VISIT_KEY`, `HOTEL_DATA_KEY`, `KEY_*`, `IDENTITY_KEY_*`, TLS, and signing keys (`hotel` refuses to start with `SYNC_KEY_INVALID` if `HOTEL_SYNC_KEY` is malformed, not 32 bytes, or matches `HOTEL_VISIT_KEY`). Inject it only into `hotel` from the service manager's private credential store, exclude it from backup manifests / transfer `keys/` (after a failover restore, generate a fresh `HOTEL_SYNC_KEY` on the target host and run `UPDATE sync_object_key SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;` on the restored target DB before starting `hotel` so inherited source-wrapped rows do not trigger `SYNC_KEY_CORRUPT`), and never distribute it to `identity`, client backends, builder/compiler processes, native clients, or browsers. When unset, `hotel` starts without falling back to `HOTEL_VISIT_KEY`, but auto-sync is disabled (no per-object sync key is issued on privacy approval; `syncPull` returns `409 SYNC_KEY_UNAVAILABLE` and sync master key lookups return `503 SYNC_KEY_UNCONFIGURED`). To rotate `HOTEL_SYNC_KEY`, stop `hotel`, revoke active wrapped entries (`UPDATE sync_object_key SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;`), replace the secret with a fresh 32-byte unpadded Base64URL value, and restart `hotel` (re-consent issues new object keys; changing the key without revoking active rows causes `SYNC_KEY_CORRUPT`).
- A database owner must provision a traveler with a stable subject from the one pinned issuer and a display name. Only individually assigned creator or operator accounts can use the corresponding product. Never switch issuer or reuse a product key across instances.
- Web hosting is off until an administrator sets ENABLE_WEB=1 for the chosen executable. Unpack the matching web archive into WEB_ROOT. Supply CLIENT_KEY for this process only, HOTEL_ID, HOTEL_ENTRY pointing at the private hotel gateway without trailing slash, PUBLIC_ORIGIN pointing at the HTTPS web origin without trailing slash, OIDC_CLIENT, OIDC_ISSUER, OIDC_AUTHORIZE, OIDC_TOKEN and OIDC_JWKS. Use a trusted separate authorization gateway and protected token and key routes. Register the HTTPS public origin plus PUBLIC_PATH and client/callback with S256 for each public client. Set the exact same URL on the identity gateway in IDENTITY_WEB_CALLBACK_TRAVELER, IDENTITY_WEB_CALLBACK_STUDIO or IDENTITY_WEB_CALLBACK_ADMIN for that product. There is no password grant. No direct public Rauthy or Forgejo listeners.
- Bind overrides use HOTEL_BIND. Default loopback ports for traveler, studio and admin are 4931, 4932 and 4933. PUBLIC_PATH defaults to /. For a subpath such as /hotel/, the TLS proxy must strip that exact prefix before forwarding. Use a separate process per origin. The Linux deployment kit includes [verification, startup, proxy and rollback instructions](transfer/deploy/README.md). Do not share origins, certificates with untrusted hosts, cookies or proxy headers. Terminate TLS at the trusted proxy. Enforce rate and size limits and redact query strings. Closing a process forgets sessions. No refresh tokens are persisted.
- For local development use VITE_PRODUCT=traveler with pnpm --filter @daydream/web exec vite --config v2/vite.config.mjs. Use the matching local origin in the authorization client configuration. The same components and /client routes handle live and development traffic. Only a development build accepts layout and input query overrides.

## Native candidates

Windows x64 candidates ship as per-user NSIS setup (.exe) and Windows Installer (.msi). Choose one format. Close the application and run the newer installer of the same product, channel and format for updates. The traveler application retains the 1.x Daydream Hotel and Daydream Hotel Preview installer identities. Studio and Admin each have independent stable and preview identities. An extracted ZIP has no installation record. Install once and retire the old shortcut manually. Setup does not migrate credentials or supply an in-app updater.

Preview builds display the public version in the application. NSIS uses a numeric prerelease counter and MSI uses the workflow run number as the third version field for upgrade ordering. Keep the Desktop workflow counter increasing within a preview major/minor series. The six installations are exercised together for each format on the disposable Windows CI runner. Private 0.2.1 installer fixtures built from the current payload verify upgrade ordering within the new numbering scheme. These fixtures never enter the artifacts. Back up local data and manually uninstall older 1.x or 2.x packages before crossing to the 0.x series. Downgrade protection stays enabled.

Edge is required. Launching the executable starts the matching local Rust process on a random loopback port. The Android ARM64 packages embed the same local service. The Windows and Android outputs are unsigned integration candidates.

Use a dedicated HTTPS entry origin per product in this build. Configure OIDC_NATIVE_CLIENT with a distinct public client registered for a loopback redirect at /client/callback and a variable port. Native route headers and cookies stay on the configured entry. The isolated identity gateway uses a separate short-lived authorization transaction. Direct-mode browser routes must be reachable without the business routing headers. The native identity tunnel supports per-account routing. No saved passwords. Each native connection has one owner. The account manager records the connection, storage choices and optional login session in a protected directory scoped to the product and channel. Windows uses DPAPI and Android uses Android Keystore. The service can expire the session at any time. The oldest retained account is the default until changed. Reopening an account validates the hotel and traveler. Signed-in documents carry a context identifier which changes on account switch. Background persistence and complete multi-window lifecycle testing are pending.

## Preview with test identities

For isolated development only, run from the repository root with a disposable PostgreSQL database named daydream_test on 127.0.0.1. Set TEST_DATABASE_URL to its connection URL. Build with `cargo build --locked --manifest-path platform/Cargo.toml` after `pnpm install --frozen-lockfile`. Run `node platform/verify.mjs platform/target/debug --preview`. Append studio or admin to --preview to start that product instead. If using CARGO_TARGET_DIR, substitute its debug directory. The harness creates a private schema and runs its integration tests before starting the local Vite server. It exposes a synthetic, automatically authenticated test account on this computer. Use only on a private development machine. Press Enter to stop. Delete the disposable database after use. No production identity provider, accounts or secrets should be used.

Visit http://127.0.0.1:5173/ for the test login and http://127.0.0.1:5173/lab.html for the multi-device canvas. Use Codex Annotation or your IDE to mark a control. A change must preserve the account, selected page and unaffected component state during CSS hot updates. Check each layout for unobstructed navigation. Verify that no custom picker, position-copy action or floating annotation toolbar appears in development or packaged software.

## 可执行项目与 SDK 0.5.1

在独立目录安装本次构建的 SDK 压缩包。下面以仓库中的 `platform/examples/manual` 为例。编译器版本锁定为 esbuild 0.25.12。把源文件、清单及两份生成文件一起提交。在造梦空间选定公开仓库和完整提交号。平台侧检验包和签署来源，发布操作由造梦者完成。酒店尚未独立从源码复编译，不能用当前的包签名证明公布的源码产生了相同字节。

```sh
npm install --ignore-scripts ./daydream-sdk-0.5.1.tgz
npx --no-install daydream init MyDream
npx --no-install daydream check MyDream
npx --no-install daydream build MyDream
npx --no-install daydream verify MyDream
```

- `manifest.json` 列出入口、依赖的接口版本、运行要求、动作和资源。源文件只可静态导入同层或 `shared` 下的相对路径。工具不执行项目脚本。`dream.json` 保存各层模块和描述，`dream.lock.json` 记录编译器、逐项哈希与组合摘要。`verify` 对照本地锁文件，分发前需单独核实签名和受信任的来源。
- 前端支持 JS/TS。`view(state, environment)` 返回标题、正文和动作按钮。`interact(id, state, environment)` 返回含 `state` 的对象。每份前端位于独立的 QuickJS 工作线程。限制为 8 MiB 运行时堆、256 KiB 栈、每次调用 150 ms 中断检查和外层超时。单层至多 384 KiB，组合包至多 768 KiB。前端无 DOM、网络、系统文件接口或插件加载权限。
- 协议 5 以 `daydream.dream/1` 为格式。宿主 SDK 包版本、协议代次与清单版本分别校验。云模块只下发描述和摘要。设备模块与云函数的执行、隐私授权、替换界面与后台运行须按各自测试记录确认。协议 4 的书库兼容测试不覆盖这些功能。
- 在测试库编译普通客户端与设备模块后，运行 `node platform/verify.mjs platform/target/debug --preview traveler --test-program`，另开终端执行 `python platform/check-program-ui.py`。测试只用临时签名与模拟身份，检查目录跳转、运行时接口隔离、超时和输出上限。

See [device computations](sdk/compute.md) for the guest SDK, streaming backpressure, limits and session lifetime.

## Independent dream builder and signed packages

The API now refuses BUILDER_PRIVATE_FILE. Give it the public key only. Run `hotel builder` separately with a restricted PostgreSQL login and an Ed25519 seed outside the runtime tree. Give both processes the same HOTEL_ID and BUILDER_PUBLIC_KEY, the unpadded base64url encoding of the raw 32-byte public key. Never use software release keys for dream packages. Linux requires a private Unix socket for the isolated, one-shot `hotel compiler` process. The deployment tools archive includes builder.md, builder-role.sql and the three systemd units. Perform the upgrade and permission checks there before accepting builds. Existing unsigned queued work requires resubmission. Automatic signing key rotation remains pending.

To submit a Rust layer, first check which paths the administrator allows in Studio. For the precompiled path, use `daydream build DIRECTORY` followed by `daydream verify DIRECTORY`. For a source build, use `daydream source DIRECTORY` in a separate project copy. This writes a new `dream.json` containing the Rust source and a `dream.source.lock.json` receipt. Keep older outputs in a different directory. Only the named layer's `src/lib.rs`, optional `src/bindings.rs` and the locked SDK dependencies are supported. No Cargo project hooks run on the hotel. Review both files before committing to a repository. Any reader of that repository can see the embedded code. The command does not upload, sign or publish anything. See [optional node setup](rust-node/README.md) for the isolated toolchain and resource limits.

Each creator can have up to ten queued or running jobs. The jobs endpoint returns the logical run ID, attempt number, stage and terminal state. Studio can cancel a pending run. A retry requires a fresh source and permission check. An interrupted lease expires after 90 seconds, with at most three attempts per run. Completion never publishes a candidate automatically.

A creator registers a public GitHub repository URL or an optional [Forgejo source](forgejo.md), then queues a full lower-case Git revision. A subdirectory can be selected with the path /tree/HEAD/platform/examples/library. HEAD in this notation is replaced by the immutable queued revision. Only dream.json is fetched. The limit for the library format is 32 KiB. This format accepts no scripts, HTML, dependencies or build hooks. See platform/examples/library. The worker signs a binding of hotel, local dream UUID, revision, source and canonical package hash. Publication still requires an explicit creator action. Each open and record request checks the signature and effective release status. A traveler grants open access separately from notes. Release compatibility, revocation, optimistic concurrency and snapshot epochs are enforced on the server. The active count reflects contact within 90 seconds. For window controls and shortcuts see the verification guide below.

## Verification and limits

Run bash platform/ci.sh via Compatibility for the pinned GitHub revision. It tests the packaged executables in a fresh directory and separate test schema, then produces SHA256SUMS. Verify before extracting. Retain the previous directory and matching database snapshot. Stop writes before making a consistent test copy. Never reuse credentials or run restore tests against live data.

A restore review expires after two minutes. A new review supersedes the previous review by that operator. The server checks scope, record revisions, operator and generation under the restore lock. An empty change set is rejected. Checkpoints cover dream records and their journaled file references. Save both the database and its volume. They do not back up all hotel data. Revisions share two checked copies of each payload within one database. This does not protect against loss of the database. Explicit record erasure prevents restoration of older values. Removing a file reference can be reversed at an authorized checkpoint. Test data only. General executable packages, independent worker isolation, native isolation, all SDK capabilities, instance migration and independent production qualification remain outstanding.

## 独立构建云海随身听

播放器随打开的梦境存在。切换界面不更换音频元素，也不恢复已暂停的音频。只有在当前前端获准控制媒体时，宿主才在视图环境提供可选的 `playback`，其中 `playing` 表示设备实际播放状态，`plays` 记录本次打开后的播放开始次数。解码失败不计次，界面不获取文件名、路径或文件内容。示例在没有此字段的旧宿主上仍可使用模块状态。

云端计算模块可使用 `wasm32-wasip1` 编译为无导入的反应器，按同一接口导出内存、`ddh_input` 和 `ddh_invoke`。运行环境不会提供 WASI 的系统时钟、文件描述符或网络访问。兼容性检查在实际引擎中执行 `platform/fixtures/wasi_reactor.rs` 的两个构建，验证结果格式并拒绝包含 `clock_res_get` 导入的模块。

解压 `daydream-guest-0.5.1.zip`。它包含独立项目 `manual`、`radio`、`notes`，两个 Rust 项目各有自己的 `sdk` 目录。安装上述 SDK 软件包后，在解压目录中运行以下命令。构建环境为 Rust 1.100.1，目标为 `wasm32-unknown-unknown`。示例关闭跨库链接时优化，CI 还指定单线程链接和编译路径映射。如设置了自定义 Cargo 输出目录，请相应修改复制路径。

```sh
rustup target add wasm32-unknown-unknown
cargo build --manifest-path radio/local/Cargo.toml --locked --target wasm32-unknown-unknown --release
cp radio/local/target/wasm32-unknown-unknown/release/cloud_radio.wasm radio/local/radio.wasm
npx --no-install daydream build radio
npx --no-install daydream verify radio
```

CI 从同一份源码压缩包在两个空目录中分别编译，比较 WASM、三个示例的完整包与锁文件。清单摘要、编译器版本和 Rust 工具链记录在同名 JSON 中。比较时以相同工具链、源码、路径映射和构建参数为准，跨系统构建可能产生不同字节。仓库示例的锁文件对应随仓的 WASM。

`connect`、`interact` 和 `receive` 可请求当前前端获准调用的动作。Rust 客户端后端依次复查运行身份、酒店授权、模块接口、动作和输入。媒体文件由旅者选取，前端只请求播放和暂停。切换到大字版会替换前端通道，原音频和模块状态继续使用。每次调用使用新的线性内存，仅保存通过校验的显式状态。禁止导入宿主接口和启动函数。限制包括 1 至 16 MiB 线性内存、每次 200 万燃料单位、每进程 4 个并发任务、24 个驻留模块和每账号会话 8 个模块。每条通道保留最近 32 个成功结果，超过缓存的已完成请求拒绝重放，累计 8192 个成功请求后需重连通道。该示例依赖在线策略复核，未覆盖离线授权、关闭窗口后的播放或云函数执行。

## 离线运行窗边便笺

在上面的源码包目录中编译本机模块，随后构建并核验完整包。

```sh
cargo build --manifest-path notes/local/Cargo.toml --locked --target wasm32-unknown-unknown --release
cp notes/local/target/wasm32-unknown-unknown/release/field_notes.wasm notes/local/notes.wasm
npx --no-install daydream build notes
npx --no-install daydream verify notes
```

`requirements.localState` 引用一份普通的、仅属于旅者自己的本机数据库。它需要 `localCompute` 与 `localState` 授权。打开原生客户端，启用保留账号、本机数据和保持登录，授权梦境后在详情页下载。断网后仅显示仍在有效期内的已下载版本。便笺示例仅在本机提交记录，重新连接酒店时复验发布签名、版本与授权，不上传正文。切换至独立 Web 时不能读写本机记录。移除离线包保留本机记录，换机前另行保管数据。

可执行包省略 `requirements.offline` 或设为 `online` 时需联网。`verified` 接受实例规定的定期复验期限，酒店默认七天。`unlimited` 仅在酒店允许时可以不限期。管理员可在白日梦酒店后台关闭离线授权、设置复验间隔或允许不限期。强制更新的截止时间会缩短离线期限。离线期间无法即时知晓新撤销，恢复连接时会复查。设备时间不可信时无法给出绝对过期保证，敏感操作应要求在线。

宿主在环境快照中分别提供 `deviceOnline` 与 `hotelReachable`。前者来自设备的联网状态，后者表示最近一次已知的酒店连接结果，未知时省略。示例使用 `ViewModel.input` 的标签、长度限制和修订号描述输入框。点击动作后，当前输入作为第四个参数交给 `interact`。后端确认提交并更新修订后再清空。

## SDK 0.5.1 access and live record budgets

Use the administration app to control opening dreams, reading records, changing records (including deletion), favorites, reviews, creating projects, submitting builds, publishing, reading files, uploading files and removing files. These operations start open to callers who already meet the other authorization requirements. The four encryption operations have separate settings. Protected display and sending require session consent. Plaintext reading and exporting decrypted files are disabled by default. Each may be disabled, explicitly assigned, approved on request, or open. Changing the mode cancels pending requests and invalidates existing assignments for that operation. Dream operations target a dream. The remaining operations target a traveler. Studio requests build rights even when no project exists. The client exposes requests under account settings. Application owners can tighten dream rules for members of their own project. The operator and the owner use different user identifiers. Roles and groups currently use UUIDs. Assignment to people is explicit. No organization directory synchronization is provided.

Use `manage(transport, dreamId?)` from `@daydream/sdk/client` or `@daydream/sdk/developer`. Read `get()` before changing settings. Mutations compare the revision, and rejected writes require reloading before review. Changes are recorded in the hotel audit log. A matching Block overrides every ordinary rule. Within each layer, individual rules take precedence, followed by roles and groups together, then the default. Deny wins ties. Both layers must allow access. Grant checks, activity and data calls recheck policy. An existing grant cannot override a current denial. Revocation, closing, limit queries and logout stay available.

Use `sdk.capabilities()` for availability and denial reasons and `sdk.env.getLimits()` for current limits. `recordBytes` bounds the encoded JSON value. When configured, `storageBytes` and `remainingBytes` represent the tightest applicable shared logical budgets. Missing optional values do not promise disk space. The SDK does not adapt application behavior automatically. Defaults may be set separately for accounts and dreams. An owner may set a member limit solely inside the selected dream. Current sizes follow writes, deletions and rollback in the same transaction. Reducing limits preserves existing records. Growth above a limit fails with `QUOTA_EXCEEDED`. These limits cover live records, current files and unexpired reservations. Physical storage, retained history, bandwidth and device quotas require separate capacity management. The management lists currently show up to 500 entries per category.

## Web sessions and account switching

Each product and web origin maintains a separate HttpOnly session. The account panel supports adding an account, switching, removing a parked account, signing out the current account or clearing all accounts in that browser. Each browser group has one active account and at most seven inactive accounts. Tabs recheck after a switch, on focus and after a page is restored. Save drafts before switching. The browser group lives only for the remaining session lifetime. Restarting the product backend clears all sessions.

Load `me` before using other web RPCs. The SDK retains the returned context in page memory and presents it in `X-Daydream-Context`. It identifies the current account generation. Authorization still requires the session cookie. After a switch, discard UI state and reload. Never retry a write for another account. The previous context must fail with `ACCOUNT_CHANGED` or `SIGNED_OUT`.

## Live UI with a test hotel

Sign in at the application root in a dedicated browser profile, then open `/lab.html` at the same local Vite origin. The canvas uses the actual application and calls the selected product backend. The controls vary layout, input hints, density, window mode, dimensions and scale. Forced window mode simulates the surface inside the canvas. Automatic mode on desktop also supports real detached windows. Input selection sets environment hints and does not synthesize hardware. Return to automatic settings before comparing with a device.

For the test issuer use the preview command above. To use a real private test Rauthy, register a separate loopback HTTPS test hostname, for example `traveler.example.test`, with the exact same port and callback as the test product backend PUBLIC_ORIGIN. Map that test name to loopback in the isolated profile. Use a trusted development certificate for this hostname. Use separate test credentials and a separate authentication origin. Keep TLS keys outside the checkout. Do not expose Vite on a public network.

Set `VITE_PRODUCT` to traveler, studio or admin. Set `DDH_UI_HOST` to a .test or .localhost hostname, `DDH_UI_KEY` and `DDH_UI_CERT` to certificate key and chain files, `DDH_UI_PORT` to the registered port and `DDH_CLIENT_PORT` to the local Rust client port. `DDH_UI_BIND` defaults to 127.0.0.1 and also accepts 127.0.0.2. Run `pnpm --filter @daydream/web exec vite --config v2/vite.config.mjs`. Only /client requests go to the fixed loopback backend. No secrets belong in VITE_ variables. The lab is excluded from the production entry.

## 宿主窗口和快捷方式

普通客户端在同一个运行实例中保留阅读笔记、滚动位置和 SDK 订阅。桌面端可以拖动分隔线、切换全屏、将两个梦境并排显示，或将标签拖出标签栏。键盘操作可使用“弹出为独立窗口”。关闭独立系统窗口或点“合并到主窗口”会将梦境放回酒店。胶囊中的“关闭梦境”会结束运行。关闭酒店会结束附属窗口，请先保存。浏览器阻止弹窗时原窗口仍可使用，浏览器和操作系统可能限制应用主动抢占焦点。

手机全屏显示梦境。平板在横屏时优先分栏，竖屏时优先全屏。空间不足时保留运行状态，仍可通过右上角的胶囊退出。每个梦境按内容区的实际宽高重排。SDK 的 `getEnvSnapshot()` 和 `subscribeEnv()` 返回真实及生效环境。尺寸与胶囊坐标使用梦境容器的 CSS 像素，原点为左上角。触控笔在首次真实笔输入后识别。

- 原生 Windows 端创建快捷方式需要在系统提示中确认。客户端通过 [Windows Shell](https://learn.microsoft.com/en-us/windows/win32/shell/links) 写入桌面，目录已有同名文件会中止。目标为本机安装程序所在目录里的客户端可执行文件。参数仅含梦境 UUID 与账号匹配摘要。启动通知仅请求聚焦，接收窗口用现有会话向酒店复查。
- 网页桌面端可以下载 Windows 网址快捷方式，地址指向酒店根路径，片段中有梦境 UUID 和账号匹配摘要。文件可透露酒店地址并关联同一账号，请妥善保管。使用已登录该酒店的浏览器打开。跨标签协调使用同源 [Web Locks](https://developer.mozilla.org/en-US/docs/Web/API/Web_Locks_API) 和 BroadcastChannel。浏览器配置文件之间、浏览器与原生程序之间分别运行。
- 快捷方式不保存密码、会话、访问令牌和授权。需要重新登录时，先连接对应的酒店并核对旅者。未授权时从详情页确认。撤权、下架、签名检查失败和强制更新均不能借快捷方式绕过。Android 在支持的启动器中请求添加到桌面，由系统确认。启动请求用 Android Keystore 密封酒店与旅者的摘要和梦境编号，冷启动与已打开应用都先核对当前账号、上架和授权状态。
- 在本机调试画布中可强制切换宿主窗口、输入、密度、布局和安全区。选择“顶部与手势区”可以复现手机顶部留白和底部手势区。模拟状态不增加权限。选择“自动”和桌面布局可测试实际弹窗。

### 复验

在独立的本机临时测试库启动 `node platform/verify.mjs platform/target/debug --preview traveler`，等到 TEST ISSUER 就绪。测试环境需要 Python Playwright 和 Chromium，安装了 Chrome 时也可令 `DDH_TEST_BROWSER=chrome`。另开终端运行 `python platform/check-workspace.py`。只用脚本中的模拟身份。测试会修改临时账号的梦境授权，下载并检查网址快捷方式，运行两份不同的已签名书库，核对原始输入框、端间布局、回并、滚动位置、跨标签防重和写请求数量。按回车关闭预览服务。Windows 在 `platform/host` 运行 `cargo test --locked` 还会在临时目录写入并用系统接口读回快捷方式，测试重复请求、隔离、失败释放及同名文件保护。

上述流程不覆盖外部身份提供方、任意可执行梦境、实体触控设备和跨系统账号恢复。

## 协议 4 书库的加密会话与附件验收范围

以下旧接口仅用于协议 4 的兼容测试。协议 5 取消强制受保护展示和输入。隐私提醒与加密分别管理。本地隐私读取由 Rust 客户端后端判断并在本地独立显示。云端隐私读取由酒店服务端判断，默认经独立系统浏览器的可信授权页确认。仅当实例允许且本次采用内置认证时才可在隔离认证环境呈现，外置失败不得自动切换。登录预选采用两阶段分层确认：云端授权页由酒店服务端提供五种登录预设（个人、临时、无痕、脚本（含 AI）、自定义）及云端高风险权限（云端隐私读取、付费与扣费、不可逆删除、代为对外发送、跨梦境委托、造梦空间发布与上架），所有高风险权限默认关闭；原生客户端在完成认证后由 Rust 客户端后端在独立本机确认窗口展示账号保留方式、普通本机 SDK 能力（仅脚本预设默认开启）及高风险本机权限（所有预设默认关闭）。所有预选只对本次登录有效，界面不显示总权限名称或徽标，不提供一键全开高风险权限；云端与本机的逐项撤销、一键全部关闭及永久免提醒清除均须分别在对应的高一级独立管理界面完成。恢复登录、换账号或再次登录均不继承高风险预选。预选不能覆盖系统权限、实例规则、旅者的业务权限或 AI 的独立操作授权。

普通客户端按酒店、旅者、已发布梦境、包摘要、设备和会话分别核验。标准 SDK 对外提供 `sdk.e2ee`。在受信宿主里使用，当前运行包是已签名的数据型书库。调试书库提供验收入口，发行包移除此入口。没有附带聊天梦境。平台尚未通过第三方可执行代码隔离和独立安全审计，测试请使用虚拟身份和合成内容。

| 操作 | 行为 |
| --- | --- |
| `devices.status()`、`devices.requestVerification()` | 在旅者档案核对指纹。申请核验后重新查状态。首次登记和新设备的批准是不同步骤。 |
| `sessions.open(purpose, access)` | 默认受保护展示 `view`。`send` 和 `read` 分开申请。由旅者在宿主界面选择会话，签名确认授权，五分钟内有效。返回本次运行的临时 `ref`。 |
| `sessions.watch(ref, callback)`、`sessions.close(ref)` | 轮询状态变化，回调只给出是否生效与是否有变化。关闭会话清除本设备在该会话的全部临时许可。 |
| `messages.list(ref, after)`、`view.mount(ref, after)` | `after` 取上一页最后一项的序号字符串，从 `"0"` 开始，每页至多 20 条。列表不含正文。受保护窗口在本机展示，失去授权或状态复核失败时关闭。 |
| `view.compose(ref)`、`messages.send(ref, text, id)` | 需要发送许可和逐次确认。前者由宿主接收输入，后者由梦境提供文本和请求 UUID。发送前重新核对设备名单。 |
| `messages.retry(ref, id)`、`messages.retract(ref, id)` | 显式重试同一条待确认密文。撤回限制后续获取，已被保存的副本可能仍然存在。 |
| `messages.read(ref, id)` | 仅返回本次会话列表中可核验的文本。明文读取默认禁用，需实例管理员开放能力、单独核准已签名发布包的摘要，并由旅者授权。授权版本可以保存已经取得的内容。宿主在交付明文后限制该次运行的普通读写、附件与额外外发操作。 |
| `attachments.prepare(ref)` | 在受信界面选择并确认文件，设备分别加密原件和基本缩略图。加密后总大小最多 16 MiB。保留原始文件的元数据。上传时仅暂存，签名消息与文件同时生效。 |
| `attachments.open(ref, id)` | 传入本页附件消息编号。宿主在本机展示文件信息、图片缩略图和按需生成的大图。Web 可另传 `"export"` 请求导出，须开启独立导出权限并由旅者确认，下载文件带 `.bin` 后缀。原生文件导出尚不可用。 |
| `history.status(ref, after)` | 核对这一页在本机能解密的消息数并返回下一页游标。缓存上限为 512 条与 1 MiB 中先达到的限制。设备信任恢复不会补齐缺失的历史密钥。`history.requestRecovery()` 只介绍恢复前提，未导入恢复材料时返回未完成。 |

酒店可见会话与成员标识、设备公钥、操作时间、顺序、大小和收发关系。正文与图片在设备处理。密文文件沿用现有存储、保护、额度和回档机制，普通记录及附件接口不能用来读取它们。酒店备份不包含设备私钥。网页依赖可信的同源代码交付。设备被控制、修改宿主程序或使用系统录屏均超出此隔离范围。

先按本页说明构建 SDK、设备模块和服务。在独立测试库运行 `node platform/verify.mjs platform/target/debug --preview traveler --test-reader`。此开关只在测试入口为临时书库核准读取，正常预览保留关闭状态。另开终端运行 `python platform/check-sealed-ui.py`，需安装 Playwright 与 Chromium。可以用 `DDH_TEST_BROWSER=chrome` 选择 Chrome。使用全新临时库复验。检查两台模拟设备、明文读取和展示隔离、请求内容、刷新、图片预览、后台撤权与关闭按钮。另用不带预览参数的集成测试核对签名、批准版本、成员范围、并发重试、撤回和物理清理。

## 0.3.1 标准 MLS（RFC 9420）控制面

协议 5 新增 `/v2` MLS 控制面（`mlsPublishKeyPackages`、`mlsClaimKeyPackage`、`mlsCreateGroup`、`mlsSubmitCommit`、`mlsFetchCommits`、`mlsFetchWelcomes`、`mlsAckWelcome`），设备端由 `platform/device`（`mls-rs 0.58.2`，原生 + WASM）承担密钥状态、前向/移除保密与 `MLS_EPOCH_CONFLICT`（HTTP 409）丢弃-重放-重试收敛；`node platform/verify-mls.mjs <hotel-bin>` 可在一次性 PostgreSQL 17 上验证完整闭环。同时，云端隐私自动同步所需的 `sync_object_key` 静态封装依赖独立配置的 `HOTEL_SYNC_KEY`（32 字节密码学随机、无填充 Base64URL、与 `HOTEL_VISIT_KEY` / `HOTEL_DATA_KEY` 严格分离、不进备份清单），详见上文与 [identity.md](identity.md)。
