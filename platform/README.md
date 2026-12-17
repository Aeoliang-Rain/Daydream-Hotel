# Daydream Hotel 0.2.1 · integration candidates

These binaries are for isolated testing. Both channels are built and tested from one revision. Neither channel is approved for a production installation. No automatic deployment or migration of an existing hotel is performed.

See [version history and protocol support](versions.md) and [attachment storage setup](storage.md).

## Scope

The hotel process owns the PostgreSQL schema, memberships, application catalog, publication checks, reviews, revisioned records and recovery points. Each client backend serves one product. See [identity gateway and login methods](identity.md) for the isolated authorization window, single-domain routing and deployment checks. The automated compatibility test uses a synthetic signing issuer. Use an isolated origin per product. All services bind to loopback. Only a trusted TLS proxy may reach a web process. Keep the hotel RPC and identity services private. Do not distribute CLIENT_KEY to a browser, native client or user. Its holder is a trusted authentication service for that product.

The identity gateway serves its own isolated login, registration and recovery UI by default. It uses a private Rauthy 0.38.3 provider. Additional authentication factors and consent may require reopening the provider interface in the same window. Configure IDENTITY_UI=provider to serve the provider interface from the start. This selection cannot change the instance's authentication policy. Keep the identity origin isolated and disable logging for credentials, email links, query strings and authorization callbacks. See [deployment checks](identity.md). The independent UI is under test.

Windows native clients can use an account-specific proxy, routing headers and cookies even when the identity origin is unreachable from an ordinary browser. Set `NATIVE_IDENTITY_TRANSPORT=tunnel` on the product service and configure the identity service certificate as described in [identity.md](identity.md). Keep the direct transport for Web and Android. The gateway accepts TLS inside the verified login session. No generic proxy or additional local login page is required. [Example configuration](native-tunnel.conf) for a Windows-only test entry.

## Test configuration

- Use an empty PostgreSQL 17 test database bound to 127.0.0.1. Set DATABASE_URL and a new HOTEL_ID UUID, plus distinct randomly generated KEY_TRAVELER, KEY_STUDIO and KEY_ADMIN values of at least 32 random bytes each. Omit unused keys. Start hotel. The default address is 127.0.0.1:4920. Read /health and /ready before starting the product processes. The schema is embedded. Restart with the same instance ID.
- A database owner must provision a traveler with a stable subject from the one pinned issuer and a display name. Only individually assigned creator or operator accounts can use the corresponding product. Never switch issuer or reuse a product key across instances.
- Web hosting is off until an administrator sets ENABLE_WEB=1 for the chosen executable. Unpack the matching web archive into WEB_ROOT. Supply CLIENT_KEY for this process only, HOTEL_ID, HOTEL_ENTRY pointing at the private hotel gateway without trailing slash, PUBLIC_ORIGIN pointing at the HTTPS web origin without trailing slash, OIDC_CLIENT, OIDC_ISSUER, OIDC_AUTHORIZE, OIDC_TOKEN and OIDC_JWKS. Use a trusted separate authorization gateway and protected token and key routes. Register the exact public origin plus /client/callback with S256 for the appropriate public client. There is no password grant. No direct public Rauthy or Forgejo listeners.
- Bind overrides use HOTEL_BIND. Default loopback ports for traveler, studio and admin are 4931, 4932 and 4933. Serve at the origin root. Do not share origins, certificates with untrusted hosts, cookies or proxy headers. Terminate TLS at the trusted proxy. Enforce rate and size limits and redact query strings. Closing a process forgets sessions. No refresh tokens are persisted.
- For local development use VITE_PRODUCT=traveler with pnpm --filter @daydream/web exec vite --config v2/vite.config.mjs. Use the matching local origin in the authorization client configuration. The same components and /client routes handle live and development traffic. Only a development build accepts layout and input query overrides.

## Native candidates

Windows x64 candidates ship as per-user NSIS setup (.exe) and Windows Installer (.msi). Choose one format. Close the application and run the newer installer of the same product, channel and format for updates. The traveler application retains the 1.x Daydream Hotel and Daydream Hotel Preview installer identities. Studio and Admin each have independent stable and preview identities. An extracted ZIP has no installation record. Install once and retire the old shortcut manually. Setup does not migrate credentials or supply an in-app updater.

Preview builds display the public version in the application. NSIS uses a numeric prerelease counter and MSI uses the workflow run number as the third version field for upgrade ordering. Keep the Desktop workflow counter increasing within a preview major/minor series. The six installations are exercised together for each format on the disposable Windows CI runner. Private 0.2.0 installer fixtures built from the current payload verify upgrade ordering within the new numbering scheme. These fixtures never enter the artifacts. Back up local data and manually uninstall older 1.x or 2.x packages before crossing to the 0.x series. Downgrade protection stays enabled.

Edge is required. Launching the executable starts the matching local Rust process on a random loopback port. The Android ARM64 packages embed the same local service. The Windows and Android outputs are unsigned integration candidates.

Use a dedicated HTTPS entry origin per product in this build. Configure OIDC_NATIVE_CLIENT with a distinct public client registered for a loopback redirect at /client/callback and a variable port. Native route headers and cookies stay on the configured entry. The isolated identity gateway uses a separate short-lived authorization transaction. Direct-mode browser routes must be reachable without the business routing headers. The Windows identity tunnel supports per-account routing. No saved passwords. The current Windows shell has an ephemeral profile, so first-use acknowledgement may recur on restart. Sessions are single-account and in memory.

## Preview with test identities

For isolated development only, run from the repository root with a disposable PostgreSQL database named daydream_test on 127.0.0.1. Set TEST_DATABASE_URL to its connection URL. Build with `cargo build --locked --manifest-path platform/Cargo.toml` after `pnpm install --frozen-lockfile`. Run `node platform/verify.mjs platform/target/debug --preview`. Append studio or admin to --preview to start that product instead. If using CARGO_TARGET_DIR, substitute its debug directory. The harness creates a private schema and runs its integration tests before starting the local Vite server. It exposes a synthetic, automatically authenticated test account on this computer. Use only on a private development machine. Press Enter to stop. Delete the disposable database after use. No production identity provider, accounts or secrets should be used.

Visit http://127.0.0.1:5173/ for the test login and http://127.0.0.1:5173/lab.html for the multi-device canvas. Use Codex Annotation or your IDE to mark a control. A change must preserve the account, selected page and unaffected component state during CSS hot updates. Check each layout for unobstructed navigation. Verify that no custom picker, position-copy action or floating annotation toolbar appears in development or packaged software.

## Signed library format

To enable the limited data-only builder in an isolated hotel, provision a separate Ed25519 signing seed outside the deployment tree. Supply its protected 32-byte raw file via BUILDER_PRIVATE_FILE and pin its raw public key as unpadded base64url in BUILDER_PUBLIC_KEY. By default no source is fetched. An instance without the public key cannot publish or open these packages. Key rotation and independent build isolation remain pending. Never use release signing keys for dream packages.

A creator registers a public GitHub repository URL or an optional [Forgejo source](forgejo.md), then queues a full lower-case Git revision. A subdirectory can be selected with the path /tree/HEAD/platform/examples/library. HEAD in this notation is replaced by the immutable queued revision. The only resource fetched is dream.json at that revision, up to 32 KiB. No scripts, HTML, dependencies or build hooks are accepted. See platform/examples/library. The worker signs a binding of hotel, local dream UUID, revision, source and canonical package hash. Publication still requires an explicit creator action. Each open and record request checks the signature and effective release status. A traveler grants open access separately from notes. Release compatibility, revocation, optimistic concurrency and snapshot epochs are enforced on the server. The active count reflects contact within 90 seconds. For window controls and shortcuts see the verification guide below.

## Verification and limits

Run bash platform/ci.sh via Compatibility for the pinned GitHub revision. It tests the packaged executables in a fresh directory and separate test schema, then produces SHA256SUMS. Verify before extracting. Retain the previous directory and matching database snapshot. Stop writes before making a consistent test copy. Never reuse credentials or run restore tests against live data.

A restore review expires after two minutes. A new review supersedes the previous review by that operator. The server checks scope, record revisions, operator and generation under the restore lock. An empty change set is rejected. Checkpoints cover dream records and their journaled file references. Save both the database and its volume. They do not back up all hotel data. Revisions share two checked copies of each payload within one database. This does not protect against loss of the database. Explicit record erasure prevents restoration of older values. Removing a file reference can be reversed at an authorized checkpoint. Test data only. General executable packages, independent worker isolation, native isolation, all SDK capabilities, instance migration and independent production qualification remain outstanding.

## SDK 0.4.1 access and live record budgets

Use the administration app to control opening dreams, reading records, changing records (including deletion), favorites, reviews, creating projects, submitting builds, publishing, reading files, uploading files and removing files. These eleven operations start open to callers who already meet the other authorization requirements. Each may be disabled, explicitly assigned, approved on request, or open. Changing the mode cancels pending requests and invalidates existing assignments for that operation. Dream operations target a dream. The remaining operations target a traveler. Studio requests build rights even when no project exists. The client exposes requests under account settings. Application owners can tighten dream rules for members of their own project. The operator and the owner use different user identifiers. Roles and groups currently use UUIDs. Assignment to people is explicit. No organization directory synchronization is provided.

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
- 快捷方式不保存密码、会话、访问令牌和授权。需要重新登录时，先连接对应的酒店并核对旅者。未授权时从详情页确认。撤权、下架、签名检查失败和强制更新均不能借快捷方式绕过。Android 尚无系统快捷方式创建入口。
- 在本机调试画布中可强制切换宿主窗口、输入、密度、布局和安全区。选择“顶部与手势区”可以复现手机顶部留白和底部手势区。模拟状态不增加权限。选择“自动”和桌面布局可测试实际弹窗。

### 复验

在独立的本机临时测试库启动 `node platform/verify.mjs platform/target/debug --preview traveler`，等到 TEST ISSUER 就绪。测试环境需要 Python Playwright 和 Chromium，安装了 Chrome 时也可令 `DDH_TEST_BROWSER=chrome`。另开终端运行 `python platform/check-workspace.py`。只用脚本中的模拟身份。测试会修改临时账号的梦境授权，下载并检查网址快捷方式，运行两份不同的已签名书库，核对原始输入框、端间布局、回并、滚动位置、跨标签防重和写请求数量。按回车关闭预览服务。Windows 在 `platform/host` 运行 `cargo test --locked` 还会在临时目录写入并用系统接口读回快捷方式，测试重复请求、隔离、失败释放及同名文件保护。

上述流程不覆盖外部身份提供方、任意可执行梦境、实体触控设备和跨系统账号恢复。
