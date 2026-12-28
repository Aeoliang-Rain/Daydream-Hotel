# Daydream Hotel 小程序开发者指南（SDK 3.1）

> **旧版小程序指南**　本文中的 SDK 3.1、脚手架、开发宿主和发布流程仅供旧工程追溯与兼容回归。旧 SDK 3.1 在[版本对照](../platform/versions.md)中重编号为 SDK 0.3.1。为软件 0.3.1 开发新梦境，请从[文档导航](README.md)中的 SDK 0.5.1 和[教学示例](../platform/examples/README.md)开始。

本文面向纯前端小程序作者，说明 SDK 3.1 的工程约束、清单 schema、运行时 API、Storage v2、受控网络出口与 WASI CLI 命令。平台不提供服务器端脚本执行能力；所有持久化、文件、网络和计算能力都必须通过宿主提供的受控接口完成。

## 按可用额度启动

有硬性要求时，在作者清单中增加以下字段。声明要求最低兼容版本为 3.1，旧版精确钉住 3.0.0 的包需由作者确认兼容范围并重新签名。普通 3.0 大范围清单可保持原样。

```json
{
  "sdk": "^3.1.0",
  "requirements": {
    "limits": {
      "requiredMin": { "maxCollectionRecords": 5000 },
      "preferredMin": { "maxNetConcurrency": 4 },
      "selfMax": { "maxVaultKeys": 100 }
    }
  }
}
```

要求随详细清单签名，摘要绑定目录项。必需值不足时宿主在执行代码前拦截。期望值不足时允许在实际额度下运行。自限值只可收紧。小程序仍需经过权限校验，资源占用、请求频率和数据量也会影响实际可用量。

```ts
import { env } from "@daydream/sdk";

const snapshot = env.getLimits();
const parallel = snapshot.values.maxNetConcurrency ?? 1;
const unsubscribe = env.onLimitsChanged(next => {
  console.info(next.revision, next.values.maxNetConcurrency);
});
env.onBeforeUnmount(() => unsubscribe());
```

返回的对象和数值表已冻结。`revision` 用于比较有效值是否变化，`unavailable` 列出未获得有效数值的字段。详见[范围、单位和部署示例](operations.md)。网络或权限状态请另外查询对应能力接口。

## 1. 环境与工程结构

### 1.1 环境要求

- Node.js `>=22.0.0`（构建与生产镜像使用 Node 24），包管理使用 pnpm 12.26.0。
- 在仓库根目录执行命令，修改前先阅读[贡献指南](../CONTRIBUTING.md)。
- 小程序源码位于 `miniapps/<slug>/`，脚手架从 `templates/miniapp-starter/` 复制。

```sh
pnpm install --frozen-lockfile
pnpm miniapp:new tea-time --room TEA
pnpm miniapp:check tea-time
pnpm miniapp:build tea-time
```

### 1.2 CLI 操作与参数

统一入口为 `node scripts/miniapp-cli.mjs <操作>`。根目录 `package.json` 提供 `miniapp:new`、`miniapp:check`、`miniapp:build`、`miniapp:pack`、`miniapp:publish`、`miniapp:dev` 等脚本包装；其余操作直接调用统一入口。

| 操作 | 参数 | 说明 |
| --- | --- | --- |
| `new` | `<slug> [--room <房号>]` | 从模板创建房间，生成默认 `roomCode` 或使用指定房号 |
| `install` | `<slug> 或 --all [--frozen] [--offline]` | 安装盒内私有依赖；`--frozen` 强制使用冻结锁文件，`--offline` 使用本地缓存 |
| `guard` | `<slug> 或 --all` | 只执行源码守卫检查，不进行打包 |
| `check` | `<slug> 或 --all` | 校验 `tsconfig.json` 并运行 TypeScript 类型检查 |
| `build` | `<slug> 或 --all` | 构建并生成调试包，同时在 `dist-plugins` 生成开发清单 |
| `pack` | `<slug> 或 --all` | 构建并写入 `dist-plugins-pack/<slug>/<slug>.ddapp.json` |
| `publish` | `<slug> [--dir <目录>] [--seed-from <目录>] [--expected-registry-sha256 <摘要>] [--delete]` | 将单盒发布到插件目录，支持种子与预期摘要校验，`--delete` 用于移除发布项 |
| `dev` | `<slug>` | 监听单盒变更并持续构建，仅用于旧版小程序 |
| `registry` | `<slug> 或 --all` | 校验清单和房号唯一性后退出 |
| `help` | `--help` 或 `-h` | 打印用法 |

仅支持上表中的操作。未知操作、缺少必需 slug、在仅支持单盒的操作上传入 `--all`、或 slug 不符合规则时，CLI 会把中文用法输出到标准错误并以状态码 `1` 退出，不会回退到构建或发布流程。校验失败时会输出具体小程序 slug、文件路径以及 Zod issue 或断言信息。

### 1.3 盒内文件规则

- 必须保留 `package.json` 的 `"license": "MIT"`、`private: true` 以及根目录 `LICENSE` 的完整模板原文；`package.json` 只允许白名单字段。
- 必须保留 `manifest.json`、`index.tsx`、`package.json`、`tsconfig.json`、`LICENSE`。`tsconfig.json` 必须与 `scripts/box-policy.mjs` 的 `compilerConfig` 完全一致。
- 源文件、清单和模板文件必须是目录内的单链接常规文件。符号链接、硬链接、越界路径和除 `.cache` 外的隐藏文件/隐藏目录一律拒绝。
- `node_modules` 目录不会进入源码扫描；`.cache` 目录被允许并在扫描时跳过，适合放置本地构建缓存，且不应提交到仓库。
- 可以添加本目录私有模块、组件与 `style.css`。不含扩展名的额外文件只允许 `.json`、`.md` 或 `pnpm-lock.yaml`。
- 可以放置最多 `8` 个 `.wasm` 文件，合计不超过 `4 MiB`（`4_194_304` 字节），路径必须匹配 `^(?:[a-zA-Z0-9_-][a-zA-Z0-9_.-]*/)*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.wasm$`。`.wasm` 不进入 TypeScript 与 esbuild 的源码输入，构建时逐个执行 `inspectWasm(bytes, manifest.wasiVersion)`、`WebAssembly.validate(bytes)` 并计算 SHA-256，随后作为 `wasmAssets` 嵌入调试包。

### 1.4 运行时约束与依赖

- 子帧运行时提供以下共享模块：React、React DOM、JSX runtime、`@daydream/ui`、`@daydream/contracts`、`@daydream/sdk`、`@daydream/sdk/react`。私有依赖只允许来自公开注册表的受控版本，写入本盒 `dependencies` 并锁定在本盒 `pnpm-lock.yaml`；禁止 Git、路径、生命周期脚本和安装配置文件。
- 独立制锁时在盒内执行 `pnpm install --ignore-workspace --ignore-scripts --lockfile-only`，回到仓库根目录执行 `node scripts/miniapp-cli.mjs install tea-time --frozen`。检查根锁文件保持不变。
- 图标只允许从 `@fluentui/react-icons` 具名导入，单个小程序导入图标数必须小于 `100`；禁止桶导入、默认导入和远程资源。
- 全平台禁止 Emoji，清单展示字段、源码字符串和样式都不允许出现 Emoji。禁止原始颜色值（十六进制、`rgb`、`hsl` 等）和任意外部样式；使用 Fluent 语义令牌、Tailwind 标准工具类与亮暗主题。
- 源码守卫与打包后守卫都会运行 TypeScript AST 检查，禁止使用以下全局名称：`fetch`、`XMLHttpRequest`、`WebSocket`、`EventSource`、`sendBeacon`、`eval`、`Function`、`require`、`Worker`、`SharedWorker`、`WebTransport`、`__DAYDREAM_BRIDGE__`。普通对象成员访问（如 `api.fetch`）和对象/接口属性名（如 `{ fetch: ... }`、`interface X { fetch: string }`）允许通过；对 `globalThis`、`window`、`self`、`top` 的受限属性访问、任意计算下标访问（如 `globalThis["fetch"]`、`globalThis[x]`）以及动态 `import(...)` 一律禁止。
- 表单提交必须在 `onSubmit` 中调用 `preventDefault()`；浮层使用子帧自己的 `document`；清理定时器、监听器和私有 Blob；禁止直接访问宿主接口、其他插件或后端脚本。调试与运行时使用 esbuild 0.25.12 自动 JSX 与 Tailwind 4.3.5。

## 2. 清单 v3 参考

清单为严格 JSON 对象，拒绝额外字段。以下为最小示例：

```json
{
  "slug": "tea-time",
  "roomCode": "TEA",
  "name": "下午茶",
  "description": "记住你的常点饮品",
  "category": "生活",
  "author": "成员",
  "version": "1.0.0",
  "accentPreset": "indigo",
  "displayMode": "standard",
  "icon": "Box",
  "sdk": ">=3.0.0 <4.0.0",
  "wasiVersion": "none",
  "permissions": {
    "kv": true,
    "members": true
  }
}
```

| 字段 | 约束 |
| --- | --- |
| `slug` | 1 至 64 字符，匹配 `^[a-z0-9]+(?:-[a-z0-9]+)*$`，必须与目录名一致，保留 `shell` 与 `sbx-` 前缀 |
| `roomCode` | 1 至 16 字符，转为大写后匹配 `^[A-Z0-9]+(?:-[A-Z0-9]+)*$`，全局唯一 |
| `name` | 1 至 64 字符，去除首尾空白后非空 |
| `description` | 1 至 300 字符 |
| `category` | 1 至 32 字符 |
| `author` | 1 至 64 字符 |
| `version` | 最多 64 字符，语义化版本格式 `^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$` |
| `accentPreset` | 枚举：`amber`、`emerald`、`indigo`、`rose`、`cyan`、`slate` |
| `displayMode` | 枚举：`standard`（带标题栏）或 `immersive`（沉浸画布，须留出右上角宿主胶囊安全区），默认 `standard` |
| `icon` | 枚举：`Receipt`、`Utensils`、`Lightbulb`、`Canvas`、`Film`、`Activity`、`Archive`、`Book`、`Box`、`Calendar`、`Camera`、`Cloud`、`Compass`、`File`、`Folder`、`Gift`、`Globe`、`Heart`、`Home`、`Map`、`Music`、`Palette`、`Star`、`Sun`、`Timer` |
| `iconPaths` | 可选，最多 6 条 SVG 路径数据，每条 1 至 512 字符，仅允许路径命令字母、数字、逗号、空格和符号 |
| `sdk` | SDK 兼容范围，允许 `>=3.0.0 <4.0.0`、`^3.x.y` 或 `3.x.y`，默认 `>=3.0.0 <4.0.0` |
| `wasiVersion` | 枚举：`none`、`0.2`、`preview1`，默认 `none` |
| `permissions` | 权限对象，见下表，默认 `{}` |

`slug`、`roomCode`、`name`、`description`、`category`、`author` 等展示文字禁止 Emoji。`iconPaths` 不能包含 HTML、脚本或远程资源；禁止远程样式和外部脚本。

`permissions` 字段：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `members` | `boolean` | 读取活跃成员名录 |
| `kv` | `boolean` | 使用键值存储 |
| `collections` | `boolean` | 使用结构化共享集合 |
| `files` | `boolean` 或 `{ upload?: boolean }` | 受控上传 |
| `social` | `boolean` 或 `{ announce?: boolean }` | 动态广播 |
| `clipboard` | `true` 或 `{ write?: boolean, read?: { rationale: string } }` | 写入为普通能力，读取需要运行时同意 |
| `audio` | `true` 或 `{ playback?: boolean, background?: { rationale: string } }` | 前台播放、后台续播 |
| `wakeLock`、`haptics` | `boolean` | 保持亮屏、触觉反馈 |
| `camera`、`microphone`、`vault`、`notifications` | 各自填写 `{ rationale: string }` | 持续采集、加密储存、通知 |
| `location` | `{ level: "coarse" 或 "precise", rationale: string }` | 一次定位，用户可以降低精度 |
| `net` | `{ endpoints: NetEndpoint[], rationale?: string }` | 声明受控网络出口端点 |
| `commands` | `CommandDeclaration[]` | 声明 WASI CLI 计算命令 |

`templates/miniapp-starter/manifest.json` 固定包含 `"sdk": ">=3.0.0 <4.0.0"`、`"wasiVersion": "none"` 与 `"permissions": { "kv": true, "members": true }`。权限变更会改变策略哈希并触发重新授权。

## 3. SDK API 参考

### 3.1 `@daydream/sdk`（`.` 入口）

运行时导出：`SDK_VERSION`、`PROTOCOL_VERSION`、`DaydreamError`、`isDaydreamError`、`env`、`user`、`members`、`kv`、`collection`、`files`、`social`、`host`、`net`、`compute`、`permissions`、`vault`、`media`、`audio`、`notifications`、`location`、`clipboard`、`display`、`haptics`。`SDK_VERSION` 为 `"3.1.0"`，`PROTOCOL_VERSION` 为 `3`。同时导出 TypeScript 类型：`GuestErrorCode`、`GuestErrorDetails`、`GuestErrorIssue`、`DaydreamErrorOptions`、`GuestEnvSnapshot`、`GuestLaunchContext`、`GuestAppInfo`、`GuestSafeArea`、`DeclaredEndpoint`、`FormFactor`、`ComputeProgressEvent`、`KvValue` 与各 KV 选项、`CollectionRecord`/`CollectionHandle` 与各集合选项、`FilePickOptions`/`FilesApi`、`AnnounceOptions`、`HostCapsuleOptions`/`HostConfirmOptions`/`HostClipboard`、`NetApi`/`NetRequestInit`/`NetResponse`/`NetAccessStatus`、`ComputeApi`/`ComputeRun`/`ComputeResult`/`ComputeOutput`/`ComputeProgress`/`ComputeAccessStatus`、`ActivityEventDto`、`CollectionRecordDto`、`CollectionEvent`、`CollectionAccessPolicy`、`CollectionOrderBy`、`CollectionPatchMode`、`CollectionSortType`、`CurrentUserDto`、`MemberSummary`、`GuestTheme`、`KvScope`、`PickedFile`、`UploadedFileDto`、`ShareCardRpcInput`/`ShareCardRpcResult`。公共 API 快照位于 `packages/sdk/api-snapshot.json`，由 `pnpm check:sdk-api` 校验导出键集合与排序；修改 SDK 导出必须同步更新快照。

#### `env`

- `env.getSnapshot()`：返回环境快照，包含 `formFactor`（`mobile | tablet | desktop`）、`theme`、`visible`、`safeArea` 以及宿主附加字段。
- `env.getApp()`：返回宿主绑定的小程序元数据。
- `env.getLaunch()`：返回启动上下文。
- `env.getCapabilities()` / `env.hasCapability(token)`：读取已授予能力令牌。
- `env.onChange(callback)` / `env.onVisibilityChange(callback)`：订阅环境或可见性变化，返回取消函数。
- `env.onBeforeUnmount(callback)`：注册卸载前清理回调，支持异步，返回取消函数。

#### `user` 与 `members`

- `user.getCurrentUser()`：返回当前登录成员信息，不包含会话凭证。
- `members.list()`：返回活跃成员名录，头像地址已规范化为受控文件地址。

#### `kv`

- `kv.get<T>(key, { scope? })`：返回 `{ value, version, updatedAt? }`；键不存在时返回 `{ value: null, version: 0 }`。
- `kv.set<T>(key, value, { scope?, expectedVersion?, ifAbsent? })`：写入并返回新值；`ifAbsent: true` 表示仅首次创建，`expectedVersion` 执行 CAS 乐观锁。
- `kv.delete(key, { scope? })`：返回 `{ deleted: boolean }`。
- `kv.list({ scope?, prefix?, limit?, cursor? })`：返回 `{ data: KvListItem[], meta: { hasMore, nextCursor } }`。

#### `collection<T>(name)`

- `list(options?)`：返回记录数组（同时带 `data`、`items`、`records`、`meta` 属性）。选项含 `filter`、`orderBy`、`sortType`、`order`、`mineOnly`、`limit`、`cursor`、`fetchAll`（默认 `true`，自动沿游标读取全部页）。
- `get(id)`、`count(options?)`、`create(data, options?)`、`update(id, options)`、`delete(id)`。
- `batch(operations)`：单次事务执行 1 至 50 个 `create` / `update` / `delete` 操作，返回 `{ results }`。
- `subscribe(onEvent)`：订阅集合变更事件，返回取消订阅函数；事件包含 `type`（`created | updated | deleted`）、`recordId`、`version`、`updatedAt`。

#### `files`

- `files.upload(file)`：受控上传，返回 `UploadedFileDto`；`files.maxUploadBytes()` 读取当前上传上限。
- `files.getAssetBlob(path)`：按受控文件地址读取 Blob。
- `files.pick(options?)`：打开宿主文件选择，返回 `PickedFile[]`（`handleId`、`name`、`mimeType`、`sizeBytes`、可选 `lastModified`/`maxBytes`）。
- `files.readHandle(handleId)`、`files.saveHandle(handleId, suggestedName?)`、`files.uploadHandle(handleId)`：读写宿主文件句柄。
- `files.extractControlledFileId(path)`、`files.normalizeFileUrl(path)`、`files.tryNormalizeFileUrl(path)`：受控文件地址辅助函数。

#### `social`

- `social.requestShareCard({ title, summary, deepLinkState? })`：通过宿主聊天确认流程发送分享卡片，返回 `{ ok: true, messageId, eventSeq }` 或 `{ ok: false, code }`。
- `social.announce(summary, { eventType?, payload? })`：向大堂动态流发布事件，仅正式区可用，`eventType` 为 `milestone` 或 `app_updated`。

#### `host`

- `host.setTitle(title | null)`：设置标题，最长 80 字符。
- `host.setCapsule({ tone })`：设置宿主胶囊色调，`tone` 为 `auto | light | dark`。
- `host.confirm({ title, body, confirmLabel?, cancelLabel?, destructive? })`：显示宿主确认框，返回是否确认。
- `host.openExternal(url)`：仅允许 HTTPS 地址，由宿主打开。
- `host.clipboard.writeText(text)`：写入宿主剪贴板，UTF-8 编码上限 64 KiB。
- `host.close()`：请求宿主关闭当前小程序。

#### `net`

- `net.getAccessStatus()` 查询授权和可用端点。请在用户触发功能时调用 `net.requestAccess()`。撤销权限会中止在途请求并清理出口代理。
- `net.requestAccess()`：向宿主发起用户授权请求，返回是否已授权。
- `net.request(url, init?)`：受控 HTTPS 请求。`init` 支持 `method`、`headers`、`body`、`query`、`timeoutMs`、`signal`、`endpointId`、`contentType`；返回 `{ status, ok, headers, text(), json(), arrayBuffer(), blob() }`。

#### `compute`

- `compute.getAccessStatus()`：返回 `{ available, granted, consent, wasiVersion?, commands, maxTimeoutMs?, maxConcurrency?, maxOutputBytes? }`。
- `compute.requestAccess()`：发起计算命令授权，返回是否已授权。
- `compute.run(commandId, args?, options?)`：返回可等待的 `ComputeRun` Promise，同时提供 `onProgress(callback)` 和 `cancel()`。`options` 支持 `stdin`、`signal`、`timeoutMs`、`slotId`。结果字段包括 `ok`、`degraded`、`code?`、`exitCode`、`stdout`、`stdoutText`、`stdoutBytes`、`stderr`、`stderrText`、`outputs`、`data`、`result`、`json`、`durationMs?`、`timeoutMs?`。

#### 错误类型

`DaydreamError` 包含 `code`（`GuestErrorCode`）、`message`、`status?`、`retryable`、`retryAfterMs?`、`details?`（可含 `issues`、`conflict`、`currentVersion`、`expectedVersion`）。`isDaydreamError(error)` 用于类型守卫；所有失败均以结构化错误抛出，可用统一错误码判断重试与提示。

### 3.2 `@daydream/sdk/react` 入口

运行时导出共 21 项：`AuthenticatedImage`、`useAuthenticatedAsset`、`useBeforeUnmount`、`useCapabilities`、`useCollection`、`useCollectionCount`、`useCommand`、`useCurrentUser`、`useEnv`、`useFilePicker`、`useFileUpload`、`useHost`、`useKV`、`useLaunch`、`useMembers`、`useNet`、`useRecord`、`useSafeArea`、`useSocial`、`useTheme`、`useVisibility`。相关类型包括 `NotifyOption`、`UseMembersResult`、`UseKVOptions`/`UseKVResult`、`UseCollectionOptions`/`UseCollectionResult`、`UseRecordResult`、`UseCollectionCountResult`、`UseFileUploadOptions`/`UseFileUploadResult`、`UseFilePickerResult`、`AuthenticatedAssetState`、`AuthenticatedImageProps`、`UseSocialOptions`/`UseSocialResult`、`UseNetResult`、`UseCommandResult`。

- `useEnv()`、`useTheme()`、`useSafeArea()`、`useVisibility()`、`useLaunch()`、`useCapabilities()`、`useCurrentUser()`：订阅宿主环境、主题、安全区、可见性、启动上下文、能力令牌和当前成员。
- `useBeforeUnmount(callback)`：注册卸载前清理回调。
- `useMembers()`：返回 `{ members, isLoading, isPending, error, refetch }`。
- `useKV<T>(key, { scope?, defaultValue, useCas?, notify? })`：返回 `{ value, version, isLoading, isSaving, isPending, error, setValue, remove, refetch }`；`notify` 支持 `true | "none" | "success" | "error" | "all"`，`useCas: true` 时使用当前版本执行 CAS，冲突会自动刷新。
- `useCollection<T>(name, options?)`：返回 `{ records, data, items, isLoading, isCreating, isPatching, isUpdating, isDeleting, error, create, update, patch, remove, delete, deleteRecord, refetch }`；选项含 `filter`、`orderBy`、`sortType`、`order`、`mineOnly`、`limit`、`fetchAll`（默认 `true`）、`live`、`notify`。`live: true` 会订阅变更事件并使查询失效。
- `useRecord<T>(name, id)`：读取单条记录，返回 `{ record, data, isLoading, error, refetch }`。
- `useCollectionCount(name, options?)`：统计数量，返回 `{ count, isLoading, error, refetch }`。
- `useFileUpload({ notify? })`：返回 `{ upload, isUploading, error }`。
- `useFilePicker()`：返回 `{ pick, files, isPicking, error }`。
- `useAuthenticatedAsset(path)`：从受控文件地址加载对象 URL，随小程序生命周期释放，返回 `{ url, isLoading, error }`；`AuthenticatedImage` 渲染受控图片，支持 `fallback` 与 `onError`。
- `useSocial({ notify? })`：返回 `{ requestShareCard, announce, isSharing, isAnnouncing, error }`。
- `useHost()`：返回与 `host` 相同的宿主能力对象。
- `useNet()`：返回 `{ status, access, granted, isLoading, error, request, requestAccess, getAccessStatus, refetch }`。
- `useCommand<T>(commandId)`：返回 `{ run, execute, cancel, isRunning, result, progress, error }`，`run` 与 `execute` 等价。

### 3.3 `@daydream/sdk/testing` 入口

运行时导出：`createMockHost`、`MockHostProvider`。同时导出 `MockHost`、`MockHostConfig`、`MockKvController`、`MockCollectionsController`、`MockFilesController`、`MockNetController`、`MockComputeController`、`MockHostRecorder` 等类型。该入口用于仓库内测试与宿主适配测试，不属于小程序生产构建的共享运行时。

- `createMockHost(config?)`：创建完整的内存 Protocol v3 模拟宿主。配置支持 `app`、`user`、`members`、`env`、`launch`、`capabilities`、`limits`、`theme`、`endpoints`、`kv`、`collections`、`files`、`net`、`compute`、`host`、`confirm`、`confirmResult`、`social`、`now`、`id`。
- 返回的 `MockHost` 提供控制器：`kv`、`collections`、`files`、`net`、`compute`、`host`、`social`、`env`、`theme`、`controls`、`requests`、`collectionEvents`、`endpoints`、`limits`、`capabilities`，以及 `rpc`、`emitControl`、`dispatchControl`、`setVisibility`、`setTheme`、`setEnv`、`triggerBeforeUnmount`、`emitCollectionEvent`、`emitComputeProgress`、`emitInvalidate`、`attachControlSink`、`runtimeInit`、`connect`、`reset`。
- `<MockHostProvider host={mock} client?>{children}</MockHostProvider>`：提供 React Query 客户端并把 SDK 运行时连接到 `mock`，组件卸载时恢复原运行环境。常见测试写法：

```tsx
import { render } from "@testing-library/react";
import { createMockHost, MockHostProvider } from "@daydream/sdk/testing";
import Room from "./index";

const host = createMockHost({
  user: { displayName: "测试成员" },
  kv: { user: { "visit-count": 2 } },
});
render(
  <MockHostProvider host={host}>
    <Room />
  </MockHostProvider>,
);
```

## 4. Storage v2 指南

### 4.1 键值存储（KV）

KV 支持三种作用域：

| 作用域 | 所有者 | 说明 |
| --- | --- | --- |
| `user` | 当前成员 | 默认作用域，仅当前成员可读写 |
| `shared` | 小程序共享 | 所有成员可读写的共享键值，`owner_user_id` 为空 |
| `app` | 应用全局 | 所有成员可读，仅平台管理员可写入或删除，`owner_user_id` 为空 |

- 键名规则：1 至 128 字符，匹配 `^[a-zA-Z0-9_:.-]+$`，不能为 `.` 或 `..`。
- 读取不存在键返回 `value: null` 与 `version: 0`，不产生错误。
- 写入支持三种模式：省略版本号为原子 upsert 覆盖；传入 `expectedVersion` 执行 CAS 乐观锁，版本不一致返回 `CONFLICT_VERSION`（`details.currentVersion` 与 `details.expectedVersion`）；传入 `ifAbsent: true` 或 `expectedVersion: 0` 仅允许首次创建，已存在时返回冲突。`ifAbsent: true` 不能与除 `0` 以外的 `expectedVersion` 同时使用。
- `kv.list` 支持 `scope`、`prefix`、`limit`（默认 50，最大 100）与 `cursor`，按 key 升序返回 `{ data: [{ key, version, updatedAt }], meta }`。
- 单个值的紧凑 JSON UTF-8 长度不超过 256 KiB（`262_144` 字节）；超限返回 `PAYLOAD_TOO_LARGE`。

### 4.2 结构化共享集合

每条记录包含 `id`、`appSlug`、`collection`、`data`、`accessPolicy`、`createdBy`、`updatedBy`、`version`、`createdAt`、`updatedAt`。集合名 1 至 64 字符，匹配 `^[a-zA-Z0-9_-]+$`；`data` 为顶层 JSON 对象，紧凑 JSON UTF-8 长度不超过 256 KiB。

#### 访问策略（ACL）

| 策略 | 读取 | 修改 `data` | 删除 | 变更访问策略 |
| --- | --- | --- | --- | --- |
| `private` | 仅创建者与管理员，其他成员返回 404 | 仅创建者与管理员 | 仅创建者与管理员 | 仅创建者与管理员 |
| `members_read`（默认） | 所有成员 | 仅创建者与管理员，其他成员返回 `FORBIDDEN_ROLE` | 仅创建者与管理员 | 仅创建者与管理员 |
| `members_write` | 所有成员 | 所有成员，每次修改记录 `updatedBy` | 仅创建者与管理员 | 仅创建者与管理员 |

读取单条记录时若当前成员无权访问，统一返回 `RESOURCE_NOT_FOUND`；列表、计数与增量变更查询都会按读 ACL 过滤。管理员可读取和修改所有记录。

#### 过滤器 AST

`filter` 是 URL 编码的 JSON 对象，序列化后不超过 8 KiB、顶层最多 16 个条件；字段路径最多 3 段，每段匹配 `^[A-Za-z_][A-Za-z0-9_]{0,63}$`。支持操作符：

| 操作符 | 操作数 | 说明 |
| --- | --- | --- |
| `$eq` | 任意 JSON 值 | 深度相等 |
| `$ne` | 任意 JSON 值 | 深度不等 |
| `$in` | 数组，最多 50 项 | 值属于数组 |
| `$gt`、`$gte`、`$lt`、`$lte` | 数值或字符串 | 仅比较同类型值；数值比较要求两侧均为数值，字符串比较要求字段为字符串 |
| `$exists` | `boolean` | 字段是否存在且非 `null` |

写入条件对象中若所有键都以 `$` 开头则按操作符解析，不允许 `$` 与非 `$` 键混用；普通标量或未含 `$` 的对象按隐式相等匹配。例如：

```json
{
  "category": "hotpot",
  "weight": { "$gte": 2, "$lt": 10 },
  "tags": { "$in": ["spicy", "soup"] },
  "remark": { "$exists": true }
}
```

后端使用参数化 `jsonb_extract_path` 与 JSONB 参数构造查询，不拼接原始 SQL 字符串。

#### 排序、v2 游标与分页

- `orderBy` 支持 `createdAt`、`updatedAt` 或 `data.<field>`（最多 3 段）；`sortType` 为 `string` 或 `number`；`order` 为 `desc`（默认）或 `asc`。
- 按 `data.*` 排序时，缺失字段、`null` 或类型不匹配的记录始终排在最后（`NULLS LAST`），升序和降序都不改变空值位置；同值记录按 `id` 在相同方向上稳定排序。
- 分页游标为 v2 不透明令牌（base64url JSON，字段含 `v: 2`、`orderBy`、`sortType`、`order`、`val`、`isNull`、`id`，最长 2048 字符），绑定当前排序参数；游标与查询排序不一致或格式无效返回 `VALIDATION_FAILED`。
- 列表 `limit` 默认 50、最大 200。SDK 默认 `fetchAll: true`，自动沿游标读取全部页；若需要手动分页可设 `fetchAll: false` 并自己传入 `cursor`。
- `count` 接口复用同一过滤 AST、`mineOnly` 与读 ACL。
- 增量变更查询 `since` 接受带时区 ISO 8601 时间，按 `updatedAt` 升序返回变更的 `recordId`、`version`、`updatedAt`，并在 `meta.serverTime` 返回服务器时间；`limit` 默认 50、最大 100。
- 实时订阅通过 SDK 的 `collection(name).subscribe(onEvent)` 或 `useCollection(name, { live: true })` 完成；宿主会把 `collectionEvent` 控制消息转发到子帧。后端 SSE 端点要求成员鉴权，心跳间隔约 25 秒；每个成员最多 8 条并发订阅，实例总量上限 1024，超限返回 `RATE_LIMITED`。

#### 批量操作与幂等键

- `batch` 在单事务内原子执行 1 至 50 个操作，任一操作失败则整个事务回滚。操作类型为 `create`、`update`、`delete`；结果按输入顺序返回 `{ op, record?, id?, created?, deleted? }`，事务提交后发布集合变更事件。
- `create` 支持 `idempotencyKey`（1 至 128 字符，匹配 `^[A-Za-z0-9_.:-]+$`），按 `appSlug + collection + createdBy + idempotencyKey` 唯一。相同幂等键且 `data` 与 `access` 规范化哈希一致时返回原记录（`created: false`，HTTP 200）；内容不同返回 `IDEMPOTENCY_CONFLICT`（409）。
- 单个集合最多 10000 条记录，超限返回 `RECORD_QUOTA_EXCEEDED`（507）。
- 新增默认访问策略为 `members_read`；更新支持 `mode: "shallow_merge"`（默认，顶层浅合并）或 `"replace"`，并支持 `expectedVersion` CAS；`patch` 与 `access` 至少提供一项。

## 5. 受控网络出口（Controllable Networking）

### 5.1 端点声明

网络能力必须在清单 `permissions.net.endpoints` 中声明，最多 8 个端点。每个端点字段：

| 字段 | 约束 |
| --- | --- |
| `id` | 匹配 `^[a-z][a-z0-9_-]{0,63}$`，端点间唯一 |
| `origin` | 规范 HTTPS 源，长度不超过 261，必须匹配 `https://<host>`：禁止路径、查询、片段、端口、用户信息、通配符、IP 字面量、`localhost` 及保留本地后缀，域名至少两段且末段非纯数字 |
| `paths` | 1 至 16 条路径前缀，每条 1 至 256 字符，以 `/` 开头，禁止 `..`、`%2e`、`%2f`、`?`、`#`、反斜杠和控制字符，不能重复 |
| `methods` | 非空子集，只允许 `GET`、`HEAD`、`POST`、`PUT`、`PATCH`、`DELETE` |
| `purpose` | 4 至 160 字符，不能包含 Emoji |
| `sends` | 非空子集：`none`、`user_input`、`user_profile`、`member_list`、`app_data`、`files`；`none` 必须单独出现 |
| `receives` | 非空子集：`json`、`text`、`image`、`binary` |

### 5.2 子帧外授权与策略哈希变更

用户在小程序内操作后，宿主在子帧外展示请求用途、目标端点和策略变化。授权决定与策略快照按实例、用户和应用保存在本机。

- 策略哈希按规范化端点（`id`、`origin`、`paths`、`methods`、`purpose`、`sends`、`receives` 排序）计算，使用 SHA-256 与领域分隔前缀 `daydream-net-policy-v1`。
- 清单的端点集合或任一字段变化都会改变策略哈希，旧授权自动失效并要求重新授权。授权对话框会展示 `added`、`modified`、`removed` 的端点差异，用户可再次选择允许或拒绝。
- `net.getAccessStatus()` 查询授权和可用端点。请在用户触发功能时调用 `net.requestAccess()`。撤销权限会中止在途请求并清理出口代理。

### 5.3 请求规则与配额

- 仅允许 `https://` 地址；URL 最长 4096 字符，禁止用户信息、片段、显式端口、反斜杠、控制字符与路径穿越。请求必须匹配已声明的 `origin + path + method`，否则返回 `NET_NOT_DECLARED` 或 `NET_BLOCKED`。
- 请求头白名单：`accept`、`accept-language`、`content-type`、`authorization`、`if-none-match`、`if-modified-since`，以及符合安全命名规则的 `x-*` 头（禁止敏感代理、认证、Cookie、主机等段）；响应头只暴露 `content-type`、`content-length`、`etag`、`last-modified`、`cache-control`、`retry-after` 与安全 `x-*` 头，`set-cookie` 永不透传。
- 请求体上限 1 MiB（`1_048_576` 字节），响应体上限 8 MiB（`8_388_608` 字节），单次超时上限 15000 ms（默认 10000 ms），并发上限 4，速率上限每分钟 60 次。
- 本机审计保留操作结果和必要的端点元数据，不记录请求正文、响应正文或凭据。

### 5.4 原生与 Web 双路径出口

**原生路径（Rust 宿主，IP-pinned SSRF 防护）**：桌面与移动端通过原生桥执行出口请求。原生实现先解析域名并对解析结果做公网 IP 校验，绑定已验证的 IP 建立 TLS 连接（IP-pinned），防止 DNS 重绑定访问回环、私网、链路本地和保留地址；每一跳重定向都会重新校验目标源、方法、路径与解析后的 IP，跨源重定向剥离授权凭据，禁止片段、凭据与不安全协议，失败时返回 `NET_REDIRECT_BLOCKED`、`NET_BLOCKED` 或上游错误。

**Web 路径（隔离动态 CSP 出口帧，EgressBrokerFrame）**：浏览器端由宿主创建隐藏的 `EgressBrokerFrame`，它使用独立子帧、`sandbox="allow-scripts"` 与最窄动态 CSP（dynamic CSP：`default-src 'none'`、`connect-src` 仅包含已声明端点 origin，`form-action 'none'`、`frame-src 'none'`、`worker-src 'none'`）。小程序子帧不能直接调用网络 API，只能通过宿主转发请求。该代理存在以下必须了解的浏览器边界：

- 目标接口必须允许无凭据跨域访问，并返回 `Access-Control-Allow-Origin: *`（以及需要读取的响应头对应的 `Access-Control-Expose-Headers`）。出口帧源为不透明源，请求使用 `mode: "cors"`、`credentials: "omit"`、`cache: "no-store"`；不满足 CORS 时浏览器会拦截并映射为 `NET_CORS_BLOCKED`。
- 出口帧使用 `redirect: "manual"`，浏览器不允许跨域请求安全地跟随重定向；任何 3xx 响应都会以 `NET_REDIRECT_BLOCKED` 拒绝，不会自动跟随。
- 浏览器无法在建立连接前校验域名解析后的 IP，存在通过 DNS 重绑定探测局域网的固有风险，该风险由浏览器的 Private Network Access 策略缓解。授权对话框会明确告知用户这一限制。
- 宿主会把浏览器侧错误码映射到统一 `GuestErrorCode` 并保留 `details.originalCode`；例如 `NET_REDIRECT_BLOCKED`、`NET_CORS_BLOCKED`、`NET_TIMEOUT` 映射为 `NET_BLOCKED`，`NET_RESPONSE_TOO_LARGE` 映射为 `PAYLOAD_TOO_LARGE`，用户取消或撤销映射为 `CONSENT_DENIED`。

## 6. 受控 WASI CLI 命令（Controlled WASI CLI Commands）

### 6.1 命令声明与类型化参数

`permissions.commands` 最多声明 16 条命令，`id` 唯一，每个命令包含 `id`（`^[a-z][a-z0-9_-]{0,63}$`）、`module`（指向盒内 `.wasm` 资产的相对路径）、`entrypoint`（默认 `_start`）、`purpose`（4 至 160 字符，不含 Emoji）、`args`（最多 16 个）、`stdin`（`none | text | json | bytes`，默认 `none`）、`stdout`（`none | text | json | bytes`，默认 `text`）与 `limits`。

`limits` 约束：`timeoutMs` 为 100 至 30000（默认 10000）；`memoryPages` 为 1 至 1024（默认 256）。`wasiVersion` 取 `0.2` 或 `preview1` 时应随包提供对应 `.wasm` 资产，总大小不超过 4 MiB，且每个模块的最大内存页数必须不小于其声明命令的 `limits.memoryPages`。

参数类型严格按类型声明与校验，零 shell 执行：宿主把校验后的参数直接构造成 `argv` 数组传给模块入口，不拼接命令字符串、不经过 shell：

| 类型 | 字段与约束 |
| --- | --- |
| `string` | `maxLength` 1 至 4096（默认 256），可选安全 `pattern`（最长 128，拒绝危险嵌套量词） |
| `integer` | 安全整数 `min` 与 `max`，`min <= max`，拒绝 `-0` |
| `number` | `min` 与 `max` 为规范十进制字符串（最长 16 位整数、12 位小数，禁止 `-0` 与尾随零） |
| `boolean` | 可选 `flag`，无 `flag` 时以 `true`/`false` 传入 |
| `enum` | 1 至 32 个唯一字符串值，每个最长 64 字符 |
| `file` | `access` 为 `read` 或 `write`，可选 `accept`（最多 16 项），`maxBytes` 1 至 16777216（默认 8388608） |

参数通用字段包括 `name`（匹配 `^[a-zA-Z][a-zA-Z0-9_-]{0,31}$`）、可选 `flag`（`^--[a-z][a-z0-9-]{0,31}$`）与 `required`。未知参数、缺失必填参数、类型不符或文件句柄无效返回 `INVALID_COMMAND_ARGS`。

### 6.2 VFS 文件句柄

- 读取文件参数：在 `args` 中传入由 `files.pick` 或宿主文件句柄得到的 UUID `handleId`，宿主读取对应字节并只读挂载到 `/in/<arg>`；模块以只读方式打开，写入会失败。
- 写入文件参数：调用时省略该参数（或传 `undefined`），宿主自动创建可写路径 `/out/<arg>`；模块只能写入声明过的输出文件，写入大小受 `maxBytes` 与全局 VFS 工作集上限 16 MiB 约束，超限返回 `VFS_QUOTA_EXCEEDED` / `OUTPUT_LIMIT_EXCEEDED`。
- 所有文件路径只允许根下 `/in/<name>` 与 `/out/<name>`，名称规则与参数名一致；不提供宿主文件系统目录遍历，也不能访问声明之外的路径。
- 命令结果 `outputs` 最多 16 项，每项包含 `name`、`virtualPath`、`handleId`、`bytes`，返回的句柄可交给 `files.readHandle`、`files.saveHandle` 或 `files.uploadHandle` 使用。

### 6.3 进度与取消

模块可向标准错误写入一行进度标记：

```text
::daydream-progress::{"percent":40,"message":"正在处理数据"}
```

宿主按行解析该标记（`percent` 限制在 0 至 100，`message` 最多 256 字符），对进度事件做约 100 ms 节流，并通过 `computeProgress` 控制消息转发给小程序。SDK 侧可通过 `run.onProgress(callback)` 或 `useCommand()` 的 `progress`/`result` 监听；在注册监听前最多缓冲 64 条事件。标准输出上限 8 MiB、标准错误上限 256 KiB、标准输入经 RPC 上限 1 MiB；取消通过 `run.cancel()` 或 `AbortSignal` 触发 `compute.cancel`，宿主会终止对应执行槽并返回 `COMMAND_CANCELLED`。

### 6.4 隔离构建与签名来源证明

正式发布的可执行资产由 Forgejo 发布流水线在隔离环境中构建（rootless Podman isolated build）：外层执行器运行在专用 Linux 账户的 rootless Podman 中，使用固定摘要的 Node 基础镜像、离线依赖与受限 cgroup v2 CPU/内存/PID 配额，内层构建以只读源码和非特权用户执行，不挂载容器套接字、签名材料或发布凭据。只有受保护标签、单个生产任务与经校验的模板可以触发构建。

产物资产（JS、CSS、WASM 与元数据）逐个计算 SHA-256 与字节数，并生成包含实例标识、不可变仓库标识、不可变执行者标识、受保护标签、解析后的提交 SHA、可信发布流水线摘要、基础镜像摘要、运行标识与尝试次数、资产摘要映射及总字节数的签名来源证明（signed provenance）。签名服务使用 Ed25519 对规范化 JCS 载荷按领域分隔前缀签名；客户端在加载前校验目录层级、包清单层级、策略哈希、资产摘要、WASM 内存页与 `WebAssembly.validate`，任何不一致都会拒绝执行。

### 6.5 双槽故障隔离与恢复（dual-slot）

计算在独立隐藏的 `WasiSupervisorFrame` 中执行，该帧使用 `sandbox="allow-scripts"` 与严格 CSP：`default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; worker-src data:; connect-src 'none'; form-action 'none'`。监督帧维护两个隔离的 Worker 执行槽（dual-slot）：

- 每个命令路由到空闲槽位；两个槽位都忙时返回 `RATE_LIMITED`（内部映射 `COMPUTE_CONCURRENCY_LIMIT`）。
- 模块陷入陷阱、内存超限、VFS 配额超限或非法模块只会终止当前槽位并返回错误，另一槽位保持可用；后续命令会按需重建被终止槽位的新 Worker。
- 普通失败、退出码与取消释放槽位但不影响另一槽；超时由宿主看门狗触发终止并返回 `COMMAND_TIMEOUT`；权限撤销、房间关闭、实例切换会终止全部槽位，并在恢复或重新加载后按新代次重建监督环境。
- 执行代次 `execGeneration` 与 `slotId`/`callId` 用于拒绝过期消息与过期取消请求，避免旧调用影响新执行环境。

## 7. 统一错误码、限流与配额

### 7.1 `GuestErrorCode` 错误码表

`DaydreamError.code` 与宿主协议错误统一使用 `GuestErrorCode`。以下列出 SDK 与协议层可见错误码及其常见触发场景：

| 错误码 | 常见触发场景 |
| --- | --- |
| `VALIDATION_FAILED` | 参数、清单、过滤 AST、游标或数据结构不符合 Zod schema |
| `AUTH_REQUIRED` | 未携带会话、会话过期或凭据混合 |
| `FORBIDDEN_ROLE` | 权限不足、越权修改他人记录或管理接口角色不符 |
| `INVITE_INVALID` | 邀请码无效、过期、作废或达到使用上限 |
| `RESOURCE_NOT_FOUND` | 记录、文件或目标资源不存在，或按 ACL 不可见 |
| `CONFLICT_VERSION` | `expectedVersion` 与当前版本不一致，或 `ifAbsent` 创建冲突 |
| `DUPLICATE_ENTRY` | 唯一键冲突 |
| `PAYLOAD_TOO_LARGE` | 请求、JSONB 值、上传或响应超出大小限制 |
| `RATE_LIMITED` | 触发请求频率、并发或订阅数量限制 |
| `INTERNAL_ERROR` | 未预期错误，可通过 `details.requestId` 协助排查 |
| `INSUFFICIENT_STORAGE` | 实例或账户存储空间不足 |
| `THUMBNAIL_QUOTA_EXCEEDED` | 缩略图配额超限 |
| `DEPRECATED_COMMENT_DRAWER` | 旧版评论抽屉调用已弃用 |
| `CURSOR_EXPIRED_RECALIBRATE` | 游标过期，需要重新校准分页 |
| `REVOCATION_INCOMPLETE` | 撤权回执未齐，返回待确认信息 |
| `INVALID_INSTANCE_TOPOLOGY` | 实例拓扑配置不合规 |
| `INVITE_TARGET_MISMATCH` | 邀请绑定的 OIDC 主体不匹配 |
| `FORBIDDEN_BROWSER_CONTEXT` | 浏览器上下文调用原生专用入口 |
| `NATIVE_PROOF_REPLAYED` | 原生证明重放 |
| `STALE_PRE_DEACTIVATION_PROOF` | 停用前证明已过期 |
| `TOKEN_PAIR_MISMATCH` | 令牌对不匹配 |
| `EPOCH_STALE` | 纪元或代次过期 |
| `ROSTER_STALE` | 成员名录版本过期 |
| `RATCHET_GAP_EXCEEDED` | 加密棘轮跳跃超出限制 |
| `PREKEY_EXHAUSTED_AWAIT_REPLENISH` | 预密钥耗尽，等待补充 |
| `AMBIGUOUS_OR_MISSING_PRODUCER_JOB` | 生产任务缺失或存在歧义 |
| `RECIPIENT_REVOKED` | 接收方已被撤销 |
| `SHARE_FORBIDDEN_UNPUBLISHED` | 未发布小程序禁止分享 |
| `SANDBOX_RESET` | 沙盒分区代次已变更，应刷新后使用新代次重试 |
| `IDEMPOTENCY_CONFLICT` | 同一幂等键对应不同记录内容 |
| `RECORD_QUOTA_EXCEEDED` | 集合记录数量达到上限 |
| `PERMISSION_DENIED` | 缺少所需能力令牌或手势不足 |
| `NET_BLOCKED` | 出口 URL、方法、请求头或响应头不合规，或浏览器侧网络错误映射 |
| `NET_NOT_DECLARED` | 目标 origin、路径或方法未在清单声明 |
| `NET_CONSENT_REQUIRED` | 尚未获得用户网络出口授权 |
| `NET_CONSENT_REVOKED` | 用户已撤销网络出口授权 |
| `NET_REDIRECT_BLOCKED` | 网络请求遇到不允许的重定向（Web 路径 3xx 直接拒绝） |
| `NET_TIMEOUT` | 出口请求超时 |
| `NET_RESPONSE_TOO_LARGE` | 出口响应体超过上限 |
| `NET_UPSTREAM_ERROR` | 目标服务或代理返回错误 |
| `COMMAND_CONSENT_REQUIRED` | 尚未获得用户计算命令授权 |
| `COMMAND_CONSENT_REVOKED` | 用户已撤销计算命令授权 |
| `COMMAND_NOT_FOUND` | 未找到声明的命令或模块尚未加载 |
| `COMMAND_TIMEOUT` | 命令执行超过声明或请求的超时时间 |
| `COMMAND_CANCELLED` | 命令被取消或执行代次已失效 |
| `COMMAND_FAILED` | 命令陷入陷阱、内存超限、VFS 配额超限或模块非法 |
| `INVALID_COMMAND_ARGS` | 命令参数类型、范围、数量或文件句柄无效 |
| `OUTPUT_LIMIT_EXCEEDED` | 命令输出文件或 VFS 配额超限 |
| `CONSENT_REQUIRED` | 需要用户授权的一般性同意 |
| `CONSENT_DENIED` | 用户拒绝或撤销授权 |
| `NOT_IMPLEMENTED` | 运行时未连接或宿主未实现该能力 |

此外，宿主内部错误码（如 `NET_UNAVAILABLE`、`NET_CORS_BLOCKED`、`PERMISSION_DENIED_BY_USER`、`COMPUTE_TRAP`、`COMPUTE_MEMORY_LIMIT`、`COMPUTE_VFS_QUOTA`、`COMPUTE_CONCURRENCY_LIMIT`、`EXEC_GENERATION_STALE`）会在返回小程序前映射到上表的标准 `GuestErrorCode`，并将原始码放入 `details.originalCode`。

### 7.2 限流与配额表

| 类别 | 限制 |
| --- | --- |
| 单端口未决请求 | 最多 32 个 |
| KV 值与集合 `data` | 单个 JSON 值不超过 256 KiB；存储写请求传输正文最多 327680 字节；普通业务正文 262144 字节 |
| KV 键 | 1 至 128 字符，`[a-zA-Z0-9_:.-]`，不能为 `.` 或 `..` |
| KV 列表 | `limit` 默认 50、最大 100；`prefix` 最长 128；`cursor` 最长 2048 |
| 集合记录数 | 单集合最多 10000 条 |
| 集合列表 | `limit` 默认 50、最大 200；`filter` 最多 8 KiB、16 个条件、`$in` 最多 50 项、路径最多 3 段 |
| 集合批量 | 每次 1 至 50 个操作 |
| 集合增量与订阅 | `changes` 默认 50、最大 100；SSE 每成员最多 8 条、全局最多 1024 条 |
| 文件上传 | 配置上限 1 至 25 MiB（默认 15 MiB），multipart 额外 64 KiB；选择文件单文件最大 25 MiB、单次最多 8 个 |
| 文件句柄 | 每实例最多 32 个，总字节最多 64 MiB |
| 网络出口 | 最多 8 个端点；每端点最多 16 条路径；请求体 1 MiB；响应体 8 MiB；超时 100 至 15000 ms（默认 10000 ms）；并发 4；速率 60 次/分钟 |
| 计算命令 | 最多 16 条声明；每命令最多 16 个参数；超时 100 至 30000 ms；内存 1 至 1024 页；stdin 经 RPC 1 MiB；stdout 8 MiB；stderr 256 KiB；输出文件最多 16 个、每个最大 16 MiB；VFS 工作集 16 MiB |
| WASM 资产 | 最多 8 个，合计最多 4 MiB（`4_194_304` 字节），单模块内存页合计不超过 1024 |
| 存储写入限流 | 每用户每小程序 120 次/分钟 |
| 本机审计 | 每个用户与应用分区最多保留最近 200 条元数据 |
| 上传与会话限流 | 文件上传 30 次/5 分钟；身份入口 60 次/5 分钟；账号登录 12 次/5 分钟；邀请注册 5 次/10 分钟；口令修改 8 次/10 分钟；Passkey 20 次/5 分钟；每类限流桶最多 4096 个键 |
| 构建产物 | 清单 16 KiB；脚本 512 KiB；样式 256 KiB；WASM 最多 8 个合计 4 MiB；清单注册表最多 64 项、256 KiB |

## 8. 调试、沙盒与发布

### 8.1 调试包与沙盒

`pnpm miniapp:pack tea-time` 生成 `dist-plugins-pack/tea-time/tea-time.ddapp.json`。该文件包含 `item`、`manifest`、`code`、`css`，若存在 WASM 资产则还包含带 `base64` 的 `wasmAssets`；单个调试包读取上限 10 MiB。在账户启用开发者模式后，可以导入单个 `.ddapp.json`，或同时选取 `manifest.json`、`entry.js`、可选 `style.css` 与 `.wasm` 文件。同名重复、混合格式、指纹不符、资源编码无效或超限都会拒绝。每个会话最多保留 5 个调试包，按入口、样式、清单与 WASM 字节合计不超过 16 MiB；单盒清单、脚本、样式分别最多 16 KiB、512 KiB、256 KiB，WASM 最多 8 个合计 4 MiB。

在开发沙盒卡片进入 `/app/tea-time?sandbox=1`。旧工程曾配合 `pnpm miniapp:dev tea-time` 监听单盒构建，当时的开发宿主使用根命令 `pnpm dev`。该命令现仅运行 v2 界面开发服务。旧版单盒开发输出仅含选中房间，兼容回归通过 `pnpm build` 恢复全量构建。本地沙盒和正式房间分区独立，同名不会回退。沙盒不产生收藏和大堂动态，也不允许正式区专属的发布类操作。卸载只丢弃内存中的调试包，切换用户会清除全部会话调试包。确认清空会递增分区代次并移除数据与文件；若代次已变化，接口返回 `SANDBOX_RESET`，客户端应刷新分区状态后重试。断线或附件清理失败时，点击重试清空会重放原操作并返回原回执；若其他设备已清空或旧回执已过期，点击同步最新分区状态可保留新数据并恢复预览，再次清空需要单独确认。待删未完成时暂停进入。

### 8.2 发布与检查

旧版发布流程使用[历史部署手册](deployment.md)中的受控目录与预期清单摘要。以下保留当时的增量发布示例。

```sh
pnpm miniapp:publish tea-time --dir <活动目录> --expected-registry-sha256 <旧清单摘要>
```

首次发布按需指定 `--seed-from` 指向已审核的有效清单目录。需要签名时只在离线构建机配置 `PLUGIN_SIGNING_PRIVATE_KEY_FILE`，运行时配置 `PLUGIN_SIGNING_PUBLIC_KEY`；保留不可变发布目录，回滚时一并核验清单与签名。

提交前核对单盒变更、静态依赖、双主题、小屏与安全区、键盘操作、失败重载、清空后图片和卸载后深链。执行 `pnpm check:sdk-api`、`pnpm lint`、`pnpm typecheck` 与相关测试；所有发布产物与构建缓存均不得提交。

## 9. 从 SDK 2 迁移到 SDK 3

将清单的 `sdk` 更新为 `">=3.0.0 <4.0.0"`，用新版工具重新构建并签名。移除 `files.pick`、`social.shareCard` 和 `externalLinks` 等旧声明。文件选择、分享卡片、打开外链、单次拍照或录音、屏幕共享由宿主逐次处理。上传文件仍需 `files.upload`。KV 与集合沿用 Storage v2。

### 9.1 按操作申请权限

普通能力在声明后默认可用，用户可以禁用。选择器和授权提示需要最近一次真实交互，每个手势只能用一次。不要在加载时请求权限。在具体按钮事件中执行请求，捕获拒绝或设备不可用的错误。

```ts
import { permissions, location } from "@daydream/sdk";

// 清单中声明 location.level 和 location.rationale
async function locateNearby() {
  const state = await permissions.request("location", { desiredPrecision: "coarse" });
  if (!state.granted) return null;
  return location.getCurrentPosition({ desiredAccuracy: "coarse" });
}
```

可用 `permissions.query`、`queryAll` 与变更订阅刷新界面。连续拒绝两次后，宿主返回 `PERMISSION_DENIED_PERMANENTLY`。用户主动点击设置入口时可调用 `permissions.openSettings`。定位以声明、授权、请求三者中最低的精度为准，后台不提供位置。

### 9.2 数据和资源的生命周期

- `vault.set` 和 `vault.get` 管理本机加密数据。支持版本检查、过期时间与 `protected` 档。高敏操作由宿主确认，切后台时重新锁定。清空储存仓会轮换密钥。
- 实时麦克风、摄像头和屏幕共享由宿主采集。应用退到后台时停止或挂起采集。通过胶囊可以断流或静音。后台播放需要单独授权。设备缺少能力时应允许用户继续使用其余功能。
- `notifications.schedule` 接受 1 秒至 24 小时的延迟。可通过 `listScheduled` 和 `cancel` 管理本机计划。离开宿主后不保证送达。
- 本地调试时，`createMockHost` 支持开启 `permissions.enforceGesture`，用 `triggerUserGesture()`、`permissions.revoke()` 和 `setVisibility(false)` 验证用户交互、撤销与后台行为。卸载调试包或清空沙盒会擦除其本地权限、审计和加密数据。

## 10. Forgejo 仓库发布流程

在平台创建小程序仓库时，系统会自动初始化独立的起始骨架，包含 `manifest.json`、`package.json`、`index.tsx`、独立 `tsconfig.json`、`LICENSE`、`.gitignore` 以及逐字节固定的 `.forgejo/workflows/release.yml`。创建者默认被写入 `v*` 标签保护白名单。无需编写自定义 `build.mjs` 或任何构建脚本；构建入口由受控平台固定为 `index.tsx` 与 `manifest.json`，源码树中的 `build.mjs` 不会被执行。保持清单 `slug` 与仓库名一致，版本号与推送的标签一致。

桌面端通过本机回环 Git 中继使用短时凭据推送，写入凭据严格限定为三类引用范围：`refs/heads/feat/`（`feat/*` 功能分支）、`refs/heads/main`（`main` 主干分支）、`refs/tags/v`（`v*` 严格语义化版本标签）。`main` 禁止删除；`v*` 标签仅允许从全零旧对象创建新标签，禁止覆盖、删除、前导零、非法预发布段和非严格 SemVer 名称。一次推送中的重复引用、越界引用或混用 40 位与 64 位对象 ID 均会被拒绝。中继与 API 仅接受原生客户端，禁止浏览器 Cookie、Origin 或预检请求头。

可选外部 npm 依赖必须锁定在本盒 `pnpm-lock.yaml`（v9.0，lockfileVersion 9.0）中，带有精确的 `sha512-...` SRI 完整性值，且依赖图必须全部可达。禁止 `overrides`、生命周期脚本、Git/路径/链接来源，也禁止覆盖 `react`、`react-dom`、`@fluentui/*`、`@daydream/*` 等共享运行时。执行器采用两阶段离线流程：宿主阶段按注册表 HTTPS 来源白名单、重定向白名单和逐来源私有地址清单拉取并校验 SRI，未配置 `EXTERNAL_NPM_REGISTRY_ORIGIN` 时按失败关闭原则直接拒绝；容器阶段在只读挂载的离线环境中完成内容校验与物化。禁止压缩传输、路径穿越、`node_modules` 夹带、符号链接、硬链接、PAX linkpath 与 whiteout；外部依赖的脚本与样式同样接受 AST、令牌与零 Emoji 检查。

可选 WASI 采用双模式（`.wat` 源码编译与 `.wasm` 声明式校验）。配置 `wasiVersion` 为 `0.2` 或 `preview1`、在能力中声明 `wasi.compute`，并在 `wasi.modules` 中声明唯一模块。源码模式提交 `.wat`：构建阶段使用固定版本的 `jco` 解析编译，仅允许受控 WASI 导入，内存上限不超过 1024 页。预编译模式提交 `.wasm`：`0.2` 可为组件或核心模块并核验 8 字节魔数，组件在冻结阶段降级为核心模块；`preview1` 仅接受核心模块。两种模式均执行导入白名单、内存页上限、大小上限和 `WebAssembly.validate` 校验，`wasiVersion: "none"` 时不得携带 `wasi` 配置。发布产物仅包含受控的 `entry.js`、`style.css` 与声明输出的 `wasi/*.wasm`。
