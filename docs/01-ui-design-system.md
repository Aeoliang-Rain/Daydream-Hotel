# Daydream Hotel UI 设计系统与跨端交互规范

- **文档编号**：`DH-SPEC-01`
- **版本**：`v2.0.0`
- **设计基准**：**Microsoft Fluent 2 Design System**
- **组件与图标底座**：`@fluentui/react-components` + `@fluentui/react-icons`
- **样式实现**：Fluent UI v9 语义令牌 + `packages/ui/src/theme.css` 中的 Tailwind 语义别名 + 语义化 Tailwind 类
- **自动化门禁**：`scripts/check-guards.mjs`、Biome、TypeScript 严格模式

> **适用范围**　`v2.0.0` 是本规范的版本。共享组件沿用 Fluent 2 的语义令牌、焦点和键盘交互要求。下文的旧宿主路由、页面布局与小程序容器示例用于兼容回归。验收 0.3.1 时，按[多端调试指南](../apps/web/v2/EnvironmentPreview.md)分别检查旅者、造梦空间和后台，结合[界面入口](../apps/web/v2/main.tsx)和[样式检查脚本](../scripts/check-guards.mjs)核对实现。其他版本见[文档导航](README.md)。

---

## 1. 技术底座与自动化门禁

### 1.1 组件、令牌与图标

1. **组件库**：全站只使用 `@fluentui/react-components` 及其在 `@daydream/ui` 中的受控封装。`packages/ui/src/primitives.tsx` 在保留现有导出的同时，统一透传 Fluent 2 原生组件：
   `Accordion`、`AccordionHeader`、`AccordionItem`、`AccordionPanel`、`Body1`、`Body2`、`Caption1`、`Caption2`、`Divider`、`DrawerBody`、`DrawerHeader`、`DrawerHeaderTitle`、`Field`、`InlineDrawer`、`Link`、`MessageBar`、`MessageBarActions`、`MessageBarBody`、`MessageBarTitle`、`OverlayDrawer`、`Persona`、`ProgressBar`、`Spinner`、`Subtitle1`、`Subtitle2`、`Switch`、`Tab`、`TabList`、`Title2`、`Title3`、`Tooltip`。
2. **语义令牌**：`packages/ui/src/theme.css` 通过 `@theme inline` 将 Fluent UI v9 语义令牌映射为项目 Tailwind 语义类，例如 `bg-background`、`bg-card`、`bg-secondary`、`text-foreground`、`text-muted-foreground`、`text-accent`、`text-destructive`、`border-border`、`rounded-lg`、`shadow-xs`。自定义 CSS 只允许使用 `var(--color...)`、`var(--spacing...)`、`var(--borderRadius...)`、`var(--strokeWidth...)`、`var(--shadow...)` 等已锁定令牌。
3. **图标库**：统一使用 `@fluentui/react-icons` 的纯 SVG 组件。小程序自定义图标使用 `24x24` 视口、`1.75` 圆角描边并跟随父容器语义前景色，不允许硬编码颜色。
4. **主题模式**：浅色、深色与高对比度由 `FluentProvider` 分别切换 `webLightTheme`、`webDarkTheme` 与 `teamsHighContrastTheme`，禁止维护第二套独立色板。

### 1.2 强制红线与 `scripts/check-guards.mjs`

以下约束由 `scripts/check-guards.mjs` 在构建与测试前自动扫描 `apps`、`packages`、`plugins`、`templates` 并强制拦截，违者构建失败：

| 门禁代码 | 强制规则 | 说明 |
| --- | --- | --- |
| `ZERO-EMOJI` | 文本、注释、文档示例与清单零 Emoji | 所有图形符号必须是 SVG 图标组件 |
| `USE-TOKEN` | 零原始色值、零未令牌化尺寸与阴影 | 禁止十六进制色值、函数式颜色写法、CSS 颜色名，以及未令牌化的内联 `style` 颜色、背景、边框、字号、圆角、阴影属性 |
| `SECRET` | 零秘密泄漏 | 禁止在前端源码写入内部代理密钥或门禁请求头值 |
| `SYNTAX` | 严格语法与格式化 | 必须通过 Biome 格式化、组织导入与 TypeScript 严格模式（含 `noImplicitOverride`） |

团队成员提交前应确保：`pnpm check:guards`、`pnpm lint`、`pnpm typecheck` 与 `pnpm test` 全部通过。注意：文档示例与代码注释同样不得出现任何 Emoji 字符。

### 1.3 小程序图标预设色板

平台统一通过 `@daydream/contracts` 的 `ACCENT_PRESET_TOKENS` 将六组预设映射到语义令牌，禁止在组件内书写具体色值：

| 预设枚举名 | 推荐场景 | 前景令牌 | 容器背景令牌 |
| --- | --- | --- | --- |
| `amber` | 餐饮、抽签、日常娱乐 | `var(--colorPaletteDarkOrangeForeground1)` | `var(--colorPaletteDarkOrangeBackground1)` |
| `emerald` | 记账、分摊、清单打卡 | `var(--colorPaletteGreenForeground1)` | `var(--colorPaletteGreenBackground1)` |
| `indigo` | 脑洞提案、知识库、效率工具 | `var(--colorPalettePurpleForeground2)` | `var(--colorPalettePurpleBackground2)` |
| `rose` | 影音排片、纪念日、相册 | `var(--colorPaletteRedForeground1)` | `var(--colorPaletteRedBackground1)` |
| `cyan` | 出行、天气、状态监控 | `var(--colorPaletteTealForeground2)` | `var(--colorPaletteTealBackground2)` |
| `slate` | 系统工具、调试辅助 | `var(--colorPaletteSteelForeground2)` | `var(--colorPaletteSteelBackground2)` |

---

## 2. 排版、间距与圆角令牌

### 2.1 Fluent 2 排版层级

1. **三档字重**：只允许 `400`（`font-normal`）、`500`（`font-medium`）、`600`（`font-semibold`），禁止 `font-bold` 及更高字重。
2. **最小字号**：任何可见文案、徽标与标签不得小于 `12px`（`text-xs`）。
3. **等宽数字**：金额、计数、时间戳与房间门牌统一添加 `tabular-nums`；密钥标识、Base64 公钥、SHA-256 指纹与错误标识统一使用 `font-mono break-all`。
4. **排版映射**：

| 角色 | 推荐类或 Fluent 组件 | 说明 |
| --- | --- | --- |
| 页面标题 | `text-lg font-semibold tracking-[-0.020em]` / `Title3` | 大堂、动态、设置等主标题 |
| 分区标题与卡片标题 | `text-sm font-semibold` / `CardTitle`（`Subtitle2`） | 卡片、面板与对话框标题 |
| 正文 | `text-sm leading-relaxed` / `Body1` | 消息流、表单与说明正文 |
| 辅助元信息 | `text-xs text-muted-foreground` / `Caption1` | 时间、作者、计数与指纹标签 |
| 按钮与导航项 | `text-xs font-medium` 或 `font-semibold` | 高 40px 的桌面导航项，高不小于 48px 的移动 Tab |

### 2.2 间距、圆角与触控热区

- 间距优先使用 `var(--spacingHorizontal...)` / `var(--spacingVertical...)` 令牌或对应的 Tailwind 语义间距类，保持 4px 基准节奏。
- 圆角使用 `var(--borderRadiusSmall)`、`var(--borderRadiusMedium)`、`var(--borderRadiusLarge)`、`var(--borderRadiusXLarge)`、`var(--borderRadiusCircular)` 或对应 `rounded-*` 类。
- 移动端独立可交互控件触控热区不小于 `44x44px`；底部固定 TabBar 每个导航项触控高度 `>= 48px`，并叠加 `env(safe-area-inset-bottom, 0px)` 底部安全区。
- 收藏按钮必须保留 `h-11 w-11`（`44x44px`）独立热区，并通过 `event.stopPropagation()` 阻止触发卡片跳转；WASI 能力授权按钮使用 Fluent `Button`。

---

## 3. 表单与输入控件焦点规范（强制）

### 3.1 禁止叠加自定义黑框

全局 `.dh-surface :focus-visible` 选择器会误命中 Fluent 2 `Input`、`Textarea`、`Select` 内部原生元素，导致输入控件获得焦点时出现非 Fluent 2 的粗黑外框。该全局选择器已从 `packages/ui/src/theme.css` 永久删除，任何视图、组件或全局样式均不得重新引入。

输入类控件聚焦统一由 Fluent UI v9 官方 2px 品牌底部焦点指示条呈现，内部原生元素不叠加浏览器默认外框或自定义 outline：

```css
.fui-Input input:focus-visible,
.fui-Textarea textarea:focus-visible,
.fui-Select select:focus-visible {
  outline: none;
}
```

同时严禁针对 `.fui-Input input`、`.fui-Textarea textarea`、`.fui-Select select` 追加自定义 `border`、`box-shadow`、`outline` 或伪元素焦点环。

### 3.2 前置图标必须使用原生插槽

搜索框、筛选框等带前置或后置图标的输入控件必须使用 Fluent Input 的原生 `contentBefore` / `contentAfter` 插槽，禁止使用 `relative` 外层容器加绝对定位图标和 `pl-9` 手动留白：

```tsx
<Input
  contentBefore={<Search aria-hidden="true" />}
  value={searchQuery}
  onChange={(_, data) => setSearchQuery(data.value)}
  placeholder="搜索小程序、门牌或作者..."
  className="sm:w-64"
/>
```

### 3.3 非输入控件与无障碍降级

1. **非输入控件**：按钮、菜单、标签页、卡片链接等沿用 Fluent UI v9 标准 Tabster 键盘焦点环。菜单单选项保留独立焦点规则：

```css
.fui-FluentProvider [role="menuitemradio"]:focus-visible {
  outline: var(--strokeWidthThick) solid var(--colorStrokeFocus2);
  outline-offset: var(--spacingHorizontalXXS);
}
```

2. **高对比度强制色彩**：`@media (forced-colors: active)` 下，焦点轮廓映射到系统高亮色，输入控件恢复可见 outline；卡片、对话框与菜单弹出层补充系统文本色边框，确保键盘焦点与层级边界在 Windows 高对比度模式下依然清晰。
3. **减少动效**：`@media (prefers-reduced-motion: reduce)` 下将动画与过渡时长压缩到最低，并禁用平滑滚动。
4. **数字输入**：需要步进调节时使用 `@daydream/ui` 的 `NumberStepper`，不暴露浏览器原生上下微调箭头。

---

## 4. 核心视图规范

### 4.1 渐进式连接首屏

适用于 `AuthGate`、`Connection`、`ServiceOrigins` 与原生连接校验：

1. **先状态、后动作**：首屏先展示连接检查骨架与实例服务地址核对状态，再提供登录或连接操作，避免空白页与全屏阻塞转圈。
2. **身份入口**：Web 模式通过同源 OIDC 登录；原生模式通过 `nativeHost()` 读取连接快照并启动系统浏览器登录；邀请制实例展示邀请码输入。
3. **配置透明**：实例服务地址、OIDC 发行者与连接配置使用 Fluent Card 与可读标签分层展示；HTTP 明文地址必须弹出二次确认对话框。
4. **错误可恢复**：网络、凭据库与连接变更错误使用清晰中文文案，提供重试或重新读取入口，不静默失败。

### 4.2 Windows 11 6 分区设置中心（左导航 + 右内容）

`/account` 设置中心采用 Windows 11 设置中心布局：桌面端左侧为固定宽度 Fluent 2 分区导航（选中项使用左侧品牌指示条与 `bg-secondary text-foreground font-semibold`），右侧为独立滚动的可读内容区，内容最大宽度受控；移动端将分区导航折叠为顶部可换行标签或下拉入口，正文保持单列与舒适留白。

设置中心固定为 6 个分区：

1. **个人资料**：头像上传与恢复首字头像、显示昵称保存、退出登录。
2. **成员与邀请**：成员名录、角色徽标、管理员一次性邀请签发与撤销。
3. **连接与实例**：当前连接配置、实例服务地址、HTTP 明文地址风险确认、原生客户端连接诊断。
4. **目录与信任**：目录根公钥、TOFU 指纹核对、重置信任锚点入口与目录状态说明。
5. **开发与调试**：开发者模式开关、本地调试包导入、开发沙盒入口与清空沙盒数据二次确认。
6. **外观与无障碍**：浅色、深色、高对比度主题切换，并说明减少动效与键盘焦点行为。

每个分区使用 Fluent `Card`、`Field`、`MessageBar` 与 `Dialog` 组成，分区标题与卡片标题层级一致，危险操作必须二次确认。

### 4.3 单通道加密公屏

`/chat` 路由采用“固定顶栏 + 独立滚动消息流 + 底部固定输入栏 + 右侧 `OverlayDrawer`”布局，由宿主壳层提供全高弹性主舞台容器：

```text
flex flex-col h-[calc(100dvh-52px)] md:h-dvh p-0
```

在该容器内，`ChatView` 采用四段式布局，保证页面本身不产生双滚动条：

1. **固定顶栏**：展示“加密公屏”标题、端到端加密状态与当前纪元，右侧提供 Fluent `Button`“安全与设备”。
2. **独立滚动消息流**：消息流区域使用 `role="log"` 与独立纵向滚动，消息卡片使用 Fluent `Card`，自己消息右对齐、他人消息左对齐，附件与引用保持清晰层级。
3. **底部固定输入栏**：使用 Fluent `Textarea`、附件选择与主发送按钮；发送中禁用重复提交，附件与草稿状态明确展示。
4. **右侧 `OverlayDrawer`**：点击“安全与设备”打开右侧 `OverlayDrawer`，集中放置 60 位安全码核对、设备列表与吊销、只读历史备份、恢复口令与恢复结果提示；移动端可全宽呈现，关闭后焦点返回触发按钮。

消息加载、加密失败与设备列表变更都通过 `MessageBar` 或内联提示明确说明，不隐藏安全阻断信息。

### 4.4 大堂目录状态机与 TOFU 目录信任

大堂目录必须通过 `catalogErrorCode(registry.error)` 精确分流并覆盖 TOFU 核对、空态、安全阻断、目录禁用、网络失败与加载态，任何加载中、错误或待确认状态都不得误报“共收录 0 个”：

1. **副标题状态**：
   - 加载中：`正在连接并校验小程序目录…`。
   - 仅 `registry.isSuccess`：`共收录 ${MINIAPP_LIST.length} 个创意小程序 · 点击卡片直接进入房间`。
   - 错误、待确认与安全阻断：显示明确状态文案，不显示数量。
2. **加载中**：使用 Fluent `Skeleton` 骨架卡片网格，占位高度与真实卡片一致。
3. **`CATALOG_TRUST_UNAVAILABLE`（TOFU 首次信任确认）**：
   - 原生模式下调用 `host.getConnectionSnapshot()` 与 `host.probeInstance(g, { entryUrl: snapshot.profile.services.platformOrigin, customHeaders: snapshot.profile.customHeaders, checkServices: false })`，读取服务端公开只读的 `catalog.rootPublicKey`。
   - 信任卡片展示来源实例地址、公钥标识 `kid` 与完整 64 位 SHA-256 指纹，指纹使用 `font-mono break-all` 完整展示，不截断。
   - 主按钮文字固定为“确认并信任此目录公钥”，点击后调用 `host.updateCatalogTrustPins(g, snapshot.instanceId, [pin])` 并刷新目录。
   - 支持展开手动覆盖表单，填写 `kid`、`publicKeyBase64`、`sha256Fingerprint` 后提交同一确认动作。
   - 若探测结果 `catalog.enabled === false`，展示“当前实例未启用小程序目录服务”提示，不显示确认按钮。
4. **`CATALOG_DISABLED_ON_SERVER`**：渲染柔和 Fluent 2 空态卡片，标题为“当前实例未启用小程序目录”，说明管理员可开启服务，开发者可在成员与设置中导入本地调试包。
5. **`CATALOG_SIGNATURE_INVALID` / `ANCHOR_RESET_REQUIRED` / `KEY_PIN_MISMATCH`**：渲染醒目 Fluent `MessageBar intent="error"` 安全阻断告警，说明目录签名校验失败或公钥发生非预期变更，已出于安全阻断加载，绝不静默放行。原生模式提供“重新核对并重置目录信任锚点”按钮，点击后弹出二次确认 `Dialog`，确认后才调用 `resetCatalogTrustAnchor(instanceId)` 并重新拉取目录或引导至设置。
6. **`CATALOG_NETWORK_UNAVAILABLE` 与其他异常**：渲染 Fluent `MessageBar intent="warning"`，按钮文案固定为“清单加载失败，点击重试”，点击调用目录刷新。
7. **真为空目录（204 或 0 项）**：渲染干净 Fluent 2 空态引导卡片，提供前往成员与设置入口。
8. **小程序卡片**：精修 Fluent 2 卡片排版，搜索框使用原生 `contentBefore` 插槽，筛选切换使用 Fluent `TabList size="small"`（`全部` / `常用 (N)`）；卡片保留 `wasi.compute` / `wasi.vfs` 显式授权 Fluent `Button` 与不小于 `44x44px` 的收藏热区。

---

## 5. 宿主壳层与预览渠道

### 5.1 桌面与移动双端壳层

| 视口断点 | 布局结构 |
| --- | --- |
| `< 768px` | 顶部 `52px` 粘性品牌栏（含顶部安全区）+ 单列主舞台 + 底部固定四项 TabBar（触控高度不小于 `48px` + 底部安全区） |
| `768px ~ 1023px` | 左侧 `224px` 导航侧栏 + 弹性主舞台，无右侧动态栏 |
| `>= 1024px` | 左侧 `224px` 导航侧栏 + 弹性主舞台 + 大堂页右侧 `256px` 最近共创动态栏 |

- 桌面侧栏包含品牌标识、四个主导航项（`灵感大堂`、`加密公屏`、`共创动态`、`成员与设置`）、底部 `ThemeMenu` 与个人头像设置入口。选中态必须同时呈现 Fluent 2 左侧品牌指示条与 `bg-secondary text-foreground font-semibold` 语义高亮表面。
- 移动端顶栏保留 `aria-label="打开成员设置"` 按钮；`/chat` 路由下中央主舞台提供全高弹性容器，避免页面与消息流双滚动条。
- 桌面宽屏大堂右侧栏使用 Fluent `Card` 与清晰信息层级展示最近共创动态，并提供“全部”跳转入口。

### 5.2 Preview 渠道徽标

宿主通过构建期环境变量 `import.meta.env.VITE_APP_CHANNEL === "preview"` 检测 Preview 渠道；命中时在桌面侧栏品牌标题旁与移动端顶栏展示简洁清晰的 `<Badge variant="accent">Preview</Badge>` 徽标。非 Preview 渠道不展示该徽标，不产生额外网络请求。

### 5.3 小程序运行容器与 32px 标准宿主胶囊

1. **固定几何**：标准宿主胶囊高度固定 `32px`、`rounded-full` 外形、半透明卡片表面与 `var(--shadow-capsule)` 阴影；从左至右包含“加密公屏入口”“常用收藏”“关闭返回大堂”三段，使用 Fluent 2 图标与语义分隔线。
2. **显示模式**：`standard` 模式由宿主渲染 `52px` 粘性顶栏、小程序图标、名称与 `RM-xxx` 门牌徽标；`immersive` 模式隐藏宿主顶栏，将胶囊固定悬浮在视口右上角，并注入 `--dh-capsule-safe-top` 与 `--dh-capsule-safe-right` 避让变量。
3. **内容边界**：大厅只绘制清单白名单图标或受控 `iconPaths` 路径，不接受 HTML 或内嵌事件；沙盒标识常驻、禁用收藏，关闭后回到大堂。房间内浮层 Portal 留在子帧 document 内，亮暗切换通过端口同步主题令牌。

### 5.4 平台标准表态枚举

社交底座固定使用四项纯 SVG 枚举键，前端映射到 `@fluentui/react-icons` 图标组件，激活态使用 `--colorBrandForeground1` 与语义着色表面，禁止使用 Emoji：

| 枚举键值 | 中文标签 | 图标语义 |
| --- | --- | --- |
| `flame` | 热门 | 火焰 SVG |
| `sparkles` | 有创意 | 星光 SVG |
| `thumb_up` | 实用 | 点赞 SVG |
| `heart` | 喜欢 | 爱心 SVG |

---

## 6. 状态反馈与动效准则

1. **加载与空态**：加载态优先使用与目标卡片等高的 Fluent `Skeleton`；空态给出当前状态说明与直接行动按钮；错误态使用 `MessageBar` 的 `error` / `warning` / `info` 意图区分严重程度。
2. **乐观更新**：收藏切换使用 TanStack Query 乐观更新，失败时回滚并通过 `toast` 提示。
3. **动效克制**：避免列表逐项延迟上浮动画，只保留悬停阴影、抽屉滑入与按压反馈等直接响应，并尊重 `prefers-reduced-motion: reduce`。
4. **对比度与可读性**：正文与背景对比度满足 WCAG AA，禁止以浅色辅助文字承载唯一操作信息。

---

## 7. 跨端验收清单

### 7.1 桌面端验收

- [ ] `1280px` 宽屏：左侧侧栏、主舞台与右侧最近共创动态栏并列时无水平溢出；大堂双列卡片排版稳定。
- [ ] `768px` 窄窗：左侧侧栏可见，主舞台保持弹性且 `scrollWidth <= innerWidth`；`/chat` 主舞台为全高弹性容器且只有消息流滚动。
- [ ] `100%` 与 `150%` 系统缩放：文本不重叠、不截断关键操作按钮、弹窗与抽屉内容可完整滚动。
- [ ] Preview 构建在桌面侧栏品牌标题旁展示 `Preview` 徽标；非 Preview 构建不展示。
- [ ] 键盘 Tab 遍历所有导航、输入、按钮与对话框操作，焦点环清晰可见；输入框只显示 Fluent 2 底部品牌焦点指示条，无粗黑外框。
- [ ] 浅色、深色与高对比度主题切换正常，`forced-colors: active` 下焦点与边框仍可辨识。

### 7.2 移动端验收

- [ ] `360px` 最小视口无水平溢出，`scrollWidth <= innerWidth`；`767px` 与 `768px` 断点切换符合预期。
- [ ] 顶部品牌栏保留 `aria-label="打开成员设置"` 按钮并避让顶部安全区。
- [ ] 底部固定 TabBar 每个导航项触控高度 `>= 48px`，容器叠加 `env(safe-area-inset-bottom, 0px)`。
- [ ] 收藏热区不小于 `44x44px`，WASI 授权按钮与筛选标签可触控且不误触卡片跳转。
- [ ] `/chat` 在移动端保持单滚动条，输入栏不被底部 TabBar 遮挡，右侧 `OverlayDrawer` 可正常打开与关闭。
- [ ] 大堂目录在加载、TOFU 信任确认、目录禁用、安全阻断、网络失败与真为空目录状态下均展示正确文案，加载与错误状态绝不出现“共收录 0 个”。

### 7.3 工程门禁验收

- [ ] `pnpm check:guards` 通过：零 Emoji、零原始色值、零未令牌化尺寸与阴影。
- [ ] `pnpm lint` 通过：Biome 格式化、导入组织与静态检查无告警。
- [ ] `pnpm typecheck` 通过：TypeScript 严格模式与 `noImplicitOverride` 无错误。
- [ ] `pnpm test` 通过：路由错误态按钮文案“清单加载失败，点击重试”与全部宿主交互测试稳定通过。
