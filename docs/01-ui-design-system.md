# Daydream Hotel UI 设计系统与跨端交互规范

> 阶段 0 延用以下视觉体系和现有 UI 守卫。阶段 1 计划迁移至 Microsoft Fluent 2，本文在迁移前继续适用。

- **文档编号**：`DH-SPEC-01`
- **版本**：`v1.0.0`
- **设计基准**：**Vercel Geist Design System × shadcn/ui**（融合 Apple HIG 触控人体工学与 32px 标准小程序宿主胶囊规范）
- **交互参考原型**：[ui-design-system-demo.html](./prototypes/ui-design-system-demo.html)

---

## 1. 核心视觉原则与红线约束

平台内汇集多位成员在不同时期开发的创意小程序。为保证整体质感高度统一、耐看易读且开发心智负担最低，全平台（含宿主外壳与所有内置小程序）必须遵守以下四条核心准则：

1. **零 Emoji 图标红线（强制）**：**严禁在任何导航项、小程序应用图标、按钮、状态徽标、空状态图形或表态互动中使用 Unicode Emoji 字符。** Emoji 在 Windows、iOS、Android 与 macOS 上的渲染画风严重割裂且破坏现代扁平层级，全平台所有图形符号一律采用标准 `24x24` SVG 矢量绘制。
2. **微阴影描边替代粗实线（Shadow-as-Border）**：借鉴 Vercel Geist 体系，卡片与浮动面板不依赖粗黑实线边框或厚重弥散阴影，而是采用 `1px` 零偏移微阴影环叠加极轻环境阴影，保持界面轻盈锐利。
3. **克制单色基底 + 语义微着色**：界面 90% 面积由高对比度的无彩色灰阶（Canvas / Surface-1 / Surface-2）构成；高饱和色彩仅用于单一主操作强调或低不透明度（`8% ~ 14%`）的小程序图标光学容器。
4. **宿主兜底公共导航与互动**：返回大堂、收藏常用、表情表态与评论讨论统一收口在宿主容器的 `32px` 右上角胶囊栏与通用抽屉中，小程序内部专注自身业务画布，禁止各自重复造风格不一的返回顶栏或评论区。

---

## 2. 色彩系统与 OKLCH 语义令牌

色彩采用感知亮度均匀的 **OKLCH** 色彩空间定义，原生支持浅色（Light）与深色（Dark）双模式无缝切换，确保正文与背景对比度严格满足 WCAG AA（`>= 4.5:1`）。

### 2.1 全局 `globals.css` 标准令牌定义（Tailwind CSS v4 + shadcn/ui）

```css
@import "tailwindcss";

@theme inline {
  --color-background: var(--background);
  --color-foreground: var(--foreground);
  --color-card: var(--card);
  --color-card-foreground: var(--card-foreground);
  --color-popover: var(--popover);
  --color-popover-foreground: var(--popover-foreground);
  --color-primary: var(--primary);
  --color-primary-foreground: var(--primary-foreground);
  --color-secondary: var(--secondary);
  --color-secondary-foreground: var(--secondary-foreground);
  --color-muted: var(--muted);
  --color-muted-foreground: var(--muted-foreground);
  --color-accent: var(--accent);
  --color-accent-foreground: var(--accent-foreground);
  --color-destructive: var(--destructive);
  --color-border: var(--border);
  --color-input: var(--input);
  --color-ring: var(--ring);

  --radius-sm: calc(var(--radius) - 4px);   /* 6px: 徽章、小标签 */
  --radius-md: calc(var(--radius) - 2px);   /* 8px: 按钮、输入框、分段项 */
  --radius-lg: var(--radius);               /* 10px: 应用图标容器 */
  --radius-xl: calc(var(--radius) + 2px);   /* 12px: 标准内容卡片 */
  --radius-2xl: calc(var(--radius) + 6px);  /* 16px: 模态框、抽屉面板 */
}

:root {
  --radius: 0.625rem; /* 10px 基准 */

  /* 画布与表面阶梯 */
  --background: oklch(0.985 0 0);           /* #FAFAFA 全局底色画布 */
  --foreground: oklch(0.141 0.005 285.82);  /* #09090B 一级正文 */
  --card: oklch(1 0 0);                     /* #FFFFFF 卡片表面 Surface-1 */
  --card-foreground: oklch(0.141 0.005 285.82);
  --popover: oklch(1 0 0);
  --popover-foreground: oklch(0.141 0.005 285.82);

  /* 主操作与次级表面 */
  --primary: oklch(0.21 0.006 285.88);      /* #18181B Geist 高对比墨黑主按钮 */
  --primary-foreground: oklch(0.985 0 0);
  --secondary: oklch(0.967 0.001 286.38);   /* #F4F4F5 次级填充 Surface-2 */
  --secondary-foreground: oklch(0.21 0.006 285.88);
  --muted: oklch(0.967 0.001 286.38);
  --muted-foreground: oklch(0.552 0.016 285.94); /* #71717A 辅助说明文字 */

  /* 语义激活与焦点 */
  --accent: oklch(0.546 0.215 262.88);      /* #2563EB 交互激活/收藏/选中态 */
  --accent-foreground: oklch(0.985 0 0);
  --destructive: oklch(0.577 0.215 27.33);  /* #DC2626 危险/删除操作 */

  /* 描边与微阴影环参数 */
  --border: oklch(0.92 0.004 286.32);       /* #E4E4E7 细分隔线 */
  --input: oklch(0.92 0.004 286.32);
  --ring: oklch(0.546 0.215 262.88);

  /* Geist Shadow-as-Border 复合层级 */
  --shadow-card: 0 0 0 1px rgba(9, 9, 11, 0.07), 0 1px 2px rgba(9, 9, 11, 0.03);
  --shadow-card-hover: 0 0 0 1px rgba(9, 9, 11, 0.15), 0 4px 12px rgba(9, 9, 11, 0.05);
  --shadow-capsule: 0 0 0 1px rgba(9, 9, 11, 0.14), 0 2px 6px rgba(9, 9, 11, 0.06);
}

.dark {
  --background: oklch(0.141 0.005 285.82);  /* #09090B 暗色主画布 */
  --foreground: oklch(0.985 0 0);           /* #FAFAFA 一级正文 */
  --card: oklch(0.178 0.006 285.88);        /* #111113 卡片表面 Surface-1 */
  --card-foreground: oklch(0.985 0 0);
  --popover: oklch(0.178 0.006 285.88);
  --popover-foreground: oklch(0.985 0 0);

  --primary: oklch(0.967 0.001 286.38);     /* #F4F4F5 暗色高对比主按钮 */
  --primary-foreground: oklch(0.141 0.005 285.82);
  --secondary: oklch(0.21 0.006 285.88);    /* #18181B 次级填充 Surface-2 */
  --secondary-foreground: oklch(0.985 0 0);
  --muted: oklch(0.21 0.006 285.88);
  --muted-foreground: oklch(0.65 0.015 286.0); /* #A1A1AA 辅助说明文字 */

  --accent: oklch(0.707 0.145 254.62);      /* #60A5FA 暗色交互高亮 */
  --accent-foreground: oklch(0.141 0.005 285.82);
  --destructive: oklch(0.637 0.208 25.33);

  --border: oklch(0.274 0.006 286.03);      /* #27272A 暗色分隔线 */
  --input: oklch(0.274 0.006 286.03);
  --ring: oklch(0.707 0.145 254.62);

  --shadow-card: 0 0 0 1px rgba(255, 255, 255, 0.08), 0 2px 6px rgba(0, 0, 0, 0.4);
  --shadow-card-hover: 0 0 0 1px rgba(255, 255, 255, 0.18), 0 6px 16px rgba(0, 0, 0, 0.5);
  --shadow-capsule: 0 0 0 1px rgba(255, 255, 255, 0.15), 0 2px 8px rgba(0, 0, 0, 0.5);
}
```

### 2.2 小程序图标预设色板（App Tint Tokens）

为避免成员自定义小程序图标时选用刺眼纯色，平台在 `manifest.json` 中提供 **6 组经过亮暗模式光学配平的预设色调名（`accentPreset`）**，图标底色统一取该色值的 `10% ~ 14%` 透明度，SVG 描边取原色值：

| 预设枚举名 | 适用类型建议 | 图标前景色（Light / Dark） | 容器背景色（Light / Dark） |
| --- | --- | --- | --- |
| `amber` | 餐饮、抽签、日常娱乐 | `#EA580C` / `#FB923C` | `rgba(234,88,12,0.10)` / `rgba(251,146,60,0.14)` |
| `emerald` | 记账、分摊、清单打卡 | `#059669` / `#34D399` | `rgba(5,150,105,0.10)` / `rgba(52,211,153,0.14)` |
| `indigo` | 脑洞提案、知识库、效率工具 | `#4F46E5` / `#818CF8` | `rgba(79,70,229,0.10)` / `rgba(129,140,248,0.14)` |
| `rose` | 影音排片、纪念日、相册 | `#DB2777` / `#F472B6` | `rgba(219,39,119,0.10)` / `rgba(244,114,182,0.14)` |
| `cyan` | 出行、天气、状态监控 | `#0284C7` / `#38BDF8` | `rgba(2,132,199,0.10)` / `rgba(56,189,248,0.14)` |
| `slate` | 系统工具、调试辅助 | `#475569` / `#94A3B8` | `rgba(71,85,105,0.10)` / `rgba(148,163,184,0.14)` |

---

## 3. 排版与字体规范（Typography）

### 3.1 字体栈

- **界面无衬线字体（`--font-sans`）**：`"Geist", "Inter", "PingFang SC", "HarmonyOS Sans SC", "Microsoft YaHei UI", system-ui, sans-serif`（全局启用 `font-feature-settings: "cv02", "cv03", "cv04", "cv11"`）。
- **等宽数据与代码字体（`--font-mono`）**：`"Geist Mono", "JetBrains Mono", ui-monospace, SFMono-Regular, monospace`。

### 3.2 字重与字阶铁律

1. **三档克制字重**：全平台仅允许使用 **`400` (`font-normal`)**、**`500` (`font-medium`)** 与 **`600` (`font-semibold`)**。**禁止使用 `700+` (`font-bold` / `font-extrabold`)**，避免中文笔画粘连发糊。
2. **最小字号底线**：任何可见文案、徽标及图表标签不得小于 **`12px` (`text-xs`)**。
3. **等宽数字对齐（强制）**：所有金额（如 `¥ 106.67`）、票数、评论计数、时间戳与房间门牌编码（如 `RM-ABC`）必须添加 `tabular-nums` 类，防止数值动态变化时引发水平抖动。

| 层级角色 | Tailwind 类名 | 像素尺寸 / 行高 | 字重 | 字距（Tracking） |
| --- | --- | --- | --- | --- |
| 页面主标题 / 核心数值结果 | `text-xl font-semibold` | `20px / 28px` | `600` | `-0.022em` |
| 大堂分区标题 | `text-lg font-semibold` | `18px / 26px` | `600` | `-0.020em` |
| 卡片标题 / 导航顶栏标题 | `text-sm font-semibold` | `14px / 20px` | `600` | `-0.012em` |
| 常规正文 / 输入框文本 | `text-sm font-normal` | `14px / 22px` | `400` | `0` |
| 按钮文案 / 侧栏菜单项 | `text-xs font-medium` | `12px ~ 13px / 18px` | `500` | `0` |
| 辅助元信息 / 门牌编号 | `text-xs font-normal` | `12px / 16px` | `400` | `0`（门牌号用 `font-mono`） |

---

## 4. 4pt 间距栅格与嵌套圆角体系

### 4.1 4pt 空间节奏

所有外边距、内边距与网格间隙严格取 `4px` 的整数倍：
- **组件内紧凑间距**：`4px` (`gap-1`)、`6px` (`gap-1.5`)、`8px` (`gap-2`)
- **卡片内部标准内边距**：移动端 `16px` (`p-4`)，桌面端重点工作卡片 `20px ~ 24px` (`p-5` / `p-6`)
- **卡片网格间距**：`14px ~ 16px` (`gap-3.5` / `gap-4`)
- **主工作区外围留白**：移动端 `16px` (`p-4`)，桌面端 `24px` (`p-6`)

### 4.2 嵌套圆角对齐规则

当圆角容器嵌套子控件时，必须遵循同心曲率协调关系：

$$R_{\text{outer}} \approx R_{\text{inner}} + P_{\text{padding}}$$

| 组件层级 | 标准圆角值 | 对应语义 Token |
| --- | --- | --- |
| 模态弹窗 / 底部抽屉面板 | `16px` | `rounded-2xl` |
| 大堂小程序卡片 / 业务主面板 | `12px` | `rounded-xl` |
| `40x40px` 小程序图标容器 | `10px` | `rounded-lg` |
| 标准按钮 / 输入框 / 下拉菜单 | `8px` | `rounded-md` |
| 门牌编号 / 状态小徽章 | `6px` | `rounded-sm` |
| 宿主右上角胶囊栏 / 表态胶囊按钮 | `9999px` | `rounded-full` |

---

## 5. 纯 SVG 矢量图标工程规范（Iconography）

### 5.1 标准库与自定义绘制参数

1. **首选现成图标库**：直接从 `lucide-react` 按需导入标准矢量图标组件。
2. **自定义 SVG 严格规格**（用于小程序专属标识或特定业务图形）：
   - **画布视口**：固定 `viewBox="0 0 24 24"`。
   - **光学安全区**：图形主体严格控制在中央 `20x20` 区域内（四周各保留 `2px` 呼吸边距，防止裁切或视觉偏大）。
   - **描边属性**：`fill="none"`、`stroke="currentColor"`、`stroke-width="1.75"`、`stroke-linecap="round"`、`stroke-linejoin="round"`。
   - **颜色继承**：SVG 内部严禁硬编码 `#000000` 或 `#FFFFFF`，必须通过 `currentColor` 自动跟随父容器亮暗主题色。

```tsx
// 合规自定义小程序图标组件示例（24x24 画布 + 1.75px 圆角描边）
export function UtensilsMiniAppIcon({ size = 20, className }: { size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M3 2v7c0 1.1.9 2 2 2h4a2 2 0 0 0 2-2V2" />
      <path d="M7 2v20" />
      <path d="M21 15V2a5 5 0 0 0-5 5v6c0 1.1.9 2 2 2h3Zm0 0v7" />
    </svg>
  );
}
```

### 5.2 图标尺寸阶梯

| 使用场景 | 图标尺寸 | 外层容器 / 触控要求 |
| --- | --- | --- |
| 表态胶囊徽章 / 门牌旁状态小图标 | `13px ~ 14px` | 胶囊高度 `28px` |
| 宿主 `32px` 胶囊内操作图标 / 常规按钮左图标 | `14px ~ 15px` | 按钮高度 `36px ~ 40px` |
| 桌面端左侧导航栏菜单图标 | `16px` | 菜单行高 `36px` |
| 移动端底部 TabBar 导航图标 | `18px` | Tab 项总触控高度 `>= 46px` |
| 大堂卡片 `40x40` 应用图标容器内主图形 | `20px` | 容器固定 `40x40px`，圆角 `10px` |
| 空状态 / 错误边界引导主图形 | `24px` | 置于 `48x48px` 次级表面圆形或圆角容器中 |

### 5.3 平台标准互动表态枚举（Reactions）

为彻底杜绝数据库存入五花八门的 Emoji，通用社交互动底座采用 **4 项固定语义枚举键**，前端统一映射为 `lucide-react` 纯 SVG 图标（激活态叠加 `--accent` 描边与 `12%` 着色底）：

| 枚举键值 (`reactionType`) | 中文语义标签 | 对应 `lucide-react` 组件 |
| --- | --- | --- |
| `flame` | 热门 / 高频在用 | `<Flame />` |
| `sparkles` | 有创意 / 脑洞赞 | `<Sparkles />` |
| `thumb_up` | 实用 / 靠谱 | `<ThumbsUp />` |
| `heart` | 喜欢 | `<Heart />` |

---

## 6. 响应式壳层与 32px 宿主胶囊容器规范

### 6.1 跨端响应式断点布局

| 视口断点 | 终端形态 | 宿主大堂布局结构 | 通用互动抽屉弹出方向 |
| --- | --- | --- | --- |
| `< 768px` | 手机竖屏 / PWA | 顶部品牌栏（`52px`）+ 单列卡片流 + 底部三栏固定 TabBar（含底部安全区） | **底部弹出抽屉**（`Drawer`，最大高度 `80dvh`，支持手势下拉关闭） |
| `768px ~ 1023px` | 平板 / 窄桌面窗口 | 左侧导航栏（`224px`）+ 双列卡片网格（动态流并入顶部切换页签） | **右侧滑出抽屉**（`Sheet`，宽度 `320px`） |
| `>= 1024px` | 桌面宽屏 | 左侧导航栏（`224px`）+ 双/三列自适应卡片主舞台 + 右侧最近共创动态栏（`256px`） | **右侧滑出抽屉**（`Sheet`，宽度 `320px`） |

### 6.2 触控热区标准（Touch Ergonomics）

遵循 Apple HIG 规范：
- 移动端所有独立可交互元素（底部导航项、筛选按钮、步进加减器、列表开关）的实际点击热区不得小于 **`44x44px`**；视觉尺寸较小的图标按钮（如卡片右上角 `28x28px` 收藏书签）必须通过透明内边距扩展点击区并阻止冒泡（`e.stopPropagation()`）。
- 相邻两个可点击按钮的间距至少保持 **`8px`**（胶囊内部以垂直细分隔线物理隔离的按钮组除外）。

### 6.3 小程序运行容器与 `32px` 标准宿主胶囊栏

用户点击任意小程序进入 `/app/:slug` 时，统一由 `<MiniAppHostContainer>` 托管渲染：

#### 胶囊栏固定几何参数
- **外框尺寸**：高度严格固定 **`32px`**，`border-radius: 9999px`，左右内边距 `4px`，阴影采用 `var(--shadow-capsule)`。
- **三段式固定槽位**（从左至右，中间以 `1px x 14px` 垂直细线分隔）：
  1. **互动抽屉触发按钮**：`MessageCircle` SVG（`14px`）+ 评论总数（`tabular-nums`），点击展开/收起当前小程序的评论与表态抽屉；
  2. **常用收藏切换按钮**：`Bookmark` SVG（`14px`，已收藏时填充为实心并着色 `--accent`）；
  3. **关闭返回按钮**：`X` SVG（`15px`）+ 桌面端显示“大堂”短标签，点击返回大堂（若从动态流深链进入，优先回退至来源视图）。

#### 两种容器显示模式（由小程序 `manifest.json` 声明）

| 容器模式 | `displayMode` 值 | 宿主渲染行为 | 适用小程序场景 |
| --- | --- | --- | --- |
| **标准顶栏模式（默认）** | `'standard'` | 宿主自动渲染 `52px` 粘性毛玻璃顶栏（左侧显示该小程序 SVG 图标、名称与 `RM-xxx` 门牌徽标，右侧固定 `32px` 胶囊）；下方 `<main>` 为小程序提供标准内边距画布 | 90% 的工具、表单、投票、抽签、账本、清单类创意（作者无需写任何顶栏代码） |
| **全屏沉浸模式** | `'immersive'` | 隐藏宿主顶栏，小程序画布占满 `100%` 视口；`32px` 半透明毛玻璃胶囊以 `position: fixed` 悬浮于右上角（`top: calc(env(safe-area-inset-top) + 10px); right: 16px; z-index: 40`），同时向小程序根节点注入 CSS 变量 `--dh-capsule-safe-top` 与 `--dh-capsule-safe-right`（分别在安全区基础上增加 52px 和 148px） | 白板涂鸦、地图、全屏可视化看板、互动小游戏（小程序右上角自有按钮读取上述 CSS 变量即可精准避让胶囊） |

---

### 6.4 插件内容边界

大厅只绘制清单指定的白名单图标或有限的 `iconPaths` 路径，不接受 HTML 或内嵌事件。两种模式共用宿主绘制的胶囊与社交抽屉。沙盒标识常驻，禁用收藏，关闭时回到大堂。沉浸模式用 `--dh-capsule-safe-top` 和 `--dh-capsule-safe-right` 避让胶囊。房间内浮层的 Portal 留在子帧 document 内。使用宿主主题令牌和完整 Tailwind 类名，亮暗变化由端口同步。图标具名导入，描边 1.75，正文建议 14px，字重上限 600。

## 7. 表单控件、状态反馈与动效准则

1. **消除丑陋浏览器原生控件外观**：
   - 所有数值输入框（`<input type="number">`）必须在全局 CSS 中隐藏浏览器原生上下微调小箭头，需要步进调节时统一使用 `@daydream/ui` 提供的左右独立 `Minus / Plus` SVG 步进按钮组件。
   - 原生复选框、下拉框与日期选择器统一使用 `@daydream/ui` 的 `Checkbox`、`Select`、`Switch` 与 `Popover` 组件替代。
2. **加载、空状态与错误处理**：
   - **加载态**：优先采用与目标卡片等高的 `Skeleton` 脉冲骨架屏，禁止全屏遮罩大转圈阻塞右上角返回胶囊。
   - **空状态**：空列表卡片需包含 `24px` 语义 SVG 图标、一句明确现状说明（如“还没有候选餐厅”）及直接行动按钮（如“添加第一家店”），不写空洞抱歉文案。
   - **乐观回显**：点赞表态、收藏切换与评论发送采用 TanStack Query 乐观更新（点击后 `<16ms` 立即切换视觉激活态，后台请求失败时回滚并弹出 `Sonner` 轻量提示）。
3. **动效克制原则**：
   - 严禁在大堂卡片列表上堆砌逐个延迟上浮入场动画（Staggered Fade-Up）。
   - 仅保留响应用户操作的直接物理反馈：按钮按下微缩放 `scale(0.985)`（`100ms`）、卡片悬停阴影过渡（`160ms ease`）、互动抽屉滑入滑出（`200ms cubic-bezier(0.32, 0.72, 0, 1)`），并全局尊重 `@media (prefers-reduced-motion: reduce)`。
