# Daydream Hotel 总体架构与技术选型规范

- **文档编号**：`DH-SPEC-00`
- **版本**：`v1.0.0`
- **适用范围** 可自托管的跨平台创意小程序平台

## 1. 平台边界

阶段 0 支持邀请码注册、Argon2id 口令、WebAuthn Passkey。独立 OIDC 和三态注册策略规划在阶段 1。每个实例独立管理域名、密钥、成员、上传卷和插件。默认构建为普通 Web，PWA 由构建选项开启。HTTP(S) 页面固定使用同源 Cookie，不接受网页注入的原生桥。

## 2. 全栈技术选型清单

所有选型均采用社区成熟稳定、生态资料丰富且对 AI 辅助编码友好的主流开源方案：

### 2.1 前端宿主与小程序层（`apps/web`）

| 领域 | 选定技术 | 版本基线 | 选型理由与职责 |
| --- | --- | --- | --- |
| 核心框架 | **React + TypeScript** | React `^19.0` / TS `^5.7` | 组件生态最完备，以共享接口约束交互模块 |
| 构建与 PWA | Vite 与可选 vite-plugin-pwa | Vite 6 | 默认无 SW 和 source map，独立域可启用 PWA |
| 样式引擎 | **Tailwind CSS** | `^4.0` | 原生支持 `@theme inline` 与 OKLCH 色彩变量，严格执行 4pt 间距栅格 |
| 基础组件体系 | **shadcn/ui**（基于 Radix UI） | 最新源码级集成 | 组件源码直接落仓于 `packages/ui`，无黑盒样式锁定，天然支持无障碍与键盘导航 |
| 矢量图标库 | **`lucide-react` + 自定义标准 SVG** | `^0.470+` | 统一 `24x24` 画布与 `1.75px` 圆角描边；**全平台严禁使用 Emoji 充当图标** |
| 路由管理 | React Router | v7 | 根据服务端清单解析 `/app/:slug`，本地 `?sandbox=1` 单独解析 |
| 服务端状态 | **TanStack Query** | `^5.60+` | 统一管理接口缓存、乐观更新（表态/评论秒回显）、轮询与加载态 |
| 客户端状态 | **Zustand** | `^5.0+` | 极简管理宿主外壳状态（深浅色主题、互动抽屉开关、当前运行小程序上下文） |
| 表单与校验 | **React Hook Form + Zod** | `^7.54+` / `^3.24+` | 前后端共享同一套 Zod Schema，表单输入校验零重复定义 |

### 2.2 后端服务与数据层（`apps/api`）

| 领域 | 选定技术 | 版本基线 | 选型理由与职责 |
| --- | --- | --- | --- |
| 运行时与框架 | **Node.js + Hono** | 工程最低兼容 `Node >= 22`，构建与生产镜像使用 `Node 24` / Hono `^4.7` | 基于 Web Standards API（`Request`/`Response`） |
| 契约与接口文档 | **`@hono/zod-openapi` + `@scalar/hono-api-reference`** | `^0.18+` | 生产默认 `ENABLE_API_DOCS=false`。显式设为 `true` 后才注册 `/api/docs` 和 `/api/openapi.json`，两者都要求有效的成员会话 |
| 认证与会话 | Better Auth 与 Passkey | 1.7.30 | 生产仅 Cookie，口令使用 Argon2id |
| 数据库 | **PostgreSQL** | `17-alpine` | 企业级事务可靠性；利用原生 `JSONB` + `GIN` 索引支撑高性能“小程序免写后台通用存取” |
| ORM 与迁移 | **Drizzle ORM + `drizzle-kit`** | `^0.39+` | SQL 语义透明、零二进制引擎包袱，对 PostgreSQL `JSONB` 操作支持最完善 |
| 文件存储 | **本地持久化卷 + 受控流式鉴权分发**（预留 S3 兼容适配器） | Node Stream / `sharp` | 上传图片通过 `sharp` 自动压缩转 WebP 并剥离敏感 EXIF 定位信息，存放于 Docker 数据卷并通过鉴权接口读取 |

### 2.3 工程化与运维部署层

| 领域 | 选定技术 | 选型理由与职责 |
| --- | --- | --- |
| 包管理与工作区 | **pnpm Workspace + Turborepo** | 磁盘占用低，一键并行启动前后端开发流与增量构建 |
| 代码质量守卫 | **Biome**（或 ESLint + Prettier） | 单工具毫秒级完成格式化与静态检查，可配置自定义规则拦截非法 Emoji 图标与越界引用 |
| 网关与容器 | 宿主机 Nginx 1.23.0 以上与 Docker Engine 28 以上 | TLS、静态分流、双容器离线发布 |
| 原生壳演进（预留） | **Capacitor 7**（移动端）/ **Tauri 2**（桌面端） | 只有受控本地包可启用桥接。缺桥或连接代次不匹配时锁定 |

---

## 3. 运行边界

```text
Web / PWA 宿主
  ├─ 登录与大堂 → 受信传输 → Hono → PostgreSQL 17 / 上传卷
  ├─ 正式房间 → 清单 → 单包校验 → 受控子帧
  └─ 本地房间 → 会话内存 → 用户分区 → 受控子帧
                                      | MessagePort
                                宿主权限与操作分派
```

父页创建子帧前设置 `frame-src 'none'`、`object-src 'none'`、`base-uri 'self'`。初始 `srcdoc` 只含可信引导和 128 位一次性随机数。子帧只开 `allow-scripts allow-forms`。它禁止外连、表单导航、嵌套、Worker 和外部脚本。父页核对当前窗口、空源、实例、登录代次和 5 秒期限，仅移交一次端口。专用端口就绪后才发送校验过的 ESM 和样式，由子帧创建 Blob 加载。重放不会获得端口。第二次加载、异常、离场、换号均销毁实例。

每端口最多 32 个未决请求。双方验证结构和结果，宿主生成路径、请求头、存储键与代次。Guest 只能调用约定操作。原生桥、认证、文件鉴权和网络归宿主。宿主切换身份时作废查询、缓存与在途回调。详见[接口约定](02-api-and-database-spec.md)和[接入指南](03-miniapp-developer-guide.md)。

## 4. 工程目录与发布单元

| 路径 | 职责 |
| --- | --- |
| `apps/web` | 登录、大堂、动态、账户、胶囊、抽屉、子帧容器和延迟加载的 Guest |
| `apps/api` | 认证、通用数据、受控文件、清单与沙盒。数据库变更由迁移管理 |
| `packages/contracts` | 严格清单、指纹、DTO 与端口协议 |
| `packages/sdk` | 公共 Hooks 与独立 `/host` 入口 |
| `packages/ui` | 两侧共用的视觉组件和图标 |
| `miniapps/<slug>` | 可独立删除的纯前端插件，独立依赖和锁文件，排除于根 workspace |
| `dist-plugins` | 不可变 releases 和当前清单，容器内置副本只读 |
| `dist-plugins-pack` | 调试导入，禁止入镜像 |
| `templates/miniapp-starter` | 独立 MIT 许可的插件起点 |
| `data/plugins` | 实例挂载的活动插件目录 |

## 5. 会话与部署

静态资源由 Nginx 提供，API、上传文件及在线文档由服务端鉴权。公开健康探针、对应源码、登录、邀请注册和未登录 Passkey 认证按路径和方法放行。生产网关覆盖代理头并传递会话 Cookie，写操作还需精确匹配 Origin。注销删除数据库会话。详见[部署说明](deployment.md)。

受控本地包需显式启用 VITE_REQUIRE_BRIDGE。SDK 将目标源、头名与 connectionGeneration 绑定。桥在接受请求时原子核对三个值，连接切换或代次不匹配即拒绝，未知状态不转发。此协议用于模拟回归，不提供阶段 0 生产令牌通道。
