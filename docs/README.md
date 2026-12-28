# 白日梦酒店文档导航

[仓库首页](../README.md) · [贡献指南](../CONTRIBUTING.md) · [发布记录](releases.md) · [版本与兼容性](../platform/versions.md)

当前开发目标为 **0.3.1** 和 **0.3.1-preview**。两个通道均供隔离测试，尚未批准用于生产安装。初次运行请从[平台说明](../platform/README.md)准备环境。若只改界面，按[仓库首页](../README.md)安装依赖后，在根目录运行 `pnpm dev`。它只启动界面开发服务。登录和联调还需准备对应的客户端后端与测试酒店。

## 先核对版本

| 要核对的内容 | 当前值 | 从哪里确认 |
| --- | --- | --- |
| 软件与预览通道 | `0.3.1`、`0.3.1-preview` | [版本记录](../platform/release.json) |
| 梦境开发包 | `@daydream/sdk` `0.5.1` | [包声明](../platform/sdk/package.json) |
| 默认通信协议 | 梦境 `5`、书库 `4` | [兼容与升级规则](../platform/versions.md) |
| 清单格式 | `daydream.dream/1`、`daydream.library/1` | [示例与清单](../platform/examples/README.md) |

**开发新梦境**时，用 SDK 0.5.1 对接软件 0.3.1。旧资料中的 SDK 3.1 重编号后也叫 SDK 0.3.1，属于旧开发包。清单里的 `sdk` 填协议整数，`sdkVersion` 表示开发包版本。

**升级旧安装包**前，先查[旧编号对照](../platform/versions.md#旧编号对照)。跨编号安装需备份本地数据并确认可以恢复，再手动卸载旧版，安装同平台的新版本。

## 开发与验证

| 我要做什么 | 建议阅读顺序 |
| --- | --- |
| 新建梦境并调试界面 | [SDK 指南](../platform/sdk/README.md) → [教学示例](../platform/examples/README.md) → [React 接入](../platform/sdk/react.md) |
| 选择数据存放位置 | [酒店受管数据与本机状态](../platform/records.md) → [旅者端缓存](../platform/sdk/record-cache.md) → [附件读取授权](../platform/sdk/attachment-access.md) |
| 判断调用在哪一端执行 | [请求路径与权限](../platform/acceptance.md) → [设备联网](../platform/src/network/README.md) 或 [酒店云函数](../platform/functions.md) |
| 准备源码、构建和上架 | [梦境身份与跨酒店导入](../platform/dream-identity.md) → [Git 来源与 Forgejo](../platform/forgejo.md) → [独立构建与签名](../platform/builder.md) |
| 编译 Rust 模块 | 按运行位置选用[造梦者的 Windows 工具包](../platform/rust-node/Windows.md)或[独立编译节点](../platform/rust-node/README.md) |
| 修改旅者、造梦空间或后台 | [多端调试](../apps/web/v2/EnvironmentPreview.md) → [界面设计与交互规范](01-ui-design-system.md) → [实际入口](../apps/web/v2/main.tsx) |
| 准备提交或复验 | [贡献要求](../CONTRIBUTING.md) → [验收范围和性能指标](../platform/acceptance.md) → [开发、里程碑与合入检查](../platform/ci.md) |

## 运维与恢复

- **搭建隔离实例**时，默认使用 [Docker Compose](../platform/compose/README.md)，或选择 [Linux 原生部署与回退](../platform/transfer/deploy/README.md)。另请核对[身份接入](../platform/identity.md)与[附件存储](../platform/storage.md)。
- **调整权限与用量**时，在[策略与额度](../platform/src/control/README.md)中区分酒店级和梦境级设置。通知的[梦境接入](../platform/sdk/push.md)与[服务端部署](../platform/src/push/README.md)各有验收步骤。

| 需要保留或恢复的内容 | 对应流程 |
| --- | --- |
| 单个梦境的业务数据与版本 | [造梦空间的数据迁移与发布](../platform/src/studio_data/README.md) |
| 同一酒店内的记录和部分旅者资料 | [内部备份和回档](../platform/src/recovery/README.md)。权限、设备信任和审计沿用现状 |
| 跨主机的整套酒店服务与数据 | [异机备份与接管](../platform/transfer/README.md)。先核对整包覆盖范围和目标环境 |
| 旧书库升级后的可读性 | [旧书库升级与协议复验](../platform/legacy-verification.md)。协议兼容范围限于已有的格式适配器 |

## 历史资料与兼容回归

下列文件沿用旧路径，便于复查历史提交、既有链接和脚本。根目录 `pnpm build` 用于旧工作区兼容回归。旧宿主的发布命令、镜像和恢复步骤不适用于当前候选。

| 旧资料 | 适用范围 |
| --- | --- |
| [总体架构](00-architecture-and-tech-stack.md) · [接口与数据库](02-api-and-database-spec.md) | 独立 Web 宿主、Hono API、Drizzle 数据模型 |
| [小程序开发者指南](03-miniapp-developer-guide.md) · [旧宿主交互原型](prototypes/ui-design-system-demo.html) | SDK 3.1 的运行容器、调试与发布约定。原型仅演示交互 |
| [小程序数据工具](miniapp-data.md) · [书单声明](examples/reading-list.json) · [两条书目样本](examples/books.jsonl) | 旧版 `miniapp-data` 的导入与升级演练 |
| [自托管部署](deployment.md) · [同域部署](same-origin-deployment.md) · [运行与恢复](operations.md) | 旧版 Compose、网关、迁移与运维记录 |
