# 白日梦酒店文档导航

[仓库首页](../README.md) · [贡献指南](../CONTRIBUTING.md) · [版本规则](../platform/versions.md) · [发布与下载](releases.md)

第一次使用时，先选产品和入口。开发梦境可以在独立目录安装 SDK。修改酒店、原生客户端或网站时，再按[平台指南](../platform/README.md)准备仓库与测试环境。

## 使用客户端

| 我要做什么 | 从这里开始 |
| --- | --- |
| 安装产品或核对渠道 | [客户端与安装包](../platform/README.md#原生客户端) · [包与签名](../platform/versions.md#产物与签名核验) |
| 连接酒店、接受邀请 | [连接与登录](../README.md#连接酒店) · [生成和使用 Base64 邀请](../platform/connection-invites.md) |
| 选择登录方式、核对本次权限 | [登录与授权](../platform/identity.md) · [Web 独立确认](../platform/web-container/README.md#登录与撤回) |
| 找梦境、用分栏或快捷方式 | [大厅与收藏](../platform/client-surfaces.md) · [宿主窗口和快捷方式](../platform/README.md#宿主窗口和快捷方式) |
| 判断离线限制或设备要求 | [离线运行](../platform/README.md#离线运行) · [设备验证](../platform/sdk/verification.md) · [加密会话与附件](../platform/README.md#加密会话与附件) |

## 开发梦境

| 我要做什么 | 建议阅读顺序 |
| --- | --- |
| 新建项目，预览并运行 | [SDK 入门](../platform/sdk/README.md) → [独立基础模板](../platform/templates/README.md) → [造梦空间工具](../platform/sdk/studio.md) |
| 确认调用在哪一端执行 | [业务请求与身份核验](../platform/sdk/business.md) → [设备计算](../platform/sdk/compute.md) 或 [云函数](../platform/functions.md) |
| 选择数据存放位置和共享范围 | [酒店受管数据及四档权限](../platform/records.md) → [旅者端缓存](../platform/sdk/record-cache.md) → [附件读取授权](../platform/sdk/attachment-access.md) |
| 请求设备、通知和后台权限 | [媒体采集](../platform/sdk/capture.md) · [定位](../platform/sdk/location.md) · [通知](../platform/sdk/push.md) · [后台运行](../platform/sdk/background.md) |
| 准备源码、构建和上架 | [梦境身份与跨酒店导入](../platform/dream-identity.md) → [Git 来源与 Forgejo](../platform/forgejo.md) → [独立构建与签名](../platform/builder.md) |
| 编译 Rust 模块 | 按运行位置选用[造梦者的 Windows 工具包](../platform/rust-node/Windows.md)或[独立编译节点](../platform/rust-node/README.md) |

本仓库维护 SDK 与基础模板，两者[独立编号](../platform/templates/release.json)。教学案例与完整示范项目另设示例仓库，正式梦境按应用独立维护。平台的协议测试样本只用于验证实现。

## 部署与运维

- 搭建测试酒店，默认使用 [Docker Compose](../platform/compose/README.md)，也可选 [Linux 原生部署与回退](../platform/transfer/deploy/README.md)。另查[身份接入](../platform/identity.md)与[附件存储](../platform/storage.md)。
- 开放网站，先决定[酒店本地后端的运行位置及站点准入范围](../platform/web-container/README.md)，再按产品选择网站包和登录方式。
- 管理服务，分别核对[身份管理](../platform/identity-management.md)、[策略与额度](../platform/src/control/README.md)和[通知服务](../platform/src/push/README.md)。

| 需要维护或恢复的对象 | 操作入口 |
| --- | --- |
| 单个梦境的业务数据与版本 | [造梦空间的数据导入、预演与发布](../platform/src/studio_data/README.md) |
| 同一酒店的记录和部分旅者资料 | [内部备份和回档](../platform/src/recovery/README.md)，保留当前授权、设备信任和审计 |
| 跨主机的整套酒店服务与数据 | [同版异机备份与接管](../platform/transfer/README.md)，先核对构建、运行环境及备份范围 |

## 修改平台

- 准备[本地构建与测试身份](../platform/README.md#从源码构建)。界面入口见 [main.tsx](../apps/web/v2/main.tsx)。
- 按[设计与交互规范](01-ui-design-system.md)和[多端调试指南](../apps/web/v2/EnvironmentPreview.md)复查三款产品。
- 按[贡献指南](../CONTRIBUTING.md)、[验收场景与性能预算](../platform/acceptance.md)和 [CI 说明](../platform/ci.md)记录已验证范围。
