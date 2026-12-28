# Daydream Hotel

白日梦酒店是可自托管的跨平台创意小程序平台。现行开发与集成测试从 [`platform/README.md`](platform/README.md) 开始。软件 **0.3.1** 和预览 **0.3.1-preview** 均为隔离测试候选，尚未批准用于生产安装。

## 本地开发

- 仅开发界面时，在仓库根目录安装依赖（`pnpm install --frozen-lockfile`）后运行 `pnpm dev`。该命令使用 [v2 的 Vite 配置](apps/web/v2/vite.config.mjs)，默认启动旅者界面的开发服务。可用 `VITE_PRODUCT` 选择 `traveler`、`studio` 或 `admin`。
- 界面开发服务不会启动酒店、客户端后端、身份服务或数据库。需要登录或联调时，请按[平台说明](platform/README.md)准备对应的隔离环境。验证范围见[验收说明](platform/acceptance.md)，提交要求见[贡献指南](CONTRIBUTING.md)。
- 开发梦境请参考 [SDK 0.5.1](platform/sdk/package.json) 和[教学示例](platform/examples/README.md)。SDK 包与软件独立编号。默认启用通信协议 **5** 和书库协议 **4**，清单格式为 **1**。兼容范围见[版本对照](platform/versions.md)。
- 跨编号安装请先备份本地数据，再手动卸载旧版。历史发布保留原始安装包与校验文件。

## 0.3.1 核心更新

- 零权限代理边界：凡需权限的梦境请求须经梦境本地后端（`local` 层）发起，禁止 `frontend → cloud` 直连。
- 5 项合一登录预设：账号保留方式与权限清单合为“个人 / 临时 / 无痕 / 脚本（含 AI）/ 自定义”，高风险与隐私默认关闭，本地取消原子回滚云端会话。
- 标准端到端加密与自动同步加密：接入 RFC 9420 MLS（`mls-rs 0.58.2`）控制面与单对象同步密钥轮换，并支持可选 Argon2id 密码再加密。

## 旧版架构与兼容测试

旧版工程由独立 Web 宿主、API 和 PostgreSQL 数据库组成，使用 OIDC 登录，支持关闭、受邀和公开注册。旧版小程序工具链与测试资料保留用于兼容回归。

根目录 `pnpm build` 保留用于兼容回归。旧发布入口 `pnpm build:release` 默认关闭，运行时会提示查阅平台说明。旧版 Compose 基础服务仅在显式选择 `legacy-compatibility` 配置时启用，Forge 组件保留各自的显式开关。

历史资料包括[旧版架构](docs/00-architecture-and-tech-stack.md)、[旧接口与数据库](docs/02-api-and-database-spec.md)、[小程序 SDK 3.1 指南](docs/03-miniapp-developer-guide.md)、[旧版部署说明](docs/deployment.md)和[旧版运行与恢复指南](docs/operations.md)。其中的开发种子、部署参数与发布步骤仅供追溯，不能用于 0.3.1 上线。

## 文档和许可

- [设计系统](docs/01-ui-design-system.md)、[贡献与验证](CONTRIBUTING.md)、[小程序模板许可](templates/miniapp-starter/LICENSE)
- 平台、API、Web 使用 [AGPL-3.0-only](LICENSE)。contracts、sdk、ui、miniapp-starter 分别以各目录的 MIT 许可分发。第三方依赖保留各自声明。
- 在运行实例打开“关于与源码”可获取当前版本对应的源码归档和摘要。

[公开源码仓库](https://github.com/Aeoliang-Rain/Daydream-Hotel)
