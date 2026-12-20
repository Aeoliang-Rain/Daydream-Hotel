# Daydream Hotel

当前开发目标为软件 **0.3.0**、预览 **0.3.0-preview**、SDK **0.5.0**、通信协议 **5** 和清单格式 **1**。当前实现与限制见 [平台说明](platform/README.md) 和 [版本对照](platform/versions.md)。跨编号安装请先备份本地数据，再手动卸载旧版。历史发布保留原始安装包与校验文件。

## 旧版架构与兼容测试

Daydream Hotel 是可自托管的跨平台创意小程序平台。部署者运行独立的 Web 宿主、API 和 PostgreSQL 数据库。成员可使用通用存储、文件和互动接口。新安装的大堂为空，可在本地创建和预览小程序。

本分支通过 OIDC 登录，支持关闭、受邀和公开注册。管理员可在设置中管理邀请及设备恢复。参考[运行与恢复指南](docs/operations.md)和[小程序开发指南](docs/03-miniapp-developer-guide.md)。

## 本地开发

使用 Git SHA-256 工作树、Node.js 24 和 pnpm 12.26.0。在开发机启动 PostgreSQL 17，使用独立开发库。首次运行可通过开发种子创建测试用户。

```sh
pnpm install --frozen-lockfile
docker compose -f docker-compose.dev.yml up -d
pnpm db:migrate
pnpm db:seed
pnpm dev
```

在 http://localhost:5173 登录。开发种子的管理员为 `admin`，默认测试口令为 `daydream-dev-password`。生产禁止种子，按[部署说明](docs/deployment.md)配置首个管理员。用 `pnpm miniapp:new sample-tool` 试用 [MIT 模板](templates/miniapp-starter/LICENSE)。

## 0.3.0 核心更新

- 零权限代理边界：凡需权限的梦境请求须经梦境本地后端（`local` 层）发起，禁止 `frontend → cloud` 直连。
- 5 项合一登录预设：账号保留方式与权限清单合为“个人 / 临时 / 无痕 / 脚本（含 AI）/ 自定义”，高风险与隐私默认关闭，本地取消原子回滚云端会话。
- 标准端到端加密与自动同步加密：接入 RFC 9420 MLS（`mls-rs 0.58.2`）控制面与单对象同步密钥轮换，并支持可选 Argon2id 密码再加密。

## 文档和许可

- [架构](docs/00-architecture-and-tech-stack.md)、[设计系统](docs/01-ui-design-system.md)、[接口与数据库](docs/02-api-and-database-spec.md)
- [插件开发](docs/03-miniapp-developer-guide.md)、[贡献与验证](CONTRIBUTING.md)
- 平台、API、Web 使用 [AGPL-3.0-only](LICENSE)。contracts、sdk、ui、miniapp-starter 分别以各目录的 MIT 许可分发。第三方依赖保留各自声明。
- 在运行实例打开“关于与源码”可获取当前版本对应的源码归档和摘要。

[公开源码仓库](https://github.com/Aeoliang-Rain/Daydream-Hotel)
