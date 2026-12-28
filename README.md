# 白日梦酒店 · Daydream Hotel

白日梦酒店是一个可自托管的跨平台小程序平台。这里把小程序称为「梦境」。旅者可以在同一家酒店里读书、写笔记、听音频，造梦者可以开发和发布梦境，管理员负责运营自己的酒店实例。

[下载 0.3.1-preview](https://github.com/Aeoliang-Rain/Daydream-Hotel/releases/tag/0.3.1-preview) · [开发梦境](platform/sdk/README.md) · [自建酒店](platform/compose/README.md) · [参与贡献](CONTRIBUTING.md) · [文档导航](docs/README.md)

> 当前公开预览为 **0.3.1-preview**。**0.3.1** 是稳定通道的候选版本。两个通道均供隔离测试，尚未批准用于生产安装。下载前请查看[版本与发布说明](docs/releases.md)。

| 产品 | 适合谁 | 可以做什么 | 客户端 |
| --- | --- | --- | --- |
| 白日梦酒店 · `traveler` | 旅者 | 在「梦境大厅」发现梦境，查看权限，在「我的美梦」整理收藏 | Web、Windows、Android |
| 造梦空间 · `studio` | 造梦者 | 调试本地项目、提交构建、管理版本和上架 | Web、Windows |
| 白日梦酒店后台 · `admin` | 酒店管理员 | 管理成员、审核梦境、配置协议和恢复点 | Web、Windows、Android |

## 体验预览版

1. 向管理员获取测试酒店地址。浏览器用户直接打开对应的 Web 入口。安装客户端时，请从预览版下载页获取 Windows x64 的 EXE 或 MSI，或 Android ARM64 的 APK，按发布说明核对文件摘要。
2. 以旅者身份登录，进入「梦境大厅」。如果酒店已上架「旅者手册」，打开详情查看权限，确认后即可阅读。能否离线使用取决于梦境要求和酒店策略。
3. 升级时保持产品、通道和安装格式一致。从历史编号跨代安装前，请先备份并确认本地数据可恢复，再手动卸载旧版。见[旧编号对照](platform/versions.md#旧编号对照)。

[登录预设](platform/identity.md)把账号保留方式和权限放在一起确认。可选个人、临时、无痕、脚本（含 AI）或自定义，高风险操作和隐私读取默认关闭。

## 开发梦境

从[旅者手册](platform/examples/manual)看章节导航，从[随行笔记](platform/examples/notes)看本地状态与记录修订。打开造梦空间的「梦境调试」，选择示例中的 `dream.json` 和 `dream.lock.json`，查看运行结果与调试事件。

- 需要权限的请求由梦境的本地层发起，宿主按实际环境和授权逐次检查。参见[请求路径与权限](platform/acceptance.md)和[云函数示例](platform/functions.md)。
- [SDK 快速入门](platform/sdk/README.md) · [教学示例](platform/examples/README.md) · [构建与发布](platform/builder.md)
- 当前 SDK 为 **0.5.1**。默认支持通信协议 **5** 和书库协议 **4**，两种清单的格式版本均为 **1**。软件和 SDK 独立编号，兼容范围见[版本对照](platform/versions.md)。

## 自建测试酒店

默认使用 [Docker Compose](platform/compose/README.md) 部署。准备 Python 3.11 以上和支持 Linux 容器的 Docker，在仓库根目录运行以下命令。仅在新建隔离测试酒店时执行第二行初始化。

```sh
python -I -B platform/compose/prepare.py --download-preview --candidate
docker compose run --rm --no-deps init
docker compose up -d --wait --wait-timeout 180
python -I -B platform/compose/verify.py
```

按[第一次登录](platform/compose/README.md#第一次登录)核对本机证书，开通首名管理员并在 24 小时内保管初始口令。已有实例也可继续使用 [Linux 原生部署与回退](platform/transfer/deploy/README.md)。两条路径的候选包均仅供隔离测试。请核对[身份与登录](platform/identity.md)、[附件存储](platform/storage.md)和[验收范围](platform/acceptance.md)。如需启用云端私有资源自动同步，请查阅身份网关文档中的同步密钥配置。协议 5 的 MLS 会话机制详见[平台说明](platform/README.md#031-标准-mlsrfc-9420控制面)。

## 修改平台界面

使用 Node.js 24 和 pnpm 12.26.0，在仓库根目录运行以下命令。

```sh
pnpm install --frozen-lockfile
pnpm dev
```

打开终端显示的本地地址。默认界面是旅者，启动前可将环境变量 `VITE_PRODUCT` 设为 `studio` 或 `admin`。该命令仅启动 [Web 界面开发服务](apps/web/v2/vite.config.mjs)。登录和联调还需上面的酒店环境。提交修改前请阅读[贡献与验证指南](CONTRIBUTING.md)。

## 现行工程与旧版兼容

现行实现位于 [platform](platform/README.md) 和 [apps/web/v2](apps/web/v2)。旧版的 [Web 宿主](apps/web/src)、[API](apps/api)、[小程序工具链](docs/03-miniapp-developer-guide.md)与[部署说明](docs/deployment.md)保留用于兼容回归和历史查阅。根目录的 `pnpm build` 走旧版兼容路径，`pnpm build:release` 默认关闭。旧版 `docker-compose.legacy.yml` 和 `docker-compose.dev.yml` 的基础服务使用显式的 `legacy-compatibility` 配置，Forge 组件另有开关。

## 源码与许可

平台、API 和 Web 按 [AGPL-3.0-only](LICENSE) 分发。现行 [TypeScript SDK](platform/sdk/LICENSE) 与 [Rust SDK](platform/sdk-rust/LICENSE)、旧版 [contracts](packages/contracts/LICENSE)、[SDK](packages/sdk/LICENSE)、[UI](packages/ui/LICENSE) 和[小程序模板](templates/miniapp-starter/LICENSE)各自采用 MIT 许可。第三方组件见[第三方声明](THIRD-PARTY-NOTICES.txt)。

可从[公开仓库](https://github.com/Aeoliang-Rain/Daydream-Hotel)浏览源码，或在运行实例的「关于与源码」中获取对应版本的源码归档和摘要。
