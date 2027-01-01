# 白日梦酒店 · Daydream Hotel

白日梦酒店是一个可自托管的跨平台小程序平台。小程序在这里叫「梦境」。同一家酒店里的创作者可以分别发布作品，用旅者端打开彼此的梦境。一个梦境可以单独更新，其他梦境和宿主客户端保持原版本。

[连接酒店](#连接酒店) · [开发梦境](#开发梦境) · [自建酒店](#自建测试酒店) · [参与贡献](CONTRIBUTING.md) · [文档导航](docs/README.md)

| 产品 | 主要用途 | 原生客户端 |
| --- | --- | --- |
| 白日梦酒店 · `traveler` | 在「梦境大厅」发现作品、查看权限，在「我的美梦」整理收藏 | Windows、Android |
| 造梦空间 · `studio` | 调试本地项目、提交构建、管理版本和上架 | Windows |
| 白日梦酒店后台 · `admin` | 管理成员、审核梦境、配置策略和恢复点 | Windows、Android |

三款产品均可按需开放 [Web 版](platform/web-container/README.md)。通用部署默认不开网站。梦境可以只支持部分平台，打开前请查看详情中的设备和窗口要求。

本仓库的[构建版本](platform/release.json)为 `0.3.3`、`0.3.3-preview`。候选包仅供隔离测试。实际发布情况见[发布页](https://github.com/Aeoliang-Rain/Daydream-Hotel/releases)。下载前按[发布说明](docs/releases.md)核对产品、通道、签名和文件摘要。

## 连接酒店

1. 选择对应产品。Windows x64 安装器有 EXE 和 MSI 两种格式，选一种即可。Android ARM64 使用已签名的 APK。浏览器用户打开运营者提供的产品网站。
2. 常规部署下填写酒店服务入口 URL。收到 [Base64 邀请](platform/connection-invites.md)时，可在「使用邀请」中粘贴，核对酒店、代理、请求头和路由 Cookie 后再确认连接。邀请只用于预填，内容可以被任何持有人读出。
3. 按酒店提供的方式登录，核对账号保留方式与本次权限。可选个人、临时、无痕、脚本（含 AI）或自定义。高风险操作和隐私读取默认关闭。未预选的能力仍可在使用时按规则申请。详见[登录与授权](platform/identity.md)。
4. 在旅者端进入「梦境大厅」，选择一个已上架的梦境。核对条款和权限后打开。离线可用性取决于梦境声明、客户端能力、下载状态及酒店策略。

## 开发梦境

按 [SDK 快速入门](platform/sdk/README.md)创建空项目，或单独下载[基础模板](platform/templates/README.md)。`manual` 演示无需权限的计数器，`notes` 使用本地模块，`points` 通过本地业务规则请求云端签到。构建后，在 Windows 造梦空间的「梦境调试」中选择 `dream.json` 和 `dream.lock.json`。准备发布时，按[构建与签名](platform/builder.md)提交固定的源码修订并单独上架。

梦境前端负责交互和展示。梦境本地后端发起业务请求，决定向前端交付的展示内容。宿主属于酒店前端。酒店本地后端查验实际执行的梦境模块，酒店云后端另行核对云端权限和额度。详见[业务请求与身份核验](platform/sdk/business.md)。

当前 SDK 为 `0.7.0`，基础模板为 `0.1.1`，通信协议为 `5`，清单格式为 `daydream.dream/1`。各自的用途见[版本规则](platform/versions.md)。

## 自建测试酒店

默认使用 [Docker Compose](platform/compose/README.md)，也可用 [Linux 原生部署](platform/transfer/deploy/README.md)。两种部署都使用 CI 构建的后端产物。酒店业务服务使用 Rust 和 PostgreSQL，身份服务与可选的 Forgejo 位于私有网络。

准备 Python 3.11 以上、支持 Linux 容器的 Docker Engine 28 以上、BuildKit 和支持 `up --wait` 的 Compose。将同一构建的 Linux x64 后端、按需选取的网站包和原始 `SHA256SUMS` 放入 `incoming`。从独立可信渠道核对清单的 SHA-256，设置 `PIN`，在仓库根目录准备开发通道候选。

```sh
python -I -B platform/compose/prepare.py --source ./incoming --pin "$PIN" --channel development --candidate
```

在项目私有环境文件中设置命令输出的 `DDH_IMAGE`。默认只开放原生客户端和外置登录。如需网站，给准备命令追加对应产品参数，例如 `--web admin`，并在初始化前[选择网站的运行方式和准入范围](platform/compose/README.md#按产品开放-web)。按需选择[公开入口和登录方式](platform/compose/README.md#常规入口与登录)。单域名分流与同机网关回源均为独立选项。

仅在首次创建全新空卷时运行第一行。

```sh
docker compose run --rm --no-deps init
docker compose up -d --wait --wait-timeout 180
python -I -B platform/compose/verify.py
```

按[第一次登录](platform/compose/README.md#第一次登录)核对证书，在首次启动后 24 小时内领取并妥善保存初始口令。管理员发布酒店条款后，另用测试账号完整验证登录、授权和业务操作。参考[附件存储](platform/storage.md)和[验收指南](platform/acceptance.md)。

## 修改平台界面

在仓库根目录使用 Node.js 24 和 pnpm 12.26.0。

```sh
pnpm install --frozen-lockfile
pnpm build:sdk
pnpm dev
```

打开终端显示的地址。默认产品为旅者，也可在启动前将 `VITE_PRODUCT` 设为 `studio` 或 `admin`。`pnpm dev` 仅启动 [Web 开发服务](apps/web/v2/vite.config.mjs)。登录、设备模块及真实业务联调另按[平台构建指南](platform/README.md#从源码构建)准备。

## 源码与许可

平台和 Web 按 [AGPL-3.0-only](LICENSE) 分发。[TypeScript SDK](platform/sdk/LICENSE) 和 [Rust SDK](platform/sdk-rust/LICENSE) 使用 MIT 许可。分发时请保留[第三方声明](THIRD-PARTY-NOTICES.txt)、[字体声明与许可](apps/web/v2/art/fonts/attribution.md)和[身份组件声明](platform/identity/NOTICE.md)。源码见[公开仓库](https://github.com/Aeoliang-Rain/Daydream-Hotel)。
