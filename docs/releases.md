# 白日梦酒店的发布与下载

[发布页](https://github.com/Aeoliang-Rain/Daydream-Hotel/releases)列出已公开的版本、附件和说明。仓库中的[软件与 SDK 版本](../platform/release.json)、[基础模板版本](../platform/templates/release.json)属于构建输入。构建成功、公开预发布、正式签发和实际部署分别确认。

## 下载前核对

1. 核对发布来源、标签、目标平台和通道。从独立可信渠道确认外层 `SHA256SUMS` 的 SHA-256，再用清单核对下载文件。摘要缺失或不符时停止使用。
2. Windows x64 按产品选择 EXE 或 MSI。CI 原件未签名，核对文件摘要。Android ARM64 只安装经本通道签发并验签的 APK，核对包名、签名证书和 `versionCode`。模拟器包和带测试证书的程序仅用于隔离验证。
3. 自建实例另取服务器包。造梦者按需取开发工具和基础模板。核对服务器与开发工具各自的内层清单，再按对应包内的说明操作。候选产物仅供隔离测试。默认使用 [Docker Compose](../platform/compose/README.md) 时，还需下载同一预发布标签对应的源码。把服务器包解压目录作为 `--source`，将服务器内层清单的 SHA-256 用作 `--pin`。也可选择 [Linux 原生部署](../platform/transfer/deploy/README.md)。

## 通道与提交

| 通道 | 构建输入 | 用途 |
| --- | --- | --- |
| `development` | 同仓 `dev` 推送做轻量检查。指定完整提交手动运行 [ci.yml](../.github/workflows/ci.yml) 和 [desktop-ci.yml](../.github/workflows/desktop-ci.yml) 取得里程碑候选 | 开发通道后端，配同批预览网站和客户端 |
| `preview` | 从同一份已核验的 `dev` 提交选择预览原件，独立签验后由维护者创建预发布 | 标签可用 `0.3.4-preview`、`0.3.4-preview.2` 等形式，批次、安装构建号和实际包内版本分别核对 |
| `stable` | 受保护的 `main` 接收经审查的合入结果，以最终 SHA 的推送构建为输入 | 获授权维护者按审批创建受保护的 `vX.Y.Z` 标签，在 `release-signing` 授权签发 |

软件版、安装构建号、SDK、模板和通信协议分别编号。预发布标签后缀不决定安装顺序。换版时按[版本规则](../platform/versions.md)复查工作流、安装器和候选清单。

## 准备预发布

下面以软件 `0.3.4`、预览 `0.3.4-preview`、SDK `0.7.0` 与模板 `0.1.1` 为例。清单适用于本仓库的[离线准备工具](../platform/release/prepare_preview.py)。已发布批次请查该批实际附件。

1. 固定 `dev` 完整 SHA。按 [CI 取证流程](../platform/ci.md#取证和本地核对)核对轻量检查、平台与原生构建的运行和尝试编号、原始 ZIP、内部清单、候选身份和构建号。Windows 与 Android 均从同一次 Desktop 运行的同一次尝试取件。列明已验与未验范围。
2. 核对 Windows 安装器通道、升级家族和安装版本。由获授权的预览签发者用预览通道密钥签名两份 Android APK，分别验签并记录已签文件摘要。保留 Windows 原件。测试凭据和测试专用包不得进入分发目录。
3. 在独立目录平铺下列 21 个文件，保留原名。另放覆盖全部 21 个文件的 `SHA256SUMS`，共 22 个文件。独立核实清单摘要并设置 `PIN`。设置 `SOURCE` 为此目录，`OUT` 为私有父目录下尚不存在的新目录。

| 类别 | 件数 | 文件 |
| --- | ---: | --- |
| 客户端 | 8 | 三款产品的 Windows x64 预览 EXE 和 MSI，旅者与后台的 Android ARM64 已签预览 APK |
| 服务器 | 5 | Linux x64 开发通道后端、部署工具、三个产品的 Web 预览包 |
| 开发工具 | 4 | `daydream-sdk-0.7.0.tgz`、`daydream-guest-0.7.0.zip`、Linux Rust 节点、Windows 造梦空间 Rust 工具 |
| 基础模板 | 1 | `daydream-templates-0.1.1.zip` |
| 说明和许可 | 3 | `README-0.3.4-preview.md`、`LICENSE`、`THIRD-PARTY-NOTICES.txt` |

在仓库根目录用 Python 3.11 或更高版本执行。

```sh
python -I -B platform/release/prepare_preview.py --source "$SOURCE" --pin "$PIN" --out "$OUT"
```

工具检查文件集合、摘要，以及服务器、部署工具和网站内的构建提交与产品通道。来源审批、签发与验签由前置流程完成。工具输出下列 12 个附件。

| 输出 | 内容 |
| --- | --- |
| 8 个客户端附件 | 按 `Daydream-Hotel`、`Daydream-Studio`、`Daydream-Admin` 和平台命名，保留已核对的文件字节 |
| `Daydream-Server-0.3.4-preview-linux-x64.tar.gz` | 5 个服务器及网站包，附说明、许可和内层 `SHA256SUMS` |
| `Daydream-SDK-0.7.0.zip` | 4 个开发工具包。其中 `daydream-guest` 提供公开 Rust SDK 和文档。附说明、许可和内层 `SHA256SUMS` |
| `Daydream-Templates-0.1.1.zip` | 独立模板包，保留原文件字节 |
| `SHA256SUMS` | 覆盖上述 11 件附件 |

记录命令输出的 `sha256sums`、`server_pin` 和 `sdk_pin`，分别对应外层、服务器内层和 SDK 内层清单。发布前核对附件、目标提交、签名状态、版本与使用限制。服务器包按[默认 Compose 部署](../platform/compose/README.md)或 [Linux 原生部署](../platform/transfer/deploy/README.md)使用 `--channel development --candidate`。换版时同步调整测试输入，运行 `python -I -B platform/release/test_prepare_preview.py`。

## 正式签发

完成[合入检查](../platform/ci.md#合入前)，确认最终 `main` 提交的 Windows 和 Android 构建来自同一次 Desktop 尝试。审批记录按[产物与签名核验](../platform/versions.md#产物与签名核验)绑定受保护的提交、运行和产物摘要。获授权维护者创建正式标签后审批 [Desktop release](../.github/workflows/desktop-release.yml)。

该流程仅给两份稳定版 APK 签名。签发后重新核对包名、证书、Windows 原件摘要及实际分发清单，生成最终 `SHA256SUMS`。实际部署另行核对身份服务、数据保护、恢复演练与部署审批。
