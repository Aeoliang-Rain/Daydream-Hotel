# 白日梦酒店发布流程

当前公开预览版为 [0.3.1-preview](https://github.com/Aeoliang-Rain/Daydream-Hotel/releases/tag/0.3.1-preview)，对应提交 `760d57cd20118f0cdfd21dab069ea305133937380122ce16947cb1cc680ba34e`。原有 21 件附件仍从该页面下载，其中包含 20 件文件和 `SHA256SUMS`。该清单 SHA-256 为 `4562c99f25bd7121c45f3ad9ea89472a5a299e936e10968ea69467f454a4d5c8`。先比对清单的摘要，再核对下载文件。

本版适用于隔离测试酒店、测试账号和可丢弃的数据。Linux 后端与 Web 配套部署，默认使用 [Docker Compose](../platform/compose/README.md)，也支持 [Linux 原生部署](../platform/transfer/deploy/README.md)。Windows 每个产品在 EXE 和 MSI 中选择一种，并核对文件摘要。Android 安装前核对旅者或后台的包名、版本码和预览通道证书。具体说明见已有附件 `README-0.3.1-preview.md`。

## 渠道与版本

| 用途 | 入口 | 如何使用 |
| --- | --- | --- |
| development 开发候选 | 合入同仓 `dev` 后自动触发 Development。需要完整制品时，按 [CI 说明](../platform/ci.md) 在同一完整 SHA 上手动运行 Compatibility 和 Desktop | 对应后端通道 `development`。隔离部署选 `--channel development --candidate`，按需使用同批的 Web 预览包 |
| preview 公开预发布 | 从已核验的 `dev` 同一提交选取预览原件，完成预览签验后由维护者建 GitHub 预发布 | 使用无 `v` 前缀的标签，如 `0.3.1-preview`、`0.3.1-preview.2`，保留此前标签和附件。新批构建号依然递增 |
| stable 正式发布 | 同仓 `dev` 经审查和验证合入受保护的 `main`，以最终合入 SHA 的 `main` push 构建为输入 | 由获授权维护者依既有审批创建受保护的 `vX.Y.Z` 标签，并在 `release-signing` 授权签发 |

软件版、安装构建号、SDK 和通信协议各自编号。软件 `0.3.1` 与预览 `0.3.1-preview` 配套的 SDK 是 `0.5.1`。桌面工作流的构建号用于 Windows 预览安装排序和 Android `versionCode`。`0.3.1-preview.2` 是另一批预发布的 Git 标签示例，包内版本、构建号和证书以该批实际构建为准。版本变更时对照 [版本规则](../platform/versions.md) 调整构建与验收。

## 准备下一批预发布

1. 固定 `dev` 完整 SHA。按 [CI08 取证流程](../platform/ci.md#ci08-取证和本地核对) 核对 Development 及同一修订的 Compatibility、Desktop 运行，并核对原始 ZIP、内部清单、候选身份和构建号。Windows 和 Android 取同一次 Desktop 运行的同一次尝试。记录已完成的运行、验收范围和仍待验证的组合。
2. 从原包选取三产品的六份 Windows 预览安装器、两份 ARM64 预览 APK、开发通道 Linux 后端、部署工具和三份 Web 预览包，以及独立编号的 SDK 工具。检查 Windows 的通道、升级家族及安装版本。Android 由既有授权签发者使用原预览通道身份签名，分别核对两个应用的包名、版本码、签名证书和已签文件摘要。Windows 继续按实际未签名状态说明；稳定版、模拟器、旧工程安装器和测试凭据应留在各自的验收资料中。
3. 在独立目录整理已核验的平铺源件，包含 8 份客户端、5 份服务器与 Web 文件、4 份 SDK 与开发工具、`LICENSE`、`THIRD-PARTY-NOTICES.txt`、`README-0.3.1-preview.md` 以及覆盖这 20 件的 `SHA256SUMS`。保留原名。先由维护者独立取得并核对该清单 SHA-256，再将其作为 `--pin` 交给离线准备工具。
4. 针对当前软件和 SDK 版本组合，从仓库根目录运行下面命令。目标目录应尚未存在。

```text
python -I -B platform/release/prepare_preview.py --source <已核验的21件目录> --pin <清单的独立SHA256> --out <新目录>
```

工具从 [release.json](../platform/release.json) 分别读取软件、预览和 SDK 版本，依命名约定核对输入清单，并比对服务器与 Web 制品内的提交、产品和通道。签发、验签和候选来源核准均由前置流程完成。升版时复查实际制品的命名和支持的平台，更新相应测试夹具，再运行 `python -I -B platform/release/test_prepare_preview.py`。

| 输出 | 内容及核对方式 |
| --- | --- |
| 8 个客户端附件 | 用 `Daydream-Hotel`、`Daydream-Studio`、`Daydream-Admin` 命名，按产品和平台保留原文件字节 |
| `Daydream-Server-0.3.1-preview-linux-x64.tar.gz` | Linux development 后端、部署工具、三份 Web 预览压缩包，均保留原名。附服务器说明、许可与内层 `SHA256SUMS` |
| `Daydream-SDK-0.5.1.zip` | JavaScript SDK、示例包、Linux Rust 节点、Windows Studio Rust 工具，附说明、许可与内层 `SHA256SUMS`。使用客户端无需下载 |
| `SHA256SUMS` | 覆盖前述 10 件附件。命令输出还给出该清单及两份内层清单的 SHA-256 |

下一批采用上述 11 件附件时，维护者建立指向经核验提交的新预发布标签，核对候选、附件名单、安装版本和回退提示，再发布 GitHub 预发布。页面正文单独载明外层清单的 SHA-256。服务器下载解包后，用输出的 `server_pin` 校验内层清单，按 [Linux 部署指南](../platform/transfer/deploy/README.md) 选择 `development` 和 `--candidate`。原先的 21 件预览附件保持可查。

## 正式签发

先完成 [受保护分支的合入检查](../platform/ci.md#合入前)，并确认 `main` 最终 SHA 的 Windows 和 Android 成功运行来自同一次 Desktop 尝试。正式审批记录按现行 [产物与签名核验](../platform/versions.md#产物与签名核验) 绑定受保护的提交、运行和产物摘要。由获授权维护者创建 `vX.Y.Z` 标签并审批 [Desktop release](../.github/workflows/desktop-release.yml)。该流程只给稳定版 APK 签名，用户分发的 Windows 安装器继续核对原件摘要。

签发后重新核对证书、文件名、原字节保持情况和最终 `SHA256SUMS`，按审定的附件清单发布。正式发布与生产部署分别核准，生产升级另按实际身份服务、数据和恢复流程验收。
