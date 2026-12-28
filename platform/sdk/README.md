# 白日梦酒店 SDK 0.5.1

第一次编写梦境，先用 [最小项目](#最小项目) 跑通打包，再按 [功能](#按功能查文档) 选接口。接入宿主、编写客户端或自动化工具时，先核对 [导入入口](#选择导入入口) 与目标平台。

## 最小项目

在独立的空目录放入与平台配套的 `daydream-sdk-0.5.1.tgz`，使用 Node.js 和 npm 运行以下命令。`MyDream` 应为尚未创建的目录。已有项目从 `check` 开始，换成自己的目录名。

```sh
npm install --ignore-scripts ./daydream-sdk-0.5.1.tgz
npx --no-install daydream init MyDream
npx --no-install daydream check MyDream
npx --no-install daydream build MyDream
npx --no-install daydream verify MyDream
```

1. 编辑 `MyDream/manifest.json` 和 `MyDream/frontend/main.ts`。`check` 编译并检查清单与模块，不写发布包。
2. `build` 写入 `dream.json` 和 `dream.lock.json`。`verify` 对照锁文件检查本地包的摘要、SDK 和编译器版本。源文件改动后需要重新构建。
3. 在造梦空间预览，确认授权与资源限制，再按酒店的来源审核、签名和上架流程发布。上述命令只处理本地文件，不能证明已上架或取得运行权限。

需要 Rust 层时，`daydream bind DIRECTORY NEW_OUTPUT_DIRECTORY` 根据清单生成 TypeScript、Rust 绑定和 `actions.json`，输出目录须尚未创建。预编译路径先生成 Wasm，再用 `build` 和 `verify`。允许源码构建的酒店可在**独立项目副本**中运行 `daydream source DIRECTORY`，它写入 `dream.json` 和 `dream.source.lock.json`，会替换同名包。提交前核对其中的源码和发布范围。

## 选择导入入口

| 工作内容 | 包入口 | 适用范围 |
| --- | --- | --- |
| 编写梦境前端 | `@daydream/sdk/guest` | 生成请求，交给宿主校验和执行。构建器只允许从 SDK 导入这个入口 |
| 使用标准 SDK | `@daydream/sdk` | 受信环境中的运行接口、类型和版本常量 |
| 在 React 中接入 | `@daydream/sdk/react` | 用宿主提供的桥为每个运行实例建立 Hook |
| 开发客户端或造梦工具 | `@daydream/sdk/client`、`@daydream/sdk/developer` | 分别接入客户端会话和造梦者操作 |
| 实现宿主 | `@daydream/sdk/host` | 受信宿主的 `bindHost` 适配层 |
| 编写本机工具 | `@daydream/sdk/agent` | 区分旅者与造梦空间的授权。`daydream-agent <port> <tool-name> [--mcp]` 使用旅者端口 |

## 按功能查文档

| 目标 | 操作说明 | 可对照的仓库示例 |
| --- | --- | --- |
| 界面与成员 | [React 环境](react.md)、[梦境内身份与选人](members.md) | `manual` 的页面导航、`courier` 的成员交互 |
| 本机计算和运行状态 | [设备计算](compute.md)、[后台计算与生命周期](background.md) | `compass`、`pulse`、`scan` |
| 申请设备能力 | [剪贴板](clipboard.md)、[地理定位](location.md)、[媒体采集](capture.md) | `clipboard`、`location`、`capture` |
| 处理个人数据 | [云函数只读本人进度](read-own.md)、[旅者端云数据缓存](record-cache.md) | `keepsake` 的私有记录、`relay` 的本地与云端协作 |
| 区分访问授权 | [非加密云端附件读取](attachment-access.md)、[本机加密仓加强验证](verification.md) | `satchel` 的普通记录与附件。加密仓需另行核验 |
| 连接其他梦境或通知旅者 | [跨梦境任务](peer.md)、[通知与提醒](push.md) | `conductor`、`reminder` |
| 接入本机自动化 | [Windows 旅者授权](automation.md)、[OpenAPI 描述](automation.openapi.json) | 在获授权的客户端核对端口与操作范围 |

示例用于理解相关概念，每项能力仍需核对清单、酒店策略、宿主支持和旅者选择。建议先用合成数据测试允许、拒绝及撤销后的行为。

## 版本与仓库入口

当前软件为 `0.3.1`，预览版为 `0.3.1-preview`。SDK 包版本 `0.5.1`、通信协议 `5` 与清单格式 `daydream.dream/1` 分别校验。默认还支持协议 4 的 `daydream.library/1` 数据书库。只更改书库的 `sdk` 数字无法迁移为可执行梦境。

上表各篇文档和 OpenAPI 描述随 npm 包提供。下列平台说明与示例位于 [源码仓库](https://github.com/Aeoliang-Rain/Daydream-Hotel)。切换到与 SDK 配套的提交，再按仓库根目录下的路径查找。

- `platform/README.md` 说明客户端预览、独立构建、签名与权限。`platform/versions.md` 和 `platform/release.json` 给出版本策略和支持范围。
- `platform/examples/README.md` 列出 18 份协议 5 示例及 1 份协议 4 书库。另有 `platform/examples/scan/README.md` 源码练习，从仓库构建时先生成绑定。
- `daydream-guest-0.5.1.zip` 提供独立项目 `manual`、`radio`、`notes`、`relay`、`scan`、`pulse`、`compass`。其中 `manual` 是纯前端，其余各带本地 Rust SDK。按包内 `README.md` 构建。

## 从仓库构建和测试 SDK

在仓库根目录用项目指定的 Node.js 和 pnpm 安装锁定依赖，先生成 `platform/sdk/dist` 再运行三组测试。最后一条命令可选，生成供前述独立目录使用的 npm 包。

```sh
pnpm install --frozen-lockfile
pnpm exec tsc -p platform/sdk
node --test platform/sdk/test.mjs platform/sdk/program.test.mjs platform/sdk/agent.test.mjs
npm pack ./platform/sdk --ignore-scripts
```
