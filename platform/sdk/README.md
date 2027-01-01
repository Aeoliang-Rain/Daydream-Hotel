# 白日梦酒店 SDK 0.7.0

第一次编写梦境，先用 [最小项目](#最小项目) 跑通打包，再按 [功能](#按功能查文档) 选接口。接入宿主、编写客户端或自动化工具时，先核对 [导入入口](#选择导入入口) 与目标平台。

本版更改了云端授权提示。客户端接入时须处理内置窗口没有 `url` 的情况，不能依赖传输方式字段。见[云端授权提示](privacy.md#云端授权提示)。梦境通信协议仍为 `5`。

## 最小项目

在独立的空目录放入与平台配套的 `daydream-sdk-0.7.0.tgz`，使用 Node.js 和 npm 运行以下命令。`MyDream` 应为尚未创建的目录。已有项目从 `check` 开始，换成自己的目录名。

```sh
npm install --ignore-scripts ./daydream-sdk-0.7.0.tgz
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
| 编写梦境前端 | `@daydream/sdk/guest` | 用 `intent` 提交业务意图，在 `receive` 中显示本地模块交付的结果。构建器只允许从 SDK 导入这个入口 |
| 使用标准 SDK | `@daydream/sdk` | 受信环境中的运行接口、类型和版本常量 |
| 在 React 中接入 | `@daydream/sdk/react` | 用宿主提供的桥为每个运行实例建立 Hook |
| 开发客户端或造梦工具 | `@daydream/sdk/client`、`@daydream/sdk/developer` | 分别接入客户端会话和造梦者操作 |
| 实现宿主 | `@daydream/sdk/host` | 受信宿主的 `bindHost` 适配层 |
| 编写本机工具 | `@daydream/sdk/agent` | 区分旅者与造梦空间的授权。`daydream-agent <port> <tool-name> [--mcp]` 使用旅者端口 |

## 按功能查文档

| 目标 | 操作说明 | 可对照的仓库示例 |
| --- | --- | --- |
| 业务请求和数据展示 | [本地模块与酒店的验证边界](business.md) | `points` 和 `relay` 的打卡、`keepsake` 的日记、`report` 的月报 |
| 界面与成员 | [React 环境](react.md)、[梦境内身份与选人](members.md) | `manual` 的页面导航、`courier` 的成员交互 |
| 本机计算和运行状态 | [设备计算](compute.md)、[后台计算与生命周期](background.md) | `compass`、`pulse`、`scan` |
| 申请设备能力 | [剪贴板](clipboard.md)、[地理定位](location.md)、[媒体采集](capture.md) | `clipboard`、`location`、`capture` |
| 处理个人数据 | [云函数只读本人进度](read-own.md)、[旅者端云数据缓存](record-cache.md) | `keepsake` 的私有记录、`relay` 的本地与云端协作 |
| 区分访问授权 | [非加密云端附件读取](attachment-access.md)、[本机加密仓加强验证](verification.md) | `satchel` 的普通记录与附件。加密仓需另行核验 |
| 连接其他梦境或通知旅者 | [跨梦境任务](peer.md)、[通知与提醒](push.md) | `conductor`、`reminder` |
| 接入本机自动化 | [Windows 旅者授权](automation.md)、[OpenAPI 描述](automation.openapi.json) | 在获授权的客户端核对端口与操作范围 |

示例用于理解相关概念，每项能力仍需核对清单、酒店策略、宿主支持和旅者选择。建议先用合成数据测试允许、拒绝及撤销后的行为。

## 版本与仓库入口

当前软件为 `0.3.3`，预览版为 `0.3.3-preview`。SDK 包版本 `0.7.0`、通信协议 `5` 与清单格式 `daydream.dream/1` 分别校验。上架前按清单校验通信协议、模块接口、资源权限与构建产物。

上表各篇文档和 OpenAPI 描述随 npm 包提供。平台说明位于 [源码仓库](https://github.com/Aeoliang-Rain/Daydream-Hotel)。切换到与 SDK 配套的提交，再按仓库根目录下的路径查找。

- `platform/README.md` 说明客户端预览、独立构建、签名与权限。`platform/versions.md` 和 `platform/release.json` 给出版本策略和支持范围。
- [造梦空间工具与候选复核](studio.md) 说明 OpenAPI、CLI、MCP 和官方 Agent Skill 的授权边界。
- `daydream-templates-0.1.1.zip` 提供三个基础模板。完整教学项目由独立示例仓库提供，复建步骤见该仓的 `examples/README.md` 和 `examples/scan/README.md`。
- `daydream-guest-0.7.0.zip` 提供 Rust SDK 的 `Cargo.toml`、库源码和许可。将它解压到独立示例仓根目录，检查 `sdk-rust/Cargo.toml` 后再编译 Rust 模块。正式应用独立管理源码与发布记录。

## 从仓库构建和测试 SDK

在仓库根目录用项目指定的 Node.js 和 pnpm 安装锁定依赖，先生成 `platform/sdk/dist` 再运行三组测试。最后一条命令可选，生成供前述独立目录使用的 npm 包。

```sh
pnpm install --frozen-lockfile
pnpm exec tsc -p platform/sdk
node --test platform/sdk/test.mjs platform/sdk/program.test.mjs platform/sdk/agent.test.mjs
npm pack ./platform/sdk --ignore-scripts
```

## 按运行端声明窗口和必需能力

把下面的对象用作清单的 `requirements`。这个示例在 Windows 桌面优先分栏，在 Android 手机上要求触摸全屏。桌面 Web 区分两种运行方式。`browser` 表示酒店本地后端与前端都在浏览器内，`remote` 表示浏览器连接服务器上受限的酒店本地后端。酒店自带站点和独立站点都需按实际运行方式匹配。

```json
{
  "platforms": ["windows", "android", "web"],
  "devices": ["desktop", "phone"],
  "windows": ["fullscreen", "split", "window"],
  "orientation": ["portrait", "landscape"],
  "inputAny": ["pointer", "touch"],
  "minWidth": 280,
  "minHeight": 240,
  "preferredWidth": 800,
  "preferredHeight": 600,
  "required": [],
  "optional": [],
  "memoryMiB": 8,
  "offline": "online",
  "onlyDeclaredHosts": true,
  "windowRules": [
    { "platform": "windows", "device": "desktop", "windows": ["split", "fullscreen", "window"], "preferred": "split" },
    { "platform": "android", "device": "phone", "windows": ["fullscreen"], "inputAny": ["touch"] },
    { "platform": "web", "device": "desktop", "backend": "browser", "windows": ["fullscreen", "split"] },
    { "platform": "web", "device": "desktop", "backend": "remote", "windows": ["fullscreen"] }
  ]
}
```

`onlyDeclaredHosts` 为 `true` 时，未列出的组合不允许启动。省略该字段时，未匹配的组合沿用顶层要求。每个组合最多一条规则，总共最多 12 条。Web 优先使用匹配 `backend` 的规则，其次使用未指定 `backend` 的同平台、同设备规则。独立窗口仅限桌面，手机不支持分栏。

规则内的 `required` 可以从顶层 `required` 和 `optional` 中选择当前端必须具备的能力。省略时沿用顶层要求。宿主在启动和更新重开前核对可用空间、输入、方向、能力和酒店策略。读取造梦者发布的公共内容有额外条件。将 `content.read` 列入顶层 `requirements.required`，仅在个别窗口将它从可选改为必需不会开放读取。由梦境本地模块发起 `content.request` 并选择交给前端的内容，详见[业务模块接入](business.md)。

声明不授予权限。酒店本地后端仍需核验实际发起业务调用的梦境本地模块，敏感操作还需按规则取得旅者同意。

兼容性 Web 无持久本地库和离线运行。仅使用普通临时账本的作品可以声明 `localState` 指向账本资源，同时设置 `temporaryState: true` 和 `offline: "online"`，且不能依赖其他本地对象。站点和旅者都需允许对应能力。退出或切换账号即结束临时会话，持久运行授权不会延长临时数据的保留期。
