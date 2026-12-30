# 参与白日梦酒店开发

欢迎通过 [GitHub Issues](https://github.com/Aeoliang-Rain/Daydream-Hotel/issues) 反馈问题、讨论方案或提供补丁。请写明产品、版本与通道、操作系统、复现步骤、期望和实际结果。界面问题可以附脱敏截图。不要提交真实账号、实例配置、私钥或含凭据的日志。

仓库长期维护 `dev` 和 `main`。管理员把补丁整合到同仓 `dev`，再通过有实际变更的 `dev → main` PR 合入。本仓库维护平台、SDK 和独立基础模板。教学与示范项目在独立示例仓库维护，正式梦境按应用独立建仓。

## 选择开发入口

| 工作内容 | 从这里开始 |
| --- | --- |
| 开发自己的梦境 | [SDK 入门](platform/sdk/README.md)、[基础模板](platform/templates/README.md)和[业务请求](platform/sdk/business.md) |
| 修改旅者、造梦空间或后台 | [三款产品的 Web 界面](apps/web/v2)、[多端调试](apps/web/v2/EnvironmentPreview.md)和[交互规范](docs/01-ui-design-system.md) |
| 修改酒店、客户端后端或身份服务 | [Compose 测试酒店](platform/compose/README.md)、[源码联调](platform/README.md)、[身份网关](platform/identity.md)和[验收范围](platform/acceptance.md) |
| 修改容器部署 | 运行 `python -I -B platform/compose/test_prepare.py`，再用空卷搭建、验证并保留卷重启，参见 [Compose 指南](platform/compose/README.md) |
| 维护文档或发布工具 | [文档导航](docs/README.md)、[版本规则](platform/versions.md)和[发布流程](docs/releases.md) |

## 本地验证

使用 Git 2.42 或更高版本和 SHA-256 格式的仓库。根工作区使用 Node.js 24 和 pnpm 12.26.0。在仓库根目录依次执行 `pnpm install --frozen-lockfile` 和 `pnpm build:sdk`，保持 `pnpm-lock.yaml` 不变。选择与修改内容对应的检查，并记录执行环境、结果和未覆盖项。

| 修改范围 | 在仓库根目录执行 |
| --- | --- |
| Markdown | `pnpm check:docs` 检查仓库内的相对链接和锚点。外部链接需另行核对 |
| 预览版打包工具 | `python -I -B platform/release/test_prepare_preview.py`，详见[发布流程](docs/releases.md) |
| Web 界面 | `pnpm dev` 启动界面，`pnpm typecheck` 检查类型，`pnpm test:web` 运行组件测试 |
| 梦境 SDK | `pnpm test:sdk` 编译并运行 SDK、梦境运行包和自动化测试 |
| 工作流与合并校验 | `pnpm check:workflow` 和 `python -I -B platform/test_ci_evidence.py` |

`pnpm dev` 默认启动旅者界面的开发服务。启动前可将 `VITE_PRODUCT` 设为 `studio` 或 `admin`。登录、设备模块和完整业务流程需要[平台说明](platform/README.md)中的配套环境。涉及界面的改动请说明测试过的产品、平台、窄屏、深浅主题和键盘操作。涉及数据或权限的改动请说明谁发起操作、谁作权限判断，以及拒绝、失败和撤销后的状态与恢复办法。

## CI 如何运行

| 事件 | 工作流和作业 | 验证对象 |
| --- | --- | --- |
| 推送到 `dev` | [Development](.github/workflows/dev.yml) 的 `dev` | 实际推送的提交，检查分支、工作流、依赖声明、格式和根锁文件 |
| 手动里程碑 | [ci.yml](.github/workflows/ci.yml) 的 `milestone` 和 [Desktop](.github/workflows/desktop-ci.yml) 的 `windows`、`android` | 通过 `expected_sha` 指定的同一份 `dev` 提交，用于完整构建和验收 |
| PR 转为可评审或重新打开 | `ci.yml` 的 `full` 和 Desktop 的 `windows`、`android` | GitHub 生成的测试合并提交 |
| 合入 `main` | `ci.yml` 的 `release-backend` 和 Desktop | 最终合入提交，核对来源并构建候选。正式发布另按[发布流程](docs/releases.md)审批 |

普通推送更新已有 PR 时，GitHub 的 `synchronize` 事件不会触发上述完整检查。提交变化后，把已有 PR 转回草稿，再标记为可评审。手动里程碑保留为验收记录，合并校验使用本次 PR 的运行。具体触发条件和取证方法见 [CI 说明](platform/ci.md)。

## 构建与验收

- `pnpm lint` 检查 Web、SDK 和脚本。`pnpm test` 运行 SDK 与 Web 测试。`pnpm build` 编译 SDK、检查类型并构建 `VITE_PRODUCT` 对应的 Web 界面。需要完整的设备运行资源时，先按[源码构建](platform/README.md#从源码构建)生成设备模块。平台和原生候选分别由 [ci.sh](platform/ci.sh) 和 [native.sh](platform/native.sh) 在隔离环境生成。
- SDK 接口设计优先核对微信、抖音、支付宝等小程序平台的公开实践，其次参考标准或大型开源项目。说明参考范围、适用条件、取舍与验证。自行设计时附上已查范围及方案依据。为允许、拒绝、撤销与异常状态提供测试，逐项核对信任边界。
- 首个正式版发布前不为跨版本兼容或旧数据迁移保留额外路径。对现行功能保留独立测试，覆盖安装、单梦境热更新、业务导入导出、同版备份恢复与异机接管。平台内部的 `platform/fixtures/programs` 只作测试输入。公开模板需在仓库外用打包后的 SDK 独立构建和验证。
- 集成测试只用隔离的临时数据库与合成身份。按[验收指南](platform/acceptance.md)登记构建提交、环境、动作、预期、实际与脱敏证据。实施自测和独立复核分开记录，模拟器、实体设备、模拟服务和真实服务分别列出。
- 改动依赖或资源时核对 `pnpm check:notices`、[第三方声明](THIRD-PARTY-NOTICES.txt)和各组件随附的许可。

## 管理员合入检查

1. 按 [main 分支规则](deploy/github/main-branch-ruleset.json) 配置 `EXPECTED_REPO_ID` 和 `BOOTSTRAP_ROOT_SHA`。创建 `main` 时只接受已锁定仓库的指定无父根提交。创建 `dev` 时与 `main` 对齐，或使用基于它的非空提交。合入前确保讨论已解决、分支已更新且必需检查 `full` 成功。
2. 在 [PR 模板](.github/pull_request_template.md) 中记录 `main`、`dev` 和 `refs/pull/<编号>/merge` 的完整 SHA。按 [CI 合入检查](platform/ci.md#合入前) 核对三次运行、四个作业和各自的尝试编号。任一引用变化都要重新核对。
3. 从独立受审版本调用 [verifyMerge 或 mergeOnce](scripts/verify-merge.mjs)。核对唯一管理员的写权限、仓库身份、工作流文件及测试合并提交的两个父提交。无法确认写权限、自动化主体或回执来源时停止合并。
4. 校验通过后，使用已核验的 `dev` 头提交执行一次 squash 合并。结果不明时核对 PR、`main` 和合入 SHA，避免重复发起。主干推送后的来源审计失败时暂停合并并查明原因。
5. 合入后，将 `GITHUB_REPOSITORY` 设为受控的 `owner/repo`。在干净工作树中运行 [`pnpm branch:sync dev`](scripts/branch-sync.mjs)。该操作会核对 `origin` 读写地址、已合入的分支头和主干，并使用精确旧值租约更新远端及本地 `dev`。引用变化或租约失败时停止。

<details>
<summary>合并校验器的输入与回执</summary>

`lock` 包含 `repo`、`newRepoId`、`number`、`admin`、`base`、`head`、`merge`，以及三个不同的工作流 ID。按下表传入每次运行的 `id`、`attempt` 和 `workflowSha`。

| 运行 | 工作流 ID | 作业 | workflowSha |
| --- | --- | --- | --- |
| `runs[0]` | `devWorkflowId` | `dev` | 本次推送的 dev 头提交 |
| `runs[1]` | `workflowId` | `full` | 本次 PR 的测试合并提交 |
| `desktopRuns[0]` | `desktopWorkflowId` | `windows`、`android` | 同一测试合并提交 |

`io.get` 按仓库相对 REST 路径读取 PR、引用、提交、人员和运行。按分页链接和总数收齐结果，返回 `items`、`page`、`total`、`next`，最后一页的 `next` 为 `null`。`io.receipt` 从指定作业的对应尝试中独立提取检出核验记录。三次运行、四个作业均须成功。只有 `mergeOnce` 会调用 `io.put` 发出合并请求。

</details>
