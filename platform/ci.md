# 开发、里程碑与合入检查

| 时机 | 验证对象 | 工作流 |
| --- | --- | --- |
| 本地开发 | 当前修改及其直接依赖 | 运行模块测试和增量编译，登记逐项证据 |
| 推送 dev | 实际推送的提交 | Development 的 `dev` 检查仓库、分支、锁文件、依赖声明、源文件和工作流定义 |
| 手动里程碑 | 明确指定的 dev 提交 | [ci.yml](../.github/workflows/ci.yml) 的 `milestone` 与 Desktop 的 Windows、Android 完整构建 |
| 合入前 | dev → main 的 GitHub 测试合并提交 | PR 转为可评审或重新打开时执行 `full` 和 Desktop |
| 合入 main | 已合并的最终提交 | 校验合并来源，以最终 SHA 生成双通道后端和桌面、Android 候选，运行产物测试 |
| 发布标签 | 经批准的受保护标签 | Desktop release 继续核验已批准的 main 运行、产物摘要和签名环境 |

[平台构建脚本](ci.sh)编译 SDK，运行 SDK 与 Web 测试，构建设备模块，检查独立模板与 Rust SDK，并打包三款产品的双通道网站。随后在专用 PostgreSQL 测试环境编译和验证 Linux 后端，输出部署工具、运行依赖清单和 `SHA256SUMS`。完整构建还覆盖账号通道和社区窗口的消息测试、两种部署方式的配置检查、双账号原生交互和撤销。生成清单后，用校验过的部署工具分别安装两个通道的后端，复验按需启用网站、回退和随包入口的 Nginx 规则。

[浏览器实测](acceptance.md#web-连接自动复验)需要另备 Chromium 和 Firefox。对同一候选分别运行两套联验，记录业务、重连和后台拒绝场景。通道单元测试不启动浏览器。默认安装仍关闭网站。

[原生构建脚本](native.sh)按产品生成 Windows x64 安装器和 Android ARM64 包。Android 的双通道 ARM64 候选使用固定摘要的 AndroidX WebKit 依赖。手动里程碑另建 Windows 回环测试程序和使用独立包名的 Android x86_64 模拟器包。带测试根证书的程序与分发产物分开，禁止转入发布目录。

## 作业内并行与复验

同一次运行仍从干净检出开始。三个平台按原工作流独立构建，签发环境单独核验来源。作业之间及不同运行之间不传递 Cargo 编译目录、安装器夹具、签名材料或其他构建缓存。宿主和设备测试只对 Argon2 依赖启用编译优化，保留实际口令参数、调试断言和溢出检查。发布构建不使用该测试选项。

- Linux 先复制开发通道的六个程序，核对路径与动态链接，再并行执行开发通道验收和稳定通道编译。两次编译共用本次作业的 Cargo 目录，验收只运行各自已复制的程序。共用数据库锁的测试保持串行。
- 恢复测试单独建库，探测端口使用 20000–22999，其余测试探测 23000–31999。只有系统动态端口起点不小于 32000 时，才将恢复测试和稳定通道验收并行。无法确认时依次执行。
- 手动里程碑先完成原生分发程序的编译。Windows 打包时在新目录编译带测试根证书的回环程序。Android 打包 ARM64 时编译 x86_64 测试库，两种架构的 JNI 校验和预览前端均就绪后才制作模拟器包。同一产品的两种 Web 版本始终串行构建。安装、升级、关窗和卸载仍用真实安装器按顺序验证。

可从仓库根运行 `bash platform/test-ci-pair.sh` 和 `node --test platform/transfer/check-test-ports.mjs` 复核并行与端口分配。作业日志里的 `CI branch` 显示每路耗时，重叠部分只计一次。比较总时长时，使用作业实际开始与结束时间。任何一路失败均阻止本作业生成最终清单及上传。重试按工作流和完整尝试编号取证，不自动重试断言，不拼接不同尝试的日志或产物。

## 里程碑

在远程分支稳定后，从项目根目录用 PowerShell 运行以下命令。两个工作流都使用同一个 64 位十六进制提交号。保留输出的运行链接。不要在已有同一提交的手动构建运行时重复调用。

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$sha = (git ls-remote origin refs/heads/dev).Split([char]9)[0]
if ($sha -cnotmatch '^[0-9a-f]{64}$') { throw 'Missing dev revision' }
foreach ($workflow in 'ci.yml', 'desktop-ci.yml') {
    gh workflow run $workflow --ref dev -f "expected_sha=$sha"
}
```

若 dev 在排队期间前进，旧请求会被拒绝。按事件 `workflow_dispatch` 和指定 SHA 查询结果。首次引入手动入口时，GitHub 默认分支可能尚未展示新入口。若 API 尚未识别新触发器，使用下面的 PR 路径验证当前合并候选，记录真实的测试合并提交号。

### 取证和本地核对

在候选提交的检出目录运行以下命令。第一条枚举可发现的用例，第二条用临时数据测试取证脚本。两者均不读取远端运行，也不能证明候选已通过验收。

```sh
python -I -B platform/ci_evidence.py discover
python -I -B platform/test_ci_evidence.py -v
```

开发通道后端执行登录预设和 Web 外置登录两套 Node 测试。Android 旅者的稳定与预览 ARM64 包分别检查宿主测试入口、完成标记、测试类隔离和文件摘要。管理端与模拟器包单独记录适用范围。核对日志中的 `run_id`、`run_attempt`、`head` 和 `scope`，确认运行、尝试、提交、用例发现及执行结果相符。`local-check` 只表示本地检查。

从 Actions 的对应运行取得三组材料，放在仓库外的专用目录，按下表建子目录。使用同一仓库同一 dev SHA。保留运行页链接、作业记录和每份原始 ZIP。日志可能含私有路径，仅交付核对汇总。

| 子目录 | 事件 | 作业日志文件 | 需要核对的取件 |
| --- | --- | --- | --- |
| dev | Development，push | dev.log | 无上传，仍保留空取件清单 |
| ci | ci.yml，workflow_dispatch | milestone.log | platform-candidates |
| desktop-ci | Desktop，workflow_dispatch | windows.log、android.log | platform-windows、platform-android、platform-emulator |

在对应子目录中保存以下 GitHub API 的原始响应。可用已配置仓库访问权限的 `gh api` 只读取得。`<repo>` 为 `所有者/仓库`，`<run>` 和 `<attempt>` 取自选定运行。跳过的非目标作业不能代替表中的任一作业。

- `repos/<repo>/actions/runs/<run>` 保存为 `run.json`。
- `repos/<repo>/actions/runs/<run>/attempts/<attempt>/jobs?per_page=100` 保存为 `jobs.json`。再按作业 ID 将 `repos/<repo>/actions/jobs/<job>/logs` 的原始文本保存为表内文件名，保留原有时间戳与 JSON 行。
- `repos/<repo>/actions/runs/<run>/artifacts?per_page=100` 保存为 `artifacts.json`。超过一页时合并同一响应字段下的数组并保留 `total_count`。
- 从该次运行的 Artifacts 或 `repos/<repo>/actions/artifacts/<id>/zip` 获取上述四份原始压缩包，按 `<取件名>-<attempt>.zip` 保存。避免解压重打包或以文本方式重定向 ZIP。模拟器取件仅保留两天。

`python -I -B platform/ci_evidence.py audit <专用目录> <所有者/仓库> <完整候选SHA>` 只读导出材料，按运行与尝试编号对齐作业回执、测试、文件名、ZIP 摘要、包内 `SHA256SUMS` 和 APK 摘要。`complete` 仅表示离线材料一致。仍须核实来源可信、实际候选和正式分发清单。未触发、运行中、跳过必要作业、证据缺失或不一致均不得签收。仅有 Development 成功时保留其结论，另外两条仍待核实。该检查不签发制品，也不替代下述合入或正式发布审批。

## 合入前

1. 保留工作中的 PR。日常推送产生的 `synchronize`、改标题和改描述均不会触发完整构建。
2. 确认 dev 轻量检查通过，记录 dev、main 和 `refs/pull/<编号>/merge` 三个完整提交号。将草稿标记为可评审。已有可评审 PR 在代码变化后需要重新转为草稿并再次标记可评审。重新打开已关闭的 PR 也会触发检查。
3. 确认本次 PR 的 `full`、`windows`、`android` 全部成功。任一方新增提交或测试合并引用变化，都需要重新执行上一步。仅重跑失败作业时，仍需完整且一致的作业证据，无法取得时重跑整个对应工作流。
4. `scripts/verify-merge.mjs` 的锁定输入需要三个不同的工作流 ID。`devWorkflowId` 对应 `dev.yml`，`workflowId` 对应 `ci.yml`，`desktopWorkflowId` 对应 `desktop-ci.yml`。`runs` 顺序为 dev 推送和 PR 完整检查，`desktopRuns` 仅包含这次 PR 的 Desktop 运行。逐项绑定运行 ID、尝试编号、工作流 SHA 和作业回执。手动运行、上次提交和跳过的作业均不能用于合并。
5. 合入前再次核对三条引用、两个父提交、工作流文件和仓库身份，使用已核验的 dev 提交执行 squash。保留 main 严格必需检查 `full`、受保护标签和原有发布审批。禁止把开发预览包改名为正式签名包。

触发器与步骤由 `scripts/check-isolation-gate.mjs` 固定，修订后运行 `node scripts/test-isolation-gate.mjs` 验证工作流、事件和合并证明。
