# 开发、里程碑与合入检查

| 时机 | 验证对象 | 工作流 |
| --- | --- | --- |
| 本地开发 | 当前修改及其直接依赖 | 运行模块测试和增量编译，登记逐项证据 |
| 推送 dev | 实际推送的提交 | Development 的 `dev` 检查仓库、分支、锁文件、依赖声明、源文件和工作流定义 |
| 手动里程碑 | 明确指定的 dev 提交 | Compatibility 的 `milestone` 与 Desktop 的 Windows、Android 完整构建 |
| 合入前 | dev → main 的 GitHub 测试合并提交 | PR 转为可评审或重新打开时执行 `full` 和 Desktop |
| 合入 main | 已合并的最终提交 | 校验合并来源，以最终 SHA 生成双通道后端和桌面、Android 候选，运行产物测试 |
| 发布标签 | 经批准的受保护标签 | Desktop release 继续核验已批准的 main 运行、产物摘要和签名环境 |

Android 的双通道 ARM64 候选使用固定摘要的 AndroidX WebKit 依赖。手动里程碑还生成专用 x86_64 模拟器包，包名与分发包不同，单独保留，禁止转入发布目录。模拟器的测试根证书和登录观测代码只在独立的本地测试副本内使用。

## 里程碑

在远程分支稳定后，从项目根目录用 PowerShell 运行以下命令。两个工作流都使用同一个 64 位提交号。保留输出的运行链接。不要在已有同一提交的手动构建运行时重复调用。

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

## 合入前

1. 保留工作中的 PR。日常推送产生的 `synchronize`、改标题和改描述均不会触发完整构建。
2. 确认 dev 轻量检查通过，记录 dev、main 和 `refs/pull/<编号>/merge` 三个完整提交号。将草稿标记为可评审。已有可评审 PR 在代码变化后需要重新转为草稿并再次标记可评审。重新打开已关闭的 PR 也会触发检查。
3. 确认本次 PR 的 `full`、`windows`、`android` 全部成功。任一方新增提交或测试合并引用变化，都需要重新执行上一步。仅重跑失败作业时，仍需完整且一致的作业证据，无法取得时重跑整个对应工作流。
4. `scripts/verify-merge.mjs` 的锁定输入需要三个不同的工作流 ID。`devWorkflowId` 对应 `dev.yml`，`workflowId` 对应 `ci.yml`，`desktopWorkflowId` 对应 `desktop-ci.yml`。`runs` 顺序为 dev 推送和 PR 完整检查，`desktopRuns` 仅包含这次 PR 的 Desktop 运行。逐项绑定运行 ID、尝试编号、工作流 SHA 和作业回执。手动运行、上次提交和跳过的作业均不能用于合并。
5. 合入前再次核对三条引用、两个父提交、工作流文件和仓库身份，使用已核验的 dev 提交执行 squash。保留 main 严格必需检查 `full`、受保护标签和原有发布审批。禁止把开发预览包改名为正式签名包。

触发器与步骤由 `scripts/check-isolation-gate.mjs` 固定，修订后运行 `node scripts/test-isolation-gate.mjs` 验证工作流、事件和合并证明。
