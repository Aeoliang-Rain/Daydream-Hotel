# 贡献与合并

平台维护 `dev` 和 `main` 两个常驻分支。请通过议题或补丁提交建议。唯一管理员整合到同仓 dev，经非空 PR 进入 main。插件在工作树外独立维护，根仓发布不随附插件。

使用 SHA-256 仓和 Git 2.42 以上版本。提交构建输入前先暂存准确源码，不得包含实例配置或密钥。保持根锁不变。

## 现行平台开发与验证

软件 0.3.1 及 0.3.1-preview 的隔离测试配置、构建和验证入口见[平台说明](platform/README.md)和[验收范围](platform/acceptance.md)。SDK 0.5.1 独立编号。协议 5 和书库协议 4 默认启用，兼容范围以[版本对照](platform/versions.md)为准。

根目录 `pnpm dev` 仅运行 v2 界面开发服务。需要完整酒店或身份服务时，请按平台说明准备隔离环境。

## 根工作区与兼容回归

以下检查保留原有贡献要求。根目录 `pnpm build` 从索引树生成对应源码，字节不同即失败。该构建用于兼容回归，不能替代现行平台的构建与验收。旧版 `pnpm build:release` 默认关闭。

使用 Node.js 24 和 pnpm 12.26.0。配置只连回环的新建 PostgreSQL 17 测试库 `TEST_DATABASE_URL` 与空库 `STARTUP_TEST_URL`（数据库名 startup，可创建临时数据库），准备 Nginx、OpenSSL、Bash、Chrome、Edge。在 Windows 使用 Git for Windows，在其他平台可设置 CHROME_BIN 和 EDGE_BIN。测试结束回收临时数据库。

```sh
pnpm install --frozen-lockfile
pnpm lint
pnpm typecheck
pnpm build
pnpm check:web
pnpm test
node scripts/test-startup.mjs --require-positive
pnpm test:heap
pnpm test:gateway
pnpm test:browser-sandbox
```

## 合并前核对

使用 deploy/github/main-branch-ruleset.json。启用前配置 EXPECTED_REPO_ID 和 BOOTSTRAP_ROOT_SHA。新建 main 时仅接受锁定仓库的同一无父根；新建 dev 时仅接受与 main 对齐或基于 main 的非空提交。之后 main 只允许 Squash，要求线程已解决、分支最新、GitHub Actions 的 full 成功。主干推送后的 PR 来源审计失败时冻结合并并查证。

管理员从独立受审版本导入 scripts/verify-merge.mjs 的 verifyMerge 或 mergeOnce。向 lock 提供可信的 repo、newRepoId、number、admin、base、head、merge、workflowId 与两项 runs（id、attempt、workflowSha）。io.get 按仓库相对 REST 路径读取当前 PR、引用、提交、人员和运行。按 Link 与总数收齐分页，返回 items、page、total、next，尾页 next 为 null。对无法核明的写权或自动化主体停用合并。io.receipt 从对应 job 的指定尝试中独立提取检出核验步骤记录，逐项对照受审工作流、当前 dev 头和临时双父合并树。两次 full 必须都为 success。只在核验通过后用 io.put 执行带 sha 的单次 squash 合并。结果不明先查 PR、主干和合入 SHA，不自动重发。

设置 GITHUB_REPOSITORY 为受控 owner/repo。合入后在干净工作树执行 `pnpm branch:sync dev`，核对 origin 双向地址、已合入头和主干，再按精确旧值租约对齐。漂移或租约失败时停止。
