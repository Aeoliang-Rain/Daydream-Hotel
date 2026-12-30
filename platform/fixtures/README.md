# 协议测试件

`programs/` 仅供核心仓的协议校验、隔离运行、构建签名和互用测试。普通仓库构建从这些固定输入运行，不访问示例仓。用例覆盖协议 5 的前端、本地计算、云模块和设备能力，只有需要编译、交互或绑定验证的用例留存对应源码。产品模板和开发工具不会引用这个目录。

需要复核某次教学仓中的契约变化时，先在外部目录用同版本公开 SDK 重建示例。然后将测试输入导出至全新目录，核对差异和断言，审核后将必要的变化加入测试件。必须先评审清单与模块，不对未知程序执行测试。

```sh
python3 -I -B platform/fixtures/programs.py --source /path/to/reviewed-examples --cli /path/to/node_modules/@daydream/sdk/bin/daydream.mjs --out /path/to/new-cases
```

`scan` 只有绑定生成与编译输入。独立 Rust 节点测试使用 `notes` 的同一份动作契约比较预编译和源码输入。公开示例的完整构建和试用请在独立示例仓中进行。

## 独立应用和教学项目的验收

平台日常构建只读取上述协议输入及三套基础模板。验收完整应用时，在独立检出目录安装本次公开 SDK，禁止依赖平台工作区及宿主内部接口。对每个正式项目分别执行以下步骤。

1. 在该应用自己的源码仓库按锁定提交执行公开 SDK 的 daydream check .、daydream build .、daydream verify .，并核对锁文件。教学仓可在仓根运行 node examples/verify.mjs，脚本会在新目录中仅按输入锁复现构建。
2. 使用隔离集成测试库及测试构建器。在运行原有 platform/check-builds.mjs 验收时，可将 TEST_STUDIO_APP 设为单独一个已审核正式应用目录的绝对路径，或将 TEST_STUDIO_EXAMPLES 设为独立教学仓内 examples/ 的绝对路径。仅在本机受控测试环境提供已审核内容。脚本读取固定的输入锁、文件摘要与候选包，用临时只读来源进入签名、上架及旅者打开流程。不得把生产连接、私有令牌或未获授权的作品交给该脚本。
3. 按日志中的 application、teaching、starter、protocol 分类检查实际通过的包摘要。未提供正式应用或教学仓时，该类别没有验收结果。需额外实例能力或业务角色的作品还需相应的隔离设置和专门业务测试。
