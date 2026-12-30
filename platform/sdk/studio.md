# 造梦空间开发工具

公开开发包使用 @daydream/sdk。TypeScript、JavaScript 与 Rust 按同一份动作、输入输出和版本声明构建。开发工具的 OpenAPI 契约随包位于 automation.openapi.json。造梦空间 Windows 版使用 /agent/v1/studio-build。旅者和酒店后台不提供此开发入口。

## 选择入口

- 自定义创作者前端在已登录的造梦空间调用 developer(transport).capabilities(dream, digest)。这项查询只接受当前创作者自己的签名候选。正式上架使用同一酒店的发布流程。
- 本机 Node 工具使用 @daydream/sdk/agent 的 studioAgent(port, caller)。登录凭据由酒店本地后端保管，工具只在内存中持有一次配对返回的随机凭据。不要将其打印或放进 URL、启动参数、环境变量、MCP 输出或项目。
- 命令行运行 daydream-studio 端口 工具名。保持进程运行，每次向标准输入写入一行 JSON。失败不会自动重试。
- MCP 使用相同命令并加 --mcp，在完成 initialize 和 notifications/initialized 握手后调用 tools/list、tools/call。官方 Agent Skill 位于 skills/daydream-studio/SKILL.md。安装时只需复制该目录到所用工具的技能目录，无需安装核心工程或添加授权文件。

## 核对并发布一个候选

以下命令里的梦境 UUID 和包摘要须更换为造梦空间中所选的真实值。每一步先读取结果，等待授权完成再继续。

    {"op":"pair"}
    {"op":"capabilities","dream":"46bc3492-4b25-436a-a578-ccdaad840b2d","digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}

在候选的“候选能力与开发工具”中核对配对码、登录、项目与包。查询授权最长十分钟，每分钟十二次，限当前登录。只勾选查询时，实际发布入口不会开放。工具名是便于辨识的备注。Git 工具、编译工具和其他登录均无法继承此权限。

- host 描述该宿主是否支持查询、发布、本地编译和工具配对。instance 展示预编译 WASM 与托管 Rust 开关及节点最近在线状态。这两个构建入口可分别打开或关闭。开启 Rust 时仍需配置隔离的编译节点。
- authorization 描述当前登录的业务权限，tool 描述这一配对的范围与剩余额度。quota 只计算排队中和正在构建的作业，和发布资格分开。
- candidate 展示签名、构建输入、协议、来源许可与在架状态。eligible 表示可以进入发布复核。查询不重新访问上游，也不消耗来源许可。提交时仍会核对源仓读取权、固定提交、快照、签名、条款、操作主体和数据变更。若需迁移、隐私修订说明或紧急处理，回到造梦空间独立审查。

需要上架时单独授权一次兼容发布请求。对照同一份 dream、digest、revision、inputSha256、terms 和基线 base。首次上架的 base 取 null，更新时填写查询返回的当前包摘要。不要用空字符串代替 null。

    {"op":"publish","dream":"46bc3492-4b25-436a-a578-ccdaad840b2d","digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","base":null,"policy":"compatible"}

操作人须在独立本机窗口核对后亲自决定。授权只允许一次请求，拒绝、授权到期和登录变更都会阻止操作。完成时对照回执中的 job、revision、inputSha256、digest 和 terms。连接丢失时先检查造梦空间的项目和上架记录，不自动重放。未消耗的配对可用以下命令结束。

    {"op":"revoke"}

## 开发预览与本地构建

先在项目目录运行 daydream check .、daydream build . 和 daydream verify .，再把 dream.json 与 dream.lock.json 交给造梦空间调试。预览执行实际前端、依赖解析、本地业务规则与受限 WASM。上架使用固定提交内的构建输入，输入摘要与包摘要在编译 Rust 时可能不同。模拟账号、签到余额与正式账号隔离。需真实数据授权的写入、外发和付款在调试中阻断。可在熟悉的 IDE 中用已有标注工具定位界面。

本机 Rust 编译需另行配对并在“编译并试跑”选择输入文件。studio_compile 对应命令行的 compile，source 为源码包原文，trial 可选。一次编译耗尽此授权，结果不会上传或上架。自带的 WASM 同样接受发布前检查。

## 接口选择与核验

- 采用 [MCP 的标准输入输出传输](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports) 和 [工具发现与调用](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)。CLI 和 MCP 直接读取同一份 OpenAPI 操作结构，交给同一客户端。工具发现不会自动配对。在 SDK 测试中分别启动两个进程，核对请求体、凭据隔离、配对、受限发布和重复调用。
- [GitHub 的部署环境审批](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments) 将构建与发布复核分开。酒店采用按仓库、梦境与当前快照重新核对的审批机制。下架后重审不会覆写原许可，紧急撤销的包无法再上架。核验时同时检查任务、包摘要及来源审批记录。
- Windows 本机 Git 授权结合 [TCP 连接所属进程](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) 和 [进程可执行文件路径](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew)，按当前本机工具链重算摘要。可执行文件更新、换启动器或切换账号后需重新核对。相同解释器或终端内的不同脚本可能共用可执行身份，工具名和脚本文件名不能提供额外隔离。只向受信任的工具环境授予必要仓库与分支权限。
