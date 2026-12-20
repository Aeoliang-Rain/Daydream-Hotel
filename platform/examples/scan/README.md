# 潮汐读数

这份混合模板演示如何把一份旅者选择的临时文件交给 Rust 模块。宿主读取的上限是 8 KiB。程序只统计换行符，不申请持久存储。Windows 和 Android 的本机模块在设备端执行。独立 Web 连接远端客户端内核时，选中的文件会传给该服务。请用无敏感内容的示例文件测试。

## 构建与运行

使用 SDK 0.5.0、协议 5 和清单 1。解压的独立开发包包含本地 Rust SDK 和已生成的接口。安装 Rust 1.100.1 的 wasm32-unknown-unknown 目标并在 scan 目录运行以下命令。

```sh
cargo build --manifest-path local/Cargo.toml --locked --release --target wasm32-unknown-unknown --target-dir target
node -e "require('node:fs').copyFileSync('target/wasm32-unknown-unknown/release/sample_scan.wasm','local/scan.wasm')"
daydream build .
daydream verify .
```

使用造梦空间的隔离预览或授权测试酒店运行。正式发布还需完成来源、签名和上架审核。旅者允许本机计算后，点击「选择临时文件」，在宿主窗口确认。每点一次「读取下一段」就处理最多 1,536 字节。点击「取消并释放」立即清空本次运算状态。处理完成也会释放临时文件。取消以分段为界，单次调用超时按宿主限制终止。

## 修改接口

运行 `daydream bind . generated`，目标目录需尚未创建。将生成的 bindings.ts 和 bindings.rs 分别放到 frontend 和 local/src，actions.json 可供 AI 或其他语言工具读取。源码仓库内直接构建本例时也请先执行这一步。不同语言使用相同操作名、版本、输入、输出、权限和错误码。版本来自 manifest.json，通信协议、清单版本和 SDK 发行版本独立。

每个操作限每分钟 45 次，超时 1,500 毫秒。实际限制取宿主与酒店允许的范围。文件只接受无填充的 base64url，不传文件路径。FILE_LIMIT 表示内容为空或过大，BAD_FILE 表示编码错误，NO_TASK 表示任务已释放。缺少旅者操作、授权、能力或签名时，宿主在模块执行前拒绝。模板不允许脚本替旅者选文件，不能把其他梦境的授权带到本次运行。
