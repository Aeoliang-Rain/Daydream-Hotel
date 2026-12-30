# 白日梦酒店基础模板

选择一个目录复制到空项目。`manual` 是不申请权限的计数器。`notes` 用本地 WASM 读取和追加列表。`points` 把签到意图交给梦境本地策略，再请求云函数。模板版本和支持的公开 SDK 版本分别记录在 `release.json`。

安装配套 SDK。解压独立模板后按项目执行以下命令，命令中的 `daydream` 来自已安装的 `@daydream/sdk`。

```sh
daydream check manual
daydream build manual
daydream verify manual
```

将项目名替换为 `notes` 或 `points` 即可验证另两份模板。包内附带预编译的 WASM。修改 Rust 时先准备 `wasm32-unknown-unknown` 目标，在 `local` 或 `cloud` 目录执行 `cargo build --locked --target wasm32-unknown-unknown --release`，分别用 `field_notes.wasm` 或 `cloud_points.wasm` 覆盖同目录的 `notes.wasm` 或 `points.wasm`，然后重新构建梦境。项目内 `sdk-rust` 是公开 Rust SDK 的固定副本。

在 Windows 造梦空间的调试页同时选择项目的 `dream.json` 与 `dream.lock.json`。模拟使用临时数据。正式发布需要把源码、锁文件和构建输入提交至创作者自己的仓库，使用固定提交在造梦空间单独构建和上架。请勿提交凭据、`node_modules` 或 `target`。
