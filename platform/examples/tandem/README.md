# 云端同行

这是协议 5 的独立示例，演示两台设备同时推进同一段行程。酒店保管行程，梦境前端只拿到获准读取的记录。造梦者用一个签名 WebAssembly 云函数定义合并规则，每次确认只增加一步。

## 体验

1. 实例管理员开放受控云函数，保留外联关闭。发布此梦境。用同一旅者的两台设备打开，分别授权日常记录读写。在界面上单独允许 `journey.advance`。
2. 第一个窗口读取行程。没有行程时先新建，然后让两个窗口同时读取初始值。
3. 在两个窗口分别点一次「合并这一步」，再读取行程。即使第二个窗口看到的修订较旧，最新进度也会增加两步。
4. 撤销函数授权后再操作，不能再执行合并。接收不到操作结果时先读取最新行程，不要重复点击。

## 实现与边界

`manifest.json` 指定 `itinerary.routes`，只开放 `steps` 给合并函数。除了请求本身，`cloud/src/lib.rs` 只能获取平台传入的调用身份、该字段当前值、当前修订和冲突标志。`title` 与仅所有者可见的 `memo` 不会传给函数。平台验证补丁、写权限和修订后提交，回执只含行编号与新修订。云函数默认关闭。合并不涉及付费或外部服务。

此例还允许有写权限的旅者直接修改步数，用于验证三种写入策略。积分、结算等业务需要独立的函数专用账本，见 `points`。此例的行程记录没有上传本地待同步队列。`platform/checks/verify-tandem.mjs` 另外模拟网络中断及多设备写入，并检查按筛选条件订阅、读权收回和数据回档。

## 构建

使用 Rust 的 `wasm32-unknown-unknown` 目标在 `cloud` 目录执行 `cargo build --locked --release --target wasm32-unknown-unknown`，将 `cloud_tandem.wasm` 放到 `cloud/tandem.wasm`。在已安装 SDK 依赖的仓库根目录执行 `node platform/sdk/bin/daydream.mjs build platform/examples/tandem` 及 `node platform/sdk/bin/daydream.mjs verify platform/examples/tandem`。提交给酒店的是完整构建包，旅者端只会取得前端和云函数描述。
