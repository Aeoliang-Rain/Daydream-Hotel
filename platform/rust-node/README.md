# 可选 Rust 编译节点

适用于独立的 x86_64 Ubuntu 编译机。API 与签名机无需工具链，默认只接收预编译 WASM。启用源码构建后，仍由酒店校验生成物、复核授权并签名，造梦者另行上架。不得把酒店数据库、签名种子、仓库凭据或业务资料放到编译机。

## 准备

1. 将单独校验过的 daydream-rust-node-linux-x64-0.5.0-candidate.tar.gz 解包到 /opt/daydream/rust。使用不带生产凭据的准备账号，安装 Python 3.11+、bubblewrap、Rust 1.100.1 和 wasm32-unknown-unknown 标准库。依赖缓存由管理员提供，工具链须位于只读、非家目录的固定位置。验证节点可创建隔离的用户、文件系统、PID 和网络命名空间。若主机不支持，请保持源码编译关闭。
2. 从受信的内部镜像准备离线 Cargo 缓存，或提供与 Cargo.lock 一致的 cargo vendor 目录。在该目录外执行以下命令，新目标必须不存在。此步骤仅编译随包附带的官方 SDK 与锁定依赖。

```sh
cd /opt/daydream/rust
python3 -I prepare.py /opt/daydream/rust/kit --vendor /opt/approved/rust-deps
```

直接使用已填充的 CARGO_HOME 可省略 --vendor。构建使用 --frozen。保存安装记录、工具链版本与 kit.json 摘要。将程序、依赖库、工具链和 kit 全部交由管理员只读维护，日常服务用户无写权限。升级时在全新目录准备并核验，切勿覆盖正在使用的目录。

3. 创建禁登录、无附加权限的 daydream-rust 账号和同名组。创建 daydream-builder 组，仅允许受信的签名协调器或其独立转发账号加入。将 daydream-rust.socket 和 daydream-rust@.service 安装到 systemd 系统单元目录。检查单元，重新读取并只启用 socket。不要开放 TCP 监听。
4. 同机独立编译环境可将签名服务的 BUILDER_RUST_SOCKET 指到 /run/daydream-rust/compiler.sock。独立主机建议使用受监督的 OpenSSH StreamLocal 转发，仅转发该 Unix socket，固定主机公钥与独立密钥，禁用代理转发和交互登录。签名机端用专用受保护目录，例如 /run/daydream-rust-link 由受信的隧道账号拥有，目录 0750，签名进程有穿越权限，套接字 0660，仅签名组可访问。用客户端和服务端的固定配置约束转发，并在无关账号下验证访问被拒。禁止把该通道提供给 API 或外部用户。
5. 校验配置后重启签名协调器。在白日梦酒店后台选择梦境编译方式，重新认证后开启 Rust 源码构建。首次刷新等待至多约 15 秒，状态超过 45 秒未更新即标为离线。状态仅表示节点响应，正式开放前需用样例完成全流程。回退时先关闭源码开关，再停隧道和 socket。既有上架版本继续运行。

## 验收和资源

在隔离测试机运行 TEST_RUST_KIT=/opt/daydream/rust/kit node check-builds.mjs <酒店二进制目录>，沿用专用 TEST_DATABASE_URL、只在测试库运行。该检查使用独立 Unix socket，覆盖真实编译、两条路径、四组开关、结果行为对照、绑定文件、来源漂移、取消及异常输入。另以正式服务账户检查无权读取凭据、无网、产物可复验、资源释放和签名服务重连。节点不兼容时会拒绝，不回退到业务主机执行。

每次仅接收固定的 lib.rs 和可选 bindings.rs，不解包项目、读取宿主源路径、执行生产仓库的 Cargo 脚本或安装依赖。源码封装上限 192 KiB，单模块产物上限 384 KiB，整包 768 KiB。请使用对应 SDK 的锁定依赖和 daydream source 创建源码提交。发布清单只包含校验后的 WASM 及其摘要。原输入仅作为受控的构建来源快照保存，公开仓库中的源码仍然公开。

每名造梦者最多 10 个在途任务，整个酒店最多 4 个同时构建。节点另限制 4 个连接、每任务 1 GiB 内存、48 个任务线程、64 MiB 编译临时卷、72 MiB 进程私有临时卷、10 秒编译 CPU 时间、14 秒编译墙钟时间和 20 秒服务上限。队列和执行配额独立于旅者设备的能力限制。扩容应重新验证整机预算。编译只返回稳定错误码，不向项目暴露主机路径、环境或编译日志原文。
