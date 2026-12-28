# 设备端密码模块

此目录供受信宿主使用。SDK、梦境和自动化接口均不得接收工作线程、WASM 内存、设备密钥或加密存储句柄。独立测试使用合成消息，普通客户端不提供聊天业务页。

- 设备端实现沿用 `apps/web/src/chat/fixtures/protocol.json` 的固定协议向量。采用 [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) Auth 模式，使用 X25519、HKDF-SHA256 和 AES-256-GCM，并用 Ed25519 单独核验签名。签名输入仅允许固定 ASCII 属性名及安全整数。保留 256 步乱序窗口。验签、认证解密或解析失败时不推进接收链。
- 上下文包含应用、会话、密钥代次与成员版本。任何一项改变均要求重新建立发送链。可信宿主还须校验设备归属、成员和当前授权，验证包版本，并把接收结果限定在已批准的展示或读取范围。私钥不得送入酒店服务或客户端后端。
- 浏览器测试用专用线程、不可导出的 Web Crypto 根密钥及 IndexedDB。设备记录、未确认密文和序号一起提交，多标签竞争时拒绝覆盖。重试按原请求返回原密文，确认后清理。该机制依赖可信的同源代码，无法防止同源脚本被替换、设备失陷或全盘快照回退。宿主必须向服务端复核当前成员版本、撤销状态与发送代次。不可把本机记录用作跨设备恢复材料。Windows 原生宿主使用当前用户的 DPAPI，Android 使用 Android Keystore。远程部署不得代管本机设备私钥。
- 本阶段已接入文本、密钥信封和签名附件描述。请在受控测试环境使用合成内容。跨设备历史分享、原生端全流程、恢复材料和完整交付审计仍须独立验收。详见[协议 4 书库的加密会话与附件验收范围](../README.md#协议-4-书库的加密会话与附件验收范围)。

## 构建与检查

仓库根目录中运行 `cargo test --locked --manifest-path platform/device/Cargo.toml` 可复验原协议向量。CI 的 `platform/device/build.sh` 针对已固定的编译器、WebAssembly 目标和校验过的 wasm-bindgen 工具构建。仅向 Vite 公开 `platform/device/dist/device` 下的工作线程、加载代码和 WASM。执行 `node platform/device/check.mjs` 验证构建输出。服务端只针对该工作线程允许编译 WebAssembly，宿主页面脚本策略仍限制为同源。
