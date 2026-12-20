# 云端附件的读取授权

协议 5 的梦境前端可从 `@daydream/sdk/guest` 导入 `attachmentAccess`。这些函数构造 `records.request` 请求，按梦境现有调用方式交给宿主执行。仅用于当前梦境内的非加密云端文件夹。加密文件仍使用独立的密钥授予及设备验证流程。

1. 所有者通过 `attachmentAccess.policy(folder, id)` 查询文件名、当前 `revision`、独立授权名单 `independent`、关联记录 `linked` 和继承上限 `ceiling`。新文件版本为 0。接收者无法查询或修改这份名单。
2. 用 `dreamMembers.pick()` 获取当前梦境内的旅者编号。只有实际加入且仍有使用权限的旅者能成为接收者。两个名单各最多 32 个不重复编号，不得填写自己。
3. 由旅者点击发起 `attachmentAccess.replace(folder, id, grant)`。宿主向所有者展示文件、关联及两份完整名单，确认后才提交。每次替换必须携带当前版本。服务返回下一版本。收到 `FILE_POLICY_CHANGED` 应重新读取和确认，不自动重试。新增共享需有写入权限。关联记录须为本人在当前梦境中拥有的普通可共享记录，需有该库读取权限。
4. 用 `attachmentAccess.read(folder, id, variant, part)` 按需读取。`variant` 可选 `original`、`thumbnail`、`preview`，原件按 `part` 从 0 分块读取。读取仍走文件夹的隐私提醒。共享不会把文件列入对方的个人目录，梦境应在适合的业务记录里传递文件编号。

例如，把照片与相册记录关联，让一位旅者始终可读，另一位旅者只能在相册记录授权期间读取。

```ts
const grant = {
  revision: current.revision,
  linked: albumRecord.id,
  independent: [friend.member],
  ceiling: [editor.member],
};
const request = attachmentAccess.replace("photos", file.id, grant);
```

独立授权与继承授权分别判断。任一途径有效即可读取。继承上限只限定可能的读者，不会授予记录访问权。关联记录删除、旅者失去记录访问权限或文件取消关联后，继承途径终止，独立授权仍然有效。取消关联需将 `linked` 设为 `null` 且 `ceiling` 设为 `[]`。再将 `independent` 置空可收回全部授权。

原件、缩略图及高清缓存逐次复核。接收者无法替换、删除、再授权，已经交付的内容可能被保存。删除文件会清除其授权，数据回档不会恢复旧名单。切勿依赖“隐藏按钮”或“只给缩略图”限制原件访问。
