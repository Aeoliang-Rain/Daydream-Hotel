# 协议 5 的酒店受管数据

`cloudRecords` 使用酒店服务端的权威副本。`kv` 适合个人偏好等小值，表适合有类型、筛选和共享要求的记录。二者可以位于同一个数据库，使用同一数据代次、存储额度和回档日志。客户端本机数据库由 `requirements.localState` 指定。它有独立的存储位置和数据修订，断线编辑不会自动上传。

## 声明数据库

造梦者在发布清单的 `resources` 中添加数据库。以下示例保存共享任务。酒店在构建、发布和运行时校验声明，查询文本也包含在包摘要中。

```json
{
  "id": "agenda",
  "label": "共享任务",
  "kind": "database",
  "location": "cloud",
  "access": "owner",
  "encrypted": false,
  "classification": "ordinary",
  "schema": {
    "version": 1,
    "kv": true,
    "tables": {
      "tasks": {
        "share": "write",
        "columns": {
          "title": { "type": "text", "required": true },
          "done": { "type": "boolean", "required": true },
          "memo": { "type": "text", "ownerOnly": true }
        }
      }
    },
    "queries": {
      "pending": { "version": 1, "sql": "SELECT title FROM tasks WHERE done=:state" }
    }
  }
}
```

- `mode` 缺省为 `strict`，只认声明的字段和类型。`mixed` 允许在指定的 `json` 对象内扩展。`free` 允许新增业务字段，仍校验已声明字段。字段名由英文字母开头，后续可用英文字母、数字和下划线，最长 48 个字符。应用、旅者、权限、修订和代次由平台维护。
- 可选列类型为 `text`、`boolean`、`integer`、`number`、`uuid`、`json`。数值绝对值不能超过 JavaScript 安全整数上限，单个字符串不超过 8192 UTF-8 字节。每表最多 48 列，每库最多 24 张表、32 条命名查询。
- `share` 缺省为 `personal`。`read` 允许所有者指定读者，`write` 进一步允许在读者中指定写者。单行最多 32 名读者，使用本梦境中的成员编号。写者可更新普通字段，授权与删除仅限所有者。`ownerOnly` 列不会提供给其他成员，也不能用作筛选条件、命名查询列或关联键。不同保护范围的内容仍建议拆成单独记录。
- 隐私数据按用途分库。创建隐私资源须填写具体用途、内容清单和修订。当前直接数据入口对隐私库返回 `PRIVACY_REQUIRED`，对函数专用库返回 `RECORD_DENIED`。隐私库使用 `startCloudSession(...).records(resource)`，由酒店决定是否需要独立可信界面的读取提醒。函数专用库只能通过获准动作处理。加密对象另由可信宿主和设备密钥库处理。
- 兼容更新须保持既有库的结构、访问边界及隐私修订。变更会触发 `RECORD_SCHEMA_CHANGED`，应先安排迁移。新增或调整命名查询时使用新的名称或版本。发布后不能替换已绑定的同名同版本查询。

## 访问数据

宿主从核验后的运行包和酒店 `open` 响应中取得身份与 `epoch`，再绑定传输接口。下例在受信任宿主侧执行。沙箱前端不能持有酒店连接凭据。协议 5 可执行前端通过 `records.request` 版本 1 提交 `{ resource, operation }`。宿主给未带请求编号的 `commit` 生成 UUID。需要跨断线核对回执时，提交前由调用者保留自己的 UUID，宿主保留该编号。

```ts
import { cloudRecords } from "@daydream/sdk";

const db = cloudRecords(call, context, "agenda");
await db.kv.set("theme", "day");
const first = await db.commit([
  { kind: "create", table: "tasks", values: { title: "收拾行囊", done: false } }
]);
const { id, revision } = first.changes[0];
await db.commit([
  { kind: "update", table: "tasks", id, revision, values: { done: true } }
]);
const pending = await db.query("pending", 1, { state: false });
```

`commit` 每批最多 16 个变更，同事务提交。更新只覆盖列出的字段，缺省检查记录修订。仅当表声明 `overwrite: true` 时可用 `overwrite: true` 取代预期修订。KV 通过独立的 `kv.get`、`kv.set`、`kv.remove`、`kv.list` 接口操作。重复设置已有键时应带上当前修订，或明确请求覆盖。删除始终校验修订。

对需要断线核对的写入，在提交前保存应用生成的请求 UUID 及原始参数，作为 `commit` 第二参数传入该编号。同代次、同调用者和同包下的相同请求返回原提交凭据，不再次写入。重复使用编号但改变参数会得到 `IDEMPOTENCY_CONFLICT`。`WRITE_CONFLICT` 表示同一记录已变化，`DATA_GENERATION_CHANGED` 表示服务端已切换代次。遇到后者必须重新取得上下文并复核待提交内容。SDK 不自动重放写请求。受控合并需造梦者主动调用已获准的云函数。

### 基于业务规则的合并

示例见 [云端同行](./examples/tandem/README.md)。实例管理员必须先开放云函数，旅者同时授权对应版本的记录读写和指定前端的合并动作。

```ts
const db = cloudRecords(call, context, "itinerary");
const row = await db.get("routes", id);
if (row) {
  const remote = cloudFunctions(call, context, "main");
  const result = await remote.merge("journey.advance", 1, row, {}, requestId);
  console.log(result.value.revision);
}
```

云动作声明 `{"operation":"merge","resource":"itinerary","table":"routes","fields":["steps"]}`。只支持受管普通云数据库中的已声明字段，每次最多 16 列。酒店不把仅所有者可见的列、其他用途的数据库或完整旧快照交给云函数。函数收到 `state.current`、当前修订和冲突标志，可用 `{ patch: { steps: n + 1 } }` 提交补丁，或返回 `{ error: "WRITE_CONFLICT" }` 要求调用方处理。

酒店在同一事务内锁定该行和当前授权，校验数据代次、角色权限与表声明，执行签名模块后复核补丁字段、记录修订及配额。基准修订须与当前授权版本匹配且仍在最近 64 条保留的记录修订内。过旧或失权后重新获准的客户端须重新读取。合并不会调用付费连接器。网络中断后先核对结果，必要时用完全相同的请求编号及参数查回原回执。

查询只能使用声明的 `SELECT 投影 FROM 表 [JOIN 关联表 ON 引用列=关联表.id] [WHERE 列=:参数 [AND …]]` 子集。关键字使用大写，投影可为 `*`、`COUNT(*)` 或逗号连接的列名。关联语义是仅保留指向当前旅者可见目标行的源记录。最多六个等值条件。服务端将声明解析为查询计划，只执行固定的参数化语句。总数按可见范围计算。单次 `list` 最多返回 32 行，可用 `after` 续取。

## 订阅与断线

```ts
const cancel = new AbortController();
const selection = { table: "tasks", filter: { done: false } };
const options = { retries: 4, onInvalidate: () => rows.clear() };
for await (const update of db.watch(selection, cancel.signal, options)) {
  if (update.reset) rows.clear();
  for (const id of update.removed) rows.delete(id);
  for (const row of update.rows) rows.set(row.id, row);
}
```

`watch` 使用服务器规定间隔的增量轮询。也可直接调用 `subscribe`、`poll`、`unsubscribe`，每次轮询成功须替换旧游标。首次返回完整可见快照，后续给出新增和变更行、已移出结果的编号。失去行权限后只返回已知行的移除编号。更改筛选、账号、梦境、数据库、发布包、代次或权限策略，游标过期，或重复使用旧游标，均需重新取授权快照。断线期间的多次变化可能合并为一个最终状态。结果超过 32 行须缩小订阅范围。

`watch` 仅对明确的连接中断和游标缺口执行有限次退避重订阅。默认最多四次，可设置 0 至 10 次。通过 `onInvalidate` 清空临时视图，收到 `reset` 后按新快照重建。重订阅沿用随机流编号，旧响应丢失时仍只占一个名额。权限、数据代次、版本或额度错误会直接终止，需核验新的运行上下文。调用方持有的离线草稿另行保留，SDK 不自动重放写入。

关闭订阅只释放当前旅者、梦境、数据库、包、代次及隐私运行范围内的游标。关闭不读取内容，也不再次触发隐私提醒。断网或失权导致无法及时关闭时，游标在五分钟无活动后失效。

云端隐私库的筛选、计数、订阅和每次增量轮询都按实际对象检查。读取云端隐私文件夹的缩略图和高清预览同样要检查，命中酒店内存缓存时也要复核。待确认时只返回授权流程所需的信息。前端应等待酒店独立授权页的结果，再显示内容。业务调用方不能提交旅者的选择。

清除某个云端对象的偏好会关闭该旅者对这个对象的所有隐私订阅。结束运行或退出登录会关闭相关游标。兼容发布时，仍受支持且隐私声明兼容的旧包可以继续使用原有运行、待确认页面和游标。到期、强制更新、撤销或隐私范围变更将阻止旧包继续读取。重新发布历史包时，酒店会清除该目标摘要上次运行的临时授权。旧游标返回 `SUBSCRIPTION_RESET` 时，先清空旧视图，再按当前权限重新订阅。首次升级时，酒店会重置旧库中与现有云端运行对应的旅者及梦境的临时订阅。完整迁机后需重新登录并订阅。

调用 `db.limits()` 取得有效限制。默认每旅者每梦境最多八个订阅，最短轮询间隔一秒，游标五分钟无活动后失效。每分钟默认 1200 个计量单位，命名查询和计数各用四个单位，普通读取和轮询各用一个单位，写入按批内变更个数计量。单条记录最多 16 KiB，仍受酒店的旅者、梦境和成员存储额度约束。共享行计入所有者额度。

## 实例管理与回档

`recordAdministration(call).settings()` 可从造梦空间和后台读取开放模式与默认限额。修改仅限后台管理员。先用 `preview(modes)` 核对受影响的数据库和表，再用 `save(next, affected)` 提交策略修订及影响数量。收紧模式不会删除或转换旧表。前 100 个受影响数据库列出详情，`affected` 返回总数。

记录值沿用 `journal` 和 `record_blob` 的副本、去重、擦除屏障和检查点。`@record/` 是平台保留前缀，旧版读写和文件记录关联均拒绝使用。授权表独立于业务回档，回档不会恢复已撤销的共享。完整迁移还要保留 `managed_contract`、`managed_query`、`managed_item`、`managed_receipt` 等表。只复制业务值会丢失对象映射和权限边界。

专项验收由 `verify.mjs` 调用 `verify-records.mjs`。该测试使用临时签名、独立测试库和真实酒店端点，执行权限变更、并发写入及梦境级回档。联动 `platform/checks/verify-tandem.mjs` 在独立 HTTP 连接上控制断流，覆盖首次订阅响应丢失、请求未送达、确认丢失、单名额重订阅和回档后的三类旧写入。仅限隔离测试环境。
