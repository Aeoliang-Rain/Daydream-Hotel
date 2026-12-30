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
        "permission": "members",
        "columns": {
          "title": { "type": "text", "required": true },
          "done": { "type": "boolean", "required": true }
        }
      },
      "notes": {
        "columns": {
          "taskId": { "type": "uuid", "required": true },
          "memo": { "type": "text", "required": true }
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
- `permission` 决定整张表中每条记录的读写范围。省略时取 `own`。每张表只用一档，所有字段共用该档。上例中，任务标题和完成状态对同一酒店的梦境成员可见，备注保存在另一张本人表中，由 `taskId` 关联。
- 隐私数据按用途分库。创建隐私资源须填写具体用途、内容清单和修订。当前直接数据入口对隐私库返回 `PRIVACY_REQUIRED`，对函数专用库返回 `RECORD_DENIED`。隐私库使用 `startCloudSession(...).records(resource)`，由酒店决定是否需要独立可信界面的读取提醒。函数专用库只能通过获准动作处理。加密对象另由酒店本地后端与设备密钥库处理。
- 兼容更新须保持既有库的结构、访问边界及隐私修订。变更会触发 `RECORD_SCHEMA_CHANGED`。使用独立的资源标识声明新库，并先核对数据维护的影响。新增或调整命名查询时使用新的名称或版本。发布后不能替换已绑定的同名同版本查询。

## 四档表权限

| `permission` | 普通成员新增 | 普通成员查看 | 普通成员修改和删除 |
| --- | --- | --- | --- |
| `own` 本人读写 | 本人记录 | 本人记录 | 本人记录 |
| `members` 全员读本人改 | 本人记录 | 全员记录 | 本人记录 |
| `readOnly` 全员只读 | 拒绝 | 全员记录 | 拒绝 |
| `admin` 仅管理端 | 拒绝 | 拒绝 | 拒绝 |

“全员”限同一酒店、同一梦境内当前有资格访问的旅者。后来加入者也能看见已经发布的全员可读记录。酒店核定创建者，按梦境返回成员编号。登录、梦境准入、版本级读写授权、隐私、可用结构模式和额度仍须逐项满足。数据库的 `access: "owner"` 表示允许经当前旅者的受管数据接口访问，表内记录的可见范围由 `permission` 决定。表档位不授予文件访问权。管理端使用独立的数据维护权限，梦境成员角色本身不会改变上表。普通库与隐私库的表都可选择这四档，省略时均为本人读写。隐私读取仍需独立的对象授权，表级共享不授予解密权，也不会把他人记录加入本人的离线同步。键值始终按本人隔离。本版不提供自定义行级策略。

严格结构和本人读写分别是两个独立默认值。建表和发布预览展示每张表的实际结构和权限。调整表访问范围也会改变库的契约，即使版本允许旅者稍后更新，同一个库也不能同时按两个权限范围解释。

设计参考[腾讯云早期《开发指南》第 30–31 页](https://main.qcloudimg.com/raw/document/product/pdf/876_19345_cn.pdf#page=30)按集合统一设档和创建者归属的方式。梦境由不同造梦者提供代码，酒店只向指定版本的指定函数开放所需表操作。[CloudBase 函数访问控制](https://docs.cloudbase.net/cloud-function/security-rules)提供区分调用者与入口的参考。酒店还将函数能执行的表操作与业务角色判断分开，见[记录云函数](./functions.md#记录云函数)。

## 访问数据

梦境前端发送业务意图并负责展示。梦境本地后端选择数据库、操作和交付给前端的内容。酒店本地后端核验实际发起调用的梦境模块，并把此次调用与账号、梦境、版本和数据代次绑定。宿主属于酒店前端，知道打开的页面和它的依赖不能证明调用来源。酒店云端按照签名包和当前授权再次核权。浏览器内运行的酒店本地后端与远程部署的兼容性 Web 本地后端遵循同一分工。

下例展示酒店适配器中的数据操作。每一步都需要对应业务调用的受信上下文，连接凭据不会交给梦境页面。正式梦境可参考公告示例，由本地模块声明 `records.request` 及 `{ resource, operation }`。隐私内容也能用于展示，包括梦境本地后端决定原样显示的日记全文。能否读取由发起路径、酒店授权和资源范围决定。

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

参见[记录云函数](functions.md#记录云函数)及独立示例仓库中的「云端同行」项目 `tandem`。实例管理员必须先开放云函数，旅者同时授权对应版本的记录读写和指定前端的合并动作。

```ts
const db = cloudRecords(call, context, "itinerary");
const row = await db.get("routes", id);
if (row) {
  const remote = cloudFunctions(call, context, "main");
  const result = await remote.merge("journey.advance", 1, row, {}, requestId);
  console.log(result.value.revision);
}
```

云动作声明 `{"operation":"merge","resource":"itinerary","table":"routes","fields":["steps"]}`。只支持受管普通云数据库中的已声明字段，每次最多 16 列。酒店只把合并声明中列出的字段投影交给函数，其他表和完整旧快照不会随调用传入。函数收到 `state.current`、当前修订和冲突标志，可用 `{ patch: { steps: n + 1 } }` 提交补丁，或返回 `{ error: "WRITE_CONFLICT" }` 要求调用方处理。

酒店先检查当前授权和记录，释放数据库连接后执行签名模块，提交前再次核对角色、数据代次、版本、表权限、补丁字段、记录修订及配额。基准修订须仍在最近 64 条保留的记录修订内。过旧时须重新读取。合并不会调用付费连接器。网络中断后先核对结果，必要时用完全相同的请求编号及参数查回原回执。

## 查询与附件

查询只能使用声明的 `SELECT 投影 FROM 表 [JOIN 关联表 ON 引用列=关联表.id] [WHERE 列=:参数 [AND …]]` 子集。关键字使用大写，投影可为 `*`、`COUNT(*)` 或逗号连接的列名。关联语义是仅保留指向当前旅者可见目标行的源记录。最多六个等值条件。服务端将声明解析为查询计划，只执行固定的参数化语句。总数按可见范围计算。单次 `list` 最多返回 32 行，可用 `after` 续取。

列表、计数、投影、查询、关联双方、订阅快照与增量都按同一表档位处理。关联不会授予对另一张表的访问权。整批中有一个变更越权时，其他变更也不会提交。`overwrite` 只更改冲突处理方式，不能改变权限。

文件可由所有者独立授权，也可关联本人拥有的普通全员可读记录。后一种方式同时要求记录仍可读、接收者位于文件继承上限内、文件及隐私判定通过。后来加入的成员即使能读全表，也不能自动取得其中的附件。加密文件的单次上传只覆盖本次选定的密文和目标版本，详见[附件授权](./sdk/attachment-access.md)。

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

清除某个云端对象的偏好会关闭该旅者对这个对象的所有隐私订阅。结束运行或退出登录会关闭相关游标。兼容发布时，仍受支持且隐私声明兼容的旧包可以继续使用原有运行、待确认页面和游标。到期、强制更新、撤销或隐私范围变更将阻止旧包继续读取。重新发布历史包时，酒店会清除该目标摘要上次运行的临时授权。旧游标返回 `SUBSCRIPTION_RESET` 时，先清空旧视图，再按当前权限重新订阅。完整迁机后需重新登录并订阅。

调用 `db.limits()` 取得有效限制。默认每旅者每梦境最多八个订阅，最短轮询间隔一秒，游标五分钟无活动后失效。每分钟默认 1200 个计量单位，命名查询和计数各用四个单位，普通读取和轮询各用一个单位，写入按批内变更个数计量。单条记录最多 16 KiB，仍受酒店的旅者、梦境和成员存储额度约束。共享行计入所有者额度。

## 实例管理与回档

`recordAdministration(call).settings()` 可从造梦空间和后台读取开放模式与默认限额。修改仅限后台管理员。先用 `preview(modes)` 核对受影响的数据库和表，再用 `save(next, affected)` 提交策略修订及影响数量。收紧模式不会删除或转换旧表。前 100 个受影响数据库列出详情，`affected` 返回总数。

记录值沿用 `journal` 和 `record_blob` 的副本、去重、擦除屏障和检查点。`@record/` 是平台保留前缀，业务键和附件关联不能直接指定这个前缀。授权表独立于业务回档，回档不会恢复已撤销的共享。完整迁移还要保留 `managed_contract`、`managed_query`、`managed_item`、`managed_function_scope`、`managed_receipt` 等表。只复制业务值会丢失对象映射和权限边界。

专项验收由 `verify.mjs` 调用 `verify-records.mjs`。该测试使用临时签名、独立测试库和真实酒店端点，执行权限变更、并发写入及梦境级回档。联动 `platform/checks/verify-tandem.mjs` 在独立 HTTP 连接上控制断流，覆盖首次订阅响应丢失、请求未送达、确认丢失、单名额重订阅和回档后的三类旧写入。`checks/verify-bulletin.mjs` 在同一张全员只读表验证授权发布、重试、撤权、换版和跨梦境隔离，`verify-storage.mjs` 核对加密文件单次授权。仅限隔离测试环境。
