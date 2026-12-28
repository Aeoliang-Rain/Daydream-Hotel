# 小程序数据迁入与版本升级

> **旧版数据工具**　本文保留旧版签名小程序的 `miniapp-data` 流程。下方 `pnpm build` 用于根工作区兼容回归。0.3.1 的单个梦境请查阅[造梦空间的数据迁移与发布](../platform/src/studio_data/README.md)，整套酒店请查阅[异机备份与接管](../platform/transfer/README.md)。

本流程适用于正式区中显式声明了 `data` 的本地签名小程序。它为小型书库、题库等应用提供共享只读数据集和用户私有记录。未声明的应用沿用原存储。旧 KV、集合、聊天、本机密钥、文件和离线队列均不自动复制。附件、成员间共享写入、上游订阅的首次数据授权和在线双写暂不支持。依赖这些能力的项目请先暂停迁入。

## 用书单试跑

1. 在测试实例中创建仓库。把 [reading-list.json](examples/reading-list.json) 的对象作为 `manifest.json` 的 `data` 字段，保留现有清单并启用 `permissions.collections` 及 `capabilities.required` 中的 `collections`。用旧工程对应的 SDK 构建，在受保护的版本标签上生成签名包。只提交声明和代码，原始记录、凭据及迁入包放在工作区外。
2. 在平台仓库用 Node 24 执行下面的命令。[books.jsonl](examples/books.jsonl) 只有两条虚构的公开书目。输出必须是未占用的私有路径。
3. 在原生客户端的仓库列表展开「数据迁移」，核实实例、应用、正式区、目标版本及摘要。签名包完成冻结后才会出现。选取生成的文件并预演。应看到 2 条新增、0 个归属和两步版本转换。清空文件可预演空库首发或当前数据升级。
4. 写协作者可预演应用资料。激活须由仍拥有仓库写入权且位于 `v*` 保护规则白名单的仓库所有者本人预演和确认。正式迁入前停止旧程序写入，记录最终导出点，备份并再次核对预演结果。不要把个人信息、口令或真实数据写入操作原因。
5. 开始停写验收，原代次继续可读。核对来源数量、引用、变更数量和版本路径。有误时取消。确认当前版本的数据更新后立即切换，新版本则等待目录发布在同一数据库事务内激活。刷新任务确认「已开放」，再用测试账号读取数据和检查写入。不得同时重新开放旧系统写入。

```sh
pnpm build
node scripts/miniapp-data.mjs inspect docs/examples/reading-list.json
node scripts/miniapp-data.mjs pack docs/examples/reading-list.json docs/examples/books.jsonl ../books.dddata
node scripts/miniapp-data.mjs check docs/examples/reading-list.json ../books.dddata
```

## 输入约定

`pack CONTRACT SOURCE OUTPUT [MODE VERSION]` 默认从版本 1 首次迁入。输入为 UTF-8 JSONL、单行字段的 CSV 或本机只读 SQLite 导出副本。JSONL 每行是一个记录对象。CSV 的首行必须为 `entity,key,sourceVersion,sourceOwner,value`，最后一列为双引号转义的 JSON 对象。SQLite 导出表名为 `daydream_export`，列名同上，`value` 为 JSON 文本。只使用可信的本地导出副本。工具不连接旧数据库服务，不执行用户提供的迁移代码。`check` 可检查现有 JSON 格式的 `.dddata` 包。SHA-256 用于核对规范化内容。增量包需要在线预演才能检查目标冲突。

```csv
entity,key,sourceVersion,sourceOwner,value
books,B1,1,,"{""title"":""Moon over the Garden""}"
```

- 保持 `sourceNamespace` 不变，用实体、归属和稳定来源键定位同一条记录。每次变更递增正整数 `sourceVersion`。超出安全整数的编号和带时区时间请在导出时显式转为字符串。拒绝重复键、未知字段、缺失引用和不安全整数。可空字段须显式写 `null`。
- `bootstrap` 只用于空目标。`insert` 追加书目，`merge` 按更高来源版本修订书目，内容及版本相同则复用。`retire` 仅接受显式键和空的 `value`，删除仍被引用的书目会被拒绝。省略记录不会触发删除。以上增量操作指定当前契约版本。`upgrade` 输入空行集，从当前版本连续执行到目标版本。
- 私有记录只支持首次迁入。`sourceOwner` 必须是原系统不可变标识。服务器运营者须独立核实来源控制权、授权范围、成员身份及期限后，在 `app_data_person_links` 中按实例、应用、命名空间和来源标识登记现有成员 UUID、非敏感证明编号及失效时间。无证明就停止迁入。上传者无法自助指定平台用户或权限。仅有书目时无需管理员介入。本机预演的模拟归属不会随包导出。
- 每个契约最多 16 版、16 KiB。每版最多 16 个实体，每个实体最多 32 个字段。输入文件上限 220 KiB。活动数据含保留键至多 1,000 行，受部署集合条数进一步限制，明文序列化总量至多 1 MiB，每条值至多 8 KiB。每应用至多 5 个待处理预演。预演有效 1 小时，验收最多 15 分钟。超时在下次访问或发布时清理候选并解锁。预演期间有人写入就重新预演。

部署可用 `MANAGED_DATA_LIMITS_JSON` 调低限额，例如 `{"maxRows":500,"maxBytes":524288,"maxPackageBytes":131072,"maxPlans":2,"reviewMinutes":8}`。未指定字段沿用上述上限。发布时重新校验候选摘要、记录、引用和容量，超限则保留当前代次。

## 版本与 SDK

历史只能追加。样例第 2 版把 `finished` 扩展为 `status` 并保留原值，第 3 版核对映射一致后才移除旧字段。允许的转换还有 `rename` 和 `default`。不得通过改版本把私有数据改成公开资料。首次或跨版本发布需在目录和数据都准备好后一起切换。

```ts
import { managedData } from "@daydream/sdk";

const books = await managedData.list({ entity: "books", limit: 10 });
const first = books.items[0];
if (first) {
  await managedData.put({
    entity: "progress",
    key: first.key,
    expectedRevision: 0,
    epoch: books.epoch,
    value: { isbn: first.key, status: "reading" },
  });
}
```

已存在的行须使用最近读取的 `revision` 更新。分页传上页的 `epoch` 和末条 `key` 作为 `after`。切换后丢弃旧游标、重载新包并重新读取，禁止盲目重放旧写入。测试可在 `createMockHost` 注入 `managedData.list` 和 `managedData.put`，正式宿主只接收已签名包的调用。

## 取消、恢复和保密

候选与活动内容在数据库内使用分应用密钥加密。备份时安全保留对应 `AUTH_SECRET`，切勿直接替换，否则数据无法解密。授权与任务摘要仍是敏感运营信息。迁入包本身是明文，限制读权限、传输使用 HTTPS，验收后按来源约定处置。审计表 `app_data_audit` 保留操作和原因。

确认前或尚未发布时可以取消，原代次保持不变。发布失败先刷新任务，核对是否已经提交，未开放可在窗口内重试或取消。开放后有新写入时用新来源版本或新契约向前修复。灾难恢复时先停写，在隔离库恢复同批数据库、应用包和密钥，核对最新变更与删除要求后再切换。无自动覆盖活动库的回滚按钮。
