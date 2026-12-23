import { Button, ProgressBar, Spinner } from "@fluentui/react-components";
import {
  ArrowDownloadRegular,
  ArrowSyncRegular,
  ArrowUploadRegular,
  PeopleRegular,
  TableEditRegular,
} from "@fluentui/react-icons";
import { useState } from "react";
import type { DataTask } from "../../../platform/sdk/src/migration";
import { MigrationExport, MigrationImport } from "./MigrationImport";
import { MigrationMembers, MigrationRules } from "./MigrationRules";
import { amount, labels, useMaintenance, when } from "./MigrationSession";
import { MigrationTasks } from "./MigrationTasks";
import "./Migration.css";

type Choice = "import" | "export" | "migrate" | "grant" | "tasks";
export function MigrationPanel({
  hotel,
  dream,
  published,
}: { hotel: string; dream: string; published: () => void }) {
  const { dialog, busy, error, info, ctx, reload, progress, stop } = useMaintenance(
    hotel,
    dream,
    published,
  );
  const [active, select] = useState<Choice>("tasks");
  const [resume, set] = useState<DataTask>();
  const close = () => {
    set(undefined);
    select("tasks");
  };
  const data = ctx?.data;
  return (
    <section className="stack migration">
      <div className="creatorIdentity">
        <h2>数据与迁移</h2>
        <Button
          icon={<ArrowSyncRegular />}
          disabled={busy}
          onClick={() => {
            close();
            reload();
          }}
        >
          刷新数据
        </Button>
      </div>
      {ctx && data && (
        <div className="stack transferScope">
          <div className="creatorIdentity">
            <strong>
              {data.owner ? "创建者" : "受托维护者"} · {data.title}
            </strong>
            <strong>
              正式环境 · 修订 {data.revision} · 结构 v{data.schema}
            </strong>
          </div>
          <div className="transferFields">
            <div>
              酒店 · <code>{hotel}</code>
            </div>
            <div>
              项目 · <code>{dream}</code>
            </div>
          </div>
          <div>
            当前版本 · <code>{data.currentDigest ?? "未发布"}</code>
          </div>
          <div>
            共 {data.records} 条记录 · {data.files} 个附件 · {amount(data.bytes)}
          </div>
          <div>
            {labels(data.permissions)}
            {data.expires && <> · {when(data.expires)} 到期</>}
          </div>
        </div>
      )}
      {busy && !progress && <Spinner size="small" label="正在核对酒店数据" />}
      {progress && (
        <div className="stack transferReview">
          <ProgressBar aria-label="数据传输" value={progress.done} max={progress.total} />
          <div className="creatorIdentity">
            <span>
              已传输 {progress.done.toLocaleString()} / {amount(progress.total)}
            </span>
            <Button
              onClick={() => {
                stop();
                close();
              }}
            >
              在分片完成后暂停
            </Button>
          </div>
        </div>
      )}
      {info && <output>{info}</output>}
      {error && <div role="alert">{error}</div>}
      {ctx &&
        data &&
        (!data.enabled ? (
          <>
            <div>酒店尚未启用数据维护。请联系实例管理员配置数据密钥。</div>
            {data.owner && <MigrationMembers m={ctx} />}
          </>
        ) : (
          <>
            {active === "tasks" && (
              <div className="row">
                {ctx.can("import") && (
                  <Button
                    icon={<ArrowUploadRegular />}
                    disabled={busy}
                    onClick={() => select("import")}
                  >
                    导入内容
                  </Button>
                )}
                {ctx.can("export") && (
                  <Button
                    icon={<ArrowDownloadRegular />}
                    disabled={busy}
                    onClick={() => select("export")}
                  >
                    导出内容
                  </Button>
                )}
                {ctx.can("migrate") && (
                  <Button
                    icon={<TableEditRegular />}
                    disabled={busy}
                    onClick={() => select("migrate")}
                  >
                    迁移结构
                  </Button>
                )}
                {data.owner && (
                  <Button icon={<PeopleRegular />} disabled={busy} onClick={() => select("grant")}>
                    管理委派
                  </Button>
                )}
              </div>
            )}
            {active === "import" && ctx.can("import") && (
              <MigrationImport m={ctx} resume={resume} close={close} />
            )}
            {active === "export" && ctx.can("export") && <MigrationExport m={ctx} close={close} />}
            {active === "migrate" && ctx.can("migrate") && <MigrationRules m={ctx} close={close} />}
            {active === "grant" && data.owner && (
              <>
                <MigrationMembers m={ctx} />
                <Button disabled={busy} onClick={close}>
                  返回任务
                </Button>
              </>
            )}
            {active === "tasks" && (
              <MigrationTasks
                key={JSON.stringify([
                  data.authority,
                  data.revision,
                  data.schema,
                  data.currentDigest,
                ])}
                m={ctx}
                resume={(task) => {
                  set(task);
                  select("import");
                }}
              />
            )}
          </>
        ))}
      {dialog}
    </section>
  );
}
