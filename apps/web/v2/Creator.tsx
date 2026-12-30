import { Button, Field, Select, Tab, TabList } from "@fluentui/react-components";
import {
  AddRegular,
  ArrowSyncRegular,
  BoxRegular,
  BranchForkRegular,
  ChevronUpRegular,
  DataUsageRegular,
  DatabaseRegular,
  LockClosedRegular,
  PaymentRegular,
  StoreMicrosoftRegular,
} from "@fluentui/react-icons";
import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { context } from "../../../platform/sdk/src/client";
import { type DataProject, studioProjects } from "../../../platform/sdk/src/migration";
import { ConnectorSettings } from "./CloudPanel";
import { CreatorBuilds } from "./CreatorBuilds";
import { CreatorGit } from "./CreatorGit";
import { type Current, NewProject, type Run, dev } from "./CreatorSource";
import { ListingPanel } from "./ListingPanel";
import { MigrationPanel } from "./MigrationPanel";
import { PolicyPanel } from "./PolicyPanel";
import { StudioLab } from "./StudioLab";
import { post, rpc, windowsClient } from "./connection";
import "./Creator.css";

const sections = {
  builds: ["构建与发布", BoxRegular],
  page: ["大厅资料", StoreMicrosoftRegular],
  policy: ["授权", LockClosedRegular],
  bills: ["服务与账单", PaymentRegular],
  transfer: ["数据与迁移", DatabaseRegular],
  restore: ["数据回档", DataUsageRegular],
} as const;
type Section = keyof typeof sections;
export function Creator({
  hotel,
  debug,
  run,
  history,
}: { hotel: string; debug: boolean; run: Run; history: (dream: string) => ReactNode }) {
  const [projects, set] = useState<Current[]>();
  const [shared, assign] = useState<DataProject[]>([]);
  const [issue, warn] = useState(false);
  const [opening, create] = useState<boolean>();
  const [id, pick] = useState("");
  const [community, available] = useState(false);
  const [connection, feedback] = useState("");
  const [tools, allowTools] = useState(false);
  const [forge, enableForge] = useState<boolean>();
  const [publicGitOrigin, registerOrigin] = useState<string>();
  const [tab, select] = useState<Section>("builds");
  const [loading, wait] = useState(true);
  const [notice, tell] = useState("");
  const latest = useRef(0);
  const refresh = useCallback(async () => {
    const ticket = ++latest.current;
    wait(true);
    try {
      const [rows, state, sharedRows, portal] = await Promise.all([
        dev.projects(),
        dev.forge.state().catch(() => undefined),
        studioProjects(rpc).catch(() => undefined),
        windowsClient ? undefined : post("community", { action: "status" }).catch(() => undefined),
      ]);
      if (ticket !== latest.current) return;
      const grants = (sharedRows ?? []).filter(
        (v) => !v.owner && !rows.some((p) => p.id === v.dream),
      );
      warn(!sharedRows);
      assign(grants);
      set(rows);
      enableForge(state?.enabled);
      allowTools(Boolean(state?.gitSupported));
      available(Boolean(state?.community && (windowsClient || (portal?.configured && context()))));
      registerOrigin(state?.publicGitOrigin);
      pick((prev) =>
        rows.some((v) => v.id === prev) || grants.some((v) => v.dream === prev)
          ? prev
          : (rows[0]?.id ?? grants[0]?.dream ?? ""),
      );
      create((prev) => prev ?? (!rows.length && !grants.length));
    } finally {
      if (ticket === latest.current) wait(false);
    }
  }, []);
  useEffect(() => {
    run(refresh);
    return () => {
      latest.current++;
    };
  }, [refresh, run]);
  const communityWindow = (action: "open" | "disconnect") =>
    run(async () => {
      await post(windowsClient ? "forge-ui" : "community", { action });
      feedback(
        action === "open"
          ? "已在独立窗口打开。请使用本人的 Forgejo 账号登录，最长连接半小时。"
          : "已断开社区连接，请关闭独立窗口。",
      );
    });
  const project = projects?.find((v) => v.id === id);
  const choose = (v: string) => {
    pick(v);
    select("builds");
    tell("");
    create(false);
  };
  const created = async (v: string) => {
    choose(v);
    tell("项目已创建。请核对来源，选择固定提交构建。");
    await refresh();
  };
  return (
    <div className="creator stack">
      <div className="creatorToolbar">
        {projects && (projects.length || shared.length) ? (
          <Field label="当前项目">
            <Select value={id} disabled={loading} onChange={(_, v) => choose(v.value)}>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.title} · {p.slug}
                </option>
              ))}
              {shared.map((p) => (
                <option key={p.dream} value={p.dream}>
                  受托 · {p.title} · {p.dream}
                </option>
              ))}
            </Select>
          </Field>
        ) : null}
        <Button icon={<ArrowSyncRegular />} disabled={loading} onClick={() => run(refresh)}>
          刷新
        </Button>
        {!debug && projects && (
          <Button
            icon={opening ? <ChevronUpRegular /> : <AddRegular />}
            aria-expanded={!!opening}
            onClick={() => create(!opening)}
          >
            {opening ? "收起创建表单" : "创建梦境"}
          </Button>
        )}
      </div>
      {!debug && forge && !community && (
        <small>
          Forgejo
          社区入口暂未开放。请由管理员配置可信的独立域名并启用对应入口。仓库来源和发布审批仍可使用。
        </small>
      )}
      {!debug && community && (
        <div className="creatorToolbar">
          {windowsClient ? (
            <Button onClick={() => communityWindow("open")}>打开 Forgejo 社区</Button>
          ) : (
            <Button
              as="a"
              href={`./client/community-open?context=${encodeURIComponent(context() ?? "")}`}
              target="_blank"
              rel="noopener"
            >
              打开 Forgejo 社区
            </Button>
          )}
          <Button appearance="subtle" onClick={() => communityWindow("disconnect")}>
            断开社区连接
          </Button>
          {connection && <output>{connection}</output>}
        </div>
      )}
      {!debug && projects && <CreatorGit hotel={hotel} run={run} available={tools} />}
      {issue && !debug && <output>暂时无法读取受托项目。请核对连接并刷新。</output>}
      {loading && !projects && <output>正在读取项目清单…</output>}
      {!loading && !projects && <output>未能读取项目。请检查酒店连接后刷新。</output>}
      {!debug && forge === undefined && projects && (
        <output>暂时无法核实 Forgejo 的连接。仍可登记公开来源。</output>
      )}
      {!debug && opening !== undefined && (
        <div hidden={!opening}>
          <NewProject
            forge={!!forge}
            publicGitOrigin={publicGitOrigin}
            run={run}
            created={created}
          />
        </div>
      )}
      {notice && !project?.current_digest && !opening && !debug && <output>{notice}</output>}
      {project && (
        <section key={project.id} className="stack">
          <div className="creatorIdentity">
            <div>
              <BranchForkRegular aria-hidden />
              <h2>{project.title}</h2>
            </div>
            <small>
              创建者 · {project.slug} ·{" "}
              {project.unlisted ? "大厅已隐藏" : project.current_digest ? "已发布" : "未上架"}
            </small>
            <details>
              <summary>项目编号</summary>
              <code>{project.id}</code>
            </details>
          </div>
          {!debug && (
            <TabList
              className="creatorNav"
              aria-label="项目管理"
              selectedValue={tab}
              onTabSelect={(_, d) => select(d.value as Section)}
            >
              {Object.entries(sections).map(([k, [title, Icon]]) => (
                <Tab key={k} value={k} icon={<Icon />}>
                  {title}
                </Tab>
              ))}
            </TabList>
          )}
          {(tab === "builds" || debug) && (
            <CreatorBuilds
              project={project}
              run={run}
              refresh={refresh}
              debug={debug}
              preview={debug ? (job) => <StudioLab project={project} candidate={job} /> : undefined}
              onQueued={() => tell("")}
            />
          )}
          {!debug && tab === "page" && <ListingPanel dream={id} run={run} refresh={refresh} />}
          {!debug && tab === "policy" && <PolicyPanel product="studio" dream={id} run={run} />}
          {!debug && tab === "bills" && <ConnectorSettings dream={id} payer="creator" />}
          {!debug && tab === "transfer" && (
            <MigrationPanel key={id} hotel={hotel} dream={id} published={() => run(refresh)} />
          )}
          {!debug && tab === "restore" && history(id)}
        </section>
      )}
      {!debug &&
        !project &&
        shared.some(
          (v) => v.dream === id && v.permissions.some((p) => p === "policy" || p === "quota"),
        ) && <PolicyPanel key={`policy-${id}`} product="studio" dream={id} run={run} />}
      {!debug && !project && shared.some((v) => v.dream === id) && (
        <MigrationPanel key={id} hotel={hotel} dream={id} published={() => run(refresh)} />
      )}
      {debug && !project && <StudioLab />}
      {!debug && !opening && projects && !projects.length && !shared.length && (
        <p>暂时没有项目。选择“创建梦境”登记源码。</p>
      )}
    </div>
  );
}
