import { Button } from "@fluentui/react-components";
import { useState } from "react";
import { type StudioCapabilities, developer } from "../../../platform/sdk/src/developer";
import { post, rpc, windowsClient } from "./connection";

type Tool = {
  id: string;
  caller: string;
  expiresIn: number;
  approval?: { digest: string; views: string[] };
};

export function StudioTools({
  dream,
  digest,
  revision,
  base,
  publishable,
}: {
  dream: string;
  digest: string;
  revision: string;
  base: string | null;
  publishable: boolean;
}) {
  const [tools, list] = useState<Tool[]>([]);
  const [info, show] = useState<StudioCapabilities>();
  const [busy, wait] = useState(false);
  const [status, tell] = useState("");
  const manage = async (tool?: Tool, publish = false) => {
    if (busy) return;
    wait(true);
    tell("");
    try {
      if (tool?.approval) {
        await post("studio-build", { op: "revoke", id: tool.id });
        tell("开发工具授权已撤销。");
      }
      const report = await developer(rpc).capabilities(dream, digest);
      if (
        report.dream !== dream ||
        report.digest !== digest ||
        report.base !== base ||
        report.revision !== revision ||
        !report.candidate.signed
      )
        throw Error("CANDIDATE_CHANGED");
      show(report);
      if (tool && !tool.approval) {
        if (
          !windowsClient ||
          !report.host.tools ||
          (publish && !(publishable && report.candidate.eligible))
        )
          throw Error("UNAVAILABLE");
        await post("studio-build", {
          op: "allowCandidate",
          id: tool.id,
          dream,
          digest,
          base,
          publish,
        });
        tell(
          publish
            ? "已允许发起一次兼容上架请求。实际上架仍需本人确认。"
            : "已允许查询这个候选的状态。",
        );
      }
      if (windowsClient && report.host.tools)
        list((await post("studio-build", { op: "list" })).tools);
    } catch {
      show(undefined);
      tell("无法确认该候选的权限或状态，请刷新项目并核对登录与配对码。");
    } finally {
      wait(false);
    }
  };
  return (
    <details>
      <summary>候选能力与开发工具</summary>
      <p>查询不会上架。发布时仍会重新取源，复核条款、权限与数据变更。</p>
      <Button disabled={busy} onClick={() => void manage()}>
        {windowsClient ? "查询能力和本机配对请求" : "查询当前能力"}
      </Button>
      {info && (
        <div className="stack">
          <code>
            提交 {info.revision} · 输入 SHA-256 {info.inputSha256}
          </code>
          <span>
            实例预编译 WASM {info.instance.allowWasm ? "开放" : "关闭"} · Rust 源码
            {info.instance.allowRust ? (info.instance.rustOnline ? "可用" : "节点离线") : "关闭"} ·
            本地编译 {info.host.compileLocal ? "可用" : "不可用"}
          </span>
          <span>
            构建队列还可提交 {info.quota.remaining}/{info.quota.limit} 个 · 登录上架权限{" "}
            {info.authorization.publish ? "可申请执行" : "不可用"} · 来源许可{" "}
            {info.candidate.sourcePolicy ? "已满足" : "待核对"} · 候选{" "}
            {info.candidate.eligible ? "可进入发布复核" : "当前不可发布"}
          </span>
          {windowsClient && info.host.tools && (
            <>
              <p>核对工具窗口的配对码。授权限当前登录与这个候选，十分钟内有效。可单独撤销。</p>
              <code>{location.origin}/agent/v1/studio-build</code>
              {tools.map((tool) => (
                <div key={tool.id} className="stack">
                  <span>
                    <bdi>{tool.caller}</bdi> · {tool.expiresIn} 秒内有效
                  </span>
                  <code>{tool.id}</code>
                  {tool.approval ? (
                    <>
                      <code>{tool.approval.digest}</code>
                      <span>
                        {tool.approval.views.includes("compile")
                          ? "本地编译"
                          : tool.approval.views.includes("publish")
                            ? "查询和一次上架请求"
                            : "查询候选"}
                      </span>
                      <Button disabled={busy} onClick={() => void manage(tool)}>
                        撤销开发授权
                      </Button>
                    </>
                  ) : (
                    <div className="row">
                      <Button disabled={busy} onClick={() => void manage(tool)}>
                        仅允许查询此候选
                      </Button>
                      <Button
                        disabled={busy || !publishable || !info.candidate.eligible}
                        onClick={() => void manage(tool, true)}
                      >
                        允许查询和一次兼容上架请求
                      </Button>
                    </div>
                  )}
                </div>
              ))}
            </>
          )}
        </div>
      )}
      <output>{status}</output>
    </details>
  );
}
