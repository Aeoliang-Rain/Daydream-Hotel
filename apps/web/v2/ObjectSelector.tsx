import { Field, Input, Select } from "@fluentui/react-components";
import type { ObjectGrant, Selection } from "./AutomationPolicy";

const labels = {
  get: "读取内容和修订号",
  preview: "预览前 80 个字符",
  search: "检查是否包含指定文字",
  changed: "检查修订号是否已变化",
};
export function ObjectDescription({ item }: { item: ObjectGrant }) {
  return (
    <p data-private="" style={{ overflowWrap: "anywhere" }}>
      {labels[item.mode]} · {item.cloud ? "酒店云端" : "本地资源"} <bdi>{item.resource}</bdi> · 对象{" "}
      {item.object}
      {item.mode === "changed" && <> · 比对修订号 {item.revision}</>}
      {item.mode === "search" && (
        <>
          {" "}
          · 查找「<bdi>{item.query}</bdi>」
        </>
      )}
    </p>
  );
}
export function ObjectSelector({
  scope,
  patch,
}: { scope: Selection; patch: (v: Partial<Selection>) => void }) {
  const rows = scope.info.resources;
  if (!rows?.length) return null;
  const item = scope.object;
  const resource = rows.find((x) => x.id === item?.resource);
  return (
    <fieldset data-private="">
      <legend>单独授权读取一个对象</legend>
      <Field label="数据库或文件夹">
        <Select
          value={resource?.id ?? ""}
          onChange={(_, d) =>
            patch({
              object: d.value
                ? {
                    resource: d.value,
                    object: "",
                    mode: "preview",
                    ...(rows.find((r) => r.id === d.value)?.location === "cloud"
                      ? { cloud: true as const }
                      : {}),
                  }
                : undefined,
            })
          }
        >
          <option value="">不授权读取对象</option>
          {rows.map((x) => (
            <option key={x.id} value={x.id}>
              {x.location === "cloud" ? "酒店云端" : "本机"} · {x.label} · {x.id}
            </option>
          ))}
        </Select>
      </Field>
      {item && resource && (
        <>
          <p>
            仅限本次梦境运行。新配对工具不继承登录时的免提醒。请勿同时授权画面或其他动作。即使使用预览和检索，工具也需要你的授权。
            {resource.classification === "private"
              ? item.cloud
                ? "需要隐私确认时，请从自动化授权页打开酒店授权页。"
                : "需要隐私确认时，请从自动化授权页打开本机提示。"
              : ""}
          </p>
          <Field label={item.cloud ? "记录键（完整匹配）" : "对象 UUID"}>
            <Input
              value={item.object}
              onChange={(_, d) =>
                patch({ object: { ...item, object: item.cloud ? d.value : d.value.trim() } })
              }
            />
          </Field>
          <Field label="允许的操作">
            <Select
              value={item.mode}
              onChange={(_, d) =>
                patch({
                  object: {
                    ...(item.cloud ? { cloud: true as const } : {}),
                    resource: item.resource,
                    object: item.object,
                    mode: d.value as ObjectGrant["mode"],
                  },
                })
              }
            >
              {Object.entries(labels).map(([key, label]) => (
                <option key={key} value={key}>
                  {label}
                </option>
              ))}
            </Select>
          </Field>
          {item.mode === "changed" && (
            <Field label={item.cloud ? "原修订号（64 位摘要）" : "原修订号 UUID"}>
              <Input
                value={item.revision ?? ""}
                onChange={(_, d) => patch({ object: { ...item, revision: d.value.trim() } })}
              />
            </Field>
          )}
          {item.mode === "search" && (
            <Field label="只许查找以下文字">
              <Input
                value={item.query ?? ""}
                maxLength={128}
                onChange={(_, d) => patch({ object: { ...item, query: d.value } })}
              />
            </Field>
          )}
        </>
      )}
    </fieldset>
  );
}
