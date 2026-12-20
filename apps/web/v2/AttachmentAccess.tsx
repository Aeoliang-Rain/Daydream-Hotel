import {
  type AttachmentGrant,
  type AttachmentPolicy,
  validateFileGrant,
} from "../../../platform/sdk/src/attachment-access";

export type AttachmentPrompt = {
  kind: "attachment";
  folder: string;
  id: string;
  name: string;
  grant: AttachmentGrant;
};

export async function confirmAttachment(
  gesture: boolean,
  folder: string,
  operation: Record<string, unknown>,
  policy: (id: string) => Promise<AttachmentPolicy>,
  askOwner: (input: AttachmentPrompt) => Promise<string | null>,
  active: () => boolean,
) {
  if (!gesture) throw Error("FOREGROUND_REQUIRED");
  const { id, revision, independent, linked, ceiling } = operation;
  if (typeof id !== "string") throw Error("INVALID_FILE_POLICY");
  const grant = { revision, independent, linked, ceiling };
  validateFileGrant(id, grant);
  const current = await policy(id);
  if (!active()) throw Error("PRIVACY_CONTEXT_CHANGED");
  if (current.revision !== grant.revision) throw Error("FILE_POLICY_CHANGED");
  if (
    (await askOwner({ kind: "attachment", folder, id, name: current.name, grant })) !== "confirmed"
  )
    throw Error("OPERATION_DENIED");
  if (!active()) throw Error("PRIVACY_CONTEXT_CHANGED");
}
export function AttachmentAccess({ request: p }: { request: AttachmentPrompt }) {
  const { linked, independent, ceiling } = p.grant;
  return (
    <div style={{ overflowWrap: "anywhere" }}>
      <p>
        <bdi>{p.folder}</bdi> · <bdi>{p.name}</bdi>
        <br />
        文件编号 {p.id}
      </p>
      <p>
        这次操作会替换原有授权。接收者可读取和保存原件、缩略图及高清预览，没有修改、删除和转授权权限。已保存的副本无法收回。
      </p>
      <p>独立授权 · {independent.length} 位旅者，不随记录撤权。</p>
      {independent.map((member) => (
        <div key={member}>
          <bdi>{member}</bdi>
        </div>
      ))}
      {linked ? (
        <>
          <p>关联记录 {linked}</p>
          <p>继承授权 · 仅以下 {ceiling.length} 位旅者在能读取此记录期间可以通过关联读取附件。</p>
          {ceiling.map((member) => (
            <div key={member}>
              <bdi>{member}</bdi>
            </div>
          ))}
        </>
      ) : (
        <p>不保留记录关联。</p>
      )}
      {!independent.length && !ceiling.length && <p>更新后仅你自己可以读取。</p>}
    </div>
  );
}
