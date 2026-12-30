import type { TableMode, TablePermission } from "../../../platform/sdk/src/records";

export const tableModes: Record<TableMode, string> = {
  strict: "严格",
  mixed: "混合",
  free: "自由",
};
export const tablePermissions: Record<TablePermission, string> = {
  own: "本人读写",
  members: "全员读本人改",
  readOnly: "全员只读",
  admin: "仅管理端",
};
export const effects = { create: "新增", read: "读取", update: "修改", delete: "删除" };
