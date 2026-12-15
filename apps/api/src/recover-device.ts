import { userInfo } from "node:os";
import { sql } from "drizzle-orm";
import { z } from "zod";
import { createDatabase, first } from "./db/index.js";
import { state } from "./modules/chat/state.js";

// Local operator command. No HTTP route, no user session and no master key.
const uuid = z.string().uuid();
async function recover() {
  const [username, request, device, reason] = z
    .tuple([z.string().min(1).max(120), uuid, uuid, z.string().trim().min(4).max(240)])
    .parse(process.argv.slice(2));
  const instance = uuid.parse(process.env.INSTANCE_ID);
  const handle = createDatabase(z.string().min(1).parse(process.env.DATABASE_URL));
  try {
    await handle.db.transaction(async (tx) => {
      await state(tx, instance);
      const ticket = await first(
        tx,
        sql`insert into chat_local_recoveries
      (request_id,instance_id,user_id,device_id,identity,operator_name,reason)
      select r.id,r.instance_id,r.user_id,r.device_id,r.identity,${userInfo().username},${reason}
      from chat_device_requests r join users u on u.id=r.user_id
      where r.id=${request} and r.instance_id=${instance} and u.instance_id=${instance} and u.status='active'
      and u.username=${username} and r.device_id=${device} and r.identity->>'deviceId'=${device}
      and r.status in ('pending','recovery') and r.expires_at>clock_timestamp()
      and not exists(select 1 from chat_device_keys where instance_id=r.instance_id and device_id=r.device_id)
      returning request_id`,
      );
      if (!ticket) throw Error();
      await tx.execute(sql`update chat_device_requests set status='approved',decided_by=null,signer=null,changed_at=clock_timestamp()
        where id=${request}`);
    });
    console.log(
      "已记录恢复授权。请在申请过期前于新设备检查审批状态。新设备完成注册后，旧设备将被撤销。",
    );
  } finally {
    await handle.close();
  }
}
recover().catch(() => {
  console.error(
    "恢复失败，请核对实例、账号和未过期的申请。用法 node dist/recover-device.js 用户名 申请编号 本机编号 恢复原因",
  );
  process.exitCode = 1;
});
