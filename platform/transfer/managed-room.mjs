// Metadata-only transfer fixture. The integration tests exercise real MLS packets.
import { strict as assert } from "node:assert";
import { createHash, randomBytes, randomUUID as uuid } from "node:crypto";

export async function seedManagedRoom(db, dream, owner, sender, readers = []) {
  const room = uuid();
  const id = uuid();
  const ledger = "@sealed/" + id;
  const body = randomBytes(73);
  const total = async () =>
    BigInt(
      (
        await db.query(
          "SELECT coalesce(sum(bytes),0) used FROM billed_size WHERE traveler_id=$1 AND dream_id=$2",
          [owner, dream],
        )
      ).rows[0].used,
    );
  const before = await total();
  await db.query(
    "INSERT INTO secure_room(id,dream,owner,data_epoch) SELECT $1,$2,$3,epoch FROM hotel_instance",
    [room, dream, owner],
  );
  await db.query(
    "INSERT INTO mls_group(id,dream_id,owner_id,tree_hash,epoch,data_epoch) SELECT id,dream,owner,$2,2,data_epoch FROM secure_room WHERE id=$1",
    [room, createHash("sha256").update(room).digest("hex")],
  );
  const devices = [[owner, sender, 0], ...readers];
  for (const [account, device, joined] of devices) {
    await db.query(
      "INSERT INTO secure_member(room,account,admitted) VALUES ($1,$2,true) ON CONFLICT DO NOTHING",
      [room, account],
    );
    await db.query(
      "INSERT INTO mls_group_member(group_id,traveler_id,device_id,joined_epoch,role) VALUES ($1,$2,$3,$4,$5)",
      [room, account, device, joined, device === sender ? "owner" : "member"],
    );
    await db.query("INSERT INTO secure_room_device(room,device,joined_epoch) VALUES ($1,$2,$3)", [
      room,
      device,
      joined,
    ]);
  }
  const { seq } = (
    await db.query(
      "INSERT INTO mls_delivery(id,group_id,route,sender_id,sender_device,epoch,transport_group,ciphertext) VALUES ($1,$2,'room',$3,$4,1,$2,$5) RETURNING seq",
      [id, room, owner, sender, body],
    )
  ).rows[0];
  await db.query(
    "INSERT INTO secure_message(n,room,sender,message_id,ledger_key) VALUES ($1,$2,$3,$4,$5)",
    [seq, room, sender, id, ledger],
  );
  const pointer = Buffer.from(JSON.stringify({ delivery: id }));
  const digest = createHash("sha256").update(pointer).digest("hex");
  await db.query("INSERT INTO record_blob VALUES ($1,$2,$2)", [digest, pointer]);
  await db.query(
    "INSERT INTO journal(traveler_id,dream_id,k,digest,request_id) VALUES ($1,$2,$3,$4,gen_random_uuid())",
    [owner, dream, ledger, digest],
  );
  await db.query(
    "INSERT INTO secure_consent(room,device,permission,source,ticket_hash,expires,package,generation,policy) SELECT $1,$2,'e2eeSend','bridge','test',now()+interval '1 hour','test',epoch,1 FROM hotel_instance",
    [room, sender],
  );
  assert.equal((await total()) - before, BigInt(body.length));
  const row = { room, id, seq, ledger, body };
  await checkManagedRoom(db, row, devices.filter(([, , since]) => since <= 1).map(([, d]) => d));
  return row;
}

export async function checkManagedRoom(db, row, expected, renewed = false) {
  const { room, seq, id, ledger, body } = row;
  const saved = await db.query(
    "SELECT d.ciphertext FROM mls_delivery d JOIN secure_message m ON m.n=d.seq " +
      "JOIN secure_room r ON r.id=m.room JOIN mls_group g ON g.id=r.id JOIN hotel_instance h ON h.epoch=r.data_epoch " +
      "WHERE r.id=$1 AND d.id=$2 AND d.seq=$3 AND m.ledger_key=$4 AND d.epoch=1 AND g.epoch=2 AND g.data_epoch=h.epoch",
    [room, id, seq, ledger],
  );
  assert.equal(saved.rowCount, 1);
  assert.deepEqual(saved.rows[0].ciphertext, body);
  const current = await db.query(
    "SELECT device FROM secure_live_reader WHERE room=$1 AND n=$2 ORDER BY device",
    [room, seq],
  );
  assert.deepEqual(current.rows.map((r) => r.device), [...expected].sort());
  if (renewed) {
    assert.equal((await db.query("SELECT 1 FROM secure_consent WHERE room=$1", [room])).rowCount, 0);
  }
}
