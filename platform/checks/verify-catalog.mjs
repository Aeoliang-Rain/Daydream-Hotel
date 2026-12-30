import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";

// Populate only the disposable verification hotel. The earliest item is the already
// published, reviewed and favorited signed test dream. The additional rows exercise
// catalog visibility and ordering only, never launch unsigned fixture editions.
export async function verifyCatalog({ db, rpc, dream }) {
  assert.equal((await db.query("SELECT current_database() AS name")).rows[0].name, "daydream_test");
  const created = Array.from({ length: 500 }, () => randomUUID());
  const original = (await rpc("catalog", { ids: [dream], limit: 1 }))[0];
  const me = await rpc("me");
  assert.equal(original.id, dream);
  assert.equal(me.favorites[0], dream);
  const owners = (
    await db.query(
      "SELECT id, subject, creator FROM traveler WHERE subject IN ('alice', 'bob', 'moderation-qa') ORDER BY subject",
    )
  ).rows;
  assert.equal(owners.length, 3);
  assert.equal((await db.query("SELECT FROM activity WHERE dream_id=$1", [dream])).rowCount, 0);
  const seed = randomUUID().slice(0, 12);
  try {
    await db.query("UPDATE traveler SET creator=true WHERE subject='bob'");
    await db.query(
      `WITH additions AS (
        INSERT INTO dream (id, owner_id, slug, title, about, category, source, current_digest, published)
        SELECT batch.id, ($2::uuid[])[1 + ((batch.n - 1) % 3)::int],
               $3::text || '-' || batch.n, '测试项目 ' || batch.n,
               CASE WHEN batch.n = 17 THEN '唯一%_匹配' ELSE '同类项目' END,
               '目录' || (batch.n % 52), d.source, d.current_digest, d.published + interval '1 second'
        FROM unnest($1::uuid[]) WITH ORDINALITY AS batch(id,n)
        CROSS JOIN dream d WHERE d.id=$4
        RETURNING id, current_digest
      )
      INSERT INTO edition (dream_id,digest,version,revision,sdk,manifest)
      SELECT a.id,a.current_digest,e.version,e.revision,e.sdk,e.manifest FROM additions a
      JOIN edition e ON e.dream_id=$4 AND e.digest=a.current_digest`,
      [created, owners.map((row) => row.id), seed, dream],
    );
    await db.query(
      "INSERT INTO activity(traveler_id,dream_id) SELECT id,$1 FROM traveler WHERE subject IN ('bob','alice')",
      [dream],
    );
    await rpc("recommend", { dream, enabled: true }, "admin");
    const catalog = (query) => rpc("catalog", query);
    const ids = async (query) => (await catalog(query)).map((row) => row.id);
    // Catalog metadata must distinguish the journal itself from additional
    // private/local objects. Exercise only the disposable, unlaunchable rows.
    const journal = { id: "entries", location: "local", access: "owner", kind: "database" };
    const folder = { ...journal, id: "other" };
    const state = { localState: journal.id, offline: "online" };
    const storage = [
      [{ ...state, temporaryState: true }, [journal], false],
      [state, [journal], false],
      [state, [journal, folder], true],
      [{}, [folder], true],
      [{}, [{ ...folder, location: "cloud" }], false],
    ];
    const targets = created.slice(0, storage.length);
    for (const [i, [requirements, resources]] of storage.entries())
      await db.query("UPDATE edition SET manifest=manifest || $1::jsonb WHERE dream_id=$2", [
        { requirements, resources },
        targets[i],
      ]);
    const projected = await catalog({ ids: targets });
    assert.equal(projected.length, storage.length);
    for (const [i, [requirements, , separate]] of storage.entries()) {
      const { manifest } = projected.find((row) => row.id === targets[i]);
      assert.deepEqual(manifest.requirements, requirements);
      assert.equal(manifest.localObjects, separate);
    }
    const first = await ids({});
    assert.equal(first.length, 24);
    assert(!first.includes(dream));
    const all = [];
    for (let offset = 0; offset < 501; offset += 48) {
      const rows = await ids({ offset, limit: 48 });
      assert(rows.length <= 48);
      all.push(...rows);
    }
    assert.deepEqual(all, [...created].sort().concat(dream));
    assert.deepEqual(await ids({ offset: 500, limit: 1 }), [dream]);
    assert.deepEqual(await ids({ ids: [dream] }), [dream]);
    assert.deepEqual(await ids({ ids: [] }), []);
    assert.deepEqual(await ids({ q: original.slug.toUpperCase() }), [dream]);
    assert.deepEqual(await ids({ q: "％＿" }), [created[16]]);
    assert.deepEqual(await ids({ category: original.category, group: original.group }), [dream]);
    const types = await catalog({ order: "directory", q: original.group });
    assert.deepEqual(types, [{ category: original.category, group: original.group, count: 1 }]);
    const moreTypes = await catalog({ order: "directory", q: "目录", offset: 48, limit: 12 });
    assert.equal(moreTypes.length, 4);
    for (const order of ["uses", "online", "rating", "featured"]) {
      assert.deepEqual(await ids({ order, limit: 1 }), [dream]);
    }
    const current = (await catalog({ ids: [me.favorites[0]], limit: 1 }))[0];
    assert.equal(current.digest, original.digest);
    assert.equal(current.uses, 2);
    assert.equal(current.online, 2);
    assert.equal(current.rating, 4);
    assert.equal(current.recommended, true);
    assert.equal((await rpc("listingDetails", { dream })).images[0].alt, "测试截图");
    assert.equal((await rpc("reviews", { dream }))[0].score, 4);
    for (const data of [
      { limit: 49 },
      { offset: -1 },
      { ids: created.slice(0, 49) },
      { q: false },
      { order: "all" },
    ]) {
      assert.equal((await rpc("catalog", data, "traveler", 400)).error, "INVALID_CATALOG");
    }
    await db.query("UPDATE dream SET unlisted=true WHERE id=$1", [dream]);
    assert.deepEqual(await ids({ ids: [dream] }), []);
    assert.deepEqual(await ids({ order: "featured" }), []);
    await rpc("listingDetails", { dream }, "traveler", 404);
    await db.query("UPDATE edition SET revoked=true WHERE dream_id=$1", [created[0]]);
    assert.deepEqual(await ids({ ids: [created[0]] }), []);
    await rpc("favorites", { ids: [dream, created[0]], revision: me.revision }, "traveler", 400);
    console.log(
      "Catalog: 501 entries, three creators, stable ties, ranking, types, literal search and withdrawals OK",
    );
  } finally {
    await db.query("UPDATE dream SET unlisted=false, recommended=$2 WHERE id=$1", [
      dream,
      original.recommended,
    ]);
    await db.query("UPDATE traveler SET creator=$1 WHERE subject='bob'", [
      owners.find((row) => row.subject === "bob").creator,
    ]);
    await db.query("DELETE FROM activity WHERE dream_id=$1", [dream]);
    await db.query("DELETE FROM edition WHERE dream_id=ANY($1::uuid[])", [created]);
    await db.query("DELETE FROM dream WHERE id=ANY($1::uuid[])", [created]);
  }
}
