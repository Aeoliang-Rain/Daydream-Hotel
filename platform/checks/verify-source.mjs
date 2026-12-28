// Only for the disposable PG integration harness. Serve the same anonymous
// Gitea raw endpoint used by the unmodified hotel binary. The signing fixtures
// insert editions directly, so record their immutable inputs on job completion.
import { once } from "node:events";
import { createServer } from "node:http";

const origins = new WeakMap();
export function fixtureSource(db, name) {
  const origin = origins.get(db);
  if (!origin) throw Error("anonymous source fixture is not running");
  return `${origin}/example/${name}`;
}

export async function sourceFixture(db) {
  let mode;
  const server = createServer(async (req, res) => {
    const match =
      /^\/example\/([A-Za-z0-9._-]+)\/raw\/commit\/([a-f0-9]{40}|[a-f0-9]{64})\/dream.json$/.exec(
        req.url,
      );
    if (!match || req.method !== "GET" || req.headers.authorization || req.headers.cookie)
      return res.writeHead(403).end();
    if (mode === "hidden") return res.writeHead(404).end();
    if (mode === "redirect") return res.writeHead(302, { location: req.url }).end();
    if (mode === "oversize") return res.end(Buffer.alloc(786433));
    if (mode === "changed") return res.end("{}");
    try {
      const result = await db.query(
        "SELECT f.content FROM build_source f JOIN build_job b ON b.id=f.job JOIN dream d ON d.id=b.dream_id WHERE d.source=$1 AND b.revision=$2",
        [fixtureSource(db, match[1]), match[2]],
      );
      if (result.rowCount !== 1) return res.writeHead(404).end();
      res.end(result.rows[0].content);
    } catch {
      res.writeHead(500).end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  server.unref();
  const origin = `http://127.0.0.1:${server.address().port}`;
  origins.set(db, origin);
  return {
    origin,
    setup: () =>
      db.query(`
      CREATE FUNCTION test_signed_input() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        INSERT INTO build_source(job,hash,content)
        SELECT NEW.id,encode(sha256(raw),'hex'),raw FROM (
          SELECT convert_to(manifest::text,'UTF8') AS raw FROM edition
          WHERE dream_id=NEW.dream_id AND revision=NEW.revision AND digest=NEW.digest
        ) AS input ON CONFLICT DO NOTHING;
        RETURN NEW;
      END $$;
      CREATE TRIGGER test_on_sign AFTER INSERT OR UPDATE OF status ON build_job
        FOR EACH ROW WHEN (NEW.status='verified') EXECUTE FUNCTION test_signed_input();
    `),
    serve(value) {
      mode = value;
    },
    close() {
      server.close();
      server.closeAllConnections();
      origins.delete(db);
    },
  };
}
