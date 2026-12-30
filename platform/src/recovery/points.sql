-- Count each key once at every selected snapshot. A write contributes +1 when
-- it first becomes live, a deletion -1. The next surviving version is enough
-- after compaction because every retained checkpoint protects its boundary.
WITH selected AS MATERIALIZED (
    SELECT p.id,c.captured,c.boundary,c.locked,c.slot IS NOT NULL AS automatic,
           h.checked,coalesce(h.repaired,0) AS repaired,
           CASE WHEN c.id IS NULL THEN 'MISSING_DIRECTORY' ELSE h.problem END AS problem,
           g.point IS NOT NULL AS guarded,
           CASE WHEN ($5::boolean AND $1::uuid IS NULL AND $2::uuid IS NULL) OR
              (c.locked AND g.dream=$1 AND $2::uuid IS NULL) THEN g.kind END AS guard_kind
    FROM (SELECT id FROM checkpoint UNION SELECT point FROM checkpoint_seal
          UNION SELECT point FROM checkpoint_mirror) p
    LEFT JOIN checkpoint c ON p.id=c.id
    LEFT JOIN checkpoint_health h ON p.id=h.point
    LEFT JOIN recovery_guard g ON g.point=p.id
    WHERE ($3::bigint IS NULL OR c.captured>=to_timestamp($3::bigint))
      AND ($4::bigint IS NULL OR c.captured<to_timestamp($4::bigint))
), changes AS (
    SELECT change_id, (digest IS NOT NULL)::int - lag((digest IS NOT NULL)::int,1,0)
        OVER (PARTITION BY traveler_id,dream_id,k ORDER BY change_id) AS delta
    FROM journal
    WHERE ($1::uuid IS NOT NULL OR $2::uuid IS NOT NULL)
      AND ($1 IS NULL OR dream_id=$1) AND ($2 IS NULL OR traveler_id=$2)
      AND change_id <= (SELECT max(boundary) FROM selected)
), totals AS (
    -- Apply a write at exactly the checkpoint boundary before sampling it.
    SELECT n, sample, sum(delta) OVER (ORDER BY n,sample ROWS UNBOUNDED PRECEDING) AS records
    FROM (
        SELECT change_id AS n, false AS sample, delta FROM changes WHERE delta<>0
        UNION ALL
        SELECT DISTINCT boundary,true,0 FROM selected WHERE boundary IS NOT NULL
    ) stream
)
SELECT s.id,s.captured::text,s.locked,s.automatic,s.checked::text,s.repaired,s.problem,
       floor(extract(epoch from s.captured))::bigint,s.guarded,
       CASE WHEN $1 IS NOT NULL OR $2 IS NOT NULL THEN coalesce(t.records,0) END AS records,s.guard_kind
FROM selected s LEFT JOIN totals t ON t.sample AND t.n=s.boundary
WHERE $5 OR (s.problem IS NULL AND (t.records>0 OR s.guard_kind IS NOT NULL))
ORDER BY s.captured DESC NULLS FIRST,s.id LIMIT 500
