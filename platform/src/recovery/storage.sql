-- Query authorization metadata only. No message body, file content or name
-- is read for capacity reports. Uploader is the immutable owner of the
-- object's quota in this model. A chat adds a reference, not a second copy.
WITH objects AS MATERIALIZED (
    SELECT a.id,a.traveler_id AS owner,a.dream_id AS dream,a.kind,a.bytes,a.committed,
      coalesce(a.record_key,policy.linked::text) AS record_key,sm.room,sm.message,p.reason,p.point,p.locked,
      coalesce(array(SELECT m.account FROM secure_member m WHERE m.room=sm.room AND m.admitted
          UNION SELECT am.account FROM managed_item i JOIN app_member am ON am.dream=i.dream AND am.member=ANY(i.readers)
            WHERE i.ledger=a.record_key AND i.dream=a.dream_id AND i.owner=a.traveler_id
          UNION SELECT am.account FROM managed_file_permission fp JOIN app_member am ON am.dream=a.dream_id
             LEFT JOIN managed_item mi ON mi.id=fp.linked AND mi.dream=a.dream_id AND mi.owner=a.traveler_id
             LEFT JOIN live_record_size live ON (live.traveler_id,live.dream_id,live.k)=(mi.owner,mi.dream,mi.ledger)
             WHERE fp.file_id=a.id AND (am.member=ANY(fp.independent)
               OR (live.k IS NOT NULL AND am.member=ANY(fp.ceiling) AND am.member=ANY(mi.readers)))
          UNION SELECT er.actor FROM encrypted_edition ee JOIN encrypted_recipient er USING(owner,object_id,item)
            WHERE ee.file_id=a.id AND (ee.change_id>er.boundary
              OR (er.history='current' AND er.snapshot=ee.version)
              OR (er.history='history' AND ((er.history_from_ms IS NULL AND er.history_until_ms IS NULL)
                OR (ee.created>=to_timestamp(er.history_from_ms::double precision/1000)
                AND ee.created<to_timestamp(er.history_until_ms::double precision/1000)))))),'{}') AS readers
    FROM attachment a JOIN legal_attachment_protection p ON p.id=a.id
    LEFT JOIN managed_file_permission policy ON policy.file_id=a.id
    LEFT JOIN secure_media sm ON sm.file_id=a.id
    WHERE ($2::uuid IS NULL OR a.dream_id=$2)
      AND ($3::uuid IS NULL OR sm.room=$3)
      AND ($4::text IS NULL OR a.kind=$4)
      AND ($5::bigint IS NULL OR coalesce(a.committed,a.created)>=to_timestamp($5::bigint))
      AND ($6::bigint IS NULL OR coalesce(a.committed,a.created)<to_timestamp($6::bigint))
      AND a.bytes BETWEEN $7 AND $8 AND ($9::text='all' OR p.reason=$9)
), subset AS MATERIALIZED (
   SELECT * FROM objects o WHERE $1::uuid IS NULL
      OR ($10::text IN ('owner','uploader','any') AND o.owner=$1)
      OR ($10::text IN ('recipient','any') AND $1=ANY(o.readers))
), unique_chunks AS (
   SELECT c.object_key,max(c.bytes) bytes,bool_or(part>=0) original,
      bool_and(s.reason IN ('expired','unreferenced') AND NOT EXISTS(
        SELECT FROM encrypted_edition x WHERE x.file_id=s.id)) AS disposable,
      count(*) uses FROM attachment_chunk c JOIN subset s ON c.file_id=s.id GROUP BY c.object_key
), summary AS (
  SELECT coalesce(sum(bytes) FILTER(WHERE original),0) physical,
     coalesce(sum(bytes) FILTER(WHERE NOT original),0) thumbnails,
     coalesce(sum(bytes) FILTER(WHERE disposable AND uses=(SELECT count(*) FROM attachment_chunk f WHERE f.object_key=c.object_key)),0) estimate
  FROM unique_chunks c
), groups AS (
   SELECT owner,dream,kind,room,reason,count(*) AS files,sum(bytes) AS logical,
     sum(1+(message IS NOT NULL)::int+(record_key IS NOT NULL)::int) AS refs,
     max(bytes) AS largest,max(committed) AS newest,
     count(*) FILTER(WHERE point IS NOT NULL) AS pinned,count(*) FILTER(WHERE locked) AS held,
     count(*) OVER () places
   FROM subset GROUP BY owner,dream,kind,room,reason ORDER BY sum(bytes) DESC,owner,dream,kind,room,reason LIMIT 500
)
SELECT jsonb_build_object(
  'files',(SELECT count(*) FROM subset),
  'logical',(SELECT coalesce(sum(bytes),0) FROM subset),
  'references',(SELECT coalesce(sum(1+(message IS NOT NULL)::int+(record_key IS NOT NULL)::int),0) FROM subset),
  'physical',physical,'thumbnails',thumbnails,'reclaimable',estimate,
  'places',coalesce((SELECT places FROM groups LIMIT 1),0),
  'groups',coalesce((SELECT jsonb_agg(jsonb_build_object(
    'traveler',owner,'dream',dream,'kind',kind,'room',room,'state',reason,'count',files,'bytes',logical,
    'references',refs,'largest',largest,'newest',newest,'pinned',pinned,'held',held)
    ORDER BY logical DESC,owner,dream,kind,room,reason) FROM groups),'[]'),
  'objects',coalesce((SELECT jsonb_agg(jsonb_build_object('id',id,'traveler',owner,'dream',dream,'room',room,
      'bytes',bytes,'kind',kind,'state',reason,'held',locked,'point',point,'committed',committed,'recipients',cardinality(readers))
       ORDER BY bytes DESC,id) FROM (SELECT * FROM subset ORDER BY bytes DESC,id LIMIT 40) biggest),'[]')
) FROM summary;
