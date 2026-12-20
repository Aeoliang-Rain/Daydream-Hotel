-- Only metadata is returned. The independent checkpoint scan has already
-- verified the payload and its immutable file references in bounded batches.
WITH filtered AS NOT MATERIALIZED (
  SELECT * FROM journal
  WHERE ($2::uuid IS NULL OR (traveler_id=$2 AND k NOT LIKE '@content/%')) AND ($3::uuid IS NULL OR dream_id=$3)
), originals AS (
  SELECT DISTINCT ON (traveler_id,dream_id,k) traveler_id,dream_id,k,digest,change_id
    FROM filtered WHERE change_id<=$1 ORDER BY traveler_id,dream_id,k,change_id DESC
), latest AS (
  SELECT DISTINCT ON (traveler_id,dream_id,k) traveler_id,dream_id,k,digest,change_id
    FROM filtered ORDER BY traveler_id,dream_id,k,change_id DESC
), changed AS (
  SELECT c.traveler_id,c.dream_id,c.k,c.change_id,o.digest AS previous,
    c.digest AS current_hash,coalesce(o.change_id<=e.through_id,false) AS erased
    FROM latest c LEFT JOIN originals o USING(traveler_id,dream_id,k)
    LEFT JOIN erase_barrier e USING(traveler_id,dream_id,k)
    WHERE c.digest IS DISTINCT FROM o.digest
)
SELECT c.traveler_id,c.dream_id,c.k,c.change_id,c.previous,c.current_hash,
  CASE
    WHEN NOT u.enabled OR EXISTS(SELECT FROM legal_restriction r WHERE r.account=c.traveler_id) THEN 'withdrawn'
    WHEN c.erased AND c.previous IS NOT NULL THEN 'erased'
    WHEN c.k LIKE '@record/%' AND i.id IS NULL THEN 'dependency'
    WHEN c.k LIKE '@file/%' AND a.id IS NULL THEN 'dependency'
    WHEN c.k LIKE '@sealed/storage/%' AND vault.object_id IS NULL THEN 'dependency'
    WHEN vault.object_id IS NOT NULL AND vault.acl IS NOT NULL THEN 'encrypted'
    WHEN (c.k LIKE '@sealed/%' AND c.k NOT LIKE '@sealed/storage/%' OR media.file_id IS NOT NULL) AND chat.n IS NULL THEN 'dependency'
    WHEN chat.n IS NOT NULL AND (chat.retracted OR dev.state IS DISTINCT FROM 'trusted' OR room.id IS NULL OR NOT EXISTS(
       SELECT FROM secure_member m WHERE m.room=chat.room AND m.account=c.traveler_id AND m.admitted
    )) THEN 'withdrawn'
    WHEN chat.n IS NOT NULL THEN 'conversation'
    WHEN cardinality(fp.independent)>0 THEN 'document'
    WHEN i.id IS NOT NULL AND (cardinality(i.readers)>0 OR cardinality(i.writers)>0) THEN 'document'
  END AS conflict,
  jsonb_build_object('dream',c.dream_id,'owner',c.traveler_id,'document',i.id,'grants',i.grant_version,
    'message',chat.message_id,'conversation',chat.room,'revision',room.revision,'edits',room.edits,
    'device',dev.state,'erased',c.erased,'record',a.record_key,'fileGrants',fp.revision,'resource',i.resource,
    'encryptedRevisions',vault.revisions,'encryptedAcl',vault.acl,'active',d.current_digest,'enabled',u.enabled,'participantIds',CASE
      WHEN vault.acl IS NOT NULL THEN vault.guests
      WHEN chat.n IS NOT NULL THEN (SELECT jsonb_agg(account ORDER BY account) FROM secure_member m WHERE m.room=chat.room AND admitted)
      WHEN fp.file_id IS NOT NULL THEN (SELECT jsonb_agg(account ORDER BY account) FROM app_member m
        WHERE m.dream=c.dream_id AND (m.member=ANY(fp.independent)
           OR (m.member=ANY(fp.ceiling) AND m.member=ANY(i.readers))))
      WHEN i.id IS NOT NULL THEN (SELECT jsonb_agg(account ORDER BY account) FROM app_member m
        WHERE m.dream=c.dream_id AND m.member=ANY(i.readers)) END) AS impact,
  coalesce(chat.message_id,i.id,vault.item,a.id) AS identity, chat.room,
  (SELECT count(*) FROM journal j WHERE j.traveler_id=c.traveler_id AND j.dream_id=c.dream_id AND j.k=c.k AND j.change_id>$1)
FROM changed c
JOIN dream d ON d.id=c.dream_id JOIN traveler u ON u.id=c.traveler_id
LEFT JOIN attachment a ON a.ledger_key=c.k AND a.dream_id=c.dream_id AND a.traveler_id=c.traveler_id
LEFT JOIN managed_file_permission fp ON fp.file_id=a.id
LEFT JOIN managed_item i ON (i.ledger=coalesce(a.record_key,c.k) OR i.id=fp.linked)
 AND i.dream=c.dream_id AND i.owner=c.traveler_id
LEFT JOIN LATERAL (
  SELECT e.item,e.object_id,jsonb_agg(DISTINCT jsonb_build_array(e.version,e.acl_revision) ORDER BY jsonb_build_array(e.version,e.acl_revision)) AS revisions,
    jsonb_agg(DISTINCT x.admission ORDER BY x.admission) FILTER (WHERE x.admission IS NOT NULL) AS acl,
    jsonb_agg(DISTINCT x.actor ORDER BY x.actor) FILTER (WHERE x.actor IS NOT NULL) AS guests
  FROM encrypted_edition e JOIN cloud_object o ON o.object_id=e.object_id AND o.dream=c.dream_id
  LEFT JOIN encrypted_recipient x ON x.object_id=e.object_id AND x.owner=e.owner AND x.item=e.item
  WHERE e.owner=c.traveler_id AND (e.file_id=a.id OR c.k='@sealed/storage/'||e.object_id::text||'/'||e.item::text)
  GROUP BY e.item,e.object_id
) vault ON true
LEFT JOIN secure_media media ON media.file_id=a.id
LEFT JOIN secure_message chat ON chat.ledger_key=c.k OR chat.n=media.message
LEFT JOIN secure_room room ON room.id=chat.room AND room.dream=c.dream_id
LEFT JOIN device_identity dev ON dev.id=chat.sender AND dev.traveler_id=c.traveler_id
ORDER BY c.traveler_id,c.dream_id,c.k;
