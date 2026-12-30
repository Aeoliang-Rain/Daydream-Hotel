-- Only metadata is returned. The independent checkpoint scan has already
-- verified the payload and its immutable file references in bounded batches.
WITH filtered AS NOT MATERIALIZED (
  SELECT * FROM journal
  WHERE ($2::uuid IS NULL OR (traveler_id=$2 AND k NOT LIKE '@content/%')) AND ($3::uuid IS NULL OR dream_id=$3)
), originals AS (
  SELECT DISTINCT ON (traveler_id,dream_id,k) traveler_id,dream_id,k,digest,change_id
    FROM filtered WHERE change_id<=$1 ORDER BY traveler_id,dream_id,k,change_id DESC
), latest AS (
  -- Only keys with at least one post-checkpoint change can differ.
  -- Count those revisions in the same pass, including intermediate edits.
  SELECT DISTINCT ON (traveler_id,dream_id,k) traveler_id,dream_id,k,digest,change_id,
    count(*) OVER (PARTITION BY traveler_id,dream_id,k) AS revisions
    FROM filtered WHERE change_id>$1 ORDER BY traveler_id,dream_id,k,change_id DESC
), changed AS (
  SELECT c.traveler_id,c.dream_id,c.k,c.change_id,c.revisions,o.digest AS previous,
    c.digest AS current_hash,coalesce(o.change_id<=e.through_id,false) AS erased
    FROM latest c LEFT JOIN originals o USING(traveler_id,dream_id,k)
    LEFT JOIN erase_barrier e USING(traveler_id,dream_id,k)
    WHERE c.digest IS DISTINCT FROM o.digest
)
SELECT c.traveler_id,c.dream_id,c.k,c.change_id,c.previous,c.current_hash,
  CASE
    WHEN NOT u.enabled OR EXISTS(SELECT FROM legal_restriction r WHERE r.account=c.traveler_id) THEN 'withdrawn'
    WHEN c.erased AND c.previous IS NOT NULL THEN 'erased'
    -- An attachment-only rewind still depends on its currently linked table.
    -- Unlinked KV entries are the only managed items without a collection.
    WHEN (c.k LIKE '@record/%' OR fp.linked IS NOT NULL) AND
      (i.id IS NULL OR (fp.linked IS NOT NULL AND i.collection='') OR
       (i.collection<>'' AND coalesce(mc.tables->i.collection->>'permission','')
         NOT IN ('own','members','readOnly','admin'))) THEN 'dependency'
    WHEN c.k LIKE '@file/%' AND a.id IS NULL THEN 'dependency'
    WHEN c.k LIKE '@sealed/storage/%' AND vault.object_id IS NULL THEN 'dependency'
    WHEN vault.object_id IS NOT NULL AND vault.acl IS NOT NULL THEN 'encrypted'
    WHEN (c.k LIKE '@sealed/%' AND c.k NOT LIKE '@sealed/storage/%' OR media.file_id IS NOT NULL) AND chat.n IS NULL THEN 'dependency'
    WHEN chat.n IS NOT NULL AND (chat.retracted OR dev.state IS DISTINCT FROM 'trusted' OR room.id IS NULL OR NOT EXISTS(
       SELECT FROM secure_delivery_reader r WHERE r.room=chat.room AND r.n=chat.n
        AND r.account=c.traveler_id AND r.device=chat.sender
    )) THEN 'withdrawn'
    WHEN chat.n IS NOT NULL THEN 'conversation'
    WHEN cardinality(fp.independent)>0 OR cardinality(fp.ceiling)>0 THEN 'document'
    WHEN mc.tables->i.collection->>'permission' IN ('members','readOnly','admin') THEN 'document'
  END AS conflict,
  jsonb_build_object('dream',c.dream_id,'owner',c.traveler_id,'document',i.id,
    'permission',mc.tables->i.collection->>'permission',
    'message',chat.message_id,'conversation',chat.room,'revision',room.revision,'edits',room.edits,
    'mlsEpoch',grp.epoch,
    'deviceAdmissions',CASE WHEN chat.n IS NOT NULL THEN (
      SELECT jsonb_agg(jsonb_build_array(r.device,r.joined_epoch) ORDER BY r.device)
        FROM secure_delivery_reader r WHERE r.room=chat.room AND r.n=chat.n) END,
    'device',dev.state,'erased',c.erased,'fileGrants',fp.revision,'resource',i.resource,
    'encryptedRevisions',vault.revisions,'encryptedAcl',vault.acl,'active',d.current_digest,'enabled',u.enabled,'participantIds',CASE
      WHEN vault.acl IS NOT NULL THEN vault.guests
      WHEN chat.n IS NOT NULL THEN (SELECT jsonb_agg(DISTINCT r.account ORDER BY r.account)
        FROM secure_delivery_reader r WHERE r.room=chat.room AND r.n=chat.n)
      WHEN fp.file_id IS NOT NULL THEN (SELECT jsonb_agg(account ORDER BY account)
        FROM recovery_file_reader r WHERE r.file_id=a.id)
      WHEN mc.tables->i.collection->>'permission' IN ('members','readOnly') THEN (
        SELECT jsonb_agg(m.account ORDER BY m.account) FROM recovery_active_member m
        WHERE m.dream=c.dream_id AND m.account<>c.traveler_id
          AND EXISTS (SELECT FROM recovery_active_member holder
            WHERE holder.dream=c.dream_id AND holder.account=c.traveler_id)) END) AS impact,
  coalesce(chat.message_id,i.id,vault.item,a.id) AS identity, chat.room,
  c.revisions
FROM changed c
JOIN dream d ON d.id=c.dream_id JOIN traveler u ON u.id=c.traveler_id
LEFT JOIN attachment a ON a.ledger_key=c.k AND a.dream_id=c.dream_id AND a.traveler_id=c.traveler_id
LEFT JOIN managed_file_permission fp ON fp.file_id=a.id
-- Only a current managed file link associates the attachment with a record.
-- A file ledger resolves via its current managed link. A direct record resolves
-- by its unique journal key. Keep both comparisons indexable even before
-- autovacuum has collected statistics after a large import.
LEFT JOIN managed_item direct ON a.id IS NULL AND direct.ledger=c.k
LEFT JOIN managed_item i ON i.id=coalesce(fp.linked,direct.id)
 AND i.dream=c.dream_id AND i.owner=c.traveler_id
LEFT JOIN managed_contract mc ON mc.dream=i.dream AND mc.resource=i.resource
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
-- Attachment and sealed-message ledger prefixes are disjoint.
LEFT JOIN secure_message direct_chat ON direct_chat.ledger_key=c.k
LEFT JOIN secure_message chat ON chat.n=coalesce(media.message,direct_chat.n)
LEFT JOIN secure_room room ON room.id=chat.room AND room.dream=c.dream_id
LEFT JOIN mls_group grp ON grp.id=chat.room AND grp.dream_id=c.dream_id
LEFT JOIN device_identity dev ON dev.id=chat.sender AND dev.traveler_id=c.traveler_id
ORDER BY c.traveler_id,c.dream_id,c.k;
