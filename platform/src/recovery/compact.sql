-- A version is reachable iff it is still current, or a retained boundary
-- falls within its half-open interval, or a vault envelope still indexes it.
-- Run only after validating the directory, under the boundary writer lock.
WITH numbered AS (
  SELECT change_id,lead(change_id) OVER (PARTITION BY traveler_id,dream_id,k ORDER BY change_id) successor
  FROM journal WHERE NOT EXISTS(
    SELECT FROM legal_preservation h WHERE h.account=journal.traveler_id AND h.category='records' AND h.expires>now())
    AND k NOT LIKE '@file/%'
), revoked AS (
  SELECT n.change_id FROM numbered n WHERE n.successor IS NOT NULL
    AND NOT EXISTS(SELECT FROM checkpoint p WHERE p.boundary>=n.change_id AND p.boundary<n.successor)
    AND NOT EXISTS(SELECT FROM encrypted_edition e WHERE e.change_id=n.change_id)
    ORDER BY n.change_id LIMIT 512
), removed AS (
  DELETE FROM journal j USING revoked v WHERE j.change_id=v.change_id RETURNING j.*
), receipts AS (
  INSERT INTO recovery_receipt(traveler_id,dream_id,request_id,change_id,k,digest)
    SELECT traveler_id,dream_id,request_id,change_id,k,digest FROM removed
), prefs AS (
  SELECT n,lead(n) OVER (PARTITION BY traveler ORDER BY n) successor FROM recovery_profile WHERE NOT EXISTS(
    SELECT FROM legal_preservation h WHERE h.account=recovery_profile.traveler AND h.category='profiles' AND h.expires>now())
), unpinned AS (
  SELECT n FROM prefs p WHERE successor IS NOT NULL AND NOT EXISTS(
    SELECT FROM checkpoint_seal s WHERE (s.document->'profiles'->>'through')::bigint>=p.n
      AND (s.document->'profiles'->>'through')::bigint<p.successor)
  ORDER BY n LIMIT 128
), dropped AS (
  DELETE FROM recovery_profile p USING unpinned u WHERE p.n=u.n RETURNING p.digest
)
SELECT digest FROM removed UNION ALL SELECT digest FROM dropped;
