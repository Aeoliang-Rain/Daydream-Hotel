#!/bin/sh
# Explicit operation on the new, private Compose cluster only.
set -eu
export PGPASSWORD="$(cat /docker-entrypoint-initdb.d/root)"
id=$(cat /docker-entrypoint-initdb.d/operator-id)
test "${#id}" -eq 24
psql -X -w -q -U postgres -d rauthy -v ON_ERROR_STOP=1 -v expected="$id" <<'SQL'
-- Exactly one match is required. A changed or disabled identity aborts before any writes.
SELECT id AS subject FROM users WHERE email='operator@hotel.test' AND enabled AND email_verified
  AND id=:'expected'
\gset
\connect daydream
BEGIN;
LOCK TABLE traveler IN SHARE ROW EXCLUSIVE MODE;
WITH created AS (
  INSERT INTO traveler(subject, name, operator, creator)
  SELECT :'subject', '酒店管理员', true, false
  WHERE NOT EXISTS (SELECT 1 FROM traveler WHERE operator)
  ON CONFLICT (subject) DO NOTHING RETURNING id
)
INSERT INTO event_log(actor, action, detail)
SELECT id, 'initialOperator', '{"source":"compose"}'::jsonb FROM created
RETURNING true AS initialized;
COMMIT;
SQL
