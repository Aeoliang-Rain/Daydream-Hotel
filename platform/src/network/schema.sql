BEGIN;
SELECT pg_advisory_xact_lock(208000);
INSERT INTO sdk_policy(dream,cap,mode,rules)
 SELECT NULL,cap,'disabled','[]' FROM unnest(ARRAY['netPublic','netLan','netLocal','netPlain','netRequest','netStream','netSse','netSocket']) AS cap
 ON CONFLICT DO NOTHING;

ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS connections int CHECK (connections BETWEEN 0 AND 4096);
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS streams int CHECK (streams BETWEEN 0 AND 4096);
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS traffic int CHECK (traffic BETWEEN 0 AND 1073741824);

CREATE TABLE IF NOT EXISTS net_endpoint(
 dream uuid NOT NULL REFERENCES dream, service text NOT NULL,
 layer text NOT NULL CHECK(layer IN('instance','studio','traveler')),
 actor uuid REFERENCES traveler, urls text[] NOT NULL, revision uuid NOT NULL DEFAULT gen_random_uuid(),
 CHECK((layer='traveler')=(actor IS NOT NULL)),
 UNIQUE NULLS NOT DISTINCT(dream,service,layer,actor)
);
CREATE TABLE IF NOT EXISTS net_lease(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), actor uuid NOT NULL REFERENCES traveler,
 actor_login uuid NOT NULL, client_channel uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(),
 request_tag uuid NOT NULL, created timestamptz NOT NULL DEFAULT clock_timestamp(),
 dream uuid NOT NULL REFERENCES dream, binding text NOT NULL, persistent boolean NOT NULL,
 service text NOT NULL, provider text NOT NULL, caps text[] NOT NULL,
 started boolean NOT NULL DEFAULT false, expires timestamptz NOT NULL, generation bigint NOT NULL
);
CREATE INDEX IF NOT EXISTS net_lease_by_app ON net_lease(dream,actor,expires);
CREATE INDEX IF NOT EXISTS net_lease_by_user ON net_lease(actor,expires);
CREATE INDEX IF NOT EXISTS net_lease_live ON net_lease(generation,expires);
CREATE TABLE IF NOT EXISTS net_meter(
 actor uuid NOT NULL REFERENCES traveler, dream uuid NOT NULL REFERENCES dream, minute bigint NOT NULL,
 bytes bigint NOT NULL, PRIMARY KEY(actor,dream)
);
CREATE INDEX IF NOT EXISTS net_meter_by_minute ON net_meter(minute);
CREATE INDEX IF NOT EXISTS net_meter_by_app ON net_meter(dream,minute);
COMMIT;
