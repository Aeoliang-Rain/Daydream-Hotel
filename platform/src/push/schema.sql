-- Preferences follow a signed release. Bindings, pending signals and receipts
-- expire with their session, data generation or message lifetime.
CREATE TABLE IF NOT EXISTS push_channel(
 channel text PRIMARY KEY CHECK(channel IN ('hotel','system','selfHosted')),
 enabled boolean NOT NULL
);
INSERT INTO push_channel VALUES('hotel',true),('system',false),('selfHosted',false)
 ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS push_setting(
 actor uuid REFERENCES traveler ON DELETE CASCADE, dream uuid REFERENCES dream ON DELETE CASCADE,
 digest text NOT NULL, category text NOT NULL, kinds text[] NOT NULL, denied text[] NOT NULL DEFAULT '{}',
 muted boolean NOT NULL, quiet_from int NOT NULL, quiet_to int NOT NULL, utc_offset int NOT NULL,
 frequency int NOT NULL, senders uuid[] NOT NULL, PRIMARY KEY(actor,dream,category)
);
-- A pending local consent covers exactly one immutable request. After
-- consumption the row is only evidence for a sealed, revocable click.
CREATE TABLE IF NOT EXISTS push_consent(
 actor uuid REFERENCES traveler ON DELETE CASCADE, dream uuid REFERENCES dream ON DELETE CASCADE,
 login uuid NOT NULL, digest text NOT NULL, epoch bigint NOT NULL, source text NOT NULL,
 category text NOT NULL, kind text NOT NULL CHECK(kind IN ('instant','scheduled')),
 basis text NOT NULL CHECK(basis IN ('once','login')), request uuid NOT NULL, due bigint,
 receipt uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(), used boolean NOT NULL DEFAULT false,
 expires timestamptz NOT NULL DEFAULT clock_timestamp()+interval '2 minutes',
 PRIMARY KEY(actor,dream,request)
);
CREATE INDEX IF NOT EXISTS push_consent_expiry ON push_consent(expires);
CREATE TABLE IF NOT EXISTS push_binding(
 actor uuid REFERENCES traveler ON DELETE CASCADE, visit uuid NOT NULL,
 channel text REFERENCES push_channel, route text NOT NULL,
 expires timestamptz NOT NULL, renewed timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(actor,visit)
);
CREATE UNIQUE INDEX IF NOT EXISTS push_route ON push_binding(channel,route) WHERE channel<>'hotel';
CREATE TABLE IF NOT EXISTS push_notice(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), dream uuid REFERENCES dream ON DELETE CASCADE,
 digest text NOT NULL, epoch bigint NOT NULL, actor uuid REFERENCES traveler ON DELETE CASCADE,
 sender uuid REFERENCES traveler ON DELETE CASCADE, category text NOT NULL, request uuid NOT NULL,
 room uuid, message bigint, created timestamptz NOT NULL DEFAULT now(),
 expires timestamptz NOT NULL DEFAULT now()+interval '24 hours',
 acknowledged boolean NOT NULL DEFAULT false,
 UNIQUE(sender,dream,request,actor,category)
);
CREATE INDEX IF NOT EXISTS push_recent ON push_notice(actor,dream,category,created DESC);
CREATE INDEX IF NOT EXISTS push_outbox ON push_notice(sender,created DESC);
CREATE INDEX IF NOT EXISTS push_pending ON push_notice(actor,created DESC) WHERE NOT acknowledged;
CREATE TABLE IF NOT EXISTS push_receipt(
 visit uuid NOT NULL, notice uuid REFERENCES push_notice ON DELETE CASCADE,
 delivered boolean NOT NULL DEFAULT false, attempts int NOT NULL DEFAULT 0,
 retry timestamptz DEFAULT now(), PRIMARY KEY(visit,notice)
);

CREATE TABLE IF NOT EXISTS push_meter(
 sender uuid REFERENCES traveler ON DELETE CASCADE,dream uuid REFERENCES dream ON DELETE CASCADE,
 category text NOT NULL, request uuid NOT NULL, stamp timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(sender,dream,request)
);
ALTER TABLE push_meter ADD COLUMN IF NOT EXISTS delivery timestamptz NOT NULL DEFAULT now();
CREATE INDEX IF NOT EXISTS push_due ON push_meter(sender,dream,category,delivery);
CREATE OR REPLACE FUNCTION push_quiet(a int,b int,z int,ts timestamptz) RETURNS boolean
LANGUAGE sql STABLE AS $$
 SELECT CASE WHEN a=b THEN false WHEN a<b THEN m>=a AND m<b ELSE m>=a OR m<b END
 FROM (SELECT (floor(extract(epoch FROM ts)/60)::bigint+z)%1440 AS m) x
$$;
CREATE OR REPLACE FUNCTION push_quiet(a int,b int,z int) RETURNS boolean
LANGUAGE sql STABLE AS $$
 SELECT push_quiet(a,b,z,now())
$$;
