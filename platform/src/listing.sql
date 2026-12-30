ALTER TABLE review ADD COLUMN IF NOT EXISTS public_id uuid NOT NULL DEFAULT gen_random_uuid();
CREATE UNIQUE INDEX IF NOT EXISTS review_public_id ON review(public_id);
ALTER TABLE review ADD COLUMN IF NOT EXISTS updated timestamptz NOT NULL DEFAULT now();
ALTER TABLE review ADD COLUMN IF NOT EXISTS hidden boolean NOT NULL DEFAULT false;
ALTER TABLE review ADD COLUMN IF NOT EXISTS revision bigint NOT NULL DEFAULT 1;
CREATE INDEX IF NOT EXISTS recent_reviews ON review(dream_id,updated DESC);
ALTER TABLE dream ADD COLUMN IF NOT EXISTS unlisted boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS listing_details(
 dream uuid PRIMARY KEY REFERENCES dream(id),
 revision bigint NOT NULL CHECK(revision>0),
 icon text NOT NULL, category_group text NOT NULL,
 content jsonb NOT NULL CHECK (octet_length(content::text) <= 950000)
);
CREATE TABLE IF NOT EXISTS listing_report(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), dream uuid NOT NULL REFERENCES dream(id),
 sender uuid NOT NULL REFERENCES traveler(id), review_id uuid,
 subject_revision bigint NOT NULL, kind text NOT NULL CHECK (kind IN ('dream','review','appeal')),
 reason text NOT NULL, created timestamptz NOT NULL DEFAULT now(),
 decision text CHECK (decision IN ('dismiss','hide','restore')),
 operator uuid REFERENCES traveler(id), resolution text, resolved timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS active_listing_report
 ON listing_report(sender,dream,kind,review_id) NULLS NOT DISTINCT WHERE decision IS NULL;
CREATE INDEX IF NOT EXISTS reports_queue ON listing_report(created) WHERE decision IS NULL;
CREATE INDEX IF NOT EXISTS reports_actor ON listing_report(sender,created DESC);
CREATE INDEX IF NOT EXISTS catalog_recent ON dream(published DESC, id)
 WHERE NOT unlisted AND current_digest IS NOT NULL;
CREATE INDEX IF NOT EXISTS catalog_featured ON dream(published DESC, id)
 WHERE NOT unlisted AND recommended AND current_digest IS NOT NULL;
