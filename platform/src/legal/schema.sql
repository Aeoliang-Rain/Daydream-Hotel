BEGIN;
SELECT pg_advisory_xact_lock(208000);
-- A scope is 'hotel' or the instance-local dream UUID and its exact package digest.
-- A draft may be incomplete. It neither changes the current text nor grants access.
CREATE TABLE IF NOT EXISTS legal_draft(
 scope text PRIMARY KEY, revision bigint NOT NULL CHECK (revision>0), draft jsonb NOT NULL,
 writer uuid NOT NULL REFERENCES traveler, updated timestamptz NOT NULL DEFAULT now()
);
-- Recompute live recipient identifiers at the publication and use boundaries.
-- Exact service routes are never exposed by public policy snapshots.
CREATE OR REPLACE FUNCTION legal_receivers(target text) RETURNS jsonb LANGUAGE SQL STABLE AS $$
 SELECT coalesce(jsonb_agg(DISTINCT fingerprint ORDER BY fingerprint),'[]'::jsonb)
 FROM (
  SELECT encode(sha256(convert_to(route::text,'UTF8')),'hex') AS fingerprint
  FROM (
   SELECT jsonb_build_array('push',channel) AS route FROM push_channel WHERE target='hotel' AND enabled
   UNION ALL
   SELECT jsonb_build_array('network',service,layer,endpoint)
   FROM net_endpoint CROSS JOIN LATERAL unnest(urls) endpoint
   WHERE dream=nullif(split_part(target,'@',1),'hotel')::uuid AND layer<>'traveler'
   UNION ALL
   SELECT jsonb_build_array('connector',scope,declared)
   FROM connector_scope WHERE dream=nullif(split_part(target,'@',1),'hotel')::uuid AND decision='approved'
  ) routes
 ) fingerprints
$$;
CREATE TABLE IF NOT EXISTS legal_issue(
 scope text NOT NULL, revision bigint NOT NULL CHECK (revision>0),
 digest text NOT NULL UNIQUE CHECK (digest ~ '^[0-9a-f]{64}$'),
 prior text REFERENCES legal_issue(digest), snapshot jsonb NOT NULL,
 source jsonb NOT NULL, reviewer uuid NOT NULL REFERENCES traveler,
 issued timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(scope,revision)
);
CREATE TABLE IF NOT EXISTS legal_event(
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, account uuid NOT NULL REFERENCES traveler,
 issue text NOT NULL REFERENCES legal_issue(digest), action text NOT NULL
 CHECK(action IN ('informed','accepted','withdrawn','allowed','declined')),
 purpose text NOT NULL DEFAULT '', recorded timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS legal_event_actor ON legal_event(account,issue,purpose,sequence DESC);
CREATE OR REPLACE FUNCTION legal_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'published legal records are immutable';
END;
$$;
DROP TRIGGER IF EXISTS legal_issue_history ON legal_issue;
CREATE TRIGGER legal_issue_history BEFORE UPDATE OR DELETE ON legal_issue FOR EACH ROW EXECUTE FUNCTION legal_immutable();
DROP TRIGGER IF EXISTS legal_event_history ON legal_event;
CREATE TRIGGER legal_event_history BEFORE UPDATE OR DELETE ON legal_event FOR EACH ROW EXECUTE FUNCTION legal_immutable();

CREATE TABLE IF NOT EXISTS legal_case(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), account uuid NOT NULL REFERENCES traveler,
 kind text NOT NULL CHECK(kind IN ('access','correct','erase','restrict','object','close','complaint')),
 reason text NOT NULL, status text NOT NULL DEFAULT 'new'
 CHECK(status IN ('new','verified','refused','appeal','cancelled','limited','resolved')),
 requested timestamptz NOT NULL DEFAULT now(), due timestamptz NOT NULL, revision bigint NOT NULL DEFAULT 1,
 reviewer uuid REFERENCES traveler, response text NOT NULL DEFAULT '',
 updated timestamptz NOT NULL DEFAULT now(), UNIQUE(account,id)
);
CREATE INDEX IF NOT EXISTS legal_case_owner ON legal_case(account,updated DESC);
CREATE TABLE IF NOT EXISTS legal_restriction(
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 account uuid NOT NULL REFERENCES traveler, request uuid NOT NULL UNIQUE REFERENCES legal_case,
 kind text NOT NULL CHECK(kind IN ('close','restrict')), stamp timestamptz NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS legal_restriction_history ON legal_restriction;
CREATE TRIGGER legal_restriction_history BEFORE UPDATE OR DELETE ON legal_restriction
 FOR EACH ROW EXECUTE FUNCTION legal_immutable();

CREATE INDEX IF NOT EXISTS legal_restrictions_by_actor ON legal_restriction(account,kind);
-- Older profile content is not a valid instruction to re-enable an account.
CREATE OR REPLACE FUNCTION legal_closed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT FROM legal_restriction WHERE account=NEW.id AND kind='close') THEN
   RAISE EXCEPTION 'closed account cannot be reactivated';
 END IF;
 RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS legal_closed_account ON traveler;
CREATE TRIGGER legal_closed_account BEFORE UPDATE OF enabled ON traveler
 FOR EACH ROW WHEN (NEW.enabled AND NOT OLD.enabled) EXECUTE FUNCTION legal_closed();

-- Scoped hold metadata is append-only. A deadline protects no content
-- outside the chosen account and categories. It does not grant data access.
CREATE TABLE IF NOT EXISTS legal_preservation(
 account uuid NOT NULL, request uuid NOT NULL, reviewer uuid NOT NULL REFERENCES traveler,
 category text NOT NULL CHECK(category IN ('profiles','records','files')),
 basis text NOT NULL CHECK(length(trim(basis)) BETWEEN 1 AND 600),
 recorded timestamptz NOT NULL DEFAULT now(), expires timestamptz NOT NULL CHECK(expires>recorded),
 PRIMARY KEY(account,request,category), FOREIGN KEY(account,request) REFERENCES legal_case(account,id)
);
DROP TRIGGER IF EXISTS legal_preservation_history ON legal_preservation;
CREATE TRIGGER legal_preservation_history BEFORE UPDATE OR DELETE ON legal_preservation
 FOR EACH ROW EXECUTE FUNCTION legal_immutable();

-- Resolve active holds when a dry run and the later reclamation actually run.
-- No old attachment, backup seal or immutable reference needs to be rewritten.
CREATE OR REPLACE VIEW legal_attachment_protection AS
 SELECT p.id,p.staging,p.cancelled,p.expires,p.bytes,
   CASE WHEN p.reason IN ('expired','unreferenced') AND EXISTS(
      SELECT FROM legal_preservation h WHERE h.account=a.traveler_id AND h.category='files' AND h.expires>now())
    THEN 'protected' ELSE p.reason END AS reason, p.point,p.locked,p.captured
 FROM attachment_protection p JOIN attachment a ON a.id=p.id;
CREATE SEQUENCE IF NOT EXISTS legal_receiver_seq;
CREATE TABLE IF NOT EXISTS legal_receiver_epoch(
 id int PRIMARY KEY CHECK(id=1),
 gen bigint NOT NULL DEFAULT 0
);
INSERT INTO legal_receiver_epoch(id,gen) VALUES(1,0) ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION legal_bump_receivers() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE legal_receiver_epoch SET gen=nextval('legal_receiver_seq') WHERE id=1;
 RETURN NULL;
END;
$$;
DROP TRIGGER IF EXISTS legal_receivers_push ON push_channel;
CREATE TRIGGER legal_receivers_push AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON push_channel
 FOR EACH STATEMENT EXECUTE FUNCTION legal_bump_receivers();
DROP TRIGGER IF EXISTS legal_receivers_net ON net_endpoint;
CREATE TRIGGER legal_receivers_net AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON net_endpoint
 FOR EACH STATEMENT EXECUTE FUNCTION legal_bump_receivers();
DROP TRIGGER IF EXISTS legal_receivers_conn ON connector_scope;
CREATE TRIGGER legal_receivers_conn AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON connector_scope
 FOR EACH STATEMENT EXECUTE FUNCTION legal_bump_receivers();

COMMIT;
