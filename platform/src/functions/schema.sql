BEGIN;
SELECT pg_advisory_xact_lock(208000);

CREATE TABLE IF NOT EXISTS function_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    revision bigint NOT NULL DEFAULT 0,
    enabled boolean NOT NULL DEFAULT false,
    network text NOT NULL DEFAULT 'off',
    per_minute int NOT NULL DEFAULT 60 CHECK(per_minute BETWEEN 0 AND 600)
);
INSERT INTO function_policy DEFAULT VALUES ON CONFLICT DO NOTHING;

-- A consent is specific to executable content, frontend and contract.
CREATE TABLE IF NOT EXISTS function_grant (
    actor uuid NOT NULL, dream uuid NOT NULL, package text NOT NULL,
    frontend text NOT NULL, operation text NOT NULL, version bigint NOT NULL,
    PRIMARY KEY (actor,dream,package,frontend,operation,version),
    FOREIGN KEY (dream,actor) REFERENCES app_member,
    FOREIGN KEY (dream,package) REFERENCES edition(dream_id,digest)
);

-- Neither metadata nor a receipt is sufficient authority to act again.
CREATE TABLE IF NOT EXISTS function_receipt (
    actor uuid NOT NULL, dream uuid NOT NULL, request uuid NOT NULL,
    fingerprint text NOT NULL, result jsonb NOT NULL,
    created timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (actor,dream,request),
    FOREIGN KEY (dream,actor) REFERENCES app_member
);
CREATE INDEX IF NOT EXISTS function_window ON function_receipt(actor,dream,created);
CREATE INDEX IF NOT EXISTS function_outbound_day
    ON function_receipt(dream, (result->>'outboundScope'), created)
    WHERE result ? 'outboundScope';
CREATE TABLE IF NOT EXISTS function_meter (
    actor uuid NOT NULL, dream uuid NOT NULL, operation text NOT NULL,
    minute bigint NOT NULL, units int NOT NULL,
    PRIMARY KEY (actor,dream,operation),
    FOREIGN KEY (dream,actor) REFERENCES app_member
);
CREATE INDEX IF NOT EXISTS function_meter_minute ON function_meter(minute) WHERE operation='';
-- Provider lookups and submissions each consume one outbound operation.
CREATE TABLE IF NOT EXISTS connector_meter (
    actor uuid NOT NULL, dream uuid NOT NULL, minute bigint NOT NULL, units int NOT NULL,
    PRIMARY KEY(actor,dream),
    FOREIGN KEY (dream,actor) REFERENCES app_member
);
CREATE INDEX IF NOT EXISTS connector_meter_minute ON connector_meter(minute);
-- The one-account-per-dream key is independent of bundle, device, role,
-- action version and request id. The balance itself lives in the journal.
CREATE TABLE IF NOT EXISTS function_award (
    instance uuid NOT NULL REFERENCES hotel_instance(id),
    dream uuid NOT NULL, actor uuid NOT NULL, operation text NOT NULL,
    business_day date NOT NULL, amount bigint NOT NULL CHECK(amount>0),
    request uuid NOT NULL,
    PRIMARY KEY (instance,dream,actor,operation,business_day),
    FOREIGN KEY (dream,actor) REFERENCES app_member
);
-- Only service references are public. Key bytes are encrypted on the hotel.
CREATE TABLE IF NOT EXISTS connector_scope (
    dream uuid NOT NULL REFERENCES dream, scope text NOT NULL, revision bigint NOT NULL DEFAULT 1,
    decision text NOT NULL DEFAULT 'pending' CHECK(decision IN ('pending','approved','denied','returned','revoked')),
    cap int NOT NULL, declared jsonb NOT NULL, operation text NOT NULL,
    PRIMARY KEY(dream,scope)
);
CREATE TABLE IF NOT EXISTS connector_key (
    id uuid PRIMARY KEY, dream uuid NOT NULL REFERENCES dream,
    scope text NOT NULL, payer text NOT NULL CHECK(payer IN ('instance','traveler','creator')),
    account uuid NOT NULL, issued_by uuid NOT NULL REFERENCES traveler,
    sealed bytea, budget bigint NOT NULL CHECK(budget>0),
    held bigint NOT NULL DEFAULT 0 CHECK(held>=0), spent bigint NOT NULL DEFAULT 0 CHECK(spent>=0),
    CHECK(held+spent<=budget)
);
CREATE UNIQUE INDEX IF NOT EXISTS connector_active_key ON connector_key(dream,scope,payer,account) WHERE sealed IS NOT NULL;
CREATE TABLE IF NOT EXISTS connector_consent (
    actor uuid NOT NULL, dream uuid NOT NULL, package text NOT NULL, request uuid NOT NULL, fingerprint text NOT NULL,
    expires timestamptz NOT NULL,
    scope text NOT NULL, operation text NOT NULL, prompt uuid NOT NULL UNIQUE,
    PRIMARY KEY(actor,dream,request),
    FOREIGN KEY (dream,actor) REFERENCES app_member,
    FOREIGN KEY (dream,package) REFERENCES edition(dream_id,digest)
);
CREATE TABLE IF NOT EXISTS connector_charge (
    id uuid PRIMARY KEY,
    actor uuid NOT NULL, dream uuid NOT NULL, package text NOT NULL, request uuid NOT NULL,
    scope text NOT NULL, operation text NOT NULL,
    fingerprint text NOT NULL, binding text NOT NULL,
    dispatch text NOT NULL, key_id uuid NOT NULL REFERENCES connector_key,
    ceiling bigint NOT NULL CHECK(ceiling>0),
    state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','charged','declined')),
    cost bigint CHECK(cost>=0 AND cost<=ceiling), result jsonb NOT NULL,
    created timestamptz NOT NULL DEFAULT clock_timestamp(), settled timestamptz,
    UNIQUE(actor,dream,request),
    FOREIGN KEY (dream,actor) REFERENCES app_member,
    FOREIGN KEY (dream,package) REFERENCES edition(dream_id,digest)
);
CREATE INDEX IF NOT EXISTS connector_charge_day ON connector_charge(created) INCLUDE(dream,actor,state,ceiling,cost);
CREATE INDEX IF NOT EXISTS connector_charge_scope ON connector_charge(dream,scope,created);
CREATE INDEX IF NOT EXISTS connector_charge_key ON connector_charge(key_id,created);
COMMIT;
