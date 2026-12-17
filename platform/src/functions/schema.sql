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
CREATE TABLE IF NOT EXISTS function_meter (
    actor uuid NOT NULL, dream uuid NOT NULL, operation text NOT NULL,
    minute bigint NOT NULL, units int NOT NULL,
    PRIMARY KEY (actor,dream,operation),
    FOREIGN KEY (dream,actor) REFERENCES app_member
);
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
COMMIT;
