#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv app_password RAUTHY_DB_PASSWORD
\getenv ro_password RAUTHY_RO_PASSWORD
CREATE ROLE rauthy LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_password';
CREATE ROLE rauthy_revocation_ro LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD :'ro_password';
ALTER ROLE rauthy_revocation_ro SET default_transaction_read_only = on;
REVOKE ALL ON DATABASE rauthy FROM PUBLIC;
GRANT CONNECT ON DATABASE rauthy TO rauthy,rauthy_revocation_ro;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE,CREATE ON SCHEMA public TO rauthy;
GRANT USAGE ON SCHEMA public TO rauthy_revocation_ro;
SQL
