#!/bin/sh
# ---------------------------------------------------------------------------
# Runs ONCE: the first time the postgres container starts with an EMPTY volume.
# (Changing this file later has no effect until the dev volume is reset.)
#
# Creates two isolated databases and least-privilege roles:
#   keycloak         -> owns database "keycloak" only
#   accesshub_owner  -> owns schema "accesshub"; runs migrations (DDL)
#   accesshub_app    -> used by the running API; no DDL, not owner, cannot bypass RLS
#
# Passwords arrive as environment variables (generated into .env) and are handed
# to psql as variables, so they are never written into a file.
# ---------------------------------------------------------------------------
set -eu

: "${KEYCLOAK_DB_PASSWORD:?KEYCLOAK_DB_PASSWORD is required}"
: "${ACCESSHUB_DB_OWNER_PASSWORD:?ACCESSHUB_DB_OWNER_PASSWORD is required}"
: "${ACCESSHUB_DB_APP_PASSWORD:?ACCESSHUB_DB_APP_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v keycloak_pw="$KEYCLOAK_DB_PASSWORD" \
  -v db="${ACCESSHUB_DB_NAME:-accesshub}" \
  -v owner="${ACCESSHUB_DB_OWNER_USER:-accesshub_owner}" \
  -v owner_pw="$ACCESSHUB_DB_OWNER_PASSWORD" \
  -v app="${ACCESSHUB_DB_APP_USER:-accesshub_app}" \
  -v app_pw="$ACCESSHUB_DB_APP_PASSWORD" <<'EOSQL'

-- ---------- Keycloak: its own login, its own database, nothing else ----------
CREATE ROLE keycloak LOGIN PASSWORD :'keycloak_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE keycloak OWNER keycloak;
-- By default every role may CONNECT to every database. Remove that.
REVOKE ALL ON DATABASE keycloak FROM PUBLIC;

-- ---------- AccessHub roles ----------
CREATE ROLE :"owner" LOGIN PASSWORD :'owner_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE :"app"   LOGIN PASSWORD :'app_pw'   NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

CREATE DATABASE :"db" OWNER :"owner";
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO :"app";

ALTER ROLE :"owner" IN DATABASE :"db" SET search_path = accesshub;
ALTER ROLE :"app"   IN DATABASE :"db" SET search_path = accesshub;

\connect :db
-- All AccessHub objects live in schema "accesshub". Close the default "public" schema.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA accesshub AUTHORIZATION :"owner";
-- The app may look inside the schema; table-level rights are granted per table by migrations.
GRANT USAGE ON SCHEMA accesshub TO :"app";
EOSQL

echo "AccessHub: databases and least-privilege roles created."
