#!/usr/bin/env sh
# Initializes the least-privilege worker DB role on fresh PostgreSQL volumes using
# WORKER_DB_PASSWORD from the environment, so Flyway's legacy V4 migration never
# falls back to a default password in Compose deployments.
set -eu

if [ -z "${WORKER_DB_PASSWORD:-}" ]; then
  echo "ERROR: WORKER_DB_PASSWORD must be set when initializing the database." >&2
  exit 1
fi

WORKER_ROLE="${WORKER_DB_USER:-risk_worker}"

psql -v ON_ERROR_STOP=1 \
  --username "${POSTGRES_USER}" \
  --dbname "${POSTGRES_DB}" \
  -v worker_role="${WORKER_ROLE}" \
  -v worker_pw="${WORKER_DB_PASSWORD}" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'worker_role', :'worker_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'worker_role')
\gexec
SELECT format('ALTER ROLE %I LOGIN PASSWORD %L', :'worker_role', :'worker_pw')
\gexec
SQL
