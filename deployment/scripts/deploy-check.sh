#!/usr/bin/env bash
# Pre-flight validation script for NexLink Docker Compose deployment.
# Checks required .env variables, placeholder values, Compose syntax, and exposed ports.

set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${1:-${DEPLOY_DIR}/.env}"

if [[ ! -f "${ENV_FILE}" ]]; then
    echo "ERROR: Missing env file: ${ENV_FILE}" >&2
    echo "Copy ${DEPLOY_DIR}/.env.example to ${ENV_FILE} and fill in your values." >&2
    exit 1
fi

# shellcheck disable=SC1090
set -a
source "${ENV_FILE}"
set +a

required_vars=(
    NEXLINK_DOMAIN
    NEXLINK_PUBLIC_URL
    ACME_EMAIL
    POSTGRES_DB
    POSTGRES_USER
    POSTGRES_PASSWORD
    TURN_REALM
    TURN_SHARED_SECRET
    STUN_URLS
    TURN_URLS
    TURN_MIN_PORT
    TURN_MAX_PORT
)

failed=0
for var in "${required_vars[@]}"; do
    val="${!var:-}"
    if [[ -z "${val}" ]]; then
        echo "FAIL: ${var} is empty or unset." >&2
        failed=1
    elif [[ "${val}" == *"CHANGE_ME"* ]] || [[ "${val}" == *"example.com"* ]]; then
        echo "WARN: ${var} still looks like a placeholder value." >&2
    fi
done

if [[ "${#TURN_SHARED_SECRET}" -lt 32 ]]; then
    echo "FAIL: TURN_SHARED_SECRET must be at least 32 characters." >&2
    failed=1
fi

if [[ "${TURN_MIN_PORT}" -ge "${TURN_MAX_PORT}" ]]; then
    echo "FAIL: TURN_MIN_PORT (${TURN_MIN_PORT}) must be less than TURN_MAX_PORT (${TURN_MAX_PORT})." >&2
    failed=1
fi

if [[ "${failed}" -ne 0 ]]; then
    exit 1
fi

echo "Validating Docker Compose configuration..."
docker compose -f "${DEPLOY_DIR}/docker-compose.yml" --env-file "${ENV_FILE}" config --quiet
echo "OK: docker-compose.yml is valid."

echo "Checking that PostgreSQL port 5432 is not published..."
if docker compose -f "${DEPLOY_DIR}/docker-compose.yml" --env-file "${ENV_FILE}" config | grep -E 'published:.*"?5432"?'; then
    echo "FAIL: PostgreSQL port 5432 appears to be published!" >&2
    exit 1
fi
echo "OK: PostgreSQL port 5432 is internal-only."
echo "Pre-flight check passed."
