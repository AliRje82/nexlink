#!/usr/bin/env bash
# Creates a timestamped compressed PostgreSQL dump from the running compose stack.
# Usage: ./scripts/backup.sh [output_dir]

set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${DEPLOY_DIR}/backups}"
ENV_FILE="${DEPLOY_DIR}/.env"

if [[ ! -f "${ENV_FILE}" ]]; then
    echo "ERROR: Missing ${ENV_FILE}" >&2
    exit 1
fi

# shellcheck disable=SC1090
set -a
source "${ENV_FILE}"
set +a

mkdir -p "${OUT_DIR}"
chmod 700 "${OUT_DIR}"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="${OUT_DIR}/nexlink-${STAMP}.sql.gz"

echo "Backing up PostgreSQL database '${POSTGRES_DB}' to ${OUT_FILE}..."
docker compose -f "${DEPLOY_DIR}/docker-compose.yml" --env-file "${ENV_FILE}" \
    exec -T postgres pg_dump -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" \
    | gzip -9 > "${OUT_FILE}"

chmod 600 "${OUT_FILE}"
echo "Backup complete: ${OUT_FILE} ($(du -h "${OUT_FILE}" | cut -f1))"
