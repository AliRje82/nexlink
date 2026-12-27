#!/usr/bin/env bash
# Generates strong, URL-safe random secrets for NexLink deployment/.env.
# Prints generated values to stdout without modifying existing .env files.

set -euo pipefail

if ! command -v openssl >/dev/null 2>&1; then
    echo "ERROR: openssl is required to generate secrets." >&2
    exit 1
fi

echo "# Paste these freshly generated values into deployment/.env:"
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
echo "TURN_SHARED_SECRET=$(openssl rand -hex 32)"
