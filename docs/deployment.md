# NexLink Self-Hosted Deployment Guide

## Prerequisites

- Linux VPS or server with a public IPv4 address (and optional IPv6).
- Domain name pointing to the server (e.g., `nexlink.example.com`).
- Docker Engine and Docker Compose v2+.

## Firewall Ports

| Port | Protocol | Service | Purpose |
|---|---|---|---|
| `80` | TCP | Caddy | HTTP-to-HTTPS redirect & ACME HTTP-01 challenge |
| `443` | TCP / UDP | Caddy | HTTPS REST API & WSS signaling (HTTP/2 & HTTP/3) |
| `3478` | UDP / TCP | coturn | STUN & TURN listener |
| `5349` | TCP | coturn | TURN over TLS (TURNS) — requires TLS cert mount |
| `49152–49252` | UDP | coturn | TURN relay media ports (match `turnserver.conf.example`) |
| `5432` | TCP | PostgreSQL | **MUST remain closed publicly** (internal Docker network only) |

## Setup Steps

1. Copy `.env.example` to `.env` in the repository root and set strong secrets:
   ```sh
   cp .env.example .env
   ```
   Generate a random TURN secret and DB password:
   ```sh
   openssl rand -hex 32
   ```
2. Update `NEXLINK_DOMAIN`, `NEXLINK_PUBLIC_URL`, `ACME_EMAIL`, `TURN_REALM`, `STUN_URLS`, and `TURN_URLS` in `.env`.
3. Launch the stack:
   ```sh
   cd deployment
   docker compose --env-file ../.env up -d --build
   ```
4. Verify health:
   ```sh
   curl -fsS https://nexlink.example.com/health
   curl -fsS https://nexlink.example.com/ready
   ```

> **Note:** Database migrations in `migrations/` run automatically on `nexlink-server` startup via `sqlx::migrate!`.
