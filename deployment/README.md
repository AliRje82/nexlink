# NexLink Self-Hosted Docker Deployment Guide

This directory contains everything needed to self-host the NexLink control plane (`api`, `postgres`, `coturn`, `caddy`) on a Linux x86_64 VPS using Docker Compose.

> **Note:** The central server is strictly a control plane. Normal P2P application/RDP traffic travels directly between peers over encrypted WebRTC DataChannels. `coturn` is used only as an explicit fallback when direct connectivity fails.

## Package Layout

```text
deployment/
├── Dockerfile.server           Multi-stage pure-Rust release build (non-root USER 10001)
├── docker-compose.yml          postgres, api, coturn, caddy orchestration
├── .env.example                Environment template matching apps/nexlink-server/src/config.rs
├── Caddyfile                   Automatic Let's Encrypt HTTPS + WSS /api/v1/signaling proxy
├── coturn/
│   └── turnserver.conf         Hardened ephemeral-credential TURN/STUN config
├── scripts/
│   ├── generate-secrets.sh     Generates URL-safe random secrets via openssl
│   ├── deploy-check.sh         Pre-flight validation for .env, Compose, and closed port 5432
│   └── backup.sh               Timestamped compressed PostgreSQL dump
└── README.md
```

## Pinned Images

| Service | Image | Purpose |
|---|---|---|
| `postgres` | `postgres:16.8-alpine` | Persistent database (internal network only) |
| `api` | `nexlink-server:0.1.0` (built from `rust:1.98.1-slim-bookworm` → `debian:bookworm-slim`) | Axum REST API + `/api/v1/signaling` WS |
| `coturn` | `coturn/coturn:4.6.3-alpine` | STUN + ephemeral-credential TURN relay |
| `caddy` | `caddy:2.9.1-alpine` | Automatic TLS (Let's Encrypt) + reverse proxy |

## 1. VPS Prerequisites

- Linux x86_64 VPS (1–2 vCPU, 1–2 GB RAM minimum, 20 GB+ disk) with a public IPv4 address.
- Docker Engine and Docker Compose v2+.
- `openssl` and `curl`.

## 2. Required DNS Records

Create an `A` record (and optional `AAAA` record) pointing your domain to the VPS public IP:

```text
nexlink.example.com.   IN   A   <YOUR_VPS_PUBLIC_IP>
```

> Wait for DNS propagation before starting Caddy so Let's Encrypt HTTP-01/TLS-ALPN-01 issuance succeeds.

## 3. Configure `.env` & Generate Secrets

Copy the repository onto your VPS (or copy `deployment/` alongside the repo root, since `Dockerfile.server` builds with `context: ..`):

```bash
cd nexlink/deployment
cp .env.example .env
chmod 600 .env
./scripts/generate-secrets.sh
```

Edit `.env` and fill in:
- `NEXLINK_DOMAIN`, `NEXLINK_PUBLIC_URL`, `ACME_EMAIL`
- `POSTGRES_PASSWORD` (use the generated URL-safe hex string)
- `TURN_REALM`, `STUN_URLS`, `TURN_URLS`, `TURN_SHARED_SECRET`
- If your VPS sits behind 1:1 NAT (EC2, GCP, Oracle Cloud), uncomment `external-ip=PUBLIC_IP/PRIVATE_IP` in `coturn/turnserver.conf`.

## 4. Required Firewall Ports

| Port | Protocol | Service | Notes |
|---|---|---|---|
| `80` | TCP | Caddy | HTTP→HTTPS redirect & Let's Encrypt challenge |
| `443` | TCP / UDP | Caddy | HTTPS REST API + WSS `/api/v1/signaling` |
| `3478` | TCP / UDP | coturn | STUN & TURN listener |
| `49152–49252` | UDP | coturn | TURN relay range (must match `TURN_MIN_PORT`/`TURN_MAX_PORT`) |
| `5432` | TCP | PostgreSQL | **DO NOT OPEN** (internal Docker network only) |

Example with `ufw`:
```bash
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 443/udp
sudo ufw allow 3478/tcp
sudo ufw allow 3478/udp
sudo ufw allow 49152:49252/udp
sudo ufw reload
```

## 5. Pre-Flight Check, Build & Start

```bash
cd nexlink/deployment
chmod +x scripts/*.sh
./scripts/deploy-check.sh
docker compose --env-file .env up -d --build
```

Database migrations in `migrations/0001_initial.sql` run automatically when `api` starts.

## 6. Health Checks

```bash
docker compose --env-file .env ps
curl -fsS https://nexlink.example.com/health
curl -fsS https://nexlink.example.com/ready
```

Expected responses:
- `/health` → `{"status":"ok","version":"0.1.0","protocol_version":1}`
- `/ready` → `{"status":"ready","version":"0.1.0","protocol_version":1}`

## 7. Inspect Logs

```bash
docker compose --env-file .env logs -f --tail=100 api
docker compose --env-file .env logs -f --tail=100 caddy
docker compose --env-file .env logs -f --tail=100 coturn
docker compose --env-file .env logs -f --tail=100 postgres
```

## 8. Back Up & Restore PostgreSQL

Backup:
```bash
cd nexlink/deployment
./scripts/backup.sh
```

Restore:
```bash
source .env
gunzip -c backups/nexlink-<TIMESTAMP>.sql.gz | \
  docker compose --env-file .env exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"
```

## 9. Update & Rollback

Update:
```bash
cd nexlink
git pull origin main
cd deployment
./scripts/backup.sh
docker compose --env-file .env up -d --build
```

Rollback:
```bash
cd nexlink
git checkout <PREVIOUS_TAG_OR_COMMIT>
cd deployment
docker compose --env-file .env up -d --build
```

## 10. Troubleshoot TURN Connectivity

1. Confirm `coturn` is running and listening on `3478`:
   ```bash
   docker compose --env-file .env logs --tail=50 coturn
   ```
2. Verify `TURN_SHARED_SECRET` matches identically between `api` and `coturn` (both read it from `deployment/.env`).
3. Verify cloud security group / VPS firewall allows UDP `3478` AND UDP `49152–49252`.
4. If behind 1:1 cloud NAT, verify `external-ip=PUBLIC_IP/PRIVATE_IP` is set in `coturn/turnserver.conf`.
5. Remember: `coturn` blocks private/loopback peer IPs (`denied-peer-ip`) by design to prevent SSRF/pivoting into internal networks.

## Operational Notes

- **Rate limiting behind Caddy**: `nexlink-server` currently keys rate limits by peer socket IP (`ConnectInfo<SocketAddr>`), which is Caddy's Docker bridge IP for proxied requests. `RATE_LIMIT_PER_MINUTE` therefore defaults to `120` in `.env.example`. For multi-tenant public deployments, consider adding trusted-proxy `X-Real-IP` parsing or Caddy rate limiting.
- **TURNS (TCP 5349)**: Disabled by default in `coturn/turnserver.conf` until valid TLS certificates are mounted.
