# NexLink Environment Report (Milestone 0)

Generated: 2026-12-27

## Host System

| Property | Value |
|---|---|
| Operating System | Microsoft Windows 11 Pro (64-bit) |
| OS Version / Build | 10.0.26300 / Build 26300 |
| CPU | 12 logical processors |
| RAM | 31.8 GB |
| Disk (`E:\`) | ~85.5 GB used, ~169.5 GB free |
| Shell | Windows PowerShell 5.1 |

## Workspace State

- Path: `e:\OpenSource`
- Initial state: empty directory (no pre-existing user files overwritten).

## Toolchain & Build Dependencies

| Tool | Status | Version / Path |
|---|---|---|
| `rustc` | Installed | `1.98.1` (`48a229cea 2026-09-01`), host `x86_64-pc-windows-msvc` |
| `cargo` | Installed | `1.98.1` (`797e8a9bc 2026-08-05`) |
| `rustup` | Installed | `1.98.1-x86_64-pc-windows-msvc` (active, default) |
| `clippy` | Installed | `clippy-x86_64-pc-windows-msvc` |
| `rustfmt` | Installed | `rustfmt-x86_64-pc-windows-msvc` |
| Installed targets | Present | `x86_64-pc-windows-msvc`, `wasm32-wasip1` |
| MSVC Build Tools | Installed | Visual Studio Build Tools 2022 (`17.14.45`) at `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools` |
| `git` | Installed | `C:\Program Files\Git\cmd\git.exe` |
| `python` | Installed | `C:\Users\ali\AppData\Local\Programs\Python\Python310\python.exe` |
| `cmake` | Not in PATH | Pure-Rust / `ring` crypto backends should be preferred |
| `clang` / `nasm` / `perl` | Not in PATH | Avoid crates requiring `aws-lc-sys` / OpenSSL Perl builds |
| `cargo-audit` | Not installed | Documented for release CI |
| `sqlx-cli` | Not installed | Runtime migrations embedded via `sqlx::migrate!` |

## Runtime Services

| Service | Status | Details |
|---|---|---|
| Docker CLI | Installed | `29.8.0`, Docker Compose `v5.5.1` |
| Docker Daemon | Not running | `dockerDesktopLinuxEngine` pipe not found (Docker Desktop executable exists) |
| PostgreSQL | Installed & Running | Service `postgresql-x64-18` listening on `0.0.0.0:5432` and `[::]:5432` (`psql` not in PATH) |
| Windows RDP | Listening | TCP port `3389` listening on `0.0.0.0:3389` and `[::]:3389` |

## Network Interfaces

| Interface | Family | Address | Prefix |
|---|---|---|---|
| Loopback Pseudo-Interface 1 | IPv4 | `127.0.0.1` | `/8` |
| Loopback Pseudo-Interface 1 | IPv6 | `::1` | `/128` |
| Ethernet | IPv4 | `192.168.1.3` | `/24` |
| vEthernet (Default Switch) | IPv4 | `172.26.144.1` | `/20` |
| connect | IPv4 | `10.20.20.1` | `/24` |

*(Link-local `fe80::` and APIPA `169.254.x.x` addresses omitted for brevity.)*

## Implications for Build & Verification

1. **Crypto backend selection**: `cmake`, `nasm`, and `perl` are not installed on this host. Selecting `webrtc` with `crypto-ring` (and `rustls` with `ring` for TLS/WSS) keeps compilation self-contained with MSVC Build Tools 2022.
2. **PostgreSQL testing**: Local PostgreSQL 18 is running on port 5432; we will verify credentials only via environment variables (no hardcoded secrets). For unit/integration tests that do not have a configured `DATABASE_URL`, tests should cleanly skip or use a clear setup instruction, and we will also provide complete Docker Compose orchestration.
3. **Docker verification**: Docker Desktop daemon is not started in this environment, so `docker compose up -d --build` cannot be executed here unless Docker Desktop is started. This will be explicitly recorded as unverified/blocked if the daemon remains offline.
4. **Cross-network testing**: Only this Windows 11 host is directly available. Same-host WebRTC P2P (`host` / loopback candidates), STUN/TURN configuration, and binary tunnel end-to-end tests can be executed locally; cross-machine, Linux desktop, CGNAT, mobile hotspot, and real remote `mstsc` tests will be explicitly documented as requiring a second host.
