# NexLink Development Guide

## Windows Prerequisites

- Rust `1.89+` (workspace tested against `1.98.1-x86_64-pc-windows-msvc`).
- Visual Studio Build Tools 2022 (Desktop development with C++ workload).
- No `cmake`, `nasm`, `clang`, or `perl` required (uses `ring` crypto backends).

## Linux Prerequisites

Install GUI & Secret Service build headers before building `nexlink-desktop`:

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  libxkbcommon-dev libwayland-dev libgtk-3-dev libdbus-1-dev \
  libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev pkg-config
```

`nexlink-server` does **not** require any GUI/X11/Wayland packages.

## Common Commands

```sh
# Format check
cargo fmt --all -- --check

# Strict lint (forbids unsafe, denies unwrap/expect/panic)
cargo clippy --workspace --all-targets -- -D warnings

# Run all workspace tests
cargo test --workspace

# Build server only
cargo build --release -p nexlink-server

# Build desktop only
cargo build --release -p nexlink-desktop
```

## Running the Server Locally (without Docker)

```powershell
$env:DATABASE_URL="postgres://postgres:YOUR_PASSWORD@127.0.0.1:5432/nexlink"
$env:NEXLINK_BIND_ADDR="127.0.0.1:8080"
$env:TURN_SHARED_SECRET="dev-secret-change-me-32-bytes-minimum"
cargo run -p nexlink-server
```
