# Future Background Service Architecture

To support unattended Home PC operation without keeping the `nexlink-desktop` GUI window open:

## Planned Split

```text
┌───────────────────────────┐        Local IPC         ┌───────────────────────────┐
│  nexlink-desktop (GUI)    │ <──────────────────────> │  nexlink-daemon (Service) │
│  egui / eframe            │  Named Pipe (Windows)    │  nexlink-core             │
│  Runs in user session     │  Unix Socket (Linux)     │  nexlink-network          │
└───────────────────────────┘  ACL restricted to owner │  nexlink-tunnel           │
                                                       └───────────────────────────┘
```

## Platform Integration

- **Windows**: Windows Service (`windows-service` crate) running with automatic startup and minimal privilege, exposing a DACL-protected Named Pipe (`\\.\pipe\nexlink-ipc`).
- **Linux**: `systemd` unit (`Restart=on-failure`, `DynamicUser=yes` or dedicated `nexlink` user, `ProtectSystem=strict`, `PrivateTmp=yes`, `RuntimeDirectory=nexlink`) exposing `/run/nexlink/control.sock` with mode `0600`.

Because `nexlink-desktop` already communicates with `nexlink-core` strictly through serializable commands (`EngineCommand`) and state snapshots (`AppSnapshot`), moving the engine into a separate daemon process requires replacing only the transport behind `EngineHandle` without modifying networking, tunneling, or GUI screens.
