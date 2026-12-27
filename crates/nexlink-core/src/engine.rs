use std::{collections::VecDeque, sync::Arc};

use chrono::{DateTime, Utc};
use nexlink_network::{NetworkDiagnostics, PeerConnectionConfig};
use nexlink_protocol::api::{MemberStatus, RoomState};
use nexlink_security::{
    format_fingerprint_short, DeviceIdentity, InMemoryKeyStore, OsKeyringStore,
};
use nexlink_tunnel::{TunnelConfig, TunnelStatsSnapshot};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    api_client::{ApiClient, ApiClientError},
    config::{detect_os_info, ClientConfig},
    p2p_session::{run_live_p2p_session, LiveSessionParams, LiveSessionUpdate},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRole {
    /// Home PC side: accepts incoming tunnel streams and forwards to `127.0.0.1:3389`.
    Host,
    /// Laptop side: listens on `127.0.0.1:13389` and forwards through DataChannel.
    Client,
}

#[derive(Debug, Clone)]
pub struct PendingPeerInfo {
    pub device_id: Uuid,
    pub name: String,
    pub os_info: String,
    pub public_key_b64: String,
    pub fingerprint_short: String,
    pub verification_sas: String,
    pub status: MemberStatus,
}

#[derive(Debug, Clone)]
pub struct RoomSummary {
    pub room_id: Uuid,
    pub name: String,
    pub state: RoomState,
    pub is_owner: bool,
    pub invitation_code: Option<String>,
    pub invitation_expires_at: Option<DateTime<Utc>>,
    pub room_expires_at: DateTime<Utc>,
    pub peer: Option<PendingPeerInfo>,
}

#[derive(Debug, Clone)]
pub struct EngineLogEntry {
    pub timestamp: DateTime<Utc>,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct AppSnapshot {
    pub device_name: String,
    pub device_id: Uuid,
    pub device_fingerprint_short: String,
    pub os_info: String,
    pub using_os_keyring: bool,
    pub server_online: bool,
    pub authenticated: bool,
    pub session_id: Option<Uuid>,
    pub last_status: String,
    pub last_error: Option<String>,
    pub active_room: Option<RoomSummary>,
    pub tunnel_role: Option<TunnelRole>,
    pub tunnel_active: bool,
    pub network: NetworkDiagnostics,
    pub tunnel_stats: TunnelStatsSnapshot,
    pub config: ClientConfig,
    pub logs: Vec<EngineLogEntry>,
}

pub enum EngineCommand {
    CheckServer,
    ConnectAndAuthenticate,
    CreateRoom { name: Option<String> },
    JoinRoom { invitation_code: String },
    RefreshRoom,
    DecidePeerApproval { device_id: Uuid, approve: bool },
    DeleteRoom,
    RevokeDevice { device_id: Uuid },
    StartPeerConnection,
    DisconnectPeer,
    UpdateConfig(ClientConfig),
    ClearError,
    Shutdown,
}

/// Non-blocking handle used by the egui desktop UI to drive the async Tokio engine.
pub struct EngineHandle {
    tx: mpsc::Sender<EngineCommand>,
    rx: watch::Receiver<AppSnapshot>,
}

impl EngineHandle {
    pub fn spawn(config: ClientConfig, rt: &tokio::runtime::Handle) -> Self {
        let (identity, using_os_keyring, init_note) = load_identity(&config.device_name);
        let initial_snapshot = AppSnapshot {
            device_name: identity.name.clone(),
            device_id: identity.device_id,
            device_fingerprint_short: identity.short_fingerprint(),
            os_info: identity.os_info.clone(),
            using_os_keyring,
            server_online: false,
            authenticated: false,
            session_id: None,
            last_status: init_note,
            last_error: None,
            active_room: None,
            tunnel_role: None,
            tunnel_active: false,
            network: NetworkDiagnostics {
                policy: config.connection_policy,
                ..Default::default()
            },
            tunnel_stats: TunnelStatsSnapshot::default(),
            config: config.clone(),
            logs: Vec::new(),
        };

        let (cmd_tx, cmd_rx) = mpsc::channel(32);
        let (snap_tx, snap_rx) = watch::channel(initial_snapshot.clone());

        let engine = EngineTask {
            identity: Arc::new(identity),
            config,
            api: None,
            active_session_cancel: None,
            session_updates_rx: None,
            snapshot: initial_snapshot,
            logs: VecDeque::with_capacity(128),
            snap_tx,
        };

        rt.spawn(engine.run(cmd_rx));

        Self {
            tx: cmd_tx,
            rx: snap_rx,
        }
    }

    pub fn send(&self, cmd: EngineCommand) {
        let _ = self.tx.try_send(cmd);
    }

    pub fn snapshot(&self) -> AppSnapshot {
        self.rx.borrow().clone()
    }
}

fn load_identity(device_name: &str) -> (DeviceIdentity, bool, String) {
    let os_info = detect_os_info();
    let keyring = OsKeyringStore::default();
    match DeviceIdentity::load_or_create(&keyring, "default-device", device_name, &os_info) {
        Ok(id) => (
            id,
            true,
            "Loaded device identity from OS secure credential storage".to_owned(),
        ),
        Err(err) => {
            warn!(error = %err, "OS keyring unavailable; using ephemeral in-memory identity (never saved plaintext)");
            let mem = InMemoryKeyStore::new();
            let id = DeviceIdentity::generate(device_name, os_info);
            let _ = id.save_to_keystore(&mem, "default-device");
            (
                id,
                false,
                format!("OS keyring unavailable ({err}); using ephemeral in-memory identity"),
            )
        }
    }
}

struct EngineTask {
    identity: Arc<DeviceIdentity>,
    config: ClientConfig,
    api: Option<ApiClient>,
    active_session_cancel: Option<CancellationToken>,
    session_updates_rx: Option<watch::Receiver<LiveSessionUpdate>>,
    snapshot: AppSnapshot,
    logs: VecDeque<EngineLogEntry>,
    snap_tx: watch::Sender<AppSnapshot>,
}

impl EngineTask {
    fn log(&mut self, level: &str, message: impl Into<String>) {
        let msg = message.into();
        if self.logs.len() >= 100 {
            self.logs.pop_front();
        }
        self.logs.push_back(EngineLogEntry {
            timestamp: Utc::now(),
            level: level.to_owned(),
            message: msg.clone(),
        });
        self.snapshot.logs = self.logs.iter().cloned().collect();
        self.snapshot.last_status = msg;
        self.publish();
    }

    fn set_error(&mut self, message: impl Into<String>) {
        let msg = message.into();
        self.snapshot.last_error = Some(msg.clone());
        self.log("error", msg);
    }

    fn publish(&self) {
        let _ = self.snap_tx.send(self.snapshot.clone());
    }

    fn ensure_api(&mut self) -> Result<ApiClient, String> {
        let url = self.config.validate_server_url()?;
        if let Some(client) = &self.api {
            return Ok(client.clone());
        }
        let client = ApiClient::new(url).map_err(|e| e.to_string())?;
        self.api = Some(client.clone());
        Ok(client)
    }

    async fn run(mut self, mut cmd_rx: mpsc::Receiver<EngineCommand>) {
        info!(device_id = %self.identity.device_id, "nexlink engine started");
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(500));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tick_count: u64 = 0;

        loop {
            tokio::select! {
                _ = tick.tick() => {
                    tick_count = tick_count.wrapping_add(1);
                    if let Some(rx) = &mut self.session_updates_rx {
                        if rx.has_changed().unwrap_or(false) {
                            let upd = rx.borrow_and_update().clone();
                            let prev_status = self.snapshot.last_status.clone();
                            self.snapshot.network = upd.network;
                            self.snapshot.tunnel_stats = upd.tunnel_stats;
                            self.snapshot.tunnel_active = upd.tunnel_active;
                            if let Some(err) = upd.error {
                                self.set_error(err);
                            } else if upd.status != prev_status {
                                self.log("info", upd.status);
                            } else {
                                self.publish();
                            }
                        }
                    }
                    // Auto-refresh room state every ~3s while waiting for peer join or approval.
                    if tick_count.is_multiple_of(6)
                        && self.authenticated_and_waiting_room()
                    {
                        self.handle_refresh_room().await;
                    }
                }
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break; };
                    match cmd {
                        EngineCommand::Shutdown => {
                            self.stop_peer_session();
                            self.log("info", "Engine shutting down");
                            break;
                        }
                        EngineCommand::ClearError => {
                            self.snapshot.last_error = None;
                            self.publish();
                        }
                        EngineCommand::UpdateConfig(new_cfg) => {
                            let url_changed = new_cfg.normalized_server_url()
                                != self.config.normalized_server_url();
                            self.config = new_cfg.clone();
                            self.snapshot.device_name = new_cfg.device_name.clone();
                            self.snapshot.config = new_cfg;
                            self.snapshot.network.policy = self.config.connection_policy;
                            if url_changed {
                                self.stop_peer_session();
                                self.api = None;
                                self.snapshot.server_online = false;
                                self.snapshot.authenticated = false;
                                self.snapshot.session_id = None;
                            }
                            if let Err(err) = self.config.save() {
                                self.log("warn", format!("Settings applied in memory only ({err})"));
                            } else {
                                self.log("info", "Settings saved and applied");
                            }
                        }
                        EngineCommand::CheckServer => self.handle_check_server().await,
                        EngineCommand::ConnectAndAuthenticate => self.handle_authenticate().await,
                        EngineCommand::CreateRoom { name } => self.handle_create_room(name).await,
                        EngineCommand::JoinRoom { invitation_code } => {
                            self.handle_join_room(invitation_code).await
                        }
                        EngineCommand::RefreshRoom => self.handle_refresh_room().await,
                        EngineCommand::DecidePeerApproval { device_id, approve } => {
                            self.handle_decide_approval(device_id, approve).await
                        }
                        EngineCommand::DeleteRoom => {
                            self.stop_peer_session();
                            self.handle_delete_room().await;
                        }
                        EngineCommand::RevokeDevice { device_id } => {
                            self.stop_peer_session();
                            self.handle_revoke_device(device_id).await;
                        }
                        EngineCommand::StartPeerConnection => self.handle_start_peer().await,
                        EngineCommand::DisconnectPeer => {
                            self.stop_peer_session();
                            self.log("info", "Disconnected P2P session");
                        }
                    }
                }
            }
        }
    }

    fn authenticated_and_waiting_room(&self) -> bool {
        self.snapshot.authenticated
            && self.snapshot.active_room.as_ref().is_some_and(|r| {
                matches!(
                    r.state,
                    RoomState::WaitingForPeer | RoomState::PendingApproval
                )
            })
    }

    fn stop_peer_session(&mut self) {
        if let Some(cancel) = self.active_session_cancel.take() {
            cancel.cancel();
        }
        self.session_updates_rx = None;
        self.snapshot.tunnel_active = false;
        self.snapshot.network = NetworkDiagnostics {
            policy: self.config.connection_policy,
            ..Default::default()
        };
        self.snapshot.tunnel_stats = TunnelStatsSnapshot::default();
    }

    async fn handle_start_peer(&mut self) {
        let Some(room) = self.snapshot.active_room.clone() else {
            self.set_error("Create or join an active room first");
            return;
        };
        if room.state != RoomState::Active {
            self.set_error("Room must be Active (peer approved) before connecting");
            return;
        }
        let Some(peer) = room.peer.clone() else {
            self.set_error("No approved peer found in room; refresh room first");
            return;
        };
        let Some(session_id) = self.snapshot.session_id else {
            self.set_error("Not authenticated");
            return;
        };
        let ws_url = match self.config.websocket_signaling_url(room.room_id) {
            Ok(u) => u,
            Err(e) => {
                self.set_error(e);
                return;
            }
        };
        let client = match self.ensure_api() {
            Ok(c) => c,
            Err(e) => {
                self.set_error(e);
                return;
            }
        };
        let Some(access_token) = client.access_token_exposed().map(ToOwned::to_owned) else {
            self.set_error("Missing session token");
            return;
        };

        let ice_servers = match client.fetch_turn_credentials().await {
            Ok(resp) => resp.ice_servers,
            Err(err) => {
                self.log(
                    "warn",
                    format!("Could not fetch TURN credentials ({err}); proceeding with host/STUN"),
                );
                Vec::new()
            }
        };

        self.stop_peer_session();
        let cancel = CancellationToken::new();
        let tunnel_role = self.snapshot.tunnel_role.unwrap_or(if room.is_owner {
            TunnelRole::Host
        } else {
            TunnelRole::Client
        });
        let tunnel_config = TunnelConfig {
            local_port: self.config.local_tunnel_port,
            remote_target_port: self.config.remote_target_port,
            service_name: self.config.service_name.clone(),
            allowed_target_ports: self.config.allowed_target_ports.clone(),
            ..Default::default()
        };
        let peer_config = PeerConnectionConfig {
            policy: self.config.connection_policy,
            ..Default::default()
        };

        let initial_update = LiveSessionUpdate {
            network: self.snapshot.network.clone(),
            tunnel_stats: TunnelStatsSnapshot::default(),
            tunnel_active: false,
            status: "Starting WebRTC signaling session...".to_owned(),
            error: None,
        };
        let (upd_tx, upd_rx) = watch::channel(initial_update);

        let params = LiveSessionParams {
            ws_url,
            access_token,
            room_id: room.room_id,
            session_id,
            is_initiator: !room.is_owner,
            local_identity: Arc::clone(&self.identity),
            peer_device_id: peer.device_id,
            peer_public_key_b64: peer.public_key_b64,
            ice_servers,
            peer_config,
            tunnel_enabled: self.config.tunnel_enabled,
            tunnel_role,
            tunnel_config,
            cancel: cancel.clone(),
        };

        tokio::spawn(run_live_p2p_session(params, upd_tx));
        self.active_session_cancel = Some(cancel);
        self.session_updates_rx = Some(upd_rx);
        self.log("info", "Initiated authenticated WebRTC P2P connection");
    }

    async fn handle_check_server(&mut self) {
        let client = match self.ensure_api() {
            Ok(c) => c,
            Err(err) => {
                self.snapshot.server_online = false;
                self.set_error(err);
                return;
            }
        };
        match client.health().await {
            Ok(h) => {
                self.snapshot.server_online = true;
                self.snapshot.last_error = None;
                self.log(
                    "info",
                    format!(
                        "Server healthy (v{}, proto v{})",
                        h.version, h.protocol_version
                    ),
                );
            }
            Err(err) => {
                self.snapshot.server_online = false;
                self.set_error(format!("Server unreachable: {err}"));
            }
        }
    }

    async fn handle_authenticate(&mut self) {
        let mut client = match self.ensure_api() {
            Ok(c) => c,
            Err(err) => {
                self.set_error(err);
                return;
            }
        };

        // Best-effort registration; 409 Conflict simply means this device is already registered.
        match client
            .register_device_with_name(&self.identity, &self.config.device_name)
            .await
        {
            Ok(_) => self.log("info", "Device registered with control server"),
            Err(ApiClientError::Server { status, .. })
                if status == reqwest::StatusCode::CONFLICT =>
            {
                self.log(
                    "info",
                    "Device already registered; proceeding to challenge auth",
                );
            }
            Err(err) => {
                self.set_error(format!("Registration failed: {err}"));
                return;
            }
        }

        let room_id = self.snapshot.active_room.as_ref().map(|r| r.room_id);
        match client.authenticate_device(&self.identity, room_id).await {
            Ok(resp) => {
                self.api = Some(client);
                self.snapshot.server_online = true;
                self.snapshot.authenticated = true;
                self.snapshot.session_id = Some(resp.session_id);
                self.snapshot.last_error = None;
                self.log("info", "Authenticated with Ed25519 challenge-response");
            }
            Err(err) => {
                self.snapshot.authenticated = false;
                self.set_error(format!("Authentication failed: {err}"));
            }
        }
    }

    async fn handle_create_room(&mut self, name: Option<String>) {
        let client = match self.ensure_api() {
            Ok(c) => c,
            Err(err) => {
                self.set_error(err);
                return;
            }
        };
        match client.create_room(name).await {
            Ok(resp) => {
                self.snapshot.last_error = None;
                self.snapshot.tunnel_role = Some(TunnelRole::Host);
                self.snapshot.active_room = Some(RoomSummary {
                    room_id: resp.room_id,
                    name: resp.name,
                    state: resp.state,
                    is_owner: true,
                    invitation_code: Some(resp.invitation_code),
                    invitation_expires_at: Some(resp.invitation_expires_at),
                    room_expires_at: resp.room_expires_at,
                    peer: None,
                });
                self.log("info", format!("Room created ({})", resp.room_id));
            }
            Err(err) => self.set_error(format!("Create room failed: {err}")),
        }
    }

    async fn handle_join_room(&mut self, invitation_code: String) {
        let client = match self.ensure_api() {
            Ok(c) => c,
            Err(err) => {
                self.set_error(err);
                return;
            }
        };
        match client.join_room(invitation_code).await {
            Ok(resp) => {
                self.snapshot.last_error = None;
                self.snapshot.tunnel_role = Some(TunnelRole::Client);
                self.snapshot.active_room = Some(RoomSummary {
                    room_id: resp.room_id,
                    name: "Joined Room".to_owned(),
                    state: resp.state,
                    is_owner: false,
                    invitation_code: None,
                    invitation_expires_at: None,
                    room_expires_at: Utc::now(),
                    peer: Some(PendingPeerInfo {
                        device_id: resp.owner_device_id,
                        name: resp.owner_device_name,
                        os_info: "Host".to_owned(),
                        public_key_b64: resp.owner_public_key_b64,
                        fingerprint_short: format_fingerprint_short(
                            &resp.owner_public_key_fingerprint,
                        ),
                        verification_sas: resp.verification_sas,
                        status: resp.member_status,
                    }),
                });
                self.log("info", "Joined room; awaiting owner approval");
                self.handle_refresh_room().await;
            }
            Err(err) => self.set_error(format!("Join room failed: {err}")),
        }
    }

    async fn handle_refresh_room(&mut self) {
        let Some(room_id) = self.snapshot.active_room.as_ref().map(|r| r.room_id) else {
            return;
        };
        let client = match self.ensure_api() {
            Ok(c) => c,
            Err(err) => {
                self.set_error(err);
                return;
            }
        };
        match client.get_room(room_id).await {
            Ok(details) => {
                let peer = details
                    .members
                    .into_iter()
                    .find(|m| m.device_id != self.identity.device_id)
                    .map(|m| PendingPeerInfo {
                        device_id: m.device_id,
                        name: m.name,
                        os_info: m.os_info,
                        public_key_b64: m.public_key_b64,
                        fingerprint_short: format_fingerprint_short(&m.public_key_fingerprint),
                        verification_sas: m.verification_sas.unwrap_or_else(|| "------".to_owned()),
                        status: m.status,
                    });
                if let Some(summary) = &mut self.snapshot.active_room {
                    summary.name = details.name;
                    summary.state = details.state;
                    summary.room_expires_at = details.expires_at;
                    summary.peer = peer;
                }
                self.publish();
            }
            Err(err) => self.set_error(format!("Refresh room failed: {err}")),
        }
    }

    async fn handle_decide_approval(&mut self, device_id: Uuid, approve: bool) {
        let Some(room_id) = self.snapshot.active_room.as_ref().map(|r| r.room_id) else {
            return;
        };
        let client = match self.ensure_api() {
            Ok(c) => c,
            Err(err) => {
                self.set_error(err);
                return;
            }
        };
        match client.approve_device(room_id, device_id, approve).await {
            Ok(resp) => {
                if let Some(summary) = &mut self.snapshot.active_room {
                    summary.state = resp.state;
                    if let Some(peer) = &mut summary.peer {
                        peer.status = resp.member_status;
                    }
                }
                let action = if approve { "approved" } else { "rejected" };
                self.log("info", format!("Device {device_id} {action}"));
            }
            Err(err) => self.set_error(format!("Approval decision failed: {err}")),
        }
    }

    async fn handle_delete_room(&mut self) {
        let Some(room_id) = self.snapshot.active_room.as_ref().map(|r| r.room_id) else {
            return;
        };
        let client = match self.ensure_api() {
            Ok(c) => c,
            Err(err) => {
                self.set_error(err);
                return;
            }
        };
        match client.delete_room(room_id).await {
            Ok(()) => {
                self.snapshot.active_room = None;
                self.snapshot.tunnel_active = false;
                self.snapshot.tunnel_role = None;
                self.log("info", "Room closed and deleted");
            }
            Err(err) => self.set_error(format!("Delete room failed: {err}")),
        }
    }

    async fn handle_revoke_device(&mut self, device_id: Uuid) {
        let room_id = self.snapshot.active_room.as_ref().map(|r| r.room_id);
        let client = match self.ensure_api() {
            Ok(c) => c,
            Err(err) => {
                self.set_error(err);
                return;
            }
        };
        match client.revoke_device(device_id, room_id).await {
            Ok(_) => self.log("info", format!("Revoked device {device_id}")),
            Err(err) => self.set_error(format!("Revoke failed: {err}")),
        }
    }
}
