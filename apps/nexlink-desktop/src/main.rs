use eframe::egui;
use nexlink_core::{AppSnapshot, ClientConfig, EngineCommand, EngineHandle, TunnelRole};
use nexlink_network::ConnectionPolicy;
use nexlink_protocol::api::{MemberStatus, RoomState};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Dashboard,
    CreateRoom,
    JoinRoom,
    Approval,
    Connection,
    TunnelSettings,
    AppSettings,
}

fn main() -> eframe::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,nexlink_desktop=debug"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| eframe::Error::AppCreation(Box::new(e)))?;

    let (config, _cfg_path, cfg_warn) = ClientConfig::load_or_default();
    if let Some(w) = cfg_warn {
        tracing::warn!("{w}");
    }
    let engine = EngineHandle::spawn(config.clone(), runtime.handle());

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("NexLink — Secure P2P Networking")
            .with_inner_size([1040.0, 680.0])
            .with_min_inner_size([820.0, 520.0]),
        ..Default::default()
    };

    eframe::run_native(
        "NexLink",
        native_options,
        Box::new(move |_cc| {
            Ok(Box::new(NexLinkApp {
                _runtime: runtime,
                engine,
                screen: Screen::Dashboard,
                room_name_input: "Home Desktop RDP".to_owned(),
                invitation_input: String::new(),
                draft_config: config,
            }))
        }),
    )
}

struct NexLinkApp {
    _runtime: tokio::runtime::Runtime,
    engine: EngineHandle,
    screen: Screen,
    room_name_input: String,
    invitation_input: String,
    draft_config: ClientConfig,
}

impl NexLinkApp {
    fn draw_sidebar(&mut self, ui: &mut egui::Ui, snap: &AppSnapshot) {
        ui.heading("NexLink");
        ui.small("Secure P2P Tunnel");
        ui.separator();

        let nav_items = [
            (Screen::Dashboard, "Dashboard"),
            (Screen::CreateRoom, "Create Room"),
            (Screen::JoinRoom, "Join Room"),
            (Screen::Approval, "Device Approval"),
            (Screen::Connection, "Connection"),
            (Screen::TunnelSettings, "Tunnel Settings"),
            (Screen::AppSettings, "Settings"),
        ];

        for (target, label) in nav_items {
            let selected = self.screen == target;
            if ui.selectable_label(selected, label).clicked() {
                self.screen = target;
            }
        }

        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.small(format!("ID: {}...", &snap.device_id.to_string()[..8]));
            ui.small(if snap.using_os_keyring {
                "Keystore: OS Vault"
            } else {
                "Keystore: Ephemeral RAM"
            });
            ui.small(if snap.authenticated {
                "Auth: Verified"
            } else if snap.server_online {
                "Server: Online"
            } else {
                "Server: Offline"
            });
            ui.separator();
        });
    }

    fn draw_dashboard(&mut self, ui: &mut egui::Ui, snap: &AppSnapshot) {
        ui.heading("Dashboard");
        ui.add_space(6.0);

        egui::Grid::new("dash_grid")
            .num_columns(2)
            .spacing([18.0, 8.0])
            .show(ui, |ui| {
                ui.strong("Device Name");
                ui.label(&snap.device_name);
                ui.end_row();

                ui.strong("Device ID");
                ui.monospace(snap.device_id.to_string());
                ui.end_row();

                ui.strong("Ed25519 Fingerprint");
                ui.monospace(&snap.device_fingerprint_short);
                ui.end_row();

                ui.strong("Platform");
                ui.label(&snap.os_info);
                ui.end_row();

                ui.strong("Server Status");
                ui.label(if snap.authenticated {
                    "Online & Authenticated"
                } else if snap.server_online {
                    "Online (Not Authenticated)"
                } else {
                    "Offline"
                });
                ui.end_row();

                ui.strong("Active Room");
                if let Some(room) = &snap.active_room {
                    ui.label(format!("{} ({:?})", room.name, room.state));
                } else {
                    ui.label("None");
                }
                ui.end_row();

                ui.strong("Peer Connection");
                ui.label(snap.network.phase.label());
                ui.end_row();

                ui.strong("Transport Path");
                ui.label(snap.network.path.label());
                ui.end_row();

                ui.strong("TCP Tunnel");
                ui.label(if snap.tunnel_active {
                    format!("Active (127.0.0.1:{})", snap.config.local_tunnel_port)
                } else {
                    "Inactive".to_owned()
                });
                ui.end_row();
            });

        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui.button("Check Server Health").clicked() {
                self.engine.send(EngineCommand::CheckServer);
            }
            if ui.button("Register & Authenticate").clicked() {
                self.engine.send(EngineCommand::ConnectAndAuthenticate);
            }
            if snap.active_room.is_some() && ui.button("Refresh Room").clicked() {
                self.engine.send(EngineCommand::RefreshRoom);
            }
        });
    }

    fn draw_create_room(&mut self, ui: &mut egui::Ui, snap: &AppSnapshot) {
        ui.heading("Create Room (Home PC / Host)");
        ui.label("Creates a 2-device room with a single-use, 256-bit invitation code.");
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.label("Room name:");
            ui.text_edit_singleline(&mut self.room_name_input);
        });

        ui.add_space(8.0);
        if ui
            .add_enabled(snap.authenticated, egui::Button::new("Create Room"))
            .clicked()
        {
            self.engine.send(EngineCommand::CreateRoom {
                name: Some(self.room_name_input.clone()),
            });
        }
        if !snap.authenticated {
            ui.small("Authenticate with the control server on the Dashboard first.");
        }

        if let Some(room) = &snap.active_room {
            ui.separator();
            ui.label(format!("Room ID: {}", room.room_id));
            ui.label(format!("State: {:?}", room.state));
            ui.label(format!(
                "Room expires: {}",
                room.room_expires_at.to_rfc3339()
            ));
            if let Some(code) = &room.invitation_code {
                ui.add_space(6.0);
                ui.strong("Single-Use Invitation Code (share securely out-of-band):");
                ui.monospace(code);
                if ui.button("Copy Invitation Code").clicked() {
                    ui.ctx().copy_text(code.clone());
                }
            }
            if room.state == RoomState::WaitingForPeer {
                ui.add_space(6.0);
                ui.label("Waiting for second device to join...");
            }
            if ui.button("Refresh Room Status").clicked() {
                self.engine.send(EngineCommand::RefreshRoom);
            }
            if ui.button("Delete / Close Room").clicked() {
                self.engine.send(EngineCommand::DeleteRoom);
            }
        }
    }

    fn draw_join_room(&mut self, ui: &mut egui::Ui, snap: &AppSnapshot) {
        ui.heading("Join Room (Laptop / Client)");
        ui.label("Enter the single-use invitation code generated by your Home PC.");
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.label("Invitation code:");
            ui.add(
                egui::TextEdit::singleline(&mut self.invitation_input)
                    .password(true)
                    .desired_width(360.0),
            );
        });

        ui.add_space(8.0);
        if ui
            .add_enabled(
                snap.authenticated && !self.invitation_input.trim().is_empty(),
                egui::Button::new("Join Room"),
            )
            .clicked()
        {
            let code = std::mem::take(&mut self.invitation_input);
            self.engine.send(EngineCommand::JoinRoom {
                invitation_code: code,
            });
        }

        if let Some(room) = &snap.active_room {
            if !room.is_owner {
                ui.separator();
                ui.label(format!("Joined room: {}", room.room_id));
                ui.label(format!("Room state: {:?}", room.state));
                if let Some(peer) = &room.peer {
                    ui.label(format!("Owner device: {}", peer.name));
                    ui.label(format!("Owner fingerprint: {}", peer.fingerprint_short));
                    ui.heading(format!("Verification SAS: {}", peer.verification_sas));
                }
                if ui.button("Refresh Approval Status").clicked() {
                    self.engine.send(EngineCommand::RefreshRoom);
                }
            }
        }
    }

    fn draw_approval(&mut self, ui: &mut egui::Ui, snap: &AppSnapshot) {
        ui.heading("Device Approval");
        ui.label("Verify that the 6-digit SAS code matches on both devices before approving.");
        ui.separator();

        let Some(room) = &snap.active_room else {
            ui.label("No active room. Create or join a room first.");
            return;
        };

        let Some(peer) = &room.peer else {
            ui.label("No second device has joined this room yet.");
            if ui.button("Refresh Room").clicked() {
                self.engine.send(EngineCommand::RefreshRoom);
            }
            return;
        };

        egui::Grid::new("approval_grid")
            .num_columns(2)
            .spacing([18.0, 8.0])
            .show(ui, |ui| {
                ui.strong("Device Name");
                ui.label(&peer.name);
                ui.end_row();
                ui.strong("Device ID");
                ui.monospace(peer.device_id.to_string());
                ui.end_row();
                ui.strong("Operating System");
                ui.label(&peer.os_info);
                ui.end_row();
                ui.strong("Public Key Fingerprint");
                ui.monospace(&peer.fingerprint_short);
                ui.end_row();
                ui.strong("Verification String (SAS)");
                ui.heading(&peer.verification_sas);
                ui.end_row();
                ui.strong("Status");
                ui.label(format!("{:?}", peer.status));
                ui.end_row();
            });

        if room.is_owner && peer.status == MemberStatus::PendingApproval {
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui.button("Approve Device").clicked() {
                    self.engine.send(EngineCommand::DecidePeerApproval {
                        device_id: peer.device_id,
                        approve: true,
                    });
                }
                if ui.button("Reject Device").clicked() {
                    self.engine.send(EngineCommand::DecidePeerApproval {
                        device_id: peer.device_id,
                        approve: false,
                    });
                }
            });
        } else if room.is_owner && peer.status == MemberStatus::Approved {
            ui.add_space(12.0);
            if ui.button("Revoke Peer Device").clicked() {
                self.engine.send(EngineCommand::RevokeDevice {
                    device_id: peer.device_id,
                });
            }
        }
    }

    fn draw_connection(&mut self, ui: &mut egui::Ui, snap: &AppSnapshot) {
        ui.heading("Peer Connection & RDP Tunnel");
        ui.separator();

        egui::Grid::new("conn_grid")
            .num_columns(2)
            .spacing([18.0, 8.0])
            .show(ui, |ui| {
                ui.strong("Peer");
                ui.label(
                    snap.active_room
                        .as_ref()
                        .and_then(|r| r.peer.as_ref())
                        .map(|p| p.name.as_str())
                        .unwrap_or("None"),
                );
                ui.end_row();

                ui.strong("Connection Phase");
                ui.label(snap.network.phase.label());
                ui.end_row();

                ui.strong("ICE State");
                ui.label(if snap.network.ice_state.is_empty() {
                    "Idle"
                } else {
                    &snap.network.ice_state
                });
                ui.end_row();

                ui.strong("Path Type");
                ui.label(snap.network.path.label());
                ui.end_row();

                ui.strong("Selected Candidate Pair");
                match &snap.network.path {
                    nexlink_network::TransportPath::Direct {
                        local_candidate_type,
                        remote_candidate_type,
                        local_addr,
                        remote_addr,
                    }
                    | nexlink_network::TransportPath::Relay {
                        local_candidate_type,
                        remote_candidate_type,
                        local_addr,
                        remote_addr,
                    } => {
                        ui.monospace(format!(
                            "{local_candidate_type} ({local_addr}) <-> {remote_candidate_type} ({remote_addr})"
                        ));
                    }
                    nexlink_network::TransportPath::Unknown => {
                        ui.label("Not established");
                    }
                }
                ui.end_row();

                ui.strong("Encryption");
                ui.label(if snap.network.peer_authenticated {
                    "DTLS + Ed25519 Mutual Auth Verified"
                } else {
                    "DTLS Pending Mutual Auth"
                });
                ui.end_row();

                ui.strong("RTT");
                ui.label(
                    snap.network
                        .rtt_ms
                        .map(|ms| format!("{ms} ms"))
                        .unwrap_or_else(|| format!("{} ms", snap.tunnel_stats.last_rtt_ms)),
                );
                ui.end_row();

                ui.strong("Bytes Sent / Received");
                ui.label(format!(
                    "{} / {}",
                    snap.tunnel_stats.bytes_sent, snap.tunnel_stats.bytes_received
                ));
                ui.end_row();

                ui.strong("Tunnel Role");
                ui.label(match snap.tunnel_role {
                    Some(TunnelRole::Host) => {
                        format!("Host (Forward to 127.0.0.1:{})", snap.config.remote_target_port)
                    }
                    Some(TunnelRole::Client) => {
                        format!("Client (Listen on 127.0.0.1:{})", snap.config.local_tunnel_port)
                    }
                    None => "Not Assigned".to_owned(),
                });
                ui.end_row();
            });

        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let can_connect = snap
                .active_room
                .as_ref()
                .is_some_and(|r| r.state == RoomState::Active);
            if ui
                .add_enabled(can_connect, egui::Button::new("Connect P2P & Start Tunnel"))
                .clicked()
            {
                self.engine.send(EngineCommand::StartPeerConnection);
            }
            if ui.button("Disconnect").clicked() {
                self.engine.send(EngineCommand::DisconnectPeer);
            }
        });

        ui.add_space(12.0);
        ui.strong("Windows RDP Command (Laptop):");
        let hint = snap.config.rdp_command_hint();
        ui.horizontal(|ui| {
            ui.monospace(&hint);
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(hint);
            }
        });
        ui.small("Never expose RDP port 3389 to the public internet. NexLink binds strictly to 127.0.0.1.");
    }

    fn draw_tunnel_settings(&mut self, ui: &mut egui::Ui, _snap: &AppSnapshot) {
        ui.heading("Tunnel Settings");
        ui.label("Local listeners always bind strictly to 127.0.0.1.");
        ui.separator();

        ui.checkbox(&mut self.draft_config.tunnel_enabled, "Enable TCP Tunnel");
        ui.checkbox(
            &mut self.draft_config.auto_connect,
            "Auto-connect when peer is ready",
        );

        ui.horizontal(|ui| {
            ui.label("Service name:");
            ui.text_edit_singleline(&mut self.draft_config.service_name);
        });
        ui.horizontal(|ui| {
            ui.label("Local listener port (127.0.0.1):");
            ui.add(
                egui::DragValue::new(&mut self.draft_config.local_tunnel_port).range(1024..=65535),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Remote target port (loopback only):");
            ui.add(
                egui::DragValue::new(&mut self.draft_config.remote_target_port).range(1..=65535),
            );
        });

        ui.add_space(8.0);
        if ui.button("Save Tunnel Settings").clicked() {
            self.draft_config.allowed_target_ports = vec![self.draft_config.remote_target_port];
            self.engine
                .send(EngineCommand::UpdateConfig(self.draft_config.clone()));
        }
    }

    fn draw_app_settings(&mut self, ui: &mut egui::Ui, snap: &AppSnapshot) {
        ui.heading("Application Settings & Diagnostics");
        ui.separator();

        ui.horizontal(|ui| {
            ui.label("Control Server URL:");
            ui.add(
                egui::TextEdit::singleline(&mut self.draft_config.server_url).desired_width(340.0),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Device Name:");
            ui.text_edit_singleline(&mut self.draft_config.device_name);
        });
        ui.horizontal(|ui| {
            ui.label("Connection Policy:");
            ui.radio_value(
                &mut self.draft_config.connection_policy,
                ConnectionPolicy::P2pPreferred,
                "P2P Preferred (TURN fallback)",
            );
            ui.radio_value(
                &mut self.draft_config.connection_policy,
                ConnectionPolicy::StrictP2p,
                "Strict P2P (no relay)",
            );
        });
        ui.checkbox(
            &mut self.draft_config.start_at_login,
            "Start at login (service mode planned)",
        );
        ui.checkbox(&mut self.draft_config.background_mode, "Background mode");
        ui.checkbox(
            &mut self.draft_config.notifications,
            "Desktop notifications",
        );
        ui.horizontal(|ui| {
            ui.label("Log level:");
            ui.text_edit_singleline(&mut self.draft_config.log_level);
        });

        ui.add_space(8.0);
        if ui.button("Apply Settings").clicked() {
            self.engine
                .send(EngineCommand::UpdateConfig(self.draft_config.clone()));
        }

        ui.separator();
        ui.strong("Recent Engine Events");
        egui::ScrollArea::vertical()
            .max_height(220.0)
            .show(ui, |ui| {
                for entry in snap.logs.iter().rev() {
                    ui.monospace(format!(
                        "[{}] {:5} {}",
                        entry.timestamp.format("%H:%M:%S"),
                        entry.level,
                        entry.message
                    ));
                }
            });
    }
}

impl eframe::App for NexLinkApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let snap = self.engine.snapshot();

        egui::Panel::left("nav_panel")
            .resizable(false)
            .default_size(190.0)
            .show(ui, |ui| {
                self.draw_sidebar(ui, &snap);
            });

        egui::CentralPanel::default().show(ui, |ui| {
            if let Some(err) = &snap.last_error {
                ui.horizontal(|ui| {
                    ui.colored_label(
                        egui::Color32::from_rgb(220, 70, 70),
                        format!("Error: {err}"),
                    );
                    if ui.small_button("Dismiss").clicked() {
                        self.engine.send(EngineCommand::ClearError);
                    }
                });
                ui.separator();
            }

            match self.screen {
                Screen::Dashboard => self.draw_dashboard(ui, &snap),
                Screen::CreateRoom => self.draw_create_room(ui, &snap),
                Screen::JoinRoom => self.draw_join_room(ui, &snap),
                Screen::Approval => self.draw_approval(ui, &snap),
                Screen::Connection => self.draw_connection(ui, &snap),
                Screen::TunnelSettings => self.draw_tunnel_settings(ui, &snap),
                Screen::AppSettings => self.draw_app_settings(ui, &snap),
            }
        });

        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(500));
    }

    fn on_exit(&mut self) {
        self.engine.send(EngineCommand::Shutdown);
    }
}
