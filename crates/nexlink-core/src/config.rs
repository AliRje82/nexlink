use std::path::PathBuf;

use nexlink_network::ConnectionPolicy;
use nexlink_protocol::{DEFAULT_RDP_LOCAL_PORT, DEFAULT_RDP_TARGET_PORT};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub server_url: String,
    pub device_name: String,
    pub local_tunnel_port: u16,
    pub remote_target_port: u16,
    pub allowed_target_ports: Vec<u16>,
    pub service_name: String,
    pub tunnel_enabled: bool,
    pub connection_policy: ConnectionPolicy,
    pub auto_connect: bool,
    pub start_at_login: bool,
    pub background_mode: bool,
    pub notifications: bool,
    pub log_level: String,
    /// Must remain false in production. Allows http:// / ws:// only for localhost testing.
    pub allow_insecure_localhost: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_url: "https://nexlink.example.com".to_owned(),
            device_name: default_device_name(),
            local_tunnel_port: DEFAULT_RDP_LOCAL_PORT,
            remote_target_port: DEFAULT_RDP_TARGET_PORT,
            allowed_target_ports: vec![DEFAULT_RDP_TARGET_PORT],
            service_name: "rdp".to_owned(),
            tunnel_enabled: true,
            connection_policy: ConnectionPolicy::P2pPreferred,
            auto_connect: false,
            start_at_login: false,
            background_mode: true,
            notifications: true,
            log_level: "info".to_owned(),
            allow_insecure_localhost: true,
        }
    }
}

impl ClientConfig {
    pub fn normalized_server_url(&self) -> String {
        self.server_url.trim().trim_end_matches('/').to_owned()
    }

    pub fn validate_server_url(&self) -> Result<String, String> {
        let url = self.normalized_server_url();
        if url.starts_with("https://") {
            return Ok(url);
        }
        if url.starts_with("http://") {
            let is_local = url.starts_with("http://127.0.0.1")
                || url.starts_with("http://localhost")
                || url.starts_with("http://[::1]");
            if is_local && self.allow_insecure_localhost {
                return Ok(url);
            }
            return Err(
                "insecure http:// server URL rejected; use https:// (or localhost for development)"
                    .to_owned(),
            );
        }
        Err("server URL must start with https:// (or http://localhost for development)".to_owned())
    }

    pub fn websocket_signaling_url(&self, room_id: uuid::Uuid) -> Result<String, String> {
        let base = self.validate_server_url()?;
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err("unsupported server URL scheme".to_owned());
        };
        Ok(format!("{ws_base}/api/v1/signaling?room_id={room_id}"))
    }

    pub fn rdp_command_hint(&self) -> String {
        format!("mstsc /v:127.0.0.1:{}", self.local_tunnel_port)
    }

    /// Resolves the non-secret configuration file path:
    /// 1. `NEXLINK_CONFIG` environment variable if set
    /// 2. `nexlink-config.json` next to the running executable (portable mode)
    /// 3. Per-user OS config directory (`%APPDATA%\NexLink\config.json` / `~/.config/nexlink/config.json`)
    pub fn resolve_config_path() -> PathBuf {
        if let Ok(explicit) = std::env::var("NEXLINK_CONFIG") {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let portable = dir.join("nexlink-config.json");
                if portable.exists() {
                    return portable;
                }
            }
        }
        #[cfg(windows)]
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("NexLink").join("config.json");
        }
        #[cfg(not(windows))]
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("nexlink").join("config.json");
        }
        #[cfg(not(windows))]
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("nexlink")
                .join("config.json");
        }
        PathBuf::from("nexlink-config.json")
    }

    /// Loads `ClientConfig` from disk if present, applies optional env overrides
    /// (`NEXLINK_SERVER_URL`, `NEXLINK_DEVICE_NAME`, `NEXLINK_LOG_LEVEL`), and never stores secrets.
    pub fn load_or_default() -> (Self, Option<PathBuf>, Option<String>) {
        let path = Self::resolve_config_path();
        let (mut cfg, warning) = match std::fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<Self>(&raw) {
                Ok(parsed) => (parsed, None),
                Err(err) => (
                    Self::default(),
                    Some(format!(
                        "Failed to parse config {}: {err}; using defaults",
                        path.display()
                    )),
                ),
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (Self::default(), None),
            Err(err) => (
                Self::default(),
                Some(format!(
                    "Failed to read config {}: {err}; using defaults",
                    path.display()
                )),
            ),
        };

        if let Ok(url) = std::env::var("NEXLINK_SERVER_URL") {
            if !url.trim().is_empty() {
                cfg.server_url = url.trim().to_owned();
            }
        }
        if let Ok(name) = std::env::var("NEXLINK_DEVICE_NAME") {
            if !name.trim().is_empty() {
                cfg.device_name = name.trim().to_owned();
            }
        }
        if let Ok(level) = std::env::var("NEXLINK_LOG_LEVEL") {
            if !level.trim().is_empty() {
                cfg.log_level = level.trim().to_owned();
            }
        }

        (cfg, Some(path), warning)
    }

    /// Saves non-secret settings to the resolved config path so restarts preserve user choices.
    pub fn save(&self) -> Result<PathBuf, String> {
        let path = Self::resolve_config_path();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("failed to create config dir {}: {e}", parent.display())
                })?;
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed to serialize config: {e}"))?;
        std::fs::write(&path, json)
            .map_err(|e| format!("failed to write config {}: {e}", path.display()))?;
        Ok(path)
    }
}

pub fn detect_os_info() -> String {
    format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH)
}

fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| format!("NexLink-{}", std::env::consts::OS))
}
