use nexlink_protocol::handshake::normalize_dtls_fingerprint;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("webrtc error: {0}")]
    WebRtc(String),

    #[error("signaling error: {0}")]
    Signaling(String),

    #[error("peer authentication failed: {0}")]
    PeerAuthFailed(String),

    #[error("DTLS fingerprint missing from SDP")]
    MissingDtlsFingerprint,

    #[error("strict P2P policy rejected relay candidate")]
    RelayForbiddenByPolicy,

    #[error("connection timed out")]
    Timeout,

    #[error("connection closed")]
    Closed,

    #[error("security error: {0}")]
    Security(#[from] nexlink_security::SecurityError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionPolicy {
    /// Attempt direct ICE first; allow TURN relay candidates only if direct fails.
    #[default]
    P2pPreferred,
    /// Never permit TURN relay candidates; fail if direct P2P cannot be established.
    StrictP2p,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransportPath {
    #[default]
    Unknown,
    Direct {
        local_candidate_type: String,
        remote_candidate_type: String,
        local_addr: String,
        remote_addr: String,
    },
    Relay {
        local_candidate_type: String,
        remote_candidate_type: String,
        local_addr: String,
        remote_addr: String,
    },
}

impl TransportPath {
    pub fn is_direct(&self) -> bool {
        matches!(self, Self::Direct { .. })
    }

    pub fn is_relay(&self) -> bool {
        matches!(self, Self::Relay { .. })
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Direct { .. } => "Direct P2P",
            Self::Relay { .. } => "TURN Relay",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PeerConnectionPhase {
    #[default]
    Disconnected,
    Gathering,
    Connecting,
    AuthenticatingPeer,
    Connected,
    Reconnecting,
    Failed(String),
}

impl PeerConnectionPhase {
    pub fn label(&self) -> String {
        match self {
            Self::Disconnected => "Disconnected".to_owned(),
            Self::Gathering => "Gathering ICE".to_owned(),
            Self::Connecting => "Connecting".to_owned(),
            Self::AuthenticatingPeer => "Authenticating Peer".to_owned(),
            Self::Connected => "Connected".to_owned(),
            Self::Reconnecting => "Reconnecting".to_owned(),
            Self::Failed(reason) => format!("Failed: {reason}"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkDiagnostics {
    pub phase: PeerConnectionPhase,
    pub ice_state: String,
    pub policy: ConnectionPolicy,
    pub path: TransportPath,
    pub local_dtls_fingerprint: Option<String>,
    pub remote_dtls_fingerprint: Option<String>,
    pub peer_authenticated: bool,
    pub rtt_ms: Option<u64>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

/// Extracts and normalizes the first SHA-256 DTLS certificate fingerprint from an SDP blob.
pub fn extract_sdp_dtls_fingerprint(sdp: &str) -> Option<String> {
    for line in sdp.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("a=fingerprint:") {
            let mut parts = rest.split_whitespace();
            let alg = parts.next()?;
            let fp = parts.next()?;
            if alg.eq_ignore_ascii_case("sha-256") {
                return Some(normalize_dtls_fingerprint(fp));
            }
        }
    }
    None
}

/// Classifies an ICE candidate pair strictly: if either candidate is `"relay"`, the path is Relay;
/// otherwise direct P2P (`host`, `srflx`, `prflx`).
pub fn classify_candidate_pair(
    local_candidate_type: &str,
    remote_candidate_type: &str,
    local_addr: String,
    remote_addr: String,
) -> TransportPath {
    let local_norm = local_candidate_type.to_ascii_lowercase();
    let remote_norm = remote_candidate_type.to_ascii_lowercase();
    if local_norm == "relay" || remote_norm == "relay" {
        TransportPath::Relay {
            local_candidate_type: local_norm,
            remote_candidate_type: remote_norm,
            local_addr,
            remote_addr,
        }
    } else if !local_norm.is_empty() && !remote_norm.is_empty() {
        TransportPath::Direct {
            local_candidate_type: local_norm,
            remote_candidate_type: remote_norm,
            local_addr,
            remote_addr,
        }
    } else {
        TransportPath::Unknown
    }
}

/// Checks whether a serialized ICE candidate line represents a TURN relay candidate.
pub fn is_relay_candidate_line(candidate: &str) -> bool {
    let tokens: Vec<&str> = candidate.split_whitespace().collect();
    tokens
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case("typ") && w[1].eq_ignore_ascii_case("relay"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sha256_fingerprint_from_sdp() {
        let sdp = "v=0\r\na=fingerprint:sha-256 AA:BB:CC:DD:11:22\r\na=setup:actpass\r\n";
        assert_eq!(
            extract_sdp_dtls_fingerprint(sdp).as_deref(),
            Some("aabbccdd1122")
        );
        assert!(extract_sdp_dtls_fingerprint("v=0\r\na=fingerprint:md5 11:22\r\n").is_none());
    }

    #[test]
    fn classifies_relay_honestly_and_never_as_direct() {
        let relay = classify_candidate_pair(
            "relay",
            "srflx",
            "1.2.3.4:49152".into(),
            "5.6.7.8:1234".into(),
        );
        assert!(relay.is_relay());
        assert!(!relay.is_direct());
        assert_eq!(relay.label(), "TURN Relay");

        let direct = classify_candidate_pair(
            "srflx",
            "prflx",
            "1.2.3.4:50000".into(),
            "5.6.7.8:60000".into(),
        );
        assert!(direct.is_direct());
        assert!(!direct.is_relay());
        assert_eq!(direct.label(), "Direct P2P");
    }

    #[test]
    fn detects_relay_candidate_lines() {
        assert!(is_relay_candidate_line(
            "candidate:3 1 UDP 16777215 203.0.113.1 49152 typ relay raddr 192.168.1.3 rport 5000"
        ));
        assert!(!is_relay_candidate_line(
            "candidate:1 1 UDP 2122260223 192.168.1.3 50000 typ host"
        ));
    }
}
