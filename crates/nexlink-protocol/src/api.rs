use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomState {
    WaitingForPeer,
    PendingApproval,
    Active,
    Closed,
}

impl RoomState {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::WaitingForPeer => "waiting_for_peer",
            Self::PendingApproval => "pending_approval",
            Self::Active => "active",
            Self::Closed => "closed",
        }
    }

    pub fn parse_db_str(value: &str) -> Option<Self> {
        match value {
            "waiting_for_peer" => Some(Self::WaitingForPeer),
            "pending_approval" => Some(Self::PendingApproval),
            "active" => Some(Self::Active),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    Owner,
    Peer,
}

impl MemberRole {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Peer => "peer",
        }
    }

    pub fn parse_db_str(value: &str) -> Option<Self> {
        match value {
            "owner" => Some(Self::Owner),
            "peer" => Some(Self::Peer),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberStatus {
    PendingApproval,
    Approved,
    Rejected,
    Revoked,
}

impl MemberStatus {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::PendingApproval => "pending_approval",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse_db_str(value: &str) -> Option<Self> {
        match value {
            "pending_approval" => Some(Self::PendingApproval),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    pub code: String,
    pub message: String,
}

impl ApiErrorResponse {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub protocol_version: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterDeviceRequest {
    pub device_id: Uuid,
    pub name: String,
    pub os_info: String,
    /// Base64-encoded 32-byte Ed25519 verifying key.
    pub public_key_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: Uuid,
    pub name: String,
    pub os_info: String,
    pub public_key_b64: String,
    pub public_key_fingerprint: String,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterDeviceResponse {
    pub device: DeviceInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthChallengeRequest {
    pub device_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthChallengeResponse {
    pub challenge_id: Uuid,
    /// Base64-encoded 32-byte CSPRNG nonce.
    pub nonce_b64: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthVerifyRequest {
    pub device_id: Uuid,
    pub challenge_id: Uuid,
    /// Base64-encoded 64-byte Ed25519 signature over the canonical challenge message.
    pub signature_b64: String,
    /// Optional room to bind this session to.
    pub room_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthVerifyResponse {
    pub session_id: Uuid,
    pub access_token: String,
    pub expires_at: DateTime<Utc>,
    pub device_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRoomRequest {
    pub name: Option<String>,
    pub ttl_seconds: Option<i64>,
    pub invitation_ttl_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRoomResponse {
    pub room_id: Uuid,
    pub name: String,
    pub state: RoomState,
    /// Raw single-use invitation token returned ONCE to the creator. Server stores only SHA-256 hash.
    pub invitation_code: String,
    pub invitation_expires_at: DateTime<Utc>,
    pub room_expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRoomRequest {
    pub invitation_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRoomResponse {
    pub room_id: Uuid,
    pub state: RoomState,
    pub member_status: MemberStatus,
    pub owner_device_id: Uuid,
    pub owner_device_name: String,
    pub owner_public_key_b64: String,
    pub owner_public_key_fingerprint: String,
    /// Short authentication string for visual confirmation on both devices.
    pub verification_sas: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveDeviceRequest {
    pub room_id: Uuid,
    pub device_id: Uuid,
    pub approve: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveDeviceResponse {
    pub room_id: Uuid,
    pub device_id: Uuid,
    pub state: RoomState,
    pub member_status: MemberStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomMemberInfo {
    pub device_id: Uuid,
    pub name: String,
    pub os_info: String,
    pub public_key_b64: String,
    pub public_key_fingerprint: String,
    pub slot: i16,
    pub role: MemberRole,
    pub status: MemberStatus,
    pub verification_sas: Option<String>,
    pub joined_at: DateTime<Utc>,
    pub approved_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomDetailsResponse {
    pub room_id: Uuid,
    pub name: String,
    pub owner_device_id: Uuid,
    pub state: RoomState,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub members: Vec<RoomMemberInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeDeviceRequest {
    pub device_id: Uuid,
    pub room_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeDeviceResponse {
    pub device_id: Uuid,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IceServerConfig {
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub credential: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnCredentialsResponse {
    pub ice_servers: Vec<IceServerConfig>,
    pub ttl_seconds: u64,
    pub expires_at: DateTime<Utc>,
}
