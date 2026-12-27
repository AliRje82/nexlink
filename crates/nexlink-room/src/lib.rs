use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use nexlink_protocol::{
    api::{MemberRole, MemberStatus, RoomState},
    MAX_ROOM_DEVICES,
};
use nexlink_security::{constant_time_eq_hex, hash_secret_token};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RoomError {
    #[error("room is full (maximum {MAX_ROOM_DEVICES} devices)")]
    RoomFull,

    #[error("room has expired or is closed")]
    RoomInactive,

    #[error("invitation is invalid, revoked, exhausted, or expired")]
    InvalidInvitation,

    #[error("only the room owner can perform this action")]
    NotOwner,

    #[error("device is not a member of this room")]
    NotMember,

    #[error("device is already a member of this room")]
    AlreadyMember,

    #[error("invalid state transition: {0}")]
    InvalidTransition(String),

    #[error("device is revoked")]
    DeviceRevoked,
}

#[derive(Debug, Clone)]
pub struct RoomMember {
    pub device_id: Uuid,
    pub slot: u8,
    pub role: MemberRole,
    pub status: MemberStatus,
    pub verification_sas: Option<String>,
    pub joined_at: DateTime<Utc>,
    pub approved_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct InvitationRecord {
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub max_uses: u32,
    pub uses_count: u32,
    pub revoked: bool,
}

impl InvitationRecord {
    pub fn is_usable(&self, now: DateTime<Utc>) -> bool {
        !self.revoked && self.uses_count < self.max_uses && now < self.expires_at
    }
}

/// Pure domain state machine for a single NexLink Room (strictly 2 devices max).
/// Used both in unit tests and mirrored by transactional PostgreSQL constraints in `nexlink-server`.
#[derive(Debug, Clone)]
pub struct Room {
    pub id: Uuid,
    pub owner_device_id: Uuid,
    pub name: String,
    pub state: RoomState,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub members: HashMap<Uuid, RoomMember>,
    pub invitation: Option<InvitationRecord>,
}

impl Room {
    pub fn new(
        owner_device_id: Uuid,
        name: impl Into<String>,
        invitation_token_hash: String,
        room_ttl: Duration,
        invitation_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Self {
        let mut members = HashMap::new();
        members.insert(
            owner_device_id,
            RoomMember {
                device_id: owner_device_id,
                slot: 1,
                role: MemberRole::Owner,
                status: MemberStatus::Approved,
                verification_sas: None,
                joined_at: now,
                approved_at: Some(now),
            },
        );
        Self {
            id: Uuid::new_v4(),
            owner_device_id,
            name: name.into(),
            state: RoomState::WaitingForPeer,
            created_at: now,
            expires_at: now + room_ttl,
            members,
            invitation: Some(InvitationRecord {
                token_hash: invitation_token_hash,
                expires_at: now + invitation_ttl,
                max_uses: 1,
                uses_count: 0,
                revoked: false,
            }),
        }
    }

    pub fn is_active_or_open(&self, now: DateTime<Utc>) -> bool {
        self.state != RoomState::Closed && now < self.expires_at
    }

    pub fn join_with_invitation(
        &mut self,
        joining_device_id: Uuid,
        raw_invitation_code: &str,
        sas_code: String,
        now: DateTime<Utc>,
    ) -> Result<(), RoomError> {
        if !self.is_active_or_open(now) {
            self.state = RoomState::Closed;
            return Err(RoomError::RoomInactive);
        }
        if self.members.contains_key(&joining_device_id) {
            return Err(RoomError::AlreadyMember);
        }
        if self.members.len() >= MAX_ROOM_DEVICES {
            return Err(RoomError::RoomFull);
        }

        let candidate_hash = hash_secret_token(raw_invitation_code);
        let inv = self
            .invitation
            .as_mut()
            .ok_or(RoomError::InvalidInvitation)?;
        if !inv.is_usable(now) || !constant_time_eq_hex(&inv.token_hash, &candidate_hash) {
            return Err(RoomError::InvalidInvitation);
        }

        inv.uses_count += 1;
        self.members.insert(
            joining_device_id,
            RoomMember {
                device_id: joining_device_id,
                slot: 2,
                role: MemberRole::Peer,
                status: MemberStatus::PendingApproval,
                verification_sas: Some(sas_code),
                joined_at: now,
                approved_at: None,
            },
        );
        self.state = RoomState::PendingApproval;
        Ok(())
    }

    pub fn decide_approval(
        &mut self,
        actor_device_id: Uuid,
        target_device_id: Uuid,
        approve: bool,
        now: DateTime<Utc>,
    ) -> Result<MemberStatus, RoomError> {
        if !self.is_active_or_open(now) {
            return Err(RoomError::RoomInactive);
        }
        if actor_device_id != self.owner_device_id {
            return Err(RoomError::NotOwner);
        }
        if target_device_id == self.owner_device_id {
            return Err(RoomError::InvalidTransition(
                "owner cannot approve or reject self".to_owned(),
            ));
        }

        let member = self
            .members
            .get_mut(&target_device_id)
            .ok_or(RoomError::NotMember)?;
        if member.status != MemberStatus::PendingApproval {
            return Err(RoomError::InvalidTransition(format!(
                "member is in state {:?}",
                member.status
            )));
        }

        if approve {
            member.status = MemberStatus::Approved;
            member.approved_at = Some(now);
            self.state = RoomState::Active;
            Ok(MemberStatus::Approved)
        } else {
            member.status = MemberStatus::Rejected;
            self.state = RoomState::Closed;
            Ok(MemberStatus::Rejected)
        }
    }

    pub fn revoke_member(
        &mut self,
        actor_device_id: Uuid,
        target_device_id: Uuid,
    ) -> Result<(), RoomError> {
        if actor_device_id != self.owner_device_id {
            return Err(RoomError::NotOwner);
        }
        let member = self
            .members
            .get_mut(&target_device_id)
            .ok_or(RoomError::NotMember)?;
        member.status = MemberStatus::Revoked;
        self.state = RoomState::Closed;
        Ok(())
    }

    pub fn is_authorized_signaling_pair(
        &self,
        sender: Uuid,
        recipient: Uuid,
        now: DateTime<Utc>,
    ) -> bool {
        if !self.is_active_or_open(now) || self.state != RoomState::Active || sender == recipient {
            return false;
        }
        let sender_ok = self
            .members
            .get(&sender)
            .is_some_and(|m| m.status == MemberStatus::Approved);
        let recipient_ok = self
            .members
            .get(&recipient)
            .is_some_and(|m| m.status == MemberStatus::Approved);
        sender_ok && recipient_ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexlink_security::generate_invitation_code;

    #[test]
    fn room_enforces_capacity_single_use_and_owner_approval(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let now = Utc::now();
        let owner = Uuid::new_v4();
        let peer = Uuid::new_v4();
        let third = Uuid::new_v4();
        let raw_code = generate_invitation_code();

        let mut room = Room::new(
            owner,
            "Home RDP",
            hash_secret_token(&raw_code),
            Duration::hours(1),
            Duration::minutes(15),
            now,
        );

        // Wrong token rejected
        assert_eq!(
            room.join_with_invitation(peer, "wrong", "123-456".to_owned(), now),
            Err(RoomError::InvalidInvitation)
        );

        // Valid join puts peer into pending approval
        room.join_with_invitation(peer, &raw_code, "123-456".to_owned(), now)?;
        assert_eq!(room.state, RoomState::PendingApproval);

        // Third device rejected (room full)
        assert_eq!(
            room.join_with_invitation(third, &raw_code, "999-888".to_owned(), now),
            Err(RoomError::RoomFull)
        );

        // Peer cannot approve itself
        assert_eq!(
            room.decide_approval(peer, peer, true, now),
            Err(RoomError::NotOwner)
        );

        // Owner approves peer
        let status = room.decide_approval(owner, peer, true, now)?;
        assert_eq!(status, MemberStatus::Approved);
        assert_eq!(room.state, RoomState::Active);
        assert!(room.is_authorized_signaling_pair(owner, peer, now));
        assert!(!room.is_authorized_signaling_pair(owner, third, now));

        // Revoking closes room and blocks signaling
        room.revoke_member(owner, peer)?;
        assert!(!room.is_authorized_signaling_pair(owner, peer, now));
        Ok(())
    }

    #[test]
    fn expired_invitation_is_rejected() {
        let now = Utc::now();
        let owner = Uuid::new_v4();
        let peer = Uuid::new_v4();
        let raw_code = generate_invitation_code();
        let mut room = Room::new(
            owner,
            "Test",
            hash_secret_token(&raw_code),
            Duration::hours(1),
            Duration::minutes(5),
            now,
        );
        assert_eq!(
            room.join_with_invitation(
                peer,
                &raw_code,
                "111-222".to_owned(),
                now + Duration::minutes(6)
            ),
            Err(RoomError::InvalidInvitation)
        );
    }
}
