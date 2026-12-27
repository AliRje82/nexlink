use std::{collections::HashMap, sync::Arc};

use nexlink_protocol::signaling::SignalingEnvelope;
use sqlx::PgPool;
use tokio::sync::{mpsc, RwLock};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{config::ServerConfig, rate_limit::RateLimiter};

/// Registered active WebSocket peer inside a room.
#[derive(Clone)]
pub struct ConnectedPeer {
    pub session_id: Uuid,
    pub device_id: Uuid,
    pub tx: mpsc::Sender<String>,
}

/// Room-scoped signaling router. Strictly routes messages only between authenticated peers
/// connected to the same room.
#[derive(Default)]
pub struct SignalingHub {
    rooms: RwLock<HashMap<Uuid, HashMap<Uuid, ConnectedPeer>>>,
}

impl SignalingHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn register(&self, room_id: Uuid, peer: ConnectedPeer) -> Option<ConnectedPeer> {
        let mut rooms = self.rooms.write().await;
        rooms
            .entry(room_id)
            .or_default()
            .insert(peer.device_id, peer)
    }

    pub async fn unregister(&self, room_id: Uuid, device_id: Uuid, session_id: Uuid) {
        let mut rooms = self.rooms.write().await;
        if let Some(room) = rooms.get_mut(&room_id) {
            if room
                .get(&device_id)
                .is_some_and(|p| p.session_id == session_id)
            {
                room.remove(&device_id);
            }
            if room.is_empty() {
                rooms.remove(&room_id);
            }
        }
    }

    pub async fn send_to_peer(
        &self,
        room_id: Uuid,
        recipient_device_id: Uuid,
        envelope: &SignalingEnvelope,
    ) -> bool {
        let encoded = match envelope.encode() {
            Ok(s) => s,
            Err(_) => return false,
        };
        let rooms = self.rooms.read().await;
        if let Some(peer) = rooms
            .get(&room_id)
            .and_then(|r| r.get(&recipient_device_id))
        {
            peer.tx.try_send(encoded).is_ok()
        } else {
            false
        }
    }

    pub async fn broadcast_except(
        &self,
        room_id: Uuid,
        exclude_device_id: Uuid,
        envelope: &SignalingEnvelope,
    ) {
        let encoded = match envelope.encode() {
            Ok(s) => s,
            Err(_) => return,
        };
        let rooms = self.rooms.read().await;
        if let Some(room) = rooms.get(&room_id) {
            for (dev_id, peer) in room {
                if *dev_id != exclude_device_id {
                    let _ = peer.tx.try_send(encoded.clone());
                }
            }
        }
    }

    pub async fn terminate_room(&self, room_id: Uuid, reason: &str) {
        let peers: Vec<ConnectedPeer> = {
            let mut rooms = self.rooms.write().await;
            rooms
                .remove(&room_id)
                .map(|r| r.into_values().collect())
                .unwrap_or_default()
        };
        for peer in peers {
            let env = SignalingEnvelope::new(
                peer.session_id,
                room_id,
                Uuid::nil(),
                Some(peer.device_id),
                nexlink_protocol::signaling::SignalingMessageType::SessionTermination,
                serde_json::json!({ "reason": reason }),
            );
            if let Ok(encoded) = env.encode() {
                let _ = peer.tx.try_send(encoded);
            }
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<ServerConfig>,
    pub rate_limiter: Arc<RateLimiter>,
    pub signaling: Arc<SignalingHub>,
    pub shutdown: CancellationToken,
}
