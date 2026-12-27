pub mod api;
pub mod error;
pub mod handshake;
pub mod signaling;
pub mod tunnel;

/// Current NexLink wire protocol version shared by signaling, handshake, and tunnel framing.
pub const PROTOCOL_VERSION: u8 = 1;

/// Maximum room capacity (hard architectural invariant).
pub const MAX_ROOM_DEVICES: usize = 2;

/// Default RDP target port on the host machine.
pub const DEFAULT_RDP_TARGET_PORT: u16 = 3389;

/// Default local RDP listener port on the client machine.
pub const DEFAULT_RDP_LOCAL_PORT: u16 = 13389;
