-- NexLink PostgreSQL Initial Schema
-- Enforces critical security and capacity invariants at the database layer.

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS devices (
    id UUID PRIMARY KEY,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    os_info TEXT NOT NULL,
    public_key BYTEA NOT NULL UNIQUE CHECK (octet_length(public_key) = 32),
    public_key_fingerprint TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id);
CREATE INDEX IF NOT EXISTS idx_devices_active ON devices(id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS auth_challenges (
    id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS idx_auth_challenges_device_active
    ON auth_challenges(device_id, expires_at)
    WHERE consumed_at IS NULL;

CREATE TABLE IF NOT EXISTS rooms (
    id UUID PRIMARY KEY,
    owner_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    name TEXT NOT NULL DEFAULT 'NexLink Room',
    state TEXT NOT NULL CHECK (state IN ('waiting_for_peer', 'pending_approval', 'active', 'closed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    closed_at TIMESTAMPTZ,
    CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS idx_rooms_owner ON rooms(owner_device_id);
CREATE INDEX IF NOT EXISTS idx_rooms_active ON rooms(id, expires_at) WHERE closed_at IS NULL;

-- Hard capacity invariant: exactly 2 device slots (slot 1 = owner, slot 2 = peer).
-- Concurrent join attempts race on UNIQUE (room_id, slot), preventing >2 members.
CREATE TABLE IF NOT EXISTS room_members (
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    slot SMALLINT NOT NULL CHECK (slot IN (1, 2)),
    role TEXT NOT NULL CHECK (role IN ('owner', 'peer')),
    status TEXT NOT NULL CHECK (status IN ('pending_approval', 'approved', 'rejected', 'revoked')),
    verification_sas TEXT,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    approved_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (room_id, device_id),
    UNIQUE (room_id, slot),
    CHECK ((role = 'owner' AND slot = 1) OR (role = 'peer' AND slot = 2))
);

CREATE INDEX IF NOT EXISTS idx_room_members_device ON room_members(device_id);

CREATE TABLE IF NOT EXISTS invitations (
    id UUID PRIMARY KEY,
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    created_by_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    token_hash TEXT NOT NULL UNIQUE,
    max_uses INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
    uses_count INTEGER NOT NULL DEFAULT 0 CHECK (uses_count >= 0 AND uses_count <= max_uses),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS idx_invitations_room ON invitations(room_id);

CREATE TABLE IF NOT EXISTS sessions (
    id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    room_id UUID REFERENCES rooms(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS idx_sessions_device_active
    ON sessions(device_id, expires_at)
    WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_sessions_room ON sessions(room_id);
