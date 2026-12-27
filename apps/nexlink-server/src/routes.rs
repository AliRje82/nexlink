use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::{DateTime, Duration, Utc};
use nexlink_protocol::{
    api::{
        ApproveDeviceRequest, ApproveDeviceResponse, AuthChallengeRequest, AuthChallengeResponse,
        AuthVerifyRequest, AuthVerifyResponse, CreateRoomRequest, CreateRoomResponse, DeviceInfo,
        HealthResponse, IceServerConfig, JoinRoomRequest, JoinRoomResponse, MemberRole,
        MemberStatus, RegisterDeviceRequest, RegisterDeviceResponse, RevokeDeviceRequest,
        RevokeDeviceResponse, RoomDetailsResponse, RoomMemberInfo, RoomState,
        TurnCredentialsResponse,
    },
    PROTOCOL_VERSION,
};
use nexlink_security::{
    compute_public_key_fingerprint, derive_sas_code, generate_auth_nonce, generate_invitation_code,
    generate_session_token, generate_turn_rest_credentials, hash_secret_token,
    verify_auth_challenge_signature,
};
use sqlx::Row;
use tracing::info;
use uuid::Uuid;

use crate::{
    auth::authenticate_headers, error::AppError, signaling::ws_signaling_handler, state::AppState,
};

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/ready", get(ready_handler))
        .route("/api/v1/auth/register", post(register_device_handler))
        .route("/api/v1/auth/challenge", post(auth_challenge_handler))
        .route("/api/v1/auth/verify", post(auth_verify_handler))
        .route("/api/v1/rooms", post(create_room_handler))
        .route("/api/v1/rooms/join", post(join_room_handler))
        .route("/api/v1/rooms/approve", post(approve_device_handler))
        .route("/api/v1/rooms/{room_id}", get(get_room_handler))
        .route("/api/v1/rooms/{room_id}", delete(delete_room_handler))
        .route("/api/v1/devices", get(list_devices_handler))
        .route("/api/v1/devices/revoke", post(revoke_device_handler))
        .route("/api/v1/turn/credentials", get(turn_credentials_handler))
        .route("/api/v1/signaling", get(ws_signaling_handler))
        .with_state(state)
}

fn check_rate_limit(state: &AppState, peer: SocketAddr, bucket: &str) -> Result<(), AppError> {
    let key = format!("{}:{bucket}", peer.ip());
    if !state.rate_limiter.check(&key) {
        return Err(AppError::too_many_requests());
    }
    Ok(())
}

async fn health_handler() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION,
    })
}

async fn ready_handler(State(state): State<AppState>) -> Result<Json<HealthResponse>, AppError> {
    sqlx::query("SELECT 1").execute(&state.pool).await?;
    Ok(Json(HealthResponse {
        status: "ready".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION,
    }))
}

async fn register_device_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<RegisterDeviceRequest>,
) -> Result<(StatusCode, Json<RegisterDeviceResponse>), AppError> {
    check_rate_limit(&state, peer, "register")?;

    let name = req.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(AppError::bad_request(
            "invalid_device_name",
            "device name must be 1-128 characters",
        ));
    }
    let os_info = req.os_info.trim();
    if os_info.is_empty() || os_info.len() > 128 {
        return Err(AppError::bad_request(
            "invalid_os_info",
            "os_info must be 1-128 characters",
        ));
    }
    let pubkey_bytes = BASE64.decode(&req.public_key_b64).map_err(|_| {
        AppError::bad_request("invalid_public_key", "public_key_b64 must be valid base64")
    })?;
    let pubkey_arr: [u8; 32] = pubkey_bytes.try_into().map_err(|_| {
        AppError::bad_request("invalid_public_key", "Ed25519 public key must be 32 bytes")
    })?;

    // Validate curve point using ed25519 verification helper.
    nexlink_security::identity::parse_public_key_bytes(&pubkey_arr)
        .map_err(|e| AppError::bad_request("invalid_public_key", e.to_string()))?;

    let fingerprint = compute_public_key_fingerprint(&pubkey_arr);
    let now = Utc::now();

    let inserted = sqlx::query(
        r#"
        INSERT INTO devices (id, name, os_info, public_key, public_key_fingerprint, created_at, last_seen_at)
        VALUES ($1, $2, $3, $4, $5, $6, $6)
        ON CONFLICT DO NOTHING
        RETURNING id, name, os_info, public_key, public_key_fingerprint, created_at, last_seen_at, revoked_at
        "#,
    )
    .bind(req.device_id)
    .bind(name)
    .bind(os_info)
    .bind(&pubkey_arr[..])
    .bind(&fingerprint)
    .bind(now)
    .fetch_optional(&state.pool)
    .await?;

    let Some(row) = inserted else {
        return Err(AppError::conflict(
            "device_already_exists",
            "a device with this id or public key is already registered",
        ));
    };

    info!(device_id = %req.device_id, fingerprint = %fingerprint, "registered new device");

    Ok((
        StatusCode::CREATED,
        Json(RegisterDeviceResponse {
            device: row_to_device_info(&row)?,
        }),
    ))
}

async fn auth_challenge_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<AuthChallengeRequest>,
) -> Result<Json<AuthChallengeResponse>, AppError> {
    check_rate_limit(&state, peer, "auth_challenge")?;

    let exists = sqlx::query("SELECT id FROM devices WHERE id = $1 AND revoked_at IS NULL")
        .bind(req.device_id)
        .fetch_optional(&state.pool)
        .await?;

    if exists.is_none() {
        return Err(AppError::unauthorized(
            "unknown_or_revoked_device",
            "device is not registered or has been revoked",
        ));
    }

    let challenge_id = Uuid::new_v4();
    let nonce = generate_auth_nonce();
    let now = Utc::now();
    let expires_at = now + Duration::seconds(state.config.auth_challenge_ttl_seconds);

    sqlx::query(
        r#"
        INSERT INTO auth_challenges (id, device_id, nonce, created_at, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(challenge_id)
    .bind(req.device_id)
    .bind(&nonce[..])
    .bind(now)
    .bind(expires_at)
    .execute(&state.pool)
    .await?;

    Ok(Json(AuthChallengeResponse {
        challenge_id,
        nonce_b64: BASE64.encode(nonce),
        expires_at,
    }))
}

async fn auth_verify_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<AuthVerifyRequest>,
) -> Result<Json<AuthVerifyResponse>, AppError> {
    check_rate_limit(&state, peer, "auth_verify")?;

    let mut tx = state.pool.begin().await?;

    // Consume challenge atomically and COMMIT immediately so even failed signature
    // attempts permanently burn the nonce (no retry oracle / replay).
    let challenge_row = sqlx::query(
        r#"
        UPDATE auth_challenges c
        SET consumed_at = NOW()
        FROM devices d
        WHERE c.id = $1
          AND c.device_id = $2
          AND d.id = c.device_id
          AND d.revoked_at IS NULL
          AND c.consumed_at IS NULL
          AND c.expires_at > NOW()
        RETURNING c.nonce, d.public_key
        "#,
    )
    .bind(req.challenge_id)
    .bind(req.device_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = challenge_row else {
        return Err(AppError::unauthorized(
            "invalid_challenge",
            "challenge is invalid, expired, already used, or device is revoked",
        ));
    };
    tx.commit().await?;

    let nonce: Vec<u8> = row.try_get("nonce")?;
    let public_key: Vec<u8> = row.try_get("public_key")?;

    verify_auth_challenge_signature(
        &public_key,
        req.device_id,
        req.challenge_id,
        &nonce,
        &req.signature_b64,
    )
    .map_err(|_| AppError::unauthorized("invalid_signature", "signature verification failed"))?;

    let mut tx = state.pool.begin().await?;

    if let Some(room_id) = req.room_id {
        let member = sqlx::query(
            r#"
            SELECT rm.status
            FROM room_members rm
            INNER JOIN rooms r ON r.id = rm.room_id
            WHERE rm.room_id = $1
              AND rm.device_id = $2
              AND rm.status IN ('pending_approval', 'approved')
              AND r.closed_at IS NULL
              AND r.expires_at > NOW()
            "#,
        )
        .bind(room_id)
        .bind(req.device_id)
        .fetch_optional(&mut *tx)
        .await?;

        if member.is_none() {
            return Err(AppError::forbidden(
                "not_room_member",
                "device does not belong to the requested room",
            ));
        }
    }

    let session_id = Uuid::new_v4();
    let access_token = generate_session_token();
    let token_hash = hash_secret_token(&access_token);
    let now = Utc::now();
    let expires_at = now + Duration::seconds(state.config.session_ttl_seconds);

    sqlx::query(
        r#"
        INSERT INTO sessions (id, device_id, room_id, token_hash, created_at, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(session_id)
    .bind(req.device_id)
    .bind(req.room_id)
    .bind(&token_hash)
    .bind(now)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;

    sqlx::query("UPDATE devices SET last_seen_at = NOW() WHERE id = $1")
        .bind(req.device_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    Ok(Json(AuthVerifyResponse {
        session_id,
        access_token,
        expires_at,
        device_id: req.device_id,
    }))
}

async fn create_room_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateRoomRequest>,
) -> Result<(StatusCode, Json<CreateRoomResponse>), AppError> {
    check_rate_limit(&state, peer, "create_room")?;
    let session = authenticate_headers(&state.pool, &headers).await?;

    let room_name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("NexLink Room");
    if room_name.len() > 128 {
        return Err(AppError::bad_request(
            "invalid_room_name",
            "room name must be <= 128 characters",
        ));
    }

    let now = Utc::now();
    let room_ttl = req
        .ttl_seconds
        .unwrap_or(state.config.room_default_ttl_seconds)
        .clamp(60, 7 * 86_400);
    let inv_ttl = req
        .invitation_ttl_seconds
        .unwrap_or(state.config.invitation_ttl_seconds)
        .clamp(60, room_ttl);
    let room_expires_at = now + Duration::seconds(room_ttl);
    let inv_expires_at = now + Duration::seconds(inv_ttl);

    let room_id = Uuid::new_v4();
    let raw_invitation = generate_invitation_code();
    let invitation_hash = hash_secret_token(&raw_invitation);

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO rooms (id, owner_device_id, name, state, created_at, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(room_id)
    .bind(session.device_id)
    .bind(room_name)
    .bind(RoomState::WaitingForPeer.as_db_str())
    .bind(now)
    .bind(room_expires_at)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO room_members (room_id, device_id, slot, role, status, joined_at, approved_at)
        VALUES ($1, $2, 1, 'owner', 'approved', $3, $3)
        "#,
    )
    .bind(room_id)
    .bind(session.device_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO invitations (id, room_id, created_by_device_id, token_hash, max_uses, uses_count, created_at, expires_at)
        VALUES ($1, $2, $3, $4, 1, 0, $5, $6)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(room_id)
    .bind(session.device_id)
    .bind(&invitation_hash)
    .bind(now)
    .bind(inv_expires_at)
    .execute(&mut *tx)
    .await?;

    sqlx::query("UPDATE sessions SET room_id = $1 WHERE id = $2")
        .bind(room_id)
        .bind(session.session_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    info!(room_id = %room_id, owner_device_id = %session.device_id, "created room");

    Ok((
        StatusCode::CREATED,
        Json(CreateRoomResponse {
            room_id,
            name: room_name.to_owned(),
            state: RoomState::WaitingForPeer,
            invitation_code: raw_invitation,
            invitation_expires_at: inv_expires_at,
            room_expires_at,
        }),
    ))
}

async fn join_room_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<JoinRoomRequest>,
) -> Result<Json<JoinRoomResponse>, AppError> {
    check_rate_limit(&state, peer, "join_room")?;
    let session = authenticate_headers(&state.pool, &headers).await?;

    let code = req.invitation_code.trim();
    if code.len() < 32 {
        return Err(AppError::unauthorized(
            "invalid_invitation",
            "invitation code is invalid or expired",
        ));
    }
    let token_hash = hash_secret_token(code);

    let mut tx = state.pool.begin().await?;

    // Lock invitation + room row to prevent concurrent join races.
    let inv_row = sqlx::query(
        r#"
        SELECT i.id AS inv_id, i.room_id, i.uses_count, i.max_uses, i.expires_at AS inv_expires, i.revoked_at AS inv_revoked,
               r.owner_device_id, r.state, r.closed_at, r.expires_at AS room_expires
        FROM invitations i
        INNER JOIN rooms r ON r.id = i.room_id
        WHERE i.token_hash = $1
        FOR UPDATE OF i, r
        "#,
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = inv_row else {
        return Err(AppError::unauthorized(
            "invalid_invitation",
            "invitation code is invalid or expired",
        ));
    };

    let now = Utc::now();
    let inv_id: Uuid = row.try_get("inv_id")?;
    let room_id: Uuid = row.try_get("room_id")?;
    let uses_count: i32 = row.try_get("uses_count")?;
    let max_uses: i32 = row.try_get("max_uses")?;
    let inv_expires: DateTime<Utc> = row.try_get("inv_expires")?;
    let inv_revoked: Option<DateTime<Utc>> = row.try_get("inv_revoked")?;
    let owner_device_id: Uuid = row.try_get("owner_device_id")?;
    let closed_at: Option<DateTime<Utc>> = row.try_get("closed_at")?;
    let room_expires: DateTime<Utc> = row.try_get("room_expires")?;

    if inv_revoked.is_some() || uses_count >= max_uses || now >= inv_expires {
        return Err(AppError::unauthorized(
            "invalid_invitation",
            "invitation code is invalid, already used, or expired",
        ));
    }
    if closed_at.is_some() || now >= room_expires {
        return Err(AppError::conflict(
            "room_closed",
            "room is closed or expired",
        ));
    }
    if session.device_id == owner_device_id {
        return Err(AppError::conflict(
            "already_member",
            "owner device is already in this room",
        ));
    }

    // Load both devices' public keys to derive the shared SAS verification code.
    let owner_row = sqlx::query(
        "SELECT name, public_key, public_key_fingerprint FROM devices WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(owner_device_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::conflict("owner_unavailable", "room owner device is revoked"))?;

    let joiner_row =
        sqlx::query("SELECT public_key FROM devices WHERE id = $1 AND revoked_at IS NULL")
            .bind(session.device_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| AppError::unauthorized("device_revoked", "joining device is revoked"))?;

    let owner_name: String = owner_row.try_get("name")?;
    let owner_pk_vec: Vec<u8> = owner_row.try_get("public_key")?;
    let owner_fp: String = owner_row.try_get("public_key_fingerprint")?;
    let joiner_pk_vec: Vec<u8> = joiner_row.try_get("public_key")?;

    let owner_pk: [u8; 32] = owner_pk_vec
        .clone()
        .try_into()
        .map_err(|_| AppError::internal("owner_pk", "invalid key length in db"))?;
    let joiner_pk: [u8; 32] = joiner_pk_vec
        .try_into()
        .map_err(|_| AppError::internal("joiner_pk", "invalid key length in db"))?;

    let sas = derive_sas_code(
        room_id,
        owner_device_id,
        &owner_pk,
        session.device_id,
        &joiner_pk,
    );

    // Slot 2 uniqueness enforced directly by PostgreSQL UNIQUE(room_id, slot).
    let insert_res = sqlx::query(
        r#"
        INSERT INTO room_members (room_id, device_id, slot, role, status, verification_sas, joined_at)
        VALUES ($1, $2, 2, 'peer', 'pending_approval', $3, $4)
        "#,
    )
    .bind(room_id)
    .bind(session.device_id)
    .bind(&sas)
    .bind(now)
    .execute(&mut *tx)
    .await;

    if let Err(err) = insert_res {
        if err.as_database_error().and_then(|d| d.code()).as_deref() == Some("23505") {
            return Err(AppError::conflict(
                "room_full",
                "room already has two devices assigned",
            ));
        }
        return Err(err.into());
    }

    sqlx::query("UPDATE invitations SET uses_count = uses_count + 1 WHERE id = $1")
        .bind(inv_id)
        .execute(&mut *tx)
        .await?;

    sqlx::query("UPDATE rooms SET state = $1 WHERE id = $2")
        .bind(RoomState::PendingApproval.as_db_str())
        .bind(room_id)
        .execute(&mut *tx)
        .await?;

    sqlx::query("UPDATE sessions SET room_id = $1 WHERE id = $2")
        .bind(room_id)
        .bind(session.session_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    info!(room_id = %room_id, peer_device_id = %session.device_id, "peer joined room pending approval");

    Ok(Json(JoinRoomResponse {
        room_id,
        state: RoomState::PendingApproval,
        member_status: MemberStatus::PendingApproval,
        owner_device_id,
        owner_device_name: owner_name,
        owner_public_key_b64: BASE64.encode(owner_pk_vec),
        owner_public_key_fingerprint: owner_fp,
        verification_sas: sas,
    }))
}

async fn approve_device_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApproveDeviceRequest>,
) -> Result<Json<ApproveDeviceResponse>, AppError> {
    let session = authenticate_headers(&state.pool, &headers).await?;
    let mut tx = state.pool.begin().await?;

    let room_row = sqlx::query(
        "SELECT owner_device_id, state, closed_at, expires_at FROM rooms WHERE id = $1 FOR UPDATE",
    )
    .bind(req.room_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::not_found("room_not_found", "room does not exist"))?;

    let owner_device_id: Uuid = room_row.try_get("owner_device_id")?;
    let closed_at: Option<DateTime<Utc>> = room_row.try_get("closed_at")?;
    let expires_at: DateTime<Utc> = room_row.try_get("expires_at")?;

    if closed_at.is_some() || Utc::now() >= expires_at {
        return Err(AppError::conflict(
            "room_closed",
            "room is closed or expired",
        ));
    }
    if session.device_id != owner_device_id {
        return Err(AppError::forbidden(
            "not_owner",
            "only the room owner can approve or reject devices",
        ));
    }
    if req.device_id == owner_device_id {
        return Err(AppError::bad_request(
            "invalid_target",
            "owner cannot approve or reject themselves",
        ));
    }

    let (new_room_state, new_member_status) = if req.approve {
        (RoomState::Active, MemberStatus::Approved)
    } else {
        (RoomState::Closed, MemberStatus::Rejected)
    };

    let updated = sqlx::query(
        r#"
        UPDATE room_members
        SET status = $1, approved_at = CASE WHEN $2 THEN NOW() ELSE NULL END
        WHERE room_id = $3 AND device_id = $4 AND status = 'pending_approval'
        RETURNING device_id
        "#,
    )
    .bind(new_member_status.as_db_str())
    .bind(req.approve)
    .bind(req.room_id)
    .bind(req.device_id)
    .fetch_optional(&mut *tx)
    .await?;

    if updated.is_none() {
        return Err(AppError::conflict(
            "not_pending",
            "target device is not pending approval in this room",
        ));
    }

    sqlx::query(
        r#"
        UPDATE rooms
        SET state = $1, closed_at = CASE WHEN $2 THEN NOW() ELSE closed_at END
        WHERE id = $3
        "#,
    )
    .bind(new_room_state.as_db_str())
    .bind(!req.approve)
    .bind(req.room_id)
    .execute(&mut *tx)
    .await?;

    if !req.approve {
        sqlx::query("UPDATE sessions SET revoked_at = NOW() WHERE room_id = $1")
            .bind(req.room_id)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;

    if !req.approve {
        state
            .signaling
            .terminate_room(req.room_id, "device_rejected")
            .await;
    }

    info!(room_id = %req.room_id, target_device_id = %req.device_id, approved = req.approve, "processed device approval");

    Ok(Json(ApproveDeviceResponse {
        room_id: req.room_id,
        device_id: req.device_id,
        state: new_room_state,
        member_status: new_member_status,
    }))
}

async fn get_room_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<Uuid>,
) -> Result<Json<RoomDetailsResponse>, AppError> {
    let session = authenticate_headers(&state.pool, &headers).await?;

    let is_member = sqlx::query(
        r#"
        SELECT 1 FROM room_members
        WHERE room_id = $1
          AND device_id = $2
          AND status IN ('pending_approval', 'approved')
        "#,
    )
    .bind(room_id)
    .bind(session.device_id)
    .fetch_optional(&state.pool)
    .await?;

    if is_member.is_none() {
        return Err(AppError::forbidden(
            "not_room_member",
            "device is not a member of this room",
        ));
    }

    let room_row = sqlx::query(
        "SELECT id, name, owner_device_id, state, created_at, expires_at FROM rooms WHERE id = $1",
    )
    .bind(room_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("room_not_found", "room not found"))?;

    let member_rows = sqlx::query(
        r#"
        SELECT rm.device_id, rm.slot, rm.role, rm.status, rm.verification_sas, rm.joined_at, rm.approved_at,
               d.name, d.os_info, d.public_key, d.public_key_fingerprint
        FROM room_members rm
        INNER JOIN devices d ON d.id = rm.device_id
        WHERE rm.room_id = $1
        ORDER BY rm.slot ASC
        "#,
    )
    .bind(room_id)
    .fetch_all(&state.pool)
    .await?;

    let mut members = Vec::with_capacity(member_rows.len());
    for row in member_rows {
        let pk: Vec<u8> = row.try_get("public_key")?;
        let role_str: String = row.try_get("role")?;
        let status_str: String = row.try_get("status")?;
        members.push(RoomMemberInfo {
            device_id: row.try_get("device_id")?,
            name: row.try_get("name")?,
            os_info: row.try_get("os_info")?,
            public_key_b64: BASE64.encode(pk),
            public_key_fingerprint: row.try_get("public_key_fingerprint")?,
            slot: row.try_get("slot")?,
            role: MemberRole::parse_db_str(&role_str).unwrap_or(MemberRole::Peer),
            status: MemberStatus::parse_db_str(&status_str)
                .unwrap_or(MemberStatus::PendingApproval),
            verification_sas: row.try_get("verification_sas")?,
            joined_at: row.try_get("joined_at")?,
            approved_at: row.try_get("approved_at")?,
        });
    }

    let state_str: String = room_row.try_get("state")?;
    Ok(Json(RoomDetailsResponse {
        room_id: room_row.try_get("id")?,
        name: room_row.try_get("name")?,
        owner_device_id: room_row.try_get("owner_device_id")?,
        state: RoomState::parse_db_str(&state_str).unwrap_or(RoomState::Closed),
        created_at: room_row.try_get("created_at")?,
        expires_at: room_row.try_get("expires_at")?,
        members,
    }))
}

async fn delete_room_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    let session = authenticate_headers(&state.pool, &headers).await?;
    let mut tx = state.pool.begin().await?;

    let room_row = sqlx::query("SELECT owner_device_id FROM rooms WHERE id = $1 FOR UPDATE")
        .bind(room_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::not_found("room_not_found", "room not found"))?;

    let owner_device_id: Uuid = room_row.try_get("owner_device_id")?;
    if owner_device_id != session.device_id {
        return Err(AppError::forbidden(
            "not_owner",
            "only the room owner can delete this room",
        ));
    }

    sqlx::query("UPDATE rooms SET state = 'closed', closed_at = NOW() WHERE id = $1")
        .bind(room_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE invitations SET revoked_at = NOW() WHERE room_id = $1 AND revoked_at IS NULL",
    )
    .bind(room_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE sessions SET revoked_at = NOW() WHERE room_id = $1 AND revoked_at IS NULL")
        .bind(room_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    state
        .signaling
        .terminate_room(room_id, "room_deleted")
        .await;
    info!(room_id = %room_id, "room closed and active sessions invalidated");

    Ok(StatusCode::NO_CONTENT)
}

async fn list_devices_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<DeviceInfo>>, AppError> {
    let session = authenticate_headers(&state.pool, &headers).await?;

    // Return the caller's own device plus devices sharing a non-revoked room membership with the caller.
    let rows = sqlx::query(
        r#"
        SELECT DISTINCT d.id, d.name, d.os_info, d.public_key, d.public_key_fingerprint,
                        d.created_at, d.last_seen_at, d.revoked_at
        FROM devices d
        LEFT JOIN room_members rm_other
               ON rm_other.device_id = d.id AND rm_other.status IN ('pending_approval', 'approved')
        LEFT JOIN room_members rm_self
               ON rm_self.room_id = rm_other.room_id
              AND rm_self.device_id = $1
              AND rm_self.status IN ('pending_approval', 'approved')
        WHERE d.id = $1 OR rm_self.device_id IS NOT NULL
        ORDER BY d.created_at DESC
        "#,
    )
    .bind(session.device_id)
    .fetch_all(&state.pool)
    .await?;

    let mut devices = Vec::with_capacity(rows.len());
    for row in rows {
        devices.push(row_to_device_info(&row)?);
    }
    Ok(Json(devices))
}

async fn revoke_device_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RevokeDeviceRequest>,
) -> Result<Json<RevokeDeviceResponse>, AppError> {
    let session = authenticate_headers(&state.pool, &headers).await?;
    let mut tx = state.pool.begin().await?;

    // A device may revoke itself, or a room owner may revoke the peer inside their room.
    let authorized = if req.device_id == session.device_id {
        true
    } else if let Some(room_id) = req.room_id {
        let owner_check = sqlx::query(
            r#"
            SELECT 1
            FROM rooms r
            INNER JOIN room_members rm ON rm.room_id = r.id
            WHERE r.id = $1 AND r.owner_device_id = $2 AND rm.device_id = $3
            "#,
        )
        .bind(room_id)
        .bind(session.device_id)
        .bind(req.device_id)
        .fetch_optional(&mut *tx)
        .await?;
        owner_check.is_some()
    } else {
        false
    };

    if !authorized {
        return Err(AppError::forbidden(
            "revoke_denied",
            "not authorized to revoke the specified device",
        ));
    }

    sqlx::query("UPDATE devices SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL")
        .bind(req.device_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE sessions SET revoked_at = NOW() WHERE device_id = $1 AND revoked_at IS NULL",
    )
    .bind(req.device_id)
    .execute(&mut *tx)
    .await?;
    let affected_rooms = sqlx::query(
        r#"
        UPDATE room_members
        SET status = 'revoked', revoked_at = NOW()
        WHERE device_id = $1 AND revoked_at IS NULL
        RETURNING room_id
        "#,
    )
    .bind(req.device_id)
    .fetch_all(&mut *tx)
    .await?;

    let room_ids: Vec<Uuid> = affected_rooms
        .iter()
        .filter_map(|row| row.try_get::<Uuid, _>("room_id").ok())
        .collect();

    if !room_ids.is_empty() {
        sqlx::query(
            "UPDATE rooms SET state = 'closed', closed_at = NOW() WHERE id = ANY($1) AND closed_at IS NULL",
        )
        .bind(&room_ids)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE invitations SET revoked_at = NOW() WHERE room_id = ANY($1) AND revoked_at IS NULL",
        )
        .bind(&room_ids)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE sessions SET revoked_at = NOW() WHERE room_id = ANY($1) AND revoked_at IS NULL",
        )
        .bind(&room_ids)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    for room_id in room_ids {
        state
            .signaling
            .terminate_room(room_id, "device_revoked")
            .await;
    }

    info!(target_device_id = %req.device_id, actor = %session.device_id, "device revoked");

    Ok(Json(RevokeDeviceResponse {
        device_id: req.device_id,
        revoked: true,
    }))
}

async fn turn_credentials_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TurnCredentialsResponse>, AppError> {
    let session = authenticate_headers(&state.pool, &headers).await?;
    let mut ice_servers = Vec::new();

    if !state.config.stun_urls.is_empty() {
        ice_servers.push(IceServerConfig {
            urls: state.config.stun_urls.clone(),
            username: None,
            credential: None,
        });
    }

    let (ttl_seconds, expires_at) = if let (Some(secret), false) = (
        state.config.turn_shared_secret.as_deref(),
        state.config.turn_urls.is_empty(),
    ) {
        let cred = generate_turn_rest_credentials(
            secret,
            session.device_id,
            state.config.turn_credential_ttl_seconds,
        )
        .map_err(|e| AppError::internal("turn_creds", e))?;

        ice_servers.push(IceServerConfig {
            urls: state.config.turn_urls.clone(),
            username: Some(cred.username),
            credential: Some(cred.credential),
        });
        (cred.ttl_seconds, cred.expires_at)
    } else {
        let ttl = state.config.turn_credential_ttl_seconds;
        (ttl, Utc::now() + Duration::seconds(ttl as i64))
    };

    Ok(Json(TurnCredentialsResponse {
        ice_servers,
        ttl_seconds,
        expires_at,
    }))
}

fn row_to_device_info(row: &sqlx::postgres::PgRow) -> Result<DeviceInfo, AppError> {
    let pk: Vec<u8> = row.try_get("public_key")?;
    let revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at")?;
    Ok(DeviceInfo {
        device_id: row.try_get("id")?,
        name: row.try_get("name")?,
        os_info: row.try_get("os_info")?,
        public_key_b64: BASE64.encode(pk),
        public_key_fingerprint: row.try_get("public_key_fingerprint")?,
        created_at: row.try_get("created_at")?,
        last_seen_at: row.try_get("last_seen_at")?,
        revoked: revoked_at.is_some(),
    })
}
