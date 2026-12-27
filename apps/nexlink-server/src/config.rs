use std::{env, net::SocketAddr};

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub public_url: String,
    pub database_url: String,
    pub turn_realm: String,
    pub stun_urls: Vec<String>,
    pub turn_urls: Vec<String>,
    pub turn_shared_secret: Option<String>,
    pub turn_credential_ttl_seconds: u64,
    pub invitation_ttl_seconds: i64,
    pub session_ttl_seconds: i64,
    pub auth_challenge_ttl_seconds: i64,
    pub room_default_ttl_seconds: i64,
    pub rate_limit_per_minute: u32,
    pub allowed_origins: Vec<String>,
}

impl ServerConfig {
    pub fn from_env() -> Result<Self, String> {
        let bind_raw =
            env::var("NEXLINK_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
        let bind_addr: SocketAddr = bind_raw
            .parse()
            .map_err(|e| format!("invalid NEXLINK_BIND_ADDR '{bind_raw}': {e}"))?;

        let public_url =
            env::var("NEXLINK_PUBLIC_URL").unwrap_or_else(|_| format!("http://{bind_addr}"));

        let database_url = env::var("DATABASE_URL")
            .map_err(|_| "DATABASE_URL environment variable is required".to_owned())?;

        let turn_realm = env::var("TURN_REALM").unwrap_or_else(|_| "nexlink.local".to_owned());

        let stun_urls = parse_csv_env("STUN_URLS");
        let turn_urls = parse_csv_env("TURN_URLS");

        let turn_shared_secret = env::var("TURN_SHARED_SECRET")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let turn_credential_ttl_seconds = parse_num_env("TURN_CREDENTIAL_TTL_SECONDS", 600u64);
        let invitation_ttl_seconds = parse_num_env("INVITATION_TTL_SECONDS", 3600i64);
        let session_ttl_seconds = parse_num_env("SESSION_TTL_SECONDS", 86_400i64);
        let auth_challenge_ttl_seconds = parse_num_env("AUTH_CHALLENGE_TTL_SECONDS", 120i64);
        let room_default_ttl_seconds = parse_num_env("ROOM_DEFAULT_TTL_SECONDS", 86_400i64);
        let rate_limit_per_minute = parse_num_env("RATE_LIMIT_PER_MINUTE", 60u32);
        let allowed_origins = parse_csv_env("ALLOWED_ORIGINS");

        Ok(Self {
            bind_addr,
            public_url,
            database_url,
            turn_realm,
            stun_urls,
            turn_urls,
            turn_shared_secret,
            turn_credential_ttl_seconds,
            invitation_ttl_seconds,
            session_ttl_seconds,
            auth_challenge_ttl_seconds,
            room_default_ttl_seconds,
            rate_limit_per_minute,
            allowed_origins,
        })
    }
}

fn parse_csv_env(name: &str) -> Vec<String> {
    env::var(name)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_num_env<T: std::str::FromStr>(name: &str, default: T) -> T {
    env::var(name)
        .ok()
        .and_then(|v| v.parse::<T>().ok())
        .unwrap_or(default)
}
