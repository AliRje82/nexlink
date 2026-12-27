use std::{net::SocketAddr, sync::Arc, time::Duration};

use nexlink_server::{
    config::ServerConfig,
    rate_limit::RateLimiter,
    routes::build_router,
    state::{AppState, SignalingHub},
};
use sqlx::postgres::PgPoolOptions;
use tokio_util::sync::CancellationToken;
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    limit::RequestBodyLimitLayer,
    trace::TraceLayer,
};
use tracing::{info, info_span, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_logging();

    let config = ServerConfig::from_env().map_err(|e| format!("configuration error: {e}"))?;
    info!(
        bind_addr = %config.bind_addr,
        public_url = %config.public_url,
        turn_realm = %config.turn_realm,
        "starting nexlink-server"
    );

    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await?;

    sqlx::migrate!("../../migrations").run(&pool).await?;
    info!("database migrations applied");

    if config.turn_shared_secret.is_none() {
        warn!("TURN_SHARED_SECRET is not configured; TURN relay credentials will not be issued");
    }

    let shutdown = CancellationToken::new();
    let cors = build_cors_layer(&config);
    let state = AppState {
        pool,
        rate_limiter: Arc::new(RateLimiter::new(config.rate_limit_per_minute)),
        signaling: Arc::new(SignalingHub::new()),
        config: Arc::new(config),
        shutdown: shutdown.clone(),
    };

    // Strip query string in HTTP trace spans so `?token=...` WS fallback never appears in logs.
    let trace_layer =
        TraceLayer::new_for_http().make_span_with(|req: &axum::http::Request<axum::body::Body>| {
            info_span!(
                "http_request",
                method = %req.method(),
                path = %req.uri().path(),
            )
        });

    let app = build_router(state.clone())
        .layer(RequestBodyLimitLayer::new(128 * 1024))
        .layer(cors)
        .layer(trace_layer);

    let listener = tokio::net::TcpListener::bind(state.config.bind_addr).await?;
    info!(addr = %listener.local_addr()?, "nexlink-server listening");

    let shutdown_signal = async move {
        wait_for_shutdown_signal().await;
        shutdown.cancel();
    };

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal)
    .await?;

    info!("nexlink-server shut down cleanly");
    Ok(())
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,nexlink_server=debug,tower_http=info"));
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .init();
}

fn build_cors_layer(config: &ServerConfig) -> CorsLayer {
    if config.allowed_origins.is_empty() {
        return CorsLayer::new();
    }
    let origins: Vec<_> = config
        .allowed_origins
        .iter()
        .filter_map(|o| o.parse().ok())
        .collect();
    CorsLayer::new().allow_origin(AllowOrigin::list(origins))
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
