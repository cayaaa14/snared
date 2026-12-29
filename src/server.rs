use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get};
use axum::Router;
use tokio::net::UnixListener;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tracing::{debug, error, info, warn};

use crate::allowlist::{normalize_ip, Allowlist};
use crate::dedupe::DedupeCache;
use crate::metrics::Metrics;
use crate::nft::BanEntry;
use crate::policy::{PolicyDecision, PolicyEngine};
use crate::webhook::BanAlert;

pub const HEADER_REAL_IP: &str = "x-real-ip";
pub const HEADER_ORIGINAL_URI: &str = "x-original-uri";
pub const HEADER_PROFILE: &str = "x-snared-profile";
const MAX_LOGGED_URI_LEN: usize = 256;

/// Shared state for the Axum HTTP server.
#[derive(Clone)]
pub struct AppState {
    pub allowlist: Arc<Allowlist>,
    pub dedupe: Arc<DedupeCache>,
    pub policy: Arc<PolicyEngine>,
    pub metrics: Arc<Metrics>,
    pub tx: mpsc::Sender<BanEntry>,
    pub webhook_tx: Option<mpsc::Sender<BanAlert>>,
}

/// Builds the Axum router for the Unix domain socket listener.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/state/{ip}", delete(clear_ip_state))
        .fallback(handle_ban_signal)
        .with_state(state)
}

async fn healthz() -> (StatusCode, &'static str) {
    (StatusCode::OK, "ok")
}

async fn clear_ip_state(
    State(state): State<AppState>,
    AxumPath(raw_ip): AxumPath<String>,
) -> StatusCode {
    let Ok(parsed) = raw_ip.trim().parse::<IpAddr>() else {
        return StatusCode::BAD_REQUEST;
    };
    let ip = normalize_ip(parsed);
    let dedupe_cleared = state.dedupe.remove(ip);
    state.policy.clear_ip(ip);
    info!(%ip, dedupe_cleared, "cleared local dedup and policy state via control socket");
    StatusCode::NO_CONTENT
}

async fn handle_ban_signal(State(state): State<AppState>, headers: HeaderMap) -> StatusCode {
    let original_uri = extract_original_uri(&headers);

    let ip = match parse_real_ip(&headers) {
        Ok(ip) => ip,
        Err(reason) => {
            state.metrics.inc_rejected();
            warn!(reason = %reason, uri = %original_uri, "rejected ban signal with invalid X-Real-IP");
            return StatusCode::BAD_REQUEST;
        }
    };

    if state.allowlist.is_allowed(ip) {
        state.metrics.inc_allowlisted();
        debug!(%ip, uri = %original_uri, "ignored ban signal for allowlisted IP");
        return StatusCode::NO_CONTENT;
    }

    if state.dedupe.is_in_cooldown(ip) {
        state.metrics.inc_deduplicated();
        debug!(%ip, uri = %original_uri, "suppressed duplicate ban signal within cooldown");
        return StatusCode::NO_CONTENT;
    }

    let requested_profile = headers
        .get(HEADER_PROFILE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let route_hint = if original_uri == "-" || original_uri == "<non-ascii>" {
        None
    } else {
        Some(original_uri.as_str())
    };

    match state.policy.evaluate(ip, requested_profile, route_hint) {
        PolicyDecision::StrikeRecorded {
            profile,
            strikes,
            max_strikes,
        } => {
            debug!(
                %ip,
                %profile,
                strikes,
                max_strikes,
                uri = %original_uri,
                "recorded strike under threshold policy"
            );
        }
        PolicyDecision::Ban {
            profile,
            ttl,
            offense_count,
        } => {
            state.dedupe.record(ip);
            let entry = BanEntry { ip, ttl };

            match state.tx.try_send(entry) {
                Ok(()) => {
                    state.metrics.inc_queue_depth();
                    info!(
                        %ip,
                        %profile,
                        offense_count,
                        uri = %original_uri,
                        ttl_secs = ttl.as_secs(),
                        "enqueued IP ban"
                    );
                    if let Some(ref wh_tx) = state.webhook_tx {
                        let alert = BanAlert {
                            ip,
                            ttl,
                            uri: original_uri,
                        };
                        if wh_tx.try_send(alert).is_err() {
                            debug!(%ip, "webhook alert channel full or closed; dropping alert");
                        }
                    }
                }
                Err(TrySendError::Full(_)) => {
                    warn!(%ip, %profile, uri = %original_uri, "ban worker channel full; dropping ban signal");
                }
                Err(TrySendError::Closed(_)) => {
                    error!(%ip, %profile, uri = %original_uri, "ban worker channel closed");
                }
            }
        }
    }

    StatusCode::NO_CONTENT
}

/// Strictly parses `X-Real-IP` into a normalized `std::net::IpAddr`.
pub fn parse_real_ip(headers: &HeaderMap) -> Result<IpAddr, &'static str> {
    let raw = headers
        .get(HEADER_REAL_IP)
        .ok_or("missing X-Real-IP header")?
        .to_str()
        .map_err(|_| "non-ASCII X-Real-IP header")?
        .trim();

    if raw.is_empty() {
        return Err("empty X-Real-IP header");
    }

    let parsed: IpAddr = raw.parse().map_err(|_| "malformed IP address")?;
    Ok(normalize_ip(parsed))
}

/// Extracts `X-Original-URI` and sanitizes control characters for safe logging.
pub fn extract_original_uri(headers: &HeaderMap) -> String {
    let Some(val) = headers.get(HEADER_ORIGINAL_URI) else {
        return "-".to_string();
    };
    let Ok(raw) = val.to_str() else {
        return "<non-ascii>".to_string();
    };
    let sanitized: String = raw
        .chars()
        .take(MAX_LOGGED_URI_LEN)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if sanitized.is_empty() {
        "-".to_string()
    } else {
        sanitized
    }
}

/// Binds a `UnixListener` at `path` and sets its Unix file mode (e.g. `0o660`).
///
/// Removes an existing stale socket file at `path` before binding, refusing to
/// overwrite a non-socket file.
pub fn bind_unix_socket(path: &Path, mode: u32) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            std::fs::remove_file(path)?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("refusing to overwrite non-socket path: {}", path.display()),
            ));
        }
    }

    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

/// Serves the Axum router over `listener` until `shutdown` resolves, then
/// removes the Unix socket file.
pub async fn serve_unix<F>(
    listener: UnixListener,
    socket_path: PathBuf,
    app: Router,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await;

    if let Err(err) = std::fs::remove_file(&socket_path) {
        if err.kind() != io::ErrorKind::NotFound {
            warn!(path = %socket_path.display(), error = %err, "failed to remove Unix socket on shutdown");
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn strict_ip_header_parsing() {
        let mut h = HeaderMap::new();
        assert!(parse_real_ip(&h).is_err());

        h.insert(HEADER_REAL_IP, HeaderValue::from_static("203.0.113.5"));
        assert_eq!(
            parse_real_ip(&h).unwrap(),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );

        // Injection / comma-separated list / CIDR / port must all be rejected
        for bad in [
            "203.0.113.5, 198.51.100.1",
            "203.0.113.5; flush ruleset",
            "203.0.113.0/24",
            "203.0.113.5:443",
            "",
        ] {
            h.insert(HEADER_REAL_IP, HeaderValue::from_str(bad).unwrap());
            assert!(parse_real_ip(&h).is_err(), "expected rejection for {bad:?}");
        }
    }
}
