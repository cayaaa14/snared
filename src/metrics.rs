use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use tokio::net::TcpListener;

use crate::server::{bind_unix_socket, serve_unix};

const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Lock-free runtime metrics exposed via the Prometheus `/metrics` endpoint.
#[derive(Debug, Default)]
pub struct Metrics {
    bans_total: AtomicU64,
    allowlisted_hits_total: AtomicU64,
    deduplicated_hits_total: AtomicU64,
    rejected_requests_total: AtomicU64,
    queue_depth: AtomicI64,
    nft_errors_total: AtomicU64,
    batches_applied_total: AtomicU64,
    webhook_sent_total: AtomicU64,
    webhook_rate_limited_total: AtomicU64,
    webhook_errors_total: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_bans(&self, n: u64) {
        self.bans_total.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_allowlisted(&self) {
        self.allowlisted_hits_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_deduplicated(&self) {
        self.deduplicated_hits_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rejected(&self) {
        self.rejected_requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_queue_depth(&self) {
        self.queue_depth.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_queue_depth(&self, n: i64) {
        let prev = self.queue_depth.fetch_sub(n, Ordering::Relaxed);
        if prev - n < 0 {
            self.queue_depth.store(0, Ordering::Relaxed);
        }
    }

    pub fn inc_nft_errors(&self) {
        self.nft_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_batches_applied(&self) {
        self.batches_applied_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_webhook_sent(&self) {
        self.webhook_sent_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_webhook_rate_limited(&self) {
        self.webhook_rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_webhook_errors(&self) {
        self.webhook_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn bans_total(&self) -> u64 {
        self.bans_total.load(Ordering::Relaxed)
    }

    pub fn allowlisted_hits_total(&self) -> u64 {
        self.allowlisted_hits_total.load(Ordering::Relaxed)
    }

    pub fn deduplicated_hits_total(&self) -> u64 {
        self.deduplicated_hits_total.load(Ordering::Relaxed)
    }

    pub fn queue_depth(&self) -> i64 {
        self.queue_depth.load(Ordering::Relaxed).max(0)
    }

    pub fn nft_errors_total(&self) -> u64 {
        self.nft_errors_total.load(Ordering::Relaxed)
    }

    /// Renders all metrics in Prometheus text exposition format (version 0.0.4).
    pub fn render_prometheus(&self) -> String {
        let bans = self.bans_total.load(Ordering::Relaxed);
        let allowlisted = self.allowlisted_hits_total.load(Ordering::Relaxed);
        let deduplicated = self.deduplicated_hits_total.load(Ordering::Relaxed);
        let rejected = self.rejected_requests_total.load(Ordering::Relaxed);
        let queue_depth = self.queue_depth.load(Ordering::Relaxed).max(0);
        let nft_errors = self.nft_errors_total.load(Ordering::Relaxed);
        let batches = self.batches_applied_total.load(Ordering::Relaxed);
        let wh_sent = self.webhook_sent_total.load(Ordering::Relaxed);
        let wh_limited = self.webhook_rate_limited_total.load(Ordering::Relaxed);
        let wh_errors = self.webhook_errors_total.load(Ordering::Relaxed);

        format!(
            "# HELP snared_bans_total Total number of IP bans applied to nftables.\n\
             # TYPE snared_bans_total counter\n\
             snared_bans_total {bans}\n\
             # HELP snared_allowlisted_hits_total Total number of ban signals ignored due to allowlist or loopback protection.\n\
             # TYPE snared_allowlisted_hits_total counter\n\
             snared_allowlisted_hits_total {allowlisted}\n\
             # HELP snared_deduplicated_hits_total Total number of duplicate ban signals suppressed within cooldown.\n\
             # TYPE snared_deduplicated_hits_total counter\n\
             snared_deduplicated_hits_total {deduplicated}\n\
             # HELP snared_rejected_requests_total Total number of ban signals rejected due to invalid X-Real-IP headers.\n\
             # TYPE snared_rejected_requests_total counter\n\
             snared_rejected_requests_total {rejected}\n\
             # HELP snared_queue_depth Current number of ban entries waiting in the worker queue.\n\
             # TYPE snared_queue_depth gauge\n\
             snared_queue_depth {queue_depth}\n\
             # HELP snared_nft_errors_total Total number of failed nftables batch transactions.\n\
             # TYPE snared_nft_errors_total counter\n\
             snared_nft_errors_total {nft_errors}\n\
             # HELP snared_batches_applied_total Total number of nftables batches applied successfully.\n\
             # TYPE snared_batches_applied_total counter\n\
             snared_batches_applied_total {batches}\n\
             # HELP snared_webhook_sent_total Total number of webhook alert notifications delivered.\n\
             # TYPE snared_webhook_sent_total counter\n\
             snared_webhook_sent_total {wh_sent}\n\
             # HELP snared_webhook_rate_limited_total Total number of webhook alerts suppressed by rate limiting.\n\
             # TYPE snared_webhook_rate_limited_total counter\n\
             snared_webhook_rate_limited_total {wh_limited}\n\
             # HELP snared_webhook_errors_total Total number of failed webhook alert deliveries.\n\
             # TYPE snared_webhook_errors_total counter\n\
             snared_webhook_errors_total {wh_errors}\n"
        )
    }
}

/// Builds a minimal Axum router exposing only `GET /metrics`.
pub fn build_metrics_router(metrics: Arc<Metrics>) -> Router {
    Router::new()
        .route("/metrics", get(handle_metrics))
        .with_state(metrics)
}

async fn handle_metrics(State(metrics): State<Arc<Metrics>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
        metrics.render_prometheus(),
    )
}

/// Serves `GET /metrics` on a dedicated TCP address (typically `127.0.0.1:9108`).
pub async fn serve_metrics_tcp<F>(
    addr: SocketAddr,
    metrics: Arc<Metrics>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, build_metrics_router(metrics))
        .with_graceful_shutdown(shutdown)
        .await
}

/// Serves `GET /metrics` on a dedicated Unix domain socket.
pub async fn serve_metrics_unix<F>(
    path: PathBuf,
    mode: u32,
    metrics: Arc<Metrics>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = bind_unix_socket(&path, mode)?;
    serve_unix(listener, path, build_metrics_router(metrics), shutdown).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_expected_prometheus_metrics() {
        let m = Metrics::new();
        m.inc_bans(5);
        m.inc_allowlisted();
        m.inc_deduplicated();
        m.inc_deduplicated();
        m.inc_queue_depth();
        m.inc_queue_depth();
        m.dec_queue_depth(1);
        m.inc_nft_errors();
        m.inc_batches_applied();

        let body = m.render_prometheus();
        assert!(body.contains("# TYPE snared_bans_total counter\nsnared_bans_total 5\n"));
        assert!(body.contains("snared_allowlisted_hits_total 1\n"));
        assert!(body.contains("snared_deduplicated_hits_total 2\n"));
        assert!(body.contains("# TYPE snared_queue_depth gauge\nsnared_queue_depth 1\n"));
        assert!(body.contains("snared_nft_errors_total 1\n"));
        assert!(body.contains("snared_batches_applied_total 1\n"));
    }
}
