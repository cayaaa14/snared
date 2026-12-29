use std::collections::VecDeque;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::config::{WebhookConfig, WebhookProvider};
use crate::metrics::Metrics;

/// A ban alert event dispatched to the optional webhook notifier.
#[derive(Debug, Clone)]
pub struct BanAlert {
    pub ip: IpAddr,
    pub ttl: Duration,
    pub uri: String,
}

/// Serialized HTTP request payload for a webhook provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookPayload {
    pub content_type: &'static str,
    pub extra_headers: Vec<(&'static str, String)>,
    pub body: String,
}

/// Formats a `BanAlert` into the provider-specific payload (Discord, Telegram, or ntfy).
pub fn format_webhook_payload(
    config: &WebhookConfig,
    alert: &BanAlert,
    suppressed_since_last: u64,
) -> WebhookPayload {
    let mut text = format!(
        "snared banned {} for {}s (uri: {})",
        alert.ip,
        alert.ttl.as_secs().max(1),
        alert.uri
    );
    if suppressed_since_last > 0 {
        text.push_str(&format!(
            " [+{suppressed_since_last} alert(s) suppressed by rate limit]"
        ));
    }

    match config.provider {
        WebhookProvider::Discord => WebhookPayload {
            content_type: "application/json",
            extra_headers: Vec::new(),
            body: json!({ "content": text }).to_string(),
        },
        WebhookProvider::Telegram => WebhookPayload {
            content_type: "application/json",
            extra_headers: Vec::new(),
            body: json!({
                "chat_id": config.chat_id.as_deref().unwrap_or(""),
                "text": text,
            })
            .to_string(),
        },
        WebhookProvider::Ntfy => WebhookPayload {
            content_type: "text/plain; charset=utf-8",
            extra_headers: vec![(
                "Title",
                config
                    .title
                    .clone()
                    .unwrap_or_else(|| "snared ban alert".to_string()),
            )],
            body: text,
        },
    }
}

/// Sliding-window rate limiter preventing webhook alert storms during mass scans.
#[derive(Debug)]
pub struct AlertRateLimiter {
    max_alerts: usize,
    window: Duration,
    state: Mutex<RateLimiterState>,
}

#[derive(Debug, Default)]
struct RateLimiterState {
    timestamps: VecDeque<Instant>,
    suppressed: u64,
}

impl AlertRateLimiter {
    pub fn new(max_alerts: usize, window: Duration) -> Self {
        Self {
            max_alerts: max_alerts.max(1),
            window,
            state: Mutex::new(RateLimiterState::default()),
        }
    }

    /// Returns `Some(suppressed_count)` if the alert is allowed to send now,
    /// or `None` if it should be suppressed due to the rate limit.
    pub fn try_acquire(&self) -> Option<u64> {
        self.try_acquire_at(Instant::now())
    }

    pub fn try_acquire_at(&self, now: Instant) -> Option<u64> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(&oldest) = guard.timestamps.front() {
            if now.saturating_duration_since(oldest) >= self.window {
                guard.timestamps.pop_front();
            } else {
                break;
            }
        }

        if guard.timestamps.len() >= self.max_alerts {
            guard.suppressed = guard.suppressed.saturating_add(1);
            return None;
        }

        guard.timestamps.push_back(now);
        let suppressed = std::mem::take(&mut guard.suppressed);
        Some(suppressed)
    }
}

/// Transport abstraction for sending formatted webhook HTTP POST requests.
pub trait WebhookTransport: Send + Sync {
    fn post<'a>(
        &'a self,
        url: &'a str,
        payload: &'a WebhookPayload,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

/// Default lightweight HTTP/HTTPS webhook transport:
/// - `http://` URLs are dispatched directly over async `TcpStream` (zero subprocesses).
/// - `https://` URLs are dispatched via `curl` for system-CA TLS without bloating the binary.
#[derive(Debug, Default, Clone)]
pub struct HttpWebhookTransport;

impl WebhookTransport for HttpWebhookTransport {
    fn post<'a>(
        &'a self,
        url: &'a str,
        payload: &'a WebhookPayload,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(rest) = url.strip_prefix("http://") {
                post_plain_http(rest, payload, timeout).await
            } else if url.starts_with("https://") {
                post_https_curl(url, payload, timeout).await
            } else {
                Err(format!("unsupported webhook URL scheme: {url}"))
            }
        })
    }
}

async fn post_plain_http(
    host_and_path: &str,
    payload: &WebhookPayload,
    timeout: Duration,
) -> Result<(), String> {
    let (authority, path) = match host_and_path.find('/') {
        Some(idx) => (&host_and_path[..idx], &host_and_path[idx..]),
        None => (host_and_path, "/"),
    };
    let addr = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };

    let mut req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {authority}\r\n\
         User-Agent: snared\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        payload.content_type,
        payload.body.len()
    );
    for (k, v) in &payload.extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&payload.body);

    tokio::time::timeout(timeout, async move {
        let mut stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("failed to connect to {addr}: {e}"))?;
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("failed to write webhook request: {e}"))?;
        stream
            .shutdown()
            .await
            .map_err(|e| format!("failed to flush webhook request: {e}"))?;

        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .await
            .map_err(|e| format!("failed to read webhook response: {e}"))?;
        let status_line = String::from_utf8_lossy(&resp)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        let code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(format!("webhook returned non-2xx status: '{status_line}'"))
        }
    })
    .await
    .map_err(|_| format!("webhook request timed out after {timeout:?}"))?
}

async fn post_https_curl(
    url: &str,
    payload: &WebhookPayload,
    timeout: Duration,
) -> Result<(), String> {
    let max_time = timeout.as_secs().max(1).to_string();
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsS",
        "--max-time",
        &max_time,
        "-X",
        "POST",
        "-H",
        &format!("Content-Type: {}", payload.content_type),
    ]);
    for (k, v) in &payload.extra_headers {
        cmd.args(["-H", &format!("{k}: {v}")]);
    }
    cmd.args(["--data-binary", "@-", url])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn curl for HTTPS webhook: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload.body.as_bytes())
            .await
            .map_err(|e| format!("failed to write webhook payload to curl stdin: {e}"))?;
        stdin
            .shutdown()
            .await
            .map_err(|e| format!("failed to close curl stdin: {e}"))?;
    }

    let output = tokio::time::timeout(timeout + Duration::from_secs(1), child.wait_with_output())
        .await
        .map_err(|_| format!("HTTPS webhook timed out after {timeout:?}"))?
        .map_err(|e| format!("curl wait failed: {e}"))?;

    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "curl exited with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// Consumes ban alerts from a bounded channel, enforces per-window rate limiting,
/// and dispatches formatted webhook notifications.
pub async fn run_webhook_worker<T: WebhookTransport>(
    mut rx: mpsc::Receiver<BanAlert>,
    config: WebhookConfig,
    transport: Arc<T>,
    metrics: Arc<Metrics>,
) {
    let limiter = AlertRateLimiter::new(config.rate_limit_max, config.rate_limit_window);

    while let Some(alert) = rx.recv().await {
        let Some(suppressed) = limiter.try_acquire() else {
            metrics.inc_webhook_rate_limited();
            debug!(ip = %alert.ip, "suppressed webhook alert due to rate limit");
            continue;
        };

        let payload = format_webhook_payload(&config, &alert, suppressed);
        match transport.post(&config.url, &payload, config.timeout).await {
            Ok(()) => {
                metrics.inc_webhook_sent();
            }
            Err(err) => {
                metrics.inc_webhook_errors();
                warn!(
                    provider = %config.provider,
                    ip = %alert.ip,
                    error = %err,
                    "failed to deliver webhook alert"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_alert() -> BanAlert {
        BanAlert {
            ip: "203.0.113.10".parse().unwrap(),
            ttl: Duration::from_secs(3600),
            uri: "/.env".to_string(),
        }
    }

    #[test]
    fn formats_discord_telegram_and_ntfy_payloads() {
        let alert = sample_alert();

        let discord_cfg = WebhookConfig {
            enabled: true,
            provider: WebhookProvider::Discord,
            url: "https://discord.com/api/webhooks/1/tok".to_string(),
            ..Default::default()
        };
        let p = format_webhook_payload(&discord_cfg, &alert, 0);
        assert_eq!(p.content_type, "application/json");
        let v: serde_json::Value = serde_json::from_str(&p.body).unwrap();
        assert!(v["content"]
            .as_str()
            .unwrap()
            .contains("203.0.113.10 for 3600s"));

        let tg_cfg = WebhookConfig {
            enabled: true,
            provider: WebhookProvider::Telegram,
            url: "https://api.telegram.org/botTOKEN/sendMessage".to_string(),
            chat_id: Some("-100123456".to_string()),
            ..Default::default()
        };
        let p = format_webhook_payload(&tg_cfg, &alert, 4);
        let v: serde_json::Value = serde_json::from_str(&p.body).unwrap();
        assert_eq!(v["chat_id"], "-100123456");
        assert!(v["text"]
            .as_str()
            .unwrap()
            .contains("+4 alert(s) suppressed"));

        let ntfy_cfg = WebhookConfig {
            enabled: true,
            provider: WebhookProvider::Ntfy,
            url: "https://ntfy.sh/snared-alerts".to_string(),
            title: Some("Snared Alert".to_string()),
            ..Default::default()
        };
        let p = format_webhook_payload(&ntfy_cfg, &alert, 0);
        assert_eq!(p.content_type, "text/plain; charset=utf-8");
        assert_eq!(p.extra_headers, vec![("Title", "Snared Alert".to_string())]);
        assert!(p.body.contains("203.0.113.10"));
    }

    #[test]
    fn rate_limiter_suppresses_burst_and_reports_suppressed_count_after_window() {
        let limiter = AlertRateLimiter::new(2, Duration::from_secs(60));
        let t0 = Instant::now();

        assert_eq!(limiter.try_acquire_at(t0), Some(0));
        assert_eq!(limiter.try_acquire_at(t0 + Duration::from_secs(1)), Some(0));
        // 3rd and 4th within 60s window are suppressed
        assert_eq!(limiter.try_acquire_at(t0 + Duration::from_secs(2)), None);
        assert_eq!(limiter.try_acquire_at(t0 + Duration::from_secs(3)), None);

        // After 60s window expires, next alert is allowed and reports 2 suppressed
        assert_eq!(
            limiter.try_acquire_at(t0 + Duration::from_secs(61)),
            Some(2)
        );
    }
}
