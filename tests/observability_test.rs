use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::{mpsc, oneshot};

use snared::allowlist::Allowlist;
use snared::config::{PolicyConfig, WebhookConfig, WebhookProvider};
use snared::dedupe::DedupeCache;
use snared::metrics::{build_metrics_router, Metrics};
use snared::nft::{NftCliBackend, NftError, NftExecutor, NftTarget};
use snared::policy::PolicyEngine;
use snared::server::{bind_unix_socket, build_router, serve_unix, AppState};
use snared::webhook::{run_webhook_worker, HttpWebhookTransport};
use snared::worker::{run_batch_worker, BatchWorkerConfig};

#[derive(Default)]
struct FlakyNftExecutor {
    fail_next: Mutex<bool>,
}

impl NftExecutor for FlakyNftExecutor {
    fn apply<'a>(
        &'a self,
        _script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        let should_fail = {
            let mut flag = self.fail_next.lock().unwrap();
            let v = *flag;
            *flag = false;
            v
        };
        Box::pin(async move {
            if should_fail {
                Err(NftError::CommandFailed {
                    status: Some(1),
                    stderr: "simulated nft failure".to_string(),
                })
            } else {
                Ok(())
            }
        })
    }
}

async fn send_unix(sock: &std::path::Path, ip: &str, uri: &str) -> StatusCode {
    let stream = UnixStream::connect(sock).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri("/trap")
        .header("host", "localhost")
        .header("X-Real-IP", ip)
        .header("X-Original-URI", uri)
        .body(Empty::<Bytes>::new())
        .unwrap();
    sender.send_request(req).await.unwrap().status()
}

#[tokio::test]
async fn prometheus_metrics_and_rate_limited_webhook_end_to_end() {
    // 1. Start a local HTTP webhook receiver to verify real HTTP POST delivery & rate limiting
    let received_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let receiver_state = Arc::clone(&received_bodies);
    let webhook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let webhook_addr = webhook_listener.local_addr().unwrap();
    let (wh_srv_shutdown_tx, wh_srv_shutdown_rx) = oneshot::channel::<()>();
    let webhook_app = Router::new()
        .route(
            "/hook",
            post(
                |State(store): State<Arc<Mutex<Vec<String>>>>, body: String| async move {
                    store.lock().unwrap().push(body);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .with_state(receiver_state);
    let webhook_srv = tokio::spawn(async move {
        axum::serve(webhook_listener, webhook_app)
            .with_graceful_shutdown(async {
                let _ = wh_srv_shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    // 2. Start Prometheus /metrics TCP server on localhost
    let metrics = Arc::new(Metrics::new());
    let metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics_addr = metrics_listener.local_addr().unwrap();
    let (m_shutdown_tx, m_shutdown_rx) = oneshot::channel::<()>();
    let metrics_app = build_metrics_router(Arc::clone(&metrics));
    let metrics_srv = tokio::spawn(async move {
        axum::serve(metrics_listener, metrics_app)
            .with_graceful_shutdown(async {
                let _ = m_shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    // 3. Start snared Unix socket server + batch worker + webhook worker (rate limit = 2 / 60s)
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("snared-obs.sock");
    let listener = bind_unix_socket(&sock_path, 0o660).unwrap();

    let (tx, rx) = mpsc::channel(64);
    let executor = Arc::new(FlakyNftExecutor {
        fail_next: Mutex::new(true),
    });
    let backend = Arc::new(NftCliBackend::with_executor(Arc::clone(&executor)));
    let worker = tokio::spawn(run_batch_worker(
        rx,
        backend,
        BatchWorkerConfig {
            max_batch_size: 1,
            flush_interval: Duration::from_millis(10),
            target: NftTarget {
                table: "snared".to_string(),
                chain: "input".to_string(),
                set_v4: "blocked_v4".to_string(),
                set_v6: "blocked_v6".to_string(),
            },
        },
        Arc::clone(&metrics),
    ));

    let (wh_tx, wh_rx) = mpsc::channel(32);
    let wh_cfg = WebhookConfig {
        enabled: true,
        provider: WebhookProvider::Discord,
        url: format!("http://{webhook_addr}/hook"),
        rate_limit_max: 2,
        rate_limit_window: Duration::from_secs(60),
        timeout: Duration::from_secs(3),
        ..Default::default()
    };
    let wh_worker = tokio::spawn(run_webhook_worker(
        wh_rx,
        wh_cfg,
        Arc::new(HttpWebhookTransport),
        Arc::clone(&metrics),
    ));

    let state = AppState {
        allowlist: Arc::new(Allowlist::new(vec!["10.0.0.0/8".parse().unwrap()])),
        dedupe: Arc::new(DedupeCache::new(Duration::from_secs(30), 1024)),
        policy: Arc::new(PolicyEngine::new(PolicyConfig::default(), 1024)),
        metrics: Arc::clone(&metrics),
        tx,
        webhook_tx: Some(wh_tx),
    };

    let (srv_shutdown_tx, srv_shutdown_rx) = oneshot::channel::<()>();
    let srv_sock = sock_path.clone();
    let server = tokio::spawn(async move {
        serve_unix(listener, srv_sock, build_router(state), async {
            let _ = srv_shutdown_rx.await;
        })
        .await
        .unwrap();
    });

    // Send: 1 allowlisted, 4 distinct IPs (1st fails nft, 3 succeed; webhook rate-limited to 2), 2 duplicates
    assert_eq!(
        send_unix(&sock_path, "10.1.2.3", "/.env").await,
        StatusCode::NO_CONTENT
    );
    for ip in [
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.4",
    ] {
        assert_eq!(
            send_unix(&sock_path, ip, "/.env").await,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        send_unix(&sock_path, "198.51.100.2", "/.env").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send_unix(&sock_path, "198.51.100.3", "/.env").await,
        StatusCode::NO_CONTENT
    );

    // Gracefully drain server + workers
    let _ = srv_shutdown_tx.send(());
    server.await.unwrap();
    worker.await.unwrap();
    wh_worker.await.unwrap();

    // 4. Scrape GET /metrics over localhost TCP
    let stream = TcpStream::connect(metrics_addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri("/metrics")
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ct = res.headers().get("content-type").unwrap().to_str().unwrap();
    assert!(ct.starts_with("text/plain; version=0.0.4"));
    let body_bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&body_bytes);

    assert!(body.contains("snared_bans_total 3\n"), "body:\n{body}");
    assert!(
        body.contains("snared_allowlisted_hits_total 1\n"),
        "body:\n{body}"
    );
    assert!(
        body.contains("snared_deduplicated_hits_total 2\n"),
        "body:\n{body}"
    );
    assert!(body.contains("snared_queue_depth 0\n"), "body:\n{body}");
    assert!(
        body.contains("snared_nft_errors_total 1\n"),
        "body:\n{body}"
    );
    assert!(
        body.contains("snared_webhook_sent_total 2\n"),
        "body:\n{body}"
    );
    assert!(
        body.contains("snared_webhook_rate_limited_total 2\n"),
        "body:\n{body}"
    );

    // Verify only 2 Discord webhook payloads arrived despite 4 ban alerts
    {
        let hooks = received_bodies.lock().unwrap();
        assert_eq!(hooks.len(), 2);
        assert!(hooks[0].contains("\"content\""));
    }

    let _ = m_shutdown_tx.send(());
    let _ = wh_srv_shutdown_tx.send(());
    metrics_srv.await.unwrap();
    webhook_srv.await.unwrap();
}
