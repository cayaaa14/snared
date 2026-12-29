use std::collections::BTreeMap;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::Empty;
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use tempfile::TempDir;
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};

use snared::allowlist::Allowlist;
use snared::config::{PolicyConfig, PolicyMode, PolicyProfile};
use snared::dedupe::DedupeCache;
use snared::metrics::Metrics;
use snared::netlink::{NetlinkBackend, NetlinkBatch, NetlinkTransport};
use snared::nft::{
    bootstrap_nftables, NftCliBackend, NftError, NftExecutor, NftTarget, SubprocessNftExecutor,
};
use snared::policy::PolicyEngine;
use snared::server::{bind_unix_socket, build_router, serve_unix, AppState};
use snared::worker::{run_batch_worker, BatchWorkerConfig};

#[derive(Default)]
struct MockNftExecutor {
    scripts: Mutex<Vec<String>>,
}

impl NftExecutor for MockNftExecutor {
    fn apply<'a>(
        &'a self,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        self.scripts.lock().unwrap().push(script.to_string());
        Box::pin(async { Ok(()) })
    }
}

async fn send_unix_request(
    socket_path: &std::path::Path,
    uri: &str,
    real_ip: Option<&str>,
    original_uri: Option<&str>,
    profile: Option<&str>,
) -> StatusCode {
    let stream = UnixStream::connect(socket_path).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("host", "localhost");
    if let Some(ip) = real_ip {
        req = req.header("X-Real-IP", ip);
    }
    if let Some(orig) = original_uri {
        req = req.header("X-Original-URI", orig);
    }
    if let Some(prof) = profile {
        req = req.header("X-Snared-Profile", prof);
    }
    let req = req.body(Empty::<Bytes>::new()).unwrap();

    let res = sender.send_request(req).await.unwrap();
    res.status()
}

#[tokio::test]
async fn unix_socket_server_permissions_allowlist_dedupe_and_dual_stack_batching() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("snared.sock");

    let listener = bind_unix_socket(&sock_path, 0o660).unwrap();
    let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);

    let (tx, rx) = mpsc::channel(64);
    let executor = Arc::new(MockNftExecutor::default());
    let backend = Arc::new(NftCliBackend::with_executor(Arc::clone(&executor)));
    let metrics = Arc::new(Metrics::new());
    let worker_handle = tokio::spawn(run_batch_worker(
        rx,
        backend,
        BatchWorkerConfig {
            max_batch_size: 16,
            flush_interval: Duration::from_millis(40),
            target: NftTarget {
                table: "snared".to_string(),
                chain: "input".to_string(),
                set_v4: "blocked_v4".to_string(),
                set_v6: "blocked_v6".to_string(),
            },
        },
        Arc::clone(&metrics),
    ));

    let state = AppState {
        allowlist: Arc::new(Allowlist::new(vec![
            "10.0.0.0/8".parse().unwrap(),
            "2001:db8:cafe::/48".parse().unwrap(),
        ])),
        dedupe: Arc::new(DedupeCache::new(Duration::from_secs(30), 1024)),
        policy: Arc::new(PolicyEngine::new(PolicyConfig::default(), 1024)),
        metrics,
        tx,
        webhook_tx: None,
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_sock_path = sock_path.clone();
    let server_handle = tokio::spawn(async move {
        serve_unix(listener, server_sock_path, build_router(state), async {
            let _ = shutdown_rx.await;
        })
        .await
        .unwrap();
    });

    // 1. Health endpoint
    assert_eq!(
        send_unix_request(&sock_path, "/healthz", None, None, None).await,
        StatusCode::OK
    );

    // 2. Invalid / injection X-Real-IP headers are rejected
    assert_eq!(
        send_unix_request(&sock_path, "/_honeypot", None, Some("/.env"), None).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send_unix_request(
            &sock_path,
            "/_honeypot",
            Some("203.0.113.1; flush ruleset"),
            Some("/.env"),
            None,
        )
        .await,
        StatusCode::BAD_REQUEST
    );

    // 3. Hardcoded loopback and CIDR allowlist return 204 but are never banned
    for allowed_ip in [
        "127.0.0.1",
        "127.10.20.30",
        "::1",
        "::ffff:127.0.0.1",
        "10.1.2.3",
        "2001:db8:cafe::1",
    ] {
        assert_eq!(
            send_unix_request(
                &sock_path,
                "/_honeypot",
                Some(allowed_ip),
                Some("/wp-login.php"),
                None,
            )
            .await,
            StatusCode::NO_CONTENT
        );
    }

    // 4. Burst of duplicate IPv4 requests + one IPv6 request
    for _ in 0..20 {
        assert_eq!(
            send_unix_request(
                &sock_path,
                "/_honeypot",
                Some("203.0.113.99"),
                Some("/.git/config"),
                None,
            )
            .await,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        send_unix_request(
            &sock_path,
            "/_honeypot",
            Some("2001:db8:dead::42"),
            Some("/.env"),
            None,
        )
        .await,
        StatusCode::NO_CONTENT
    );

    // Trigger graceful shutdown so worker flushes and exits
    let _ = shutdown_tx.send(());
    server_handle.await.unwrap();
    worker_handle.await.unwrap();

    // Socket file should be cleaned up on graceful shutdown
    assert!(!sock_path.exists());

    // Verify atomic nft script(s) contain only the two non-allowlisted IPs, deduplicated
    let scripts = executor.scripts.lock().unwrap();
    assert!(!scripts.is_empty(), "expected at least one nft batch");
    let combined = scripts.join("\n");
    assert!(combined.contains("add element inet snared blocked_v4 { 203.0.113.99 timeout 3600s }"));
    assert!(
        combined.contains("add element inet snared blocked_v6 { 2001:db8:dead::42 timeout 3600s }")
    );
    assert_eq!(combined.matches("203.0.113.99").count(), 1);
    assert!(!combined.contains("127.0.0.1"));
    assert!(!combined.contains("10.1.2.3"));
    assert!(!combined.contains("::1"));
}

#[tokio::test]
async fn profile_header_selects_instant_vs_threshold_and_escalates_ttl() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("snared-policy.sock");
    let listener = bind_unix_socket(&sock_path, 0o660).unwrap();

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "instant".to_string(),
        PolicyProfile {
            mode: PolicyMode::Instant,
            ban_ttl: Duration::from_secs(3600),
            threshold: None,
            window: None,
            escalations: vec![Duration::from_secs(3600), Duration::from_secs(86_400)],
        },
    );
    profiles.insert(
        "bruteforce".to_string(),
        PolicyProfile {
            mode: PolicyMode::Threshold,
            ban_ttl: Duration::from_secs(900),
            threshold: Some(3),
            window: Some(Duration::from_secs(60)),
            escalations: vec![Duration::from_secs(1800), Duration::from_secs(86_400)],
        },
    );
    let policy_cfg = PolicyConfig {
        default_profile: "instant".to_string(),
        profiles,
        routes: BTreeMap::new(),
    };

    let (tx, rx) = mpsc::channel(64);
    let executor = Arc::new(MockNftExecutor::default());
    let backend = Arc::new(NftCliBackend::with_executor(Arc::clone(&executor)));
    let metrics = Arc::new(Metrics::new());
    let worker_handle = tokio::spawn(run_batch_worker(
        rx,
        backend,
        BatchWorkerConfig {
            max_batch_size: 16,
            flush_interval: Duration::from_millis(20),
            target: NftTarget {
                table: "snared".to_string(),
                chain: "input".to_string(),
                set_v4: "blocked_v4".to_string(),
                set_v6: "blocked_v6".to_string(),
            },
        },
        Arc::clone(&metrics),
    ));

    // Disable dedupe cooldown (0s) so we can verify repeat-offender escalation immediately
    let state = AppState {
        allowlist: Arc::new(Allowlist::default()),
        dedupe: Arc::new(DedupeCache::new(Duration::ZERO, 1024)),
        policy: Arc::new(PolicyEngine::new(policy_cfg, 1024)),
        metrics,
        tx,
        webhook_tx: None,
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_sock = sock_path.clone();
    let server_handle = tokio::spawn(async move {
        serve_unix(listener, server_sock, build_router(state), async {
            let _ = shutdown_rx.await;
        })
        .await
        .unwrap();
    });

    // Threshold profile: 2 hits for 198.51.100.10 should NOT trigger a ban
    for _ in 0..2 {
        assert_eq!(
            send_unix_request(
                &sock_path,
                "/login",
                Some("198.51.100.10"),
                Some("/login"),
                Some("bruteforce"),
            )
            .await,
            StatusCode::NO_CONTENT
        );
    }

    // Threshold profile: 3 hits for 198.51.100.20 triggers a 1800s ban
    for _ in 0..3 {
        assert_eq!(
            send_unix_request(
                &sock_path,
                "/login",
                Some("198.51.100.20"),
                Some("/login"),
                Some("bruteforce"),
            )
            .await,
            StatusCode::NO_CONTENT
        );
    }

    // Instant profile: 2 offenses for 203.0.113.50 escalate from 3600s to 86400s
    assert_eq!(
        send_unix_request(
            &sock_path,
            "/trap",
            Some("203.0.113.50"),
            Some("/.env"),
            Some("instant"),
        )
        .await,
        StatusCode::NO_CONTENT
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        send_unix_request(
            &sock_path,
            "/trap",
            Some("203.0.113.50"),
            Some("/.env"),
            Some("instant"),
        )
        .await,
        StatusCode::NO_CONTENT
    );

    let _ = shutdown_tx.send(());
    server_handle.await.unwrap();
    worker_handle.await.unwrap();

    let combined = executor.scripts.lock().unwrap().join("\n");
    assert!(!combined.contains("198.51.100.10"));
    assert!(combined.contains("198.51.100.20 timeout 1800s"));
    assert!(combined.contains("203.0.113.50 timeout 3600s"));
    assert!(combined.contains("203.0.113.50 timeout 86400s"));
}

#[tokio::test]
async fn netlink_backend_batches_dual_stack_bans_over_unix_socket() {
    #[derive(Default)]
    struct MockNetlinkTransport(Mutex<Vec<NetlinkBatch>>);

    impl NetlinkTransport for MockNetlinkTransport {
        fn send_batch(&self, batch: &NetlinkBatch) -> Result<(), NftError> {
            self.0.lock().unwrap().push(batch.clone());
            Ok(())
        }
    }

    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("snared-nl.sock");
    let listener = bind_unix_socket(&sock_path, 0o660).unwrap();

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "instant".to_string(),
        PolicyProfile {
            mode: PolicyMode::Instant,
            ban_ttl: Duration::from_secs(1800),
            threshold: None,
            window: None,
            escalations: Vec::new(),
        },
    );
    let policy_cfg = PolicyConfig {
        default_profile: "instant".to_string(),
        profiles,
        routes: BTreeMap::new(),
    };

    let (tx, rx) = mpsc::channel(32);
    let transport = Arc::new(MockNetlinkTransport::default());
    let backend = Arc::new(NetlinkBackend::with_transport(Arc::clone(&transport)));
    let metrics = Arc::new(Metrics::new());
    let worker_handle = tokio::spawn(run_batch_worker(
        rx,
        backend,
        BatchWorkerConfig {
            max_batch_size: 8,
            flush_interval: Duration::from_millis(30),
            target: NftTarget {
                table: "snared".to_string(),
                chain: "input".to_string(),
                set_v4: "blocked_v4".to_string(),
                set_v6: "blocked_v6".to_string(),
            },
        },
        Arc::clone(&metrics),
    ));

    let state = AppState {
        allowlist: Arc::new(Allowlist::default()),
        dedupe: Arc::new(DedupeCache::new(Duration::from_secs(30), 1024)),
        policy: Arc::new(PolicyEngine::new(policy_cfg, 1024)),
        metrics,
        tx,
        webhook_tx: None,
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_sock = sock_path.clone();
    let server_handle = tokio::spawn(async move {
        serve_unix(listener, server_sock, build_router(state), async {
            let _ = shutdown_rx.await;
        })
        .await
        .unwrap();
    });

    assert_eq!(
        send_unix_request(
            &sock_path,
            "/trap",
            Some("198.51.100.77"),
            Some("/.env"),
            None,
        )
        .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send_unix_request(
            &sock_path,
            "/trap",
            Some("2001:db8::99"),
            Some("/.env"),
            None,
        )
        .await,
        StatusCode::NO_CONTENT
    );

    let _ = shutdown_tx.send(());
    server_handle.await.unwrap();
    worker_handle.await.unwrap();

    let batches = transport.0.lock().unwrap();
    assert_eq!(batches.len(), 1);
    let bytes = &batches[0].bytes;
    assert!(bytes
        .windows(4)
        .any(|w| w == Ipv4Addr::new(198, 51, 100, 77).octets()));
    assert!(bytes
        .windows(16)
        .any(|w| w == "2001:db8::99".parse::<Ipv6Addr>().unwrap().octets()));
    assert!(bytes
        .windows(8)
        .any(|w| w == (1800u64 * 1000).to_be_bytes()));
}

#[tokio::test]
async fn subprocess_nft_executor_passes_f_dash_and_pipes_stdin() {
    let tmp = TempDir::new().unwrap();
    let fake_nft = tmp.path().join("fake-nft.sh");
    let captured_args = tmp.path().join("args.txt");
    let captured_stdin = tmp.path().join("stdin.txt");

    let script = format!(
        "#!/bin/sh\nprintf '%s' \"$*\" > '{}'\ncat > '{}'\n",
        captured_args.display(),
        captured_stdin.display()
    );
    std::fs::write(&fake_nft, script).unwrap();
    std::fs::set_permissions(&fake_nft, std::fs::Permissions::from_mode(0o755)).unwrap();

    let executor = SubprocessNftExecutor::new(fake_nft, Duration::from_secs(5));
    let payload = "add element inet snared blocked_v4 { 203.0.113.10 timeout 3600s }\n";
    executor.apply(payload).await.unwrap();

    assert_eq!(std::fs::read_to_string(&captured_args).unwrap(), "-f -");
    assert_eq!(std::fs::read_to_string(&captured_stdin).unwrap(), payload);
}

#[tokio::test]
async fn bootstrap_nftables_invokes_nft_and_matches_static_deploy_conf() {
    let tmp = TempDir::new().unwrap();
    let fake_nft = tmp.path().join("fake-nft.sh");
    let captured_stdin = tmp.path().join("bootstrap.nft");

    let script = format!("#!/bin/sh\ncat > '{}'\n", captured_stdin.display());
    std::fs::write(&fake_nft, script).unwrap();
    std::fs::set_permissions(&fake_nft, std::fs::Permissions::from_mode(0o755)).unwrap();

    let executor = SubprocessNftExecutor::new(fake_nft, Duration::from_secs(5));
    let target = NftTarget {
        table: "snared".to_string(),
        chain: "input".to_string(),
        set_v4: "blocked_v4".to_string(),
        set_v6: "blocked_v6".to_string(),
    };

    bootstrap_nftables(&executor, &target).await.unwrap();
    let generated = std::fs::read_to_string(&captured_stdin).unwrap();

    // Verify deploy/nftables-snared.conf stays in sync with the generated bootstrap statements
    let static_conf = include_str!("../deploy/nftables-snared.conf");
    for line in generated.lines() {
        assert!(
            static_conf.contains(line),
            "deploy/nftables-snared.conf is missing bootstrap line: {line}"
        );
    }
}
