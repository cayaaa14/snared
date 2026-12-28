use std::future::Future;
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
use snared::dedupe::DedupeCache;
use snared::nft::{bootstrap_nftables, NftError, NftExecutor, NftTarget, SubprocessNftExecutor};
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
    let worker_handle = tokio::spawn(run_batch_worker(
        rx,
        Arc::clone(&executor),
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
    ));

    let state = AppState {
        allowlist: Arc::new(Allowlist::new(vec![
            "10.0.0.0/8".parse().unwrap(),
            "2001:db8:cafe::/48".parse().unwrap(),
        ])),
        dedupe: Arc::new(DedupeCache::new(Duration::from_secs(30), 1024)),
        tx,
        ban_ttl: Duration::from_secs(3600),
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
        send_unix_request(&sock_path, "/healthz", None, None).await,
        StatusCode::OK
    );

    // 2. Invalid / injection X-Real-IP headers are rejected
    assert_eq!(
        send_unix_request(&sock_path, "/_honeypot", None, Some("/.env")).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send_unix_request(
            &sock_path,
            "/_honeypot",
            Some("203.0.113.1; flush ruleset"),
            Some("/.env")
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
                Some("/wp-login.php")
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
                Some("/.git/config")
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
            Some("/.env")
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
