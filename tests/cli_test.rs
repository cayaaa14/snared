use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use tokio::sync::{mpsc, oneshot};

use snared::allowlist::Allowlist;
use snared::cli::{clear_daemon_state, StateClearOutcome};
use snared::config::PolicyConfig;
use snared::dedupe::DedupeCache;
use snared::metrics::Metrics;
use snared::policy::PolicyEngine;
use snared::server::{bind_unix_socket, build_router, serve_unix, AppState};

#[test]
fn cli_list_ban_unban_check_end_to_end_with_fake_nft() {
    let bin = env!("CARGO_BIN_EXE_snared");
    let tmp = TempDir::new().unwrap();
    let fake_nft = tmp.path().join("fake-nft.sh");
    let log_file = tmp.path().join("nft.log");
    let missing_sock = tmp.path().join("no-daemon.sock");
    let config_file = tmp.path().join("config.toml");

    // Fake nft binary supporting `-f -` (recording stdin) and `-j list set inet snared <set>`
    let script = format!(
        r#"#!/bin/sh
if [ "$1" = "-f" ]; then
    cat >> '{}'
    exit 0
fi
if [ "$1" = "-j" ] && [ "$6" = "blocked_v4" ]; then
    printf '%s\n' '{{"nftables":[{{"set":{{"family":"inet","name":"blocked_v4","table":"snared","elem":[{{"elem":{{"val":"203.0.113.10","timeout":3600,"expires":125}}}}]}}}}]}}'
    exit 0
fi
if [ "$1" = "-j" ] && [ "$6" = "blocked_v6" ]; then
    printf '%s\n' '{{"nftables":[{{"set":{{"family":"inet","name":"blocked_v6","table":"snared","elem":[{{"elem":{{"val":"2001:db8::1","timeout":86400,"expires":3661}}}}]}}}}]}}'
    exit 0
fi
exit 1
"#,
        log_file.display()
    );
    std::fs::write(&fake_nft, script).unwrap();
    std::fs::set_permissions(&fake_nft, std::fs::Permissions::from_mode(0o755)).unwrap();

    let toml_cfg = format!(
        r#"[server]
socket_path = "{}"

[nftables]
binary = "{}"
"#,
        missing_sock.display(),
        fake_nft.display()
    );
    std::fs::write(&config_file, toml_cfg).unwrap();

    // 1. snared list
    let list_out = Command::new(bin)
        .args(["--config", config_file.to_str().unwrap(), "list"])
        .output()
        .unwrap();
    assert!(
        list_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("203.0.113.10"));
    assert!(list_stdout.contains("2m5s"));
    assert!(list_stdout.contains("2001:db8::1"));
    assert!(list_stdout.contains("1h1m1s"));

    // 2. snared check (banned, clean, allowlisted)
    let check_banned = Command::new(bin)
        .args([
            "--config",
            config_file.to_str().unwrap(),
            "check",
            "203.0.113.10",
        ])
        .output()
        .unwrap();
    assert!(check_banned.status.success());
    assert!(String::from_utf8_lossy(&check_banned.stdout)
        .contains("203.0.113.10: banned (expires in 2m5s)"));

    let check_clean = Command::new(bin)
        .args([
            "--config",
            config_file.to_str().unwrap(),
            "check",
            "198.51.100.77",
        ])
        .output()
        .unwrap();
    assert!(check_clean.status.success());
    assert!(String::from_utf8_lossy(&check_clean.stdout).contains("198.51.100.77: clean"));

    let check_allow = Command::new(bin)
        .args([
            "--config",
            config_file.to_str().unwrap(),
            "check",
            "127.0.0.1",
        ])
        .output()
        .unwrap();
    assert!(check_allow.status.success());
    assert!(String::from_utf8_lossy(&check_allow.stdout).contains("127.0.0.1: allowlisted"));

    // 3. snared ban <ip> [ttl]
    let ban_out = Command::new(bin)
        .args([
            "--config",
            config_file.to_str().unwrap(),
            "ban",
            "198.51.100.55",
            "15m",
        ])
        .output()
        .unwrap();
    assert!(ban_out.status.success());
    assert!(String::from_utf8_lossy(&ban_out.stdout).contains("Banned 198.51.100.55 for 15m"));

    // 4. snared unban <ip>
    let unban_out = Command::new(bin)
        .args([
            "--config",
            config_file.to_str().unwrap(),
            "unban",
            "203.0.113.10",
        ])
        .output()
        .unwrap();
    assert!(unban_out.status.success());
    assert!(String::from_utf8_lossy(&unban_out.stdout).contains("Unbanned 203.0.113.10"));

    let nft_log = std::fs::read_to_string(&log_file).unwrap();
    assert!(nft_log.contains("add element inet snared blocked_v4 { 198.51.100.55 timeout 900s }"));
    assert!(nft_log.contains("delete element inet snared blocked_v4 { 203.0.113.10 }"));
}

#[tokio::test]
async fn unban_clears_live_daemon_dedupe_state_over_unix_socket() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("snared.sock");
    let listener = bind_unix_socket(&sock_path, 0o660).unwrap();

    let dedupe = Arc::new(DedupeCache::new(Duration::from_secs(300), 1024));
    let ip: std::net::IpAddr = "203.0.113.44".parse().unwrap();
    assert!(dedupe.should_enqueue(ip));
    assert!(!dedupe.should_enqueue(ip));

    let (tx, _rx) = mpsc::channel(16);
    let state = AppState {
        allowlist: Arc::new(Allowlist::default()),
        dedupe: Arc::clone(&dedupe),
        policy: Arc::new(PolicyEngine::new(PolicyConfig::default(), 1024)),
        metrics: Arc::new(Metrics::new()),
        tx,
        webhook_tx: None,
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_sock = sock_path.clone();
    let server = tokio::spawn(async move {
        serve_unix(listener, server_sock, build_router(state), async {
            let _ = shutdown_rx.await;
        })
        .await
        .unwrap();
    });

    let outcome = clear_daemon_state(&sock_path, ip).await.unwrap();
    assert_eq!(outcome, StateClearOutcome::Cleared);

    // After unban clears local state, the same IP is no longer suppressed by cooldown
    assert!(dedupe.should_enqueue(ip));

    let _ = shutdown_tx.send(());
    server.await.unwrap();
}
