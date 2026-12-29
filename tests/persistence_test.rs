use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::IpNet;
use tempfile::tempdir;
use tokio::sync::watch;

use snared::allowlist::Allowlist;
use snared::nft::{ActiveBan, BanEntry, FirewallBackend, NftError, NftExecutor, NftTarget};
use snared::persistence::{
    restore_persisted_bans_at, run_periodic_snapshot_worker, write_state_file_atomic, PersistedBan,
    PersistenceError, StateFile, STATE_FILE_VERSION,
};

struct StaticExecutor {
    v4: Vec<ActiveBan>,
    v6: Vec<ActiveBan>,
}

impl NftExecutor for StaticExecutor {
    fn apply<'a>(
        &'a self,
        _script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn list_set<'a>(
        &'a self,
        _table: &'a str,
        set: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveBan>, NftError>> + Send + 'a>> {
        let out = if set == "blocked_v4" {
            self.v4.clone()
        } else {
            self.v6.clone()
        };
        Box::pin(async move { Ok(out) })
    }
}

#[derive(Default)]
struct ChunkRecordingBackend {
    batches: Mutex<Vec<Vec<BanEntry>>>,
}

impl FirewallBackend for ChunkRecordingBackend {
    fn name(&self) -> &'static str {
        "chunk-recording"
    }

    fn bootstrap<'a>(
        &'a self,
        _target: &'a NftTarget,
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn ban_batch<'a>(
        &'a self,
        _target: &'a NftTarget,
        entries: &'a [BanEntry],
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        self.batches.lock().unwrap().push(entries.to_vec());
        Box::pin(async { Ok(()) })
    }

    fn unban_batch<'a>(
        &'a self,
        _target: &'a NftTarget,
        _ips: &'a [IpAddr],
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

fn target() -> NftTarget {
    NftTarget {
        table: "snared".to_string(),
        chain: "input".to_string(),
        set_v4: "blocked_v4".to_string(),
        set_v6: "blocked_v6".to_string(),
    }
}

#[tokio::test]
async fn periodic_snapshot_worker_writes_state_and_exits_cleanly_on_shutdown() {
    let dir = tempdir().unwrap();
    let state_path = dir.path().join("nested").join("state.json");

    let executor = Arc::new(StaticExecutor {
        v4: vec![ActiveBan {
            ip: "203.0.113.7".parse().unwrap(),
            expires_secs: Some(300),
            timeout_secs: Some(3600),
        }],
        v6: vec![ActiveBan {
            ip: "2001:db8::9".parse().unwrap(),
            expires_secs: Some(600),
            timeout_secs: Some(3600),
        }],
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = tokio::spawn(run_periodic_snapshot_worker(
        executor,
        target(),
        state_path.clone(),
        Duration::from_millis(25),
        shutdown_rx,
    ));

    // Wait for at least one periodic tick to flush the state file.
    let mut found = false;
    for _ in 0..40 {
        if state_path.exists() {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        found,
        "expected periodic snapshot worker to create state.json"
    );

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .expect("periodic worker timed out on shutdown")
        .unwrap();

    let raw = std::fs::read_to_string(&state_path).unwrap();
    let parsed: StateFile = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed.version, STATE_FILE_VERSION);
    assert_eq!(parsed.bans.len(), 2);
}

#[tokio::test]
async fn restore_chunks_large_state_and_skips_loopback_allowlisted_and_expired() {
    let dir = tempdir().unwrap();
    let state_path = dir.path().join("state.json");

    let state = StateFile {
        version: STATE_FILE_VERSION,
        saved_at: 5_000,
        bans: vec![
            // Hardcoded loopback must always be skipped
            PersistedBan {
                ip: "127.0.0.1".parse().unwrap(),
                expires_at: 9_000,
            },
            PersistedBan {
                ip: "::1".parse().unwrap(),
                expires_at: 9_000,
            },
            // Configured allowlist CIDR must be skipped
            PersistedBan {
                ip: "192.168.1.50".parse().unwrap(),
                expires_at: 9_000,
            },
            // Already expired must be skipped
            PersistedBan {
                ip: "198.51.100.1".parse().unwrap(),
                expires_at: 5_500,
            },
            // Five valid active bans to be restored in chunks of 2 (2 + 2 + 1)
            PersistedBan {
                ip: "203.0.113.1".parse().unwrap(),
                expires_at: 6_100,
            },
            PersistedBan {
                ip: "203.0.113.2".parse().unwrap(),
                expires_at: 6_200,
            },
            PersistedBan {
                ip: "203.0.113.3".parse().unwrap(),
                expires_at: 6_300,
            },
            PersistedBan {
                ip: "203.0.113.4".parse().unwrap(),
                expires_at: 6_400,
            },
            PersistedBan {
                ip: "2001:db8::1".parse().unwrap(),
                expires_at: 6_500,
            },
        ],
    };
    write_state_file_atomic(&state_path, &state).unwrap();

    let allowlist = Allowlist::new(vec!["192.168.0.0/16".parse::<IpNet>().unwrap()]);
    let backend = ChunkRecordingBackend::default();

    let stats = restore_persisted_bans_at(&backend, &target(), &allowlist, &state_path, 2, 6_000)
        .await
        .unwrap();

    assert_eq!(stats.restored, 5);
    assert_eq!(stats.skipped_allowlisted, 3);
    assert_eq!(stats.skipped_expired, 1);

    let batches = backend.batches.lock().unwrap();
    assert_eq!(batches.len(), 3);
    assert_eq!(batches[0].len(), 2);
    assert_eq!(batches[1].len(), 2);
    assert_eq!(batches[2].len(), 1);
}

#[tokio::test]
async fn restore_rejects_corrupt_json_and_unsupported_version() {
    let dir = tempdir().unwrap();
    let allowlist = Allowlist::new(Vec::new());
    let backend = ChunkRecordingBackend::default();

    let corrupt_path = dir.path().join("corrupt.json");
    std::fs::write(&corrupt_path, "{not valid json").unwrap();
    let err = restore_persisted_bans_at(&backend, &target(), &allowlist, &corrupt_path, 128, 100)
        .await
        .unwrap_err();
    assert!(matches!(err, PersistenceError::Json { .. }));

    let future_version_path = dir.path().join("future.json");
    std::fs::write(
        &future_version_path,
        r#"{"version": 99, "saved_at": 100, "bans": []}"#,
    )
    .unwrap();
    let err = restore_persisted_bans_at(
        &backend,
        &target(),
        &allowlist,
        &future_version_path,
        128,
        100,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        PersistenceError::UnsupportedVersion { version: 99, .. }
    ));
}
