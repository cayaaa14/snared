use std::collections::BTreeMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::allowlist::{normalize_ip, Allowlist};
use crate::nft::{BanEntry, FirewallBackend, NftError, NftExecutor, NftTarget};

/// Current on-disk JSON state schema version.
pub const STATE_FILE_VERSION: u32 = 1;

/// A single persisted ban entry stored in the state file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedBan {
    pub ip: IpAddr,
    /// Unix timestamp (seconds since `UNIX_EPOCH`) when this ban expires.
    pub expires_at: u64,
}

/// On-disk JSON representation of persisted `nftables` bans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFile {
    pub version: u32,
    /// Unix timestamp (seconds since `UNIX_EPOCH`) when this snapshot was saved.
    pub saved_at: u64,
    pub bans: Vec<PersistedBan>,
}

/// Summary of a completed snapshot operation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotStats {
    pub saved: usize,
    pub skipped_no_expiry: usize,
}

/// Summary of a completed startup restore operation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RestoreStats {
    pub restored: usize,
    pub skipped_expired: usize,
    pub skipped_allowlisted: usize,
    pub state_file_missing: bool,
}

/// Errors that can occur while saving or restoring persisted ban state.
#[derive(Debug)]
pub enum PersistenceError {
    Io {
        path: PathBuf,
        source: io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    UnsupportedVersion {
        path: PathBuf,
        version: u32,
    },
    Nft(NftError),
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "persistence I/O error at '{}': {source}", path.display())
            }
            Self::Json { path, source } => {
                write!(
                    f,
                    "invalid persistence JSON in '{}': {source}",
                    path.display()
                )
            }
            Self::UnsupportedVersion { path, version } => write!(
                f,
                "unsupported state file version {version} in '{}' (expected {STATE_FILE_VERSION})",
                path.display()
            ),
            Self::Nft(err) => write!(f, "nftables error during persistence operation: {err}"),
        }
    }
}

impl std::error::Error for PersistenceError {}

impl From<NftError> for PersistenceError {
    fn from(err: NftError) -> Self {
        Self::Nft(err)
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Queries active dual-stack bans from `nftables` via `executor` and atomically
/// persists them to `state_path`.
pub async fn snapshot_active_bans<E: NftExecutor + ?Sized>(
    executor: &E,
    target: &NftTarget,
    state_path: &Path,
) -> Result<SnapshotStats, PersistenceError> {
    snapshot_active_bans_at(executor, target, state_path, unix_now_secs()).await
}

/// Deterministic variant of [`snapshot_active_bans`] using an explicit Unix timestamp.
pub async fn snapshot_active_bans_at<E: NftExecutor + ?Sized>(
    executor: &E,
    target: &NftTarget,
    state_path: &Path,
    now_secs: u64,
) -> Result<SnapshotStats, PersistenceError> {
    let mut active = executor.list_set(&target.table, &target.set_v4).await?;
    let active_v6 = executor.list_set(&target.table, &target.set_v6).await?;
    active.extend(active_v6);

    let mut deduped: BTreeMap<IpAddr, u64> = BTreeMap::new();
    let mut skipped_no_expiry = 0usize;

    for ban in active {
        let Some(remaining_secs) = ban.expires_secs.or(ban.timeout_secs).filter(|&s| s > 0) else {
            skipped_no_expiry += 1;
            continue;
        };
        let ip = normalize_ip(ban.ip);
        let expires_at = now_secs.saturating_add(remaining_secs);
        deduped
            .entry(ip)
            .and_modify(|cur| *cur = (*cur).max(expires_at))
            .or_insert(expires_at);
    }

    let bans: Vec<PersistedBan> = deduped
        .into_iter()
        .map(|(ip, expires_at)| PersistedBan { ip, expires_at })
        .collect();

    let state = StateFile {
        version: STATE_FILE_VERSION,
        saved_at: now_secs,
        bans,
    };

    write_state_file_atomic(state_path, &state)?;

    Ok(SnapshotStats {
        saved: state.bans.len(),
        skipped_no_expiry,
    })
}

/// Reads `state_path`, filters out expired and allowlisted entries, and restores
/// remaining bans into `nftables` in bounded batches via `backend`.
pub async fn restore_persisted_bans<B: FirewallBackend + ?Sized>(
    backend: &B,
    target: &NftTarget,
    allowlist: &Allowlist,
    state_path: &Path,
    batch_max_size: usize,
) -> Result<RestoreStats, PersistenceError> {
    restore_persisted_bans_at(
        backend,
        target,
        allowlist,
        state_path,
        batch_max_size,
        unix_now_secs(),
    )
    .await
}

/// Deterministic variant of [`restore_persisted_bans`] using an explicit Unix timestamp.
pub async fn restore_persisted_bans_at<B: FirewallBackend + ?Sized>(
    backend: &B,
    target: &NftTarget,
    allowlist: &Allowlist,
    state_path: &Path,
    batch_max_size: usize,
    now_secs: u64,
) -> Result<RestoreStats, PersistenceError> {
    let raw = match std::fs::read_to_string(state_path) {
        Ok(content) => content,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(RestoreStats {
                state_file_missing: true,
                ..RestoreStats::default()
            });
        }
        Err(source) => {
            return Err(PersistenceError::Io {
                path: state_path.to_path_buf(),
                source,
            });
        }
    };

    let state: StateFile = serde_json::from_str(&raw).map_err(|source| PersistenceError::Json {
        path: state_path.to_path_buf(),
        source,
    })?;

    if state.version != STATE_FILE_VERSION {
        return Err(PersistenceError::UnsupportedVersion {
            path: state_path.to_path_buf(),
            version: state.version,
        });
    }

    let mut stats = RestoreStats::default();
    let mut to_restore: BTreeMap<IpAddr, u64> = BTreeMap::new();

    for entry in state.bans {
        let ip = normalize_ip(entry.ip);
        if allowlist.is_allowed(ip) {
            stats.skipped_allowlisted += 1;
            continue;
        }
        if entry.expires_at <= now_secs {
            stats.skipped_expired += 1;
            continue;
        }
        let remaining_secs = entry.expires_at - now_secs;
        to_restore
            .entry(ip)
            .and_modify(|cur| *cur = (*cur).max(remaining_secs))
            .or_insert(remaining_secs);
    }

    let entries: Vec<BanEntry> = to_restore
        .into_iter()
        .map(|(ip, secs)| BanEntry {
            ip,
            ttl: Duration::from_secs(secs),
        })
        .collect();

    let chunk_size = batch_max_size.max(1);
    for chunk in entries.chunks(chunk_size) {
        backend.ban_batch(target, chunk).await?;
    }

    stats.restored = entries.len();
    Ok(stats)
}

/// Atomically writes `state` as pretty JSON to `path` via a sibling temp file + rename.
pub fn write_state_file_atomic(path: &Path, state: &StateFile) -> Result<(), PersistenceError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|source| PersistenceError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }

    let payload = serde_json::to_vec_pretty(state).map_err(|source| PersistenceError::Json {
        path: path.to_path_buf(),
        source,
    })?;

    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state.json"),
        std::process::id()
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o640))?;
        file.write_all(&payload)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(PersistenceError::Io {
            path: tmp_path,
            source,
        });
    }

    std::fs::rename(&tmp_path, path).map_err(|source| {
        let _ = std::fs::remove_file(&tmp_path);
        PersistenceError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}

/// Periodically snapshots active `nftables` bans to `state_path` until `shutdown_rx` fires.
pub async fn run_periodic_snapshot_worker<E: NftExecutor + ?Sized + 'static>(
    executor: Arc<E>,
    target: NftTarget,
    state_path: PathBuf,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the immediate first tick so startup restore completes before any periodic write.
    ticker.tick().await;

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                match snapshot_active_bans(executor.as_ref(), &target, &state_path).await {
                    Ok(stats) => {
                        debug!(
                            path = %state_path.display(),
                            saved = stats.saved,
                            skipped_no_expiry = stats.skipped_no_expiry,
                            "periodic ban state snapshot saved"
                        );
                    }
                    Err(err) => {
                        warn!(
                            path = %state_path.display(),
                            error = %err,
                            "periodic ban state snapshot failed"
                        );
                    }
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    info!("periodic snapshot worker shutting down");
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    use ipnet::IpNet;
    use tempfile::tempdir;

    use super::*;
    use crate::nft::ActiveBan;

    struct MockExecutor {
        v4: Vec<ActiveBan>,
        v6: Vec<ActiveBan>,
    }

    impl NftExecutor for MockExecutor {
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
            let result = if set == "blocked_v4" {
                self.v4.clone()
            } else {
                self.v6.clone()
            };
            Box::pin(async move { Ok(result) })
        }
    }

    #[derive(Default)]
    struct RecordingBackend {
        batches: Mutex<Vec<Vec<BanEntry>>>,
    }

    impl FirewallBackend for RecordingBackend {
        fn name(&self) -> &'static str {
            "recording"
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
    async fn snapshot_and_restore_preserves_remaining_ttl_and_filters_expired_and_allowlisted() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");

        let executor = MockExecutor {
            v4: vec![
                ActiveBan {
                    ip: "203.0.113.10".parse().unwrap(),
                    expires_secs: Some(600),
                    timeout_secs: Some(3600),
                },
                ActiveBan {
                    ip: "198.51.100.20".parse().unwrap(),
                    expires_secs: Some(120),
                    timeout_secs: Some(3600),
                },
                ActiveBan {
                    ip: "10.0.0.5".parse().unwrap(),
                    expires_secs: Some(900),
                    timeout_secs: Some(3600),
                },
                // Zero / missing expiry should be skipped during snapshot
                ActiveBan {
                    ip: "203.0.113.99".parse().unwrap(),
                    expires_secs: Some(0),
                    timeout_secs: None,
                },
            ],
            v6: vec![ActiveBan {
                ip: "2001:db8::42".parse().unwrap(),
                expires_secs: Some(1800),
                timeout_secs: Some(3600),
            }],
        };

        let snap = snapshot_active_bans_at(&executor, &target(), &state_path, 1_000)
            .await
            .unwrap();
        assert_eq!(snap.saved, 4);
        assert_eq!(snap.skipped_no_expiry, 1);

        // Simulate reboot taking 200 seconds (now = 1_200):
        // - 198.51.100.20 (expires_at = 1_120) is now expired -> skipped
        // - 10.0.0.5 now matches [allowlist] 10.0.0.0/8 -> skipped
        // - 203.0.113.10 (expires_at = 1_600) -> restored with 400s TTL
        // - 2001:db8::42 (expires_at = 2_800) -> restored with 1600s TTL
        let allowlist = Allowlist::new(vec!["10.0.0.0/8".parse::<IpNet>().unwrap()]);
        let backend = RecordingBackend::default();
        let restored =
            restore_persisted_bans_at(&backend, &target(), &allowlist, &state_path, 128, 1_200)
                .await
                .unwrap();

        assert!(!restored.state_file_missing);
        assert_eq!(restored.restored, 2);
        assert_eq!(restored.skipped_expired, 1);
        assert_eq!(restored.skipped_allowlisted, 1);

        let batches = backend.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(
            batches[0],
            vec![
                BanEntry {
                    ip: "203.0.113.10".parse().unwrap(),
                    ttl: Duration::from_secs(400),
                },
                BanEntry {
                    ip: "2001:db8::42".parse().unwrap(),
                    ttl: Duration::from_secs(1600),
                },
            ]
        );
    }

    #[tokio::test]
    async fn restore_returns_cleanly_when_state_file_does_not_exist() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("missing-state.json");
        let allowlist = Allowlist::new(Vec::new());
        let backend = RecordingBackend::default();

        let stats =
            restore_persisted_bans_at(&backend, &target(), &allowlist, &state_path, 128, 100)
                .await
                .unwrap();
        assert!(stats.state_file_missing);
        assert_eq!(stats.restored, 0);
        assert!(backend.batches.lock().unwrap().is_empty());
    }
}
