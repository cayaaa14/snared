use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// A single validated IP ban entry queued for enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanEntry {
    pub ip: IpAddr,
    pub ttl: Duration,
}

/// Target `nftables` `inet` table, hook chain, and dual-stack timeout set names.
#[derive(Debug, Clone)]
pub struct NftTarget {
    pub table: String,
    pub chain: String,
    pub set_v4: String,
    pub set_v6: String,
}

/// Error returned when executing an `nft -f -` transaction fails.
#[derive(Debug)]
pub enum NftError {
    Spawn(std::io::Error),
    WriteStdin(std::io::Error),
    Timeout(Duration),
    CommandFailed { status: Option<i32>, stderr: String },
}

impl fmt::Display for NftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(err) => write!(f, "failed to spawn nft process: {err}"),
            Self::WriteStdin(err) => write!(f, "failed to write script to nft stdin: {err}"),
            Self::Timeout(dur) => write!(f, "nft transaction timed out after {dur:?}"),
            Self::CommandFailed { status, stderr } => {
                write!(f, "nft exited with status {status:?}: {}", stderr.trim())
            }
        }
    }
}

impl std::error::Error for NftError {}

/// Builds an atomic, idempotent `nft -f -` bootstrap script that creates the
/// dual-stack `inet` table, `blocked_v4`/`blocked_v6` timeout sets, and `input`
/// filter chain with drop rules.
///
/// Only the `snared` hook chain rules are flushed inside the atomic transaction
/// so repeated daemon restarts never duplicate drop rules while preserving all
/// existing banned elements and remaining timeouts in `set_v4` and `set_v6`.
pub fn build_bootstrap_script(target: &NftTarget) -> String {
    format!(
        "add table inet {table}\n\
         add set inet {table} {set_v4} {{ type ipv4_addr; flags timeout; }}\n\
         add set inet {table} {set_v6} {{ type ipv6_addr; flags timeout; }}\n\
         add chain inet {table} {chain} {{ type filter hook input priority -10; policy accept; }}\n\
         flush chain inet {table} {chain}\n\
         add rule inet {table} {chain} ip saddr @{set_v4} drop comment \"snared-drop-v4\"\n\
         add rule inet {table} {chain} ip6 saddr @{set_v6} drop comment \"snared-drop-v6\"\n",
        table = target.table,
        chain = target.chain,
        set_v4 = target.set_v4,
        set_v6 = target.set_v6,
    )
}

/// Executes the idempotent `nftables` bootstrap script via `executor`.
pub async fn bootstrap_nftables<E: NftExecutor + ?Sized>(
    executor: &E,
    target: &NftTarget,
) -> Result<(), NftError> {
    let script = build_bootstrap_script(target);
    executor.apply(&script).await
}

/// Builds an atomic `nft -f -` script adding IPv4 and/or IPv6 elements with TTLs.
///
/// Duplicate IPs within the batch are collapsed, keeping the longest TTL.
pub fn build_nft_script(target: &NftTarget, entries: &[BanEntry]) -> Option<String> {
    let mut v4: BTreeMap<Ipv4Addr, u64> = BTreeMap::new();
    let mut v6: BTreeMap<Ipv6Addr, u64> = BTreeMap::new();

    for entry in entries {
        let ttl_secs = entry.ttl.as_secs().max(1);
        match entry.ip {
            IpAddr::V4(addr) => {
                v4.entry(addr)
                    .and_modify(|cur| *cur = (*cur).max(ttl_secs))
                    .or_insert(ttl_secs);
            }
            IpAddr::V6(addr) => {
                v6.entry(addr)
                    .and_modify(|cur| *cur = (*cur).max(ttl_secs))
                    .or_insert(ttl_secs);
            }
        }
    }

    if v4.is_empty() && v6.is_empty() {
        return None;
    }

    let mut script = String::new();

    if !v4.is_empty() {
        script.push_str(&format!(
            "add element inet {} {} {{ ",
            target.table, target.set_v4
        ));
        for (idx, (addr, ttl)) in v4.iter().enumerate() {
            if idx > 0 {
                script.push_str(", ");
            }
            script.push_str(&format!("{addr} timeout {ttl}s"));
        }
        script.push_str(" }\n");
    }

    if !v6.is_empty() {
        script.push_str(&format!(
            "add element inet {} {} {{ ",
            target.table, target.set_v6
        ));
        for (idx, (addr, ttl)) in v6.iter().enumerate() {
            if idx > 0 {
                script.push_str(", ");
            }
            script.push_str(&format!("{addr} timeout {ttl}s"));
        }
        script.push_str(" }\n");
    }

    Some(script)
}

/// Abstraction over executing an atomic `nft -f -` script.
pub trait NftExecutor: Send + Sync {
    fn apply<'a>(
        &'a self,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>>;
}

/// Executes atomic `nft -f -` transactions by spawning the `nft` CLI binary.
#[derive(Debug, Clone)]
pub struct SubprocessNftExecutor {
    binary: PathBuf,
    timeout: Duration,
}

impl SubprocessNftExecutor {
    pub fn new(binary: PathBuf, timeout: Duration) -> Self {
        Self { binary, timeout }
    }
}

impl NftExecutor for SubprocessNftExecutor {
    fn apply<'a>(
        &'a self,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        Box::pin(async move {
            let mut child = Command::new(&self.binary)
                .args(["-f", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .map_err(NftError::Spawn)?;

            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(script.as_bytes())
                    .await
                    .map_err(NftError::WriteStdin)?;
                stdin.shutdown().await.map_err(NftError::WriteStdin)?;
            }

            let output = tokio::time::timeout(self.timeout, child.wait_with_output())
                .await
                .map_err(|_| NftError::Timeout(self.timeout))?
                .map_err(NftError::Spawn)?;

            if !output.status.success() {
                return Err(NftError::CommandFailed {
                    status: output.status.code(),
                    stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                });
            }

            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    fn target() -> NftTarget {
        NftTarget {
            table: "snared".to_string(),
            chain: "input".to_string(),
            set_v4: "blocked_v4".to_string(),
            set_v6: "blocked_v6".to_string(),
        }
    }

    #[test]
    fn builds_idempotent_bootstrap_script_preserving_existing_sets() {
        let script = build_bootstrap_script(&target());
        assert_eq!(
            script,
            "add table inet snared\n\
             add set inet snared blocked_v4 { type ipv4_addr; flags timeout; }\n\
             add set inet snared blocked_v6 { type ipv6_addr; flags timeout; }\n\
             add chain inet snared input { type filter hook input priority -10; policy accept; }\n\
             flush chain inet snared input\n\
             add rule inet snared input ip saddr @blocked_v4 drop comment \"snared-drop-v4\"\n\
             add rule inet snared input ip6 saddr @blocked_v6 drop comment \"snared-drop-v6\"\n"
        );
        // Must never flush the table or sets so existing banned elements survive restarts
        assert!(!script.contains("flush table"));
        assert!(!script.contains("flush set"));
        assert!(!script.contains("delete table"));
        assert!(!script.contains("delete set"));
    }

    #[tokio::test]
    async fn bootstrap_nftables_is_repeatable_across_restarts() {
        #[derive(Default)]
        struct Capture(Mutex<Vec<String>>);

        impl NftExecutor for Capture {
            fn apply<'a>(
                &'a self,
                script: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
                self.0.lock().unwrap().push(script.to_string());
                Box::pin(async { Ok(()) })
            }
        }

        let exec = Capture::default();
        bootstrap_nftables(&exec, &target()).await.unwrap();
        bootstrap_nftables(&exec, &target()).await.unwrap();

        let runs = exec.0.lock().unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0], runs[1]);
    }

    #[test]
    fn builds_dual_stack_atomic_script_and_deduplicates_max_ttl() {
        let entries = vec![
            BanEntry {
                ip: "203.0.113.10".parse().unwrap(),
                ttl: Duration::from_secs(600),
            },
            BanEntry {
                ip: "203.0.113.10".parse().unwrap(),
                ttl: Duration::from_secs(3600),
            },
            BanEntry {
                ip: "198.51.100.7".parse().unwrap(),
                ttl: Duration::from_secs(1800),
            },
            BanEntry {
                ip: "2001:db8::1".parse().unwrap(),
                ttl: Duration::from_secs(3600),
            },
        ];

        let script = build_nft_script(&target(), &entries).unwrap();
        assert_eq!(
            script,
            "add element inet snared blocked_v4 { 198.51.100.7 timeout 1800s, 203.0.113.10 timeout 3600s }\n\
             add element inet snared blocked_v6 { 2001:db8::1 timeout 3600s }\n"
        );
    }

    #[test]
    fn returns_none_for_empty_batch() {
        assert!(build_nft_script(&target(), &[]).is_none());
    }
}
