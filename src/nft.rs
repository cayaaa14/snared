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

/// Target `nftables` `inet` table and dual-stack timeout set names.
#[derive(Debug, Clone)]
pub struct NftTarget {
    pub table: String,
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
    use super::*;

    fn target() -> NftTarget {
        NftTarget {
            table: "snared".to_string(),
            set_v4: "blocked_v4".to_string(),
            set_v6: "blocked_v6".to_string(),
        }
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
