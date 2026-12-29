use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// A single validated IP ban entry queued for enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanEntry {
    pub ip: IpAddr,
    pub ttl: Duration,
}

/// An active ban read from an `nftables` set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActiveBan {
    pub ip: IpAddr,
    /// Remaining TTL in seconds (`None` if the element has no expiration).
    pub expires_secs: Option<u64>,
    /// Original configured timeout in seconds, if reported by `nft`.
    pub timeout_secs: Option<u64>,
}

/// Target `nftables` `inet` table, hook chain, and dual-stack timeout set names.
#[derive(Debug, Clone)]
pub struct NftTarget {
    pub table: String,
    pub chain: String,
    pub set_v4: String,
    pub set_v6: String,
}

impl NftTarget {
    pub fn set_for_ip(&self, ip: IpAddr) -> &str {
        match ip {
            IpAddr::V4(_) => &self.set_v4,
            IpAddr::V6(_) => &self.set_v6,
        }
    }
}

/// Error returned when executing a firewall transaction fails.
#[derive(Debug)]
pub enum NftError {
    Spawn(std::io::Error),
    WriteStdin(std::io::Error),
    Timeout(Duration),
    CommandFailed { status: Option<i32>, stderr: String },
    ParseError(String),
    Netlink(String),
    NetlinkErrno { code: i32, message: String },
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
            Self::ParseError(msg) => write!(f, "failed to parse nft JSON output: {msg}"),
            Self::Netlink(msg) => write!(f, "netlink error: {msg}"),
            Self::NetlinkErrno { code, message } => {
                write!(f, "netlink kernel error (errno {code}): {message}")
            }
        }
    }
}

impl std::error::Error for NftError {}

/// High-level firewall backend abstraction implemented by both `NftCliBackend`
/// (subprocess `nft -f -`) and `NetlinkBackend` (direct Linux `AF_NETLINK` syscalls).
pub trait FirewallBackend: Send + Sync {
    /// Human-readable backend name for logging (e.g. `"cli"`, `"netlink"`).
    fn name(&self) -> &'static str;

    /// Idempotently creates the `inet` table, dual-stack timeout sets, hook chain,
    /// and drop rules while preserving existing banned set elements.
    fn bootstrap<'a>(
        &'a self,
        target: &'a NftTarget,
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>>;

    /// Atomically inserts a dual-stack batch of IPv4/IPv6 elements with TTLs.
    fn ban_batch<'a>(
        &'a self,
        target: &'a NftTarget,
        entries: &'a [BanEntry],
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>>;

    /// Atomically deletes a dual-stack batch of IPv4/IPv6 elements.
    fn unban_batch<'a>(
        &'a self,
        target: &'a NftTarget,
        ips: &'a [IpAddr],
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>>;
}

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

/// Builds an atomic `nft -f -` script deleting a single IP from its matching set.
pub fn build_unban_script(target: &NftTarget, ip: IpAddr) -> String {
    let set_name = target.set_for_ip(ip);
    format!(
        "delete element inet {} {} {{ {ip} }}\n",
        target.table, set_name
    )
}

/// Builds an atomic `nft -f -` script deleting IPv4 and/or IPv6 elements from their sets.
pub fn build_unban_batch_script(target: &NftTarget, ips: &[IpAddr]) -> Option<String> {
    let mut v4: BTreeSet<Ipv4Addr> = BTreeSet::new();
    let mut v6: BTreeSet<Ipv6Addr> = BTreeSet::new();

    for &ip in ips {
        match ip {
            IpAddr::V4(addr) => {
                v4.insert(addr);
            }
            IpAddr::V6(addr) => {
                v6.insert(addr);
            }
        }
    }

    if v4.is_empty() && v6.is_empty() {
        return None;
    }

    let mut script = String::new();

    if !v4.is_empty() {
        script.push_str(&format!(
            "delete element inet {} {} {{ ",
            target.table, target.set_v4
        ));
        for (idx, addr) in v4.iter().enumerate() {
            if idx > 0 {
                script.push_str(", ");
            }
            script.push_str(&addr.to_string());
        }
        script.push_str(" }\n");
    }

    if !v6.is_empty() {
        script.push_str(&format!(
            "delete element inet {} {} {{ ",
            target.table, target.set_v6
        ));
        for (idx, addr) in v6.iter().enumerate() {
            if idx > 0 {
                script.push_str(", ");
            }
            script.push_str(&addr.to_string());
        }
        script.push_str(" }\n");
    }

    Some(script)
}

/// Parses `nft -j list set inet <table> <set>` JSON output into active ban entries.
pub fn parse_nft_set_json(raw_json: &str) -> Result<Vec<ActiveBan>, NftError> {
    let root: Value =
        serde_json::from_str(raw_json).map_err(|err| NftError::ParseError(err.to_string()))?;

    let items = root
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| NftError::ParseError("missing top-level 'nftables' array".to_string()))?;

    let mut bans = Vec::new();
    for item in items {
        let Some(set_obj) = item.get("set") else {
            continue;
        };
        let Some(elems) = set_obj.get("elem").and_then(Value::as_array) else {
            continue;
        };

        for elem in elems {
            if let Some(ip_str) = elem.as_str() {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    bans.push(ActiveBan {
                        ip,
                        expires_secs: None,
                        timeout_secs: None,
                    });
                }
            } else if let Some(inner) = elem.get("elem") {
                let Some(val_str) = inner.get("val").and_then(Value::as_str) else {
                    continue;
                };
                if let Ok(ip) = val_str.parse::<IpAddr>() {
                    let expires_secs = inner.get("expires").and_then(json_secs);
                    let timeout_secs = inner.get("timeout").and_then(json_secs);
                    bans.push(ActiveBan {
                        ip,
                        expires_secs,
                        timeout_secs,
                    });
                }
            }
        }
    }

    Ok(bans)
}

fn json_secs(v: &Value) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        Some(u)
    } else {
        v.as_f64()
            .filter(|f| f.is_finite() && *f >= 0.0)
            .map(|f| f.ceil() as u64)
    }
}

/// Abstraction over executing `nft` transactions and queries.
pub trait NftExecutor: Send + Sync {
    fn apply<'a>(
        &'a self,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>>;

    fn list_set<'a>(
        &'a self,
        table: &'a str,
        set: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveBan>, NftError>> + Send + 'a>> {
        let _ = (table, set);
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// Executes atomic `nft -f -` transactions and `nft -j list set` queries via the `nft` CLI binary.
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

    fn list_set<'a>(
        &'a self,
        table: &'a str,
        set: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveBan>, NftError>> + Send + 'a>> {
        Box::pin(async move {
            let child = Command::new(&self.binary)
                .args(["-j", "list", "set", "inet", table, set])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .map_err(NftError::Spawn)?;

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

            let stdout = String::from_utf8_lossy(&output.stdout);
            parse_nft_set_json(&stdout)
        })
    }
}

/// Firewall backend that executes atomic `nft -f -` scripts via an `NftExecutor`.
#[derive(Debug, Clone)]
pub struct NftCliBackend<E = SubprocessNftExecutor> {
    executor: Arc<E>,
}

impl NftCliBackend<SubprocessNftExecutor> {
    pub fn new(binary: PathBuf, timeout: Duration) -> Self {
        Self {
            executor: Arc::new(SubprocessNftExecutor::new(binary, timeout)),
        }
    }
}

impl<E: NftExecutor> NftCliBackend<E> {
    pub fn with_executor(executor: Arc<E>) -> Self {
        Self { executor }
    }
}

impl<E: NftExecutor> FirewallBackend for NftCliBackend<E> {
    fn name(&self) -> &'static str {
        "cli"
    }

    fn bootstrap<'a>(
        &'a self,
        target: &'a NftTarget,
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        let script = build_bootstrap_script(target);
        Box::pin(async move { self.executor.apply(&script).await })
    }

    fn ban_batch<'a>(
        &'a self,
        target: &'a NftTarget,
        entries: &'a [BanEntry],
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        let script = build_nft_script(target, entries);
        Box::pin(async move {
            match script {
                Some(script) => self.executor.apply(&script).await,
                None => Ok(()),
            }
        })
    }

    fn unban_batch<'a>(
        &'a self,
        target: &'a NftTarget,
        ips: &'a [IpAddr],
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        let script = build_unban_batch_script(target, ips);
        Box::pin(async move {
            match script {
                Some(script) => self.executor.apply(&script).await,
                None => Ok(()),
            }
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
    fn builds_unban_script_for_v4_and_v6() {
        assert_eq!(
            build_unban_script(&target(), "203.0.113.10".parse().unwrap()),
            "delete element inet snared blocked_v4 { 203.0.113.10 }\n"
        );
        assert_eq!(
            build_unban_script(&target(), "2001:db8::1".parse().unwrap()),
            "delete element inet snared blocked_v6 { 2001:db8::1 }\n"
        );
    }

    #[test]
    fn builds_dual_stack_unban_batch_script() {
        let ips: Vec<IpAddr> = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "203.0.113.10".parse().unwrap(),
        ];
        let script = build_unban_batch_script(&target(), &ips).unwrap();
        assert_eq!(
            script,
            "delete element inet snared blocked_v4 { 203.0.113.10 }\n\
             delete element inet snared blocked_v6 { 2001:db8::1 }\n"
        );
        assert!(build_unban_batch_script(&target(), &[]).is_none());
    }

    #[test]
    fn parses_nft_json_set_with_timeout_and_plain_elements() {
        let sample = r#"{
            "nftables": [
                { "metainfo": { "version": "1.0.9", "json_schema_version": 1 } },
                {
                    "set": {
                        "family": "inet",
                        "name": "blocked_v4",
                        "table": "snared",
                        "type": "ipv4_addr",
                        "flags": ["timeout"],
                        "elem": [
                            { "elem": { "val": "203.0.113.10", "timeout": 3600, "expires": 3542 } },
                            { "elem": { "val": "198.51.100.7", "timeout": 900, "expires": 12.4 } },
                            "192.0.2.5"
                        ]
                    }
                }
            ]
        }"#;

        let bans = parse_nft_set_json(sample).unwrap();
        assert_eq!(bans.len(), 3);
        assert_eq!(bans[0].ip, "203.0.113.10".parse::<IpAddr>().unwrap());
        assert_eq!(bans[0].expires_secs, Some(3542));
        assert_eq!(bans[0].timeout_secs, Some(3600));
        assert_eq!(bans[1].ip, "198.51.100.7".parse::<IpAddr>().unwrap());
        assert_eq!(bans[1].expires_secs, Some(13));
        assert_eq!(bans[2].ip, "192.0.2.5".parse::<IpAddr>().unwrap());
        assert_eq!(bans[2].expires_secs, None);
    }

    #[test]
    fn returns_none_for_empty_batch() {
        assert!(build_nft_script(&target(), &[]).is_none());
    }
}
