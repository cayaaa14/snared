use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use clap::Subcommand;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::allowlist::{normalize_ip, Allowlist};
use crate::config::DaemonConfig;
use crate::nft::{
    build_nft_script, build_unban_script, ActiveBan, BanEntry, NftError, NftExecutor, NftTarget,
};

/// Operator CLI subcommands exposed by the `snared` binary.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Command {
    /// Display currently banned IPv4 and IPv6 addresses with remaining TTL.
    List {
        /// Output active bans as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Manually insert an IP into the active nftables set.
    Ban {
        /// IPv4 or IPv6 address to ban.
        ip: IpAddr,
        /// Optional ban duration (e.g. 15m, 24h, 7d, or seconds). Defaults to daemon ban TTL.
        ttl: Option<String>,
        /// Allow banning a non-loopback IP that matches the configured CIDR allowlist.
        #[arg(long)]
        force: bool,
    },
    /// Immediately remove an IP from nftables and clear local daemon dedup/strike state.
    Unban {
        /// IPv4 or IPv6 address to unban.
        ip: IpAddr,
    },
    /// Report whether an IP is allowlisted, currently banned (with remaining TTL), or clean.
    Check {
        /// IPv4 or IPv6 address to inspect.
        ip: IpAddr,
    },
}

/// Result of attempting to clear an IP's local state on the running daemon over its Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateClearOutcome {
    Cleared,
    DaemonUnavailable,
}

/// Executes a CLI subcommand, writing operator output to `out` and warnings to `err`.
pub async fn run_subcommand<E: NftExecutor + ?Sized, WOut: Write, WErr: Write>(
    cmd: Command,
    config: &DaemonConfig,
    executor: &E,
    out: &mut WOut,
    err: &mut WErr,
) -> Result<(), String> {
    let target = NftTarget {
        table: config.nft_table.clone(),
        chain: config.nft_chain.clone(),
        set_v4: config.nft_set_v4.clone(),
        set_v6: config.nft_set_v6.clone(),
    };
    let allowlist = Allowlist::new(config.allowlist.clone());

    match cmd {
        Command::List { json } => {
            let mut bans = list_all_bans(executor, &target).await?;
            bans.sort_by_key(|b| b.ip);

            if json {
                let rendered = serde_json::to_string_pretty(&bans)
                    .map_err(|e| format!("failed to serialize JSON output: {e}"))?;
                writeln!(out, "{rendered}").map_err(|e| e.to_string())?;
                return Ok(());
            }

            if bans.is_empty() {
                writeln!(out, "No banned IPs.").map_err(|e| e.to_string())?;
                return Ok(());
            }

            writeln!(out, "{:<40} {:<6} REMAINING TTL", "IP", "FAMILY")
                .map_err(|e| e.to_string())?;
            for ban in bans {
                let family = match ban.ip {
                    IpAddr::V4(_) => "ipv4",
                    IpAddr::V6(_) => "ipv6",
                };
                let ttl = ban
                    .expires_secs
                    .map(format_duration_secs)
                    .unwrap_or_else(|| "permanent".to_string());
                writeln!(out, "{:<40} {:<6} {}", ban.ip, family, ttl).map_err(|e| e.to_string())?;
            }
            Ok(())
        }

        Command::Ban { ip, ttl, force } => {
            let ip = normalize_ip(ip);
            let duration = match ttl {
                Some(raw) => parse_ttl(&raw)?,
                None => config.ban_ttl,
            };

            if Allowlist::is_loopback(ip) {
                return Err(format!(
                    "refusing to ban loopback address {ip} (protected against self-lockout)"
                ));
            }

            if allowlist.is_cidr_allowed(ip) {
                if !force {
                    return Err(format!(
                        "refusing to ban allowlisted IP {ip}; pass --force to override"
                    ));
                }
                writeln!(
                    err,
                    "warning: banning allowlisted IP {ip} because --force was specified"
                )
                .map_err(|e| e.to_string())?;
            }

            let entry = BanEntry { ip, ttl: duration };
            let script = build_nft_script(&target, &[entry])
                .ok_or_else(|| "failed to build nft ban script".to_string())?;
            executor
                .apply(&script)
                .await
                .map_err(|e| format!("failed to ban {ip}: {e}"))?;

            writeln!(
                out,
                "Banned {ip} for {} (set inet {} {})",
                format_duration_secs(duration.as_secs().max(1)),
                target.table,
                target.set_for_ip(ip)
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        }

        Command::Unban { ip } => {
            let ip = normalize_ip(ip);
            let script = build_unban_script(&target, ip);
            let removed_from_nft = match executor.apply(&script).await {
                Ok(()) => true,
                Err(NftError::CommandFailed { stderr, .. })
                    if is_missing_element_error(&stderr) =>
                {
                    false
                }
                Err(e) => return Err(format!("failed to unban {ip}: {e}")),
            };

            let state_outcome = clear_daemon_state(&config.socket_path, ip).await?;

            match (removed_from_nft, state_outcome) {
                (true, StateClearOutcome::Cleared) => {
                    writeln!(
                        out,
                        "Unbanned {ip} (removed from nftables and cleared local state)"
                    )
                }
                (true, StateClearOutcome::DaemonUnavailable) => {
                    writeln!(
                        out,
                        "Unbanned {ip} (removed from nftables; daemon socket not reachable)"
                    )
                }
                (false, StateClearOutcome::Cleared) => {
                    writeln!(out, "{ip} was not in nftables; cleared local daemon state")
                }
                (false, StateClearOutcome::DaemonUnavailable) => {
                    writeln!(
                        out,
                        "{ip} was not in nftables (daemon socket not reachable)"
                    )
                }
            }
            .map_err(|e| e.to_string())?;
            Ok(())
        }

        Command::Check { ip } => {
            let ip = normalize_ip(ip);
            let is_loopback = Allowlist::is_loopback(ip);
            let is_cidr = allowlist.is_cidr_allowed(ip);

            let set_name = target.set_for_ip(ip);
            let active = executor
                .list_set(&target.table, set_name)
                .await
                .map_err(|e| format!("failed to query nftables set {set_name}: {e}"))?
                .into_iter()
                .find(|entry| normalize_ip(entry.ip) == ip);

            if is_loopback || is_cidr {
                let reason = if is_loopback { "loopback" } else { "cidr" };
                if let Some(ban) = active {
                    let ttl = ban
                        .expires_secs
                        .map(|s| format!("expires in {}", format_duration_secs(s)))
                        .unwrap_or_else(|| "no timeout".to_string());
                    writeln!(out, "{ip}: allowlisted ({reason}; also in nftables: {ttl})")
                        .map_err(|e| e.to_string())?;
                } else {
                    writeln!(out, "{ip}: allowlisted ({reason})").map_err(|e| e.to_string())?;
                }
                return Ok(());
            }

            if let Some(ban) = active {
                let ttl = ban
                    .expires_secs
                    .map(|s| format!("expires in {}", format_duration_secs(s)))
                    .unwrap_or_else(|| "no timeout".to_string());
                writeln!(out, "{ip}: banned ({ttl})").map_err(|e| e.to_string())?;
            } else {
                writeln!(out, "{ip}: clean").map_err(|e| e.to_string())?;
            }
            Ok(())
        }
    }
}

async fn list_all_bans<E: NftExecutor + ?Sized>(
    executor: &E,
    target: &NftTarget,
) -> Result<Vec<ActiveBan>, String> {
    let mut all = executor
        .list_set(&target.table, &target.set_v4)
        .await
        .map_err(|e| format!("failed to list IPv4 set '{}': {e}", target.set_v4))?;
    let v6 = executor
        .list_set(&target.table, &target.set_v6)
        .await
        .map_err(|e| format!("failed to list IPv6 set '{}': {e}", target.set_v6))?;
    all.extend(v6);
    Ok(all)
}

fn is_missing_element_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such file or directory") || lower.contains("element does not exist")
}

/// Sends `DELETE /v1/state/{ip}` to the running daemon over its Unix domain socket.
pub async fn clear_daemon_state(
    socket_path: &Path,
    ip: IpAddr,
) -> Result<StateClearOutcome, String> {
    let mut stream = match UnixStream::connect(socket_path).await {
        Ok(stream) => stream,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(StateClearOutcome::DaemonUnavailable);
        }
        Err(err) => {
            return Err(format!(
                "failed to connect to daemon socket '{}': {err}",
                socket_path.display()
            ));
        }
    };

    let request =
        format!("DELETE /v1/state/{ip} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("failed to send state-clear request: {e}"))?;
    stream
        .shutdown()
        .await
        .map_err(|e| format!("failed to flush state-clear request: {e}"))?;

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .map_err(|e| format!("failed to read daemon response: {e}"))?;

    let status_line = String::from_utf8_lossy(&resp)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    if status_line.contains(" 204 ") || status_line.contains(" 200 ") {
        Ok(StateClearOutcome::Cleared)
    } else {
        Err(format!(
            "unexpected response from daemon while clearing state: '{status_line}'"
        ))
    }
}

/// Parses a CLI TTL argument such as `"15m"`, `"24h"`, `"7d"`, `"1h30m"`, or raw seconds `"3600"`.
pub fn parse_ttl(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("TTL must not be empty".to_string());
    }

    if s.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = s
            .parse()
            .map_err(|_| format!("invalid TTL '{raw}': integer overflow"))?;
        if secs == 0 {
            return Err("TTL must be at least 1s".to_string());
        }
        return Ok(Duration::from_secs(secs));
    }

    let bytes = s.as_bytes();
    let mut i = 0;
    let mut total_secs: u64 = 0;

    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(format!(
                "invalid TTL '{raw}': expected integer followed by unit (s, m, h, d, w)"
            ));
        }
        let value: u64 = s[num_start..i]
            .parse()
            .map_err(|_| format!("invalid TTL '{raw}': integer overflow"))?;

        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let multiplier: u64 = match &s[unit_start..i] {
            "s" => 1,
            "m" => 60,
            "h" => 3_600,
            "d" => 86_400,
            "w" => 604_800,
            unit => {
                return Err(format!(
                    "invalid TTL '{raw}': unsupported unit '{unit}' (expected s, m, h, d, w)"
                ));
            }
        };

        let part = value
            .checked_mul(multiplier)
            .ok_or_else(|| format!("invalid TTL '{raw}': duration overflow"))?;
        total_secs = total_secs
            .checked_add(part)
            .ok_or_else(|| format!("invalid TTL '{raw}': duration overflow"))?;
    }

    if total_secs == 0 {
        return Err("TTL must be at least 1s".to_string());
    }

    Ok(Duration::from_secs(total_secs))
}

/// Formats a duration in seconds into a concise human-readable string (e.g. `1h2m3s`).
pub fn format_duration_secs(mut secs: u64) -> String {
    if secs == 0 {
        return "0s".to_string();
    }
    let days = secs / 86_400;
    secs %= 86_400;
    let hours = secs / 3_600;
    secs %= 3_600;
    let mins = secs / 60;
    secs %= 60;

    let mut out = String::new();
    if days > 0 {
        out.push_str(&format!("{days}d"));
    }
    if hours > 0 {
        out.push_str(&format!("{hours}h"));
    }
    if mins > 0 {
        out.push_str(&format!("{mins}m"));
    }
    if secs > 0 {
        out.push_str(&format!("{secs}s"));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct FakeNft {
        applied: Mutex<Vec<String>>,
        v4: Mutex<Vec<ActiveBan>>,
        v6: Mutex<Vec<ActiveBan>>,
    }

    impl NftExecutor for FakeNft {
        fn apply<'a>(
            &'a self,
            script: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
            self.applied.lock().unwrap().push(script.to_string());
            Box::pin(async { Ok(()) })
        }

        fn list_set<'a>(
            &'a self,
            _table: &'a str,
            set: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveBan>, NftError>> + Send + 'a>> {
            let items = if set.contains("v6") {
                self.v6.lock().unwrap().clone()
            } else {
                self.v4.lock().unwrap().clone()
            };
            Box::pin(async move { Ok(items) })
        }
    }

    #[test]
    fn parses_ttl_formats_and_formats_remaining_duration() {
        assert_eq!(parse_ttl("3600").unwrap(), Duration::from_secs(3600));
        assert_eq!(parse_ttl("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_ttl("24h").unwrap(), Duration::from_secs(86_400));
        assert_eq!(parse_ttl("7d").unwrap(), Duration::from_secs(604_800));
        assert_eq!(parse_ttl("1h30m").unwrap(), Duration::from_secs(5400));
        assert!(parse_ttl("0s").is_err());
        assert!(parse_ttl("bad").is_err());

        assert_eq!(format_duration_secs(0), "0s");
        assert_eq!(format_duration_secs(3661), "1h1m1s");
        assert_eq!(format_duration_secs(90_000), "1d1h");
    }

    #[tokio::test]
    async fn ban_respects_loopback_and_allowlist_and_supports_force() {
        let cfg = DaemonConfig {
            allowlist: vec!["10.0.0.0/8".parse().unwrap()],
            ..Default::default()
        };
        let nft = FakeNft::default();
        let mut out = Vec::new();
        let mut err = Vec::new();

        // Loopback is always rejected even with --force
        let res = run_subcommand(
            Command::Ban {
                ip: "127.0.0.1".parse().unwrap(),
                ttl: Some("1h".to_string()),
                force: true,
            },
            &cfg,
            &nft,
            &mut out,
            &mut err,
        )
        .await;
        assert!(res.is_err());
        assert!(nft.applied.lock().unwrap().is_empty());

        // CIDR allowlist is rejected without --force
        let res = run_subcommand(
            Command::Ban {
                ip: "10.1.2.3".parse().unwrap(),
                ttl: Some("1h".to_string()),
                force: false,
            },
            &cfg,
            &nft,
            &mut out,
            &mut err,
        )
        .await;
        assert!(res.is_err());

        // CIDR allowlist succeeds with warning when --force is passed
        run_subcommand(
            Command::Ban {
                ip: "10.1.2.3".parse().unwrap(),
                ttl: Some("15m".to_string()),
                force: true,
            },
            &cfg,
            &nft,
            &mut out,
            &mut err,
        )
        .await
        .unwrap();
        assert!(String::from_utf8_lossy(&err).contains("warning: banning allowlisted IP"));
        assert!(nft.applied.lock().unwrap()[0].contains("10.1.2.3 timeout 900s"));
    }

    #[tokio::test]
    async fn check_reports_allowlisted_banned_and_clean() {
        let cfg = DaemonConfig {
            allowlist: vec!["10.0.0.0/8".parse().unwrap()],
            ..Default::default()
        };
        let nft = FakeNft::default();
        nft.v4.lock().unwrap().push(ActiveBan {
            ip: "203.0.113.10".parse().unwrap(),
            expires_secs: Some(125),
            timeout_secs: Some(3600),
        });

        let mut out = Vec::new();
        let mut err = Vec::new();
        run_subcommand(
            Command::Check {
                ip: "10.5.5.5".parse().unwrap(),
            },
            &cfg,
            &nft,
            &mut out,
            &mut err,
        )
        .await
        .unwrap();
        assert!(String::from_utf8_lossy(&out).contains("10.5.5.5: allowlisted (cidr)"));

        out.clear();
        run_subcommand(
            Command::Check {
                ip: "203.0.113.10".parse().unwrap(),
            },
            &cfg,
            &nft,
            &mut out,
            &mut err,
        )
        .await
        .unwrap();
        assert!(String::from_utf8_lossy(&out).contains("203.0.113.10: banned (expires in 2m5s)"));

        out.clear();
        run_subcommand(
            Command::Check {
                ip: "198.51.100.20".parse().unwrap(),
            },
            &cfg,
            &nft,
            &mut out,
            &mut err,
        )
        .await
        .unwrap();
        assert!(String::from_utf8_lossy(&out).contains("198.51.100.20: clean"));
    }
}
