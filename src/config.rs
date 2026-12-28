use std::env;
use std::path::PathBuf;
use std::time::Duration;

use ipnet::IpNet;

/// Runtime configuration for the core `snared` daemon.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Path to the Unix domain socket listener.
    pub socket_path: PathBuf,
    /// File mode bits applied to the Unix domain socket (default: `0o660`).
    pub socket_mode: u32,
    /// Default TTL for banned IPs in nftables sets.
    pub ban_ttl: Duration,
    /// Cooldown window for suppressing repeated ban signals for the same IP.
    pub dedupe_cooldown: Duration,
    /// Maximum number of IPs tracked in the in-memory deduplication cache.
    pub dedupe_max_entries: usize,
    /// Capacity of the bounded `mpsc` queue between the HTTP server and worker.
    pub channel_capacity: usize,
    /// Maximum number of ban entries flushed in a single `nft -f -` transaction.
    pub batch_max_size: usize,
    /// Maximum time to wait before flushing a partial batch.
    pub batch_flush_interval: Duration,
    /// Path or binary name for the `nft` executable.
    pub nft_binary: PathBuf,
    /// Timeout for each `nft -f -` subprocess invocation.
    pub nft_timeout: Duration,
    /// Name of the `inet` nftables table (default: `snared`).
    pub nft_table: String,
    /// Name of the IPv4 timeout set (default: `blocked_v4`).
    pub nft_set_v4: String,
    /// Name of the IPv6 timeout set (default: `blocked_v6`).
    pub nft_set_v6: String,
    /// Additional CIDR ranges exempt from banning (loopback is always allowed).
    pub allowlist: Vec<IpNet>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from("/run/snared/snared.sock"),
            socket_mode: 0o660,
            ban_ttl: Duration::from_secs(3600),
            dedupe_cooldown: Duration::from_secs(30),
            dedupe_max_entries: 100_000,
            channel_capacity: 4096,
            batch_max_size: 128,
            batch_flush_interval: Duration::from_millis(100),
            nft_binary: PathBuf::from("nft"),
            nft_timeout: Duration::from_secs(5),
            nft_table: "snared".to_string(),
            nft_set_v4: "blocked_v4".to_string(),
            nft_set_v6: "blocked_v6".to_string(),
            allowlist: Vec::new(),
        }
    }
}

impl DaemonConfig {
    /// Loads configuration overrides from `SNARED_*` environment variables.
    pub fn from_env() -> Result<Self, String> {
        let mut cfg = Self::default();

        if let Ok(val) = env::var("SNARED_SOCKET_PATH") {
            if !val.trim().is_empty() {
                cfg.socket_path = PathBuf::from(val);
            }
        }

        if let Ok(val) = env::var("SNARED_SOCKET_MODE") {
            let trimmed = val.trim().trim_start_matches("0o").trim_start_matches("0O");
            cfg.socket_mode = u32::from_str_radix(trimmed, 8)
                .map_err(|e| format!("invalid SNARED_SOCKET_MODE '{val}': {e}"))?;
        }

        if let Ok(val) = env::var("SNARED_BAN_TTL_SECS") {
            let secs = parse_nonzero_u64("SNARED_BAN_TTL_SECS", &val)?;
            cfg.ban_ttl = Duration::from_secs(secs);
        }

        if let Ok(val) = env::var("SNARED_DEDUPE_COOLDOWN_SECS") {
            let secs: u64 = val
                .trim()
                .parse()
                .map_err(|e| format!("invalid SNARED_DEDUPE_COOLDOWN_SECS '{val}': {e}"))?;
            cfg.dedupe_cooldown = Duration::from_secs(secs);
        }

        if let Ok(val) = env::var("SNARED_DEDUPE_MAX_ENTRIES") {
            cfg.dedupe_max_entries = parse_nonzero_usize("SNARED_DEDUPE_MAX_ENTRIES", &val)?;
        }

        if let Ok(val) = env::var("SNARED_CHANNEL_CAPACITY") {
            cfg.channel_capacity = parse_nonzero_usize("SNARED_CHANNEL_CAPACITY", &val)?;
        }

        if let Ok(val) = env::var("SNARED_BATCH_MAX_SIZE") {
            cfg.batch_max_size = parse_nonzero_usize("SNARED_BATCH_MAX_SIZE", &val)?;
        }

        if let Ok(val) = env::var("SNARED_BATCH_FLUSH_MS") {
            let ms = parse_nonzero_u64("SNARED_BATCH_FLUSH_MS", &val)?;
            cfg.batch_flush_interval = Duration::from_millis(ms);
        }

        if let Ok(val) = env::var("SNARED_NFT_BINARY") {
            if !val.trim().is_empty() {
                cfg.nft_binary = PathBuf::from(val);
            }
        }

        if let Ok(val) = env::var("SNARED_NFT_TIMEOUT_SECS") {
            let secs = parse_nonzero_u64("SNARED_NFT_TIMEOUT_SECS", &val)?;
            cfg.nft_timeout = Duration::from_secs(secs);
        }

        if let Ok(val) = env::var("SNARED_NFT_TABLE") {
            cfg.nft_table = validate_nft_identifier("SNARED_NFT_TABLE", &val)?;
        }

        if let Ok(val) = env::var("SNARED_NFT_SET_V4") {
            cfg.nft_set_v4 = validate_nft_identifier("SNARED_NFT_SET_V4", &val)?;
        }

        if let Ok(val) = env::var("SNARED_NFT_SET_V6") {
            cfg.nft_set_v6 = validate_nft_identifier("SNARED_NFT_SET_V6", &val)?;
        }

        if let Ok(val) = env::var("SNARED_ALLOWLIST") {
            cfg.allowlist = parse_allowlist(&val)?;
        }

        Ok(cfg)
    }
}

/// Parses a comma-separated list of CIDR ranges or single IPs into `Vec<IpNet>`.
pub fn parse_allowlist(raw: &str) -> Result<Vec<IpNet>, String> {
    let mut nets = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let net = match trimmed.parse::<IpNet>() {
            Ok(net) => net,
            Err(_) => {
                let ip = trimmed
                    .parse::<std::net::IpAddr>()
                    .map_err(|e| format!("invalid allowlist entry '{trimmed}': {e}"))?;
                IpNet::from(ip)
            }
        };
        nets.push(net);
    }
    Ok(nets)
}

/// Validates an nftables table or set identifier to prevent script injection.
pub fn validate_nft_identifier(field: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!(
            "invalid {field} '{value}': must be non-empty ASCII alphanumeric, '_' or '-'"
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_nonzero_u64(name: &str, raw: &str) -> Result<u64, String> {
    let val: u64 = raw
        .trim()
        .parse()
        .map_err(|e| format!("invalid {name} '{raw}': {e}"))?;
    if val == 0 {
        return Err(format!("{name} must be greater than 0"));
    }
    Ok(val)
}

fn parse_nonzero_usize(name: &str, raw: &str) -> Result<usize, String> {
    let val: usize = raw
        .trim()
        .parse()
        .map_err(|e| format!("invalid {name} '{raw}': {e}"))?;
    if val == 0 {
        return Err(format!("{name} must be greater than 0"));
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cidr_and_single_ip_allowlist() {
        let nets = parse_allowlist("10.0.0.0/8, 192.168.1.5, 2001:db8::/32").unwrap();
        assert_eq!(nets.len(), 3);
        assert_eq!(nets[0].to_string(), "10.0.0.0/8");
        assert_eq!(nets[1].to_string(), "192.168.1.5/32");
        assert_eq!(nets[2].to_string(), "2001:db8::/32");
    }

    #[test]
    fn rejects_invalid_nft_identifiers() {
        assert!(validate_nft_identifier("table", "snared").is_ok());
        assert!(validate_nft_identifier("set", "blocked_v4").is_ok());
        assert!(validate_nft_identifier("table", "snared; flush ruleset").is_err());
        assert!(validate_nft_identifier("table", "").is_err());
    }
}
