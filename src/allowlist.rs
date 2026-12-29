use std::net::IpAddr;

use ipnet::IpNet;

/// Normalizes IPv4-mapped IPv6 addresses (e.g. `::ffff:127.0.0.1`) to plain IPv4
/// so loopback and CIDR allowlist checks cannot be bypassed.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Checks whether an IP address is protected from banning.
///
/// Loopback ranges (`127.0.0.0/8` and `::1`, including IPv4-mapped loopback)
/// are always hardcoded as allowed to prevent self-lockout.
#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    cidrs: Vec<IpNet>,
}

impl Allowlist {
    pub fn new(cidrs: Vec<IpNet>) -> Self {
        Self { cidrs }
    }

    /// Returns `true` if the IP (after normalization) is a loopback address.
    pub fn is_loopback(ip: IpAddr) -> bool {
        normalize_ip(ip).is_loopback()
    }

    /// Returns `true` if the IP matches any configured CIDR entry.
    pub fn is_cidr_allowed(&self, ip: IpAddr) -> bool {
        let normalized = normalize_ip(ip);
        self.cidrs.iter().any(|net| net.contains(&normalized))
    }

    /// Returns `true` if the IP is loopback or matches any configured CIDR entry.
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        let normalized = normalize_ip(ip);
        if normalized.is_loopback() {
            return true;
        }
        self.cidrs.iter().any(|net| net.contains(&normalized))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardcoded_loopback_protection() {
        let allowlist = Allowlist::default();
        assert!(allowlist.is_allowed("127.0.0.1".parse().unwrap()));
        assert!(allowlist.is_allowed("127.255.255.254".parse().unwrap()));
        assert!(allowlist.is_allowed("::1".parse().unwrap()));
        assert!(allowlist.is_allowed("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!allowlist.is_allowed("203.0.113.10".parse().unwrap()));
        assert!(!allowlist.is_allowed("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn configurable_cidr_allowlist() {
        let allowlist = Allowlist::new(vec![
            "10.0.0.0/8".parse().unwrap(),
            "2001:db8:cafe::/48".parse().unwrap(),
        ]);

        assert!(allowlist.is_allowed("10.42.0.1".parse().unwrap()));
        assert!(allowlist.is_allowed("::ffff:10.42.0.1".parse().unwrap()));
        assert!(allowlist.is_allowed("2001:db8:cafe::99".parse().unwrap()));
        assert!(!allowlist.is_allowed("198.51.100.7".parse().unwrap()));
        assert!(!allowlist.is_allowed("2001:db8:dead::1".parse().unwrap()));
    }
}
