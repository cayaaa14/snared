//! Burst-load benchmark comparing `NftCliBackend` (subprocess spawning) vs
//! `NetlinkBackend` (binary Netlink batch serialization + socket syscall round-trip).
//!
//! Run with:
//!   cargo run --release --example bench_backends

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use snared::netlink::{
    check_netlink_acks, encode_nlmsg_ack, parse_netlink_acks, NetlinkBackend, NetlinkBatch,
    NetlinkTransport,
};
use snared::nft::{BanEntry, FirewallBackend, NftCliBackend, NftError, NftTarget};

const BATCHES: usize = 50;
const ENTRIES_PER_BATCH: usize = 128;

fn rusage_cpu_us() -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let mut children: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe {
        libc::getrusage(libc::RUSAGE_SELF, &mut usage);
        libc::getrusage(libc::RUSAGE_CHILDREN, &mut children);
    }
    let to_us = |tv: libc::timeval| -> u64 { (tv.tv_sec as u64) * 1_000_000 + (tv.tv_usec as u64) };
    to_us(usage.ru_utime)
        + to_us(usage.ru_stime)
        + to_us(children.ru_utime)
        + to_us(children.ru_stime)
}

/// Socketpair-backed transport that exercises real kernel socket syscalls (`write`/`read`)
/// and full binary Netlink ACK parsing without requiring `CAP_NET_ADMIN` in unprivileged CI.
struct SocketpairNetlinkTransport {
    client: Mutex<UnixStream>,
}

impl SocketpairNetlinkTransport {
    fn spawn() -> Self {
        let (client, mut server) = UnixStream::pair().expect("socketpair failed");
        std::thread::spawn(move || {
            let mut len_buf = [0u8; 4];
            let mut payload = Vec::with_capacity(16 * 1024);
            while server.read_exact(&mut len_buf).is_ok() {
                let len = u32::from_ne_bytes(len_buf) as usize;
                payload.resize(len, 0);
                if server.read_exact(&mut payload).is_err() {
                    break;
                }
                // Reply with two NLMSG_ERROR ACKs (seq 2 for v4, seq 3 for v6)
                let mut acks = encode_nlmsg_ack(2, 0);
                acks.extend_from_slice(&encode_nlmsg_ack(3, 0));
                let ack_len = (acks.len() as u32).to_ne_bytes();
                if server.write_all(&ack_len).is_err() || server.write_all(&acks).is_err() {
                    break;
                }
            }
        });
        Self {
            client: Mutex::new(client),
        }
    }
}

impl NetlinkTransport for SocketpairNetlinkTransport {
    fn send_batch(&self, batch: &NetlinkBatch) -> Result<(), NftError> {
        let mut sock = self.client.lock().unwrap();
        let len_bytes = (batch.bytes.len() as u32).to_ne_bytes();
        sock.write_all(&len_bytes)
            .and_then(|_| sock.write_all(&batch.bytes))
            .map_err(|e| NftError::Netlink(e.to_string()))?;

        let mut ack_len_buf = [0u8; 4];
        sock.read_exact(&mut ack_len_buf)
            .map_err(|e| NftError::Netlink(e.to_string()))?;
        let ack_len = u32::from_ne_bytes(ack_len_buf) as usize;
        let mut ack_buf = vec![0u8; ack_len];
        sock.read_exact(&mut ack_buf)
            .map_err(|e| NftError::Netlink(e.to_string()))?;

        let acks = parse_netlink_acks(&ack_buf)?;
        check_netlink_acks(&acks)
    }
}

fn make_burst_batch(batch_idx: usize) -> Vec<BanEntry> {
    let mut entries = Vec::with_capacity(ENTRIES_PER_BATCH);
    for i in 0..ENTRIES_PER_BATCH {
        let ip = if i % 2 == 0 {
            IpAddr::V4(Ipv4Addr::new(
                198,
                51,
                (batch_idx % 250) as u8,
                (i % 250 + 1) as u8,
            ))
        } else {
            IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0x0db8,
                batch_idx as u16,
                0,
                0,
                0,
                0,
                (i + 1) as u16,
            ))
        };
        entries.push(BanEntry {
            ip,
            ttl: Duration::from_secs(3600),
        });
    }
    entries
}

fn summarize(label: &str, mut samples_us: Vec<u128>, cpu_us: u64, wall: Duration) {
    samples_us.sort_unstable();
    let n = samples_us.len();
    let avg = samples_us.iter().sum::<u128>() / (n as u128);
    let p50 = samples_us[n / 2];
    let p95 = samples_us[(n * 95) / 100];
    let p99 = samples_us[(n * 99) / 100];
    let total_entries = BATCHES * ENTRIES_PER_BATCH;
    let throughput = (total_entries as f64) / wall.as_secs_f64();
    println!(
        "{label:<16} | avg={avg:>5} us | p50={p50:>5} us | p95={p95:>5} us | p99={p99:>5} us | cpu={cpu_us:>7} us | throughput={throughput:>9.0} bans/s"
    );
}

#[tokio::main]
async fn main() {
    let target = NftTarget {
        table: "snared".to_string(),
        chain: "input".to_string(),
        set_v4: "blocked_v4".to_string(),
        set_v6: "blocked_v6".to_string(),
    };
    let batches: Vec<Vec<BanEntry>> = (0..BATCHES).map(make_burst_batch).collect();

    // 1. CLI backend with a minimal no-op /bin/sh wrapper simulating `nft -f -` spawn+pipe cost
    let tmp = tempfile::TempDir::new().unwrap();
    let fake_nft = tmp.path().join("fake-nft.sh");
    std::fs::write(&fake_nft, "#!/bin/sh\ncat > /dev/null\n").unwrap();
    std::fs::set_permissions(&fake_nft, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cli_backend = NftCliBackend::new(fake_nft, Duration::from_secs(5));

    // Warmup
    cli_backend.ban_batch(&target, &batches[0]).await.unwrap();

    let cpu_start = rusage_cpu_us();
    let wall_start = Instant::now();
    let mut cli_samples = Vec::with_capacity(BATCHES);
    for batch in &batches {
        let t0 = Instant::now();
        cli_backend.ban_batch(&target, batch).await.unwrap();
        cli_samples.push(t0.elapsed().as_micros());
    }
    let cli_wall = wall_start.elapsed();
    let cli_cpu = rusage_cpu_us().saturating_sub(cpu_start);

    // 2. Netlink backend with kernel socketpair round-trip
    let nl_backend = NetlinkBackend::with_transport(Arc::new(SocketpairNetlinkTransport::spawn()));
    nl_backend.ban_batch(&target, &batches[0]).await.unwrap();

    let cpu_start = rusage_cpu_us();
    let wall_start = Instant::now();
    let mut nl_samples = Vec::with_capacity(BATCHES);
    for batch in &batches {
        let t0 = Instant::now();
        nl_backend.ban_batch(&target, batch).await.unwrap();
        nl_samples.push(t0.elapsed().as_micros());
    }
    let nl_wall = wall_start.elapsed();
    let nl_cpu = rusage_cpu_us().saturating_sub(cpu_start);

    println!(
        "Burst benchmark: {} batches x {} dual-stack entries ({} total bans)",
        BATCHES,
        ENTRIES_PER_BATCH,
        BATCHES * ENTRIES_PER_BATCH
    );
    summarize("NftCliBackend", cli_samples, cli_cpu, cli_wall);
    summarize("NetlinkBackend", nl_samples, nl_cpu, nl_wall);
}
