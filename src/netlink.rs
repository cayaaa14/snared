use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use crate::nft::{BanEntry, FirewallBackend, NftError, NftTarget};

// Linux Netlink / nfnetlink / nf_tables UAPI constants
// Verified against <linux/netlink.h>, <linux/netfilter/nfnetlink.h>, <linux/netfilter/nf_tables.h>.
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_MIN_TYPE: u16 = 0x10;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_CREATE: u16 = 0x0400;

pub const NLA_F_NESTED: u16 = 1 << 15;

pub const NFNETLINK_V0: u8 = 0;
pub const NFNL_SUBSYS_NFTABLES: u16 = 10;
pub const NFNL_MSG_BATCH_BEGIN: u16 = NLMSG_MIN_TYPE;
pub const NFNL_MSG_BATCH_END: u16 = NLMSG_MIN_TYPE + 1;

pub const NFPROTO_UNSPEC: u8 = 0;
pub const NFPROTO_INET: u8 = 1;
pub const NFPROTO_IPV4: u8 = 2;
pub const NFPROTO_IPV6: u8 = 10;

pub const NF_DROP: u32 = 0;
pub const NF_ACCEPT: u32 = 1;
pub const NF_INET_LOCAL_IN: u32 = 1;

pub const NFT_MSG_NEWTABLE: u16 = 0;
pub const NFT_MSG_NEWCHAIN: u16 = 3;
pub const NFT_MSG_NEWRULE: u16 = 6;
pub const NFT_MSG_DELRULE: u16 = 8;
pub const NFT_MSG_NEWSET: u16 = 9;
pub const NFT_MSG_NEWSETELEM: u16 = 12;
pub const NFT_MSG_DELSETELEM: u16 = 14;

pub const NFTA_LIST_ELEM: u16 = 1;

pub const NFTA_TABLE_NAME: u16 = 1;

pub const NFTA_CHAIN_TABLE: u16 = 1;
pub const NFTA_CHAIN_NAME: u16 = 3;
pub const NFTA_CHAIN_HOOK: u16 = 4;
pub const NFTA_CHAIN_POLICY: u16 = 5;
pub const NFTA_CHAIN_TYPE: u16 = 7;

pub const NFTA_HOOK_HOOKNUM: u16 = 1;
pub const NFTA_HOOK_PRIORITY: u16 = 2;

pub const NFTA_RULE_TABLE: u16 = 1;
pub const NFTA_RULE_CHAIN: u16 = 2;
pub const NFTA_RULE_EXPRESSIONS: u16 = 4;

pub const NFTA_SET_TABLE: u16 = 1;
pub const NFTA_SET_NAME: u16 = 2;
pub const NFTA_SET_FLAGS: u16 = 3;
pub const NFTA_SET_KEY_TYPE: u16 = 4;
pub const NFTA_SET_KEY_LEN: u16 = 5;
pub const NFTA_SET_ID: u16 = 10;

pub const NFT_SET_TIMEOUT: u32 = 0x10;
// nftables datatype IDs for ipv4_addr and ipv6_addr
pub const NFT_TYPE_IPV4_ADDR: u32 = 7;
pub const NFT_TYPE_IPV6_ADDR: u32 = 8;

pub const NFTA_SET_ELEM_KEY: u16 = 1;
pub const NFTA_SET_ELEM_TIMEOUT: u16 = 4;

pub const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
pub const NFTA_SET_ELEM_LIST_SET: u16 = 2;
pub const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;

pub const NFTA_DATA_VALUE: u16 = 1;
pub const NFTA_DATA_VERDICT: u16 = 2;

pub const NFTA_EXPR_NAME: u16 = 1;
pub const NFTA_EXPR_DATA: u16 = 2;

pub const NFTA_META_DREG: u16 = 1;
pub const NFTA_META_KEY: u16 = 2;
pub const NFT_META_NFPROTO: u32 = 15;

pub const NFTA_CMP_SREG: u16 = 1;
pub const NFTA_CMP_OP: u16 = 2;
pub const NFTA_CMP_DATA: u16 = 3;
pub const NFT_CMP_EQ: u32 = 0;

pub const NFTA_PAYLOAD_DREG: u16 = 1;
pub const NFTA_PAYLOAD_BASE: u16 = 2;
pub const NFTA_PAYLOAD_OFFSET: u16 = 3;
pub const NFTA_PAYLOAD_LEN: u16 = 4;
pub const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;

pub const NFTA_LOOKUP_SET: u16 = 1;
pub const NFTA_LOOKUP_SREG: u16 = 2;

pub const NFTA_IMMEDIATE_DREG: u16 = 1;
pub const NFTA_IMMEDIATE_DATA: u16 = 2;

pub const NFTA_VERDICT_CODE: u16 = 1;

pub const NFT_REG_VERDICT: u32 = 0;
pub const NFT_REG_1: u32 = 1;

const NLMSG_HDRLEN: usize = 16;
const NFGENMSG_LEN: usize = 4;
const NLA_HDRLEN: usize = 4;

#[inline]
const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Combines `NFNL_SUBSYS_NFTABLES` with an `NFT_MSG_*` command type.
#[inline]
pub const fn nft_msg_type(msg: u16) -> u16 {
    (NFNL_SUBSYS_NFTABLES << 8) | msg
}

/// A serialized atomic `nf_tables` Netlink transaction ready to be sent over `AF_NETLINK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkBatch {
    /// Wire-encoded sequence of `nlmsghdr` messages (`BATCH_BEGIN`, inner ops, `BATCH_END`).
    pub bytes: Vec<u8>,
    /// Sequence numbers of inner messages that requested `NLM_F_ACK`.
    pub ack_seqs: Vec<u32>,
}

/// Parsed `NLMSG_ERROR` acknowledgement from the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetlinkAck {
    pub error: i32,
    pub seq: u32,
}

/// Low-level builder for 4-byte aligned Netlink attributes (`nlattr`).
#[derive(Default)]
struct AttrBuf {
    buf: Vec<u8>,
}

impl AttrBuf {
    fn put_raw(&mut self, nla_type: u16, payload: &[u8]) {
        let len = (NLA_HDRLEN + payload.len()) as u16;
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&nla_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        let padded = align4(self.buf.len());
        self.buf.resize(padded, 0);
    }

    fn put_strz(&mut self, nla_type: u16, value: &str) {
        let mut bytes = Vec::with_capacity(value.len() + 1);
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
        self.put_raw(nla_type, &bytes);
    }

    fn put_u32_be(&mut self, nla_type: u16, value: u32) {
        self.put_raw(nla_type, &value.to_be_bytes());
    }

    fn put_i32_be(&mut self, nla_type: u16, value: i32) {
        self.put_raw(nla_type, &value.to_be_bytes());
    }

    fn put_u64_be(&mut self, nla_type: u16, value: u64) {
        self.put_raw(nla_type, &value.to_be_bytes());
    }

    fn put_nested(&mut self, nla_type: u16, build: impl FnOnce(&mut AttrBuf)) {
        let mut child = AttrBuf::default();
        build(&mut child);
        self.put_raw(nla_type | NLA_F_NESTED, &child.buf);
    }
}

/// Builder for atomic `nf_tables` Netlink batches (`BATCH_BEGIN` ... `BATCH_END`).
struct NetlinkBatchBuilder {
    buf: Vec<u8>,
    next_seq: u32,
    ack_seqs: Vec<u32>,
}

impl NetlinkBatchBuilder {
    fn new() -> Self {
        let mut builder = Self {
            buf: Vec::with_capacity(512),
            next_seq: 1,
            ack_seqs: Vec::new(),
        };
        builder.push_msg(
            NFNL_MSG_BATCH_BEGIN,
            NLM_F_REQUEST,
            NFPROTO_UNSPEC,
            NFNL_SUBSYS_NFTABLES,
            &[],
            false,
        );
        builder
    }

    fn push_msg(
        &mut self,
        nlmsg_type: u16,
        nlmsg_flags: u16,
        nfgen_family: u8,
        res_id: u16,
        attrs: &[u8],
        expect_ack: bool,
    ) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if expect_ack {
            self.ack_seqs.push(seq);
        }

        let total_len = (NLMSG_HDRLEN + NFGENMSG_LEN + attrs.len()) as u32;
        // struct nlmsghdr { u32 nlmsg_len; u16 nlmsg_type; u16 nlmsg_flags; u32 nlmsg_seq; u32 nlmsg_pid; }
        self.buf.extend_from_slice(&total_len.to_ne_bytes());
        self.buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
        self.buf.extend_from_slice(&nlmsg_flags.to_ne_bytes());
        self.buf.extend_from_slice(&seq.to_ne_bytes());
        self.buf.extend_from_slice(&0u32.to_ne_bytes());

        // struct nfgenmsg { u8 nfgen_family; u8 version; __be16 res_id; }
        self.buf.push(nfgen_family);
        self.buf.push(NFNETLINK_V0);
        self.buf.extend_from_slice(&res_id.to_be_bytes());

        self.buf.extend_from_slice(attrs);
        let padded = align4(self.buf.len());
        self.buf.resize(padded, 0);
    }

    fn push_nft(&mut self, msg: u16, flags: u16, family: u8, build: impl FnOnce(&mut AttrBuf)) {
        let mut attrs = AttrBuf::default();
        build(&mut attrs);
        let expect_ack = (flags & NLM_F_ACK) != 0;
        self.push_msg(nft_msg_type(msg), flags, family, 0, &attrs.buf, expect_ack);
    }

    fn finish(mut self) -> NetlinkBatch {
        self.push_msg(
            NFNL_MSG_BATCH_END,
            NLM_F_REQUEST,
            NFPROTO_UNSPEC,
            NFNL_SUBSYS_NFTABLES,
            &[],
            false,
        );
        NetlinkBatch {
            bytes: self.buf,
            ack_seqs: self.ack_seqs,
        }
    }
}

/// Builds an atomic Netlink batch that inserts dual-stack IPv4 and/or IPv6
/// elements with millisecond timeouts into the target `inet` sets.
///
/// Duplicate IPs within the batch are collapsed to their longest TTL,
/// matching `build_nft_script`.
pub fn build_ban_batch(target: &NftTarget, entries: &[BanEntry]) -> Option<NetlinkBatch> {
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

    let mut batch = NetlinkBatchBuilder::new();
    let flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK;

    if !v4.is_empty() {
        batch.push_nft(NFT_MSG_NEWSETELEM, flags, NFPROTO_INET, |a| {
            a.put_strz(NFTA_SET_ELEM_LIST_TABLE, &target.table);
            a.put_strz(NFTA_SET_ELEM_LIST_SET, &target.set_v4);
            a.put_nested(NFTA_SET_ELEM_LIST_ELEMENTS, |elems| {
                for (addr, ttl_secs) in &v4 {
                    let timeout_ms = ttl_secs.saturating_mul(1000);
                    elems.put_nested(NFTA_LIST_ELEM, |elem| {
                        elem.put_nested(NFTA_SET_ELEM_KEY, |k| {
                            k.put_raw(NFTA_DATA_VALUE, &addr.octets());
                        });
                        elem.put_u64_be(NFTA_SET_ELEM_TIMEOUT, timeout_ms);
                    });
                }
            });
        });
    }

    if !v6.is_empty() {
        batch.push_nft(NFT_MSG_NEWSETELEM, flags, NFPROTO_INET, |a| {
            a.put_strz(NFTA_SET_ELEM_LIST_TABLE, &target.table);
            a.put_strz(NFTA_SET_ELEM_LIST_SET, &target.set_v6);
            a.put_nested(NFTA_SET_ELEM_LIST_ELEMENTS, |elems| {
                for (addr, ttl_secs) in &v6 {
                    let timeout_ms = ttl_secs.saturating_mul(1000);
                    elems.put_nested(NFTA_LIST_ELEM, |elem| {
                        elem.put_nested(NFTA_SET_ELEM_KEY, |k| {
                            k.put_raw(NFTA_DATA_VALUE, &addr.octets());
                        });
                        elem.put_u64_be(NFTA_SET_ELEM_TIMEOUT, timeout_ms);
                    });
                }
            });
        });
    }

    Some(batch.finish())
}

/// Builds an atomic Netlink batch that deletes IPv4 and/or IPv6 elements from
/// the target `inet` sets.
pub fn build_unban_batch(target: &NftTarget, ips: &[IpAddr]) -> Option<NetlinkBatch> {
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

    let mut batch = NetlinkBatchBuilder::new();
    let flags = NLM_F_REQUEST | NLM_F_ACK;

    if !v4.is_empty() {
        batch.push_nft(NFT_MSG_DELSETELEM, flags, NFPROTO_INET, |a| {
            a.put_strz(NFTA_SET_ELEM_LIST_TABLE, &target.table);
            a.put_strz(NFTA_SET_ELEM_LIST_SET, &target.set_v4);
            a.put_nested(NFTA_SET_ELEM_LIST_ELEMENTS, |elems| {
                for addr in &v4 {
                    elems.put_nested(NFTA_LIST_ELEM, |elem| {
                        elem.put_nested(NFTA_SET_ELEM_KEY, |k| {
                            k.put_raw(NFTA_DATA_VALUE, &addr.octets());
                        });
                    });
                }
            });
        });
    }

    if !v6.is_empty() {
        batch.push_nft(NFT_MSG_DELSETELEM, flags, NFPROTO_INET, |a| {
            a.put_strz(NFTA_SET_ELEM_LIST_TABLE, &target.table);
            a.put_strz(NFTA_SET_ELEM_LIST_SET, &target.set_v6);
            a.put_nested(NFTA_SET_ELEM_LIST_ELEMENTS, |elems| {
                for addr in &v6 {
                    elems.put_nested(NFTA_LIST_ELEM, |elem| {
                        elem.put_nested(NFTA_SET_ELEM_KEY, |k| {
                            k.put_raw(NFTA_DATA_VALUE, &addr.octets());
                        });
                    });
                }
            });
        });
    }

    Some(batch.finish())
}

/// Builds an idempotent, atomic Netlink bootstrap batch creating the `inet`
/// table, dual-stack timeout sets, `input` filter chain (priority -10), and
/// drop rules while preserving existing banned set elements.
pub fn build_bootstrap_batch(target: &NftTarget) -> NetlinkBatch {
    let mut batch = NetlinkBatchBuilder::new();
    let create_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK;
    let ack_flags = NLM_F_REQUEST | NLM_F_ACK;

    // 1. add table inet <table>
    batch.push_nft(NFT_MSG_NEWTABLE, create_flags, NFPROTO_INET, |a| {
        a.put_strz(NFTA_TABLE_NAME, &target.table);
    });

    // 2. add set inet <table> <set_v4> { type ipv4_addr; flags timeout; }
    batch.push_nft(NFT_MSG_NEWSET, create_flags, NFPROTO_INET, |a| {
        a.put_strz(NFTA_SET_TABLE, &target.table);
        a.put_strz(NFTA_SET_NAME, &target.set_v4);
        a.put_u32_be(NFTA_SET_FLAGS, NFT_SET_TIMEOUT);
        a.put_u32_be(NFTA_SET_KEY_TYPE, NFT_TYPE_IPV4_ADDR);
        a.put_u32_be(NFTA_SET_KEY_LEN, 4);
        a.put_u32_be(NFTA_SET_ID, 1);
    });

    // 3. add set inet <table> <set_v6> { type ipv6_addr; flags timeout; }
    batch.push_nft(NFT_MSG_NEWSET, create_flags, NFPROTO_INET, |a| {
        a.put_strz(NFTA_SET_TABLE, &target.table);
        a.put_strz(NFTA_SET_NAME, &target.set_v6);
        a.put_u32_be(NFTA_SET_FLAGS, NFT_SET_TIMEOUT);
        a.put_u32_be(NFTA_SET_KEY_TYPE, NFT_TYPE_IPV6_ADDR);
        a.put_u32_be(NFTA_SET_KEY_LEN, 16);
        a.put_u32_be(NFTA_SET_ID, 2);
    });

    // 4. add chain inet <table> <chain> { type filter hook input priority -10; policy accept; }
    batch.push_nft(NFT_MSG_NEWCHAIN, create_flags, NFPROTO_INET, |a| {
        a.put_strz(NFTA_CHAIN_TABLE, &target.table);
        a.put_strz(NFTA_CHAIN_NAME, &target.chain);
        a.put_strz(NFTA_CHAIN_TYPE, "filter");
        a.put_u32_be(NFTA_CHAIN_POLICY, NF_ACCEPT);
        a.put_nested(NFTA_CHAIN_HOOK, |h| {
            h.put_u32_be(NFTA_HOOK_HOOKNUM, NF_INET_LOCAL_IN);
            h.put_i32_be(NFTA_HOOK_PRIORITY, -10);
        });
    });

    // 5. flush chain inet <table> <chain> (DELRULE without handle flushes all rules in chain)
    batch.push_nft(NFT_MSG_DELRULE, ack_flags, NFPROTO_INET, |a| {
        a.put_strz(NFTA_RULE_TABLE, &target.table);
        a.put_strz(NFTA_RULE_CHAIN, &target.chain);
    });

    // 6. add rule inet <table> <chain> ip saddr @<set_v4> drop
    push_drop_rule(&mut batch, target, NFPROTO_IPV4, 12, 4, &target.set_v4);

    // 7. add rule inet <table> <chain> ip6 saddr @<set_v6> drop
    push_drop_rule(&mut batch, target, NFPROTO_IPV6, 8, 16, &target.set_v6);

    batch.finish()
}

fn push_drop_rule(
    batch: &mut NetlinkBatchBuilder,
    target: &NftTarget,
    nfproto: u8,
    saddr_offset: u32,
    saddr_len: u32,
    set_name: &str,
) {
    let create_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK;
    batch.push_nft(NFT_MSG_NEWRULE, create_flags, NFPROTO_INET, |a| {
        a.put_strz(NFTA_RULE_TABLE, &target.table);
        a.put_strz(NFTA_RULE_CHAIN, &target.chain);
        a.put_nested(NFTA_RULE_EXPRESSIONS, |exprs| {
            // meta load nfproto => reg 1
            exprs.put_nested(NFTA_LIST_ELEM, |e| {
                e.put_strz(NFTA_EXPR_NAME, "meta");
                e.put_nested(NFTA_EXPR_DATA, |d| {
                    d.put_u32_be(NFTA_META_DREG, NFT_REG_1);
                    d.put_u32_be(NFTA_META_KEY, NFT_META_NFPROTO);
                });
            });
            // cmp eq reg 1 <nfproto>
            exprs.put_nested(NFTA_LIST_ELEM, |e| {
                e.put_strz(NFTA_EXPR_NAME, "cmp");
                e.put_nested(NFTA_EXPR_DATA, |d| {
                    d.put_u32_be(NFTA_CMP_SREG, NFT_REG_1);
                    d.put_u32_be(NFTA_CMP_OP, NFT_CMP_EQ);
                    d.put_nested(NFTA_CMP_DATA, |v| {
                        v.put_raw(NFTA_DATA_VALUE, &[nfproto]);
                    });
                });
            });
            // payload load <saddr_len>b @ network header + <saddr_offset> => reg 1
            exprs.put_nested(NFTA_LIST_ELEM, |e| {
                e.put_strz(NFTA_EXPR_NAME, "payload");
                e.put_nested(NFTA_EXPR_DATA, |d| {
                    d.put_u32_be(NFTA_PAYLOAD_DREG, NFT_REG_1);
                    d.put_u32_be(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER);
                    d.put_u32_be(NFTA_PAYLOAD_OFFSET, saddr_offset);
                    d.put_u32_be(NFTA_PAYLOAD_LEN, saddr_len);
                });
            });
            // lookup reg 1 set <set_name>
            exprs.put_nested(NFTA_LIST_ELEM, |e| {
                e.put_strz(NFTA_EXPR_NAME, "lookup");
                e.put_nested(NFTA_EXPR_DATA, |d| {
                    d.put_strz(NFTA_LOOKUP_SET, set_name);
                    d.put_u32_be(NFTA_LOOKUP_SREG, NFT_REG_1);
                });
            });
            // immediate reg 0 drop
            exprs.put_nested(NFTA_LIST_ELEM, |e| {
                e.put_strz(NFTA_EXPR_NAME, "immediate");
                e.put_nested(NFTA_EXPR_DATA, |d| {
                    d.put_u32_be(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
                    d.put_nested(NFTA_IMMEDIATE_DATA, |data| {
                        data.put_nested(NFTA_DATA_VERDICT, |v| {
                            v.put_u32_be(NFTA_VERDICT_CODE, NF_DROP);
                        });
                    });
                });
            });
        });
    });
}

/// Parses one or more `NLMSG_ERROR` messages from a kernel Netlink response buffer.
pub fn parse_netlink_acks(buf: &[u8]) -> Result<Vec<NetlinkAck>, NftError> {
    let mut acks = Vec::new();
    let mut offset = 0;

    while offset + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);

        if nlmsg_len < NLMSG_HDRLEN || offset + nlmsg_len > buf.len() {
            return Err(NftError::Netlink(format!(
                "truncated netlink message (len={nlmsg_len}, remaining={})",
                buf.len() - offset
            )));
        }

        if nlmsg_type == NLMSG_ERROR {
            // struct nlmsgerr { int error; struct nlmsghdr msg; }
            if nlmsg_len < NLMSG_HDRLEN + 4 + NLMSG_HDRLEN {
                return Err(NftError::Netlink(
                    "malformed NLMSG_ERROR payload".to_string(),
                ));
            }
            let err_offset = offset + NLMSG_HDRLEN;
            let error = i32::from_ne_bytes([
                buf[err_offset],
                buf[err_offset + 1],
                buf[err_offset + 2],
                buf[err_offset + 3],
            ]);
            let inner_hdr = err_offset + 4;
            let seq = u32::from_ne_bytes([
                buf[inner_hdr + 8],
                buf[inner_hdr + 9],
                buf[inner_hdr + 10],
                buf[inner_hdr + 11],
            ]);
            acks.push(NetlinkAck { error, seq });
        }

        offset += align4(nlmsg_len);
    }

    Ok(acks)
}

/// Validates that all received Netlink ACKs succeeded (`error == 0`).
pub fn check_netlink_acks(acks: &[NetlinkAck]) -> Result<(), NftError> {
    for ack in acks {
        if ack.error != 0 {
            let errno = ack.error.unsigned_abs() as i32;
            let os_err = std::io::Error::from_raw_os_error(errno);
            return Err(NftError::NetlinkErrno {
                code: errno,
                message: format!("netlink seq {} rejected by kernel: {os_err}", ack.seq),
            });
        }
    }
    Ok(())
}

/// Abstraction over sending a serialized Netlink batch and awaiting kernel ACKs.
pub trait NetlinkTransport: Send + Sync {
    fn send_batch(&self, batch: &NetlinkBatch) -> Result<(), NftError>;
}

/// Native Linux `AF_NETLINK` (`NETLINK_NETFILTER`) socket transport.
///
/// Requires only `CAP_NET_ADMIN` (no `root` required), matching the hardened
/// `systemd/snared.service` capability model.
#[derive(Debug, Clone)]
pub struct LinuxNetlinkTransport {
    timeout: Duration,
}

impl LinuxNetlinkTransport {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

#[cfg(target_os = "linux")]
impl NetlinkTransport for LinuxNetlinkTransport {
    fn send_batch(&self, batch: &NetlinkBatch) -> Result<(), NftError> {
        use std::collections::BTreeSet;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        // SAFETY: Opening an AF_NETLINK NETLINK_NETFILTER socket requires no root
        // privileges (only CAP_NET_ADMIN for mutating nftables) and OwnedFd guarantees
        // deterministic close on drop.
        let fd = unsafe {
            let raw = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_NETFILTER,
            );
            if raw < 0 {
                return Err(NftError::Netlink(format!(
                    "socket(AF_NETLINK, NETLINK_NETFILTER) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            OwnedFd::from_raw_fd(raw)
        };

        let tv = libc::timeval {
            tv_sec: self.timeout.as_secs() as libc::time_t,
            tv_usec: self.timeout.subsec_micros() as libc::suseconds_t,
        };
        for opt in [libc::SO_SNDTIMEO, libc::SO_RCVTIMEO] {
            // SAFETY: `tv` is a valid initialized `timeval` with matching length.
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&tv as *const libc::timeval).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(NftError::Netlink(format!(
                    "setsockopt timeout failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }

        // Bind with nl_pid = 0 so the kernel assigns a unique port ID.
        let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        local.nl_pid = 0;
        local.nl_groups = 0;
        // SAFETY: `local` is zero-initialized with valid `AF_NETLINK` address length.
        let bind_rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&local as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bind_rc < 0 {
            return Err(NftError::Netlink(format!(
                "bind(AF_NETLINK) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        // Kernel destination address (nl_pid = 0)
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        kernel.nl_pid = 0;
        kernel.nl_groups = 0;

        // SAFETY: `batch.bytes` is valid for its length and `kernel` is initialized.
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                batch.bytes.as_ptr().cast::<libc::c_void>(),
                batch.bytes.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::TimedOut
            {
                return Err(NftError::Timeout(self.timeout));
            }
            return Err(NftError::Netlink(format!(
                "sendto(AF_NETLINK) failed: {err}"
            )));
        }
        if (sent as usize) != batch.bytes.len() {
            return Err(NftError::Netlink(format!(
                "short netlink write: sent {sent} of {} bytes",
                batch.bytes.len()
            )));
        }

        let mut pending: BTreeSet<u32> = batch.ack_seqs.iter().copied().collect();
        let mut recv_buf = vec![0u8; 64 * 1024];

        while !pending.is_empty() {
            // SAFETY: `recv_buf` is valid writable memory of length `recv_buf.len()`.
            let n = unsafe {
                libc::recv(
                    fd.as_raw_fd(),
                    recv_buf.as_mut_ptr().cast::<libc::c_void>(),
                    recv_buf.len(),
                    0,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut
                {
                    return Err(NftError::Timeout(self.timeout));
                }
                return Err(NftError::Netlink(format!("recv(AF_NETLINK) failed: {err}")));
            }
            if n == 0 {
                return Err(NftError::Netlink(
                    "unexpected EOF on netlink socket while awaiting ACKs".to_string(),
                ));
            }

            let acks = parse_netlink_acks(&recv_buf[..n as usize])?;
            check_netlink_acks(&acks)?;
            for ack in acks {
                pending.remove(&ack.seq);
            }
        }

        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
impl NetlinkTransport for LinuxNetlinkTransport {
    fn send_batch(&self, _batch: &NetlinkBatch) -> Result<(), NftError> {
        Err(NftError::Netlink(
            "native Netlink backend is only supported on Linux".to_string(),
        ))
    }
}

/// Native Linux Netlink firewall backend (`AF_NETLINK` / `NETLINK_NETFILTER`).
#[derive(Debug, Clone)]
pub struct NetlinkBackend<T = LinuxNetlinkTransport> {
    transport: Arc<T>,
}

impl NetlinkBackend<LinuxNetlinkTransport> {
    pub fn new(timeout: Duration) -> Self {
        Self {
            transport: Arc::new(LinuxNetlinkTransport::new(timeout)),
        }
    }
}

impl<T: NetlinkTransport + 'static> NetlinkBackend<T> {
    pub fn with_transport(transport: Arc<T>) -> Self {
        Self { transport }
    }

    async fn dispatch(&self, batch: NetlinkBatch) -> Result<(), NftError> {
        let transport = Arc::clone(&self.transport);
        tokio::task::spawn_blocking(move || transport.send_batch(&batch))
            .await
            .map_err(|err| NftError::Netlink(format!("netlink worker join error: {err}")))?
    }
}

impl<T: NetlinkTransport + 'static> FirewallBackend for NetlinkBackend<T> {
    fn name(&self) -> &'static str {
        "netlink"
    }

    fn bootstrap<'a>(
        &'a self,
        target: &'a NftTarget,
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        let batch = build_bootstrap_batch(target);
        Box::pin(async move { self.dispatch(batch).await })
    }

    fn ban_batch<'a>(
        &'a self,
        target: &'a NftTarget,
        entries: &'a [BanEntry],
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        let batch = build_ban_batch(target, entries);
        Box::pin(async move {
            match batch {
                Some(batch) => self.dispatch(batch).await,
                None => Ok(()),
            }
        })
    }

    fn unban_batch<'a>(
        &'a self,
        target: &'a NftTarget,
        ips: &'a [IpAddr],
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        let batch = build_unban_batch(target, ips);
        Box::pin(async move {
            match batch {
                Some(batch) => self.dispatch(batch).await,
                None => Ok(()),
            }
        })
    }
}

/// Helper to build a synthetic `NLMSG_ERROR` packet (useful for unit tests and benchmarks).
pub fn encode_nlmsg_ack(seq: u32, error: i32) -> Vec<u8> {
    let total_len = (NLMSG_HDRLEN + 4 + NLMSG_HDRLEN) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    // Outer NLMSG_ERROR header
    out.extend_from_slice(&total_len.to_ne_bytes());
    out.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
    out.extend_from_slice(&0u16.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    // Error code (0 = ACK, -errno = error)
    out.extend_from_slice(&error.to_ne_bytes());
    // Echoed original nlmsghdr
    out.extend_from_slice(&(NLMSG_HDRLEN as u32).to_ne_bytes());
    out.extend_from_slice(&nft_msg_type(NFT_MSG_NEWSETELEM).to_ne_bytes());
    out.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out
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

    fn parse_msg_types(bytes: &[u8]) -> Vec<u16> {
        let mut types = Vec::new();
        let mut offset = 0;
        while offset + NLMSG_HDRLEN <= bytes.len() {
            let len = u32::from_ne_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]) as usize;
            let ty = u16::from_ne_bytes([bytes[offset + 4], bytes[offset + 5]]);
            assert!(len >= NLMSG_HDRLEN);
            assert!(offset + len <= bytes.len());
            types.push(ty);
            offset += align4(len);
        }
        assert_eq!(offset, bytes.len());
        types
    }

    #[test]
    fn builds_atomic_dual_stack_ban_batch_with_max_ttl_and_ms_timeout() {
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
                ip: "2001:db8::1".parse().unwrap(),
                ttl: Duration::from_secs(1800),
            },
        ];

        let batch = build_ban_batch(&target(), &entries).unwrap();
        let types = parse_msg_types(&batch.bytes);
        assert_eq!(
            types,
            vec![
                NFNL_MSG_BATCH_BEGIN,
                nft_msg_type(NFT_MSG_NEWSETELEM),
                nft_msg_type(NFT_MSG_NEWSETELEM),
                NFNL_MSG_BATCH_END,
            ]
        );
        assert_eq!(batch.ack_seqs, vec![2, 3]);

        // Verify IPv4 and IPv6 raw octets and big-endian millisecond timeouts are encoded
        let v4_octets = Ipv4Addr::new(203, 0, 113, 10).octets();
        let v6_octets = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
        let ttl_3600_ms = (3600u64 * 1000).to_be_bytes();
        let ttl_600_ms = (600u64 * 1000).to_be_bytes();
        let ttl_1800_ms = (1800u64 * 1000).to_be_bytes();

        assert!(batch.bytes.windows(4).any(|w| w == v4_octets));
        assert!(batch.bytes.windows(16).any(|w| w == v6_octets));
        assert!(batch.bytes.windows(8).any(|w| w == ttl_3600_ms));
        assert!(!batch.bytes.windows(8).any(|w| w == ttl_600_ms));
        assert!(batch.bytes.windows(8).any(|w| w == ttl_1800_ms));
    }

    #[test]
    fn builds_atomic_dual_stack_unban_batch() {
        let ips: Vec<IpAddr> = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::42".parse().unwrap(),
            "203.0.113.10".parse().unwrap(),
        ];

        let batch = build_unban_batch(&target(), &ips).unwrap();
        let types = parse_msg_types(&batch.bytes);
        assert_eq!(
            types,
            vec![
                NFNL_MSG_BATCH_BEGIN,
                nft_msg_type(NFT_MSG_DELSETELEM),
                nft_msg_type(NFT_MSG_DELSETELEM),
                NFNL_MSG_BATCH_END,
            ]
        );
        assert_eq!(batch.ack_seqs, vec![2, 3]);
        assert!(build_unban_batch(&target(), &[]).is_none());
    }

    #[test]
    fn builds_idempotent_bootstrap_batch() {
        let batch = build_bootstrap_batch(&target());
        let types = parse_msg_types(&batch.bytes);
        assert_eq!(
            types,
            vec![
                NFNL_MSG_BATCH_BEGIN,
                nft_msg_type(NFT_MSG_NEWTABLE),
                nft_msg_type(NFT_MSG_NEWSET),
                nft_msg_type(NFT_MSG_NEWSET),
                nft_msg_type(NFT_MSG_NEWCHAIN),
                nft_msg_type(NFT_MSG_DELRULE),
                nft_msg_type(NFT_MSG_NEWRULE),
                nft_msg_type(NFT_MSG_NEWRULE),
                NFNL_MSG_BATCH_END,
            ]
        );
        assert_eq!(batch.ack_seqs.len(), 7);
    }

    #[test]
    fn parses_and_validates_netlink_acks() {
        let mut ok_buf = encode_nlmsg_ack(2, 0);
        ok_buf.extend_from_slice(&encode_nlmsg_ack(3, 0));
        let acks = parse_netlink_acks(&ok_buf).unwrap();
        assert_eq!(acks.len(), 2);
        assert!(check_netlink_acks(&acks).is_ok());

        let err_buf = encode_nlmsg_ack(2, -libc::EPERM);
        let err_acks = parse_netlink_acks(&err_buf).unwrap();
        match check_netlink_acks(&err_acks) {
            Err(NftError::NetlinkErrno { code, .. }) => assert_eq!(code, libc::EPERM),
            other => panic!("expected NetlinkErrno(EPERM), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn netlink_backend_dispatches_ban_unban_and_bootstrap_batches() {
        #[derive(Default)]
        struct CaptureTransport(Mutex<Vec<NetlinkBatch>>);

        impl NetlinkTransport for CaptureTransport {
            fn send_batch(&self, batch: &NetlinkBatch) -> Result<(), NftError> {
                self.0.lock().unwrap().push(batch.clone());
                Ok(())
            }
        }

        let transport = Arc::new(CaptureTransport::default());
        let backend = NetlinkBackend::with_transport(Arc::clone(&transport));
        let t = target();

        backend.bootstrap(&t).await.unwrap();
        backend
            .ban_batch(
                &t,
                &[BanEntry {
                    ip: "198.51.100.5".parse().unwrap(),
                    ttl: Duration::from_secs(900),
                }],
            )
            .await
            .unwrap();
        backend
            .unban_batch(&t, &["198.51.100.5".parse().unwrap()])
            .await
            .unwrap();

        let captured = transport.0.lock().unwrap();
        assert_eq!(captured.len(), 3);
        assert_eq!(captured[0].ack_seqs.len(), 7);
        assert_eq!(captured[1].ack_seqs.len(), 1);
        assert_eq!(captured[2].ack_seqs.len(), 1);
    }
}
