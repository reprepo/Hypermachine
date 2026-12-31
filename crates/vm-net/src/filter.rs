//! Egress firewall preventing guest access to host localhost and local-area networks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Stateless IP egress filter for host/LAN isolation.
#[derive(Debug, Clone, Copy, Default)]
pub struct EgressFilter;

impl EgressFilter {
    /// Returns `true` if `ip` must be blocked under the current `block_lan` policy.
    ///
    /// When `block_lan` is `true`, blocks:
    /// - `127.0.0.0/8` (loopback)
    /// - `10.0.0.0/8` (RFC 1918 private)
    /// - `172.16.0.0/12` (RFC 1918 private)
    /// - `192.168.0.0/16` (RFC 1918 private)
    /// - `169.254.0.0/16` (link-local / cloud metadata)
    /// - `0.0.0.0/8` (unspecified / "this network")
    /// - `100.64.0.0/10` (RFC 6598 CGNAT)
    /// - `192.0.0.0/24` (IETF protocol assignments)
    /// - `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (TEST-NET-1/2/3)
    /// - `192.88.99.0/24` (6to4 relay anycast)
    /// - `198.18.0.0/15` (benchmarking / virtual internal networks)
    /// - `224.0.0.0/4` (multicast)
    /// - `240.0.0.0/4` (Class E reserved, including `255.255.255.255` limited broadcast)
    pub fn is_ipv4_blocked(ip: Ipv4Addr, block_lan: bool) -> bool {
        if !block_lan {
            return false;
        }
        let o = ip.octets();
        // 0.0.0.0/8
        if o[0] == 0 {
            return true;
        }
        // 127.0.0.0/8 (loopback)
        if o[0] == 127 {
            return true;
        }
        // 10.0.0.0/8 (RFC 1918)
        if o[0] == 10 {
            return true;
        }
        // 172.16.0.0/12 (RFC 1918)
        if o[0] == 172 && (16..=31).contains(&o[1]) {
            return true;
        }
        // 192.168.0.0/16 (RFC 1918)
        if o[0] == 192 && o[1] == 168 {
            return true;
        }
        // 169.254.0.0/16 (link-local)
        if o[0] == 169 && o[1] == 254 {
            return true;
        }
        // 100.64.0.0/10 (CGNAT)
        if o[0] == 100 && (64..=127).contains(&o[1]) {
            return true;
        }
        // 192.0.0.0/24 (IETF protocol assignments)
        if o[0] == 192 && o[1] == 0 && o[2] == 0 {
            return true;
        }
        // 192.0.2.0/24 (TEST-NET-1)
        if o[0] == 192 && o[1] == 0 && o[2] == 2 {
            return true;
        }
        // 192.88.99.0/24 (6to4 relay anycast)
        if o[0] == 192 && o[1] == 88 && o[2] == 99 {
            return true;
        }
        // 198.18.0.0/15 (benchmarking / virtual internal networks)
        if o[0] == 198 && (18..=19).contains(&o[1]) {
            return true;
        }
        // 198.51.100.0/24 (TEST-NET-2)
        if o[0] == 198 && o[1] == 51 && o[2] == 100 {
            return true;
        }
        // 203.0.113.0/24 (TEST-NET-3)
        if o[0] == 203 && o[1] == 0 && o[2] == 113 {
            return true;
        }
        // 224.0.0.0/4 (multicast)
        if (o[0] & 0xf0) == 224 {
            return true;
        }
        // 240.0.0.0/4 (Class E reserved, including 255.255.255.255 broadcast)
        if o[0] >= 240 || ip.is_broadcast() {
            return true;
        }
        false
    }

    /// Returns `true` if `ip` must be blocked under the current `block_lan` policy.
    ///
    /// When `block_lan` is `true`, blocks:
    /// - `::1` (loopback)
    /// - `::` (unspecified)
    /// - `64:ff9b::/96` (NAT64 well-known prefix)
    /// - `100::/64` (discard-only)
    /// - `2001:db8::/32` (documentation)
    /// - `fc00::/7` (Unique Local Address / ULA)
    /// - `fe80::/10` (link-local)
    /// - `fec0::/10` (deprecated site-local)
    /// - `ff00::/8` (multicast)
    /// - `::ffff:0:0/96` (IPv4-mapped IPv6, delegated to [`Self::is_ipv4_blocked`])
    pub fn is_ipv6_blocked(ip: Ipv6Addr, block_lan: bool) -> bool {
        if !block_lan {
            return false;
        }
        if ip.is_loopback() || ip.is_unspecified() {
            return true;
        }
        let segs = ip.segments();
        // ::ffff:0:0/96 (IPv4-mapped IPv6)
        if segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0xffff
        {
            let v4 = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xff) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xff) as u8,
            );
            return Self::is_ipv4_blocked(v4, block_lan);
        }
        // 64:ff9b::/96 (NAT64 well-known prefix)
        if segs[0] == 0x0064
            && segs[1] == 0xff9b
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0
        {
            return true;
        }
        // 100::/64 (discard-only)
        if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
            return true;
        }
        // 2001:db8::/32 (documentation)
        if segs[0] == 0x2001 && segs[1] == 0x0db8 {
            return true;
        }
        // fc00::/7 (ULA)
        if (segs[0] & 0xfe00) == 0xfc00 {
            return true;
        }
        // fe80::/10 (link-local)
        if (segs[0] & 0xffc0) == 0xfe80 {
            return true;
        }
        // fec0::/10 (deprecated site-local)
        if (segs[0] & 0xffc0) == 0xfec0 {
            return true;
        }
        // ff00::/8 (multicast)
        if (segs[0] & 0xff00) == 0xff00 {
            return true;
        }
        false
    }

    /// Returns `true` if traffic to `ip` is allowed under the current `block_lan` policy.
    pub fn is_allowed(ip: IpAddr, block_lan: bool) -> bool {
        match ip {
            IpAddr::V4(v4) => !Self::is_ipv4_blocked(v4, block_lan),
            IpAddr::V6(v6) => !Self::is_ipv6_blocked(v6, block_lan),
        }
    }
}
