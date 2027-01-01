//! User-mode virtual networking (L2/L3/L4 NAT/DHCP/DNS + localhost/LAN egress firewall).

mod dhcp;
mod filter;
#[cfg(not(target_arch = "wasm32"))]
mod nat;
#[cfg(target_arch = "wasm32")]
mod nat_wasm;
#[cfg(not(target_arch = "wasm32"))]
mod qemu_bridge;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

pub use filter::EgressFilter;
#[cfg(not(target_arch = "wasm32"))]
pub use nat::UserNet;
#[cfg(target_arch = "wasm32")]
pub use nat_wasm::UserNet;
#[cfg(not(target_arch = "wasm32"))]
pub use qemu_bridge::QemuNetBridge;

pub(crate) const MAX_RX_QUEUE_FRAMES: usize = 512;

pub const GUEST_IP: [u8; 4] = [10, 0, 2, 15];
pub const GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
pub const DNS_IP: [u8; 4] = [10, 0, 2, 3];
pub const SUBNET_MASK: [u8; 4] = [255, 255, 255, 0];
pub const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];
pub const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

/// Runtime configuration for [`UserNet`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetConfig {
    /// Master on/off switch (air-gap when `false`).
    pub enabled: bool,
    /// Block egress traffic to localhost, RFC 1918, link-local, CGNAT, and multicast ranges.
    pub block_lan: bool,
    /// Upstream DNS resolver used to relay queries sent to `10.0.2.3:53`.
    pub upstream_dns: Option<SocketAddr>,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            block_lan: true,
            upstream_dns: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        }
    }
}

/// Snapshot of [`UserNet`] counters and active NAT flow counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetStats {
    pub tx_frames: u64,
    pub rx_frames: u64,
    #[serde(default)]
    pub rx_dropped_frames: u64,
    pub blocked_connections: u64,
    pub active_tcp_flows: usize,
    pub active_udp_flows: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::time::{Duration, Instant};

    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
        EthernetRepr, Icmpv4Packet, Icmpv4Repr, IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr,
        TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket,
    };

    use crate::dhcp::{DHCP_ACK, DHCP_CLIENT_PORT, DHCP_DISCOVER, DHCP_OFFER, DHCP_REQUEST, DHCP_SERVER_PORT};
    use crate::nat::build_udp_frame;

    fn enabled_net() -> UserNet {
        UserNet::new(NetConfig {
            enabled: true,
            block_lan: true,
            upstream_dns: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        })
    }

    fn build_arp_request(target_ip: [u8; 4]) -> Vec<u8> {
        let arp = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: EthernetAddress(GUEST_MAC),
            source_protocol_addr: Ipv4Addr::from(GUEST_IP),
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: Ipv4Addr::from(target_ip),
        };
        let mut buf = vec![0u8; 14 + arp.buffer_len()];
        let eth = EthernetRepr {
            src_addr: EthernetAddress(GUEST_MAC),
            dst_addr: EthernetAddress([0xff; 6]),
            ethertype: EthernetProtocol::Arp,
        };
        let mut eth_frame = EthernetFrame::new_unchecked(&mut buf[..]);
        eth.emit(&mut eth_frame);
        let mut arp_pkt = ArpPacket::new_unchecked(eth_frame.payload_mut());
        arp.emit(&mut arp_pkt);
        buf
    }

    fn build_dhcp_client_frame(xid: [u8; 4], msg_type: u8) -> Vec<u8> {
        let mut payload = vec![0u8; 260];
        payload[0] = 1; // BOOTREQUEST
        payload[1] = 1; // Ethernet
        payload[2] = 6; // MAC len
        payload[4..8].copy_from_slice(&xid);
        payload[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast flag
        payload[28..34].copy_from_slice(&GUEST_MAC);
        payload[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
        payload[240..243].copy_from_slice(&[53, 1, msg_type]);
        payload[243] = 255;

        build_udp_frame(
            GUEST_MAC,
            [0xff; 6],
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            &payload,
        )
    }

    fn build_icmp_echo_request(dst_ip: [u8; 4], ident: u16, seq_no: u16, data: &[u8]) -> Vec<u8> {
        let icmp = Icmpv4Repr::EchoRequest {
            ident,
            seq_no,
            data,
        };
        let icmp_len = icmp.buffer_len();
        let mut buf = vec![0u8; 14 + 20 + icmp_len];
        let eth = EthernetRepr {
            src_addr: EthernetAddress(GUEST_MAC),
            dst_addr: EthernetAddress(GATEWAY_MAC),
            ethertype: EthernetProtocol::Ipv4,
        };
        let mut eth_frame = EthernetFrame::new_unchecked(&mut buf[..]);
        eth.emit(&mut eth_frame);

        let caps = ChecksumCapabilities::default();
        let ip = Ipv4Repr {
            src_addr: Ipv4Addr::from(GUEST_IP),
            dst_addr: Ipv4Addr::from(dst_ip),
            next_header: IpProtocol::Icmp,
            payload_len: icmp_len,
            hop_limit: 64,
        };
        let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
        ip.emit(&mut ip_pkt, &caps);

        let mut icmp_pkt = Icmpv4Packet::new_unchecked(ip_pkt.payload_mut());
        icmp.emit(&mut icmp_pkt, &caps);
        buf
    }

    fn build_tcp_syn(dst_ip: Ipv4Addr, src_port: u16, dst_port: u16, seq: u32) -> Vec<u8> {
        let tcp = TcpRepr {
            src_port,
            dst_port,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(seq as i32),
            ack_number: None,
            window_len: 32_768,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let tcp_len = tcp.buffer_len();
        let mut buf = vec![0u8; 14 + 20 + tcp_len];
        let eth = EthernetRepr {
            src_addr: EthernetAddress(GUEST_MAC),
            dst_addr: EthernetAddress(GATEWAY_MAC),
            ethertype: EthernetProtocol::Ipv4,
        };
        let mut eth_frame = EthernetFrame::new_unchecked(&mut buf[..]);
        eth.emit(&mut eth_frame);

        let caps = ChecksumCapabilities::default();
        let src_ip = Ipv4Addr::from(GUEST_IP);
        let ip = Ipv4Repr {
            src_addr: src_ip,
            dst_addr: dst_ip,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_len,
            hop_limit: 64,
        };
        let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
        ip.emit(&mut ip_pkt, &caps);

        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp.emit(
            &mut tcp_pkt,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &caps,
        );
        buf
    }

    #[test]
    fn egress_filter_blocks_localhost_and_lan_when_enabled() {
        // Blocked IPv4 ranges
        let blocked_v4 = [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 255, 255, 254),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 255, 255, 255),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 254),
            Ipv4Addr::new(192, 168, 0, 1),
            Ipv4Addr::new(192, 168, 1, 100),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 127, 255, 254),
            Ipv4Addr::new(224, 0, 0, 251),
            Ipv4Addr::new(239, 255, 255, 250),
            Ipv4Addr::new(255, 255, 255, 255),
        ];
        for ip in blocked_v4 {
            assert!(
                EgressFilter::is_ipv4_blocked(ip, true),
                "expected {ip} to be blocked"
            );
            assert!(!EgressFilter::is_allowed(IpAddr::V4(ip), true));
            assert!(
                !EgressFilter::is_ipv4_blocked(ip, false),
                "expected {ip} to be allowed when block_lan=false"
            );
            assert!(EgressFilter::is_allowed(IpAddr::V4(ip), false));
        }

        // Allowed public IPv4 addresses
        let allowed_v4 = [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(93, 184, 216, 34),
            Ipv4Addr::new(172, 15, 0, 1),
            Ipv4Addr::new(172, 32, 0, 1),
            Ipv4Addr::new(100, 63, 255, 255),
            Ipv4Addr::new(100, 128, 0, 1),
        ];
        for ip in allowed_v4 {
            assert!(
                !EgressFilter::is_ipv4_blocked(ip, true),
                "expected public IP {ip} to be allowed"
            );
            assert!(EgressFilter::is_allowed(IpAddr::V4(ip), true));
        }

        // Blocked IPv6 addresses
        let blocked_v6: [Ipv6Addr; 7] = [
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::UNSPECIFIED,
            "fc00::1".parse().unwrap(),
            "fd12:3456:789a::1".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "ff02::1".parse().unwrap(),
            "::ffff:127.0.0.1".parse().unwrap(),
        ];
        for ip in blocked_v6 {
            assert!(
                EgressFilter::is_ipv6_blocked(ip, true),
                "expected IPv6 {ip} to be blocked"
            );
            assert!(!EgressFilter::is_allowed(IpAddr::V6(ip), true));
            assert!(!EgressFilter::is_ipv6_blocked(ip, false));
        }
        assert!(EgressFilter::is_ipv6_blocked(
            "::ffff:192.168.1.1".parse().unwrap(),
            true
        ));

        // Allowed public IPv6 and public IPv4-mapped IPv6
        let allowed_v6: [Ipv6Addr; 2] = [
            "2606:4700:4700::1111".parse().unwrap(),
            "::ffff:1.1.1.1".parse().unwrap(),
        ];
        for ip in allowed_v6 {
            assert!(
                !EgressFilter::is_ipv6_blocked(ip, true),
                "expected public IPv6 {ip} to be allowed"
            );
            assert!(EgressFilter::is_allowed(IpAddr::V6(ip), true));
        }
    }

    #[test]
    fn arp_request_for_gateway_returns_reply() {
        let mut net = enabled_net();
        let req = build_arp_request(GATEWAY_IP);
        net.send_frame(&req);

        let reply_raw = net.recv_frame().expect("expected ARP reply");
        let eth = EthernetFrame::new_checked(&reply_raw).unwrap();
        let eth_repr = EthernetRepr::parse(&eth).unwrap();
        assert_eq!(eth_repr.ethertype, EthernetProtocol::Arp);
        assert_eq!(eth_repr.src_addr, EthernetAddress(GATEWAY_MAC));
        assert_eq!(eth_repr.dst_addr, EthernetAddress(GUEST_MAC));

        let arp_pkt = ArpPacket::new_checked(eth.payload()).unwrap();
        let arp_repr = ArpRepr::parse(&arp_pkt).unwrap();
        assert_eq!(
            arp_repr,
            ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: EthernetAddress(GATEWAY_MAC),
                source_protocol_addr: Ipv4Addr::from(GATEWAY_IP),
                target_hardware_addr: EthernetAddress(GUEST_MAC),
                target_protocol_addr: Ipv4Addr::from(GUEST_IP),
            }
        );
    }

    #[test]
    fn dhcp_discover_offer_and_request_ack_assign_guest_ip() {
        let mut net = enabled_net();
        let xid = [0xde, 0xad, 0xbe, 0xef];

        // Step 1: DISCOVER -> OFFER
        let discover = build_dhcp_client_frame(xid, DHCP_DISCOVER);
        net.send_frame(&discover);

        let offer_raw = net.recv_frame().expect("expected DHCPOFFER frame");
        let eth = EthernetFrame::new_checked(&offer_raw).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let ip_repr = Ipv4Repr::parse(&ip, &ChecksumCapabilities::default()).unwrap();
        assert_eq!(ip_repr.src_addr, Ipv4Addr::from(GATEWAY_IP));
        assert_eq!(ip_repr.next_header, IpProtocol::Udp);

        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(udp.src_port(), DHCP_SERVER_PORT);
        assert_eq!(udp.dst_port(), DHCP_CLIENT_PORT);
        let dhcp_payload = udp.payload();
        assert_eq!(dhcp_payload[0], 2); // BOOTREPLY
        assert_eq!(&dhcp_payload[4..8], &xid);
        assert_eq!(&dhcp_payload[16..20], &GUEST_IP); // yiaddr = 10.0.2.15
        assert_eq!(&dhcp_payload[240..243], &[53, 1, DHCP_OFFER]);

        // Step 2: REQUEST -> ACK
        let request = build_dhcp_client_frame(xid, DHCP_REQUEST);
        net.send_frame(&request);

        let ack_raw = net.recv_frame().expect("expected DHCPACK frame");
        let eth2 = EthernetFrame::new_checked(&ack_raw).unwrap();
        let ip2 = Ipv4Packet::new_checked(eth2.payload()).unwrap();
        let udp2 = UdpPacket::new_checked(ip2.payload()).unwrap();
        let ack_payload = udp2.payload();
        assert_eq!(ack_payload[0], 2); // BOOTREPLY
        assert_eq!(&ack_payload[4..8], &xid);
        assert_eq!(&ack_payload[16..20], &GUEST_IP); // yiaddr = 10.0.2.15
        assert_eq!(&ack_payload[20..24], &GATEWAY_IP); // siaddr = 10.0.2.2
        assert_eq!(&ack_payload[240..243], &[53, 1, DHCP_ACK]);
    }

    #[test]
    fn icmp_ping_to_gateway_returns_echo_reply() {
        let mut net = enabled_net();
        let ping_data = b"isovm-ping-test";
        let req = build_icmp_echo_request(GATEWAY_IP, 0x1234, 7, ping_data);
        net.send_frame(&req);

        let reply_raw = net.recv_frame().expect("expected ICMP echo reply");
        let eth = EthernetFrame::new_checked(&reply_raw).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let ip_repr = Ipv4Repr::parse(&ip, &ChecksumCapabilities::default()).unwrap();
        assert_eq!(ip_repr.src_addr, Ipv4Addr::from(GATEWAY_IP));
        assert_eq!(ip_repr.dst_addr, Ipv4Addr::from(GUEST_IP));
        assert_eq!(ip_repr.next_header, IpProtocol::Icmp);

        let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
        let icmp_repr = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).unwrap();
        assert_eq!(
            icmp_repr,
            Icmpv4Repr::EchoReply {
                ident: 0x1234,
                seq_no: 7,
                data: ping_data,
            }
        );
    }

    #[test]
    fn egress_firewall_blocks_tcp_syn_to_localhost_and_lan_with_rst() {
        let mut net = enabled_net();

        for (idx, blocked_ip) in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
        ]
        .into_iter()
        .enumerate()
        {
            let syn = build_tcp_syn(blocked_ip, 45_000 + idx as u16, 80, 1000);
            net.send_frame(&syn);

            let rst_raw = net
                .recv_frame()
                .expect("expected TCP RST reply for blocked destination");
            let eth = EthernetFrame::new_checked(&rst_raw).unwrap();
            let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
            let ip_repr = Ipv4Repr::parse(&ip, &ChecksumCapabilities::default()).unwrap();
            assert_eq!(ip_repr.src_addr, blocked_ip);
            assert_eq!(ip_repr.dst_addr, Ipv4Addr::from(GUEST_IP));
            assert_eq!(ip_repr.next_header, IpProtocol::Tcp);

            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            let tcp_repr = TcpRepr::parse(
                &tcp,
                &IpAddress::Ipv4(ip_repr.src_addr),
                &IpAddress::Ipv4(ip_repr.dst_addr),
                &ChecksumCapabilities::default(),
            )
            .unwrap();
            assert_eq!(tcp_repr.control, TcpControl::Rst);
            assert_eq!(tcp_repr.src_port, 80);
            assert_eq!(tcp_repr.dst_port, 45_000 + idx as u16);
            assert_eq!(tcp_repr.ack_number, Some(TcpSeqNumber(1001)));
        }

        let stats = net.stats();
        assert_eq!(stats.blocked_connections, 2);
        assert_eq!(stats.active_tcp_flows, 0);
    }

    #[test]
    fn air_gap_toggle_drops_frames_cleanly() {
        let mut net = UserNet::new(NetConfig::default());
        assert!(!net.is_enabled());

        let req = build_arp_request(GATEWAY_IP);
        net.send_frame(&req);
        assert!(net.recv_frame().is_none());
        assert_eq!(net.stats().tx_frames, 0);

        // Enable, enqueue a reply, then disable before reading -> queue is flushed
        net.set_enabled(true);
        assert!(net.is_enabled());
        net.send_frame(&req);
        net.set_enabled(false);
        assert!(!net.is_enabled());
        assert!(net.recv_frame().is_none());
    }

    #[test]
    fn egress_filter_blocks_extended_ipv4_and_ipv6_reserved_cidrs() {
        let new_blocked_v4 = [
            // 240.0.0.0/4 (Class E reserved)
            Ipv4Addr::new(240, 0, 0, 0),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(254, 255, 255, 254),
            // 198.18.0.0/15 (benchmarking / virtual internal)
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 19, 255, 254),
            // 192.0.0.0/24 (IETF protocol assignments)
            Ipv4Addr::new(192, 0, 0, 1),
            Ipv4Addr::new(192, 0, 0, 254),
            // TEST-NET-1/2/3
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(203, 0, 113, 1),
            // 192.88.99.0/24 (6to4 relay anycast)
            Ipv4Addr::new(192, 88, 99, 1),
        ];
        for ip in new_blocked_v4 {
            assert!(
                EgressFilter::is_ipv4_blocked(ip, true),
                "expected reserved IPv4 {ip} to be blocked"
            );
            assert!(!EgressFilter::is_allowed(IpAddr::V4(ip), true));
            assert!(!EgressFilter::is_ipv4_blocked(ip, false));
        }

        // Adjacent public IPv4 addresses remain allowed
        let adjacent_public_v4 = [
            Ipv4Addr::new(223, 255, 255, 254),
            Ipv4Addr::new(198, 17, 255, 254),
            Ipv4Addr::new(198, 20, 0, 1),
            Ipv4Addr::new(192, 0, 1, 1),
            Ipv4Addr::new(192, 0, 3, 1),
            Ipv4Addr::new(198, 51, 99, 1),
            Ipv4Addr::new(203, 0, 112, 1),
            Ipv4Addr::new(192, 88, 98, 1),
        ];
        for ip in adjacent_public_v4 {
            assert!(
                !EgressFilter::is_ipv4_blocked(ip, true),
                "expected adjacent public IPv4 {ip} to be allowed"
            );
        }

        let new_blocked_v6: [Ipv6Addr; 9] = [
            // 64:ff9b::/96 (NAT64 well-known prefix)
            "64:ff9b::127.0.0.1".parse().unwrap(),
            "64:ff9b::1.1.1.1".parse().unwrap(),
            // fec0::/10 (deprecated site-local)
            "fec0::1".parse().unwrap(),
            "feff::1".parse().unwrap(),
            // 100::/64 (discard-only)
            "100::1".parse().unwrap(),
            // 2001:db8::/32 (documentation)
            "2001:db8::1".parse().unwrap(),
            "2001:db8:dead:beef::1".parse().unwrap(),
            // IPv4-mapped reserved ranges delegate to is_ipv4_blocked
            "::ffff:240.0.0.1".parse().unwrap(),
            "::ffff:198.18.0.1".parse().unwrap(),
        ];
        for ip in new_blocked_v6 {
            assert!(
                EgressFilter::is_ipv6_blocked(ip, true),
                "expected reserved IPv6 {ip} to be blocked"
            );
            assert!(!EgressFilter::is_allowed(IpAddr::V6(ip), true));
            assert!(!EgressFilter::is_ipv6_blocked(ip, false));
        }

        let adjacent_public_v6: [Ipv6Addr; 3] = [
            "2001:db9::1".parse().unwrap(),
            "100:0:0:1::1".parse().unwrap(),
            "64:ff9b:2::1".parse().unwrap(),
        ];
        for ip in adjacent_public_v6 {
            assert!(
                !EgressFilter::is_ipv6_blocked(ip, true),
                "expected adjacent public IPv6 {ip} to be allowed"
            );
        }
    }

    #[test]
    fn upstream_dns_to_localhost_or_lan_is_blocked_when_block_lan_enabled() {
        for upstream in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 53),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53),
        ] {
            let mut net = UserNet::new(NetConfig {
                enabled: true,
                block_lan: true,
                upstream_dns: Some(upstream),
            });

            let dns_query = build_udp_frame(
                GUEST_MAC,
                GATEWAY_MAC,
                Ipv4Addr::from(GUEST_IP),
                Ipv4Addr::from(DNS_IP),
                53_123,
                53,
                b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00",
            );
            net.send_frame(&dns_query);

            let stats = net.stats();
            assert_eq!(
                stats.blocked_connections, 1,
                "expected UDP DNS to {upstream} to be blocked"
            );
            assert_eq!(stats.active_udp_flows, 0);
        }
    }

    #[test]
    fn udp_spoofing_from_different_source_is_dropped() {
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        target
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let target_addr = target.local_addr().unwrap();

        let spoofer = UdpSocket::bind("127.0.0.1:0").unwrap();

        let mut net = UserNet::new(NetConfig {
            enabled: true,
            block_lan: false,
            upstream_dns: None,
        });

        let dst_ip = match target_addr.ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => unreachable!(),
        };
        let outbound = build_udp_frame(
            GUEST_MAC,
            GATEWAY_MAC,
            Ipv4Addr::from(GUEST_IP),
            dst_ip,
            40_001,
            target_addr.port(),
            b"hello-target",
        );
        net.send_frame(&outbound);

        let mut recv_buf = [0u8; 128];
        let (n, flow_local_addr) = target
            .recv_from(&mut recv_buf)
            .expect("target should receive guest datagram");
        assert_eq!(&recv_buf[..n], b"hello-target");

        // Send spoofed packet from a different local UDP socket to the NAT flow's ephemeral port.
        spoofer.send_to(b"spoofed-payload", flow_local_addr).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        net.poll();
        assert!(
            net.recv_frame().is_none(),
            "spoofed UDP datagram must be dropped"
        );

        // Now send a legitimate reply from the actual target_addr.
        target.send_to(b"legit-reply", flow_local_addr).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let reply_frame = loop {
            net.poll();
            if let Some(frame) = net.recv_frame() {
                break frame;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for legitimate UDP reply"
            );
            std::thread::sleep(Duration::from_millis(5));
        };

        let eth = EthernetFrame::new_checked(&reply_frame).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(udp.src_port(), target_addr.port());
        assert_eq!(udp.dst_port(), 40_001);
        assert_eq!(udp.payload(), b"legit-reply");
    }

    #[test]
    fn tcp_dns_to_virtual_dns_respects_upstream_egress_policy() {
        // 1. Public upstream DNS: TCP SYN to 10.0.2.3:53 must NOT be blocked as LAN.
        let mut net_public = UserNet::new(NetConfig {
            enabled: true,
            block_lan: true,
            upstream_dns: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        });
        let syn = build_tcp_syn(Ipv4Addr::from(DNS_IP), 49_001, 53, 5000);
        net_public.send_frame(&syn);
        assert_eq!(net_public.stats().blocked_connections, 0);
        assert_eq!(net_public.stats().active_tcp_flows, 1);
        assert!(
            net_public.recv_frame().is_none(),
            "public upstream TCP DNS must not get immediate firewall RST"
        );

        // 2. LAN/loopback upstream DNS with block_lan=true: MUST be blocked with TCP RST from 10.0.2.3:53.
        for upstream in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 53),
        ] {
            let mut net_blocked = UserNet::new(NetConfig {
                enabled: true,
                block_lan: true,
                upstream_dns: Some(upstream),
            });
            let syn = build_tcp_syn(Ipv4Addr::from(DNS_IP), 49_002, 53, 6000);
            net_blocked.send_frame(&syn);

            assert_eq!(net_blocked.stats().blocked_connections, 1);
            assert_eq!(net_blocked.stats().active_tcp_flows, 0);
            let rst_raw = net_blocked
                .recv_frame()
                .expect("expected TCP RST when upstream_dns is blocked");
            let eth = EthernetFrame::new_checked(&rst_raw).unwrap();
            let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
            let ip_repr = Ipv4Repr::parse(&ip, &ChecksumCapabilities::default()).unwrap();
            assert_eq!(ip_repr.src_addr, Ipv4Addr::from(DNS_IP));
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            let tcp_repr = TcpRepr::parse(
                &tcp,
                &IpAddress::Ipv4(ip_repr.src_addr),
                &IpAddress::Ipv4(ip_repr.dst_addr),
                &ChecksumCapabilities::default(),
            )
            .unwrap();
            assert_eq!(tcp_repr.control, TcpControl::Rst);
            assert_eq!(tcp_repr.src_port, 53);
            assert_eq!(tcp_repr.dst_port, 49_002);
        }

        // 3. When block_lan=false, TCP SYN to 10.0.2.3:53 connects to upstream_dns and replies as 10.0.2.3:53.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let listener_addr = listener.local_addr().unwrap();
        let mut net_local = UserNet::new(NetConfig {
            enabled: true,
            block_lan: false,
            upstream_dns: Some(listener_addr),
        });
        let syn = build_tcp_syn(Ipv4Addr::from(DNS_IP), 49_003, 53, 7000);
        net_local.send_frame(&syn);

        let (_accepted, _) = listener.accept().expect("upstream TCP DNS should connect");
        let deadline = Instant::now() + Duration::from_secs(2);
        let syn_ack_raw = loop {
            net_local.poll();
            if let Some(frame) = net_local.recv_frame() {
                break frame;
            }
            assert!(Instant::now() < deadline, "timed out waiting for TCP DNS SYN-ACK");
            std::thread::sleep(Duration::from_millis(5));
        };
        let eth = EthernetFrame::new_checked(&syn_ack_raw).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let ip_repr = Ipv4Repr::parse(&ip, &ChecksumCapabilities::default()).unwrap();
        assert_eq!(ip_repr.src_addr, Ipv4Addr::from(DNS_IP));
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        let tcp_repr = TcpRepr::parse(
            &tcp,
            &IpAddress::Ipv4(ip_repr.src_addr),
            &IpAddress::Ipv4(ip_repr.dst_addr),
            &ChecksumCapabilities::default(),
        )
        .unwrap();
        assert_eq!(tcp_repr.control, TcpControl::Syn);
        assert_eq!(tcp_repr.src_port, 53);
        assert_eq!(tcp_repr.dst_port, 49_003);
        assert_eq!(tcp_repr.ack_number, Some(TcpSeqNumber(7001)));
    }

    #[test]
    fn set_block_lan_true_prunes_existing_lan_flows_immediately() {
        let udp_target = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp_target.local_addr().unwrap().port();
        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();

        let mut net = UserNet::new(NetConfig {
            enabled: true,
            block_lan: false,
            upstream_dns: None,
        });

        let udp_frame = build_udp_frame(
            GUEST_MAC,
            GATEWAY_MAC,
            Ipv4Addr::from(GUEST_IP),
            Ipv4Addr::LOCALHOST,
            41_000,
            udp_port,
            b"ping",
        );
        net.send_frame(&udp_frame);

        let tcp_syn = build_tcp_syn(Ipv4Addr::LOCALHOST, 41_001, tcp_port, 100);
        net.send_frame(&tcp_syn);

        assert_eq!(net.stats().active_udp_flows, 1);
        assert_eq!(net.stats().active_tcp_flows, 1);

        // Enabling block_lan must immediately prune both localhost flows.
        net.set_block_lan(true);
        assert_eq!(net.stats().active_udp_flows, 0);
        assert_eq!(net.stats().active_tcp_flows, 0);
    }

    #[test]
    fn reset_clears_flows_and_rx_queue_while_preserving_config() {
        let udp_target = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp_target.local_addr().unwrap().port();

        let mut net = UserNet::new(NetConfig {
            enabled: true,
            block_lan: false,
            upstream_dns: None,
        });

        // Enqueue an ARP reply in rx_queue and create an active UDP flow.
        net.send_frame(&build_arp_request(GATEWAY_IP));
        net.send_frame(&build_udp_frame(
            GUEST_MAC,
            GATEWAY_MAC,
            Ipv4Addr::from(GUEST_IP),
            Ipv4Addr::LOCALHOST,
            42_000,
            udp_port,
            b"data",
        ));
        assert_eq!(net.stats().active_udp_flows, 1);

        net.reset();

        assert!(net.is_enabled(), "reset must keep config.enabled intact");
        assert_eq!(net.stats().active_udp_flows, 0);
        assert_eq!(net.stats().active_tcp_flows, 0);
        assert!(
            net.recv_frame().is_none(),
            "reset must clear queued RX frames"
        );

        // Verify networking still functions normally after reset.
        net.send_frame(&build_arp_request(GATEWAY_IP));
        assert!(net.recv_frame().is_some());
    }

    #[test]
    fn rx_queue_cap_prevents_unbounded_growth() {
        let mut net = enabled_net();
        let req = build_arp_request(GATEWAY_IP);

        let total_sent = MAX_RX_QUEUE_FRAMES + 200;
        for _ in 0..total_sent {
            net.send_frame(&req);
        }

        let mut received = 0usize;
        while net.recv_frame().is_some() {
            received += 1;
        }
        assert_eq!(received, MAX_RX_QUEUE_FRAMES);
        assert_eq!(net.stats().rx_dropped_frames, 200);
    }

    fn write_qemu_frame(stream: &mut TcpStream, frame: &[u8]) {
        stream
            .write_all(&(frame.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(frame).unwrap();
        stream.flush().unwrap();
    }

    fn read_qemu_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr)?;
        let len = u32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body)?;
        Ok(body)
    }

    #[test]
    fn qemu_net_bridge_roundtrips_arp_and_dhcp_and_respects_air_gap_and_drop() {
        let bridge = QemuNetBridge::start(NetConfig {
            enabled: true,
            block_lan: true,
            ..NetConfig::default()
        })
        .expect("bridge should bind on 127.0.0.1:0");

        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, bridge.port()))
            .expect("test peer should connect to QemuNetBridge");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // 1. ARP request for gateway 10.0.2.2 -> ARP reply
        write_qemu_frame(&mut client, &build_arp_request(GATEWAY_IP));
        let arp_reply = read_qemu_frame(&mut client).expect("expected ARP reply over bridge");
        let eth = EthernetFrame::new_checked(&arp_reply).unwrap();
        let eth_repr = EthernetRepr::parse(&eth).unwrap();
        assert_eq!(eth_repr.ethertype, EthernetProtocol::Arp);
        let arp_pkt = ArpPacket::new_checked(eth.payload()).unwrap();
        let arp_repr = ArpRepr::parse(&arp_pkt).unwrap();
        assert_eq!(
            arp_repr,
            ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: EthernetAddress(GATEWAY_MAC),
                source_protocol_addr: Ipv4Addr::from(GATEWAY_IP),
                target_hardware_addr: EthernetAddress(GUEST_MAC),
                target_protocol_addr: Ipv4Addr::from(GUEST_IP),
            }
        );

        // 2. DHCP Discover -> DHCPOFFER
        let xid = [0x11, 0x22, 0x33, 0x44];
        write_qemu_frame(&mut client, &build_dhcp_client_frame(xid, DHCP_DISCOVER));
        let dhcp_reply = read_qemu_frame(&mut client).expect("expected DHCPOFFER over bridge");
        let eth2 = EthernetFrame::new_checked(&dhcp_reply).unwrap();
        let ip2 = Ipv4Packet::new_checked(eth2.payload()).unwrap();
        let udp2 = UdpPacket::new_checked(ip2.payload()).unwrap();
        assert_eq!(udp2.src_port(), DHCP_SERVER_PORT);
        assert_eq!(udp2.dst_port(), DHCP_CLIENT_PORT);
        assert_eq!(&udp2.payload()[4..8], &xid);
        assert_eq!(&udp2.payload()[240..243], &[53, 1, DHCP_OFFER]);

        let stats = bridge.stats();
        assert!(stats.tx_frames >= 2);
        assert!(stats.rx_frames >= 2);

        // 3. Toggle air-gap off -> subsequent ARP requests produce no reply
        bridge.set_enabled(false);
        client
            .set_read_timeout(Some(Duration::from_millis(120)))
            .unwrap();
        write_qemu_frame(&mut client, &build_arp_request(GATEWAY_IP));
        let err = read_qemu_frame(&mut client).expect_err("air-gapped bridge must not reply");
        assert!(
            matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            "expected read timeout while air-gapped, got {err:?}"
        );

        // 4. Clean Drop shutdown while client is still connected (must not hang)
        let drop_start = Instant::now();
        drop(bridge);
        assert!(
            drop_start.elapsed() < Duration::from_secs(2),
            "QemuNetBridge::drop took too long: {:?}",
            drop_start.elapsed()
        );
    }

    #[test]
    fn qemu_net_bridge_disconnects_on_invalid_frame_length_and_accepts_new_peer() {
        let bridge = QemuNetBridge::start(NetConfig {
            enabled: true,
            block_lan: true,
            ..NetConfig::default()
        })
        .unwrap();

        // Peer 1 sends an oversized (> 65536) length header and must be disconnected.
        let mut bad_peer = TcpStream::connect((Ipv4Addr::LOCALHOST, bridge.port())).unwrap();
        bad_peer
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        bad_peer
            .write_all(&(100_000u32).to_be_bytes())
            .unwrap();
        bad_peer.flush().unwrap();
        let mut eof_buf = [0u8; 16];
        assert_eq!(
            bad_peer.read(&mut eof_buf).unwrap(),
            0,
            "bridge must close peer after invalid length"
        );
        drop(bad_peer);

        // Peer 2 can reconnect cleanly and exchange valid frames.
        let mut good_peer = TcpStream::connect((Ipv4Addr::LOCALHOST, bridge.port())).unwrap();
        good_peer
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write_qemu_frame(&mut good_peer, &build_arp_request(GATEWAY_IP));
        let reply = read_qemu_frame(&mut good_peer).expect("expected ARP reply on new peer");
        let eth = EthernetFrame::new_checked(&reply).unwrap();
        assert_eq!(eth.ethertype(), EthernetProtocol::Arp);
    }

    fn build_tcp_segment(
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        control: TcpControl,
        seq: u32,
        ack: Option<u32>,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp = TcpRepr {
            src_port,
            dst_port,
            control,
            seq_number: TcpSeqNumber(seq as i32),
            ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
            window_len: 32_768,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let tcp_len = tcp.buffer_len();
        let mut buf = vec![0u8; 14 + 20 + tcp_len];
        let eth = EthernetRepr {
            src_addr: EthernetAddress(GUEST_MAC),
            dst_addr: EthernetAddress(GATEWAY_MAC),
            ethertype: EthernetProtocol::Ipv4,
        };
        let mut eth_frame = EthernetFrame::new_unchecked(&mut buf[..]);
        eth.emit(&mut eth_frame);

        let caps = ChecksumCapabilities::default();
        let src_ip = Ipv4Addr::from(GUEST_IP);
        let ip = Ipv4Repr {
            src_addr: src_ip,
            dst_addr: dst_ip,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_len,
            hop_limit: 64,
        };
        let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
        ip.emit(&mut ip_pkt, &caps);

        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp.emit(
            &mut tcp_pkt,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &caps,
        );
        buf
    }

    #[test]
    fn tcp_payload_with_i32_min_relative_seq_does_not_panic() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dst_port = listener.local_addr().unwrap().port();

        let mut net = UserNet::new(NetConfig {
            enabled: true,
            block_lan: false,
            upstream_dns: None,
        });

        let src_port = 51_234u16;
        let guest_isn = 10_000u32;
        let syn = build_tcp_syn(Ipv4Addr::LOCALHOST, src_port, dst_port, guest_isn);
        net.send_frame(&syn);

        let (_accepted, _) = listener.accept().expect("TCP NAT should connect to listener");

        // Wait for SYN-ACK from NAT to capture host ISN.
        let deadline = Instant::now() + Duration::from_secs(2);
        let syn_ack_raw = loop {
            net.poll();
            if let Some(frame) = net.recv_frame() {
                break frame;
            }
            assert!(Instant::now() < deadline, "timed out waiting for SYN-ACK");
            std::thread::sleep(Duration::from_millis(5));
        };
        let eth = EthernetFrame::new_checked(&syn_ack_raw).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        let syn_ack = TcpRepr::parse(
            &tcp,
            &IpAddress::Ipv4(Ipv4Addr::LOCALHOST),
            &IpAddress::Ipv4(Ipv4Addr::from(GUEST_IP)),
            &ChecksumCapabilities::default(),
        )
        .unwrap();
        let host_next_seq = (syn_ack.seq_number.0 as u32).wrapping_add(1);
        let guest_next_seq = guest_isn.wrapping_add(1);

        // Complete 3-way handshake -> Established.
        let ack = build_tcp_segment(
            Ipv4Addr::LOCALHOST,
            src_port,
            dst_port,
            TcpControl::None,
            guest_next_seq,
            Some(host_next_seq),
            &[],
        );
        net.send_frame(&ack);
        while net.recv_frame().is_some() {}

        // Send a payload with seq = guest_next_seq + 0x8000_0000 so (seq - guest_next_seq) as i32 == i32::MIN.
        // Previously `(-rel) as usize` panicked with integer negation overflow!
        let evil_seq = guest_next_seq.wrapping_add(0x8000_0000);
        let evil_pkt = build_tcp_segment(
            Ipv4Addr::LOCALHOST,
            src_port,
            dst_port,
            TcpControl::None,
            evil_seq,
            Some(host_next_seq),
            b"overflow-trigger",
        );
        net.send_frame(&evil_pkt);

        // Must not panic and must emit a duplicate ACK for `guest_next_seq`.
        let dup_ack_raw = net
            .recv_frame()
            .expect("expected duplicate ACK for i32::MIN relative sequence number");
        let eth2 = EthernetFrame::new_checked(&dup_ack_raw).unwrap();
        let ip2 = Ipv4Packet::new_checked(eth2.payload()).unwrap();
        let tcp2 = TcpPacket::new_checked(ip2.payload()).unwrap();
        let dup_ack = TcpRepr::parse(
            &tcp2,
            &IpAddress::Ipv4(Ipv4Addr::LOCALHOST),
            &IpAddress::Ipv4(Ipv4Addr::from(GUEST_IP)),
            &ChecksumCapabilities::default(),
        )
        .unwrap();
        assert_eq!(dup_ack.ack_number, Some(TcpSeqNumber(guest_next_seq as i32)));
    }
}
