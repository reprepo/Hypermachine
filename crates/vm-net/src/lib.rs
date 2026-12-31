//! User-mode virtual networking (L2/L3/L4 NAT/DHCP/DNS + localhost/LAN egress firewall).

mod dhcp;
mod filter;
#[cfg(not(target_arch = "wasm32"))]
mod nat;
#[cfg(target_arch = "wasm32")]
mod nat_wasm;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

pub use filter::EgressFilter;
#[cfg(not(target_arch = "wasm32"))]
pub use nat::UserNet;
#[cfg(target_arch = "wasm32")]
pub use nat_wasm::UserNet;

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
    pub blocked_connections: u64,
    pub active_tcp_flows: usize,
    pub active_udp_flows: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
}
