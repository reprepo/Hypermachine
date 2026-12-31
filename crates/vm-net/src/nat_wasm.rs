//! Wasm32 virtual LAN engine (ARP + DHCP + gateway ICMP echo, air-gapped from host sockets).

use std::collections::VecDeque;
use std::net::Ipv4Addr;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    EthernetRepr, Icmpv4Packet, Icmpv4Repr, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket,
};

use crate::dhcp::{handle_dhcp_request, DHCP_CLIENT_PORT, DHCP_SERVER_PORT};
use crate::{NetConfig, NetStats, GATEWAY_IP, GATEWAY_MAC, GUEST_IP, MAX_RX_QUEUE_FRAMES};

/// Sandboxed virtual Ethernet stack for `wasm32` hosts (no OS sockets or `Instant::now`).
pub struct UserNet {
    config: NetConfig,
    rx_queue: VecDeque<Vec<u8>>,
    tx_frames: u64,
    rx_frames: u64,
    rx_dropped_frames: u64,
    blocked_connections: u64,
}

impl UserNet {
    pub fn new(config: NetConfig) -> Self {
        Self {
            config,
            rx_queue: VecDeque::new(),
            tx_frames: 0,
            rx_frames: 0,
            rx_dropped_frames: 0,
            blocked_connections: 0,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.config.enabled = enabled;
        if !enabled {
            self.rx_queue.clear();
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn set_block_lan(&mut self, block: bool) {
        self.config.block_lan = block;
    }

    /// Clear transient network state (queued frames) while preserving [`NetConfig`].
    pub fn reset(&mut self) {
        self.rx_queue.clear();
    }

    pub fn stats(&self) -> NetStats {
        NetStats {
            tx_frames: self.tx_frames,
            rx_frames: self.rx_frames,
            rx_dropped_frames: self.rx_dropped_frames,
            blocked_connections: self.blocked_connections,
            active_tcp_flows: 0,
            active_udp_flows: 0,
        }
    }

    fn push_rx_frame(&mut self, frame: Vec<u8>) {
        if self.rx_queue.len() >= MAX_RX_QUEUE_FRAMES {
            self.rx_dropped_frames = self.rx_dropped_frames.saturating_add(1);
            return;
        }
        self.rx_queue.push_back(frame);
    }

    pub fn poll(&mut self) {}

    pub fn recv_frame(&mut self) -> Option<Vec<u8>> {
        if !self.config.enabled {
            return None;
        }
        let frame = self.rx_queue.pop_front()?;
        self.rx_frames = self.rx_frames.saturating_add(1);
        Some(frame)
    }

    pub fn send_frame(&mut self, frame: &[u8]) {
        if !self.config.enabled {
            return;
        }
        self.tx_frames = self.tx_frames.saturating_add(1);

        let Ok(eth) = EthernetFrame::new_checked(frame) else {
            return;
        };
        let src_mac = eth.src_addr().0;

        match eth.ethertype() {
            EthernetProtocol::Arp => self.handle_arp(eth.payload(), src_mac),
            EthernetProtocol::Ipv4 => self.handle_ipv4(eth.payload(), src_mac),
            _ => {}
        }
    }

    fn handle_arp(&mut self, payload: &[u8], src_mac: [u8; 6]) {
        let Ok(pkt) = ArpPacket::new_checked(payload) else {
            return;
        };
        let Ok(ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr,
            source_protocol_addr,
            target_protocol_addr,
            ..
        }) = ArpRepr::parse(&pkt)
        else {
            return;
        };

        let target: [u8; 4] = target_protocol_addr.octets();
        if target != GATEWAY_IP && target != crate::DNS_IP {
            return;
        }

        let reply = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: EthernetAddress(GATEWAY_MAC),
            source_protocol_addr: target_protocol_addr,
            target_hardware_addr: source_hardware_addr,
            target_protocol_addr: source_protocol_addr,
        };
        let mut buf = vec![0u8; 14 + reply.buffer_len()];
        let eth = EthernetRepr {
            src_addr: EthernetAddress(GATEWAY_MAC),
            dst_addr: EthernetAddress(src_mac),
            ethertype: EthernetProtocol::Arp,
        };
        let mut eth_frame = EthernetFrame::new_unchecked(&mut buf[..]);
        eth.emit(&mut eth_frame);
        let mut arp_pkt = ArpPacket::new_unchecked(eth_frame.payload_mut());
        reply.emit(&mut arp_pkt);
        self.push_rx_frame(buf);
    }

    fn handle_ipv4(&mut self, payload: &[u8], src_mac: [u8; 6]) {
        let Ok(ip) = Ipv4Packet::new_checked(payload) else {
            return;
        };
        let dst_ip = Ipv4Addr::from(ip.dst_addr());
        let src_ip = Ipv4Addr::from(ip.src_addr());

        match ip.next_header() {
            IpProtocol::Udp => {
                let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
                    return;
                };
                if udp.src_port() == DHCP_CLIENT_PORT && udp.dst_port() == DHCP_SERVER_PORT {
                    if let Some(reply) = handle_dhcp_request(udp.payload()) {
                        let dst_mac = if reply.broadcast {
                            [0xff; 6]
                        } else {
                            reply.client_mac
                        };
                        let dst_ip = if reply.broadcast {
                            Ipv4Addr::BROADCAST
                        } else {
                            Ipv4Addr::from(GUEST_IP)
                        };
                        let frame = build_udp_frame(
                            GATEWAY_MAC,
                            dst_mac,
                            Ipv4Addr::from(GATEWAY_IP),
                            dst_ip,
                            DHCP_SERVER_PORT,
                            DHCP_CLIENT_PORT,
                            &reply.payload,
                        );
                        self.push_rx_frame(frame);
                    }
                } else {
                    self.blocked_connections = self.blocked_connections.saturating_add(1);
                }
            }
            IpProtocol::Icmp => {
                if dst_ip != Ipv4Addr::from(GATEWAY_IP) {
                    return;
                }
                let Ok(icmp) = Icmpv4Packet::new_checked(ip.payload()) else {
                    return;
                };
                let Ok(Icmpv4Repr::EchoRequest {
                    ident,
                    seq_no,
                    data,
                }) = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::ignored())
                else {
                    return;
                };
                let reply = Icmpv4Repr::EchoReply {
                    ident,
                    seq_no,
                    data,
                };
                let icmp_len = reply.buffer_len();
                let ip_repr = Ipv4Repr {
                    src_addr: dst_ip,
                    dst_addr: src_ip,
                    next_header: IpProtocol::Icmp,
                    payload_len: icmp_len,
                    hop_limit: 64,
                };
                let mut buf = vec![0u8; 14 + ip_repr.buffer_len() + icmp_len];
                let eth_repr = EthernetRepr {
                    src_addr: EthernetAddress(GATEWAY_MAC),
                    dst_addr: EthernetAddress(src_mac),
                    ethertype: EthernetProtocol::Ipv4,
                };
                let mut eth_frame = EthernetFrame::new_unchecked(&mut buf[..]);
                eth_repr.emit(&mut eth_frame);
                let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
                ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
                let mut icmp_pkt = Icmpv4Packet::new_unchecked(ip_pkt.payload_mut());
                reply.emit(&mut icmp_pkt, &ChecksumCapabilities::default());
                self.push_rx_frame(buf);
            }
            _ => {
                self.blocked_connections = self.blocked_connections.saturating_add(1);
            }
        }
    }
}

fn build_udp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let mut buf = vec![0u8; 14 + ip_repr.buffer_len() + udp_len];
    let eth_repr = EthernetRepr {
        src_addr: EthernetAddress(src_mac),
        dst_addr: EthernetAddress(dst_mac),
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut eth_frame = EthernetFrame::new_unchecked(&mut buf[..]);
    eth_repr.emit(&mut eth_frame);
    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
    ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_pkt.set_src_port(src_port);
    udp_pkt.set_dst_port(dst_port);
    udp_pkt.set_len(udp_len as u16);
    udp_pkt.payload_mut().copy_from_slice(payload);
    udp_pkt.fill_checksum(&src_ip.into(), &dst_ip.into());
    buf
}
