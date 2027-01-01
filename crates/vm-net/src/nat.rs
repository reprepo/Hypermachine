//! User-mode SLIRP/NAT networking engine built on `smoltcp::wire` and `std::net`.

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    EthernetRepr, Icmpv4Packet, Icmpv4Repr, IpAddress, IpProtocol, Ipv4Address, Ipv4Packet,
    Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket,
};

use crate::dhcp::{handle_dhcp_request, DHCP_CLIENT_PORT, DHCP_SERVER_PORT};
use crate::filter::EgressFilter;
use crate::{
    NetConfig, NetStats, DNS_IP, GATEWAY_IP, GATEWAY_MAC, GUEST_IP, MAX_RX_QUEUE_FRAMES,
};

const MAX_UDP_FLOWS: usize = 128;
const MAX_TCP_FLOWS: usize = 128;
const MAX_TCP_TX_BUF_BYTES: usize = 256 * 1024;
const MAX_PENDING_CONNECTS: usize = 32;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MSS: u16 = 1460;
const HOST_RECV_WINDOW: u16 = 32_768;
const BROADCAST_MAC: [u8; 6] = [0xff; 6];

struct PendingConnectGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for PendingConnectGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_pending_connect(counter: &Arc<AtomicUsize>) -> Option<PendingConnectGuard> {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= MAX_PENDING_CONNECTS {
            return None;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(PendingConnectGuard {
                    counter: Arc::clone(counter),
                });
            }
            Err(observed) => current = observed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpFlowKey {
    guest_port: u16,
    virtual_remote_ip: Ipv4Addr,
    virtual_remote_port: u16,
}

struct UdpFlow {
    socket: UdpSocket,
    target_addr: SocketAddr,
    guest_ip: Ipv4Addr,
    guest_mac: [u8; 6],
    virtual_remote_ip: Ipv4Addr,
    virtual_remote_port: u16,
    is_dns: bool,
    last_activity: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpFlowKey {
    guest_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

enum TcpState {
    /// Background thread is executing `TcpStream::connect_timeout`.
    Connecting(Receiver<std::io::Result<TcpStream>>),
    /// SYN-ACK sent to guest; waiting for handshake ACK (or immediate data).
    SynReceived(TcpStream),
    /// Active bidirectional stream.
    Established(TcpStream),
    /// Host sent FIN; waiting for guest FIN/ACK.
    FinWait(TcpStream),
    /// Guest sent FIN; still draining host reads until EOF.
    CloseWait(TcpStream),
    /// Ready for removal.
    Closed,
}

struct TcpFlow {
    state: TcpState,
    target_addr: SocketAddr,
    guest_ip: Ipv4Addr,
    guest_mac: [u8; 6],
    guest_next_seq: u32,
    host_next_seq: u32,
    host_acked_seq: u32,
    guest_window: u16,
    mss: u16,
    tx_buf: VecDeque<u8>,
    last_activity: Instant,
}

/// User-mode virtual network engine (L2 Ethernet <-> host `std::net` NAT + DHCP + DNS + firewall).
pub struct UserNet {
    config: NetConfig,
    rx_queue: VecDeque<Vec<u8>>,
    udp_flows: HashMap<UdpFlowKey, UdpFlow>,
    tcp_flows: HashMap<TcpFlowKey, TcpFlow>,
    pending_connects: Arc<AtomicUsize>,
    isn_counter: u32,
    tx_frames: u64,
    rx_frames: u64,
    rx_dropped_frames: u64,
    blocked_connections: u64,
}

impl UserNet {
    /// Create a new user-mode virtual network instance with the given configuration.
    pub fn new(config: NetConfig) -> Self {
        Self {
            config,
            rx_queue: VecDeque::new(),
            udp_flows: HashMap::new(),
            tcp_flows: HashMap::new(),
            pending_connects: Arc::new(AtomicUsize::new(0)),
            isn_counter: 0x1020_3040,
            tx_frames: 0,
            rx_frames: 0,
            rx_dropped_frames: 0,
            blocked_connections: 0,
        }
    }

    /// Live air-gap switch. Disabling immediately drops queued frames and closes all active NAT flows.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.config.enabled = enabled;
        if !enabled {
            self.reset();
        }
    }

    /// Returns whether virtual networking is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Dynamically toggle the localhost/LAN egress firewall.
    ///
    /// Enabling immediately prunes any active TCP or UDP flows whose target IP is blocked.
    pub fn set_block_lan(&mut self, block: bool) {
        self.config.block_lan = block;
        if block {
            self.udp_flows
                .retain(|_, flow| EgressFilter::is_allowed(flow.target_addr.ip(), true));
            self.tcp_flows
                .retain(|_, flow| EgressFilter::is_allowed(flow.target_addr.ip(), true));
        }
    }

    /// Clear all transient NAT state (active TCP/UDP flows, pending connect receivers,
    /// and queued RX frames) while keeping [`NetConfig`] intact.
    pub fn reset(&mut self) {
        self.udp_flows.clear();
        self.tcp_flows.clear();
        self.rx_queue.clear();
    }

    /// Return current traffic and connection statistics.
    pub fn stats(&self) -> NetStats {
        NetStats {
            tx_frames: self.tx_frames,
            rx_frames: self.rx_frames,
            rx_dropped_frames: self.rx_dropped_frames,
            blocked_connections: self.blocked_connections,
            active_tcp_flows: self.tcp_flows.len(),
            active_udp_flows: self.udp_flows.len(),
        }
    }

    fn push_rx_frame(&mut self, frame: Vec<u8>) {
        if self.rx_queue.len() >= MAX_RX_QUEUE_FRAMES {
            self.rx_dropped_frames = self.rx_dropped_frames.saturating_add(1);
            return;
        }
        self.rx_queue.push_back(frame);
    }

    /// Pop the next Ethernet frame ready to be delivered to guest `virtio-net`.
    pub fn recv_frame(&mut self) -> Option<Vec<u8>> {
        if !self.config.enabled {
            return None;
        }
        let frame = self.rx_queue.pop_front()?;
        self.rx_frames += 1;
        Some(frame)
    }

    /// Process an Ethernet frame transmitted by the guest via `virtio-net`.
    pub fn send_frame(&mut self, eth_frame: &[u8]) {
        if !self.config.enabled {
            return;
        }
        self.tx_frames += 1;

        let Ok(frame) = EthernetFrame::new_checked(eth_frame) else {
            return;
        };
        let Ok(eth_repr) = EthernetRepr::parse(&frame) else {
            return;
        };

        let guest_mac = eth_repr.src_addr.0;
        match eth_repr.ethertype {
            EthernetProtocol::Arp => self.handle_arp(frame.payload()),
            EthernetProtocol::Ipv4 => self.handle_ipv4(guest_mac, frame.payload()),
            _ => {}
        }
    }

    /// Poll all active host TCP/UDP sockets (non-blocking) and reap expired/closed flows.
    pub fn poll(&mut self) {
        if !self.config.enabled {
            return;
        }
        self.poll_udp();
        self.poll_tcp();
    }

    fn next_isn(&mut self) -> u32 {
        self.isn_counter = self.isn_counter.wrapping_add(0x0001_0001);
        self.isn_counter
    }

    fn handle_arp(&mut self, payload: &[u8]) {
        let Ok(arp_pkt) = ArpPacket::new_checked(payload) else {
            return;
        };
        let Ok(arp_repr) = ArpRepr::parse(&arp_pkt) else {
            return;
        };

        let ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr,
            source_protocol_addr,
            target_protocol_addr,
            ..
        } = arp_repr
        else {
            return;
        };

        let gw_ip = Ipv4Address::from(GATEWAY_IP);
        let dns_ip = Ipv4Address::from(DNS_IP);
        if target_protocol_addr != gw_ip && target_protocol_addr != dns_ip {
            return;
        }

        let reply = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: EthernetAddress(GATEWAY_MAC),
            source_protocol_addr: target_protocol_addr,
            target_hardware_addr: source_hardware_addr,
            target_protocol_addr: source_protocol_addr,
        };

        let arp_len = reply.buffer_len();
        let mut out = vec![0u8; 14 + arp_len];
        let eth_repr = EthernetRepr {
            src_addr: EthernetAddress(GATEWAY_MAC),
            dst_addr: source_hardware_addr,
            ethertype: EthernetProtocol::Arp,
        };
        let mut eth_frame = EthernetFrame::new_unchecked(&mut out[..]);
        eth_repr.emit(&mut eth_frame);
        let mut out_arp = ArpPacket::new_unchecked(eth_frame.payload_mut());
        reply.emit(&mut out_arp);

        self.push_rx_frame(out);
    }

    fn handle_ipv4(&mut self, guest_mac: [u8; 6], payload: &[u8]) {
        let Ok(ip_pkt) = Ipv4Packet::new_checked(payload) else {
            return;
        };
        let Ok(ip_repr) = Ipv4Repr::parse(&ip_pkt, &ChecksumCapabilities::ignored()) else {
            return;
        };
        let ip_payload = ip_pkt.payload();

        match ip_repr.next_header {
            IpProtocol::Icmp => self.handle_icmp(guest_mac, &ip_repr, ip_payload),
            IpProtocol::Udp => self.handle_udp(guest_mac, &ip_repr, ip_payload),
            IpProtocol::Tcp => self.handle_tcp(guest_mac, &ip_repr, ip_payload),
            _ => {}
        }
    }

    fn handle_icmp(&mut self, guest_mac: [u8; 6], ip_repr: &Ipv4Repr, payload: &[u8]) {
        let gw_ip = Ipv4Address::from(GATEWAY_IP);
        let dns_ip = Ipv4Address::from(DNS_IP);
        if ip_repr.dst_addr != gw_ip && ip_repr.dst_addr != dns_ip {
            return;
        }

        let Ok(icmp_pkt) = Icmpv4Packet::new_checked(payload) else {
            return;
        };
        let Ok(icmp_repr) = Icmpv4Repr::parse(&icmp_pkt, &ChecksumCapabilities::ignored()) else {
            return;
        };

        let Icmpv4Repr::EchoRequest {
            ident,
            seq_no,
            data,
        } = icmp_repr
        else {
            return;
        };

        let reply = Icmpv4Repr::EchoReply {
            ident,
            seq_no,
            data,
        };
        let icmp_len = reply.buffer_len();
        let mut out = vec![0u8; 14 + 20 + icmp_len];

        let eth_repr = EthernetRepr {
            src_addr: EthernetAddress(GATEWAY_MAC),
            dst_addr: EthernetAddress(guest_mac),
            ethertype: EthernetProtocol::Ipv4,
        };
        let mut eth_frame = EthernetFrame::new_unchecked(&mut out[..]);
        eth_repr.emit(&mut eth_frame);

        let caps = ChecksumCapabilities::default();
        let out_ip_repr = Ipv4Repr {
            src_addr: ip_repr.dst_addr,
            dst_addr: ip_repr.src_addr,
            next_header: IpProtocol::Icmp,
            payload_len: icmp_len,
            hop_limit: 64,
        };
        let mut out_ip = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
        out_ip_repr.emit(&mut out_ip, &caps);

        let mut out_icmp = Icmpv4Packet::new_unchecked(out_ip.payload_mut());
        reply.emit(&mut out_icmp, &caps);

        self.push_rx_frame(out);
    }

    fn handle_udp(&mut self, guest_mac: [u8; 6], ip_repr: &Ipv4Repr, payload: &[u8]) {
        let Ok(udp_pkt) = UdpPacket::new_checked(payload) else {
            return;
        };
        let src_port = udp_pkt.src_port();
        let dst_port = udp_pkt.dst_port();
        let udp_payload = udp_pkt.payload();

        // 1. Built-in DHCPv4 server (UDP 68 -> 67)
        if src_port == DHCP_CLIENT_PORT && dst_port == DHCP_SERVER_PORT {
            if let Some(reply) = handle_dhcp_request(udp_payload) {
                let (dst_mac, dst_ip) = if reply.broadcast {
                    (BROADCAST_MAC, Ipv4Addr::BROADCAST)
                } else {
                    (reply.client_mac, Ipv4Addr::from(GUEST_IP))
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
            return;
        }

        let dst_ip: Ipv4Addr = ip_repr.dst_addr;
        let guest_ip: Ipv4Addr = ip_repr.src_addr;
        let virtual_dns_ip = Ipv4Addr::from(DNS_IP);

        // 2. Virtual DNS relay (10.0.2.3:53 -> upstream_dns)
        let (target_addr, is_dns) = if dst_ip == virtual_dns_ip && dst_port == 53 {
            let Some(upstream) = self.config.upstream_dns else {
                return;
            };
            if !EgressFilter::is_allowed(upstream.ip(), self.config.block_lan) {
                self.blocked_connections += 1;
                return;
            }
            (upstream, true)
        } else {
            // 3. General UDP NAT subject to egress firewall
            if EgressFilter::is_ipv4_blocked(dst_ip, self.config.block_lan) {
                self.blocked_connections += 1;
                return;
            }
            (SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)), false)
        };

        let key = UdpFlowKey {
            guest_port: src_port,
            virtual_remote_ip: dst_ip,
            virtual_remote_port: dst_port,
        };

        if !self.udp_flows.contains_key(&key) {
            if self.udp_flows.len() >= MAX_UDP_FLOWS {
                self.evict_oldest_udp_flow();
            }
            let bind_addr = match target_addr {
                SocketAddr::V4(_) => "0.0.0.0:0",
                SocketAddr::V6(_) => "[::]:0",
            };
            let Ok(socket) = UdpSocket::bind(bind_addr) else {
                return;
            };
            if socket.set_nonblocking(true).is_err() {
                return;
            }
            self.udp_flows.insert(
                key,
                UdpFlow {
                    socket,
                    target_addr,
                    guest_ip,
                    guest_mac,
                    virtual_remote_ip: dst_ip,
                    virtual_remote_port: dst_port,
                    is_dns,
                    last_activity: Instant::now(),
                },
            );
        }

        if let Some(flow) = self.udp_flows.get_mut(&key) {
            flow.guest_ip = guest_ip;
            flow.guest_mac = guest_mac;
            flow.last_activity = Instant::now();
            let _ = flow.socket.send_to(udp_payload, flow.target_addr);
        }
    }

    fn handle_tcp(&mut self, guest_mac: [u8; 6], ip_repr: &Ipv4Repr, payload: &[u8]) {
        let Ok(tcp_pkt) = TcpPacket::new_checked(payload) else {
            return;
        };
        let src_addr = IpAddress::Ipv4(ip_repr.src_addr);
        let dst_addr = IpAddress::Ipv4(ip_repr.dst_addr);
        let Ok(tcp_repr) = TcpRepr::parse(
            &tcp_pkt,
            &src_addr,
            &dst_addr,
            &ChecksumCapabilities::ignored(),
        ) else {
            return;
        };

        let guest_ip: Ipv4Addr = ip_repr.src_addr;
        let remote_ip: Ipv4Addr = ip_repr.dst_addr;
        let guest_port = tcp_repr.src_port;
        let remote_port = tcp_repr.dst_port;
        let guest_seq = tcp_repr.seq_number.0 as u32;
        let virtual_dns_ip = Ipv4Addr::from(DNS_IP);

        // Resolve virtual TCP DNS (10.0.2.3:53 -> upstream_dns) before general egress checks,
        // and enforce the egress firewall on the resolved target address.
        let target_addr = if remote_ip == virtual_dns_ip && remote_port == 53 {
            let Some(upstream) = self.config.upstream_dns else {
                if tcp_repr.control != TcpControl::Rst {
                    let rst_ack = if tcp_repr.control == TcpControl::Syn {
                        guest_seq.wrapping_add(1)
                    } else {
                        guest_seq.wrapping_add(tcp_repr.payload.len() as u32)
                    };
                    let rst_seq = tcp_repr.ack_number.map(|a| a.0 as u32).unwrap_or(0);
                    self.enqueue_tcp_segment(
                        guest_mac,
                        remote_ip,
                        guest_ip,
                        remote_port,
                        guest_port,
                        TcpControl::Rst,
                        rst_seq,
                        Some(rst_ack),
                        0,
                        None,
                        &[],
                    );
                }
                return;
            };
            if !EgressFilter::is_allowed(upstream.ip(), self.config.block_lan) {
                if tcp_repr.control != TcpControl::Rst {
                    self.blocked_connections += 1;
                    let rst_ack = if tcp_repr.control == TcpControl::Syn {
                        guest_seq.wrapping_add(1)
                    } else {
                        guest_seq.wrapping_add(tcp_repr.payload.len() as u32)
                    };
                    let rst_seq = tcp_repr.ack_number.map(|a| a.0 as u32).unwrap_or(0);
                    self.enqueue_tcp_segment(
                        guest_mac,
                        remote_ip,
                        guest_ip,
                        remote_port,
                        guest_port,
                        TcpControl::Rst,
                        rst_seq,
                        Some(rst_ack),
                        0,
                        None,
                        &[],
                    );
                }
                return;
            }
            upstream
        } else {
            if EgressFilter::is_ipv4_blocked(remote_ip, self.config.block_lan) {
                if tcp_repr.control != TcpControl::Rst {
                    self.blocked_connections += 1;
                    let rst_ack = if tcp_repr.control == TcpControl::Syn {
                        guest_seq.wrapping_add(1)
                    } else {
                        guest_seq.wrapping_add(tcp_repr.payload.len() as u32)
                    };
                    let rst_seq = tcp_repr.ack_number.map(|a| a.0 as u32).unwrap_or(0);
                    self.enqueue_tcp_segment(
                        guest_mac,
                        remote_ip,
                        guest_ip,
                        remote_port,
                        guest_port,
                        TcpControl::Rst,
                        rst_seq,
                        Some(rst_ack),
                        0,
                        None,
                        &[],
                    );
                }
                return;
            }
            SocketAddr::V4(SocketAddrV4::new(remote_ip, remote_port))
        };

        let key = TcpFlowKey {
            guest_port,
            remote_ip,
            remote_port,
        };

        // Handle RST immediately
        if tcp_repr.control == TcpControl::Rst {
            self.tcp_flows.remove(&key);
            return;
        }

        // Handle new connection SYN
        if tcp_repr.control == TcpControl::Syn && tcp_repr.ack_number.is_none() {
            if let Some(existing) = self.tcp_flows.get_mut(&key) {
                existing.last_activity = Instant::now();
                // Duplicate SYN while already SynReceived: re-send SYN-ACK
                if matches!(existing.state, TcpState::SynReceived(_)) {
                    let syn_seq = existing.host_next_seq.wrapping_sub(1);
                    let ack_num = existing.guest_next_seq;
                    let mss = existing.mss;
                    let adv_win = existing.advertised_window();
                    self.enqueue_tcp_segment(
                        guest_mac,
                        remote_ip,
                        guest_ip,
                        remote_port,
                        guest_port,
                        TcpControl::Syn,
                        syn_seq,
                        Some(ack_num),
                        adv_win,
                        Some(mss),
                        &[],
                    );
                }
                return;
            }

            // Cap concurrent background connect threads to prevent host thread-bombing.
            let Some(guard) = try_acquire_pending_connect(&self.pending_connects) else {
                return;
            };

            if self.tcp_flows.len() >= MAX_TCP_FLOWS {
                self.evict_oldest_tcp_flow();
            }

            let host_isn = self.next_isn();
            let mss = tcp_repr
                .max_seg_size
                .unwrap_or(DEFAULT_MSS)
                .clamp(536, DEFAULT_MSS);
            let (tx, rx) = mpsc::channel();

            let spawn_res = thread::Builder::new()
                .name("vm-net-connect".to_string())
                .spawn(move || {
                    let _guard = guard;
                    let res =
                        TcpStream::connect_timeout(&target_addr, TCP_CONNECT_TIMEOUT).and_then(
                            |s| {
                                s.set_nonblocking(true)?;
                                let _ = s.set_nodelay(true);
                                Ok(s)
                            },
                        );
                    let _ = tx.send(res);
                });
            if spawn_res.is_err() {
                return;
            }

            self.tcp_flows.insert(
                key,
                TcpFlow {
                    state: TcpState::Connecting(rx),
                    target_addr,
                    guest_ip,
                    guest_mac,
                    guest_next_seq: guest_seq.wrapping_add(1),
                    host_next_seq: host_isn,
                    host_acked_seq: host_isn,
                    guest_window: tcp_repr.window_len.max(1024),
                    mss,
                    tx_buf: VecDeque::new(),
                    last_activity: Instant::now(),
                },
            );
            return;
        }

        // Existing flow packet handling
        let mut send_ack = false;
        let mut send_rst = false;
        let mut remove_flow = false;
        let mut ack_seq_out = 0u32;
        let mut ack_num_out = 0u32;
        let mut adv_win_out = HOST_RECV_WINDOW;

        if let Some(flow) = self.tcp_flows.get_mut(&key) {
            flow.last_activity = Instant::now();
            flow.guest_window = tcp_repr.window_len;

            if let Some(ack_num) = tcp_repr.ack_number {
                let ack_u32 = ack_num.0 as u32;
                // Advance host_acked_seq if ack_u32 is ahead in modular arithmetic
                let diff = ack_u32.wrapping_sub(flow.host_acked_seq) as i32;
                let max_ahead = flow.host_next_seq.wrapping_sub(flow.host_acked_seq) as i32;
                if diff > 0 && diff <= max_ahead {
                    flow.host_acked_seq = ack_u32;
                }
            }

            // Transition SynReceived -> Established on first valid ACK
            if matches!(flow.state, TcpState::SynReceived(_)) && tcp_repr.ack_number.is_some() {
                if let TcpState::SynReceived(stream) =
                    std::mem::replace(&mut flow.state, TcpState::Closed)
                {
                    flow.state = TcpState::Established(stream);
                }
            }

            // Process in-order / partially-overlapping payload (bounded by MAX_TCP_TX_BUF_BYTES)
            if !tcp_repr.payload.is_empty()
                && matches!(
                    flow.state,
                    TcpState::Established(_) | TcpState::FinWait(_)
                )
            {
                let rel = guest_seq.wrapping_sub(flow.guest_next_seq) as i32;
                if rel <= 0 {
                    let skip = rel.unsigned_abs() as usize;
                    if skip < tcp_repr.payload.len() {
                        let new_data = &tcp_repr.payload[skip..];
                        let avail = MAX_TCP_TX_BUF_BYTES.saturating_sub(flow.tx_buf.len());
                        let accept = new_data.len().min(avail);
                        if accept > 0 {
                            flow.tx_buf.extend(&new_data[..accept]);
                            flow.guest_next_seq =
                                flow.guest_next_seq.wrapping_add(accept as u32);
                        }
                    }
                    send_ack = true;
                } else {
                    // Out-of-order segment: send duplicate ACK for expected seq
                    send_ack = true;
                }
            }

            // Flush newly buffered guest TX bytes immediately if possible
            if !flow.tx_buf.is_empty() {
                let tx_buf = &mut flow.tx_buf;
                if let TcpState::SynReceived(stream)
                | TcpState::Established(stream)
                | TcpState::FinWait(stream)
                | TcpState::CloseWait(stream) = &mut flow.state
                {
                    if !flush_tx_buf(stream, tx_buf) {
                        send_rst = true;
                        remove_flow = true;
                    }
                }
            }

            // Handle FIN from guest
            if tcp_repr.control == TcpControl::Fin && !remove_flow {
                let fin_seq = guest_seq.wrapping_add(tcp_repr.payload.len() as u32);
                if fin_seq == flow.guest_next_seq {
                    flow.guest_next_seq = flow.guest_next_seq.wrapping_add(1);
                    send_ack = true;
                    match std::mem::replace(&mut flow.state, TcpState::Closed) {
                        TcpState::Established(stream) => {
                            let _ = stream.shutdown(Shutdown::Write);
                            flow.state = TcpState::CloseWait(stream);
                        }
                        TcpState::FinWait(stream) => {
                            let _ = stream.shutdown(Shutdown::Both);
                            flow.state = TcpState::Closed;
                            remove_flow = true;
                        }
                        other => {
                            flow.state = other;
                        }
                    }
                }
            }

            // If we were in FinWait and guest ACKed our FIN (and no further data expected)
            if matches!(flow.state, TcpState::Closed) {
                remove_flow = true;
            }

            ack_seq_out = flow.host_next_seq;
            ack_num_out = flow.guest_next_seq;
            adv_win_out = flow.advertised_window();
        } else if tcp_repr.control != TcpControl::Rst {
            // Unknown flow -> reply with RST per RFC 793
            let rst_seq = tcp_repr.ack_number.map(|a| a.0 as u32).unwrap_or(0);
            let rst_ack = guest_seq
                .wrapping_add(tcp_repr.payload.len() as u32)
                .wrapping_add(u32::from(tcp_repr.control == TcpControl::Fin));
            self.enqueue_tcp_segment(
                guest_mac,
                remote_ip,
                guest_ip,
                remote_port,
                guest_port,
                TcpControl::Rst,
                rst_seq,
                Some(rst_ack),
                0,
                None,
                &[],
            );
            return;
        }

        if remove_flow {
            self.tcp_flows.remove(&key);
        }

        if send_rst {
            self.enqueue_tcp_segment(
                guest_mac,
                remote_ip,
                guest_ip,
                remote_port,
                guest_port,
                TcpControl::Rst,
                ack_seq_out,
                Some(ack_num_out),
                0,
                None,
                &[],
            );
        } else if send_ack {
            self.enqueue_tcp_segment(
                guest_mac,
                remote_ip,
                guest_ip,
                remote_port,
                guest_port,
                TcpControl::None,
                ack_seq_out,
                Some(ack_num_out),
                adv_win_out,
                None,
                &[],
            );
        }
    }

    fn poll_udp(&mut self) {
        let now = Instant::now();
        let mut expired = Vec::new();
        let mut pending_frames = Vec::new();
        let mut buf = [0u8; 2048];

        for (&key, flow) in &mut self.udp_flows {
            // Drain up to 8 datagrams per flow per poll to prevent starvation.
            for _ in 0..8 {
                match flow.socket.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        if from != flow.target_addr {
                            // Ignore spoofed packets from other host/LAN sources.
                            continue;
                        }
                        flow.last_activity = now;
                        let frame = build_udp_frame(
                            GATEWAY_MAC,
                            flow.guest_mac,
                            flow.virtual_remote_ip,
                            flow.guest_ip,
                            flow.virtual_remote_port,
                            key.guest_port,
                            &buf[..n],
                        );
                        pending_frames.push(frame);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }

            let timeout = if flow.is_dns {
                DNS_IDLE_TIMEOUT
            } else {
                UDP_IDLE_TIMEOUT
            };
            if now.duration_since(flow.last_activity) > timeout {
                expired.push(key);
            }
        }

        for frame in pending_frames {
            self.push_rx_frame(frame);
        }
        for key in expired {
            self.udp_flows.remove(&key);
        }
    }

    fn poll_tcp(&mut self) {
        let now = Instant::now();
        let mut remove_keys = Vec::new();
        let mut outbound_segments: Vec<OutboundTcp> = Vec::new();
        let mut read_buf = [0u8; DEFAULT_MSS as usize];

        for (&key, flow) in &mut self.tcp_flows {
            // 1. Check background connect completion
            if let TcpState::Connecting(rx) = &flow.state {
                match rx.try_recv() {
                    Ok(Ok(stream)) => {
                        flow.last_activity = now;
                        let syn_seq = flow.host_next_seq;
                        flow.host_next_seq = flow.host_next_seq.wrapping_add(1);
                        outbound_segments.push(OutboundTcp {
                            dst_mac: flow.guest_mac,
                            src_ip: key.remote_ip,
                            dst_ip: flow.guest_ip,
                            src_port: key.remote_port,
                            dst_port: key.guest_port,
                            control: TcpControl::Syn,
                            seq: syn_seq,
                            ack: Some(flow.guest_next_seq),
                            window: HOST_RECV_WINDOW,
                            mss: Some(flow.mss),
                            payload: Vec::new(),
                        });
                        flow.state = TcpState::SynReceived(stream);
                    }
                    Ok(Err(_)) | Err(TryRecvError::Disconnected) => {
                        outbound_segments.push(OutboundTcp {
                            dst_mac: flow.guest_mac,
                            src_ip: key.remote_ip,
                            dst_ip: flow.guest_ip,
                            src_port: key.remote_port,
                            dst_port: key.guest_port,
                            control: TcpControl::Rst,
                            seq: flow.host_next_seq,
                            ack: Some(flow.guest_next_seq),
                            window: 0,
                            mss: None,
                            payload: Vec::new(),
                        });
                        flow.state = TcpState::Closed;
                        remove_keys.push(key);
                    }
                    Err(TryRecvError::Empty) => {}
                }
                continue;
            }

            // 2. Flush pending guest -> host bytes
            if !flow.tx_buf.is_empty() {
                let tx_buf = &mut flow.tx_buf;
                if let TcpState::SynReceived(stream)
                | TcpState::Established(stream)
                | TcpState::FinWait(stream)
                | TcpState::CloseWait(stream) = &mut flow.state
                {
                    if !flush_tx_buf(stream, tx_buf) {
                        outbound_segments.push(OutboundTcp {
                            dst_mac: flow.guest_mac,
                            src_ip: key.remote_ip,
                            dst_ip: flow.guest_ip,
                            src_port: key.remote_port,
                            dst_port: key.guest_port,
                            control: TcpControl::Rst,
                            seq: flow.host_next_seq,
                            ack: Some(flow.guest_next_seq),
                            window: 0,
                            mss: None,
                            payload: Vec::new(),
                        });
                        flow.state = TcpState::Closed;
                        remove_keys.push(key);
                        continue;
                    }
                }
            }

            // 3. Read host -> guest data for Established / CloseWait flows
            if matches!(flow.state, TcpState::Established(_) | TcpState::CloseWait(_)) {
                for _ in 0..8 {
                    let in_flight = flow.host_next_seq.wrapping_sub(flow.host_acked_seq);
                    let avail_win = (flow.guest_window as u32).saturating_sub(in_flight);
                    let max_read = (flow.mss as usize).min(avail_win as usize).min(read_buf.len());
                    if max_read == 0 {
                        break;
                    }

                    let adv_win = flow.advertised_window();
                    let Some(stream) = flow.stream_mut() else {
                        break;
                    };

                    match stream.read(&mut read_buf[..max_read]) {
                        Ok(0) => {
                            // Remote host closed its write side -> send FIN|ACK
                            flow.last_activity = now;
                            let fin_seq = flow.host_next_seq;
                            flow.host_next_seq = flow.host_next_seq.wrapping_add(1);
                            outbound_segments.push(OutboundTcp {
                                dst_mac: flow.guest_mac,
                                src_ip: key.remote_ip,
                                dst_ip: flow.guest_ip,
                                src_port: key.remote_port,
                                dst_port: key.guest_port,
                                control: TcpControl::Fin,
                                seq: fin_seq,
                                ack: Some(flow.guest_next_seq),
                                window: adv_win,
                                mss: None,
                                payload: Vec::new(),
                            });
                            match std::mem::replace(&mut flow.state, TcpState::Closed) {
                                TcpState::Established(s) => {
                                    flow.state = TcpState::FinWait(s);
                                }
                                TcpState::CloseWait(_) => {
                                    flow.state = TcpState::Closed;
                                    remove_keys.push(key);
                                }
                                other => {
                                    flow.state = other;
                                }
                            }
                            break;
                        }
                        Ok(n) => {
                            flow.last_activity = now;
                            let seg_seq = flow.host_next_seq;
                            flow.host_next_seq = flow.host_next_seq.wrapping_add(n as u32);
                            outbound_segments.push(OutboundTcp {
                                dst_mac: flow.guest_mac,
                                src_ip: key.remote_ip,
                                dst_ip: flow.guest_ip,
                                src_port: key.remote_port,
                                dst_port: key.guest_port,
                                control: TcpControl::Psh,
                                seq: seg_seq,
                                ack: Some(flow.guest_next_seq),
                                window: adv_win,
                                mss: None,
                                payload: read_buf[..n].to_vec(),
                            });
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => {
                            outbound_segments.push(OutboundTcp {
                                dst_mac: flow.guest_mac,
                                src_ip: key.remote_ip,
                                dst_ip: flow.guest_ip,
                                src_port: key.remote_port,
                                dst_port: key.guest_port,
                                control: TcpControl::Rst,
                                seq: flow.host_next_seq,
                                ack: Some(flow.guest_next_seq),
                                window: 0,
                                mss: None,
                                payload: Vec::new(),
                            });
                            flow.state = TcpState::Closed;
                            remove_keys.push(key);
                            break;
                        }
                    }
                }
            }

            // 4. Reap idle flows
            if matches!(flow.state, TcpState::Closed)
                || now.duration_since(flow.last_activity) > TCP_IDLE_TIMEOUT
            {
                remove_keys.push(key);
            }
        }

        for seg in outbound_segments {
            self.enqueue_tcp_segment(
                seg.dst_mac,
                seg.src_ip,
                seg.dst_ip,
                seg.src_port,
                seg.dst_port,
                seg.control,
                seg.seq,
                seg.ack,
                seg.window,
                seg.mss,
                &seg.payload,
            );
        }

        for key in remove_keys {
            self.tcp_flows.remove(&key);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_tcp_segment(
        &mut self,
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        control: TcpControl,
        seq: u32,
        ack: Option<u32>,
        window_len: u16,
        max_seg_size: Option<u16>,
        payload: &[u8],
    ) {
        let tcp_repr = TcpRepr {
            src_port,
            dst_port,
            control,
            seq_number: TcpSeqNumber(seq as i32),
            ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
            window_len,
            window_scale: None,
            max_seg_size,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let tcp_len = tcp_repr.buffer_len();
        let mut out = vec![0u8; 14 + 20 + tcp_len];

        let eth_repr = EthernetRepr {
            src_addr: EthernetAddress(GATEWAY_MAC),
            dst_addr: EthernetAddress(dst_mac),
            ethertype: EthernetProtocol::Ipv4,
        };
        let mut eth_frame = EthernetFrame::new_unchecked(&mut out[..]);
        eth_repr.emit(&mut eth_frame);

        let caps = ChecksumCapabilities::default();
        let ip_repr = Ipv4Repr {
            src_addr: src_ip,
            dst_addr: dst_ip,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_len,
            hop_limit: 64,
        };
        let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
        ip_repr.emit(&mut ip_pkt, &caps);

        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp_repr.emit(
            &mut tcp_pkt,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &caps,
        );

        self.push_rx_frame(out);
    }

    fn evict_oldest_udp_flow(&mut self) {
        if let Some((&oldest_key, _)) = self
            .udp_flows
            .iter()
            .min_by_key(|(_, flow)| flow.last_activity)
        {
            self.udp_flows.remove(&oldest_key);
        }
    }

    fn evict_oldest_tcp_flow(&mut self) {
        if let Some((&oldest_key, _)) = self
            .tcp_flows
            .iter()
            .min_by_key(|(_, flow)| flow.last_activity)
        {
            self.tcp_flows.remove(&oldest_key);
        }
    }
}

struct OutboundTcp {
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    window: u16,
    mss: Option<u16>,
    payload: Vec<u8>,
}

impl TcpFlow {
    fn advertised_window(&self) -> u16 {
        let avail = MAX_TCP_TX_BUF_BYTES.saturating_sub(self.tx_buf.len());
        avail.min(HOST_RECV_WINDOW as usize) as u16
    }

    fn stream_mut(&mut self) -> Option<&mut TcpStream> {
        match &mut self.state {
            TcpState::SynReceived(s)
            | TcpState::Established(s)
            | TcpState::FinWait(s)
            | TcpState::CloseWait(s) => Some(s),
            TcpState::Connecting(_) | TcpState::Closed => None,
        }
    }
}

/// Write as many bytes as possible from `tx_buf` into non-blocking `stream`.
/// Returns `false` on fatal write error (caller should reset the flow).
fn flush_tx_buf(stream: &mut TcpStream, tx_buf: &mut VecDeque<u8>) -> bool {
    while !tx_buf.is_empty() {
        let (front, _) = tx_buf.as_slices();
        if front.is_empty() {
            tx_buf.make_contiguous();
            continue;
        }
        match stream.write(front) {
            Ok(0) => return false,
            Ok(n) => {
                tx_buf.drain(..n);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => return false,
        }
    }
    true
}

/// Build an Ethernet + IPv4 + UDP frame with computed IPv4 and UDP checksums.
pub(crate) fn build_udp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut out = vec![0u8; 14 + 20 + udp_len];

    let eth_repr = EthernetRepr {
        src_addr: EthernetAddress(src_mac),
        dst_addr: EthernetAddress(dst_mac),
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut eth_frame = EthernetFrame::new_unchecked(&mut out[..]);
    eth_repr.emit(&mut eth_frame);

    let caps = ChecksumCapabilities::default();
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
    ip_repr.emit(&mut ip_pkt, &caps);

    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_pkt.set_src_port(src_port);
    udp_pkt.set_dst_port(dst_port);
    udp_pkt.set_len(udp_len as u16);
    udp_pkt.payload_mut().copy_from_slice(payload);
    udp_pkt.fill_checksum(&IpAddress::Ipv4(src_ip), &IpAddress::Ipv4(dst_ip));

    out
}
