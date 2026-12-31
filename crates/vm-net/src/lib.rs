//! User-mode virtual networking (L2/L3/L4 NAT/DHCP/DNS + localhost/LAN egress firewall).

pub const GUEST_IP: [u8; 4] = [10, 0, 2, 15];
pub const GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
pub const DNS_IP: [u8; 4] = [10, 0, 2, 3];
