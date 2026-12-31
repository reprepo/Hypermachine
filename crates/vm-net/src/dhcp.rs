//! Minimal built-in DHCPv4 server (RFC 2131 / RFC 2132) for the virtual 10.0.2.0/24 subnet.

use crate::{DNS_IP, GATEWAY_IP, GUEST_IP, SUBNET_MASK};

pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;

const BOOTREQUEST: u8 = 1;
const BOOTREPLY: u8 = 2;
const HTYPE_ETHERNET: u8 = 1;
const HLEN_ETHERNET: u8 = 6;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS_SERVER: u8 = 6;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_END: u8 = 255;

pub const DHCP_DISCOVER: u8 = 1;
pub const DHCP_OFFER: u8 = 2;
pub const DHCP_REQUEST: u8 = 3;
pub const DHCP_ACK: u8 = 5;

const LEASE_SECONDS: u32 = 86_400;

/// Parsed DHCP response ready to be wrapped in UDP/IPv4/Ethernet.
pub(crate) struct DhcpReply {
    pub payload: Vec<u8>,
    pub broadcast: bool,
    pub client_mac: [u8; 6],
}

/// Inspect a UDP payload sent from port 68 -> 67 and synthesize a DHCPOFFER or DHCPACK if valid.
pub(crate) fn handle_dhcp_request(payload: &[u8]) -> Option<DhcpReply> {
    // BOOTP header (236 bytes) + 4-byte DHCP magic cookie = 240 bytes minimum.
    if payload.len() < 240 {
        return None;
    }
    if payload[0] != BOOTREQUEST || payload[1] != HTYPE_ETHERNET || payload[2] != HLEN_ETHERNET {
        return None;
    }
    if payload[236..240] != MAGIC_COOKIE {
        return None;
    }

    let msg_type = parse_dhcp_message_type(&payload[240..])?;
    let reply_type = match msg_type {
        DHCP_DISCOVER => DHCP_OFFER,
        DHCP_REQUEST => DHCP_ACK,
        _ => return None,
    };

    let xid = &payload[4..8];
    let flags = u16::from_be_bytes([payload[10], payload[11]]);
    let broadcast = (flags & 0x8000) != 0;
    let mut client_mac = [0u8; 6];
    client_mac.copy_from_slice(&payload[28..34]);

    let mut out = vec![0u8; 300];
    out[0] = BOOTREPLY;
    out[1] = HTYPE_ETHERNET;
    out[2] = HLEN_ETHERNET;
    out[3] = 0; // hops
    out[4..8].copy_from_slice(xid);
    // secs = 0 (bytes 8..10)
    out[10..12].copy_from_slice(&flags.to_be_bytes());
    // ciaddr = 0.0.0.0 (bytes 12..16)
    out[16..20].copy_from_slice(&GUEST_IP); // yiaddr
    out[20..24].copy_from_slice(&GATEWAY_IP); // siaddr
    // giaddr = 0.0.0.0 (bytes 24..28)
    out[28..44].copy_from_slice(&payload[28..44]); // chaddr
    out[236..240].copy_from_slice(&MAGIC_COOKIE);

    let mut idx = 240;
    // Option 53: DHCP Message Type
    out[idx..idx + 3].copy_from_slice(&[OPT_MSG_TYPE, 1, reply_type]);
    idx += 3;
    // Option 54: Server Identifier
    out[idx..idx + 6].copy_from_slice(&[
        OPT_SERVER_ID,
        4,
        GATEWAY_IP[0],
        GATEWAY_IP[1],
        GATEWAY_IP[2],
        GATEWAY_IP[3],
    ]);
    idx += 6;
    // Option 51: Lease Time (86400s)
    let lease = LEASE_SECONDS.to_be_bytes();
    out[idx..idx + 6].copy_from_slice(&[OPT_LEASE_TIME, 4, lease[0], lease[1], lease[2], lease[3]]);
    idx += 6;
    // Option 1: Subnet Mask
    out[idx..idx + 6].copy_from_slice(&[
        OPT_SUBNET_MASK,
        4,
        SUBNET_MASK[0],
        SUBNET_MASK[1],
        SUBNET_MASK[2],
        SUBNET_MASK[3],
    ]);
    idx += 6;
    // Option 3: Router
    out[idx..idx + 6].copy_from_slice(&[
        OPT_ROUTER,
        4,
        GATEWAY_IP[0],
        GATEWAY_IP[1],
        GATEWAY_IP[2],
        GATEWAY_IP[3],
    ]);
    idx += 6;
    // Option 6: DNS Server
    out[idx..idx + 6].copy_from_slice(&[
        OPT_DNS_SERVER,
        4,
        DNS_IP[0],
        DNS_IP[1],
        DNS_IP[2],
        DNS_IP[3],
    ]);
    idx += 6;
    // Option 255: End
    out[idx] = OPT_END;

    Some(DhcpReply {
        payload: out,
        broadcast,
        client_mac,
    })
}

fn parse_dhcp_message_type(options: &[u8]) -> Option<u8> {
    let mut i = 0;
    while i < options.len() {
        let code = options[i];
        if code == 0 {
            // Pad option
            i += 1;
            continue;
        }
        if code == OPT_END {
            break;
        }
        if i + 1 >= options.len() {
            break;
        }
        let len = options[i + 1] as usize;
        if i + 2 + len > options.len() {
            break;
        }
        if code == OPT_MSG_TYPE && len == 1 {
            return Some(options[i + 2]);
        }
        i += 2 + len;
    }
    None
}
