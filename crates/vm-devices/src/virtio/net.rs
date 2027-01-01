//! VirtIO Network device (`virtio-net`, device ID 1, Slot 1, IRQ 2) backed by `vm_net::UserNet`.

use std::sync::{Arc, Mutex};

use vm_net::{UserNet, GUEST_MAC};

use super::{GuestMemory, VirtQueue, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_ID_NET};

// Feature bits (VirtIO 1.2 Section 5.1.3)
pub const VIRTIO_NET_F_MAC: u64 = 1 << 5;
pub const VIRTIO_NET_F_STATUS: u64 = 1 << 16;

// Link status bit in config space
pub const VIRTIO_NET_S_LINK_UP: u16 = 1;

/// Size of `struct virtio_net_hdr_v1` in modern VirtIO 1.0+ mode (12 bytes).
pub const VIRTIO_NET_HDR_LEN: usize = 12;
/// Maximum TX descriptor chain length accepted from the guest (64 KiB + 64 B header slack).
pub const MAX_NET_TX_BYTES: usize = 65536 + 64;

const RX_QUEUE: usize = 0;
const TX_QUEUE: usize = 1;

/// VirtIO 1.2 Ethernet adapter bridging guest L2 frames to [`vm_net::UserNet`].
pub struct VirtioNet {
    net: Arc<Mutex<UserNet>>,
    mac: [u8; 6],
    last_link_up: bool,
}

impl VirtioNet {
    /// Creates a `VirtioNet` using the default IsoVM guest MAC ([`vm_net::GUEST_MAC`]).
    pub fn new(net: Arc<Mutex<UserNet>>) -> Self {
        Self::with_mac(net, GUEST_MAC)
    }

    /// Creates a `VirtioNet` with an explicit 6-byte Ethernet MAC address.
    pub fn with_mac(net: Arc<Mutex<UserNet>>, mac: [u8; 6]) -> Self {
        let last_link_up = net
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_enabled();
        Self {
            net,
            mac,
            last_link_up,
        }
    }

    /// Returns a cloned handle to the underlying [`UserNet`] (for live air-gap toggle and stats).
    pub fn net(&self) -> Arc<Mutex<UserNet>> {
        Arc::clone(&self.net)
    }

    /// Returns the guest MAC address advertised in VirtIO config space.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }
}

impl VirtioDevice for VirtioNet {
    fn name(&self) -> &str {
        "virtio-net"
    }

    fn device_id(&self) -> u32 {
        VIRTIO_ID_NET
    }

    fn device_features(&self) -> u64 {
        VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS | VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        2
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let link_up = self
            .net
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_enabled();
        let status: u16 = if link_up { VIRTIO_NET_S_LINK_UP } else { 0 };

        let mut cfg = [0u8; 8];
        cfg[0..6].copy_from_slice(&self.mac);
        cfg[6..8].copy_from_slice(&status.to_le_bytes());

        let off = offset as usize;
        for (i, dst) in data.iter_mut().enumerate() {
            *dst = cfg.get(off + i).copied().unwrap_or(0);
        }
    }

    fn process_queues(
        &mut self,
        queues: &mut [VirtQueue],
        mem: &mut GuestMemory<'_>,
    ) -> (bool, bool) {
        if queues.len() < 2 {
            return (false, false);
        }

        let mut net = self.net.lock().unwrap_or_else(|e| e.into_inner());
        net.poll();

        let link_up = net.is_enabled();
        let config_notify = link_up != self.last_link_up;
        self.last_link_up = link_up;

        let mut used_notify = false;

        // 1. Drain TX queue (Queue 1): strip 12-byte virtio_net_hdr_v1 and send L2 frame.
        while let Some(chain) = queues[TX_QUEUE].pop_chain(mem) {
            if let Ok(raw) = chain.read_all_capped(mem, MAX_NET_TX_BYTES) {
                if raw.len() > VIRTIO_NET_HDR_LEN {
                    net.send_frame(&raw[VIRTIO_NET_HDR_LEN..]);
                }
            }
            queues[TX_QUEUE].push_used(mem, chain.head_index, 0);
            used_notify = true;
        }

        // 2. Deliver pending RX frames (Queue 0): prepend 12-byte zero virtio_net_hdr_v1.
        while queues[RX_QUEUE].has_avail(mem) {
            let Some(frame) = net.recv_frame() else {
                break;
            };
            let Some(chain) = queues[RX_QUEUE].pop_chain(mem) else {
                break;
            };

            let mut packet = Vec::with_capacity(VIRTIO_NET_HDR_LEN + frame.len());
            packet.extend_from_slice(&[0u8; VIRTIO_NET_HDR_LEN]);
            packet.extend_from_slice(&frame);

            let written = chain.write_all(mem, &packet).unwrap_or(0);
            queues[RX_QUEUE].push_used(mem, chain.head_index, written as u32);
            used_notify = true;
        }

        (used_notify, config_notify)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::test_util::{init_device, set_driver_ok, TestQueue, TEST_DRAM_BASE};
    use crate::virtio::{
        VirtioMmio, REG_CONFIG_SPACE, REG_INTERRUPT_STATUS, REG_QUEUE_NOTIFY,
        VIRTIO_MMIO_INT_CONFIG, VIRTIO_MMIO_INT_VRING, VRING_DESC_F_WRITE,
    };
    use rv64_core::MmioDevice;
    use vm_net::{NetConfig, GATEWAY_IP, GATEWAY_MAC, GUEST_IP};

    fn build_arp_request_for_gateway() -> Vec<u8> {
        let mut frame = vec![0u8; 42];
        // Ethernet header
        frame[0..6].copy_from_slice(&[0xff; 6]);
        frame[6..12].copy_from_slice(&GUEST_MAC);
        frame[12..14].copy_from_slice(&[0x08, 0x06]); // ARP
        // ARP payload
        frame[14..16].copy_from_slice(&1u16.to_be_bytes()); // Ethernet
        frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
        frame[18] = 6;
        frame[19] = 4;
        frame[20..22].copy_from_slice(&1u16.to_be_bytes()); // Request
        frame[22..28].copy_from_slice(&GUEST_MAC);
        frame[28..32].copy_from_slice(&GUEST_IP);
        frame[32..38].copy_from_slice(&[0; 6]);
        frame[38..42].copy_from_slice(&GATEWAY_IP);
        frame
    }

    #[test]
    fn virtio_net_arp_roundtrip_and_live_airgap_toggle() {
        let user_net = Arc::new(Mutex::new(UserNet::new(NetConfig {
            enabled: true,
            block_lan: true,
            upstream_dns: None,
        })));
        let mut mmio = VirtioMmio::new(VirtioNet::new(Arc::clone(&user_net)));
        let mut dram = vec![0u8; 128 * 1024];

        init_device(&mut mmio);

        // Verify MAC & link status in config space.
        let mut read_mac = [0u8; 6];
        for (i, slot) in read_mac.iter_mut().enumerate() {
            *slot = mmio.read(REG_CONFIG_SPACE + i as u64, 1) as u8;
        }
        assert_eq!(read_mac, GUEST_MAC);
        assert_eq!(
            mmio.read(REG_CONFIG_SPACE + 6, 2),
            VIRTIO_NET_S_LINK_UP as u64
        );

        let mut rxq = TestQueue::setup(&mut mmio, 0, 16, TEST_DRAM_BASE + 0x1000);
        let mut txq = TestQueue::setup(&mut mmio, 1, 16, TEST_DRAM_BASE + 0x2000);
        set_driver_ok(&mut mmio);

        // Post an RX buffer in Queue 0.
        let rx_buf_gpa = TEST_DRAM_BASE + 0x4000;
        rxq.write_desc(&mut dram, 0, rx_buf_gpa, 1536, VRING_DESC_F_WRITE, 0);
        rxq.push_avail(&mut dram, 0);

        // Build TX buffer: 12-byte zero virtio_net_hdr_v1 + 42-byte ARP request.
        let tx_buf_gpa = TEST_DRAM_BASE + 0x5000;
        let arp_req = build_arp_request_for_gateway();
        let mut tx_pkt = vec![0u8; VIRTIO_NET_HDR_LEN];
        tx_pkt.extend_from_slice(&arp_req);
        {
            let mut mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);
            mem.write_bytes(tx_buf_gpa, &tx_pkt).unwrap();
        }
        txq.write_desc(&mut dram, 0, tx_buf_gpa, tx_pkt.len() as u32, 0, 0);
        txq.push_avail(&mut dram, 0);
        mmio.write(REG_QUEUE_NOTIFY, 4, 1);

        // Poll processes TX ARP request and immediately delivers ARP reply into RX buffer!
        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));
        assert_ne!(
            mmio.read(REG_INTERRUPT_STATUS, 4) & (VIRTIO_MMIO_INT_VRING as u64),
            0
        );

        let (tx_id, tx_len) = txq.pop_used(&mut dram).expect("expected TX completion");
        assert_eq!(tx_id, 0);
        assert_eq!(tx_len, 0);

        let (rx_id, rx_len) = rxq.pop_used(&mut dram).expect("expected RX ARP reply");
        assert_eq!(rx_id, 0);
        assert_eq!(rx_len as usize, VIRTIO_NET_HDR_LEN + 42);

        let rx_off = (rx_buf_gpa - TEST_DRAM_BASE) as usize;
        // 12-byte virtio_net_hdr is zeroed.
        assert_eq!(&dram[rx_off..rx_off + VIRTIO_NET_HDR_LEN], &[0u8; 12]);

        let eth = &dram[rx_off + VIRTIO_NET_HDR_LEN..rx_off + VIRTIO_NET_HDR_LEN + 42];
        assert_eq!(&eth[0..6], &GUEST_MAC);
        assert_eq!(&eth[6..12], &GATEWAY_MAC);
        assert_eq!(&eth[12..14], &[0x08, 0x06]); // ARP
        assert_eq!(&eth[20..22], &[0x00, 0x02]); // ARP Reply
        assert_eq!(&eth[22..28], &GATEWAY_MAC);
        assert_eq!(&eth[28..32], &GATEWAY_IP);
        assert_eq!(&eth[32..38], &GUEST_MAC);
        assert_eq!(&eth[38..42], &GUEST_IP);

        // Toggle air-gap mode off -> link status updates and config change IRQ fires.
        user_net.lock().unwrap().set_enabled(false);
        assert_eq!(mmio.read(REG_CONFIG_SPACE + 6, 2), 0);
        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));
        assert_ne!(
            mmio.read(REG_INTERRUPT_STATUS, 4) & (VIRTIO_MMIO_INT_CONFIG as u64),
            0
        );
    }

    #[test]
    fn virtio_net_drops_oversized_tx_chain_without_allocating() {
        let user_net = Arc::new(Mutex::new(UserNet::new(NetConfig {
            enabled: true,
            block_lan: true,
            upstream_dns: None,
        })));
        let mut mmio = VirtioMmio::new(VirtioNet::new(Arc::clone(&user_net)));
        let mut dram = vec![0u8; 128 * 1024];

        init_device(&mut mmio);
        let _rxq = TestQueue::setup(&mut mmio, 0, 16, TEST_DRAM_BASE + 0x1000);
        let mut txq = TestQueue::setup(&mut mmio, 1, 16, TEST_DRAM_BASE + 0x2000);
        set_driver_ok(&mut mmio);

        // Submit an adversarial 2 GiB TX descriptor -> dropped cleanly, no OOM.
        txq.write_desc(&mut dram, 0, TEST_DRAM_BASE + 0x5000, 0x8000_0000, 0, 0);
        txq.push_avail(&mut dram, 0);
        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));

        let (tx_id, tx_len) = txq.pop_used(&mut dram).expect("expected TX used entry");
        assert_eq!(tx_id, 0);
        assert_eq!(tx_len, 0);
        assert_eq!(user_net.lock().unwrap().stats().tx_frames, 0);
    }
}
