//! VirtIO Block device (`virtio-blk`, device ID 2, Slot 0, IRQ 1) backed by `vm_storage::BlockDevice`.

use std::sync::{Arc, Mutex};

use vm_storage::{BlockDevice, SECTOR_SIZE};

use super::{GuestMemory, VirtQueue, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_ID_BLOCK};

// Feature bits
pub const VIRTIO_BLK_F_SIZE_MAX: u64 = 1 << 1;
pub const VIRTIO_BLK_F_SEG_MAX: u64 = 1 << 2;
pub const VIRTIO_BLK_F_BLK_SIZE: u64 = 1 << 6;
pub const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;

// Request types
pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;
pub const VIRTIO_BLK_T_GET_ID: u32 = 8;

// Status codes
pub const VIRTIO_BLK_S_OK: u8 = 0;
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

const REQ_HEADER_LEN: usize = 16;
const BLK_ID_BYTES: &[u8] = b"isovm-blk0";
/// Maximum per-request payload size accepted by `VirtioBlk` (16 MiB) to prevent guest-triggered OOM.
pub const MAX_BLK_REQUEST_BYTES: usize = 16 * 1024 * 1024;

/// VirtIO 1.2 block device backed by a shared [`vm_storage::BlockDevice`].
pub struct VirtioBlk {
    disk: Arc<Mutex<Box<dyn BlockDevice>>>,
    capacity_sectors: u64,
    capacity_bytes: u64,
}

impl VirtioBlk {
    /// Creates a `VirtioBlk` sharing a thread-safe block device handle.
    pub fn new(disk: Arc<Mutex<Box<dyn BlockDevice>>>) -> Self {
        let capacity_bytes = {
            let guard = disk.lock().unwrap_or_else(|e| e.into_inner());
            guard.size_bytes()
        };
        let capacity_sectors = capacity_bytes / (SECTOR_SIZE as u64);
        Self {
            disk,
            capacity_sectors,
            capacity_bytes,
        }
    }

    /// Convenience constructor taking ownership of a boxed [`BlockDevice`].
    pub fn from_disk(disk: Box<dyn BlockDevice>) -> Self {
        Self::new(Arc::new(Mutex::new(disk)))
    }

    /// Returns a cloned handle to the underlying block device (e.g. for snapshot flushing).
    pub fn disk(&self) -> Arc<Mutex<Box<dyn BlockDevice>>> {
        Arc::clone(&self.disk)
    }

    fn build_config_bytes(&self) -> [u8; 24] {
        let mut cfg = [0u8; 24];
        cfg[0..8].copy_from_slice(&self.capacity_sectors.to_le_bytes());
        // size_max (8..12) = 0 (unrestricted)
        cfg[12..16].copy_from_slice(&128u32.to_le_bytes()); // seg_max
        // geometry (16..20) = 0
        cfg[20..24].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes()); // blk_size = 512
        cfg
    }
}

impl VirtioDevice for VirtioBlk {
    fn name(&self) -> &str {
        "virtio-blk"
    }

    fn device_id(&self) -> u32 {
        VIRTIO_ID_BLOCK
    }

    fn device_features(&self) -> u64 {
        VIRTIO_BLK_F_SEG_MAX | VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH | VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        1
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let cfg = self.build_config_bytes();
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
        let Some(q) = queues.get_mut(0) else {
            return (false, false);
        };

        let mut used_notify = false;
        while let Some(chain) = q.pop_chain(mem) {
            let Some(total_writable) = chain.checked_writable_len() else {
                q.push_used(mem, chain.head_index, 0);
                used_notify = true;
                continue;
            };
            if total_writable == 0 {
                q.push_used(mem, chain.head_index, 0);
                used_notify = true;
                continue;
            }

            let mut hdr = [0u8; REQ_HEADER_LEN];
            let hdr_ok = chain
                .read_range(mem, 0, &mut hdr)
                .map_or(false, |n| n == REQ_HEADER_LEN);

            if !hdr_ok {
                let _ = chain.write_at(mem, total_writable - 1, &[VIRTIO_BLK_S_IOERR]);
                q.push_used(mem, chain.head_index, 1);
                used_notify = true;
                continue;
            }

            let req_type = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
            let sector = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
            let byte_offset = sector.checked_mul(SECTOR_SIZE as u64);

            let (status, used_len) = match req_type {
                VIRTIO_BLK_T_IN => {
                    let data_len = total_writable - 1;
                    let valid_range = data_len <= MAX_BLK_REQUEST_BYTES
                        && byte_offset
                            .and_then(|off| off.checked_add(data_len as u64))
                            .map_or(false, |end| end <= self.capacity_bytes);
                    match (valid_range, byte_offset) {
                        (true, Some(off)) => {
                            let mut buf = vec![0u8; data_len];
                            let res = {
                                let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
                                disk.read_at(off, &mut buf)
                            };
                            match res {
                                Ok(()) => {
                                    if chain.write_at(mem, 0, &buf) == Some(data_len) {
                                        (VIRTIO_BLK_S_OK, (data_len + 1) as u32)
                                    } else {
                                        (VIRTIO_BLK_S_IOERR, 1)
                                    }
                                }
                                Err(_) => (VIRTIO_BLK_S_IOERR, 1),
                            }
                        }
                        _ => (VIRTIO_BLK_S_IOERR, 1),
                    }
                }
                VIRTIO_BLK_T_OUT => {
                    let data_len_opt = chain
                        .checked_readable_len()
                        .and_then(|r| r.checked_sub(REQ_HEADER_LEN));
                    match (data_len_opt, byte_offset) {
                        (Some(data_len), Some(off))
                            if data_len <= MAX_BLK_REQUEST_BYTES
                                && off
                                    .checked_add(data_len as u64)
                                    .map_or(false, |end| end <= self.capacity_bytes) =>
                        {
                            let mut buf = vec![0u8; data_len];
                            if chain.read_range(mem, REQ_HEADER_LEN, &mut buf) == Some(data_len) {
                                let res = {
                                    let mut disk =
                                        self.disk.lock().unwrap_or_else(|e| e.into_inner());
                                    disk.write_at(off, &buf)
                                };
                                match res {
                                    Ok(()) => (VIRTIO_BLK_S_OK, 1),
                                    Err(_) => (VIRTIO_BLK_S_IOERR, 1),
                                }
                            } else {
                                (VIRTIO_BLK_S_IOERR, 1)
                            }
                        }
                        _ => (VIRTIO_BLK_S_IOERR, 1),
                    }
                }
                VIRTIO_BLK_T_FLUSH => {
                    let res = {
                        let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
                        disk.flush()
                    };
                    match res {
                        Ok(()) => (VIRTIO_BLK_S_OK, 1),
                        Err(_) => (VIRTIO_BLK_S_IOERR, 1),
                    }
                }
                VIRTIO_BLK_T_GET_ID => {
                    let data_len = (total_writable - 1).min(20);
                    let mut id_buf = [0u8; 20];
                    let copy_len = BLK_ID_BYTES.len().min(data_len);
                    id_buf[..copy_len].copy_from_slice(&BLK_ID_BYTES[..copy_len]);
                    let written = chain.write_at(mem, 0, &id_buf[..data_len]).unwrap_or(0);
                    (VIRTIO_BLK_S_OK, (written + 1) as u32)
                }
                _ => (VIRTIO_BLK_S_UNSUPP, 1),
            };

            let _ = chain.write_at(mem, total_writable - 1, &[status]);
            q.push_used(mem, chain.head_index, used_len);
            used_notify = true;
        }

        (used_notify, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::test_util::{init_device, set_driver_ok, TestQueue, TEST_DRAM_BASE};
    use crate::virtio::{
        VirtioMmio, REG_CONFIG_SPACE, REG_INTERRUPT_ACK, REG_INTERRUPT_STATUS, REG_QUEUE_NOTIFY,
        VIRTIO_MMIO_INT_VRING, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
    };
    use rv64_core::MmioDevice;
    use vm_storage::CowDisk;

    #[test]
    fn virtio_blk_dma_write_read_flush_and_get_id() {
        let disk = CowDisk::in_memory(1024 * 1024); // 1 MiB = 2048 sectors
        let mut mmio = VirtioMmio::new(VirtioBlk::from_disk(Box::new(disk)));
        let mut dram = vec![0u8; 128 * 1024];

        init_device(&mut mmio);

        // Verify config space reports capacity (2048 sectors) and blk_size (512).
        let cap_lo = mmio.read(REG_CONFIG_SPACE, 4);
        let cap_hi = mmio.read(REG_CONFIG_SPACE + 4, 4);
        assert_eq!(cap_lo | (cap_hi << 32), 2048);
        assert_eq!(mmio.read(REG_CONFIG_SPACE + 20, 4), 512);

        let mut q = TestQueue::setup(&mut mmio, 0, 16, TEST_DRAM_BASE + 0x1000);
        set_driver_ok(&mut mmio);

        // --- 1. Write 2 sectors (1024 bytes) at sector 3 using 2 split data descriptors ---
        let hdr_gpa = TEST_DRAM_BASE + 0x4000;
        let data1_gpa = TEST_DRAM_BASE + 0x4100;
        let data2_gpa = TEST_DRAM_BASE + 0x4300;
        let status_gpa = TEST_DRAM_BASE + 0x4500;

        {
            let mut mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);
            mem.write_u32(hdr_gpa, VIRTIO_BLK_T_OUT).unwrap();
            mem.write_u32(hdr_gpa + 4, 0).unwrap();
            mem.write_u64(hdr_gpa + 8, 3).unwrap();
            mem.write_bytes(data1_gpa, &[0xAAu8; 512]).unwrap();
            mem.write_bytes(data2_gpa, &[0x55u8; 512]).unwrap();
            mem.write_bytes(status_gpa, &[0xFF]).unwrap();
        }

        q.write_desc(&mut dram, 0, hdr_gpa, 16, VRING_DESC_F_NEXT, 1);
        q.write_desc(&mut dram, 1, data1_gpa, 512, VRING_DESC_F_NEXT, 2);
        q.write_desc(&mut dram, 2, data2_gpa, 512, VRING_DESC_F_NEXT, 3);
        q.write_desc(&mut dram, 3, status_gpa, 1, VRING_DESC_F_WRITE, 0);
        q.push_avail(&mut dram, 0);
        mmio.write(REG_QUEUE_NOTIFY, 4, 0);

        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));
        assert_eq!(mmio.read(REG_INTERRUPT_STATUS, 4), VIRTIO_MMIO_INT_VRING as u64);
        mmio.write(REG_INTERRUPT_ACK, 4, VIRTIO_MMIO_INT_VRING as u64);
        assert!(!mmio.irq_pending());

        let (used_id, used_len) = q.pop_used(&mut dram).expect("expected used entry");
        assert_eq!(used_id, 0);
        assert_eq!(used_len, 1);
        assert_eq!(dram[(status_gpa - TEST_DRAM_BASE) as usize], VIRTIO_BLK_S_OK);

        // --- 2. Read back the 2 sectors from sector 3 ---
        let rx_buf_gpa = TEST_DRAM_BASE + 0x5000;
        {
            let mut mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);
            mem.write_u32(hdr_gpa, VIRTIO_BLK_T_IN).unwrap();
            mem.write_u64(hdr_gpa + 8, 3).unwrap();
            mem.write_bytes(status_gpa, &[0xFF]).unwrap();
        }
        q.write_desc(&mut dram, 4, hdr_gpa, 16, VRING_DESC_F_NEXT, 5);
        q.write_desc(
            &mut dram,
            5,
            rx_buf_gpa,
            1024,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            6,
        );
        q.write_desc(&mut dram, 6, status_gpa, 1, VRING_DESC_F_WRITE, 0);
        q.push_avail(&mut dram, 4);
        mmio.write(REG_QUEUE_NOTIFY, 4, 0);
        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));

        let (used_id, used_len) = q.pop_used(&mut dram).unwrap();
        assert_eq!(used_id, 4);
        assert_eq!(used_len, 1025);
        assert_eq!(dram[(status_gpa - TEST_DRAM_BASE) as usize], VIRTIO_BLK_S_OK);
        let rx_off = (rx_buf_gpa - TEST_DRAM_BASE) as usize;
        assert!(dram[rx_off..rx_off + 512].iter().all(|&b| b == 0xAA));
        assert!(dram[rx_off + 512..rx_off + 1024].iter().all(|&b| b == 0x55));

        // --- 3. FLUSH & GET_ID ---
        {
            let mut mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);
            mem.write_u32(hdr_gpa, VIRTIO_BLK_T_FLUSH).unwrap();
            mem.write_bytes(status_gpa, &[0xFF]).unwrap();
        }
        q.write_desc(&mut dram, 7, hdr_gpa, 16, VRING_DESC_F_NEXT, 8);
        q.write_desc(&mut dram, 8, status_gpa, 1, VRING_DESC_F_WRITE, 0);
        q.push_avail(&mut dram, 7);
        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));
        let _ = q.pop_used(&mut dram).unwrap();
        assert_eq!(dram[(status_gpa - TEST_DRAM_BASE) as usize], VIRTIO_BLK_S_OK);

        let id_gpa = TEST_DRAM_BASE + 0x6000;
        {
            let mut mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);
            mem.write_u32(hdr_gpa, VIRTIO_BLK_T_GET_ID).unwrap();
            mem.write_bytes(status_gpa, &[0xFF]).unwrap();
        }
        q.write_desc(&mut dram, 9, hdr_gpa, 16, VRING_DESC_F_NEXT, 10);
        q.write_desc(
            &mut dram,
            10,
            id_gpa,
            20,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            11,
        );
        q.write_desc(&mut dram, 11, status_gpa, 1, VRING_DESC_F_WRITE, 0);
        q.push_avail(&mut dram, 9);
        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));
        let (_, len) = q.pop_used(&mut dram).unwrap();
        assert_eq!(len, 21);
        assert_eq!(dram[(status_gpa - TEST_DRAM_BASE) as usize], VIRTIO_BLK_S_OK);
        let id_off = (id_gpa - TEST_DRAM_BASE) as usize;
        assert_eq!(&dram[id_off..id_off + BLK_ID_BYTES.len()], BLK_ID_BYTES);
    }

    #[test]
    fn virtio_blk_rejects_oversized_and_oob_requests_without_allocating() {
        let disk = CowDisk::in_memory(64 * 1024); // 64 KiB = 128 sectors
        let mut mmio = VirtioMmio::new(VirtioBlk::from_disk(Box::new(disk)));
        let mut dram = vec![0u8; 128 * 1024];

        init_device(&mut mmio);
        let mut q = TestQueue::setup(&mut mmio, 0, 16, TEST_DRAM_BASE + 0x1000);
        set_driver_ok(&mut mmio);

        let hdr_gpa = TEST_DRAM_BASE + 0x4000;
        let status_gpa = TEST_DRAM_BASE + 0x4500;

        // 1. Oversized VIRTIO_BLK_T_IN claiming 2 GiB writable buffer -> IOERR, no OOM.
        {
            let mut mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);
            mem.write_u32(hdr_gpa, VIRTIO_BLK_T_IN).unwrap();
            mem.write_u32(hdr_gpa + 4, 0).unwrap();
            mem.write_u64(hdr_gpa + 8, 0).unwrap();
            mem.write_bytes(status_gpa, &[0xFF]).unwrap();
        }
        q.write_desc(&mut dram, 0, hdr_gpa, 16, VRING_DESC_F_NEXT, 1);
        q.write_desc(
            &mut dram,
            1,
            TEST_DRAM_BASE + 0x5000,
            0x8000_0000, // 2 GiB bogus length
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            2,
        );
        q.write_desc(&mut dram, 2, status_gpa, 1, VRING_DESC_F_WRITE, 0);
        q.push_avail(&mut dram, 0);
        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));
        let (id, used_len) = q.pop_used(&mut dram).unwrap();
        assert_eq!(id, 0);
        assert_eq!(used_len, 1);
        assert_eq!(
            dram[(status_gpa - TEST_DRAM_BASE) as usize],
            VIRTIO_BLK_S_IOERR
        );

        // 2. Oversized VIRTIO_BLK_T_OUT claiming 2 GiB readable buffer -> IOERR, no OOM.
        {
            let mut mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);
            mem.write_u32(hdr_gpa, VIRTIO_BLK_T_OUT).unwrap();
            mem.write_u64(hdr_gpa + 8, 0).unwrap();
            mem.write_bytes(status_gpa, &[0xFF]).unwrap();
        }
        q.write_desc(&mut dram, 3, hdr_gpa, 16, VRING_DESC_F_NEXT, 4);
        q.write_desc(
            &mut dram,
            4,
            TEST_DRAM_BASE + 0x5000,
            0x8000_0000,
            VRING_DESC_F_NEXT,
            5,
        );
        q.write_desc(&mut dram, 5, status_gpa, 1, VRING_DESC_F_WRITE, 0);
        q.push_avail(&mut dram, 3);
        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));
        let (_, used_len) = q.pop_used(&mut dram).unwrap();
        assert_eq!(used_len, 1);
        assert_eq!(
            dram[(status_gpa - TEST_DRAM_BASE) as usize],
            VIRTIO_BLK_S_IOERR
        );

        // 3. Out-of-bounds sector read -> IOERR before allocating buffer.
        {
            let mut mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);
            mem.write_u32(hdr_gpa, VIRTIO_BLK_T_IN).unwrap();
            mem.write_u64(hdr_gpa + 8, 128).unwrap(); // past end of 128-sector disk
            mem.write_bytes(status_gpa, &[0xFF]).unwrap();
        }
        q.write_desc(&mut dram, 6, hdr_gpa, 16, VRING_DESC_F_NEXT, 7);
        q.write_desc(
            &mut dram,
            7,
            TEST_DRAM_BASE + 0x5000,
            512,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            8,
        );
        q.write_desc(&mut dram, 8, status_gpa, 1, VRING_DESC_F_WRITE, 0);
        q.push_avail(&mut dram, 6);
        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));
        let (_, used_len) = q.pop_used(&mut dram).unwrap();
        assert_eq!(used_len, 1);
        assert_eq!(
            dram[(status_gpa - TEST_DRAM_BASE) as usize],
            VIRTIO_BLK_S_IOERR
        );
    }
}
