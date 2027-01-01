//! Modern VirtIO-MMIO v2 transport and device implementations (blk, net, gpu, input, rng).

pub mod blk;
pub mod gpu;
pub mod input;
pub mod net;
pub mod rng;

use rv64_core::MmioDevice;
use serde::{Deserialize, Serialize};

pub use blk::VirtioBlk;
pub use gpu::{
    GpuFramebufferState, GpuRect, GpuResourceSnapshot, VirtioGpu, VirtioGpuSnapshot,
    VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
    VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM, VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM,
};
pub use input::{
    VirtioInput, VirtioInputEvent, VirtioInputHandle, ABS_MAX, ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE,
    BTN_RIGHT, EV_ABS, EV_KEY, EV_SYN, SYN_REPORT,
};
pub use net::VirtioNet;
pub use rng::VirtioRng;

// --- VirtIO-MMIO v2 constants ---
pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976; // "virt"
pub const VIRTIO_MMIO_VERSION: u32 = 2;
pub const VIRTIO_MMIO_VENDOR_ID: u32 = 0x554d_4551; // "QEMU"

// Device IDs (VirtIO 1.2 Section 5)
pub const VIRTIO_ID_NET: u32 = 1;
pub const VIRTIO_ID_BLOCK: u32 = 2;
pub const VIRTIO_ID_RNG: u32 = 4;
pub const VIRTIO_ID_GPU: u32 = 16;
pub const VIRTIO_ID_INPUT: u32 = 18;

// Common feature bits
pub const VIRTIO_F_RING_INDIRECT_DESC: u64 = 1 << 28;
pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;

// Status register bits
pub const VIRTIO_STATUS_ACKNOWLEDGE: u32 = 1;
pub const VIRTIO_STATUS_DRIVER: u32 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u32 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u32 = 8;
pub const VIRTIO_STATUS_FAILED: u32 = 128;

// Interrupt status bits
pub const VIRTIO_MMIO_INT_VRING: u32 = 1 << 0;
pub const VIRTIO_MMIO_INT_CONFIG: u32 = 1 << 1;

// Split virtqueue descriptor flags
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_DESC_F_INDIRECT: u16 = 4;

// VirtIO-MMIO v2 register offsets
pub const REG_MAGIC_VALUE: u64 = 0x000;
pub const REG_VERSION: u64 = 0x004;
pub const REG_DEVICE_ID: u64 = 0x008;
pub const REG_VENDOR_ID: u64 = 0x00c;
pub const REG_DEVICE_FEATURES: u64 = 0x010;
pub const REG_DEVICE_FEATURES_SEL: u64 = 0x014;
pub const REG_DRIVER_FEATURES: u64 = 0x020;
pub const REG_DRIVER_FEATURES_SEL: u64 = 0x024;
pub const REG_QUEUE_SEL: u64 = 0x030;
pub const REG_QUEUE_NUM_MAX: u64 = 0x034;
pub const REG_QUEUE_NUM: u64 = 0x038;
pub const REG_QUEUE_READY: u64 = 0x044;
pub const REG_QUEUE_NOTIFY: u64 = 0x050;
pub const REG_INTERRUPT_STATUS: u64 = 0x060;
pub const REG_INTERRUPT_ACK: u64 = 0x064;
pub const REG_STATUS: u64 = 0x070;
pub const REG_QUEUE_DESC_LOW: u64 = 0x080;
pub const REG_QUEUE_DESC_HIGH: u64 = 0x084;
pub const REG_QUEUE_DRIVER_LOW: u64 = 0x090;
pub const REG_QUEUE_DRIVER_HIGH: u64 = 0x094;
pub const REG_QUEUE_DEVICE_LOW: u64 = 0x0a0;
pub const REG_QUEUE_DEVICE_HIGH: u64 = 0x0a4;
pub const REG_CONFIG_GENERATION: u64 = 0x0fc;
pub const REG_CONFIG_SPACE: u64 = 0x100;

/// Safe helper for VirtIO DMA reads and writes against guest physical DRAM.
pub struct GuestMemory<'a> {
    dram: &'a mut [u8],
    dram_base: u64,
}

impl<'a> GuestMemory<'a> {
    pub fn new(dram: &'a mut [u8], dram_base: u64) -> Self {
        Self { dram, dram_base }
    }

    #[inline]
    pub fn dram_base(&self) -> u64 {
        self.dram_base
    }

    #[inline]
    pub fn dram_len(&self) -> usize {
        self.dram.len()
    }

    #[inline]
    fn translate(&self, gpa: u64, len: usize) -> Option<usize> {
        let off = gpa.checked_sub(self.dram_base)?;
        let off_usize = usize::try_from(off).ok()?;
        let end = off_usize.checked_add(len)?;
        if end <= self.dram.len() {
            Some(off_usize)
        } else {
            None
        }
    }

    #[inline]
    pub fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> Option<()> {
        let off = self.translate(gpa, dst.len())?;
        dst.copy_from_slice(&self.dram[off..off + dst.len()]);
        Some(())
    }

    #[inline]
    pub fn write_bytes(&mut self, gpa: u64, src: &[u8]) -> Option<()> {
        let off = self.translate(gpa, src.len())?;
        self.dram[off..off + src.len()].copy_from_slice(src);
        Some(())
    }

    #[inline]
    pub fn read_u16(&self, gpa: u64) -> Option<u16> {
        let mut buf = [0u8; 2];
        self.read_bytes(gpa, &mut buf)?;
        Some(u16::from_le_bytes(buf))
    }

    #[inline]
    pub fn read_u32(&self, gpa: u64) -> Option<u32> {
        let mut buf = [0u8; 4];
        self.read_bytes(gpa, &mut buf)?;
        Some(u32::from_le_bytes(buf))
    }

    #[inline]
    pub fn read_u64(&self, gpa: u64) -> Option<u64> {
        let mut buf = [0u8; 8];
        self.read_bytes(gpa, &mut buf)?;
        Some(u64::from_le_bytes(buf))
    }

    #[inline]
    pub fn write_u16(&mut self, gpa: u64, val: u16) -> Option<()> {
        self.write_bytes(gpa, &val.to_le_bytes())
    }

    #[inline]
    pub fn write_u32(&mut self, gpa: u64, val: u32) -> Option<()> {
        self.write_bytes(gpa, &val.to_le_bytes())
    }

    #[inline]
    pub fn write_u64(&mut self, gpa: u64, val: u64) -> Option<()> {
        self.write_bytes(gpa, &val.to_le_bytes())
    }
}

/// A single 16-byte split virtqueue descriptor.
#[derive(Debug, Clone, Copy)]
struct RawDescriptor {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

impl RawDescriptor {
    fn read_from(mem: &GuestMemory<'_>, gpa: u64) -> Option<Self> {
        let mut buf = [0u8; 16];
        mem.read_bytes(gpa, &mut buf)?;
        Some(Self {
            addr: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            len: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            flags: u16::from_le_bytes(buf[12..14].try_into().unwrap()),
            next: u16::from_le_bytes(buf[14..16].try_into().unwrap()),
        })
    }
}

/// Resolved descriptor chain popped from a split virtqueue.
#[derive(Debug, Clone)]
pub struct DescriptorChain {
    /// Head descriptor index in the primary descriptor table (for the Used Ring).
    pub head_index: u16,
    /// Device-readable guest physical segments `(gpa, len)` in chain order.
    pub readable: Vec<(u64, u32)>,
    /// Device-writable guest physical segments `(gpa, len)` in chain order.
    pub writable: Vec<(u64, u32)>,
}

/// Error returned by [`DescriptorChain::read_all_capped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadCappedError {
    /// Total readable descriptor length exceeded `max_len` (or overflowed `usize`).
    TooLarge,
    /// Guest physical memory read failed (out-of-bounds GPA or address overflow).
    MemoryFault,
}

impl DescriptorChain {
    /// Total readable byte length across all device-readable descriptors.
    pub fn total_readable_len(&self) -> usize {
        self.readable
            .iter()
            .fold(0usize, |acc, &(_, l)| acc.saturating_add(l as usize))
    }

    /// Total writable byte length across all device-writable descriptors.
    pub fn total_writable_len(&self) -> usize {
        self.writable
            .iter()
            .fold(0usize, |acc, &(_, l)| acc.saturating_add(l as usize))
    }

    /// Checked total readable byte length across all device-readable descriptors.
    pub fn checked_readable_len(&self) -> Option<usize> {
        self.readable
            .iter()
            .try_fold(0usize, |acc, &(_, l)| acc.checked_add(l as usize))
    }

    /// Checked total writable byte length across all device-writable descriptors.
    pub fn checked_writable_len(&self) -> Option<usize> {
        self.writable
            .iter()
            .try_fold(0usize, |acc, &(_, l)| acc.checked_add(l as usize))
    }

    /// Concatenates and reads all device-readable descriptors into a newly allocated buffer,
    /// checking that the total length does not overflow or exceed `max_len` BEFORE allocating.
    pub fn read_all_capped(
        &self,
        mem: &GuestMemory<'_>,
        max_len: usize,
    ) -> Result<Vec<u8>, ReadCappedError> {
        let mut total = 0usize;
        for &(_, len) in &self.readable {
            total = total
                .checked_add(len as usize)
                .ok_or(ReadCappedError::TooLarge)?;
            if total > max_len {
                return Err(ReadCappedError::TooLarge);
            }
        }
        let mut out = vec![0u8; total];
        let n = self
            .read_range(mem, 0, &mut out)
            .ok_or(ReadCappedError::MemoryFault)?;
        out.truncate(n);
        Ok(out)
    }

    /// Concatenates and reads all device-readable descriptors into a newly allocated buffer.
    pub fn read_all(&self, mem: &GuestMemory<'_>) -> Option<Vec<u8>> {
        let total = self.total_readable_len();
        let mut out = vec![0u8; total];
        let n = self.read_range(mem, 0, &mut out)?;
        out.truncate(n);
        Some(out)
    }

    /// Reads bytes starting at `offset` within the concatenated readable segments into `dst`.
    pub fn read_range(&self, mem: &GuestMemory<'_>, offset: usize, dst: &mut [u8]) -> Option<usize> {
        if dst.is_empty() {
            return Some(0);
        }
        let mut pos = 0usize;
        let mut copied = 0usize;
        for &(addr, len) in &self.readable {
            let seg_len = len as usize;
            let seg_end = pos.saturating_add(seg_len);
            if seg_end <= offset {
                pos = seg_end;
                continue;
            }
            let start_in_seg = offset.saturating_sub(pos);
            let avail = seg_len - start_in_seg;
            let to_copy = avail.min(dst.len() - copied);
            let src_gpa = addr.checked_add(start_in_seg as u64)?;
            mem.read_bytes(src_gpa, &mut dst[copied..copied + to_copy])?;
            copied += to_copy;
            pos = seg_end;
            if copied == dst.len() {
                break;
            }
        }
        Some(copied)
    }

    /// Writes `src` starting at byte offset `0` across the concatenated writable segments.
    pub fn write_all(&self, mem: &mut GuestMemory<'_>, src: &[u8]) -> Option<usize> {
        self.write_at(mem, 0, src)
    }

    /// Writes `src` starting at byte `offset` within the concatenated writable segments.
    pub fn write_at(
        &self,
        mem: &mut GuestMemory<'_>,
        offset: usize,
        src: &[u8],
    ) -> Option<usize> {
        if src.is_empty() {
            return Some(0);
        }
        let mut pos = 0usize;
        let mut written = 0usize;
        for &(addr, len) in &self.writable {
            let seg_len = len as usize;
            let seg_end = pos.saturating_add(seg_len);
            if seg_end <= offset {
                pos = seg_end;
                continue;
            }
            let start_in_seg = offset.saturating_sub(pos);
            let avail = seg_len - start_in_seg;
            let to_write = avail.min(src.len() - written);
            let dst_gpa = addr.checked_add(start_in_seg as u64)?;
            mem.write_bytes(dst_gpa, &src[written..written + to_write])?;
            written += to_write;
            pos = seg_end;
            if written == src.len() {
                break;
            }
        }
        Some(written)
    }
}

/// Serializable state of a single split virtqueue.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VirtQueue {
    pub max_size: u16,
    pub num: u16,
    pub ready: bool,
    pub desc_addr: u64,
    pub avail_addr: u64,
    pub used_addr: u64,
    pub last_avail_idx: u16,
    pub used_idx: u16,
}

impl VirtQueue {
    pub fn new(max_size: u16) -> Self {
        Self {
            max_size,
            num: 0,
            ready: false,
            desc_addr: 0,
            avail_addr: 0,
            used_addr: 0,
            last_avail_idx: 0,
            used_idx: 0,
        }
    }

    pub fn reset(&mut self) {
        self.num = 0;
        self.ready = false;
        self.desc_addr = 0;
        self.avail_addr = 0;
        self.used_addr = 0;
        self.last_avail_idx = 0;
        self.used_idx = 0;
    }

    /// Returns `true` if the queue is ready and has at least one unconsumed available descriptor.
    pub fn has_avail(&self, mem: &GuestMemory<'_>) -> bool {
        if !self.ready || self.num == 0 {
            return false;
        }
        match self.avail_addr.checked_add(2).and_then(|a| mem.read_u16(a)) {
            Some(avail_idx) => avail_idx != self.last_avail_idx,
            None => false,
        }
    }

    /// Pops the next available descriptor chain from the Available Ring, resolving indirect tables.
    pub fn pop_chain(&mut self, mem: &GuestMemory<'_>) -> Option<DescriptorChain> {
        if !self.ready || self.num == 0 {
            return None;
        }
        let avail_idx = mem.read_u16(self.avail_addr.checked_add(2)?)?;
        if avail_idx == self.last_avail_idx {
            return None;
        }

        let ring_slot = (self.last_avail_idx % self.num) as u64;
        let head_index = mem.read_u16(self.avail_addr.checked_add(4 + ring_slot * 2)?)?;
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);

        if head_index >= self.num {
            return None;
        }

        let mut readable = Vec::new();
        let mut writable = Vec::new();

        let mut idx = head_index;
        let mut visited = 0u16;

        loop {
            if idx >= self.num || visited >= self.num {
                return None;
            }
            visited += 1;

            let desc_gpa = self.desc_addr.checked_add((idx as u64) * 16)?;
            let desc = RawDescriptor::read_from(mem, desc_gpa)?;

            if (desc.flags & VRING_DESC_F_INDIRECT) != 0 {
                // Indirect descriptor table: array of `desc.len / 16` descriptors at `desc.addr`.
                let count_u32 = desc.len / 16;
                if count_u32 == 0 || count_u32 > u16::MAX as u32 {
                    return None;
                }
                let count = count_u32 as u16;
                let mut sub_idx = 0u16;
                let mut sub_visited = 0u16;
                loop {
                    if sub_idx >= count || sub_visited >= count {
                        return None;
                    }
                    sub_visited += 1;
                    let sub_gpa = desc.addr.checked_add((sub_idx as u64) * 16)?;
                    let sub = RawDescriptor::read_from(mem, sub_gpa)?;
                    if (sub.flags & VRING_DESC_F_INDIRECT) != 0 {
                        // Nested indirect descriptors are forbidden by VirtIO spec.
                        return None;
                    }
                    if (sub.flags & VRING_DESC_F_WRITE) != 0 {
                        writable.push((sub.addr, sub.len));
                    } else {
                        readable.push((sub.addr, sub.len));
                    }
                    if (sub.flags & VRING_DESC_F_NEXT) != 0 {
                        sub_idx = sub.next;
                    } else {
                        break;
                    }
                }
                break;
            }

            if (desc.flags & VRING_DESC_F_WRITE) != 0 {
                writable.push((desc.addr, desc.len));
            } else {
                readable.push((desc.addr, desc.len));
            }

            if (desc.flags & VRING_DESC_F_NEXT) != 0 {
                idx = desc.next;
            } else {
                break;
            }
        }

        Some(DescriptorChain {
            head_index,
            readable,
            writable,
        })
    }

    /// Writes a completed descriptor chain entry into the Used Ring and advances `used.idx`.
    pub fn push_used(&mut self, mem: &mut GuestMemory<'_>, head_index: u16, len: u32) -> bool {
        if !self.ready || self.num == 0 {
            return false;
        }
        let slot = (self.used_idx % self.num) as u64;
        let Some(elem_addr) = self.used_addr.checked_add(4 + slot * 8) else {
            return false;
        };
        if mem.write_u32(elem_addr, head_index as u32).is_none() {
            return false;
        }
        if mem.write_u32(elem_addr + 4, len).is_none() {
            return false;
        }
        self.used_idx = self.used_idx.wrapping_add(1);
        let Some(idx_addr) = self.used_addr.checked_add(2) else {
            return false;
        };
        mem.write_u16(idx_addr, self.used_idx).is_some()
    }
}

/// Trait implemented by concrete VirtIO devices hosted inside [`VirtioMmio`].
pub trait VirtioDevice: Send {
    fn name(&self) -> &str;
    fn device_id(&self) -> u32;
    fn device_features(&self) -> u64;
    fn num_queues(&self) -> usize;
    fn queue_max_size(&self, _queue_index: usize) -> u16 {
        256
    }

    /// Read device-specific configuration space bytes starting at `offset` (relative to `0x100`).
    fn read_config(&self, offset: u64, data: &mut [u8]);

    /// Write device-specific configuration space bytes starting at `offset` (relative to `0x100`).
    fn write_config(&mut self, _offset: u64, _data: &[u8]) {}

    /// Reset device-specific state when the guest writes `0` to the `Status` register.
    fn reset(&mut self) {}

    /// Called when the driver sets `DRIVER_OK` with final negotiated feature bits.
    fn activate(&mut self, _driver_features: u64) {}

    /// Process available descriptors in `queues` against guest DRAM.
    ///
    /// Returns `(used_buffer_notify, config_change_notify)`.
    fn process_queues(
        &mut self,
        queues: &mut [VirtQueue],
        mem: &mut GuestMemory<'_>,
    ) -> (bool, bool);
}

/// Serializable transport state of a [`VirtioMmio`] device for live snapshots.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VirtioMmioState {
    pub device_features_sel: u32,
    pub driver_features: u64,
    pub driver_features_sel: u32,
    pub queue_sel: u32,
    pub interrupt_status: u32,
    pub status: u32,
    pub config_generation: u32,
    pub queues: Vec<VirtQueue>,
}

/// Modern VirtIO-MMIO v2 transport wrapping a [`VirtioDevice`] and implementing [`MmioDevice`].
pub struct VirtioMmio<D: VirtioDevice> {
    device: D,
    device_features_sel: u32,
    driver_features: u64,
    driver_features_sel: u32,
    queue_sel: u32,
    interrupt_status: u32,
    status: u32,
    config_generation: u32,
    queues: Vec<VirtQueue>,
}

impl<D: VirtioDevice> VirtioMmio<D> {
    /// Creates a new modern VirtIO-MMIO v2 transport hosting `device`.
    pub fn new(device: D) -> Self {
        let num_queues = device.num_queues();
        let queues = (0..num_queues)
            .map(|i| VirtQueue::new(device.queue_max_size(i)))
            .collect();
        Self {
            device,
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            interrupt_status: 0,
            status: 0,
            config_generation: 0,
            queues,
        }
    }

    pub fn device(&self) -> &D {
        &self.device
    }

    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    /// Captures the VirtIO-MMIO transport state (registers and virtqueue indices) for snapshotting.
    pub fn snapshot_state(&self) -> VirtioMmioState {
        VirtioMmioState {
            device_features_sel: self.device_features_sel,
            driver_features: self.driver_features,
            driver_features_sel: self.driver_features_sel,
            queue_sel: self.queue_sel,
            interrupt_status: self.interrupt_status,
            status: self.status,
            config_generation: self.config_generation,
            queues: self.queues.clone(),
        }
    }

    /// Restores VirtIO-MMIO transport state from a previously saved snapshot.
    pub fn restore_state(&mut self, state: &VirtioMmioState) {
        self.device_features_sel = state.device_features_sel;
        self.driver_features = state.driver_features;
        self.driver_features_sel = state.driver_features_sel;
        self.queue_sel = state.queue_sel;
        self.interrupt_status = state.interrupt_status;
        self.status = state.status;
        self.config_generation = state.config_generation;
        if state.queues.len() == self.queues.len() {
            self.queues = state.queues.clone();
        }
    }

    fn reset(&mut self) {
        self.device_features_sel = 0;
        self.driver_features = 0;
        self.driver_features_sel = 0;
        self.queue_sel = 0;
        self.interrupt_status = 0;
        self.status = 0;
        self.config_generation = 0;
        for q in &mut self.queues {
            q.reset();
        }
        self.device.reset();
    }

    #[inline]
    fn current_queue(&self) -> Option<&VirtQueue> {
        self.queues.get(self.queue_sel as usize)
    }

    #[inline]
    fn current_queue_mut(&mut self) -> Option<&mut VirtQueue> {
        self.queues.get_mut(self.queue_sel as usize)
    }
}

impl<D: VirtioDevice> MmioDevice for VirtioMmio<D> {
    fn name(&self) -> &str {
        self.device.name()
    }

    fn read(&mut self, offset: u64, size: usize) -> u64 {
        if offset >= REG_CONFIG_SPACE {
            let mut buf = [0u8; 8];
            let sz = size.min(8);
            self.device
                .read_config(offset - REG_CONFIG_SPACE, &mut buf[..sz]);
            return u64::from_le_bytes(buf);
        }

        let val: u32 = match offset {
            REG_MAGIC_VALUE => VIRTIO_MMIO_MAGIC,
            REG_VERSION => VIRTIO_MMIO_VERSION,
            REG_DEVICE_ID => self.device.device_id(),
            REG_VENDOR_ID => VIRTIO_MMIO_VENDOR_ID,
            REG_DEVICE_FEATURES => {
                let feats =
                    self.device.device_features() | VIRTIO_F_VERSION_1 | VIRTIO_F_RING_INDIRECT_DESC;
                match self.device_features_sel {
                    0 => feats as u32,
                    1 => (feats >> 32) as u32,
                    _ => 0,
                }
            }
            REG_QUEUE_NUM_MAX => self.current_queue().map_or(0, |q| q.max_size as u32),
            REG_QUEUE_READY => self
                .current_queue()
                .map_or(0, |q| if q.ready { 1 } else { 0 }),
            REG_INTERRUPT_STATUS => self.interrupt_status,
            REG_STATUS => self.status,
            REG_CONFIG_GENERATION => self.config_generation,
            _ => 0,
        };
        val as u64
    }

    fn write(&mut self, offset: u64, size: usize, value: u64) {
        if offset >= REG_CONFIG_SPACE {
            let bytes = value.to_le_bytes();
            let sz = size.min(8);
            self.device
                .write_config(offset - REG_CONFIG_SPACE, &bytes[..sz]);
            return;
        }

        let val = value as u32;
        match offset {
            REG_DEVICE_FEATURES_SEL => {
                self.device_features_sel = val;
            }
            REG_DRIVER_FEATURES => match self.driver_features_sel {
                0 => {
                    self.driver_features =
                        (self.driver_features & 0xFFFF_FFFF_0000_0000) | (val as u64);
                }
                1 => {
                    self.driver_features =
                        (self.driver_features & 0x0000_0000_FFFF_FFFF) | ((val as u64) << 32);
                }
                _ => {}
            },
            REG_DRIVER_FEATURES_SEL => {
                self.driver_features_sel = val;
            }
            REG_QUEUE_SEL => {
                self.queue_sel = val;
            }
            REG_QUEUE_NUM => {
                if let Some(q) = self.current_queue_mut() {
                    q.num = (val as u16).min(q.max_size);
                }
            }
            REG_QUEUE_READY => {
                if let Some(q) = self.current_queue_mut() {
                    q.ready = (val & 1) != 0;
                }
            }
            REG_QUEUE_NOTIFY => {
                // Processed during `poll()` when mutable guest DRAM slice is available.
            }
            REG_INTERRUPT_ACK => {
                self.interrupt_status &= !val;
            }
            REG_STATUS => {
                if val == 0 {
                    self.reset();
                } else {
                    let was_ok = (self.status & VIRTIO_STATUS_DRIVER_OK) != 0;
                    self.status = val;
                    let is_ok = (self.status & VIRTIO_STATUS_DRIVER_OK) != 0;
                    if !was_ok && is_ok {
                        self.device.activate(self.driver_features);
                    }
                }
            }
            REG_QUEUE_DESC_LOW => {
                if let Some(q) = self.current_queue_mut() {
                    q.desc_addr = (q.desc_addr & 0xFFFF_FFFF_0000_0000) | (val as u64);
                }
            }
            REG_QUEUE_DESC_HIGH => {
                if let Some(q) = self.current_queue_mut() {
                    q.desc_addr = (q.desc_addr & 0x0000_0000_FFFF_FFFF) | ((val as u64) << 32);
                }
            }
            REG_QUEUE_DRIVER_LOW => {
                if let Some(q) = self.current_queue_mut() {
                    q.avail_addr = (q.avail_addr & 0xFFFF_FFFF_0000_0000) | (val as u64);
                }
            }
            REG_QUEUE_DRIVER_HIGH => {
                if let Some(q) = self.current_queue_mut() {
                    q.avail_addr = (q.avail_addr & 0x0000_0000_FFFF_FFFF) | ((val as u64) << 32);
                }
            }
            REG_QUEUE_DEVICE_LOW => {
                if let Some(q) = self.current_queue_mut() {
                    q.used_addr = (q.used_addr & 0xFFFF_FFFF_0000_0000) | (val as u64);
                }
            }
            REG_QUEUE_DEVICE_HIGH => {
                if let Some(q) = self.current_queue_mut() {
                    q.used_addr = (q.used_addr & 0x0000_0000_FFFF_FFFF) | ((val as u64) << 32);
                }
            }
            _ => {}
        }
    }

    fn poll(&mut self, dram: &mut [u8], dram_base: u64) -> bool {
        if (self.status & VIRTIO_STATUS_DRIVER_OK) == 0 || (self.status & VIRTIO_STATUS_FAILED) != 0
        {
            return self.irq_pending();
        }

        let mut mem = GuestMemory::new(dram, dram_base);
        let (used_notify, config_notify) = self.device.process_queues(&mut self.queues, &mut mem);
        if used_notify {
            self.interrupt_status |= VIRTIO_MMIO_INT_VRING;
        }
        if config_notify {
            self.config_generation = self.config_generation.wrapping_add(1);
            self.interrupt_status |= VIRTIO_MMIO_INT_CONFIG;
        }
        self.irq_pending()
    }

    fn irq_pending(&self) -> bool {
        self.interrupt_status != 0
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;
    use rv64_core::MmioDevice;

    pub const TEST_DRAM_BASE: u64 = 0x8000_0000;

    /// Minimal split virtqueue ring layout in test guest DRAM.
    pub struct TestQueue {
        pub num: u16,
        pub desc_addr: u64,
        pub avail_addr: u64,
        pub used_addr: u64,
        pub next_avail: u16,
        pub next_used: u16,
    }

    impl TestQueue {
        pub fn setup<D: VirtioDevice>(
            mmio: &mut VirtioMmio<D>,
            queue_idx: u32,
            num: u16,
            base_gpa: u64,
        ) -> Self {
            let desc_addr = base_gpa;
            let avail_addr = base_gpa + (num as u64) * 16;
            let used_addr = (avail_addr + 6 + (num as u64) * 2 + 15) & !15;

            mmio.write(REG_QUEUE_SEL, 4, queue_idx as u64);
            assert!(mmio.read(REG_QUEUE_NUM_MAX, 4) >= num as u64);
            mmio.write(REG_QUEUE_NUM, 4, num as u64);
            mmio.write(REG_QUEUE_DESC_LOW, 4, desc_addr as u32 as u64);
            mmio.write(REG_QUEUE_DESC_HIGH, 4, (desc_addr >> 32) as u32 as u64);
            mmio.write(REG_QUEUE_DRIVER_LOW, 4, avail_addr as u32 as u64);
            mmio.write(REG_QUEUE_DRIVER_HIGH, 4, (avail_addr >> 32) as u32 as u64);
            mmio.write(REG_QUEUE_DEVICE_LOW, 4, used_addr as u32 as u64);
            mmio.write(REG_QUEUE_DEVICE_HIGH, 4, (used_addr >> 32) as u32 as u64);
            mmio.write(REG_QUEUE_READY, 4, 1);

            Self {
                num,
                desc_addr,
                avail_addr,
                used_addr,
                next_avail: 0,
                next_used: 0,
            }
        }

        pub fn write_desc(
            &self,
            dram: &mut [u8],
            index: u16,
            addr: u64,
            len: u32,
            flags: u16,
            next: u16,
        ) {
            let mut mem = GuestMemory::new(dram, TEST_DRAM_BASE);
            let gpa = self.desc_addr + (index as u64) * 16;
            mem.write_u64(gpa, addr).unwrap();
            mem.write_u32(gpa + 8, len).unwrap();
            mem.write_u16(gpa + 12, flags).unwrap();
            mem.write_u16(gpa + 14, next).unwrap();
        }

        pub fn push_avail(&mut self, dram: &mut [u8], head_index: u16) {
            let mut mem = GuestMemory::new(dram, TEST_DRAM_BASE);
            let slot = (self.next_avail % self.num) as u64;
            mem.write_u16(self.avail_addr + 4 + slot * 2, head_index)
                .unwrap();
            self.next_avail = self.next_avail.wrapping_add(1);
            mem.write_u16(self.avail_addr + 2, self.next_avail).unwrap();
        }

        pub fn pop_used(&mut self, dram: &mut [u8]) -> Option<(u32, u32)> {
            let mem = GuestMemory::new(dram, TEST_DRAM_BASE);
            let used_idx = mem.read_u16(self.used_addr + 2).unwrap();
            if used_idx == self.next_used {
                return None;
            }
            let slot = (self.next_used % self.num) as u64;
            let elem = self.used_addr + 4 + slot * 8;
            let id = mem.read_u32(elem).unwrap();
            let len = mem.read_u32(elem + 4).unwrap();
            self.next_used = self.next_used.wrapping_add(1);
            Some((id, len))
        }
    }

    /// Performs standard VirtIO-MMIO v2 feature negotiation and sets `DRIVER_OK`.
    pub fn init_device<D: VirtioDevice>(mmio: &mut VirtioMmio<D>) {
        assert_eq!(mmio.read(REG_MAGIC_VALUE, 4), VIRTIO_MMIO_MAGIC as u64);
        assert_eq!(mmio.read(REG_VERSION, 4), VIRTIO_MMIO_VERSION as u64);
        assert_eq!(mmio.read(REG_VENDOR_ID, 4), VIRTIO_MMIO_VENDOR_ID as u64);

        mmio.write(REG_STATUS, 4, 0);
        mmio.write(REG_STATUS, 4, VIRTIO_STATUS_ACKNOWLEDGE as u64);
        mmio.write(
            REG_STATUS,
            4,
            (VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER) as u64,
        );

        mmio.write(REG_DEVICE_FEATURES_SEL, 4, 0);
        let lo = mmio.read(REG_DEVICE_FEATURES, 4);
        mmio.write(REG_DEVICE_FEATURES_SEL, 4, 1);
        let hi = mmio.read(REG_DEVICE_FEATURES, 4);

        mmio.write(REG_DRIVER_FEATURES_SEL, 4, 0);
        mmio.write(REG_DRIVER_FEATURES, 4, lo);
        mmio.write(REG_DRIVER_FEATURES_SEL, 4, 1);
        mmio.write(REG_DRIVER_FEATURES, 4, hi);

        mmio.write(
            REG_STATUS,
            4,
            (VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK) as u64,
        );
    }

    pub fn set_driver_ok<D: VirtioDevice>(mmio: &mut VirtioMmio<D>) {
        mmio.write(
            REG_STATUS,
            4,
            (VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK) as u64,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::{init_device, set_driver_ok, TestQueue, TEST_DRAM_BASE};
    use super::*;

    #[test]
    fn virtqueue_indirect_descriptor_and_mmio_snapshot() {
        let mut mmio = VirtioMmio::new(VirtioRng::new());
        let mut dram = vec![0u8; 64 * 1024];

        init_device(&mut mmio);
        let mut q = TestQueue::setup(&mut mmio, 0, 16, TEST_DRAM_BASE + 0x1000);
        set_driver_ok(&mut mmio);

        // Build a 2-entry indirect descriptor table in DRAM pointing to two 16-byte writable buffers.
        let indirect_gpa = TEST_DRAM_BASE + 0x3000;
        let out0_gpa = TEST_DRAM_BASE + 0x4000;
        let out1_gpa = TEST_DRAM_BASE + 0x4100;
        {
            let mut mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);
            // Entry 0: writable, NEXT -> 1
            mem.write_u64(indirect_gpa, out0_gpa).unwrap();
            mem.write_u32(indirect_gpa + 8, 16).unwrap();
            mem.write_u16(indirect_gpa + 12, VRING_DESC_F_WRITE | VRING_DESC_F_NEXT)
                .unwrap();
            mem.write_u16(indirect_gpa + 14, 1).unwrap();
            // Entry 1: writable, end of chain
            mem.write_u64(indirect_gpa + 16, out1_gpa).unwrap();
            mem.write_u32(indirect_gpa + 24, 16).unwrap();
            mem.write_u16(indirect_gpa + 28, VRING_DESC_F_WRITE)
                .unwrap();
            mem.write_u16(indirect_gpa + 30, 0).unwrap();
        }

        q.write_desc(&mut dram, 0, indirect_gpa, 32, VRING_DESC_F_INDIRECT, 0);
        q.push_avail(&mut dram, 0);
        mmio.write(REG_QUEUE_NOTIFY, 4, 0);

        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));
        let (id, len) = q.pop_used(&mut dram).expect("expected indirect used entry");
        assert_eq!(id, 0);
        assert_eq!(len, 32);

        // Verify snapshot/restore roundtrip of VirtioMmio transport state.
        let snap = mmio.snapshot_state();
        let mut mmio2 = VirtioMmio::new(VirtioRng::new());
        mmio2.restore_state(&snap);
        assert_eq!(mmio2.snapshot_state(), snap);
    }

    #[test]
    fn read_all_capped_rejects_oversized_and_overflowing_chains() {
        let mut dram = vec![0u8; 4096];
        dram[0..8].copy_from_slice(b"12345678");
        let mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);

        let chain_ok = DescriptorChain {
            head_index: 0,
            readable: vec![(TEST_DRAM_BASE, 4), (TEST_DRAM_BASE + 4, 4)],
            writable: Vec::new(),
        };
        assert_eq!(
            chain_ok.read_all_capped(&mem, 8).unwrap(),
            b"12345678"
        );
        assert_eq!(
            chain_ok.read_all_capped(&mem, 7),
            Err(ReadCappedError::TooLarge)
        );

        // Adversarial huge descriptors must be rejected BEFORE any allocation.
        let chain_huge = DescriptorChain {
            head_index: 0,
            readable: vec![(TEST_DRAM_BASE, u32::MAX), (TEST_DRAM_BASE, u32::MAX)],
            writable: Vec::new(),
        };
        assert_eq!(
            chain_huge.read_all_capped(&mem, 65536),
            Err(ReadCappedError::TooLarge)
        );
    }
}
