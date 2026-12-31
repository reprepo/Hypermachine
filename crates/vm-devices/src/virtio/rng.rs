//! VirtIO Entropy device (`virtio-rng`, device ID 4, Slot 5, IRQ 6).

use super::{GuestMemory, VirtQueue, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_ID_RNG};

/// Maximum bytes filled per single virtio-rng request to guard against oversized descriptors.
const MAX_RNG_CHUNK: usize = 64 * 1024;

/// Host-backed cryptographic entropy source eliminating Linux early-boot CRNG stalls.
pub struct VirtioRng {
    fallback_state: u64,
}

impl VirtioRng {
    pub fn new() -> Self {
        Self::with_seed(0x9e37_79b9_7f4a_7c15)
    }

    /// Creates a `VirtioRng` with a host-provided PRNG seed (used on `wasm32` targets).
    pub fn with_seed(seed: u64) -> Self {
        Self {
            fallback_state: if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed },
        }
    }

    /// Mixes additional host entropy into the fallback PRNG state.
    pub fn reseed(&mut self, seed: u64) {
        self.fallback_state ^= seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        if self.fallback_state == 0 {
            self.fallback_state = 0x9e37_79b9_7f4a_7c15;
        }
    }

    fn fill_random(&mut self, buf: &mut [u8]) {
        #[cfg(not(target_arch = "wasm32"))]
        if getrandom::getrandom(buf).is_ok() {
            return;
        }
        // Fast xorshift64* PRNG (used on wasm32 or if OS RNG ever fails unexpectedly).
        for chunk in buf.chunks_mut(8) {
            let mut x = self.fallback_state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.fallback_state = x;
            let bytes = x.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

impl Default for VirtioRng {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioDevice for VirtioRng {
    fn name(&self) -> &str {
        "virtio-rng"
    }

    fn device_id(&self) -> u32 {
        VIRTIO_ID_RNG
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        1
    }

    fn read_config(&self, _offset: u64, data: &mut [u8]) {
        data.fill(0);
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
            let req_len = chain.total_writable_len().min(MAX_RNG_CHUNK);
            let mut buf = vec![0u8; req_len];
            self.fill_random(&mut buf);
            let written = chain.write_all(mem, &buf).unwrap_or(0);
            q.push_used(mem, chain.head_index, written as u32);
            used_notify = true;
        }

        (used_notify, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::test_util::{init_device, set_driver_ok, TestQueue, TEST_DRAM_BASE};
    use crate::virtio::{VirtioMmio, REG_QUEUE_NOTIFY, VRING_DESC_F_WRITE};
    use rv64_core::MmioDevice;

    #[test]
    fn virtio_rng_fills_guest_buffer_via_dma() {
        let mut mmio = VirtioMmio::new(VirtioRng::new());
        let mut dram = vec![0u8; 64 * 1024];

        init_device(&mut mmio);
        let mut q = TestQueue::setup(&mut mmio, 0, 16, TEST_DRAM_BASE + 0x1000);
        set_driver_ok(&mut mmio);

        let dst_gpa = TEST_DRAM_BASE + 0x4000;
        q.write_desc(&mut dram, 0, dst_gpa, 64, VRING_DESC_F_WRITE, 0);
        q.push_avail(&mut dram, 0);
        mmio.write(REG_QUEUE_NOTIFY, 4, 0);

        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));
        let (id, len) = q.pop_used(&mut dram).expect("expected used entry");
        assert_eq!(id, 0);
        assert_eq!(len, 64);

        let off = (dst_gpa - TEST_DRAM_BASE) as usize;
        // Probability of 64 cryptographic random bytes being all zeros is 2^-512.
        assert!(dram[off..off + 64].iter().any(|&b| b != 0));
    }
}
