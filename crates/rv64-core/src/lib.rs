//! RV64GC CPU, CSRs, Sv39 MMU + Soft-TLB, CLINT, PLIC, SystemBus, Block Cache & JIT.

pub mod block_cache;
pub mod bus;
pub mod clint;
pub mod cpu;
pub mod csr;
pub mod decode;
pub mod jit;
pub mod mem_protect;
pub mod mmu;
pub mod plic;
pub mod trap;

#[cfg(test)]
mod tests;

pub use block_cache::BlockCache;
pub use bus::{MmioSlot, SystemBus};
pub use clint::{Clint, ClintSnapshot};
pub use cpu::{Cpu, CpuSnapshot};
pub use csr::{CsrFile, CsrWriteOp, Privilege};
pub use decode::{decode_16, decode_32, expand_rvc, DecodedInsn, Insn};
pub use jit::{CompiledBlock, JitBlockFn, JitCtx, JitEngine};
pub use mem_protect::MemLockGuard;
pub use mmu::{AccessType, Mmu};
pub use plic::{Plic, PlicSnapshot};
pub use trap::Trap;

/// Physical memory map constants matching QEMU `virt` platform.
pub mod memmap {
    pub const BOOT_ROM_BASE: u64 = 0x0000_1000;
    pub const BOOT_ROM_SIZE: u64 = 0x0000_1000; // 4 KiB (can hold reset vec + small data)

    pub const CLINT_BASE: u64 = 0x0200_0000;
    pub const CLINT_SIZE: u64 = 0x0001_0000; // 64 KiB

    pub const PLIC_BASE: u64 = 0x0C00_0000;
    pub const PLIC_SIZE: u64 = 0x0400_0000; // 64 MiB

    pub const UART0_BASE: u64 = 0x1000_0000;
    pub const UART0_SIZE: u64 = 0x0000_1000;
    pub const UART0_IRQ: u32 = 10;

    pub const VIRTIO_SLOT_BASE: u64 = 0x1000_1000;
    pub const VIRTIO_SLOT_STRIDE: u64 = 0x0000_1000;
    pub const VIRTIO_SLOT_COUNT: usize = 6;

    pub const VIRTIO_BLK_BASE: u64 = 0x1000_1000;
    pub const VIRTIO_BLK_IRQ: u32 = 1;

    pub const VIRTIO_NET_BASE: u64 = 0x1000_2000;
    pub const VIRTIO_NET_IRQ: u32 = 2;

    pub const VIRTIO_GPU_BASE: u64 = 0x1000_3000;
    pub const VIRTIO_GPU_IRQ: u32 = 3;

    pub const VIRTIO_KBD_BASE: u64 = 0x1000_4000;
    pub const VIRTIO_KBD_IRQ: u32 = 4;

    pub const VIRTIO_MOUSE_BASE: u64 = 0x1000_5000;
    pub const VIRTIO_MOUSE_IRQ: u32 = 5;

    pub const VIRTIO_RNG_BASE: u64 = 0x1000_6000;
    pub const VIRTIO_RNG_IRQ: u32 = 6;

    pub const DRAM_BASE: u64 = 0x8000_0000;
    pub const KERNEL_OFFSET: u64 = 0x0020_0000; // 0x8020_0000
}

/// CPU execution engine mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CpuMode {
    Interpreter,
    BlockCache,
    Jit,
}

impl Default for CpuMode {
    fn default() -> Self {
        Self::Interpreter
    }
}

/// Trait implemented by MMIO peripherals mapped onto the physical bus.
pub trait MmioDevice: Send {
    fn name(&self) -> &str;
    fn read(&mut self, offset: u64, size: usize) -> u64;
    fn write(&mut self, offset: u64, size: usize, value: u64);
    /// Optional DMA tick against guest DRAM; returns true if an interrupt is pending.
    fn poll(&mut self, _dram: &mut [u8], _dram_base: u64) -> bool {
        self.irq_pending()
    }
    fn irq_pending(&self) -> bool {
        false
    }
}
