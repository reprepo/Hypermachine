//! Virtual devices for IsoVM: Boot ROM, dynamic FDT (DTB v17), UART 16550A,
//! and modern VirtIO-MMIO v2 peripherals (`blk`, `net`, `gpu`, `input`, `rng`).

pub mod boot_rom;
pub mod fdt;
pub mod uart;
pub mod virtio;

pub use boot_rom::{
    build_boot_rom, BOOT_ROM_DTB_ADDR_OFFSET, BOOT_ROM_IMAGE_SIZE, BOOT_ROM_START_ADDR_OFFSET,
    RESET_VECTOR_INSNS,
};
pub use fdt::{
    build_fdt, FdtBuilder, FdtConfig, DEFAULT_BOOTARGS, FDT_BEGIN_NODE, FDT_END, FDT_END_NODE,
    FDT_HEADER_SIZE, FDT_LAST_COMP_VERSION, FDT_MAGIC, FDT_NOP, FDT_PROP, FDT_VERSION,
};
pub use uart::{Uart16550, UartShared, UartSnapshot};
pub use virtio::{
    DescriptorChain, GpuFramebufferState, GpuRect, GpuResourceSnapshot, GuestMemory, VirtQueue,
    VirtioBlk, VirtioDevice, VirtioGpu, VirtioGpuSnapshot, VirtioInput, VirtioInputEvent,
    VirtioInputHandle, VirtioMmio, VirtioMmioState, VirtioNet, VirtioRng,
};
