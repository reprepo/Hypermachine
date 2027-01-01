//! Physical system bus routing DRAM, Boot ROM, CLINT, PLIC, and registered MMIO peripherals.

use zeroize::Zeroize;

use crate::clint::Clint;
use crate::csr::{MIP_MEIP, MIP_MSIP, MIP_MTIP, MIP_SEIP};
use crate::mem_protect::MemLockGuard;
use crate::memmap;
use crate::plic::Plic;
use crate::trap::Trap;
use crate::MmioDevice;

/// Maximum Boot ROM window size (64 KiB, allowing reset vector + embedded FDT if desired).
pub const MAX_BOOT_ROM_SIZE: usize = 64 * 1024;

/// An MMIO peripheral registered at a physical address range on the bus.
pub struct MmioSlot {
    pub base: u64,
    pub size: u64,
    pub irq: Option<u32>,
    pub device: Box<dyn MmioDevice>,
}

/// Physical address space and memory/device interconnect for an RV64 virtual machine.
pub struct SystemBus {
    pub boot_rom: Vec<u8>,
    pub clint: Clint,
    pub plic: Plic,
    pub dram: Vec<u8>,
    pub devices: Vec<MmioSlot>,
    dram_lock: Option<MemLockGuard>,
}

impl Drop for SystemBus {
    fn drop(&mut self) {
        self.dram.zeroize();
        self.boot_rom.zeroize();
        if let Some(mut guard) = self.dram_lock.take() {
            if !guard.matches_slice(&self.dram) {
                guard.disarm();
            }
            // `guard` unlocks automatically on drop if still valid.
        }
    }
}

impl SystemBus {
    /// Creates a new `SystemBus` with `dram_bytes` of zero-initialized guest RAM at `0x8000_0000`.
    pub fn new(dram_bytes: usize) -> Self {
        Self {
            boot_rom: vec![0u8; memmap::BOOT_ROM_SIZE as usize],
            clint: Clint::new(),
            plic: Plic::new(),
            dram: vec![0u8; dram_bytes],
            devices: Vec::new(),
            dram_lock: None,
        }
    }

    /// Best-effort lock of guest DRAM against host swapping (`mlock`/`VirtualLock`) and
    /// core dumps (`MADV_DONTDUMP`). Returns `true` if swap-locking succeeded.
    pub fn try_lock_dram(&mut self) -> bool {
        self.unlock_dram();
        let guard = MemLockGuard::lock_slice(&self.dram);
        let locked = guard.is_locked();
        self.dram_lock = Some(guard);
        locked
    }

    /// Releases any active OS swap-lock on guest DRAM.
    pub fn unlock_dram(&mut self) {
        if let Some(mut guard) = self.dram_lock.take() {
            if !guard.matches_slice(&self.dram) {
                guard.disarm();
            }
        }
    }

    /// Returns `true` if guest DRAM is currently swap-locked in physical memory.
    pub fn is_dram_mlocked(&self) -> bool {
        self.dram_lock
            .as_ref()
            .is_some_and(|g| g.is_locked() && g.matches_slice(&self.dram))
    }

    /// Securely wipes all guest DRAM bytes with volatile zero writes.
    pub fn zeroize_dram(&mut self) {
        self.dram.zeroize();
    }

    /// Replaces the Boot ROM contents mapped at `0x0000_1000` (clamped/checked up to 64 KiB).
    pub fn set_boot_rom(&mut self, data: Vec<u8>) -> Result<(), String> {
        if data.len() > MAX_BOOT_ROM_SIZE {
            return Err(format!(
                "Boot ROM size {} exceeds maximum {} bytes",
                data.len(),
                MAX_BOOT_ROM_SIZE
            ));
        }
        self.boot_rom = data;
        Ok(())
    }

    /// Registers an MMIO peripheral on the physical bus.
    pub fn register_device(
        &mut self,
        base: u64,
        size: u64,
        irq: Option<u32>,
        device: Box<dyn MmioDevice>,
    ) {
        self.devices.push(MmioSlot {
            base,
            size,
            irq,
            device,
        });
    }

    /// Loads `data` into guest DRAM at `offset` bytes from `DRAM_BASE` (`0x8000_0000`).
    pub fn load_dram_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        let start = usize::try_from(offset)
            .map_err(|_| format!("DRAM offset {offset:#x} overflows usize"))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| "DRAM load range overflow".to_string())?;
        if end > self.dram.len() {
            return Err(format!(
                "DRAM load [{start:#x}..{end:#x}) exceeds DRAM size {:#x}",
                self.dram.len()
            ));
        }
        self.dram[start..end].copy_from_slice(data);
        Ok(())
    }

    #[inline]
    pub fn dram_len(&self) -> usize {
        self.dram.len()
    }

    /// Polls every registered MMIO device (allowing DMA into DRAM) and updates PLIC IRQ levels.
    pub fn poll_devices(&mut self) {
        let dram_base = memmap::DRAM_BASE;
        for slot in &mut self.devices {
            let pending = slot.device.poll(&mut self.dram, dram_base);
            if let Some(irq) = slot.irq {
                self.plic.set_irq_level(irq, pending);
            }
        }
    }

    /// Returns the hardware-driven interrupt pending bitmap (`MSIP | MTIP | MEIP | SEIP`).
    #[inline]
    pub fn hw_mip(&self) -> u64 {
        let mut mip = 0u64;
        if self.clint.msip_pending() {
            mip |= MIP_MSIP;
        }
        if self.clint.mtip_pending() {
            mip |= MIP_MTIP;
        }
        if self.plic.meip_pending() {
            mip |= MIP_MEIP;
        }
        if self.plic.seip_pending() {
            mip |= MIP_SEIP;
        }
        mip
    }

    /// Fast-path direct slice access into DRAM if `[paddr .. paddr + size)` is within DRAM.
    #[inline]
    pub fn dram_offset(&self, paddr: u64, size: usize) -> Option<usize> {
        let off = paddr.checked_sub(memmap::DRAM_BASE)?;
        let end = off.checked_add(size as u64)?;
        if end <= self.dram.len() as u64 {
            Some(off as usize)
        } else {
            None
        }
    }

    // --- Fast-path physical instruction fetches ---

    #[inline]
    pub fn fetch16(&mut self, paddr: u64) -> Result<u16, Trap> {
        if let Some(off) = self.dram_offset(paddr, 2) {
            return Ok(u16::from_le_bytes([self.dram[off], self.dram[off + 1]]));
        }
        self.read_slow(paddr, 2, true).map(|v| v as u16)
    }

    #[inline]
    pub fn fetch32(&mut self, paddr: u64) -> Result<u32, Trap> {
        if let Some(off) = self.dram_offset(paddr, 4) {
            return Ok(u32::from_le_bytes([
                self.dram[off],
                self.dram[off + 1],
                self.dram[off + 2],
                self.dram[off + 3],
            ]));
        }
        self.read_slow(paddr, 4, true).map(|v| v as u32)
    }

    // --- Fast-path physical data reads ---

    #[inline]
    pub fn read8(&mut self, paddr: u64) -> Result<u64, Trap> {
        if let Some(off) = self.dram_offset(paddr, 1) {
            return Ok(self.dram[off] as u64);
        }
        self.read_slow(paddr, 1, false)
    }

    #[inline]
    pub fn read16(&mut self, paddr: u64) -> Result<u64, Trap> {
        if let Some(off) = self.dram_offset(paddr, 2) {
            return Ok(u16::from_le_bytes([self.dram[off], self.dram[off + 1]]) as u64);
        }
        self.read_slow(paddr, 2, false)
    }

    #[inline]
    pub fn read32(&mut self, paddr: u64) -> Result<u64, Trap> {
        if let Some(off) = self.dram_offset(paddr, 4) {
            return Ok(u32::from_le_bytes([
                self.dram[off],
                self.dram[off + 1],
                self.dram[off + 2],
                self.dram[off + 3],
            ]) as u64);
        }
        self.read_slow(paddr, 4, false)
    }

    #[inline]
    pub fn read64(&mut self, paddr: u64) -> Result<u64, Trap> {
        if let Some(off) = self.dram_offset(paddr, 8) {
            return Ok(u64::from_le_bytes([
                self.dram[off],
                self.dram[off + 1],
                self.dram[off + 2],
                self.dram[off + 3],
                self.dram[off + 4],
                self.dram[off + 5],
                self.dram[off + 6],
                self.dram[off + 7],
            ]));
        }
        self.read_slow(paddr, 8, false)
    }

    // --- Fast-path physical data writes ---

    #[inline]
    pub fn write8(&mut self, paddr: u64, val: u64) -> Result<(), Trap> {
        if let Some(off) = self.dram_offset(paddr, 1) {
            self.dram[off] = val as u8;
            return Ok(());
        }
        self.write_slow(paddr, 1, val)
    }

    #[inline]
    pub fn write16(&mut self, paddr: u64, val: u64) -> Result<(), Trap> {
        if let Some(off) = self.dram_offset(paddr, 2) {
            let b = (val as u16).to_le_bytes();
            self.dram[off..off + 2].copy_from_slice(&b);
            return Ok(());
        }
        self.write_slow(paddr, 2, val)
    }

    #[inline]
    pub fn write32(&mut self, paddr: u64, val: u64) -> Result<(), Trap> {
        if let Some(off) = self.dram_offset(paddr, 4) {
            let b = (val as u32).to_le_bytes();
            self.dram[off..off + 4].copy_from_slice(&b);
            return Ok(());
        }
        self.write_slow(paddr, 4, val)
    }

    #[inline]
    pub fn write64(&mut self, paddr: u64, val: u64) -> Result<(), Trap> {
        if let Some(off) = self.dram_offset(paddr, 8) {
            let b = val.to_le_bytes();
            self.dram[off..off + 8].copy_from_slice(&b);
            return Ok(());
        }
        self.write_slow(paddr, 8, val)
    }

    fn read_slow(&mut self, paddr: u64, size: usize, is_fetch: bool) -> Result<u64, Trap> {
        let fault = |a| {
            if is_fetch {
                Trap::InstructionAccessFault(a)
            } else {
                Trap::LoadAccessFault(a)
            }
        };

        let end = paddr.checked_add(size as u64).ok_or_else(|| fault(paddr))?;

        // Boot ROM
        let rom_end = memmap::BOOT_ROM_BASE + self.boot_rom.len() as u64;
        if paddr >= memmap::BOOT_ROM_BASE && end <= rom_end {
            let off = (paddr - memmap::BOOT_ROM_BASE) as usize;
            let mut val = 0u64;
            for i in 0..size {
                val |= (self.boot_rom[off + i] as u64) << (i * 8);
            }
            return Ok(val);
        }

        // CLINT
        if paddr >= memmap::CLINT_BASE && end <= memmap::CLINT_BASE + memmap::CLINT_SIZE {
            return Ok(self.clint.read(paddr - memmap::CLINT_BASE, size));
        }

        // PLIC
        if paddr >= memmap::PLIC_BASE && end <= memmap::PLIC_BASE + memmap::PLIC_SIZE {
            return Ok(self.plic.read(paddr - memmap::PLIC_BASE, size));
        }

        // Registered MMIO devices
        for slot in &mut self.devices {
            if paddr >= slot.base && end <= slot.base.saturating_add(slot.size) {
                let val = slot.device.read(paddr - slot.base, size);
                if let Some(irq) = slot.irq {
                    let pending = slot.device.irq_pending();
                    self.plic.set_irq_level(irq, pending);
                }
                return Ok(val);
            }
        }

        Err(fault(paddr))
    }

    fn write_slow(&mut self, paddr: u64, size: usize, val: u64) -> Result<(), Trap> {
        let end = paddr
            .checked_add(size as u64)
            .ok_or(Trap::StoreAmoAccessFault(paddr))?;

        // CLINT
        if paddr >= memmap::CLINT_BASE && end <= memmap::CLINT_BASE + memmap::CLINT_SIZE {
            self.clint.write(paddr - memmap::CLINT_BASE, size, val);
            return Ok(());
        }

        // PLIC
        if paddr >= memmap::PLIC_BASE && end <= memmap::PLIC_BASE + memmap::PLIC_SIZE {
            self.plic.write(paddr - memmap::PLIC_BASE, size, val);
            return Ok(());
        }

        // Registered MMIO devices
        for slot in &mut self.devices {
            if paddr >= slot.base && end <= slot.base.saturating_add(slot.size) {
                slot.device.write(paddr - slot.base, size, val);
                if let Some(irq) = slot.irq {
                    let pending = slot.device.irq_pending();
                    self.plic.set_irq_level(irq, pending);
                }
                return Ok(());
            }
        }

        Err(Trap::StoreAmoAccessFault(paddr))
    }
}
