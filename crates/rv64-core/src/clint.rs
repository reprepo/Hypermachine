//! QEMU `virt`-compatible CLINT (Core-Local Interruptor) at `0x0200_0000` (64 KiB).

use serde::{Deserialize, Serialize};

/// Byte offsets within the CLINT MMIO region (single hart: hart 0).
pub const CLINT_MSIP0: u64 = 0x0000;
pub const CLINT_MTIMECMP0: u64 = 0x4000;
pub const CLINT_MTIME: u64 = 0xBFF8;

/// Default timebase frequency advertised in Device Tree (10 MHz).
pub const CLINT_TIMEBASE_HZ: u64 = 10_000_000;

/// Default emulated CPU cycles per CLINT `mtime` tick.
pub const DEFAULT_CYCLES_PER_TICK: u64 = 10;

/// Serializable snapshot of CLINT state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClintSnapshot {
    pub msip: u32,
    pub mtimecmp: u64,
    pub mtime: u64,
    pub sub_cycles: u64,
    pub cycles_per_tick: u64,
}

/// Core-Local Interruptor providing software (`MSIP`) and timer (`MTIP`) interrupts for hart 0.
#[derive(Debug, Clone)]
pub struct Clint {
    msip: u32,
    mtimecmp: u64,
    mtime: u64,
    sub_cycles: u64,
    cycles_per_tick: u64,
}

impl Default for Clint {
    fn default() -> Self {
        Self::new()
    }
}

impl Clint {
    pub fn new() -> Self {
        Self {
            msip: 0,
            mtimecmp: u64::MAX,
            mtime: 0,
            sub_cycles: 0,
            cycles_per_tick: DEFAULT_CYCLES_PER_TICK,
        }
    }

    pub fn reset(&mut self) {
        self.msip = 0;
        self.mtimecmp = u64::MAX;
        self.mtime = 0;
        self.sub_cycles = 0;
    }

    /// Sets how many CPU instruction cycles correspond to one `mtime` tick (minimum 1).
    pub fn set_cycles_per_tick(&mut self, divider: u64) {
        self.cycles_per_tick = divider.max(1);
    }

    /// Advances the CLINT timer based on executed CPU cycles.
    #[inline]
    pub fn tick(&mut self, cycles: u64) {
        let total = self.sub_cycles.saturating_add(cycles);
        let div = self.cycles_per_tick.max(1);
        let ticks = total / div;
        self.sub_cycles = total % div;
        if ticks > 0 {
            self.mtime = self.mtime.wrapping_add(ticks);
        }
    }

    /// Directly advances `mtime` by `delta` 10 MHz ticks (e.g., during WFI idle fast-forward).
    #[inline]
    pub fn advance_mtime(&mut self, delta: u64) {
        self.mtime = self.mtime.wrapping_add(delta);
    }

    #[inline]
    pub fn mtime(&self) -> u64 {
        self.mtime
    }

    #[inline]
    pub fn set_mtime(&mut self, value: u64) {
        self.mtime = value;
    }

    #[inline]
    pub fn mtimecmp(&self) -> u64 {
        self.mtimecmp
    }

    #[inline]
    pub fn msip(&self) -> u32 {
        self.msip
    }

    /// Returns true if Machine Software Interrupt (MSIP) is pending for hart 0.
    #[inline]
    pub fn msip_pending(&self) -> bool {
        (self.msip & 1) != 0
    }

    /// Returns true if Machine Timer Interrupt (MTIP) is pending for hart 0 (`mtime >= mtimecmp`).
    #[inline]
    pub fn mtip_pending(&self) -> bool {
        self.mtime >= self.mtimecmp
    }

    /// Little-endian MMIO read from CLINT at `offset` of `size` bytes (1, 2, 4, or 8).
    pub fn read(&self, offset: u64, size: usize) -> u64 {
        if offset >= CLINT_MSIP0 && offset < CLINT_MSIP0 + 4 {
            read_reg_le(self.msip as u64, (offset - CLINT_MSIP0) as usize, size)
        } else if offset >= CLINT_MTIMECMP0 && offset < CLINT_MTIMECMP0 + 8 {
            read_reg_le(self.mtimecmp, (offset - CLINT_MTIMECMP0) as usize, size)
        } else if offset >= CLINT_MTIME && offset < CLINT_MTIME + 8 {
            read_reg_le(self.mtime, (offset - CLINT_MTIME) as usize, size)
        } else {
            0
        }
    }

    /// Little-endian MMIO write to CLINT at `offset` of `size` bytes (1, 2, 4, or 8).
    pub fn write(&mut self, offset: u64, size: usize, value: u64) {
        if offset >= CLINT_MSIP0 && offset < CLINT_MSIP0 + 4 {
            let merged = write_reg_le(
                self.msip as u64,
                (offset - CLINT_MSIP0) as usize,
                size,
                value,
            );
            self.msip = (merged & 1) as u32;
        } else if offset >= CLINT_MTIMECMP0 && offset < CLINT_MTIMECMP0 + 8 {
            self.mtimecmp = write_reg_le(
                self.mtimecmp,
                (offset - CLINT_MTIMECMP0) as usize,
                size,
                value,
            );
        } else if offset >= CLINT_MTIME && offset < CLINT_MTIME + 8 {
            self.mtime = write_reg_le(self.mtime, (offset - CLINT_MTIME) as usize, size, value);
        }
    }

    pub fn snapshot(&self) -> ClintSnapshot {
        ClintSnapshot {
            msip: self.msip,
            mtimecmp: self.mtimecmp,
            mtime: self.mtime,
            sub_cycles: self.sub_cycles,
            cycles_per_tick: self.cycles_per_tick,
        }
    }

    pub fn restore(&mut self, snap: &ClintSnapshot) {
        self.msip = snap.msip & 1;
        self.mtimecmp = snap.mtimecmp;
        self.mtime = snap.mtime;
        self.sub_cycles = snap.sub_cycles;
        self.cycles_per_tick = snap.cycles_per_tick.max(1);
    }
}

#[inline]
fn read_reg_le(reg: u64, byte_off: usize, size: usize) -> u64 {
    let shift = (byte_off * 8).min(63);
    let mask = match size {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        8 => u64::MAX,
        _ => 0,
    };
    (reg >> shift) & mask
}

#[inline]
fn write_reg_le(reg: u64, byte_off: usize, size: usize, value: u64) -> u64 {
    let shift = byte_off * 8;
    if shift >= 64 {
        return reg;
    }
    let mask = match size {
        1 => 0xFFu64,
        2 => 0xFFFFu64,
        4 => 0xFFFF_FFFFu64,
        8 => u64::MAX,
        _ => return reg,
    };
    let shifted_mask = mask.checked_shl(shift as u32).unwrap_or(0);
    let shifted_val = (value & mask).checked_shl(shift as u32).unwrap_or(0);
    (reg & !shifted_mask) | (shifted_val & shifted_mask)
}
