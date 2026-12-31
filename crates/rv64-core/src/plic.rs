//! QEMU `virt`-compatible PLIC (Platform-Level Interrupt Controller) at `0x0C00_0000` (64 MiB).
//!
//! Supports 64 interrupt sources (`1..=63`; source 0 is reserved) and 2 contexts for hart 0:
//! - Context 0: Machine-mode (`MEIP`)
//! - Context 1: Supervisor-mode (`SEIP`)

use serde::{Deserialize, Serialize};

pub const PLIC_NUM_SOURCES: usize = 64;
pub const PLIC_NUM_CONTEXTS: usize = 2;

const PRIORITY_BASE: u64 = 0x0000_0000;
const PENDING_BASE: u64 = 0x0000_1000;
const ENABLE_CTX0_BASE: u64 = 0x0000_2000;
const ENABLE_CTX1_BASE: u64 = 0x0000_2080;
const CTX0_THRESHOLD: u64 = 0x0020_0000;
const CTX0_CLAIM: u64 = 0x0020_0004;
const CTX1_THRESHOLD: u64 = 0x0020_1000;
const CTX1_CLAIM: u64 = 0x0020_1004;

/// Serializable snapshot of PLIC state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlicSnapshot {
    pub priority: Vec<u32>,
    pub levels: u64,
    pub pending: u64,
    pub claimed: u64,
    pub enable: [u64; PLIC_NUM_CONTEXTS],
    pub threshold: [u32; PLIC_NUM_CONTEXTS],
}

/// Platform-Level Interrupt Controller (QEMU `virt` layout).
#[derive(Debug, Clone)]
pub struct Plic {
    /// Priority per interrupt source (source 0 is hardwired 0).
    priority: [u32; PLIC_NUM_SOURCES],
    /// Current hardware IRQ line level (bit N = source N, bit 0 always 0).
    levels: u64,
    /// Gateway pending bitmap (bit N = source N waiting to be claimed).
    pending: u64,
    /// In-service claimed bitmap (bit N = source N claimed and not yet completed).
    claimed: u64,
    /// Interrupt enable bitmaps for Context 0 (M) and Context 1 (S).
    enable: [u64; PLIC_NUM_CONTEXTS],
    /// Priority thresholds for Context 0 (M) and Context 1 (S).
    threshold: [u32; PLIC_NUM_CONTEXTS],
}

impl Default for Plic {
    fn default() -> Self {
        Self::new()
    }
}

impl Plic {
    pub fn new() -> Self {
        Self {
            priority: [0; PLIC_NUM_SOURCES],
            levels: 0,
            pending: 0,
            claimed: 0,
            enable: [0; PLIC_NUM_CONTEXTS],
            threshold: [0; PLIC_NUM_CONTEXTS],
        }
    }

    pub fn reset(&mut self) {
        self.priority = [0; PLIC_NUM_SOURCES];
        self.levels = 0;
        self.pending = 0;
        self.claimed = 0;
        self.enable = [0; PLIC_NUM_CONTEXTS];
        self.threshold = [0; PLIC_NUM_CONTEXTS];
    }

    /// Updates the level-triggered interrupt line for `irq` (`1..=63`).
    #[inline]
    pub fn set_irq_level(&mut self, irq: u32, active: bool) {
        if irq == 0 || (irq as usize) >= PLIC_NUM_SOURCES {
            return;
        }
        let bit = 1u64 << irq;
        if active {
            self.levels |= bit;
            if (self.claimed & bit) == 0 {
                self.pending |= bit;
            }
        } else {
            self.levels &= !bit;
            self.pending &= !bit;
        }
    }

    /// Returns the highest-priority pending, enabled, unclaimed interrupt source for `ctx`,
    /// or `0` if none exceeds `threshold[ctx]`. Ties are broken by lowest interrupt ID.
    fn best_irq(&self, ctx: usize) -> u32 {
        let candidates = self.pending & self.enable[ctx] & !self.claimed & !1u64;
        if candidates == 0 {
            return 0;
        }
        let thresh = self.threshold[ctx];
        let mut best_id = 0u32;
        let mut best_prio = thresh;

        let mut mask = candidates;
        while mask != 0 {
            let id = mask.trailing_zeros();
            mask &= mask - 1;
            let prio = self.priority[id as usize];
            if prio > best_prio {
                best_prio = prio;
                best_id = id;
            }
        }
        best_id
    }

    /// Returns true if Machine External Interrupt (Context 0) is pending.
    #[inline]
    pub fn meip_pending(&self) -> bool {
        self.best_irq(0) != 0
    }

    /// Returns true if Supervisor External Interrupt (Context 1) is pending.
    #[inline]
    pub fn seip_pending(&self) -> bool {
        self.best_irq(1) != 0
    }

    fn claim(&mut self, ctx: usize) -> u32 {
        let id = self.best_irq(ctx);
        if id != 0 {
            let bit = 1u64 << id;
            self.pending &= !bit;
            self.claimed |= bit;
        }
        id
    }

    fn complete(&mut self, ctx: usize, id: u32) {
        if id == 0 || (id as usize) >= PLIC_NUM_SOURCES {
            return;
        }
        let bit = 1u64 << id;
        // Per PLIC spec, completion is ignored if the source is not enabled for this context.
        if (self.enable[ctx] & bit) == 0 {
            return;
        }
        self.claimed &= !bit;
        // Re-pend immediately if the level-triggered line is still asserted.
        if (self.levels & bit) != 0 {
            self.pending |= bit;
        }
    }

    /// MMIO read from PLIC at `offset` (typically 4-byte aligned 32-bit accesses).
    pub fn read(&mut self, offset: u64, size: usize) -> u64 {
        if size == 8 && (offset & 7) == 0 {
            let lo = self.read32(offset) as u64;
            let hi = self.read32(offset + 4) as u64;
            return lo | (hi << 32);
        }
        self.read32(offset) as u64
    }

    fn read32(&mut self, offset: u64) -> u32 {
        if offset >= PRIORITY_BASE && offset < PRIORITY_BASE + (PLIC_NUM_SOURCES as u64) * 4 {
            let src = ((offset - PRIORITY_BASE) / 4) as usize;
            return self.priority[src];
        }
        match offset {
            o if o == PENDING_BASE => self.pending as u32,
            o if o == PENDING_BASE + 4 => (self.pending >> 32) as u32,
            o if o == ENABLE_CTX0_BASE => self.enable[0] as u32,
            o if o == ENABLE_CTX0_BASE + 4 => (self.enable[0] >> 32) as u32,
            o if o == ENABLE_CTX1_BASE => self.enable[1] as u32,
            o if o == ENABLE_CTX1_BASE + 4 => (self.enable[1] >> 32) as u32,
            CTX0_THRESHOLD => self.threshold[0],
            CTX0_CLAIM => self.claim(0),
            CTX1_THRESHOLD => self.threshold[1],
            CTX1_CLAIM => self.claim(1),
            _ => 0,
        }
    }

    /// MMIO write to PLIC at `offset` (typically 4-byte aligned 32-bit accesses).
    pub fn write(&mut self, offset: u64, size: usize, value: u64) {
        if size == 8 && (offset & 7) == 0 {
            self.write32(offset, value as u32);
            self.write32(offset + 4, (value >> 32) as u32);
            return;
        }
        self.write32(offset, value as u32);
    }

    fn write32(&mut self, offset: u64, val: u32) {
        if offset >= PRIORITY_BASE && offset < PRIORITY_BASE + (PLIC_NUM_SOURCES as u64) * 4 {
            let src = ((offset - PRIORITY_BASE) / 4) as usize;
            if src != 0 {
                self.priority[src] = val;
            }
            return;
        }
        match offset {
            o if o == ENABLE_CTX0_BASE => {
                self.enable[0] = (self.enable[0] & 0xFFFF_FFFF_0000_0000) | ((val as u64) & !1u64);
            }
            o if o == ENABLE_CTX0_BASE + 4 => {
                self.enable[0] = (self.enable[0] & 0x0000_0000_FFFF_FFFF) | ((val as u64) << 32);
            }
            o if o == ENABLE_CTX1_BASE => {
                self.enable[1] = (self.enable[1] & 0xFFFF_FFFF_0000_0000) | ((val as u64) & !1u64);
            }
            o if o == ENABLE_CTX1_BASE + 4 => {
                self.enable[1] = (self.enable[1] & 0x0000_0000_FFFF_FFFF) | ((val as u64) << 32);
            }
            CTX0_THRESHOLD => self.threshold[0] = val,
            CTX0_CLAIM => self.complete(0, val),
            CTX1_THRESHOLD => self.threshold[1] = val,
            CTX1_CLAIM => self.complete(1, val),
            _ => {}
        }
    }

    pub fn snapshot(&self) -> PlicSnapshot {
        PlicSnapshot {
            priority: self.priority.to_vec(),
            levels: self.levels,
            pending: self.pending,
            claimed: self.claimed,
            enable: self.enable,
            threshold: self.threshold,
        }
    }

    pub fn restore(&mut self, snap: &PlicSnapshot) {
        self.priority = [0; PLIC_NUM_SOURCES];
        let n = snap.priority.len().min(PLIC_NUM_SOURCES);
        self.priority[..n].copy_from_slice(&snap.priority[..n]);
        self.priority[0] = 0;
        self.levels = snap.levels & !1u64;
        self.pending = snap.pending & !1u64;
        self.claimed = snap.claimed & !1u64;
        self.enable = [snap.enable[0] & !1u64, snap.enable[1] & !1u64];
        self.threshold = snap.threshold;
    }
}
