//! Level-2 decoded basic-block cache keyed by physical DRAM address.
//!
//! Each cached block contains up to [`MAX_BLOCK_INSNS`] pre-decoded instructions lying within a
//! single 4 KiB physical DRAM page, terminating at any branch, jump, CSR, fence, or system op.

use crate::bus::SystemBus;
use crate::decode::{decode_16, decode_32, DecodedInsn, Insn};

/// Number of direct-mapped basic-block slots (power of two).
pub const BLOCK_CACHE_SIZE: usize = 4096;
const BLOCK_CACHE_MASK: usize = BLOCK_CACHE_SIZE - 1;

/// Maximum instructions decoded per basic block.
pub const MAX_BLOCK_INSNS: usize = 32;

const DUMMY_INSN: DecodedInsn = DecodedInsn {
    op: Insn::Illegal,
    raw: 0,
    len: 4,
};

/// A single cached basic block of pre-decoded instructions on one 4 KiB physical page.
#[derive(Clone)]
pub struct CachedBlock {
    tag_paddr: u64,
    len: u8,
    insns: [DecodedInsn; MAX_BLOCK_INSNS],
}

impl CachedBlock {
    const fn empty() -> Self {
        Self {
            tag_paddr: u64::MAX,
            len: 0,
            insns: [DUMMY_INSN; MAX_BLOCK_INSNS],
        }
    }

    #[inline]
    pub fn insns(&self) -> &[DecodedInsn] {
        &self.insns[..self.len as usize]
    }
}

/// Direct-mapped decoded basic-block cache.
pub struct BlockCache {
    slots: Box<[CachedBlock]>,
}

impl Default for BlockCache {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockCache {
    pub fn new() -> Self {
        Self {
            slots: vec![CachedBlock::empty(); BLOCK_CACHE_SIZE].into_boxed_slice(),
        }
    }

    /// Invalidates all cached basic blocks (invoked on `FENCE.I`, `SFENCE.VMA`, reset, restore).
    pub fn invalidate_all(&mut self) {
        for slot in self.slots.iter_mut() {
            slot.tag_paddr = u64::MAX;
            slot.len = 0;
        }
    }

    /// Looks up or compiles a decoded basic block starting at physical address `paddr`.
    ///
    /// Returns `None` if `paddr` is outside DRAM or starts with a 32-bit instruction straddling
    /// a 4 KiB page boundary (caller falls back to single-instruction fetch/execute).
    #[inline]
    pub fn get_or_compile(&mut self, paddr: u64, bus: &SystemBus) -> Option<&CachedBlock> {
        let idx = ((paddr >> 1) as usize) & BLOCK_CACHE_MASK;
        if self.slots[idx].tag_paddr == paddr && self.slots[idx].len > 0 {
            return Some(&self.slots[idx]);
        }

        // Only cache blocks inside guest DRAM.
        bus.dram_offset(paddr, 2)?;

        let page_end = (paddr & !0xFFF) + 0x1000;
        let slot = &mut self.slots[idx];
        let mut cur_paddr = paddr;
        let mut count = 0usize;

        while count < MAX_BLOCK_INSNS && cur_paddr < page_end {
            let off = match bus.dram_offset(cur_paddr, 2) {
                Some(o) => o,
                None => break,
            };
            let lo = u16::from_le_bytes([bus.dram[off], bus.dram[off + 1]]);
            let decoded = if (lo & 0x3) != 0x3 {
                cur_paddr += 2;
                decode_16(lo)
            } else {
                // 32-bit instruction: do not cross a 4 KiB page boundary inside a cached block.
                if cur_paddr + 4 > page_end {
                    break;
                }
                let off4 = match bus.dram_offset(cur_paddr, 4) {
                    Some(o) => o,
                    None => break,
                };
                let insn32 = u32::from_le_bytes([
                    bus.dram[off4],
                    bus.dram[off4 + 1],
                    bus.dram[off4 + 2],
                    bus.dram[off4 + 3],
                ]);
                cur_paddr += 4;
                decode_32(insn32, insn32, 4)
            };

            let terminates = decoded.op.is_block_terminator();
            slot.insns[count] = decoded;
            count += 1;
            if terminates {
                break;
            }
        }

        if count == 0 {
            slot.tag_paddr = u64::MAX;
            slot.len = 0;
            return None;
        }

        slot.tag_paddr = paddr;
        slot.len = count as u8;
        Some(&self.slots[idx])
    }

    /// Looks up or compiles a basic block at `paddr` and copies its instructions into `out`,
    /// returning the number of instructions copied (`0` if uncacheable).
    #[inline]
    pub fn fetch_block(
        &mut self,
        paddr: u64,
        bus: &SystemBus,
        out: &mut [DecodedInsn; MAX_BLOCK_INSNS],
    ) -> usize {
        if let Some(block) = self.get_or_compile(paddr, bus) {
            let n = block.len as usize;
            out[..n].copy_from_slice(&block.insns[..n]);
            n
        } else {
            0
        }
    }
}
