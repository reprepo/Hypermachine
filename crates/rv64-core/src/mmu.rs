//! RISC-V Sv39 3-level Memory Management Unit (MMU) with 2048-entry direct-mapped Soft-TLB.

use crate::bus::SystemBus;
use crate::csr::{
    CsrFile, Privilege, MSTATUS_MPP_MASK, MSTATUS_MPP_SHIFT, MSTATUS_MPRV, MSTATUS_MXR,
    MSTATUS_SUM, SATP_MODE_BARE, SATP_MODE_SV39,
};
use crate::trap::Trap;

/// Number of entries in each direct-mapped Soft-TLB (Fetch, Load, Store).
pub const TLB_SIZE: usize = 2048;
const TLB_MASK: usize = TLB_SIZE - 1;

const PTE_V: u64 = 1 << 0;
const PTE_R: u64 = 1 << 1;
const PTE_W: u64 = 1 << 2;
const PTE_X: u64 = 1 << 3;
const PTE_U: u64 = 1 << 4;
const PTE_A: u64 = 1 << 6;
const PTE_D: u64 = 1 << 7;
/// D | A | U bits must be zero in non-leaf pointer PTEs per Sv39 spec.
const PTE_NONLEAF_RESERVED: u64 = PTE_D | PTE_A | PTE_U;

/// Memory access category for address translation and permission checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessType {
    Fetch,
    Load,
    Store,
}

#[derive(Debug, Clone, Copy)]
struct TlbEntry {
    /// Virtual page number (`vaddr >> 12`), or `u64::MAX` when invalid.
    vpn: u64,
    /// Translated physical page base (`paddr & !0xFFF`).
    ppn_base: u64,
}

impl TlbEntry {
    const INVALID: Self = Self {
        vpn: u64::MAX,
        ppn_base: 0,
    };
}

/// Sv39 MMU with split Fetch / Load / Store direct-mapped Soft-TLBs.
pub struct Mmu {
    fetch_tlb: Box<[TlbEntry]>,
    load_tlb: Box<[TlbEntry]>,
    store_tlb: Box<[TlbEntry]>,
    has_superpage: bool,
}

impl Default for Mmu {
    fn default() -> Self {
        Self::new()
    }
}

impl Mmu {
    pub fn new() -> Self {
        Self {
            fetch_tlb: vec![TlbEntry::INVALID; TLB_SIZE].into_boxed_slice(),
            load_tlb: vec![TlbEntry::INVALID; TLB_SIZE].into_boxed_slice(),
            store_tlb: vec![TlbEntry::INVALID; TLB_SIZE].into_boxed_slice(),
            has_superpage: false,
        }
    }

    /// Invalidates all Soft-TLB entries (`SFENCE.VMA`, `satp`/privilege/`mstatus` change).
    pub fn flush_tlb(&mut self) {
        self.fetch_tlb.fill(TlbEntry::INVALID);
        self.load_tlb.fill(TlbEntry::INVALID);
        self.store_tlb.fill(TlbEntry::INVALID);
        self.has_superpage = false;
    }

    /// Invalidates Soft-TLB entries for a specific virtual address (`SFENCE.VMA rs1`).
    pub fn flush_tlb_vaddr(&mut self, vaddr: u64) {
        if self.has_superpage {
            // Superpages may occupy multiple 4 KiB TLB slots; flush conservatively.
            self.flush_tlb();
            return;
        }
        let vpn = vaddr >> 12;
        let idx = (vpn as usize) & TLB_MASK;
        if self.fetch_tlb[idx].vpn == vpn {
            self.fetch_tlb[idx] = TlbEntry::INVALID;
        }
        if self.load_tlb[idx].vpn == vpn {
            self.load_tlb[idx] = TlbEntry::INVALID;
        }
        if self.store_tlb[idx].vpn == vpn {
            self.store_tlb[idx] = TlbEntry::INVALID;
        }
    }

    /// Computes effective privilege for an access, honoring `mstatus.MPRV` for data accesses.
    #[inline]
    fn effective_priv(priv_mode: Privilege, csr: &CsrFile, is_fetch: bool) -> Privilege {
        if !is_fetch && priv_mode == Privilege::Machine && (csr.mstatus & MSTATUS_MPRV) != 0 {
            let mpp = (csr.mstatus & MSTATUS_MPP_MASK) >> MSTATUS_MPP_SHIFT;
            Privilege::from_bits(mpp).unwrap_or(Privilege::Machine)
        } else {
            priv_mode
        }
    }

    /// Translates `vaddr` into a physical address for `Fetch`, `Load`, or `Store`.
    #[inline]
    pub fn translate(
        &mut self,
        vaddr: u64,
        access: AccessType,
        priv_mode: Privilege,
        csr: &CsrFile,
        bus: &mut SystemBus,
    ) -> Result<u64, Trap> {
        let eff_priv = Self::effective_priv(priv_mode, csr, access == AccessType::Fetch);
        let satp_mode = csr.satp_mode();
        if eff_priv == Privilege::Machine || satp_mode == SATP_MODE_BARE {
            return Ok(vaddr);
        }

        let vpn = vaddr >> 12;
        let idx = (vpn as usize) & TLB_MASK;
        let tlb = match access {
            AccessType::Fetch => &self.fetch_tlb,
            AccessType::Load => &self.load_tlb,
            AccessType::Store => &self.store_tlb,
        };
        let entry = tlb[idx];
        if entry.vpn == vpn {
            return Ok(entry.ppn_base | (vaddr & 0xFFF));
        }

        self.walk_sv39(vaddr, access, false, eff_priv, csr, bus)
    }

    /// Translates `vaddr` for an Atomic Memory Operation (AMO), which requires both Read and
    /// Write permissions and always reports `StoreAmoPageFault` / `StoreAmoAccessFault`.
    pub fn translate_amo(
        &mut self,
        vaddr: u64,
        priv_mode: Privilege,
        csr: &CsrFile,
        bus: &mut SystemBus,
    ) -> Result<u64, Trap> {
        let eff_priv = Self::effective_priv(priv_mode, csr, false);
        let satp_mode = csr.satp_mode();
        if eff_priv == Privilege::Machine || satp_mode == SATP_MODE_BARE {
            return Ok(vaddr);
        }

        // Fast-path: if both load_tlb and store_tlb already hold this VPN, both R and W are valid.
        let vpn = vaddr >> 12;
        let idx = (vpn as usize) & TLB_MASK;
        let ld = self.load_tlb[idx];
        let st = self.store_tlb[idx];
        if ld.vpn == vpn && st.vpn == vpn {
            return Ok(st.ppn_base | (vaddr & 0xFFF));
        }

        self.walk_sv39(vaddr, AccessType::Store, true, eff_priv, csr, bus)
    }

    fn walk_sv39(
        &mut self,
        vaddr: u64,
        access: AccessType,
        require_read_for_amo: bool,
        eff_priv: Privilege,
        csr: &CsrFile,
        bus: &mut SystemBus,
    ) -> Result<u64, Trap> {
        let page_fault = || match access {
            AccessType::Fetch => Trap::InstructionPageFault(vaddr),
            AccessType::Load => Trap::LoadPageFault(vaddr),
            AccessType::Store => Trap::StoreAmoPageFault(vaddr),
        };
        let access_fault = || match access {
            AccessType::Fetch => Trap::InstructionAccessFault(vaddr),
            AccessType::Load => Trap::LoadAccessFault(vaddr),
            AccessType::Store => Trap::StoreAmoAccessFault(vaddr),
        };

        if csr.satp_mode() != SATP_MODE_SV39 {
            return Err(page_fault());
        }

        // 1. Canonical Sv39 virtual address check: bits 63:39 must sign-extend bit 38.
        let sign_ext = (((vaddr as i64) << 25) >> 25) as u64;
        if sign_ext != vaddr {
            return Err(page_fault());
        }

        let vpns = [
            (vaddr >> 12) & 0x1FF,
            (vaddr >> 21) & 0x1FF,
            (vaddr >> 30) & 0x1FF,
        ];

        let mut table_paddr = (csr.satp & 0x0FFF_FFFF_FFFF) << 12;
        let mut leaf_level = 0usize;
        let mut leaf_pte = 0u64;
        let mut leaf_pte_addr = 0u64;
        let mut found = false;

        // 2. 3-level Sv39 page table walk (level 2 = 1 GiB, level 1 = 2 MiB, level 0 = 4 KiB).
        for level in (0..=2).rev() {
            let pte_addr = table_paddr + vpns[level] * 8;
            let pte = bus.read64(pte_addr).map_err(|_| access_fault())?;

            // Reserved upper bits [63:54] must be zero in base Sv39.
            if (pte >> 54) != 0 {
                return Err(page_fault());
            }

            let v = (pte & PTE_V) != 0;
            let r = (pte & PTE_R) != 0;
            let w = (pte & PTE_W) != 0;
            let x = (pte & PTE_X) != 0;

            if !v || (!r && w) {
                return Err(page_fault());
            }

            if r || x {
                leaf_level = level;
                leaf_pte = pte;
                leaf_pte_addr = pte_addr;
                found = true;
                break;
            }

            // Non-leaf PTE: D, A, U bits must be zero, and level 0 cannot be non-leaf.
            if (pte & PTE_NONLEAF_RESERVED) != 0 || level == 0 {
                return Err(page_fault());
            }

            table_paddr = ((pte >> 10) & 0x0FFF_FFFF_FFFF) << 12;
        }

        if !found {
            return Err(page_fault());
        }

        // 3. Leaf PTE privilege and permission checks.
        let r = (leaf_pte & PTE_R) != 0;
        let w = (leaf_pte & PTE_W) != 0;
        let x = (leaf_pte & PTE_X) != 0;
        let u = (leaf_pte & PTE_U) != 0;
        let sum = (csr.mstatus & MSTATUS_SUM) != 0;
        let mxr = (csr.mstatus & MSTATUS_MXR) != 0;

        match eff_priv {
            Privilege::User => {
                if !u {
                    return Err(page_fault());
                }
            }
            Privilege::Supervisor => {
                if u {
                    // Supervisor may never fetch instructions from a User page, even when SUM=1.
                    if access == AccessType::Fetch || !sum {
                        return Err(page_fault());
                    }
                }
            }
            Privilege::Machine => unreachable!(),
        }

        let allowed = match access {
            AccessType::Fetch => x,
            AccessType::Load => r || (mxr && x),
            AccessType::Store => {
                if require_read_for_amo {
                    w && (r || (mxr && x))
                } else {
                    w
                }
            }
        };
        if !allowed {
            return Err(page_fault());
        }

        // 4. Misaligned superpage check.
        let ppn0 = (leaf_pte >> 10) & 0x1FF;
        let ppn1 = (leaf_pte >> 19) & 0x1FF;
        let ppn2 = (leaf_pte >> 28) & 0x03FF_FFFF;

        if (leaf_level == 2 && (ppn1 != 0 || ppn0 != 0)) || (leaf_level == 1 && ppn0 != 0) {
            return Err(page_fault());
        }

        // 5. Hardware A/D bit update (Svadu style, allowed by RISC-V spec and preferred by Linux).
        let need_a = (leaf_pte & PTE_A) == 0;
        let need_d = access == AccessType::Store && (leaf_pte & PTE_D) == 0;
        if need_a || need_d {
            let mut updated = leaf_pte | PTE_A;
            if access == AccessType::Store {
                updated |= PTE_D;
            }
            bus.write64(leaf_pte_addr, updated)
                .map_err(|_| access_fault())?;
        }

        // 6. Construct translated physical address.
        let page_offset = vaddr & 0xFFF;
        let paddr = match leaf_level {
            0 => (((leaf_pte >> 10) & 0x0FFF_FFFF_FFFF) << 12) | page_offset,
            1 => (ppn2 << 30) | (ppn1 << 21) | (vpns[0] << 12) | page_offset,
            2 => (ppn2 << 30) | (vpns[1] << 21) | (vpns[0] << 12) | page_offset,
            _ => unreachable!(),
        };

        // 7. Populate Soft-TLB slot.
        let vpn = vaddr >> 12;
        let idx = (vpn as usize) & TLB_MASK;
        let entry = TlbEntry {
            vpn,
            ppn_base: paddr & !0xFFF,
        };
        if leaf_level > 0 {
            self.has_superpage = true;
        }
        match access {
            AccessType::Fetch => self.fetch_tlb[idx] = entry,
            AccessType::Load => self.load_tlb[idx] = entry,
            AccessType::Store => {
                self.store_tlb[idx] = entry;
                if require_read_for_amo {
                    self.load_tlb[idx] = entry;
                }
            }
        }

        Ok(paddr)
    }
}
