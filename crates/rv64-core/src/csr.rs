//! RISC-V 64-bit Privileged & Unprivileged Control and Status Registers (CSRs).

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::trap::Trap;

/// RISC-V privilege levels (encoding matches `mstatus.MPP` and CSR address bits [9:8]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum Privilege {
    User = 0,
    Supervisor = 1,
    Machine = 3,
}

impl Privilege {
    #[inline]
    pub const fn from_bits(bits: u64) -> Option<Self> {
        match bits & 0x3 {
            0 => Some(Self::User),
            1 => Some(Self::Supervisor),
            3 => Some(Self::Machine),
            _ => None,
        }
    }
}

/// CSR read-modify-write operation flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsrWriteOp {
    /// No write performed (e.g., `CSRRS`/`CSRRC` with `rs1 == 0`).
    None,
    /// Replace value (`CSRRW`/`CSRRWI`).
    Write(u64),
    /// Bitwise OR mask (`CSRRS`/`CSRRSI`).
    Set(u64),
    /// Bitwise clear mask (`CSRRC`/`CSRRCI`).
    Clear(u64),
}

// --- MISA constant: RV64IMAFDCSU ---
pub const MISA_VALUE: u64 = (2u64 << 62) // MXL = 64-bit
    | (1 << 0)  // A
    | (1 << 2)  // C
    | (1 << 3)  // D
    | (1 << 5)  // F
    | (1 << 8)  // I
    | (1 << 12) // M
    | (1 << 18) // S
    | (1 << 20); // U

// --- mstatus / sstatus bit masks ---
pub const MSTATUS_SIE: u64 = 1 << 1;
pub const MSTATUS_MIE: u64 = 1 << 3;
pub const MSTATUS_SPIE: u64 = 1 << 5;
pub const MSTATUS_MPIE: u64 = 1 << 7;
pub const MSTATUS_SPP: u64 = 1 << 8;
pub const MSTATUS_VS_MASK: u64 = 3 << 9;
pub const MSTATUS_MPP_SHIFT: u64 = 11;
pub const MSTATUS_MPP_MASK: u64 = 3 << 11;
pub const MSTATUS_FS_SHIFT: u64 = 13;
pub const MSTATUS_FS_MASK: u64 = 3 << 13;
pub const MSTATUS_XS_MASK: u64 = 3 << 15;
pub const MSTATUS_MPRV: u64 = 1 << 17;
pub const MSTATUS_SUM: u64 = 1 << 18;
pub const MSTATUS_MXR: u64 = 1 << 19;
pub const MSTATUS_TVM: u64 = 1 << 20;
pub const MSTATUS_TW: u64 = 1 << 21;
pub const MSTATUS_TSR: u64 = 1 << 22;
pub const MSTATUS_UXL_MASK: u64 = 3 << 32;
pub const MSTATUS_UXL_64: u64 = 2 << 32;
pub const MSTATUS_SXL_MASK: u64 = 3 << 34;
pub const MSTATUS_SXL_64: u64 = 2 << 34;
pub const MSTATUS_SD: u64 = 1 << 63;

pub const MSTATUS_WRITE_MASK: u64 = MSTATUS_SIE
    | MSTATUS_MIE
    | MSTATUS_SPIE
    | MSTATUS_MPIE
    | MSTATUS_SPP
    | MSTATUS_MPP_MASK
    | MSTATUS_FS_MASK
    | MSTATUS_MPRV
    | MSTATUS_SUM
    | MSTATUS_MXR
    | MSTATUS_TVM
    | MSTATUS_TW
    | MSTATUS_TSR;

pub const SSTATUS_READ_MASK: u64 = MSTATUS_SD
    | MSTATUS_UXL_MASK
    | MSTATUS_MXR
    | MSTATUS_SUM
    | MSTATUS_XS_MASK
    | MSTATUS_FS_MASK
    | MSTATUS_VS_MASK
    | MSTATUS_SPP
    | MSTATUS_SPIE
    | MSTATUS_SIE;

pub const SSTATUS_WRITE_MASK: u64 =
    MSTATUS_MXR | MSTATUS_SUM | MSTATUS_FS_MASK | MSTATUS_SPP | MSTATUS_SPIE | MSTATUS_SIE;

/// Bits in `mstatus` whose modification affects MMU/TLB translation.
const MSTATUS_MMU_MASK: u64 = MSTATUS_MPRV | MSTATUS_SUM | MSTATUS_MXR | MSTATUS_MPP_MASK;

// --- Interrupt pending / enable bits ---
pub const MIP_SSIP: u64 = 1 << 1;
pub const MIP_MSIP: u64 = 1 << 3;
pub const MIP_STIP: u64 = 1 << 5;
pub const MENVCFG_STCE: u64 = 1u64 << 63;
pub const MIP_MTIP: u64 = 1 << 7;
pub const MIP_SEIP: u64 = 1 << 9;
pub const MIP_MEIP: u64 = 1 << 11;

pub const MIE_WRITE_MASK: u64 = MIP_SSIP | MIP_MSIP | MIP_STIP | MIP_MTIP | MIP_SEIP | MIP_MEIP;
pub const MIDELEG_WRITE_MASK: u64 = MIP_SSIP | MIP_STIP | MIP_SEIP;
pub const MIP_SW_WRITABLE_MASK: u64 = MIP_SSIP | MIP_STIP | MIP_SEIP;
/// Legal synchronous exceptions delegatable to S-mode (bit 11 M-ecall is hardwired 0).
pub const MEDELEG_WRITE_MASK: u64 = 0x0000_0000_0000_B3FF;

// --- SATP modes ---
pub const SATP_MODE_SHIFT: u64 = 60;
pub const SATP_MODE_BARE: u64 = 0;
pub const SATP_MODE_SV39: u64 = 8;

// --- FP exception flags (fflags) ---
pub const FFLAGS_NX: u32 = 1 << 0; // Inexact
pub const FFLAGS_UF: u32 = 1 << 1; // Underflow
pub const FFLAGS_OF: u32 = 1 << 2; // Overflow
pub const FFLAGS_DZ: u32 = 1 << 3; // Divide by zero
pub const FFLAGS_NV: u32 = 1 << 4; // Invalid operation

// --- CSR Addresses ---
pub const CSR_FFLAGS: u16 = 0x001;
pub const CSR_FRM: u16 = 0x002;
pub const CSR_FCSR: u16 = 0x003;

pub const CSR_SSTATUS: u16 = 0x100;
pub const CSR_SIE: u16 = 0x104;
pub const CSR_STVEC: u16 = 0x105;
pub const CSR_SCOUNTEREN: u16 = 0x106;
pub const CSR_SENVCFG: u16 = 0x10A;
pub const CSR_SSCRATCH: u16 = 0x140;
pub const CSR_SEPC: u16 = 0x141;
pub const CSR_SCAUSE: u16 = 0x142;
pub const CSR_STVAL: u16 = 0x143;
pub const CSR_SIP: u16 = 0x144;
pub const CSR_STIMECMP: u16 = 0x14D;
pub const CSR_SATP: u16 = 0x180;

pub const CSR_MSTATUS: u16 = 0x300;
pub const CSR_MISA: u16 = 0x301;
pub const CSR_MEDELEG: u16 = 0x302;
pub const CSR_MIDELEG: u16 = 0x303;
pub const CSR_MIE: u16 = 0x304;
pub const CSR_MTVEC: u16 = 0x305;
pub const CSR_MCOUNTEREN: u16 = 0x306;
pub const CSR_MENVCFG: u16 = 0x30A;
pub const CSR_MCOUNTINHIBIT: u16 = 0x320;
pub const CSR_MSCRATCH: u16 = 0x340;
pub const CSR_MEPC: u16 = 0x341;
pub const CSR_MCAUSE: u16 = 0x342;
pub const CSR_MTVAL: u16 = 0x343;
pub const CSR_MIP: u16 = 0x344;

pub const CSR_PMPCFG0: u16 = 0x3A0;
pub const CSR_PMPCFG15: u16 = 0x3AF;
pub const CSR_PMPADDR0: u16 = 0x3B0;
pub const CSR_PMPADDR63: u16 = 0x3EF;

pub const CSR_MCYCLE: u16 = 0xB00;
pub const CSR_MINSTRET: u16 = 0xB02;
pub const CSR_MHPMCOUNTER3: u16 = 0xB03;
pub const CSR_MHPMCOUNTER31: u16 = 0xB1F;

pub const CSR_CYCLE: u16 = 0xC00;
pub const CSR_TIME: u16 = 0xC01;
pub const CSR_INSTRET: u16 = 0xC02;
pub const CSR_HPMCOUNTER3: u16 = 0xC03;
pub const CSR_HPMCOUNTER31: u16 = 0xC1F;

pub const CSR_MVENDORID: u16 = 0xF11;
pub const CSR_MARCHID: u16 = 0xF12;
pub const CSR_MIMPID: u16 = 0xF13;
pub const CSR_MHARTID: u16 = 0xF14;
pub const CSR_MCONFIGPTR: u16 = 0xF15;

/// Complete RV64GC CSR register file for a single hart (hart 0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsrFile {
    // Unprivileged FP CSR
    pub fcsr: u32,

    // Machine-mode CSRs
    pub mstatus: u64,
    pub medeleg: u64,
    pub mideleg: u64,
    pub mie: u64,
    pub mtvec: u64,
    pub mcounteren: u64,
    pub menvcfg: u64,
    pub mcountinhibit: u64,
    pub mscratch: u64,
    pub mepc: u64,
    pub mcause: u64,
    pub mtval: u64,
    /// Software-writable bits of `mip` (`SSIP | STIP | SEIP`).
    pub sw_mip: u64,

    // Supervisor-mode CSRs
    pub stvec: u64,
    pub scounteren: u64,
    pub senvcfg: u64,
    pub sscratch: u64,
    pub sepc: u64,
    pub scause: u64,
    pub stval: u64,
    pub stimecmp: u64,
    pub satp: u64,

    // Performance counters
    pub mcycle: u64,
    pub minstret: u64,

    // PMP registers (stored cleanly for OpenSBI)
    pub pmpcfg: [u64; 16],
    pub pmpaddr: Vec<u64>,
}

impl Default for CsrFile {
    fn default() -> Self {
        Self::new()
    }
}

impl CsrFile {
    pub fn new() -> Self {
        Self {
            fcsr: 0,
            mstatus: MSTATUS_UXL_64 | MSTATUS_SXL_64,
            medeleg: 0,
            mideleg: 0,
            mie: 0,
            mtvec: 0,
            mcounteren: 0,
            menvcfg: 0,
            mcountinhibit: 0,
            mscratch: 0,
            mepc: 0,
            mcause: 0,
            mtval: 0,
            sw_mip: 0,
            stvec: 0,
            scounteren: 0,
            senvcfg: 0,
            sscratch: 0,
            sepc: 0,
            scause: 0,
            stval: 0,
            stimecmp: u64::MAX,
            satp: 0,
            mcycle: 0,
            minstret: 0,
            pmpcfg: [0; 16],
            pmpaddr: vec![0; 64],
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Securely zeroizes all CSR register values in place (used on RAM lock and `Cpu::drop`).
    pub fn zeroize_all(&mut self) {
        self.fcsr.zeroize();
        self.mstatus.zeroize();
        self.medeleg.zeroize();
        self.mideleg.zeroize();
        self.mie.zeroize();
        self.mtvec.zeroize();
        self.mcounteren.zeroize();
        self.menvcfg.zeroize();
        self.mcountinhibit.zeroize();
        self.mscratch.zeroize();
        self.mepc.zeroize();
        self.mcause.zeroize();
        self.mtval.zeroize();
        self.sw_mip.zeroize();
        self.stvec.zeroize();
        self.scounteren.zeroize();
        self.senvcfg.zeroize();
        self.sscratch.zeroize();
        self.sepc.zeroize();
        self.scause.zeroize();
        self.stval.zeroize();
        self.stimecmp.zeroize();
        self.satp.zeroize();
        self.mcycle.zeroize();
        self.minstret.zeroize();
        self.pmpcfg.zeroize();
        self.pmpaddr.zeroize();
    }

    /// Returns true if the floating-point unit is enabled (`mstatus.FS != 0`).
    #[inline]
    pub fn fp_enabled(&self) -> bool {
        ((self.mstatus & MSTATUS_FS_MASK) >> MSTATUS_FS_SHIFT) != 0
    }

    /// Returns true if `mstatus.FS == Dirty (3)`.
    #[inline]
    pub fn fp_dirty(&self) -> bool {
        ((self.mstatus & MSTATUS_FS_MASK) >> MSTATUS_FS_SHIFT) == 3
    }

    /// Marks `mstatus.FS = Dirty (3)`.
    #[inline]
    pub fn mark_fp_dirty(&mut self) {
        self.mstatus |= MSTATUS_FS_MASK;
    }

    /// Current floating-point rounding mode (`frm`, bits 7:5 of `fcsr`).
    #[inline]
    pub fn frm(&self) -> u8 {
        ((self.fcsr >> 5) & 0x7) as u8
    }

    /// Accumulates floating-point exception flags into `fcsr` and marks `FS = Dirty` if non-zero.
    #[inline]
    pub fn add_fflags(&mut self, flags: u32) {
        if flags != 0 {
            self.fcsr |= flags & 0x1F;
            self.mark_fp_dirty();
        }
    }

    /// Returns `mstatus` with the derived `SD` bit set appropriately.
    #[inline]
    pub fn read_mstatus(&self) -> u64 {
        let sd = if self.fp_dirty() { MSTATUS_SD } else { 0 };
        (self.mstatus & !MSTATUS_SD) | MSTATUS_UXL_64 | MSTATUS_SXL_64 | sd
    }

    /// Returns `sstatus` (masked view of `mstatus`).
    #[inline]
    pub fn read_sstatus(&self) -> u64 {
        self.read_mstatus() & SSTATUS_READ_MASK
    }

    /// Returns true if the Sstc extension is enabled for S-mode (`menvcfg.STCE == 1`).
    #[inline]
    pub fn sstc_enabled(&self) -> bool {
        (self.menvcfg & MENVCFG_STCE) != 0
    }

    /// Returns effective `mip` = software-writable bits OR hardware interrupt lines.
    #[inline]
    pub fn effective_mip(&self, hw_mip: u64) -> u64 {
        let sw_mask = if self.sstc_enabled() {
            MIP_SW_WRITABLE_MASK & !MIP_STIP
        } else {
            MIP_SW_WRITABLE_MASK
        };
        (self.sw_mip & sw_mask) | hw_mip
    }

    /// Returns `satp.MODE` (0 = Bare, 8 = Sv39).
    #[inline]
    pub fn satp_mode(&self) -> u64 {
        (self.satp >> SATP_MODE_SHIFT) & 0xF
    }

    /// Increments `mcycle` and `minstret` respecting `mcountinhibit`.
    #[inline]
    pub fn tick_counters(&mut self, count: u64) {
        if (self.mcountinhibit & (1 << 0)) == 0 {
            self.mcycle = self.mcycle.wrapping_add(count);
        }
        if (self.mcountinhibit & (1 << 2)) == 0 {
            self.minstret = self.minstret.wrapping_add(count);
        }
    }

    /// Checks whether a counter CSR (`bit` in 0..32) is accessible at `priv_mode`.
    #[inline]
    fn check_counter_access(&self, bit: u32, priv_mode: Privilege) -> bool {
        let mask = 1u64 << bit;
        match priv_mode {
            Privilege::Machine => true,
            Privilege::Supervisor => (self.mcounteren & mask) != 0,
            Privilege::User => (self.mcounteren & mask) != 0 && (self.scounteren & mask) != 0,
        }
    }

    /// Executes a CSR instruction atomically with full privilege, read-only, TVM, FS, and counter checks.
    ///
    /// Returns `Ok((old_value, needs_tlb_flush))` on success, or `Err(Trap::IllegalInstruction(raw_insn))`.
    pub fn exec_csr(
        &mut self,
        addr: u16,
        priv_mode: Privilege,
        write_op: CsrWriteOp,
        clint_mtime: u64,
        hw_mip: u64,
        raw_insn: u64,
    ) -> Result<(u64, bool), Trap> {
        let illegal = || Trap::IllegalInstruction(raw_insn);

        // 1. Strict privilege level check: CSR[9:8] <= current privilege
        let req_priv = (addr >> 8) & 0x3;
        if (priv_mode as u16) < req_priv {
            return Err(illegal());
        }

        // 2. Strict read-only check: CSR[11:10] == 0b11 is read-only
        let is_write = !matches!(write_op, CsrWriteOp::None);
        let is_read_only = ((addr >> 10) & 0x3) == 0b11;
        if is_write && is_read_only {
            return Err(illegal());
        }

        // 3. Special trapping rules
        if addr == CSR_SATP && priv_mode == Privilege::Supervisor && (self.mstatus & MSTATUS_TVM) != 0 {
            return Err(illegal());
        }
        if matches!(addr, CSR_FFLAGS | CSR_FRM | CSR_FCSR) && !self.fp_enabled() {
            return Err(illegal());
        }
        if (CSR_CYCLE..=CSR_HPMCOUNTER31).contains(&addr) {
            let bit = (addr - CSR_CYCLE) as u32;
            if !self.check_counter_access(bit, priv_mode) {
                return Err(illegal());
            }
        }
        if addr == CSR_STIMECMP && priv_mode == Privilege::Supervisor && !self.sstc_enabled() {
            return Err(illegal());
        }

        // 4. Read old value (and validate CSR existence)
        let old_val = self.read_raw(addr, clint_mtime, hw_mip).ok_or_else(illegal)?;

        // 5. Perform write if requested
        let mut flush_tlb = false;
        if is_write {
            match addr {
                CSR_MIP => {
                    // Modify ONLY software-writable bits so hardware SEIP is never falsely latched!
                    match write_op {
                        CsrWriteOp::Write(v) => {
                            self.sw_mip = v & MIP_SW_WRITABLE_MASK;
                        }
                        CsrWriteOp::Set(m) => {
                            self.sw_mip |= m & MIP_SW_WRITABLE_MASK;
                        }
                        CsrWriteOp::Clear(m) => {
                            self.sw_mip &= !(m & MIP_SW_WRITABLE_MASK);
                        }
                        CsrWriteOp::None => {}
                    }
                }
                CSR_SIP => {
                    // In sip, only delegated SSIP is software-writable from S-mode.
                    let sip_wmask = self.mideleg & MIP_SSIP;
                    match write_op {
                        CsrWriteOp::Write(v) => {
                            self.sw_mip = (self.sw_mip & !sip_wmask) | (v & sip_wmask);
                        }
                        CsrWriteOp::Set(m) => {
                            self.sw_mip |= m & sip_wmask;
                        }
                        CsrWriteOp::Clear(m) => {
                            self.sw_mip &= !(m & sip_wmask);
                        }
                        CsrWriteOp::None => {}
                    }
                }
                _ => {
                    let new_val = match write_op {
                        CsrWriteOp::Write(v) => v,
                        CsrWriteOp::Set(m) => old_val | m,
                        CsrWriteOp::Clear(m) => old_val & !m,
                        CsrWriteOp::None => old_val,
                    };
                    flush_tlb = self.write_raw(addr, new_val);
                }
            }
        }

        Ok((old_val, flush_tlb))
    }

    /// Reads a known CSR without privilege checks (returns `None` for unimplemented CSRs).
    fn read_raw(&self, addr: u16, clint_mtime: u64, hw_mip: u64) -> Option<u64> {
        match addr {
            // Unprivileged FP
            CSR_FFLAGS => Some((self.fcsr & 0x1F) as u64),
            CSR_FRM => Some(((self.fcsr >> 5) & 0x7) as u64),
            CSR_FCSR => Some((self.fcsr & 0xFF) as u64),

            // Supervisor
            CSR_SSTATUS => Some(self.read_sstatus()),
            CSR_SIE => Some(self.mie & self.mideleg),
            CSR_STVEC => Some(self.stvec),
            CSR_SCOUNTEREN => Some(self.scounteren),
            CSR_SENVCFG => Some(self.senvcfg),
            CSR_SSCRATCH => Some(self.sscratch),
            CSR_SEPC => Some(self.sepc),
            CSR_SCAUSE => Some(self.scause),
            CSR_STVAL => Some(self.stval),
            CSR_SIP => Some(self.effective_mip(hw_mip) & self.mideleg),
            CSR_STIMECMP => Some(self.stimecmp),
            CSR_SATP => Some(self.satp),

            // Machine
            CSR_MSTATUS => Some(self.read_mstatus()),
            CSR_MISA => Some(MISA_VALUE),
            CSR_MEDELEG => Some(self.medeleg),
            CSR_MIDELEG => Some(self.mideleg),
            CSR_MIE => Some(self.mie),
            CSR_MTVEC => Some(self.mtvec),
            CSR_MCOUNTEREN => Some(self.mcounteren),
            CSR_MENVCFG => Some(self.menvcfg),
            CSR_MCOUNTINHIBIT => Some(self.mcountinhibit),
            0x323..=0x33F => Some(0), // mhpmevent3..31
            CSR_MSCRATCH => Some(self.mscratch),
            CSR_MEPC => Some(self.mepc),
            CSR_MCAUSE => Some(self.mcause),
            CSR_MTVAL => Some(self.mtval),
            CSR_MIP => Some(self.effective_mip(hw_mip)),

            // PMP
            CSR_PMPCFG0..=CSR_PMPCFG15 => Some(self.pmpcfg[(addr - CSR_PMPCFG0) as usize]),
            CSR_PMPADDR0..=CSR_PMPADDR63 => {
                let idx = (addr - CSR_PMPADDR0) as usize;
                Some(self.pmpaddr.get(idx).copied().unwrap_or(0))
            }

            // Machine Counters
            CSR_MCYCLE => Some(self.mcycle),
            CSR_MINSTRET => Some(self.minstret),
            CSR_MHPMCOUNTER3..=CSR_MHPMCOUNTER31 => Some(0),

            // Unprivileged Read-Only Counters
            CSR_CYCLE => Some(self.mcycle),
            CSR_TIME => Some(clint_mtime),
            CSR_INSTRET => Some(self.minstret),
            CSR_HPMCOUNTER3..=CSR_HPMCOUNTER31 => Some(0),

            // Machine Info (Read-Only)
            CSR_MVENDORID | CSR_MARCHID | CSR_MIMPID | CSR_MHARTID | CSR_MCONFIGPTR => Some(0),

            _ => None,
        }
    }

    /// Writes a known writable CSR, returning `true` if the MMU TLB must be flushed.
    fn write_raw(&mut self, addr: u16, val: u64) -> bool {
        match addr {
            CSR_FFLAGS => {
                self.fcsr = (self.fcsr & !0x1F) | ((val as u32) & 0x1F);
                self.mark_fp_dirty();
                false
            }
            CSR_FRM => {
                self.fcsr = (self.fcsr & !0xE0) | (((val as u32) & 0x7) << 5);
                self.mark_fp_dirty();
                false
            }
            CSR_FCSR => {
                self.fcsr = (val as u32) & 0xFF;
                self.mark_fp_dirty();
                false
            }

            CSR_SSTATUS => {
                let old_mmu = self.mstatus & MSTATUS_MMU_MASK;
                self.mstatus = (self.mstatus & !SSTATUS_WRITE_MASK)
                    | (val & SSTATUS_WRITE_MASK)
                    | MSTATUS_UXL_64
                    | MSTATUS_SXL_64;
                (self.mstatus & MSTATUS_MMU_MASK) != old_mmu
            }
            CSR_SIE => {
                let mask = self.mideleg & MIE_WRITE_MASK;
                self.mie = (self.mie & !mask) | (val & mask);
                false
            }
            CSR_STVEC => {
                self.stvec = sanitize_tvec(val);
                false
            }
            CSR_SCOUNTEREN => {
                self.scounteren = val & 0xFFFF_FFFF;
                false
            }
            CSR_SENVCFG => {
                // Only FIOM (bit 0) is supported; keep WARL clean.
                self.senvcfg = val & 0x1;
                false
            }
            CSR_SSCRATCH => {
                self.sscratch = val;
                false
            }
            CSR_SEPC => {
                self.sepc = val & !1u64;
                false
            }
            CSR_SCAUSE => {
                self.scause = val;
                false
            }
            CSR_STVAL => {
                self.stval = val;
                false
            }
            CSR_STIMECMP => {
                self.stimecmp = val;
                false
            }
            CSR_SATP => {
                let mode = (val >> SATP_MODE_SHIFT) & 0xF;
                if mode == SATP_MODE_BARE || mode == SATP_MODE_SV39 {
                    let changed = self.satp != val;
                    self.satp = val;
                    changed
                } else {
                    // Per RISC-V Privileged Spec: ignore writes with unsupported MODE entirely.
                    false
                }
            }

            CSR_MSTATUS => {
                let old_mmu = self.mstatus & MSTATUS_MMU_MASK;
                let old_mpp = (self.mstatus & MSTATUS_MPP_MASK) >> MSTATUS_MPP_SHIFT;
                let req_mpp = (val & MSTATUS_MPP_MASK) >> MSTATUS_MPP_SHIFT;
                let legal_mpp = if req_mpp == 2 { old_mpp } else { req_mpp };
                self.mstatus = (val & MSTATUS_WRITE_MASK & !MSTATUS_MPP_MASK)
                    | (legal_mpp << MSTATUS_MPP_SHIFT)
                    | MSTATUS_UXL_64
                    | MSTATUS_SXL_64;
                (self.mstatus & MSTATUS_MMU_MASK) != old_mmu
            }
            CSR_MISA => false, // WARL: ignore writes
            CSR_MEDELEG => {
                self.medeleg = val & MEDELEG_WRITE_MASK;
                false
            }
            CSR_MIDELEG => {
                self.mideleg = val & MIDELEG_WRITE_MASK;
                false
            }
            CSR_MIE => {
                self.mie = val & MIE_WRITE_MASK;
                false
            }
            CSR_MTVEC => {
                self.mtvec = sanitize_tvec(val);
                false
            }
            CSR_MCOUNTEREN => {
                self.mcounteren = val & 0xFFFF_FFFF;
                false
            }
            CSR_MENVCFG => {
                // Support FIOM (bit 0) and Sstc STCE (bit 63).
                self.menvcfg = val & (0x1 | MENVCFG_STCE);
                false
            }
            CSR_MCOUNTINHIBIT => {
                // Bit 1 (TM) is hardwired 0 per spec.
                self.mcountinhibit = val & 0xFFFF_FFFD;
                false
            }
            0x323..=0x33F => false, // mhpmevent3..31: ignore writes
            CSR_MSCRATCH => {
                self.mscratch = val;
                false
            }
            CSR_MEPC => {
                self.mepc = val & !1u64;
                false
            }
            CSR_MCAUSE => {
                self.mcause = val;
                false
            }
            CSR_MTVAL => {
                self.mtval = val;
                false
            }

            CSR_PMPCFG0..=CSR_PMPCFG15 => {
                self.pmpcfg[(addr - CSR_PMPCFG0) as usize] = val;
                false
            }
            CSR_PMPADDR0..=CSR_PMPADDR63 => {
                let idx = (addr - CSR_PMPADDR0) as usize;
                if self.pmpaddr.len() < 64 {
                    self.pmpaddr.resize(64, 0);
                }
                self.pmpaddr[idx] = val & ((1u64 << 54) - 1);
                false
            }

            CSR_MCYCLE => {
                self.mcycle = val;
                false
            }
            CSR_MINSTRET => {
                self.minstret = val;
                false
            }
            CSR_MHPMCOUNTER3..=CSR_MHPMCOUNTER31 => false, // ignore writes

            _ => false,
        }
    }

    /// Convenience helper for reading a CSR directly (e.g., in tests).
    pub fn read(
        &mut self,
        addr: u16,
        priv_mode: Privilege,
        clint_mtime: u64,
        hw_mip: u64,
    ) -> Result<u64, Trap> {
        self.exec_csr(addr, priv_mode, CsrWriteOp::None, clint_mtime, hw_mip, 0)
            .map(|(v, _)| v)
    }

    /// Convenience helper for writing a CSR directly (e.g., in tests).
    pub fn write(&mut self, addr: u16, priv_mode: Privilege, val: u64) -> Result<bool, Trap> {
        self.exec_csr(addr, priv_mode, CsrWriteOp::Write(val), 0, 0, 0)
            .map(|(_, flush)| flush)
    }

    /// Determines the highest-priority pending and globally enabled interrupt, if any.
    ///
    /// Priority order per RISC-V Privileged Spec: MEI, MSI, MTI, SEI, SSI, STI.
    pub fn check_pending_interrupt(&self, priv_mode: Privilege, hw_mip: u64) -> Option<Trap> {
        let pending = self.effective_mip(hw_mip) & self.mie;
        if pending == 0 {
            return None;
        }

        const PRIORITY_ORDER: [(u64, Trap); 6] = [
            (MIP_MEIP, Trap::MachineExternalInterrupt),
            (MIP_MSIP, Trap::MachineSoftwareInterrupt),
            (MIP_MTIP, Trap::MachineTimerInterrupt),
            (MIP_SEIP, Trap::SupervisorExternalInterrupt),
            (MIP_SSIP, Trap::SupervisorSoftwareInterrupt),
            (MIP_STIP, Trap::SupervisorTimerInterrupt),
        ];

        for &(bit, trap) in &PRIORITY_ORDER {
            if (pending & bit) == 0 {
                continue;
            }
            let delegated = (self.mideleg & bit) != 0;
            let enabled = if delegated {
                match priv_mode {
                    Privilege::Machine => false,
                    Privilege::Supervisor => (self.mstatus & MSTATUS_SIE) != 0,
                    Privilege::User => true,
                }
            } else {
                match priv_mode {
                    Privilege::Machine => (self.mstatus & MSTATUS_MIE) != 0,
                    Privilege::Supervisor | Privilege::User => true,
                }
            };
            if enabled {
                return Some(trap);
            }
        }
        None
    }
}

#[inline]
fn sanitize_tvec(val: u64) -> u64 {
    let mode = val & 0x3;
    if mode >= 2 {
        val & !0x3
    } else {
        val
    }
}
