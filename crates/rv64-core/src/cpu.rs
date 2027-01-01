//! RV64GC (RV64IMAFDC + Zicsr + Zifencei) CPU interpreter, Block-Cache, and Cranelift JIT engine.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::block_cache::{BlockCache, MAX_BLOCK_INSNS};
use crate::bus::SystemBus;
use crate::csr::{
    CsrFile, CsrWriteOp, Privilege, FFLAGS_DZ, FFLAGS_NV, FFLAGS_NX, FFLAGS_OF, FFLAGS_UF,
    MSTATUS_MIE, MSTATUS_MPIE, MSTATUS_MPP_MASK, MSTATUS_MPP_SHIFT, MSTATUS_MPRV, MSTATUS_SIE,
    MSTATUS_SPIE, MSTATUS_SPP, MSTATUS_TSR, MSTATUS_TVM, MSTATUS_TW, SATP_MODE_BARE,
};
use crate::decode::{decode_16, decode_32, AmoOp, DecodedInsn, FpIntKind, FpWidth, Insn};
use crate::jit::{JitCtx, JitEngine};
use crate::memmap;
use crate::mmu::{AccessType, Mmu};
use crate::trap::Trap;
use crate::CpuMode;

const CANONICAL_QNAN_F32: u32 = 0x7FC0_0000;
const CANONICAL_QNAN_F64: u64 = 0x7FF8_0000_0000_0000;

/// Interval (in instructions) between periodic device/IRQ polls inside `run_batch`.
const POLL_INTERVAL: u64 = 256;

/// Serializable deterministic snapshot of CPU architectural state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuSnapshot {
    pub x: [u64; 32],
    pub f: [u64; 32],
    pub pc: u64,
    pub priv_mode: Privilege,
    pub csr: CsrFile,
    pub reservation: Option<u64>,
    pub wfi: bool,
}

/// 64-bit RISC-V (`RV64GC`) CPU core with Sv39 MMU, Soft-TLB, Block Cache, and Cranelift JIT.
pub struct Cpu {
    pub x: [u64; 32],
    pub f: [u64; 32],
    pub pc: u64,
    pub priv_mode: Privilege,
    pub csr: CsrFile,
    pub mmu: Mmu,
    pub block_cache: BlockCache,
    pub jit: Option<JitEngine>,
    pub mode: CpuMode,
    pub reservation: Option<u64>,
    pub wfi: bool,
}

impl Drop for Cpu {
    fn drop(&mut self) {
        self.zeroize_state();
    }
}

impl Cpu {
    /// Creates a new RV64GC CPU starting in Machine mode at `pc`.
    pub fn new(pc: u64) -> Self {
        Self::with_mode(pc, CpuMode::Interpreter)
    }

    /// Creates a new RV64GC CPU with a specified execution engine mode.
    pub fn with_mode(pc: u64, mode: CpuMode) -> Self {
        let jit = if mode == CpuMode::Jit {
            Some(JitEngine::new())
        } else {
            None
        };
        Self {
            x: [0; 32],
            f: [0; 32],
            pc,
            priv_mode: Privilege::Machine,
            csr: CsrFile::new(),
            mmu: Mmu::new(),
            block_cache: BlockCache::new(),
            jit,
            mode,
            reservation: None,
            wfi: false,
        }
    }

    pub fn set_mode(&mut self, mode: CpuMode) {
        self.mode = mode;
        if mode == CpuMode::Jit && self.jit.is_none() {
            self.jit = Some(JitEngine::new());
        }
    }

    /// Resets the CPU back to Machine mode at `pc` and invalidates all caches.
    pub fn reset(&mut self, pc: u64) {
        self.zeroize_state();
        self.pc = pc;
        self.priv_mode = Privilege::Machine;
        self.csr.reset();
    }

    /// Securely wipes all CPU architectural registers, CSRs, TLB, block cache, and JIT cache.
    pub fn zeroize_state(&mut self) {
        self.x.zeroize();
        self.f.zeroize();
        self.pc.zeroize();
        self.priv_mode = Privilege::User;
        self.csr.zeroize_all();
        self.mmu.flush_tlb();
        self.block_cache.invalidate_all();
        if let Some(jit) = &mut self.jit {
            jit.invalidate_all();
        }
        self.reservation = None;
        self.wfi = false;
    }

    pub fn snapshot(&self) -> CpuSnapshot {
        CpuSnapshot {
            x: self.x,
            f: self.f,
            pc: self.pc,
            priv_mode: self.priv_mode,
            csr: self.csr.clone(),
            reservation: self.reservation,
            wfi: self.wfi,
        }
    }

    pub fn restore(&mut self, snap: &CpuSnapshot) {
        self.x = snap.x;
        self.x[0] = 0;
        self.f = snap.f;
        self.pc = snap.pc;
        self.priv_mode = snap.priv_mode;
        self.csr = snap.csr.clone();
        self.reservation = snap.reservation;
        self.wfi = snap.wfi;
        self.mmu.flush_tlb();
        self.block_cache.invalidate_all();
        if let Some(jit) = &mut self.jit {
            jit.invalidate_all();
        }
    }

    #[inline]
    fn set_x(&mut self, rd: u8, val: u64) {
        if rd != 0 {
            self.x[rd as usize] = val;
        }
    }

    #[inline]
    fn set_f(&mut self, rd: u8, val: u64) {
        self.f[rd as usize] = val;
        self.csr.mark_fp_dirty();
    }

    #[inline]
    fn hw_mip(&self, bus: &SystemBus) -> u64 {
        let mut mip = bus.hw_mip();
        if self.csr.sstc_enabled() && bus.clint.mtime() >= self.csr.stimecmp {
            mip |= crate::csr::MIP_STIP;
        }
        mip
    }

    /// Executes a single architectural step (interrupt check, WFI wake/idle, or 1 instruction).
    pub fn step(&mut self, bus: &mut SystemBus) {
        let hw_mip = self.hw_mip(bus);

        // Handle WFI wake-up condition: any enabled pending interrupt wakes WFI
        // regardless of mstatus.MIE / mstatus.SIE.
        if self.wfi {
            if (self.csr.effective_mip(hw_mip) & self.csr.mie) != 0 {
                self.wfi = false;
            } else {
                bus.clint.tick(1);
                return;
            }
        }

        if let Some(irq) = self.csr.check_pending_interrupt(self.priv_mode, hw_mip) {
            self.take_trap(irq);
            return;
        }

        match self.fetch_decode(bus) {
            Ok(decoded) => match self.execute_decoded(decoded, bus) {
                Ok(()) => {
                    self.csr.tick_counters(1);
                    bus.clint.tick(1);
                }
                Err(trap) => {
                    self.take_trap(trap);
                    bus.clint.tick(1);
                }
            },
            Err(trap) => {
                self.take_trap(trap);
                bus.clint.tick(1);
            }
        }
    }

    /// Runs up to `max_insns` instructions using the active `CpuMode` (`Interpreter`, `BlockCache`, or `Jit`).
    ///
    /// Returns the number of instructions executed. Yields cleanly if the CPU enters `WFI`
    /// with no immediately pending interrupt so the host event loop stays responsive.
    pub fn run_batch(&mut self, bus: &mut SystemBus, max_insns: u64) -> u64 {
        if self.mode == CpuMode::Jit && self.jit.is_none() {
            self.jit = Some(JitEngine::new());
        }

        let mut executed = 0u64;
        let mut since_poll = 0u64;
        let mut block_buf = [DecodedInsn {
            op: Insn::Illegal,
            raw: 0,
            len: 4,
        }; MAX_BLOCK_INSNS];

        let use_jit = self.mode == CpuMode::Jit;
        let use_block_cache = matches!(self.mode, CpuMode::BlockCache | CpuMode::Jit);

        while executed < max_insns {
            if since_poll == 0 {
                bus.poll_devices();
            }

            let hw_mip = self.hw_mip(bus);

            if self.wfi {
                if (self.csr.effective_mip(hw_mip) & self.csr.mie) != 0 {
                    self.wfi = false;
                } else {
                    // Advance CLINT clock smoothly toward nearest timer deadline (mtimecmp or stimecmp)
                    // and yield to host loop so interactive UART/VirtIO input can wake the guest.
                    let mtime = bus.clint.mtime();
                    let mut next_cmp = bus.clint.mtimecmp();
                    if self.csr.sstc_enabled() && self.csr.stimecmp < next_cmp {
                        next_cmp = self.csr.stimecmp;
                    }
                    if next_cmp != u64::MAX && mtime < next_cmp {
                        let step_ticks = (next_cmp - mtime).min(100_000);
                        bus.clint.advance_mtime(step_ticks);
                    } else {
                        bus.clint.tick(100);
                    }
                    bus.poll_devices();
                    let new_hw_mip = self.hw_mip(bus);
                    if (self.csr.effective_mip(new_hw_mip) & self.csr.mie) != 0 {
                        self.wfi = false;
                    } else {
                        break;
                    }
                }
            }

            if let Some(irq) = self
                .csr
                .check_pending_interrupt(self.priv_mode, self.hw_mip(bus))
            {
                self.take_trap(irq);
                since_poll = 0;
                continue;
            }

            if use_block_cache {
                if (self.pc & 1) != 0 {
                    self.take_trap(Trap::InstructionAddressMisaligned(self.pc));
                    since_poll = 0;
                    continue;
                }
                let paddr = match self.mmu.translate(
                    self.pc,
                    AccessType::Fetch,
                    self.priv_mode,
                    &self.csr,
                    bus,
                ) {
                    Ok(pa) => pa,
                    Err(trap) => {
                        self.take_trap(trap);
                        since_poll = 0;
                        continue;
                    }
                };

                let mut jit_bailed = false;
                if use_jit {
                    let remaining = max_insns - executed;
                    let bare_data_mem = self.csr.satp_mode() == SATP_MODE_BARE
                        || (self.priv_mode == Privilege::Machine
                            && (self.csr.mstatus & MSTATUS_MPRV) == 0);

                    let compiled = self
                        .jit
                        .as_mut()
                        .and_then(|jit| jit.lookup_or_compile(paddr, bare_data_mem, bus));

                    if let Some(block) = compiled {
                        if (block.insn_count as u64) <= remaining {
                            let mut ctx = JitCtx {
                                x: self.x,
                                pc: self.pc,
                                retired: 0,
                                dram_ptr: bus.dram.as_mut_ptr(),
                                dram_len: bus.dram.len() as u64,
                                dram_base: memmap::DRAM_BASE,
                            };
                            // SAFETY: `block.func` is a finalized Cranelift JIT function owned by
                            // `self.jit`, which remains alive and un-invalidated across this call,
                            // and `ctx.dram_ptr`/`ctx.dram_len` describe the valid `bus.dram` slice.
                            let status = unsafe { (block.func)(&mut ctx) };
                            self.x = ctx.x;
                            self.x[0] = 0;
                            self.pc = ctx.pc;

                            let retired = ctx.retired;
                            if retired > 0 {
                                self.csr.tick_counters(retired);
                                bus.clint.tick(retired);
                                executed += retired;
                                since_poll += retired;
                            }
                            if since_poll >= POLL_INTERVAL {
                                since_poll = 0;
                            }

                            if status == 0 {
                                continue;
                            }

                            // Early bailout (e.g., MMIO or out-of-DRAM access at `self.pc`).
                            // Deliver any pending interrupt raised by the committed prefix before
                            // falling through to the single-instruction interpreter for `self.pc`.
                            if retired > 0 {
                                if let Some(irq) = self
                                    .csr
                                    .check_pending_interrupt(self.priv_mode, self.hw_mip(bus))
                                {
                                    self.take_trap(irq);
                                    since_poll = 0;
                                    continue;
                                }
                            }
                            jit_bailed = true;
                        }
                    }
                }

                if !jit_bailed {
                    let count = self.block_cache.fetch_block(paddr, bus, &mut block_buf);
                    if count > 0 {
                        let mut block_exec = 0u64;
                        let limit = (max_insns - executed).min(count as u64) as usize;
                        for &decoded in &block_buf[..limit] {
                            match self.execute_decoded(decoded, bus) {
                                Ok(()) => {
                                    self.csr.tick_counters(1);
                                    block_exec += 1;
                                    if self.wfi {
                                        break;
                                    }
                                }
                                Err(trap) => {
                                    self.take_trap(trap);
                                    break;
                                }
                            }
                        }
                        if block_exec > 0 {
                            bus.clint.tick(block_exec);
                            executed += block_exec;
                            since_poll += block_exec;
                        } else {
                            bus.clint.tick(1);
                            since_poll += 1;
                        }
                        if since_poll >= POLL_INTERVAL {
                            since_poll = 0;
                        }
                        continue;
                    }
                }
            }

            // Single-instruction interpreter path (also fallback for Boot ROM / page-straddling fetch)
            match self.fetch_decode(bus) {
                Ok(decoded) => match self.execute_decoded(decoded, bus) {
                    Ok(()) => {
                        self.csr.tick_counters(1);
                        bus.clint.tick(1);
                        executed += 1;
                        since_poll += 1;
                    }
                    Err(trap) => {
                        self.take_trap(trap);
                        bus.clint.tick(1);
                        since_poll = 0;
                    }
                },
                Err(trap) => {
                    self.take_trap(trap);
                    bus.clint.tick(1);
                    since_poll = 0;
                }
            }

            if since_poll >= POLL_INTERVAL {
                since_poll = 0;
            }
        }

        executed
    }

    /// Fetches and decodes one 16-bit or 32-bit instruction at `self.pc`, properly handling
    /// 32-bit instructions straddling a 4 KiB virtual page boundary.
    #[inline]
    fn fetch_decode(&mut self, bus: &mut SystemBus) -> Result<DecodedInsn, Trap> {
        let pc = self.pc;
        if (pc & 1) != 0 {
            return Err(Trap::InstructionAddressMisaligned(pc));
        }

        let paddr_lo = self
            .mmu
            .translate(pc, AccessType::Fetch, self.priv_mode, &self.csr, bus)?;
        let lo = bus
            .fetch16(paddr_lo)
            .map_err(|_| Trap::InstructionAccessFault(pc))?;

        if (lo & 0x3) != 0x3 {
            return Ok(decode_16(lo));
        }

        let hi = if (pc & 0xFFF) <= 0xFFC {
            bus.fetch16(paddr_lo + 2)
                .map_err(|_| Trap::InstructionAccessFault(pc.wrapping_add(2)))?
        } else {
            let pc_hi = pc.wrapping_add(2);
            let paddr_hi =
                self.mmu
                    .translate(pc_hi, AccessType::Fetch, self.priv_mode, &self.csr, bus)?;
            bus.fetch16(paddr_hi)
                .map_err(|_| Trap::InstructionAccessFault(pc_hi))?
        };

        let insn32 = (lo as u32) | ((hi as u32) << 16);
        Ok(decode_32(insn32, insn32, 4))
    }

    // ========================================================================
    // Virtual Memory Load / Store Helpers (Native Misaligned Scalar Support)
    // ========================================================================

    #[inline]
    fn load_u8(&mut self, vaddr: u64, bus: &mut SystemBus) -> Result<u8, Trap> {
        let paddr = self
            .mmu
            .translate(vaddr, AccessType::Load, self.priv_mode, &self.csr, bus)?;
        bus.read8(paddr)
            .map(|v| v as u8)
            .map_err(|_| Trap::LoadAccessFault(vaddr))
    }

    #[inline]
    fn load_u16(&mut self, vaddr: u64, bus: &mut SystemBus) -> Result<u16, Trap> {
        if (vaddr & 1) == 0 {
            let paddr = self
                .mmu
                .translate(vaddr, AccessType::Load, self.priv_mode, &self.csr, bus)?;
            return bus
                .read16(paddr)
                .map(|v| v as u16)
                .map_err(|_| Trap::LoadAccessFault(vaddr));
        }
        self.load_misaligned(vaddr, 2, bus).map(|v| v as u16)
    }

    #[inline]
    fn load_u32(&mut self, vaddr: u64, bus: &mut SystemBus) -> Result<u32, Trap> {
        if (vaddr & 3) == 0 {
            let paddr = self
                .mmu
                .translate(vaddr, AccessType::Load, self.priv_mode, &self.csr, bus)?;
            return bus
                .read32(paddr)
                .map(|v| v as u32)
                .map_err(|_| Trap::LoadAccessFault(vaddr));
        }
        self.load_misaligned(vaddr, 4, bus).map(|v| v as u32)
    }

    #[inline]
    fn load_u64(&mut self, vaddr: u64, bus: &mut SystemBus) -> Result<u64, Trap> {
        if (vaddr & 7) == 0 {
            let paddr = self
                .mmu
                .translate(vaddr, AccessType::Load, self.priv_mode, &self.csr, bus)?;
            return bus
                .read64(paddr)
                .map_err(|_| Trap::LoadAccessFault(vaddr));
        }
        self.load_misaligned(vaddr, 8, bus)
    }

    fn load_misaligned(&mut self, vaddr: u64, size: usize, bus: &mut SystemBus) -> Result<u64, Trap> {
        if (vaddr & 0xFFF) + (size as u64) <= 0x1000 {
            let paddr = self
                .mmu
                .translate(vaddr, AccessType::Load, self.priv_mode, &self.csr, bus)?;
            if let Some(off) = bus.dram_offset(paddr, size) {
                let mut val = 0u64;
                for i in 0..size {
                    val |= (bus.dram[off + i] as u64) << (i * 8);
                }
                return Ok(val);
            }
            let mut val = 0u64;
            for i in 0..size {
                let b = bus
                    .read8(paddr + i as u64)
                    .map_err(|_| Trap::LoadAccessFault(vaddr.wrapping_add(i as u64)))?;
                val |= (b & 0xFF) << (i * 8);
            }
            return Ok(val);
        }

        // Cross-page misaligned load: translate byte-by-byte.
        let mut val = 0u64;
        for i in 0..size {
            let b = self.load_u8(vaddr.wrapping_add(i as u64), bus)?;
            val |= (b as u64) << (i * 8);
        }
        Ok(val)
    }

    #[inline]
    fn store_u8(&mut self, vaddr: u64, val: u8, bus: &mut SystemBus) -> Result<(), Trap> {
        let paddr = self
            .mmu
            .translate(vaddr, AccessType::Store, self.priv_mode, &self.csr, bus)?;
        bus.write8(paddr, val as u64)
            .map_err(|_| Trap::StoreAmoAccessFault(vaddr))
    }

    #[inline]
    fn store_u16(&mut self, vaddr: u64, val: u16, bus: &mut SystemBus) -> Result<(), Trap> {
        if (vaddr & 1) == 0 {
            let paddr = self
                .mmu
                .translate(vaddr, AccessType::Store, self.priv_mode, &self.csr, bus)?;
            return bus
                .write16(paddr, val as u64)
                .map_err(|_| Trap::StoreAmoAccessFault(vaddr));
        }
        self.store_misaligned(vaddr, 2, val as u64, bus)
    }

    #[inline]
    fn store_u32(&mut self, vaddr: u64, val: u32, bus: &mut SystemBus) -> Result<(), Trap> {
        if (vaddr & 3) == 0 {
            let paddr = self
                .mmu
                .translate(vaddr, AccessType::Store, self.priv_mode, &self.csr, bus)?;
            return bus
                .write32(paddr, val as u64)
                .map_err(|_| Trap::StoreAmoAccessFault(vaddr));
        }
        self.store_misaligned(vaddr, 4, val as u64, bus)
    }

    #[inline]
    fn store_u64(&mut self, vaddr: u64, val: u64, bus: &mut SystemBus) -> Result<(), Trap> {
        if (vaddr & 7) == 0 {
            let paddr = self
                .mmu
                .translate(vaddr, AccessType::Store, self.priv_mode, &self.csr, bus)?;
            return bus
                .write64(paddr, val)
                .map_err(|_| Trap::StoreAmoAccessFault(vaddr));
        }
        self.store_misaligned(vaddr, 8, val, bus)
    }

    fn store_misaligned(
        &mut self,
        vaddr: u64,
        size: usize,
        val: u64,
        bus: &mut SystemBus,
    ) -> Result<(), Trap> {
        if (vaddr & 0xFFF) + (size as u64) <= 0x1000 {
            let paddr = self
                .mmu
                .translate(vaddr, AccessType::Store, self.priv_mode, &self.csr, bus)?;
            if let Some(off) = bus.dram_offset(paddr, size) {
                for i in 0..size {
                    bus.dram[off + i] = ((val >> (i * 8)) & 0xFF) as u8;
                }
                return Ok(());
            }
            for i in 0..size {
                bus.write8(paddr + i as u64, (val >> (i * 8)) & 0xFF)
                    .map_err(|_| Trap::StoreAmoAccessFault(vaddr.wrapping_add(i as u64)))?;
            }
            return Ok(());
        }

        // Cross-page misaligned store: translate BOTH pages before writing any bytes
        // so a fault on the second page never leaves a partial store.
        let mut paddrs = [0u64; 8];
        for (i, slot) in paddrs.iter_mut().enumerate().take(size) {
            *slot = self.mmu.translate(
                vaddr.wrapping_add(i as u64),
                AccessType::Store,
                self.priv_mode,
                &self.csr,
                bus,
            )?;
        }
        for (i, &pa) in paddrs.iter().enumerate().take(size) {
            bus.write8(pa, (val >> (i * 8)) & 0xFF)
                .map_err(|_| Trap::StoreAmoAccessFault(vaddr.wrapping_add(i as u64)))?;
        }
        Ok(())
    }

    // ========================================================================
    // Trap Entry
    // ========================================================================

    pub fn take_trap(&mut self, trap: Trap) {
        self.reservation = None;
        self.wfi = false;
        self.mmu.flush_tlb();

        let code = trap.exception_code();
        let delegated = if self.priv_mode == Privilege::Machine {
            false
        } else if trap.is_interrupt() {
            ((self.csr.mideleg >> code) & 1) != 0
        } else {
            ((self.csr.medeleg >> code) & 1) != 0
        };

        if delegated {
            self.csr.sepc = self.pc & !1u64;
            self.csr.scause = trap.cause();
            self.csr.stval = trap.tval();

            let sie = (self.csr.mstatus & MSTATUS_SIE) != 0;
            let mut mstatus = self.csr.mstatus;
            mstatus &= !(MSTATUS_SIE | MSTATUS_SPIE | MSTATUS_SPP);
            if sie {
                mstatus |= MSTATUS_SPIE;
            }
            if self.priv_mode == Privilege::Supervisor {
                mstatus |= MSTATUS_SPP;
            }
            self.csr.mstatus = mstatus;
            self.priv_mode = Privilege::Supervisor;
            self.pc = trap_vector_pc(self.csr.stvec, trap);
        } else {
            self.csr.mepc = self.pc & !1u64;
            self.csr.mcause = trap.cause();
            self.csr.mtval = trap.tval();

            let mie = (self.csr.mstatus & MSTATUS_MIE) != 0;
            let mut mstatus = self.csr.mstatus;
            mstatus &= !(MSTATUS_MIE | MSTATUS_MPIE | MSTATUS_MPP_MASK);
            if mie {
                mstatus |= MSTATUS_MPIE;
            }
            mstatus |= (self.priv_mode as u64) << MSTATUS_MPP_SHIFT;
            self.csr.mstatus = mstatus;
            self.priv_mode = Privilege::Machine;
            self.pc = trap_vector_pc(self.csr.mtvec, trap);
        }
    }

    // ========================================================================
    // Instruction Execution Core
    // ========================================================================

    #[inline]
    fn require_fp(&self, raw: u32) -> Result<(), Trap> {
        if self.csr.fp_enabled() {
            Ok(())
        } else {
            Err(Trap::IllegalInstruction(raw as u64))
        }
    }

    #[inline]
    fn resolve_rm(&self, rm: u8, raw: u32) -> Result<u8, Trap> {
        match rm {
            0..=4 => Ok(rm),
            7 => {
                let frm = self.csr.frm();
                if frm <= 4 {
                    Ok(frm)
                } else {
                    Err(Trap::IllegalInstruction(raw as u64))
                }
            }
            _ => Err(Trap::IllegalInstruction(raw as u64)),
        }
    }

    fn execute_decoded(&mut self, decoded: DecodedInsn, bus: &mut SystemBus) -> Result<(), Trap> {
        let mut next_pc = self.pc.wrapping_add(decoded.len as u64);
        let raw = decoded.raw;

        match decoded.op {
            // --- RV64I Upper / Jumps / Branches ---
            Insn::Lui { rd, imm } => self.set_x(rd, imm as u64),
            Insn::Auipc { rd, imm } => self.set_x(rd, self.pc.wrapping_add(imm as u64)),
            Insn::Jal { rd, imm } => {
                let link = next_pc;
                self.set_x(rd, link);
                next_pc = self.pc.wrapping_add(imm as u64);
            }
            Insn::Jalr { rd, rs1, imm } => {
                let target = self.x[rs1 as usize].wrapping_add(imm as u64) & !1u64;
                let link = next_pc;
                self.set_x(rd, link);
                next_pc = target;
            }
            Insn::Beq { rs1, rs2, imm } => {
                if self.x[rs1 as usize] == self.x[rs2 as usize] {
                    next_pc = self.pc.wrapping_add(imm as u64);
                }
            }
            Insn::Bne { rs1, rs2, imm } => {
                if self.x[rs1 as usize] != self.x[rs2 as usize] {
                    next_pc = self.pc.wrapping_add(imm as u64);
                }
            }
            Insn::Blt { rs1, rs2, imm } => {
                if (self.x[rs1 as usize] as i64) < (self.x[rs2 as usize] as i64) {
                    next_pc = self.pc.wrapping_add(imm as u64);
                }
            }
            Insn::Bge { rs1, rs2, imm } => {
                if (self.x[rs1 as usize] as i64) >= (self.x[rs2 as usize] as i64) {
                    next_pc = self.pc.wrapping_add(imm as u64);
                }
            }
            Insn::Bltu { rs1, rs2, imm } => {
                if self.x[rs1 as usize] < self.x[rs2 as usize] {
                    next_pc = self.pc.wrapping_add(imm as u64);
                }
            }
            Insn::Bgeu { rs1, rs2, imm } => {
                if self.x[rs1 as usize] >= self.x[rs2 as usize] {
                    next_pc = self.pc.wrapping_add(imm as u64);
                }
            }

            // --- RV64I Loads ---
            Insn::Lb { rd, rs1, imm } => {
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                let v = self.load_u8(addr, bus)? as i8 as i64 as u64;
                self.set_x(rd, v);
            }
            Insn::Lh { rd, rs1, imm } => {
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                let v = self.load_u16(addr, bus)? as i16 as i64 as u64;
                self.set_x(rd, v);
            }
            Insn::Lw { rd, rs1, imm } => {
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                let v = self.load_u32(addr, bus)? as i32 as i64 as u64;
                self.set_x(rd, v);
            }
            Insn::Ld { rd, rs1, imm } => {
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                let v = self.load_u64(addr, bus)?;
                self.set_x(rd, v);
            }
            Insn::Lbu { rd, rs1, imm } => {
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                let v = self.load_u8(addr, bus)? as u64;
                self.set_x(rd, v);
            }
            Insn::Lhu { rd, rs1, imm } => {
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                let v = self.load_u16(addr, bus)? as u64;
                self.set_x(rd, v);
            }
            Insn::Lwu { rd, rs1, imm } => {
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                let v = self.load_u32(addr, bus)? as u64;
                self.set_x(rd, v);
            }

            // --- RV64I Stores ---
            Insn::Sb { rs1, rs2, imm } => {
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                self.store_u8(addr, self.x[rs2 as usize] as u8, bus)?;
            }
            Insn::Sh { rs1, rs2, imm } => {
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                self.store_u16(addr, self.x[rs2 as usize] as u16, bus)?;
            }
            Insn::Sw { rs1, rs2, imm } => {
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                self.store_u32(addr, self.x[rs2 as usize] as u32, bus)?;
            }
            Insn::Sd { rs1, rs2, imm } => {
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                self.store_u64(addr, self.x[rs2 as usize], bus)?;
            }

            // --- RV64I ALU Immediate ---
            Insn::Addi { rd, rs1, imm } => {
                self.set_x(rd, self.x[rs1 as usize].wrapping_add(imm as u64));
            }
            Insn::Slti { rd, rs1, imm } => {
                self.set_x(rd, u64::from((self.x[rs1 as usize] as i64) < imm));
            }
            Insn::Sltiu { rd, rs1, imm } => {
                self.set_x(rd, u64::from(self.x[rs1 as usize] < (imm as u64)));
            }
            Insn::Xori { rd, rs1, imm } => {
                self.set_x(rd, self.x[rs1 as usize] ^ (imm as u64));
            }
            Insn::Ori { rd, rs1, imm } => {
                self.set_x(rd, self.x[rs1 as usize] | (imm as u64));
            }
            Insn::Andi { rd, rs1, imm } => {
                self.set_x(rd, self.x[rs1 as usize] & (imm as u64));
            }
            Insn::Slli { rd, rs1, shamt } => {
                self.set_x(rd, self.x[rs1 as usize] << (shamt & 0x3F));
            }
            Insn::Srli { rd, rs1, shamt } => {
                self.set_x(rd, self.x[rs1 as usize] >> (shamt & 0x3F));
            }
            Insn::Srai { rd, rs1, shamt } => {
                self.set_x(rd, ((self.x[rs1 as usize] as i64) >> (shamt & 0x3F)) as u64);
            }
            Insn::Addiw { rd, rs1, imm } => {
                let v = (self.x[rs1 as usize] as i32).wrapping_add(imm as i32);
                self.set_x(rd, v as i64 as u64);
            }
            Insn::Slliw { rd, rs1, shamt } => {
                let v = ((self.x[rs1 as usize] as u32) << (shamt & 0x1F)) as i32;
                self.set_x(rd, v as i64 as u64);
            }
            Insn::Srliw { rd, rs1, shamt } => {
                let v = ((self.x[rs1 as usize] as u32) >> (shamt & 0x1F)) as i32;
                self.set_x(rd, v as i64 as u64);
            }
            Insn::Sraiw { rd, rs1, shamt } => {
                let v = (self.x[rs1 as usize] as i32) >> (shamt & 0x1F);
                self.set_x(rd, v as i64 as u64);
            }

            // --- RV64I ALU Register ---
            Insn::Add { rd, rs1, rs2 } => {
                self.set_x(rd, self.x[rs1 as usize].wrapping_add(self.x[rs2 as usize]));
            }
            Insn::Sub { rd, rs1, rs2 } => {
                self.set_x(rd, self.x[rs1 as usize].wrapping_sub(self.x[rs2 as usize]));
            }
            Insn::Sll { rd, rs1, rs2 } => {
                self.set_x(rd, self.x[rs1 as usize] << (self.x[rs2 as usize] & 0x3F));
            }
            Insn::Slt { rd, rs1, rs2 } => {
                self.set_x(
                    rd,
                    u64::from((self.x[rs1 as usize] as i64) < (self.x[rs2 as usize] as i64)),
                );
            }
            Insn::Sltu { rd, rs1, rs2 } => {
                self.set_x(rd, u64::from(self.x[rs1 as usize] < self.x[rs2 as usize]));
            }
            Insn::Xor { rd, rs1, rs2 } => {
                self.set_x(rd, self.x[rs1 as usize] ^ self.x[rs2 as usize]);
            }
            Insn::Srl { rd, rs1, rs2 } => {
                self.set_x(rd, self.x[rs1 as usize] >> (self.x[rs2 as usize] & 0x3F));
            }
            Insn::Sra { rd, rs1, rs2 } => {
                self.set_x(
                    rd,
                    ((self.x[rs1 as usize] as i64) >> (self.x[rs2 as usize] & 0x3F)) as u64,
                );
            }
            Insn::Or { rd, rs1, rs2 } => {
                self.set_x(rd, self.x[rs1 as usize] | self.x[rs2 as usize]);
            }
            Insn::And { rd, rs1, rs2 } => {
                self.set_x(rd, self.x[rs1 as usize] & self.x[rs2 as usize]);
            }
            Insn::Addw { rd, rs1, rs2 } => {
                let v = (self.x[rs1 as usize] as i32).wrapping_add(self.x[rs2 as usize] as i32);
                self.set_x(rd, v as i64 as u64);
            }
            Insn::Subw { rd, rs1, rs2 } => {
                let v = (self.x[rs1 as usize] as i32).wrapping_sub(self.x[rs2 as usize] as i32);
                self.set_x(rd, v as i64 as u64);
            }
            Insn::Sllw { rd, rs1, rs2 } => {
                let v = ((self.x[rs1 as usize] as u32) << (self.x[rs2 as usize] & 0x1F)) as i32;
                self.set_x(rd, v as i64 as u64);
            }
            Insn::Srlw { rd, rs1, rs2 } => {
                let v = ((self.x[rs1 as usize] as u32) >> (self.x[rs2 as usize] & 0x1F)) as i32;
                self.set_x(rd, v as i64 as u64);
            }
            Insn::Sraw { rd, rs1, rs2 } => {
                let v = (self.x[rs1 as usize] as i32) >> (self.x[rs2 as usize] & 0x1F);
                self.set_x(rd, v as i64 as u64);
            }

            // --- RV64M Multiply / Divide ---
            Insn::Mul { rd, rs1, rs2 } => {
                self.set_x(rd, self.x[rs1 as usize].wrapping_mul(self.x[rs2 as usize]));
            }
            Insn::Mulh { rd, rs1, rs2 } => {
                let a = self.x[rs1 as usize] as i64 as i128;
                let b = self.x[rs2 as usize] as i64 as i128;
                self.set_x(rd, ((a.wrapping_mul(b)) >> 64) as u64);
            }
            Insn::Mulhsu { rd, rs1, rs2 } => {
                let a = self.x[rs1 as usize] as i64 as i128;
                let b = self.x[rs2 as usize] as u128 as i128;
                self.set_x(rd, ((a.wrapping_mul(b)) >> 64) as u64);
            }
            Insn::Mulhu { rd, rs1, rs2 } => {
                let a = self.x[rs1 as usize] as u128;
                let b = self.x[rs2 as usize] as u128;
                self.set_x(rd, ((a.wrapping_mul(b)) >> 64) as u64);
            }
            Insn::Div { rd, rs1, rs2 } => {
                let a = self.x[rs1 as usize] as i64;
                let b = self.x[rs2 as usize] as i64;
                let res = if b == 0 {
                    u64::MAX
                } else if a == i64::MIN && b == -1 {
                    i64::MIN as u64
                } else {
                    a.wrapping_div(b) as u64
                };
                self.set_x(rd, res);
            }
            Insn::Divu { rd, rs1, rs2 } => {
                let a = self.x[rs1 as usize];
                let b = self.x[rs2 as usize];
                self.set_x(rd, if b == 0 { u64::MAX } else { a / b });
            }
            Insn::Rem { rd, rs1, rs2 } => {
                let a = self.x[rs1 as usize] as i64;
                let b = self.x[rs2 as usize] as i64;
                let res = if b == 0 {
                    a as u64
                } else if a == i64::MIN && b == -1 {
                    0
                } else {
                    a.wrapping_rem(b) as u64
                };
                self.set_x(rd, res);
            }
            Insn::Remu { rd, rs1, rs2 } => {
                let a = self.x[rs1 as usize];
                let b = self.x[rs2 as usize];
                self.set_x(rd, if b == 0 { a } else { a % b });
            }
            Insn::Mulw { rd, rs1, rs2 } => {
                let v = (self.x[rs1 as usize] as i32).wrapping_mul(self.x[rs2 as usize] as i32);
                self.set_x(rd, v as i64 as u64);
            }
            Insn::Divw { rd, rs1, rs2 } => {
                let a = self.x[rs1 as usize] as i32;
                let b = self.x[rs2 as usize] as i32;
                let res = if b == 0 {
                    -1i64 as u64
                } else if a == i32::MIN && b == -1 {
                    (i32::MIN as i64) as u64
                } else {
                    (a.wrapping_div(b) as i64) as u64
                };
                self.set_x(rd, res);
            }
            Insn::Divuw { rd, rs1, rs2 } => {
                let a = self.x[rs1 as usize] as u32;
                let b = self.x[rs2 as usize] as u32;
                let res = if b == 0 {
                    u64::MAX
                } else {
                    ((a / b) as i32 as i64) as u64
                };
                self.set_x(rd, res);
            }
            Insn::Remw { rd, rs1, rs2 } => {
                let a = self.x[rs1 as usize] as i32;
                let b = self.x[rs2 as usize] as i32;
                let res = if b == 0 {
                    (a as i64) as u64
                } else if a == i32::MIN && b == -1 {
                    0
                } else {
                    (a.wrapping_rem(b) as i64) as u64
                };
                self.set_x(rd, res);
            }
            Insn::Remuw { rd, rs1, rs2 } => {
                let a = self.x[rs1 as usize] as u32;
                let b = self.x[rs2 as usize] as u32;
                let res = if b == 0 {
                    (a as i32 as i64) as u64
                } else {
                    ((a % b) as i32 as i64) as u64
                };
                self.set_x(rd, res);
            }

            // --- RV64A Atomics ---
            Insn::LrW { rd, rs1 } => {
                let addr = self.x[rs1 as usize];
                if (addr & 3) != 0 {
                    return Err(Trap::LoadAddressMisaligned(addr));
                }
                let paddr =
                    self.mmu
                        .translate(addr, AccessType::Load, self.priv_mode, &self.csr, bus)?;
                let val = bus.read32(paddr)? as i32 as i64 as u64;
                self.reservation = Some(paddr);
                self.set_x(rd, val);
            }
            Insn::LrD { rd, rs1 } => {
                let addr = self.x[rs1 as usize];
                if (addr & 7) != 0 {
                    return Err(Trap::LoadAddressMisaligned(addr));
                }
                let paddr =
                    self.mmu
                        .translate(addr, AccessType::Load, self.priv_mode, &self.csr, bus)?;
                let val = bus.read64(paddr)?;
                self.reservation = Some(paddr);
                self.set_x(rd, val);
            }
            Insn::ScW { rd, rs1, rs2 } => {
                let addr = self.x[rs1 as usize];
                if (addr & 3) != 0 {
                    return Err(Trap::StoreAmoAddressMisaligned(addr));
                }
                let paddr =
                    self.mmu
                        .translate(addr, AccessType::Store, self.priv_mode, &self.csr, bus)?;
                let res = self.reservation.take();
                if res == Some(paddr) {
                    bus.write32(paddr, self.x[rs2 as usize] as u32 as u64)?;
                    self.set_x(rd, 0);
                } else {
                    self.set_x(rd, 1);
                }
            }
            Insn::ScD { rd, rs1, rs2 } => {
                let addr = self.x[rs1 as usize];
                if (addr & 7) != 0 {
                    return Err(Trap::StoreAmoAddressMisaligned(addr));
                }
                let paddr =
                    self.mmu
                        .translate(addr, AccessType::Store, self.priv_mode, &self.csr, bus)?;
                let res = self.reservation.take();
                if res == Some(paddr) {
                    bus.write64(paddr, self.x[rs2 as usize])?;
                    self.set_x(rd, 0);
                } else {
                    self.set_x(rd, 1);
                }
            }
            Insn::AmoW { op, rd, rs1, rs2 } => {
                let addr = self.x[rs1 as usize];
                if (addr & 3) != 0 {
                    return Err(Trap::StoreAmoAddressMisaligned(addr));
                }
                let paddr = self
                    .mmu
                    .translate_amo(addr, self.priv_mode, &self.csr, bus)?;
                let old32 = bus
                    .read32(paddr)
                    .map_err(|_| Trap::StoreAmoAccessFault(addr))? as u32;
                let rhs32 = self.x[rs2 as usize] as u32;
                let new32 = apply_amo_u32(op, old32, rhs32);
                bus.write32(paddr, new32 as u64)?;
                self.set_x(rd, old32 as i32 as i64 as u64);
            }
            Insn::AmoD { op, rd, rs1, rs2 } => {
                let addr = self.x[rs1 as usize];
                if (addr & 7) != 0 {
                    return Err(Trap::StoreAmoAddressMisaligned(addr));
                }
                let paddr = self
                    .mmu
                    .translate_amo(addr, self.priv_mode, &self.csr, bus)?;
                let old64 = bus
                    .read64(paddr)
                    .map_err(|_| Trap::StoreAmoAccessFault(addr))?;
                let rhs64 = self.x[rs2 as usize];
                let new64 = apply_amo_u64(op, old64, rhs64);
                bus.write64(paddr, new64)?;
                self.set_x(rd, old64);
            }

            // --- RV64F / RV64D Floating Point ---
            Insn::Flw { rd, rs1, imm } => {
                self.require_fp(raw)?;
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                let bits = self.load_u32(addr, bus)?;
                self.set_f(rd, box_f32_raw(bits));
            }
            Insn::Fld { rd, rs1, imm } => {
                self.require_fp(raw)?;
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                let bits = self.load_u64(addr, bus)?;
                self.set_f(rd, bits);
            }
            Insn::Fsw { rs1, rs2, imm } => {
                self.require_fp(raw)?;
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                self.store_u32(addr, self.f[rs2 as usize] as u32, bus)?;
            }
            Insn::Fsd { rs1, rs2, imm } => {
                self.require_fp(raw)?;
                let addr = self.x[rs1 as usize].wrapping_add(imm as u64);
                self.store_u64(addr, self.f[rs2 as usize], bus)?;
            }

            Insn::Fmadd { w, rd, rs1, rs2, rs3, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                self.exec_fma(w, rd, rs1, rs2, rs3, false, false);
            }
            Insn::Fmsub { w, rd, rs1, rs2, rs3, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                self.exec_fma(w, rd, rs1, rs2, rs3, false, true);
            }
            Insn::Fnmsub { w, rd, rs1, rs2, rs3, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                self.exec_fma(w, rd, rs1, rs2, rs3, true, false);
            }
            Insn::Fnmadd { w, rd, rs1, rs2, rs3, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                self.exec_fma(w, rd, rs1, rs2, rs3, true, true);
            }

            Insn::Fadd { w, rd, rs1, rs2, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]);
                        let b = unbox_f32(self.f[rs2 as usize]);
                        let res = a + b;
                        let mut flags = 0;
                        if is_snan_f32(a.to_bits())
                            || is_snan_f32(b.to_bits())
                            || (a.is_infinite() && b.is_infinite() && res.is_nan())
                        {
                            flags |= FFLAGS_NV;
                        }
                        self.csr.add_fflags(flags);
                        self.set_f(rd, box_f32(res));
                    }
                    FpWidth::Double => {
                        let a = f64::from_bits(self.f[rs1 as usize]);
                        let b = f64::from_bits(self.f[rs2 as usize]);
                        let res = a + b;
                        let mut flags = 0;
                        if is_snan_f64(a.to_bits())
                            || is_snan_f64(b.to_bits())
                            || (a.is_infinite() && b.is_infinite() && res.is_nan())
                        {
                            flags |= FFLAGS_NV;
                        }
                        self.csr.add_fflags(flags);
                        self.set_f(rd, canon_f64(res));
                    }
                }
            }
            Insn::Fsub { w, rd, rs1, rs2, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]);
                        let b = unbox_f32(self.f[rs2 as usize]);
                        let res = a - b;
                        let mut flags = 0;
                        if is_snan_f32(a.to_bits())
                            || is_snan_f32(b.to_bits())
                            || (a.is_infinite() && b.is_infinite() && res.is_nan())
                        {
                            flags |= FFLAGS_NV;
                        }
                        self.csr.add_fflags(flags);
                        self.set_f(rd, box_f32(res));
                    }
                    FpWidth::Double => {
                        let a = f64::from_bits(self.f[rs1 as usize]);
                        let b = f64::from_bits(self.f[rs2 as usize]);
                        let res = a - b;
                        let mut flags = 0;
                        if is_snan_f64(a.to_bits())
                            || is_snan_f64(b.to_bits())
                            || (a.is_infinite() && b.is_infinite() && res.is_nan())
                        {
                            flags |= FFLAGS_NV;
                        }
                        self.csr.add_fflags(flags);
                        self.set_f(rd, canon_f64(res));
                    }
                }
            }
            Insn::Fmul { w, rd, rs1, rs2, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]);
                        let b = unbox_f32(self.f[rs2 as usize]);
                        let res = a * b;
                        let mut flags = 0;
                        if is_snan_f32(a.to_bits())
                            || is_snan_f32(b.to_bits())
                            || ((a == 0.0 && b.is_infinite()) || (a.is_infinite() && b == 0.0))
                        {
                            flags |= FFLAGS_NV;
                        }
                        self.csr.add_fflags(flags);
                        self.set_f(rd, box_f32(res));
                    }
                    FpWidth::Double => {
                        let a = f64::from_bits(self.f[rs1 as usize]);
                        let b = f64::from_bits(self.f[rs2 as usize]);
                        let res = a * b;
                        let mut flags = 0;
                        if is_snan_f64(a.to_bits())
                            || is_snan_f64(b.to_bits())
                            || ((a == 0.0 && b.is_infinite()) || (a.is_infinite() && b == 0.0))
                        {
                            flags |= FFLAGS_NV;
                        }
                        self.csr.add_fflags(flags);
                        self.set_f(rd, canon_f64(res));
                    }
                }
            }
            Insn::Fdiv { w, rd, rs1, rs2, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]);
                        let b = unbox_f32(self.f[rs2 as usize]);
                        let res = a / b;
                        let mut flags = 0;
                        if is_snan_f32(a.to_bits())
                            || is_snan_f32(b.to_bits())
                            || (a == 0.0 && b == 0.0)
                            || (a.is_infinite() && b.is_infinite())
                        {
                            flags |= FFLAGS_NV;
                        } else if a.is_finite() && a != 0.0 && b == 0.0 {
                            flags |= FFLAGS_DZ;
                        }
                        self.csr.add_fflags(flags);
                        self.set_f(rd, box_f32(res));
                    }
                    FpWidth::Double => {
                        let a = f64::from_bits(self.f[rs1 as usize]);
                        let b = f64::from_bits(self.f[rs2 as usize]);
                        let res = a / b;
                        let mut flags = 0;
                        if is_snan_f64(a.to_bits())
                            || is_snan_f64(b.to_bits())
                            || (a == 0.0 && b == 0.0)
                            || (a.is_infinite() && b.is_infinite())
                        {
                            flags |= FFLAGS_NV;
                        } else if a.is_finite() && a != 0.0 && b == 0.0 {
                            flags |= FFLAGS_DZ;
                        }
                        self.csr.add_fflags(flags);
                        self.set_f(rd, canon_f64(res));
                    }
                }
            }
            Insn::Fsqrt { w, rd, rs1, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]);
                        let res = a.sqrt();
                        let mut flags = 0;
                        if is_snan_f32(a.to_bits()) || a < 0.0 {
                            flags |= FFLAGS_NV;
                        }
                        self.csr.add_fflags(flags);
                        self.set_f(rd, box_f32(res));
                    }
                    FpWidth::Double => {
                        let a = f64::from_bits(self.f[rs1 as usize]);
                        let res = a.sqrt();
                        let mut flags = 0;
                        if is_snan_f64(a.to_bits()) || a < 0.0 {
                            flags |= FFLAGS_NV;
                        }
                        self.csr.add_fflags(flags);
                        self.set_f(rd, canon_f64(res));
                    }
                }
            }

            Insn::Fsgnj { w, rd, rs1, rs2 } => {
                self.require_fp(raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]).to_bits();
                        let b = unbox_f32(self.f[rs2 as usize]).to_bits();
                        self.set_f(rd, box_f32_raw((a & 0x7FFF_FFFF) | (b & 0x8000_0000)));
                    }
                    FpWidth::Double => {
                        let a = self.f[rs1 as usize];
                        let b = self.f[rs2 as usize];
                        self.set_f(
                            rd,
                            (a & 0x7FFF_FFFF_FFFF_FFFF) | (b & 0x8000_0000_0000_0000),
                        );
                    }
                }
            }
            Insn::Fsgnjn { w, rd, rs1, rs2 } => {
                self.require_fp(raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]).to_bits();
                        let b = unbox_f32(self.f[rs2 as usize]).to_bits();
                        self.set_f(rd, box_f32_raw((a & 0x7FFF_FFFF) | ((!b) & 0x8000_0000)));
                    }
                    FpWidth::Double => {
                        let a = self.f[rs1 as usize];
                        let b = self.f[rs2 as usize];
                        self.set_f(
                            rd,
                            (a & 0x7FFF_FFFF_FFFF_FFFF) | ((!b) & 0x8000_0000_0000_0000),
                        );
                    }
                }
            }
            Insn::Fsgnjx { w, rd, rs1, rs2 } => {
                self.require_fp(raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]).to_bits();
                        let b = unbox_f32(self.f[rs2 as usize]).to_bits();
                        self.set_f(rd, box_f32_raw(a ^ (b & 0x8000_0000)));
                    }
                    FpWidth::Double => {
                        let a = self.f[rs1 as usize];
                        let b = self.f[rs2 as usize];
                        self.set_f(rd, a ^ (b & 0x8000_0000_0000_0000));
                    }
                }
            }

            Insn::Fmin { w, rd, rs1, rs2 } => {
                self.require_fp(raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]);
                        let b = unbox_f32(self.f[rs2 as usize]);
                        let (res, flags) = fminmax_f32(a, b, false);
                        self.csr.add_fflags(flags);
                        self.set_f(rd, box_f32(res));
                    }
                    FpWidth::Double => {
                        let a = f64::from_bits(self.f[rs1 as usize]);
                        let b = f64::from_bits(self.f[rs2 as usize]);
                        let (res, flags) = fminmax_f64(a, b, false);
                        self.csr.add_fflags(flags);
                        self.set_f(rd, canon_f64(res));
                    }
                }
            }
            Insn::Fmax { w, rd, rs1, rs2 } => {
                self.require_fp(raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]);
                        let b = unbox_f32(self.f[rs2 as usize]);
                        let (res, flags) = fminmax_f32(a, b, true);
                        self.csr.add_fflags(flags);
                        self.set_f(rd, box_f32(res));
                    }
                    FpWidth::Double => {
                        let a = f64::from_bits(self.f[rs1 as usize]);
                        let b = f64::from_bits(self.f[rs2 as usize]);
                        let (res, flags) = fminmax_f64(a, b, true);
                        self.csr.add_fflags(flags);
                        self.set_f(rd, canon_f64(res));
                    }
                }
            }

            Insn::FcvtSD { rd, rs1, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                let a = f64::from_bits(self.f[rs1 as usize]);
                let mut flags = 0;
                if a.is_nan() {
                    if is_snan_f64(a.to_bits()) {
                        flags |= FFLAGS_NV;
                    }
                    self.csr.add_fflags(flags);
                    self.set_f(rd, box_f32_raw(CANONICAL_QNAN_F32));
                } else {
                    let res = a as f32;
                    if a.is_finite() {
                        if res.is_infinite() {
                            flags |= FFLAGS_OF | FFLAGS_NX;
                        } else if (res as f64) != a {
                            flags |= FFLAGS_NX;
                            if res == 0.0 || res.is_subnormal() {
                                flags |= FFLAGS_UF;
                            }
                        }
                    }
                    self.csr.add_fflags(flags);
                    self.set_f(rd, box_f32(res));
                }
            }
            Insn::FcvtDS { rd, rs1, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                let a = unbox_f32(self.f[rs1 as usize]);
                if a.is_nan() {
                    if is_snan_f32(a.to_bits()) {
                        self.csr.add_fflags(FFLAGS_NV);
                    }
                    self.set_f(rd, CANONICAL_QNAN_F64);
                } else {
                    self.set_f(rd, canon_f64(a as f64));
                }
            }

            Insn::Feq { w, rd, rs1, rs2 } => {
                self.require_fp(raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]);
                        let b = unbox_f32(self.f[rs2 as usize]);
                        if is_snan_f32(a.to_bits()) || is_snan_f32(b.to_bits()) {
                            self.csr.add_fflags(FFLAGS_NV);
                        }
                        self.set_x(rd, u64::from(a == b));
                    }
                    FpWidth::Double => {
                        let a = f64::from_bits(self.f[rs1 as usize]);
                        let b = f64::from_bits(self.f[rs2 as usize]);
                        if is_snan_f64(a.to_bits()) || is_snan_f64(b.to_bits()) {
                            self.csr.add_fflags(FFLAGS_NV);
                        }
                        self.set_x(rd, u64::from(a == b));
                    }
                }
            }
            Insn::Flt { w, rd, rs1, rs2 } => {
                self.require_fp(raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]);
                        let b = unbox_f32(self.f[rs2 as usize]);
                        if a.is_nan() || b.is_nan() {
                            self.csr.add_fflags(FFLAGS_NV);
                        }
                        self.set_x(rd, u64::from(a < b));
                    }
                    FpWidth::Double => {
                        let a = f64::from_bits(self.f[rs1 as usize]);
                        let b = f64::from_bits(self.f[rs2 as usize]);
                        if a.is_nan() || b.is_nan() {
                            self.csr.add_fflags(FFLAGS_NV);
                        }
                        self.set_x(rd, u64::from(a < b));
                    }
                }
            }
            Insn::Fle { w, rd, rs1, rs2 } => {
                self.require_fp(raw)?;
                match w {
                    FpWidth::Single => {
                        let a = unbox_f32(self.f[rs1 as usize]);
                        let b = unbox_f32(self.f[rs2 as usize]);
                        if a.is_nan() || b.is_nan() {
                            self.csr.add_fflags(FFLAGS_NV);
                        }
                        self.set_x(rd, u64::from(a <= b));
                    }
                    FpWidth::Double => {
                        let a = f64::from_bits(self.f[rs1 as usize]);
                        let b = f64::from_bits(self.f[rs2 as usize]);
                        if a.is_nan() || b.is_nan() {
                            self.csr.add_fflags(FFLAGS_NV);
                        }
                        self.set_x(rd, u64::from(a <= b));
                    }
                }
            }

            Insn::Fclass { w, rd, rs1 } => {
                self.require_fp(raw)?;
                let mask = match w {
                    FpWidth::Single => fclass_f32(unbox_f32(self.f[rs1 as usize]).to_bits()),
                    FpWidth::Double => fclass_f64(self.f[rs1 as usize]),
                };
                self.set_x(rd, mask);
            }

            Insn::FcvtToInt { w, kind, rd, rs1, rm } => {
                self.require_fp(raw)?;
                let eff_rm = self.resolve_rm(rm, raw)?;
                let val = match w {
                    FpWidth::Single => unbox_f32(self.f[rs1 as usize]) as f64,
                    FpWidth::Double => f64::from_bits(self.f[rs1 as usize]),
                };
                let (res, flags) = fcvt_f64_to_int(val, kind, eff_rm);
                self.csr.add_fflags(flags);
                self.set_x(rd, res);
            }

            Insn::FcvtFromInt { w, kind, rd, rs1, rm } => {
                self.require_fp(raw)?;
                let _rm = self.resolve_rm(rm, raw)?;
                let xval = self.x[rs1 as usize];
                match w {
                    FpWidth::Single => {
                        let fval = match kind {
                            FpIntKind::W => (xval as i32) as f32,
                            FpIntKind::Wu => (xval as u32) as f32,
                            FpIntKind::L => (xval as i64) as f32,
                            FpIntKind::Lu => xval as f32,
                        };
                        self.set_f(rd, box_f32(fval));
                    }
                    FpWidth::Double => {
                        let fval = match kind {
                            FpIntKind::W => (xval as i32) as f64,
                            FpIntKind::Wu => (xval as u32) as f64,
                            FpIntKind::L => (xval as i64) as f64,
                            FpIntKind::Lu => xval as f64,
                        };
                        self.set_f(rd, canon_f64(fval));
                    }
                }
            }

            Insn::FmvXW { rd, rs1 } => {
                self.require_fp(raw)?;
                // Per RISC-V F spec: FMV.X.W reads low 32 bits directly without NaN-box check
                // and sign-extends bit 31 to 64 bits.
                let v = (self.f[rs1 as usize] as i32) as i64 as u64;
                self.set_x(rd, v);
            }
            Insn::FmvWX { rd, rs1 } => {
                self.require_fp(raw)?;
                self.set_f(rd, box_f32_raw(self.x[rs1 as usize] as u32));
            }
            Insn::FmvXD { rd, rs1 } => {
                self.require_fp(raw)?;
                self.set_x(rd, self.f[rs1 as usize]);
            }
            Insn::FmvDX { rd, rs1 } => {
                self.require_fp(raw)?;
                self.set_f(rd, self.x[rs1 as usize]);
            }

            // --- Fences, CSRs, Privileged ---
            Insn::Fence => {}
            Insn::FenceI => {
                self.block_cache.invalidate_all();
                if let Some(jit) = &mut self.jit {
                    jit.invalidate_all();
                }
            }
            Insn::Csrrw { rd, rs1, csr } => {
                let val = self.x[rs1 as usize];
                let hw_mip = self.hw_mip(bus);
                let (old, flush) = self.csr.exec_csr(
                    csr,
                    self.priv_mode,
                    CsrWriteOp::Write(val),
                    bus.clint.mtime(),
                    hw_mip,
                    raw as u64,
                )?;
                if flush {
                    self.mmu.flush_tlb();
                }
                self.set_x(rd, old);
            }
            Insn::Csrrs { rd, rs1, csr } => {
                let op = if rs1 == 0 {
                    CsrWriteOp::None
                } else {
                    CsrWriteOp::Set(self.x[rs1 as usize])
                };
                let hw_mip = self.hw_mip(bus);
                let (old, flush) = self.csr.exec_csr(
                    csr,
                    self.priv_mode,
                    op,
                    bus.clint.mtime(),
                    hw_mip,
                    raw as u64,
                )?;
                if flush {
                    self.mmu.flush_tlb();
                }
                self.set_x(rd, old);
            }
            Insn::Csrrc { rd, rs1, csr } => {
                let op = if rs1 == 0 {
                    CsrWriteOp::None
                } else {
                    CsrWriteOp::Clear(self.x[rs1 as usize])
                };
                let hw_mip = self.hw_mip(bus);
                let (old, flush) = self.csr.exec_csr(
                    csr,
                    self.priv_mode,
                    op,
                    bus.clint.mtime(),
                    hw_mip,
                    raw as u64,
                )?;
                if flush {
                    self.mmu.flush_tlb();
                }
                self.set_x(rd, old);
            }
            Insn::Csrrwi { rd, uimm, csr } => {
                let hw_mip = self.hw_mip(bus);
                let (old, flush) = self.csr.exec_csr(
                    csr,
                    self.priv_mode,
                    CsrWriteOp::Write(uimm as u64),
                    bus.clint.mtime(),
                    hw_mip,
                    raw as u64,
                )?;
                if flush {
                    self.mmu.flush_tlb();
                }
                self.set_x(rd, old);
            }
            Insn::Csrrsi { rd, uimm, csr } => {
                let op = if uimm == 0 {
                    CsrWriteOp::None
                } else {
                    CsrWriteOp::Set(uimm as u64)
                };
                let hw_mip = self.hw_mip(bus);
                let (old, flush) = self.csr.exec_csr(
                    csr,
                    self.priv_mode,
                    op,
                    bus.clint.mtime(),
                    hw_mip,
                    raw as u64,
                )?;
                if flush {
                    self.mmu.flush_tlb();
                }
                self.set_x(rd, old);
            }
            Insn::Csrrci { rd, uimm, csr } => {
                let op = if uimm == 0 {
                    CsrWriteOp::None
                } else {
                    CsrWriteOp::Clear(uimm as u64)
                };
                let hw_mip = self.hw_mip(bus);
                let (old, flush) = self.csr.exec_csr(
                    csr,
                    self.priv_mode,
                    op,
                    bus.clint.mtime(),
                    hw_mip,
                    raw as u64,
                )?;
                if flush {
                    self.mmu.flush_tlb();
                }
                self.set_x(rd, old);
            }

            Insn::Ecall => {
                return Err(match self.priv_mode {
                    Privilege::User => Trap::EnvironmentCallFromU,
                    Privilege::Supervisor => Trap::EnvironmentCallFromS,
                    Privilege::Machine => Trap::EnvironmentCallFromM,
                });
            }
            Insn::Ebreak => {
                return Err(Trap::Breakpoint(self.pc));
            }
            Insn::Mret => {
                if self.priv_mode != Privilege::Machine {
                    return Err(Trap::IllegalInstruction(raw as u64));
                }
                let mpp = (self.csr.mstatus & MSTATUS_MPP_MASK) >> MSTATUS_MPP_SHIFT;
                let new_priv = Privilege::from_bits(mpp).unwrap_or(Privilege::User);
                let mpie = (self.csr.mstatus & MSTATUS_MPIE) != 0;

                let mut mstatus = self.csr.mstatus;
                mstatus &= !(MSTATUS_MIE | MSTATUS_MPP_MASK);
                if mpie {
                    mstatus |= MSTATUS_MIE;
                }
                mstatus |= MSTATUS_MPIE;
                // Per RISC-V Privileged Spec 3.1.6.1: MRET to < M clears MPRV.
                if new_priv != Privilege::Machine {
                    mstatus &= !MSTATUS_MPRV;
                }
                self.csr.mstatus = mstatus;
                self.priv_mode = new_priv;
                self.reservation = None;
                self.mmu.flush_tlb();
                next_pc = self.csr.mepc;
            }
            Insn::Sret => {
                if self.priv_mode == Privilege::User
                    || (self.priv_mode == Privilege::Supervisor
                        && (self.csr.mstatus & MSTATUS_TSR) != 0)
                {
                    return Err(Trap::IllegalInstruction(raw as u64));
                }
                let spp = (self.csr.mstatus & MSTATUS_SPP) != 0;
                let new_priv = if spp {
                    Privilege::Supervisor
                } else {
                    Privilege::User
                };
                let spie = (self.csr.mstatus & MSTATUS_SPIE) != 0;

                let mut mstatus = self.csr.mstatus;
                mstatus &= !(MSTATUS_SIE | MSTATUS_SPP | MSTATUS_MPRV);
                if spie {
                    mstatus |= MSTATUS_SIE;
                }
                mstatus |= MSTATUS_SPIE;
                self.csr.mstatus = mstatus;
                self.priv_mode = new_priv;
                self.reservation = None;
                self.mmu.flush_tlb();
                next_pc = self.csr.sepc;
            }
            Insn::Wfi => {
                if self.priv_mode == Privilege::User
                    || (self.priv_mode == Privilege::Supervisor
                        && (self.csr.mstatus & MSTATUS_TW) != 0)
                {
                    return Err(Trap::IllegalInstruction(raw as u64));
                }
                self.wfi = true;
            }
            Insn::SfenceVma { rs1, rs2: _ } => {
                if self.priv_mode == Privilege::User
                    || (self.priv_mode == Privilege::Supervisor
                        && (self.csr.mstatus & MSTATUS_TVM) != 0)
                {
                    return Err(Trap::IllegalInstruction(raw as u64));
                }
                if rs1 == 0 {
                    self.mmu.flush_tlb();
                } else {
                    self.mmu.flush_tlb_vaddr(self.x[rs1 as usize]);
                }
            }

            Insn::Illegal => {
                return Err(Trap::IllegalInstruction(raw as u64));
            }
        }

        self.pc = next_pc;
        Ok(())
    }

    fn exec_fma(
        &mut self,
        w: FpWidth,
        rd: u8,
        rs1: u8,
        rs2: u8,
        rs3: u8,
        neg_prod: bool,
        neg_add: bool,
    ) {
        match w {
            FpWidth::Single => {
                let a = unbox_f32(self.f[rs1 as usize]);
                let b = unbox_f32(self.f[rs2 as usize]);
                let c = unbox_f32(self.f[rs3 as usize]);
                let prod_a = if neg_prod { -a } else { a };
                let add_c = if neg_add { -c } else { c };
                let res = prod_a.mul_add(b, add_c);
                let mut flags = 0;
                if is_snan_f32(a.to_bits())
                    || is_snan_f32(b.to_bits())
                    || is_snan_f32(c.to_bits())
                    || ((a == 0.0 && b.is_infinite()) || (a.is_infinite() && b == 0.0))
                    || (res.is_nan() && !a.is_nan() && !b.is_nan() && !c.is_nan())
                {
                    flags |= FFLAGS_NV;
                }
                self.csr.add_fflags(flags);
                self.set_f(rd, box_f32(res));
            }
            FpWidth::Double => {
                let a = f64::from_bits(self.f[rs1 as usize]);
                let b = f64::from_bits(self.f[rs2 as usize]);
                let c = f64::from_bits(self.f[rs3 as usize]);
                let prod_a = if neg_prod { -a } else { a };
                let add_c = if neg_add { -c } else { c };
                let res = prod_a.mul_add(b, add_c);
                let mut flags = 0;
                if is_snan_f64(a.to_bits())
                    || is_snan_f64(b.to_bits())
                    || is_snan_f64(c.to_bits())
                    || ((a == 0.0 && b.is_infinite()) || (a.is_infinite() && b == 0.0))
                    || (res.is_nan() && !a.is_nan() && !b.is_nan() && !c.is_nan())
                {
                    flags |= FFLAGS_NV;
                }
                self.csr.add_fflags(flags);
                self.set_f(rd, canon_f64(res));
            }
        }
    }
}

// ============================================================================
// Pure Helper Functions
// ============================================================================

#[inline]
fn trap_vector_pc(tvec: u64, trap: Trap) -> u64 {
    let base = tvec & !3u64;
    let mode = tvec & 3u64;
    if trap.is_interrupt() && mode == 1 {
        base.wrapping_add(4 * trap.exception_code())
    } else {
        base
    }
}

#[inline]
fn apply_amo_u32(op: AmoOp, old: u32, rhs: u32) -> u32 {
    match op {
        AmoOp::Swap => rhs,
        AmoOp::Add => old.wrapping_add(rhs),
        AmoOp::Xor => old ^ rhs,
        AmoOp::And => old & rhs,
        AmoOp::Or => old | rhs,
        AmoOp::Min => ((old as i32).min(rhs as i32)) as u32,
        AmoOp::Max => ((old as i32).max(rhs as i32)) as u32,
        AmoOp::Minu => old.min(rhs),
        AmoOp::Maxu => old.max(rhs),
    }
}

#[inline]
fn apply_amo_u64(op: AmoOp, old: u64, rhs: u64) -> u64 {
    match op {
        AmoOp::Swap => rhs,
        AmoOp::Add => old.wrapping_add(rhs),
        AmoOp::Xor => old ^ rhs,
        AmoOp::And => old & rhs,
        AmoOp::Or => old | rhs,
        AmoOp::Min => ((old as i64).min(rhs as i64)) as u64,
        AmoOp::Max => ((old as i64).max(rhs as i64)) as u64,
        AmoOp::Minu => old.min(rhs),
        AmoOp::Maxu => old.max(rhs),
    }
}

/// Checks NaN-boxing of an f32 stored in a 64-bit FP register; returns canonical qNaN if unboxed.
#[inline]
pub fn unbox_f32(raw: u64) -> f32 {
    if (raw >> 32) == 0xFFFF_FFFF {
        f32::from_bits(raw as u32)
    } else {
        f32::from_bits(CANONICAL_QNAN_F32)
    }
}

/// NaN-boxes a 32-bit float bit pattern into a 64-bit FP register without canonicalizing NaNs.
#[inline]
pub fn box_f32_raw(bits: u32) -> u64 {
    0xFFFF_FFFF_0000_0000u64 | (bits as u64)
}

/// Canonicalizes NaNs and NaN-boxes an `f32` into a 64-bit FP register.
#[inline]
pub fn box_f32(val: f32) -> u64 {
    let bits = if val.is_nan() {
        CANONICAL_QNAN_F32
    } else {
        val.to_bits()
    };
    box_f32_raw(bits)
}

/// Canonicalizes NaNs for an `f64` into its 64-bit representation.
#[inline]
pub fn canon_f64(val: f64) -> u64 {
    if val.is_nan() {
        CANONICAL_QNAN_F64
    } else {
        val.to_bits()
    }
}

#[inline]
fn is_snan_f32(bits: u32) -> bool {
    (bits & 0x7F80_0000) == 0x7F80_0000
        && (bits & 0x007F_FFFF) != 0
        && (bits & 0x0040_0000) == 0
}

#[inline]
fn is_snan_f64(bits: u64) -> bool {
    (bits & 0x7FF0_0000_0000_0000) == 0x7FF0_0000_0000_0000
        && (bits & 0x000F_FFFF_FFFF_FFFF) != 0
        && (bits & 0x0008_0000_0000_0000) == 0
}

fn fminmax_f32(a: f32, b: f32, is_max: bool) -> (f32, u32) {
    let flags = if is_snan_f32(a.to_bits()) || is_snan_f32(b.to_bits()) {
        FFLAGS_NV
    } else {
        0
    };
    if a.is_nan() && b.is_nan() {
        return (f32::from_bits(CANONICAL_QNAN_F32), flags);
    }
    if a.is_nan() {
        return (b, flags);
    }
    if b.is_nan() {
        return (a, flags);
    }
    if a == 0.0 && b == 0.0 {
        let res = if is_max {
            if a.is_sign_positive() || b.is_sign_positive() {
                0.0f32
            } else {
                -0.0f32
            }
        } else if a.is_sign_negative() || b.is_sign_negative() {
            -0.0f32
        } else {
            0.0f32
        };
        return (res, flags);
    }
    let res = if is_max {
        if a > b { a } else { b }
    } else if a < b {
        a
    } else {
        b
    };
    (res, flags)
}

fn fminmax_f64(a: f64, b: f64, is_max: bool) -> (f64, u32) {
    let flags = if is_snan_f64(a.to_bits()) || is_snan_f64(b.to_bits()) {
        FFLAGS_NV
    } else {
        0
    };
    if a.is_nan() && b.is_nan() {
        return (f64::from_bits(CANONICAL_QNAN_F64), flags);
    }
    if a.is_nan() {
        return (b, flags);
    }
    if b.is_nan() {
        return (a, flags);
    }
    if a == 0.0 && b == 0.0 {
        let res = if is_max {
            if a.is_sign_positive() || b.is_sign_positive() {
                0.0f64
            } else {
                -0.0f64
            }
        } else if a.is_sign_negative() || b.is_sign_negative() {
            -0.0f64
        } else {
            0.0f64
        };
        return (res, flags);
    }
    let res = if is_max {
        if a > b { a } else { b }
    } else if a < b {
        a
    } else {
        b
    };
    (res, flags)
}

fn fclass_f32(bits: u32) -> u64 {
    let sign = (bits >> 31) != 0;
    let exp = (bits >> 23) & 0xFF;
    let frac = bits & 0x7F_FFFF;

    if exp == 0xFF {
        if frac == 0 {
            if sign { 1 << 0 } else { 1 << 7 }
        } else if (frac & 0x40_0000) == 0 {
            1 << 8 // signaling NaN
        } else {
            1 << 9 // quiet NaN
        }
    } else if exp == 0 {
        if frac == 0 {
            if sign { 1 << 3 } else { 1 << 4 }
        } else if sign {
            1 << 2
        } else {
            1 << 5
        }
    } else if sign {
        1 << 1
    } else {
        1 << 6
    }
}

fn fclass_f64(bits: u64) -> u64 {
    let sign = (bits >> 63) != 0;
    let exp = (bits >> 52) & 0x7FF;
    let frac = bits & 0x000F_FFFF_FFFF_FFFF;

    if exp == 0x7FF {
        if frac == 0 {
            if sign { 1 << 0 } else { 1 << 7 }
        } else if (frac & 0x0008_0000_0000_0000) == 0 {
            1 << 8 // signaling NaN
        } else {
            1 << 9 // quiet NaN
        }
    } else if exp == 0 {
        if frac == 0 {
            if sign { 1 << 3 } else { 1 << 4 }
        } else if sign {
            1 << 2
        } else {
            1 << 5
        }
    } else if sign {
        1 << 1
    } else {
        1 << 6
    }
}

#[inline]
fn round_f64_with_rm(val: f64, rm: u8) -> f64 {
    match rm {
        0 => val.round_ties_even(), // RNE
        1 => val.trunc(),           // RTZ
        2 => val.floor(),           // RDN
        3 => val.ceil(),            // RUP
        4 => val.round(),           // RMM (ties away from zero)
        _ => val.round_ties_even(),
    }
}

/// Converts `val` to a 32-bit/64-bit signed/unsigned integer per RISC-V F/D spec
/// (exact rounding mode, saturation on out-of-range, NaN -> max positive integer,
/// and 32-bit results sign-extended to 64 bits).
fn fcvt_f64_to_int(val: f64, kind: FpIntKind, rm: u8) -> (u64, u32) {
    if val.is_nan() {
        let max_pos = match kind {
            FpIntKind::W => i32::MAX as i64 as u64,
            FpIntKind::Wu => u32::MAX as i32 as i64 as u64, // sign-extended 0xFFFF_FFFF_FFFF_FFFF
            FpIntKind::L => i64::MAX as u64,
            FpIntKind::Lu => u64::MAX,
        };
        return (max_pos, FFLAGS_NV);
    }

    let rounded = round_f64_with_rm(val, rm);
    let inexact = if rounded != val { FFLAGS_NX } else { 0 };

    match kind {
        FpIntKind::W => {
            if rounded < (i32::MIN as f64) {
                ((i32::MIN as i64) as u64, FFLAGS_NV)
            } else if rounded > (i32::MAX as f64) {
                ((i32::MAX as i64) as u64, FFLAGS_NV)
            } else {
                (((rounded as i32) as i64) as u64, inexact)
            }
        }
        FpIntKind::Wu => {
            if rounded < 0.0 {
                (0, FFLAGS_NV)
            } else if rounded > (u32::MAX as f64) {
                ((u32::MAX as i32 as i64) as u64, FFLAGS_NV)
            } else {
                (((rounded as u32) as i32 as i64) as u64, inexact)
            }
        }
        FpIntKind::L => {
            const MIN_I64: f64 = -9223372036854775808.0; // -2^63 (exact in f64)
            const MAX_I64_PLUS1: f64 = 9223372036854775808.0; // +2^63 (exact in f64)
            if rounded < MIN_I64 {
                (i64::MIN as u64, FFLAGS_NV)
            } else if rounded >= MAX_I64_PLUS1 {
                (i64::MAX as u64, FFLAGS_NV)
            } else {
                ((rounded as i64) as u64, inexact)
            }
        }
        FpIntKind::Lu => {
            const MAX_U64_PLUS1: f64 = 18446744073709551616.0; // 2^64 (exact in f64)
            if rounded < 0.0 {
                (0, FFLAGS_NV)
            } else if rounded >= MAX_U64_PLUS1 {
                (u64::MAX, FFLAGS_NV)
            } else {
                (rounded as u64, inexact)
            }
        }
    }
}
