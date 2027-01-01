//! Comprehensive unit tests for `rv64-core`.

use crate::bus::SystemBus;
use crate::clint::{CLINT_MTIME, CLINT_MTIMECMP0};
use crate::cpu::Cpu;
use crate::csr::{
    CsrWriteOp, Privilege, CSR_FCSR, CSR_MEDELEG, CSR_MEPC, CSR_MHARTID, CSR_MIP, CSR_MISA,
    CSR_MSTATUS, CSR_MTVEC, CSR_PMPADDR0, CSR_PMPCFG0, CSR_SATP, CSR_SEPC, CSR_SSTATUS, CSR_STVEC,
    CSR_TIME, FFLAGS_NV, FFLAGS_NX, MISA_VALUE, MIP_MTIP, MIP_SEIP, MIP_SSIP, MSTATUS_FS_MASK,
    MSTATUS_FS_SHIFT, MSTATUS_MIE, MSTATUS_MPP_SHIFT, MSTATUS_MXR, MSTATUS_SD, MSTATUS_SUM,
    MSTATUS_SXL_64, MSTATUS_UXL_64, SATP_MODE_SV39,
};
use crate::decode::expand_rvc;
use crate::memmap;
use crate::mmu::AccessType;
use crate::trap::Trap;
use crate::CpuMode;

// --- Mini RISC-V 32-bit instruction encoders for tests ---

fn r_type(opcode: u32, rd: u32, funct3: u32, rs1: u32, rs2: u32, funct7: u32) -> u32 {
    opcode | (rd << 7) | (funct3 << 12) | (rs1 << 15) | (rs2 << 20) | (funct7 << 25)
}

fn i_type(opcode: u32, rd: u32, funct3: u32, rs1: u32, imm: i32) -> u32 {
    opcode | (rd << 7) | (funct3 << 12) | (rs1 << 15) | (((imm as u32) & 0xFFF) << 20)
}

fn s_type(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let u = imm as u32;
    opcode
        | ((u & 0x1F) << 7)
        | (funct3 << 12)
        | (rs1 << 15)
        | (rs2 << 20)
        | (((u >> 5) & 0x7F) << 25)
}

fn b_type(funct3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let u = imm as u32;
    0x63 | (((u >> 11) & 1) << 7)
        | (((u >> 1) & 0xF) << 8)
        | (funct3 << 12)
        | (rs1 << 15)
        | (rs2 << 20)
        | (((u >> 5) & 0x3F) << 25)
        | (((u >> 12) & 1) << 31)
}

fn u_type(opcode: u32, rd: u32, imm_hi: u32) -> u32 {
    opcode | (rd << 7) | (imm_hi & 0xFFFF_F000)
}

fn j_type(rd: u32, imm: i32) -> u32 {
    let u = imm as u32;
    0x6F | (rd << 7)
        | (((u >> 12) & 0xFF) << 12)
        | (((u >> 11) & 1) << 20)
        | (((u >> 1) & 0x3FF) << 21)
        | (((u >> 20) & 1) << 31)
}

fn r4_type(opcode: u32, rd: u32, rm: u32, rs1: u32, rs2: u32, fmt: u32, rs3: u32) -> u32 {
    opcode | (rd << 7) | (rm << 12) | (rs1 << 15) | (rs2 << 20) | (fmt << 25) | (rs3 << 27)
}

fn csr_insn(funct3: u32, rd: u32, rs1: u32, csr: u16) -> u32 {
    0x73 | (rd << 7) | (funct3 << 12) | (rs1 << 15) | ((csr as u32) << 20)
}

fn write_program(bus: &mut SystemBus, offset: u64, insns: &[u32]) {
    let mut bytes = Vec::with_capacity(insns.len() * 4);
    for &w in insns {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    bus.load_dram_bytes(offset, &bytes).unwrap();
}

#[test]
fn test_rv64i_alu_branches_and_misaligned_mem() {
    let mut bus = SystemBus::new(64 * 1024);
    let base = memmap::DRAM_BASE;
    let data_addr = base + 0x1000;

    let prog = [
        // x1 = 10, x2 = -3
        i_type(0x13, 1, 0, 0, 10),         // ADDI x1, x0, 10
        i_type(0x13, 2, 0, 0, -3),         // ADDI x2, x0, -3
        r_type(0x33, 3, 0, 1, 2, 0x00),    // ADD x3, x1, x2 -> 7
        r_type(0x33, 4, 0, 1, 2, 0x20),    // SUB x4, x1, x2 -> 13
        i_type(0x13, 0, 0, 1, 99),         // ADDI x0, x1, 99 (must keep x0 == 0)
        // 32-bit sign-extension: ADDIW x5, x0, -1 -> 0xFFFF_FFFF_FFFF_FFFF, then SRLIW by 1 -> 0x7FFF_FFFF
        i_type(0x1B, 5, 0, 0, -1),         // ADDIW x5, x0, -1
        i_type(0x1B, 6, 5, 5, 1),          // SRLIW x6, x5, 1 -> 0x0000_0000_7FFF_FFFF
        // Store misaligned 64-bit value at data_addr + 3 and reload it
        u_type(0x37, 7, (data_addr as u32) & 0xFFFF_F000), // LUI x7, 0x80001000 (sign-ext -> fix via x7 set below)
        s_type(0x23, 3, 8, 9, 3),          // SD x9, 3(x8)
        i_type(0x03, 10, 3, 8, 3),         // LD x10, 3(x8)
        // Branch taken: BEQ x9, x10, +8
        b_type(0, 9, 10, 8),
        i_type(0x13, 11, 0, 0, 111),       // skipped
        i_type(0x13, 11, 0, 0, 222),       // executed
        // JAL x12, +8
        j_type(12, 8),
        i_type(0x13, 13, 0, 0, 1),         // skipped
        i_type(0x13, 13, 0, 0, 42),        // executed
    ];
    write_program(&mut bus, 0, &prog);

    for &mode in &[CpuMode::Interpreter, CpuMode::BlockCache] {
        let mut cpu = Cpu::with_mode(base, mode);
        cpu.x[8] = data_addr;
        cpu.x[9] = 0x1122_3344_5566_7788;

        let executed = cpu.run_batch(&mut bus, 14);
        assert_eq!(executed, 14);
        assert_eq!(cpu.x[0], 0);
        assert_eq!(cpu.x[3], 7);
        assert_eq!(cpu.x[4], 13);
        assert_eq!(cpu.x[5], u64::MAX);
        assert_eq!(cpu.x[6], 0x7FFF_FFFF);
        assert_eq!(cpu.x[7], 0xFFFF_FFFF_8000_1000);
        assert_eq!(cpu.x[10], 0x1122_3344_5566_7788);
        assert_eq!(cpu.x[11], 222);
        assert_eq!(cpu.x[12], base + 14 * 4);
        assert_eq!(cpu.x[13], 42);
    }
}

#[test]
fn test_rv64m_mul_div_rem_edge_cases() {
    let mut bus = SystemBus::new(64 * 1024);
    let base = memmap::DRAM_BASE;

    let prog = [
        r_type(0x33, 10, 4, 1, 2, 0x01), // DIV x10 = i64::MIN / -1 -> i64::MIN
        r_type(0x33, 11, 6, 1, 2, 0x01), // REM x11 = i64::MIN % -1 -> 0
        r_type(0x33, 12, 4, 1, 0, 0x01), // DIV x12 = x1 / 0 -> -1 (u64::MAX)
        r_type(0x33, 13, 6, 1, 0, 0x01), // REM x13 = x1 % 0 -> x1
        r_type(0x33, 14, 5, 3, 0, 0x01), // DIVU x14 = x3 / 0 -> u64::MAX
        r_type(0x33, 15, 7, 3, 0, 0x01), // REMU x15 = x3 % 0 -> x3
        r_type(0x3B, 16, 4, 4, 2, 0x01), // DIVW x16 = i32::MIN / -1 -> sign-ext i32::MIN
        r_type(0x3B, 17, 6, 4, 2, 0x01), // REMW x17 = i32::MIN % -1 -> 0
        r_type(0x3B, 18, 4, 4, 0, 0x01), // DIVW x18 = x4 / 0 -> -1
        r_type(0x33, 19, 1, 2, 2, 0x01), // MULH x19 = (-1 * -1) >> 64 -> 0
        r_type(0x33, 20, 3, 2, 2, 0x01), // MULHU x20 = (u64::MAX * u64::MAX) >> 64 -> u64::MAX - 1
    ];
    write_program(&mut bus, 0, &prog);

    let mut cpu = Cpu::new(base);
    cpu.x[1] = i64::MIN as u64;
    cpu.x[2] = u64::MAX; // -1
    cpu.x[3] = 12345;
    cpu.x[4] = (i32::MIN as i64) as u64;

    cpu.run_batch(&mut bus, prog.len() as u64);

    assert_eq!(cpu.x[10], i64::MIN as u64);
    assert_eq!(cpu.x[11], 0);
    assert_eq!(cpu.x[12], u64::MAX);
    assert_eq!(cpu.x[13], i64::MIN as u64);
    assert_eq!(cpu.x[14], u64::MAX);
    assert_eq!(cpu.x[15], 12345);
    assert_eq!(cpu.x[16], (i32::MIN as i64) as u64);
    assert_eq!(cpu.x[17], 0);
    assert_eq!(cpu.x[18], u64::MAX);
    assert_eq!(cpu.x[19], 0);
    assert_eq!(cpu.x[20], u64::MAX - 1);
}

#[test]
fn test_rv64a_lr_sc_and_amo() {
    let mut bus = SystemBus::new(64 * 1024);
    let base = memmap::DRAM_BASE;
    let addr = base + 0x2000;
    bus.write64(addr, 100).unwrap();

    let prog = [
        // LR.D x2, (x1) -> 100, sets reservation
        r_type(0x2F, 2, 3, 1, 0, 0x02 << 2),
        // SC.D x3, x4, (x1) -> writes 200, x3 = 0 (success)
        r_type(0x2F, 3, 3, 1, 4, 0x03 << 2),
        // Second SC.D without LR -> fails, x5 = 1, memory remains 200
        r_type(0x2F, 5, 3, 1, 6, 0x03 << 2),
        // AMOADD.D x7, x6, (x1) -> x7 = 200, mem = 250
        r_type(0x2F, 7, 3, 1, 6, 0x00 << 2),
        // AMOSWAP.W x8, x9, (x1) -> x8 = 250, low 32 bits = -5
        r_type(0x2F, 8, 2, 1, 9, 0x01 << 2),
        // AMOMIN.W x10, x11, (x1) -> old = -5 (sign-ext), min(-5, -10) = -10
        r_type(0x2F, 10, 2, 1, 11, 0x10 << 2),
    ];
    write_program(&mut bus, 0, &prog);

    let mut cpu = Cpu::new(base);
    cpu.x[1] = addr;
    cpu.x[4] = 200;
    cpu.x[6] = 50;
    cpu.x[9] = (-5i64) as u64;
    cpu.x[11] = (-10i64) as u64;

    cpu.run_batch(&mut bus, prog.len() as u64);

    assert_eq!(cpu.x[2], 100);
    assert_eq!(cpu.x[3], 0);
    assert_eq!(cpu.x[5], 1);
    assert_eq!(cpu.x[7], 200);
    assert_eq!(cpu.x[8], 250);
    assert_eq!(cpu.x[10], (-5i64) as u64);
    assert_eq!(bus.read32(addr).unwrap() as i32, -10);
}

#[test]
fn test_rv64fd_nan_boxing_fma_fmin_and_fcvt() {
    let mut bus = SystemBus::new(64 * 1024);
    let base = memmap::DRAM_BASE;
    let trap_pc = base + 0x1000;

    // First verify FS == 0 traps IllegalInstruction on FP instructions.
    let fp_insn = r_type(0x53, 1, 0, 2, 3, 0x00); // FADD.S f1, f2, f3
    write_program(&mut bus, 0, &[fp_insn]);
    let mut cpu = Cpu::new(base);
    cpu.csr.mtvec = trap_pc;
    cpu.step(&mut bus);
    assert_eq!(cpu.pc, trap_pc);
    assert_eq!(cpu.csr.mcause, 2); // IllegalInstruction

    // Enable FP (FS = Initial = 1)
    let prog = [
        // FMV.W.X f1, x1 (NaN-boxes 1.5f32)
        r_type(0x53, 1, 0, 1, 0, 0x78),
        // FMV.W.X f2, x2 (NaN-boxes 2.5f32)
        r_type(0x53, 2, 0, 2, 0, 0x78),
        // FMV.W.X f3, x3 (NaN-boxes 0.5f32)
        r_type(0x53, 3, 0, 3, 0, 0x78),
        // FMADD.S f4, f1, f2, f3 -> 1.5 * 2.5 + 0.5 = 4.25
        r4_type(0x43, 4, 0, 1, 2, 0, 3),
        // FNMSUB.S f5, f1, f2, f3 -> -(1.5 * 2.5) + 0.5 = -3.25
        r4_type(0x4B, 5, 0, 1, 2, 0, 3),
        // FMIN.S f6, f7(-0.0), f8(+0.0) -> -0.0
        r_type(0x53, 6, 0, 7, 8, 0x14),
        // FMAX.S f9, f7(-0.0), f8(+0.0) -> +0.0
        r_type(0x53, 9, 1, 7, 8, 0x14),
        // FADD.S f10, f11(unboxed!), f1 -> canonical qNaN because f11 isn't NaN-boxed
        r_type(0x53, 10, 0, 11, 1, 0x00),
        // FCVT.W.D x10, f12 (NaN) -> i32::MAX, sets NV
        r_type(0x53, 10, 0, 12, 0, 0x61),
        // FCVT.WU.D x11, f13 (-0.9, RTZ rm=1) -> 0, sets NX (NOT NV)
        r_type(0x53, 11, 1, 13, 1, 0x61),
        // FCVT.L.D x12, f14 (1e30) -> i64::MAX, sets NV
        r_type(0x53, 12, 0, 14, 2, 0x61),
        // FCVT.LU.D x13, f15 (-5.0) -> 0, sets NV
        r_type(0x53, 13, 0, 15, 3, 0x61),
    ];
    write_program(&mut bus, 0, &prog);

    cpu.reset(base);
    cpu.csr.mstatus |= 1 << MSTATUS_FS_SHIFT; // FS = Initial
    cpu.x[1] = 1.5f32.to_bits() as u64;
    cpu.x[2] = 2.5f32.to_bits() as u64;
    cpu.x[3] = 0.5f32.to_bits() as u64;
    cpu.f[7] = 0xFFFF_FFFF_0000_0000 | ((-0.0f32).to_bits() as u64);
    cpu.f[8] = 0xFFFF_FFFF_0000_0000 | (0.0f32.to_bits() as u64);
    cpu.f[11] = 0x0000_0000_3F80_0000; // NOT NaN-boxed!
    cpu.f[12] = f64::NAN.to_bits();
    cpu.f[13] = (-0.9f64).to_bits();
    cpu.f[14] = 1.0e30_f64.to_bits();
    cpu.f[15] = (-5.0f64).to_bits();

    cpu.run_batch(&mut bus, prog.len() as u64);

    // FS must now be Dirty (3) and mstatus.SD must be 1!
    assert_eq!((cpu.csr.mstatus & MSTATUS_FS_MASK) >> MSTATUS_FS_SHIFT, 3);
    assert_ne!(cpu.csr.read_mstatus() & MSTATUS_SD, 0);

    assert_eq!(cpu.f[1], 0xFFFF_FFFF_0000_0000 | (1.5f32.to_bits() as u64));
    assert_eq!(cpu.f[4], 0xFFFF_FFFF_0000_0000 | (4.25f32.to_bits() as u64));
    assert_eq!(cpu.f[5], 0xFFFF_FFFF_0000_0000 | ((-3.25f32).to_bits() as u64));
    assert_eq!(cpu.f[6], 0xFFFF_FFFF_8000_0000); // -0.0
    assert_eq!(cpu.f[9], 0xFFFF_FFFF_0000_0000); // +0.0
    assert_eq!(cpu.f[10], 0xFFFF_FFFF_7FC0_0000); // canonical qNaN from unboxed input

    assert_eq!(cpu.x[10], i32::MAX as u64);
    assert_eq!(cpu.x[11], 0);
    assert_eq!(cpu.x[12], i64::MAX as u64);
    assert_eq!(cpu.x[13], 0);
    assert_ne!(cpu.csr.fcsr & FFLAGS_NV, 0);
    assert_ne!(cpu.csr.fcsr & FFLAGS_NX, 0);
}

#[test]
fn test_rv64c_compressed_instructions() {
    // 0x0000 must be illegal.
    assert_eq!(expand_rvc(0x0000), None);

    let mut bus = SystemBus::new(64 * 1024);
    let base = memmap::DRAM_BASE;

    // Hand-encoded RV64C sequence:
    // 1. C.LI x10, 15     -> op=01, funct3=010, rd=10, imm=15 -> (2<<13)|(10<<7)|(15<<2)|1
    let c_li_x10_15: u16 = (0b010 << 13) | (10 << 7) | (15 << 2) | 0b01;
    // 2. C.ADDI x10, 5    -> op=01, funct3=000, rd=10, imm=5
    let c_addi_x10_5: u16 = (10 << 7) | (5 << 2) | 0b01;
    // 3. C.MV x11, x10    -> op=10, funct3=100, bit12=0, rd=11, rs2=10
    let c_mv_x11_x10: u16 = (0b100 << 13) | (11 << 7) | (10 << 2) | 0b10;
    // 4. C.ADD x11, x10   -> op=10, funct3=100, bit12=1, rd=11, rs2=10 -> x11 = 40
    let c_add_x11_x10: u16 = (0b100 << 13) | (1 << 12) | (11 << 7) | (10 << 2) | 0b10;
    // 5. C.ADDIW x11, -10 -> op=01, funct3=001, rd=11, imm=-10 (0b110110 -> bit5=1, bits4:0=22) -> x11 = 30
    let c_addiw_x11_m10: u16 = (0b001 << 13) | (1 << 12) | (11 << 7) | (22 << 2) | 0b01;
    // 6. C.J +4           -> skips next 16-bit instruction! imm=4 -> c[11]=1 (imm[4] is c[11], wait: imm[2] is c[4]!)
    //    For C.J: imm[3:1] = c[5:3]. imm = 4 = 0b0100 -> imm[3:1] = 0b010 -> c[5:3] = 2 -> (2 << 3)
    let c_j_plus4: u16 = (0b101 << 13) | (2 << 3) | 0b01;
    let c_li_x12_7: u16 = (0b010 << 13) | (12 << 7) | (7 << 2) | 0b01; // skipped
    let c_li_x12_9: u16 = (0b010 << 13) | (12 << 7) | (9 << 2) | 0b01; // executed

    let halfwords = [
        c_li_x10_15,
        c_addi_x10_5,
        c_mv_x11_x10,
        c_add_x11_x10,
        c_addiw_x11_m10,
        c_j_plus4,
        c_li_x12_7,
        c_li_x12_9,
    ];
    let mut bytes = Vec::new();
    for h in halfwords {
        bytes.extend_from_slice(&h.to_le_bytes());
    }
    bus.load_dram_bytes(0, &bytes).unwrap();

    for &mode in &[CpuMode::Interpreter, CpuMode::BlockCache] {
        let mut cpu = Cpu::with_mode(base, mode);
        cpu.run_batch(&mut bus, 7);
        assert_eq!(cpu.x[10], 20);
        assert_eq!(cpu.x[11], 30);
        assert_eq!(cpu.x[12], 9);
        assert_eq!(cpu.pc, base + 16);
    }
}

#[test]
fn test_sv39_mmu_4k_2m_1g_permissions_sum_mxr_and_ad_bits() {
    let mut bus = SystemBus::new(16 * 1024 * 1024);
    let mut cpu = Cpu::new(memmap::DRAM_BASE);

    // Verify satp ignores unsupported modes (Sv48=9, Sv57=10) and accepts Sv39=8.
    let root_pt = memmap::DRAM_BASE + 0x10_0000;
    let l1_pt = memmap::DRAM_BASE + 0x10_1000;
    let l0_pt = memmap::DRAM_BASE + 0x10_2000;
    let target_4k_page = memmap::DRAM_BASE + 0x10_3000;

    cpu.csr.write(CSR_SATP, Privilege::Machine, (9u64 << 60) | (root_pt >> 12)).unwrap();
    assert_eq!(cpu.csr.satp, 0);
    cpu.csr.write(CSR_SATP, Privilege::Machine, (10u64 << 60) | (root_pt >> 12)).unwrap();
    assert_eq!(cpu.csr.satp, 0);

    let satp_sv39 = (SATP_MODE_SV39 << 60) | (root_pt >> 12);
    cpu.csr.write(CSR_SATP, Privilege::Machine, satp_sv39).unwrap();
    assert_eq!(cpu.csr.satp, satp_sv39);

    // Map 4 KiB User RW page at vaddr = 0x0000_0000_0040_1000 (VPN2=0, VPN1=2, VPN0=1)
    // A=0, D=0 initially to verify hardware A/D bit update!
    let pte_root_0 = ((l1_pt >> 12) << 10) | 0x1; // V=1 (pointer)
    let pte_l1_2 = ((l0_pt >> 12) << 10) | 0x1;   // V=1 (pointer)
    let pte_l0_1 = ((target_4k_page >> 12) << 10) | 0x17; // V|R|W|U (X=0, A=0, D=0)
    bus.write64(root_pt + 0 * 8, pte_root_0).unwrap();
    bus.write64(l1_pt + 2 * 8, pte_l1_2).unwrap();
    bus.write64(l0_pt + 1 * 8, pte_l0_1).unwrap();

    // Map 2 MiB Supervisor execute-only superpage at vaddr = 0x0000_0000_0060_0000 (VPN2=0, VPN1=3)
    // Physical 2 MiB aligned base = 0x8020_0000
    let pte_l1_3_2m = ((0x8020_0000u64 >> 12) << 10) | 0xC9; // V|X|A|D (R=0, W=0, U=0)
    bus.write64(l1_pt + 3 * 8, pte_l1_3_2m).unwrap();

    // Map 1 GiB Supervisor RWX superpage at vaddr = 0xFFFF_FFC0_0000_0000 (VPN2=0x100)
    // Physical 1 GiB aligned base = 0x8000_0000
    let pte_root_100_1g = ((0x8000_0000u64 >> 12) << 10) | 0xCF; // V|R|W|X|A|D
    bus.write64(root_pt + 0x100 * 8, pte_root_100_1g).unwrap();

    // Misaligned 2 MiB superpage at VPN2=0, VPN1=4 (ppn0 != 0)
    let pte_l1_4_bad = ((0x8020_1000u64 >> 12) << 10) | 0xCF;
    bus.write64(l1_pt + 4 * 8, pte_l1_4_bad).unwrap();

    // 1. User 4 KiB load + store + hardware A/D bit update
    let v4k = 0x0040_1234u64;
    let p4k = cpu
        .mmu
        .translate(v4k, AccessType::Load, Privilege::User, &cpu.csr, &mut bus)
        .unwrap();
    assert_eq!(p4k, target_4k_page + 0x234);
    assert_eq!(bus.read64(l0_pt + 1 * 8).unwrap() & (1 << 6), 1 << 6); // A set
    assert_eq!(bus.read64(l0_pt + 1 * 8).unwrap() & (1 << 7), 0);      // D still 0

    let p4k_st = cpu
        .mmu
        .translate(v4k, AccessType::Store, Privilege::User, &cpu.csr, &mut bus)
        .unwrap();
    assert_eq!(p4k_st, target_4k_page + 0x234);
    assert_eq!(bus.read64(l0_pt + 1 * 8).unwrap() & (1 << 7), 1 << 7); // D set

    // User Fetch on non-executable page must fault with InstructionPageFault
    assert_eq!(
        cpu.mmu.translate(v4k, AccessType::Fetch, Privilege::User, &cpu.csr, &mut bus),
        Err(Trap::InstructionPageFault(v4k))
    );

    // 2. Supervisor SUM check on User page
    cpu.mmu.flush_tlb();
    assert_eq!(
        cpu.mmu.translate(v4k, AccessType::Load, Privilege::Supervisor, &cpu.csr, &mut bus),
        Err(Trap::LoadPageFault(v4k))
    );
    cpu.csr.mstatus |= MSTATUS_SUM;
    cpu.mmu.flush_tlb();
    assert_eq!(
        cpu.mmu.translate(v4k, AccessType::Load, Privilege::Supervisor, &cpu.csr, &mut bus),
        Ok(target_4k_page + 0x234)
    );
    // Even with SUM=1, Supervisor Fetch on User page MUST fault (if X were set too)
    bus.write64(l0_pt + 1 * 8, pte_l0_1 | 0x08 | 0xC0).unwrap();
    cpu.mmu.flush_tlb();
    assert_eq!(
        cpu.mmu.translate(v4k, AccessType::Fetch, Privilege::Supervisor, &cpu.csr, &mut bus),
        Err(Trap::InstructionPageFault(v4k))
    );

    // 3. 2 MiB Execute-only superpage + MXR check
    let v2m = 0x0061_2345u64;
    assert_eq!(
        cpu.mmu.translate(v2m, AccessType::Fetch, Privilege::Supervisor, &cpu.csr, &mut bus),
        Ok(0x8021_2345)
    );
    assert_eq!(
        cpu.mmu.translate(v2m, AccessType::Load, Privilege::Supervisor, &cpu.csr, &mut bus),
        Err(Trap::LoadPageFault(v2m))
    );
    cpu.csr.mstatus |= MSTATUS_MXR;
    cpu.mmu.flush_tlb();
    assert_eq!(
        cpu.mmu.translate(v2m, AccessType::Load, Privilege::Supervisor, &cpu.csr, &mut bus),
        Ok(0x8021_2345)
    );
    assert_eq!(
        cpu.mmu.translate(v2m, AccessType::Store, Privilege::Supervisor, &cpu.csr, &mut bus),
        Err(Trap::StoreAmoPageFault(v2m))
    );

    // 4. 1 GiB canonical high-half superpage
    let v1g = 0xFFFF_FFC0_1234_5678u64;
    assert_eq!(
        cpu.mmu.translate(v1g, AccessType::Load, Privilege::Supervisor, &cpu.csr, &mut bus),
        Ok(0x8000_0000 + 0x1234_5678)
    );

    // 5. Non-canonical virtual address must fault
    let non_canon = 0x0000_0100_0000_0000u64;
    assert_eq!(
        cpu.mmu.translate(non_canon, AccessType::Load, Privilege::Supervisor, &cpu.csr, &mut bus),
        Err(Trap::LoadPageFault(non_canon))
    );

    // 6. Misaligned 2 MiB superpage must fault
    let v2m_bad = 0x0080_0000u64;
    assert_eq!(
        cpu.mmu.translate(v2m_bad, AccessType::Load, Privilege::Supervisor, &cpu.csr, &mut bus),
        Err(Trap::LoadPageFault(v2m_bad))
    );
}

#[test]
fn test_clint_timer_interrupt_and_wfi() {
    let mut bus = SystemBus::new(64 * 1024);
    bus.clint.set_cycles_per_tick(1);
    let base = memmap::DRAM_BASE;
    let handler_pc = base + 0x200;

    // Program:
    // 0x00: CSRRS x5, time, x0  (reads CLINT mtime)
    // 0x04: WFI
    // 0x08: ADDI x6, x0, 99
    let prog = [
        csr_insn(2, 5, 0, CSR_TIME),
        0x1050_0073, // WFI
        i_type(0x13, 6, 0, 0, 99),
    ];
    write_program(&mut bus, 0, &prog);

    // Handler at +0x200: ADDI x7, x0, 77
    write_program(&mut bus, 0x200, &[i_type(0x13, 7, 0, 0, 77)]);

    let mut cpu = Cpu::new(base);
    cpu.csr.mtvec = handler_pc;
    cpu.csr.mie = MIP_MTIP;
    cpu.csr.mstatus |= MSTATUS_MIE;

    // Set mtime = 10, mtimecmp = 15
    bus.clint.write(CLINT_MTIME, 8, 10);
    bus.clint.write(CLINT_MTIMECMP0, 8, 15);
    assert!(!bus.clint.mtip_pending());

    // Step 1: read time CSR -> 10
    cpu.step(&mut bus);
    assert_eq!(cpu.x[5], 10);

    // Step 2: execute WFI -> enters WFI with pc = base + 8
    cpu.step(&mut bus);
    assert!(cpu.wfi);
    assert_eq!(cpu.pc, base + 8);

    // run_batch advances CLINT toward mtimecmp, wakes WFI, takes MTI -> jumps to handler_pc and runs ADDI x7, 77
    cpu.run_batch(&mut bus, 1);
    assert!(!cpu.wfi);
    assert_eq!(cpu.csr.mcause, (1u64 << 63) | 7); // MachineTimerInterrupt
    assert_eq!(cpu.csr.mepc, base + 8);
    assert_eq!(cpu.x[7], 77);
}

#[test]
fn test_plic_priority_claim_complete_and_mip_seip_no_latch() {
    let mut bus = SystemBus::new(4096);

    // Configure Context 1 (S-mode): threshold = 1, enable IRQ 5 and IRQ 10
    bus.plic.write(0x000000 + 5 * 4, 4, 3);  // IRQ 5 prio 3
    bus.plic.write(0x000000 + 10 * 4, 4, 3); // IRQ 10 prio 3 (tie broken by lowest ID -> 5)
    bus.plic.write(0x002080, 4, (1 << 5) | (1 << 10));
    bus.plic.write(0x201000, 4, 1); // threshold = 1

    assert!(!bus.plic.seip_pending());

    // Raise both IRQ 10 and IRQ 5
    bus.plic.set_irq_level(10, true);
    bus.plic.set_irq_level(5, true);
    assert!(bus.plic.seip_pending());
    assert!(!bus.plic.meip_pending());

    // Verify CSRRC on mip (clearing SSIP) does NOT falsely latch hw SEIP into sw_mip!
    let mut cpu = Cpu::new(memmap::DRAM_BASE);
    cpu.csr.sw_mip = MIP_SSIP;
    let hw_mip = bus.hw_mip();
    assert_ne!(hw_mip & MIP_SEIP, 0);
    let (old, _) = cpu
        .csr
        .exec_csr(CSR_MIP, Privilege::Machine, CsrWriteOp::Clear(MIP_SSIP), 0, hw_mip, 0)
        .unwrap();
    assert_eq!(old & (MIP_SSIP | MIP_SEIP), MIP_SSIP | MIP_SEIP);
    assert_eq!(cpu.csr.sw_mip, 0); // hw SEIP was NOT latched!

    // Claim 1 -> IRQ 5 (lowest ID among equal priority 3)
    assert_eq!(bus.plic.read(0x201004, 4), 5);
    // Claim 2 -> IRQ 10
    assert_eq!(bus.plic.read(0x201004, 4), 10);
    // No more unclaimed pending
    assert!(!bus.plic.seip_pending());
    assert_eq!(bus.plic.read(0x201004, 4), 0);

    // Lower IRQ 5 before completing -> stays cleared
    bus.plic.set_irq_level(5, false);
    bus.plic.write(0x201004, 4, 5);
    assert!(!bus.plic.seip_pending());

    // Complete IRQ 10 while level is still asserted -> immediately re-pends!
    bus.plic.write(0x201004, 4, 10);
    assert!(bus.plic.seip_pending());
    assert_eq!(bus.plic.read(0x201004, 4), 10);
}

#[test]
fn test_privilege_transitions_m_s_u_delegation_and_csr_guards() {
    let mut bus = SystemBus::new(64 * 1024);
    let base = memmap::DRAM_BASE;
    let s_entry = base + 0x100;
    let u_entry = base + 0x200;
    let s_trap = base + 0x300;
    let m_trap = base + 0x400;

    // M-mode code at +0x000:
    //   Configure PMP (must not trap!), delegate U-ecall (bit 8) to S-mode,
    //   set mtvec/stvec/mepc, set MPP=S, MRET -> s_entry.
    let m_code = [
        csr_insn(1, 0, 1, CSR_PMPADDR0),   // CSRRW x0, pmpaddr0, x1
        csr_insn(1, 0, 2, CSR_PMPCFG0),    // CSRRW x0, pmpcfg0, x2
        csr_insn(1, 0, 3, CSR_MEDELEG),    // delegate U-ecall (1<<8)
        csr_insn(1, 0, 4, CSR_MTVEC),      // mtvec = m_trap
        csr_insn(1, 0, 5, CSR_STVEC),      // stvec = s_trap
        csr_insn(1, 0, 6, CSR_MEPC),       // mepc = s_entry
        csr_insn(2, 0, 7, CSR_MSTATUS),    // set MPP = Supervisor (1<<11)
        0x3020_0073,                       // MRET -> S-mode at s_entry
    ];
    write_program(&mut bus, 0, &m_code);

    // S-mode code at +0x100:
    //   Set sepc = u_entry, clear SPP (User), SRET -> u_entry.
    let s_code = [
        csr_insn(1, 0, 8, CSR_SEPC),       // sepc = u_entry
        0x1020_0073,                       // SRET -> U-mode at u_entry
    ];
    write_program(&mut bus, 0x100, &s_code);

    // U-mode code at +0x200: ECALL -> delegated to S-mode (s_trap)!
    write_program(&mut bus, 0x200, &[0x0000_0073]);

    // S-mode trap handler at +0x300: ECALL -> NOT delegated, traps to M-mode (m_trap)!
    write_program(&mut bus, 0x300, &[0x0000_0073]);

    // M-mode trap handler at +0x400: ADDI x20, x0, 123
    write_program(&mut bus, 0x400, &[i_type(0x13, 20, 0, 0, 123)]);

    let mut cpu = Cpu::new(base);
    cpu.x[1] = 0x3FFF_FFFF_FFFF_FFFF;
    cpu.x[2] = 0x1F; // NAPOT RWX
    cpu.x[3] = 1 << 8; // medeleg: U-ecall only
    cpu.x[4] = m_trap;
    cpu.x[5] = s_trap;
    cpu.x[6] = s_entry;
    cpu.x[7] = (Privilege::Supervisor as u64) << MSTATUS_MPP_SHIFT;
    cpu.x[8] = u_entry;

    // Verify MISA and hardwired UXL/SXL
    assert_eq!(cpu.csr.read(CSR_MISA, Privilege::Machine, 0, 0).unwrap(), MISA_VALUE);
    assert_eq!(
        cpu.csr.read_mstatus() & (MSTATUS_UXL_64 | MSTATUS_SXL_64),
        MSTATUS_UXL_64 | MSTATUS_SXL_64
    );
    // Strict CSR guards: writing read-only mhartid traps, U-mode reading sstatus traps
    assert!(cpu.csr.write(CSR_MHARTID, Privilege::Machine, 1).is_err());
    assert!(cpu.csr.read(CSR_SSTATUS, Privilege::User, 0, 0).is_err());
    assert!(cpu.csr.read(CSR_FCSR, Privilege::Machine, 0, 0).is_err()); // FS==0

    // Run M-mode setup -> MRET to S-mode
    cpu.run_batch(&mut bus, 8);
    assert_eq!(cpu.priv_mode, Privilege::Supervisor);
    assert_eq!(cpu.pc, s_entry);

    // Run S-mode setup -> SRET to U-mode
    cpu.run_batch(&mut bus, 2);
    assert_eq!(cpu.priv_mode, Privilege::User);
    assert_eq!(cpu.pc, u_entry);

    // U-mode ECALL -> delegated to S-mode
    cpu.step(&mut bus);
    assert_eq!(cpu.priv_mode, Privilege::Supervisor);
    assert_eq!(cpu.pc, s_trap);
    assert_eq!(cpu.csr.scause, 8);
    assert_eq!(cpu.csr.sepc, u_entry);

    // S-mode ECALL -> traps to M-mode
    cpu.step(&mut bus);
    assert_eq!(cpu.priv_mode, Privilege::Machine);
    assert_eq!(cpu.pc, m_trap);
    assert_eq!(cpu.csr.mcause, 9);
    assert_eq!(cpu.csr.mepc, s_trap);

    // Execute M-mode handler instruction
    cpu.step(&mut bus);
    assert_eq!(cpu.x[20], 123);
    assert_eq!(cpu.csr.pmpcfg[0], 0x1F);

    // Snapshot & restore roundtrip
    let cpu_snap = cpu.snapshot();
    let clint_snap = bus.clint.snapshot();
    let plic_snap = bus.plic.snapshot();

    let mut cpu2 = Cpu::new(0);
    cpu2.restore(&cpu_snap);
    assert_eq!(cpu2.snapshot(), cpu_snap);

    let mut bus2 = SystemBus::new(4096);
    bus2.clint.restore(&clint_snap);
    bus2.plic.restore(&plic_snap);
    assert_eq!(bus2.clint.snapshot(), clint_snap);
    assert_eq!(bus2.plic.snapshot(), plic_snap);
}

#[test]
fn test_sfence_vma_does_not_invalidate_jit_module() {
    let mut bus = SystemBus::new(64 * 1024);
    let base = memmap::DRAM_BASE;

    // Hot loop at +0x000:
    //   x1 = x1 + 1
    //   if x1 < 40 -> branch back to +0x000
    //   sfence.vma x0, x0
    //   fence.i
    let code = [
        i_type(0x13, 1, 0, 1, 1),  // ADDI x1, x1, 1
        b_type(4, 1, 2, -4),       // BLT x1, x2, -4
        0x1200_0073,               // SFENCE.VMA x0, x0
        0x0000_100F,               // FENCE.I
    ];
    write_program(&mut bus, 0, &code);

    let mut cpu = Cpu::with_mode(base, CpuMode::Jit);
    cpu.x[2] = 40;

    // Run until the loop finishes (40 iterations * 2 insns = 80 insns), landing on SFENCE.VMA.
    cpu.run_batch(&mut bus, 80);
    assert_eq!(cpu.x[1], 40);
    assert_eq!(cpu.pc, base + 8);

    let jit_available = cpu.jit.as_ref().unwrap().is_available();
    let compiled_before = cpu.jit.as_ref().unwrap().compiled_blocks();
    if jit_available {
        assert!(
            compiled_before > 0,
            "expected hot loop to compile at least one JIT block"
        );
    }

    // Execute SFENCE.VMA: must flush TLB only, NOT invalidate Cranelift JITModule.
    cpu.step(&mut bus);
    assert_eq!(cpu.pc, base + 12);
    assert_eq!(
        cpu.jit.as_ref().unwrap().compiled_blocks(),
        compiled_before,
        "SFENCE.VMA must not invalidate JIT compiled blocks"
    );

    // Execute FENCE.I: MUST still invalidate JIT compiled blocks.
    cpu.step(&mut bus);
    assert_eq!(cpu.pc, base + 16);
    assert_eq!(
        cpu.jit.as_ref().unwrap().compiled_blocks(),
        0,
        "FENCE.I must invalidate JIT compiled blocks"
    );
}

#[test]
fn test_misaligned_mmio_access_fault_reports_virtual_tval() {
    let mut bus = SystemBus::new(64 * 1024);
    let base = memmap::DRAM_BASE;

    // Build an Sv39 3-level page table inside DRAM:
    //   Root (L2) at base + 0x1000
    //   L1        at base + 0x2000
    //   L0        at base + 0x3000
    // Map:
    //   VA 0x0000_0000_4000_0000 -> PA 0x0000_0000_2000_0000 (unmapped bus hole, R|W|V|A|D)
    //   VA 0x0000_0000_4000_1000 -> PA 0x0000_0000_2000_1000 (unmapped bus hole, R|W|V|A|D)
    //   VA 0x0000_0000_4000_2000 -> PA base (code page, R|W|X|V|A|D)
    let root_pa = base + 0x1000;
    let l1_pa = base + 0x2000;
    let l0_pa = base + 0x3000;

    let make_ptr_pte = |next_pa: u64| -> u64 { ((next_pa >> 12) << 10) | 0x01 };
    let make_leaf_pte = |pa: u64, x: bool| -> u64 {
        let mut flags = 0x01 | 0x02 | 0x04 | 0x40 | 0x80; // V|R|W|A|D
        if x {
            flags |= 0x08; // X
        }
        ((pa >> 12) << 10) | flags
    };

    // VA 0x4000_0000 has VPN[2] = 1, VPN[1] = 0, VPN[0] = 0/1/2.
    bus.write64(root_pa + 1 * 8, make_ptr_pte(l1_pa)).unwrap();
    bus.write64(l1_pa + 0 * 8, make_ptr_pte(l0_pa)).unwrap();
    bus.write64(l0_pa + 0 * 8, make_leaf_pte(0x2000_0000, false))
        .unwrap();
    bus.write64(l0_pa + 1 * 8, make_leaf_pte(0x2000_1000, false))
        .unwrap();
    bus.write64(l0_pa + 2 * 8, make_leaf_pte(base, true))
        .unwrap();

    // Code at PA `base` (mapped at VA 0x4000_2000):
    //   0x00: LW x10, 0(x5)    (misaligned same-page load from unmapped PA)
    //   0x04: SW x6, 0(x5)     (misaligned same-page store to unmapped PA)
    //   0x08: SW x6, 0(x7)     (misaligned cross-page store to unmapped PA)
    let code = [
        i_type(0x03, 10, 2, 5, 0), // LW x10, 0(x5)
        s_type(0x23, 2, 5, 6, 0),  // SW x6, 0(x5)
        s_type(0x23, 2, 7, 6, 0),  // SW x6, 0(x7)
    ];
    write_program(&mut bus, 0, &code);

    let satp = (SATP_MODE_SV39 << 60) | (root_pa >> 12);
    let m_trap = base + 0x400;

    // 1. Misaligned same-page load access fault -> mtval must be virtual address 0x4000_0001.
    let mut cpu = Cpu::new(0x4000_2000);
    cpu.priv_mode = Privilege::Supervisor;
    cpu.csr.satp = satp;
    cpu.csr.mtvec = m_trap;
    cpu.x[5] = 0x4000_0001;
    cpu.step(&mut bus);
    assert_eq!(cpu.pc, m_trap);
    assert_eq!(cpu.csr.mcause, 5, "expected LoadAccessFault (cause 5)");
    assert_eq!(
        cpu.csr.mtval, 0x4000_0001,
        "misaligned load access fault must report virtual address in mtval, not physical"
    );

    // 2. Misaligned same-page store access fault -> mtval must be virtual address 0x4000_0001.
    let mut cpu = Cpu::new(0x4000_2004);
    cpu.priv_mode = Privilege::Supervisor;
    cpu.csr.satp = satp;
    cpu.csr.mtvec = m_trap;
    cpu.x[5] = 0x4000_0001;
    cpu.x[6] = 0x1234_5678;
    cpu.step(&mut bus);
    assert_eq!(cpu.pc, m_trap);
    assert_eq!(cpu.csr.mcause, 7, "expected StoreAmoAccessFault (cause 7)");
    assert_eq!(
        cpu.csr.mtval, 0x4000_0001,
        "misaligned store access fault must report virtual address in mtval, not physical"
    );

    // 3. Misaligned cross-page store access fault -> mtval must be virtual address 0x4000_0FFF.
    let mut cpu = Cpu::new(0x4000_2008);
    cpu.priv_mode = Privilege::Supervisor;
    cpu.csr.satp = satp;
    cpu.csr.mtvec = m_trap;
    cpu.x[6] = 0xDEAD_BEEF;
    cpu.x[7] = 0x4000_0FFF;
    cpu.step(&mut bus);
    assert_eq!(cpu.pc, m_trap);
    assert_eq!(cpu.csr.mcause, 7, "expected StoreAmoAccessFault (cause 7)");
    assert_eq!(
        cpu.csr.mtval, 0x4000_0FFF,
        "cross-page misaligned store access fault must report virtual address in mtval"
    );
}
