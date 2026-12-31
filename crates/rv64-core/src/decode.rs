//! Full RV64IMAFDC + Zicsr + Zifencei instruction decoder and 16-bit RVC expander.

/// Atomic Memory Operation (AMO) sub-operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmoOp {
    Swap,
    Add,
    Xor,
    And,
    Or,
    Min,
    Max,
    Minu,
    Maxu,
}

/// Floating-point precision format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FpWidth {
    Single,
    Double,
}

/// Integer target/source format for `FCVT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FpIntKind {
    W,
    Wu,
    L,
    Lu,
}

/// Decoded RV64GC instruction with original raw encoding and length (2 or 4 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedInsn {
    pub op: Insn,
    pub raw: u32,
    pub len: u8,
}

/// Complete RV64IMAFD + Zicsr + Zifencei + Privileged instruction set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insn {
    // --- RV64I Upper / Jumps / Branches ---
    Lui { rd: u8, imm: i64 },
    Auipc { rd: u8, imm: i64 },
    Jal { rd: u8, imm: i64 },
    Jalr { rd: u8, rs1: u8, imm: i64 },
    Beq { rs1: u8, rs2: u8, imm: i64 },
    Bne { rs1: u8, rs2: u8, imm: i64 },
    Blt { rs1: u8, rs2: u8, imm: i64 },
    Bge { rs1: u8, rs2: u8, imm: i64 },
    Bltu { rs1: u8, rs2: u8, imm: i64 },
    Bgeu { rs1: u8, rs2: u8, imm: i64 },

    // --- RV64I Loads & Stores ---
    Lb { rd: u8, rs1: u8, imm: i64 },
    Lh { rd: u8, rs1: u8, imm: i64 },
    Lw { rd: u8, rs1: u8, imm: i64 },
    Ld { rd: u8, rs1: u8, imm: i64 },
    Lbu { rd: u8, rs1: u8, imm: i64 },
    Lhu { rd: u8, rs1: u8, imm: i64 },
    Lwu { rd: u8, rs1: u8, imm: i64 },
    Sb { rs1: u8, rs2: u8, imm: i64 },
    Sh { rs1: u8, rs2: u8, imm: i64 },
    Sw { rs1: u8, rs2: u8, imm: i64 },
    Sd { rs1: u8, rs2: u8, imm: i64 },

    // --- RV64I ALU Immediate ---
    Addi { rd: u8, rs1: u8, imm: i64 },
    Slti { rd: u8, rs1: u8, imm: i64 },
    Sltiu { rd: u8, rs1: u8, imm: i64 },
    Xori { rd: u8, rs1: u8, imm: i64 },
    Ori { rd: u8, rs1: u8, imm: i64 },
    Andi { rd: u8, rs1: u8, imm: i64 },
    Slli { rd: u8, rs1: u8, shamt: u8 },
    Srli { rd: u8, rs1: u8, shamt: u8 },
    Srai { rd: u8, rs1: u8, shamt: u8 },
    Addiw { rd: u8, rs1: u8, imm: i64 },
    Slliw { rd: u8, rs1: u8, shamt: u8 },
    Srliw { rd: u8, rs1: u8, shamt: u8 },
    Sraiw { rd: u8, rs1: u8, shamt: u8 },

    // --- RV64I ALU Register ---
    Add { rd: u8, rs1: u8, rs2: u8 },
    Sub { rd: u8, rs1: u8, rs2: u8 },
    Sll { rd: u8, rs1: u8, rs2: u8 },
    Slt { rd: u8, rs1: u8, rs2: u8 },
    Sltu { rd: u8, rs1: u8, rs2: u8 },
    Xor { rd: u8, rs1: u8, rs2: u8 },
    Srl { rd: u8, rs1: u8, rs2: u8 },
    Sra { rd: u8, rs1: u8, rs2: u8 },
    Or { rd: u8, rs1: u8, rs2: u8 },
    And { rd: u8, rs1: u8, rs2: u8 },
    Addw { rd: u8, rs1: u8, rs2: u8 },
    Subw { rd: u8, rs1: u8, rs2: u8 },
    Sllw { rd: u8, rs1: u8, rs2: u8 },
    Srlw { rd: u8, rs1: u8, rs2: u8 },
    Sraw { rd: u8, rs1: u8, rs2: u8 },

    // --- RV64M Multiply / Divide ---
    Mul { rd: u8, rs1: u8, rs2: u8 },
    Mulh { rd: u8, rs1: u8, rs2: u8 },
    Mulhsu { rd: u8, rs1: u8, rs2: u8 },
    Mulhu { rd: u8, rs1: u8, rs2: u8 },
    Div { rd: u8, rs1: u8, rs2: u8 },
    Divu { rd: u8, rs1: u8, rs2: u8 },
    Rem { rd: u8, rs1: u8, rs2: u8 },
    Remu { rd: u8, rs1: u8, rs2: u8 },
    Mulw { rd: u8, rs1: u8, rs2: u8 },
    Divw { rd: u8, rs1: u8, rs2: u8 },
    Divuw { rd: u8, rs1: u8, rs2: u8 },
    Remw { rd: u8, rs1: u8, rs2: u8 },
    Remuw { rd: u8, rs1: u8, rs2: u8 },

    // --- RV64A Atomics ---
    LrW { rd: u8, rs1: u8 },
    LrD { rd: u8, rs1: u8 },
    ScW { rd: u8, rs1: u8, rs2: u8 },
    ScD { rd: u8, rs1: u8, rs2: u8 },
    AmoW { op: AmoOp, rd: u8, rs1: u8, rs2: u8 },
    AmoD { op: AmoOp, rd: u8, rs1: u8, rs2: u8 },

    // --- RV64F / RV64D Floating Point ---
    Flw { rd: u8, rs1: u8, imm: i64 },
    Fld { rd: u8, rs1: u8, imm: i64 },
    Fsw { rs1: u8, rs2: u8, imm: i64 },
    Fsd { rs1: u8, rs2: u8, imm: i64 },
    Fmadd { w: FpWidth, rd: u8, rs1: u8, rs2: u8, rs3: u8, rm: u8 },
    Fmsub { w: FpWidth, rd: u8, rs1: u8, rs2: u8, rs3: u8, rm: u8 },
    Fnmsub { w: FpWidth, rd: u8, rs1: u8, rs2: u8, rs3: u8, rm: u8 },
    Fnmadd { w: FpWidth, rd: u8, rs1: u8, rs2: u8, rs3: u8, rm: u8 },
    Fadd { w: FpWidth, rd: u8, rs1: u8, rs2: u8, rm: u8 },
    Fsub { w: FpWidth, rd: u8, rs1: u8, rs2: u8, rm: u8 },
    Fmul { w: FpWidth, rd: u8, rs1: u8, rs2: u8, rm: u8 },
    Fdiv { w: FpWidth, rd: u8, rs1: u8, rs2: u8, rm: u8 },
    Fsqrt { w: FpWidth, rd: u8, rs1: u8, rm: u8 },
    Fsgnj { w: FpWidth, rd: u8, rs1: u8, rs2: u8 },
    Fsgnjn { w: FpWidth, rd: u8, rs1: u8, rs2: u8 },
    Fsgnjx { w: FpWidth, rd: u8, rs1: u8, rs2: u8 },
    Fmin { w: FpWidth, rd: u8, rs1: u8, rs2: u8 },
    Fmax { w: FpWidth, rd: u8, rs1: u8, rs2: u8 },
    FcvtSD { rd: u8, rs1: u8, rm: u8 },
    FcvtDS { rd: u8, rs1: u8, rm: u8 },
    Feq { w: FpWidth, rd: u8, rs1: u8, rs2: u8 },
    Flt { w: FpWidth, rd: u8, rs1: u8, rs2: u8 },
    Fle { w: FpWidth, rd: u8, rs1: u8, rs2: u8 },
    Fclass { w: FpWidth, rd: u8, rs1: u8 },
    FcvtToInt { w: FpWidth, kind: FpIntKind, rd: u8, rs1: u8, rm: u8 },
    FcvtFromInt { w: FpWidth, kind: FpIntKind, rd: u8, rs1: u8, rm: u8 },
    FmvXW { rd: u8, rs1: u8 },
    FmvWX { rd: u8, rs1: u8 },
    FmvXD { rd: u8, rs1: u8 },
    FmvDX { rd: u8, rs1: u8 },

    // --- Fences, CSRs, Privileged ---
    Fence,
    FenceI,
    Csrrw { rd: u8, rs1: u8, csr: u16 },
    Csrrs { rd: u8, rs1: u8, csr: u16 },
    Csrrc { rd: u8, rs1: u8, csr: u16 },
    Csrrwi { rd: u8, uimm: u8, csr: u16 },
    Csrrsi { rd: u8, uimm: u8, csr: u16 },
    Csrrci { rd: u8, uimm: u8, csr: u16 },
    Ecall,
    Ebreak,
    Sret,
    Mret,
    Wfi,
    SfenceVma { rs1: u8, rs2: u8 },

    // --- Invalid encoding ---
    Illegal,
}

impl Insn {
    /// Returns true if this instruction ends a decoded basic block in `BlockCache`.
    #[inline]
    pub const fn is_block_terminator(self) -> bool {
        matches!(
            self,
            Self::Jal { .. }
                | Self::Jalr { .. }
                | Self::Beq { .. }
                | Self::Bne { .. }
                | Self::Blt { .. }
                | Self::Bge { .. }
                | Self::Bltu { .. }
                | Self::Bgeu { .. }
                | Self::FenceI
                | Self::Csrrw { .. }
                | Self::Csrrs { .. }
                | Self::Csrrc { .. }
                | Self::Csrrwi { .. }
                | Self::Csrrsi { .. }
                | Self::Csrrci { .. }
                | Self::Ecall
                | Self::Ebreak
                | Self::Sret
                | Self::Mret
                | Self::Wfi
                | Self::SfenceVma { .. }
                | Self::Illegal
        )
    }
}

/// Decodes a 16-bit compressed RV64C instruction into a `DecodedInsn`.
#[inline]
pub fn decode_16(c: u16) -> DecodedInsn {
    match expand_rvc(c) {
        Some(expanded) => decode_32(expanded, c as u32, 2),
        None => DecodedInsn {
            op: Insn::Illegal,
            raw: c as u32,
            len: 2,
        },
    }
}

/// Decodes a 32-bit RV64IMAFD + Zicsr + Zifencei + Privileged instruction.
#[inline]
pub fn decode_32(insn: u32, raw: u32, len: u8) -> DecodedInsn {
    let op = decode_32_inner(insn);
    DecodedInsn { op, raw, len }
}

#[inline]
fn imm_i(insn: u32) -> i64 {
    ((insn as i32) >> 20) as i64
}

#[inline]
fn imm_s(insn: u32) -> i64 {
    let hi = ((insn as i32) >> 25) << 5;
    let lo = ((insn >> 7) & 0x1F) as i32;
    (hi | lo) as i64
}

#[inline]
fn imm_b(insn: u32) -> i64 {
    let b12 = ((insn as i32) >> 31) << 12;
    let b11 = (((insn >> 7) & 0x1) as i32) << 11;
    let b10_5 = (((insn >> 25) & 0x3F) as i32) << 5;
    let b4_1 = (((insn >> 8) & 0xF) as i32) << 1;
    (b12 | b11 | b10_5 | b4_1) as i64
}

#[inline]
fn imm_u(insn: u32) -> i64 {
    ((insn & 0xFFFF_F000) as i32) as i64
}

#[inline]
fn imm_j(insn: u32) -> i64 {
    let b20 = ((insn as i32) >> 31) << 20;
    let b19_12 = (((insn >> 12) & 0xFF) as i32) << 12;
    let b11 = (((insn >> 20) & 0x1) as i32) << 11;
    let b10_1 = (((insn >> 21) & 0x3FF) as i32) << 1;
    (b20 | b19_12 | b11 | b10_1) as i64
}

fn decode_32_inner(insn: u32) -> Insn {
    let opcode = insn & 0x7F;
    let rd = ((insn >> 7) & 0x1F) as u8;
    let funct3 = (insn >> 12) & 0x7;
    let rs1 = ((insn >> 15) & 0x1F) as u8;
    let rs2 = ((insn >> 20) & 0x1F) as u8;
    let funct7 = (insn >> 25) & 0x7F;

    match opcode {
        0x37 => Insn::Lui { rd, imm: imm_u(insn) },
        0x17 => Insn::Auipc { rd, imm: imm_u(insn) },
        0x6F => Insn::Jal { rd, imm: imm_j(insn) },
        0x67 => {
            if funct3 == 0 {
                Insn::Jalr { rd, rs1, imm: imm_i(insn) }
            } else {
                Insn::Illegal
            }
        }
        0x63 => {
            let imm = imm_b(insn);
            match funct3 {
                0 => Insn::Beq { rs1, rs2, imm },
                1 => Insn::Bne { rs1, rs2, imm },
                4 => Insn::Blt { rs1, rs2, imm },
                5 => Insn::Bge { rs1, rs2, imm },
                6 => Insn::Bltu { rs1, rs2, imm },
                7 => Insn::Bgeu { rs1, rs2, imm },
                _ => Insn::Illegal,
            }
        }
        0x03 => {
            let imm = imm_i(insn);
            match funct3 {
                0 => Insn::Lb { rd, rs1, imm },
                1 => Insn::Lh { rd, rs1, imm },
                2 => Insn::Lw { rd, rs1, imm },
                3 => Insn::Ld { rd, rs1, imm },
                4 => Insn::Lbu { rd, rs1, imm },
                5 => Insn::Lhu { rd, rs1, imm },
                6 => Insn::Lwu { rd, rs1, imm },
                _ => Insn::Illegal,
            }
        }
        0x23 => {
            let imm = imm_s(insn);
            match funct3 {
                0 => Insn::Sb { rs1, rs2, imm },
                1 => Insn::Sh { rs1, rs2, imm },
                2 => Insn::Sw { rs1, rs2, imm },
                3 => Insn::Sd { rs1, rs2, imm },
                _ => Insn::Illegal,
            }
        }
        0x13 => {
            let imm = imm_i(insn);
            let shamt6 = ((insn >> 20) & 0x3F) as u8;
            let hi6 = insn >> 26;
            match funct3 {
                0 => Insn::Addi { rd, rs1, imm },
                2 => Insn::Slti { rd, rs1, imm },
                3 => Insn::Sltiu { rd, rs1, imm },
                4 => Insn::Xori { rd, rs1, imm },
                6 => Insn::Ori { rd, rs1, imm },
                7 => Insn::Andi { rd, rs1, imm },
                1 if hi6 == 0x00 => Insn::Slli { rd, rs1, shamt: shamt6 },
                5 if hi6 == 0x00 => Insn::Srli { rd, rs1, shamt: shamt6 },
                5 if hi6 == 0x10 => Insn::Srai { rd, rs1, shamt: shamt6 },
                _ => Insn::Illegal,
            }
        }
        0x1B => {
            let imm = imm_i(insn);
            let shamt5 = rs2;
            match funct3 {
                0 => Insn::Addiw { rd, rs1, imm },
                1 if funct7 == 0x00 => Insn::Slliw { rd, rs1, shamt: shamt5 },
                5 if funct7 == 0x00 => Insn::Srliw { rd, rs1, shamt: shamt5 },
                5 if funct7 == 0x20 => Insn::Sraiw { rd, rs1, shamt: shamt5 },
                _ => Insn::Illegal,
            }
        }
        0x33 => match (funct7, funct3) {
            (0x00, 0) => Insn::Add { rd, rs1, rs2 },
            (0x20, 0) => Insn::Sub { rd, rs1, rs2 },
            (0x00, 1) => Insn::Sll { rd, rs1, rs2 },
            (0x00, 2) => Insn::Slt { rd, rs1, rs2 },
            (0x00, 3) => Insn::Sltu { rd, rs1, rs2 },
            (0x00, 4) => Insn::Xor { rd, rs1, rs2 },
            (0x00, 5) => Insn::Srl { rd, rs1, rs2 },
            (0x20, 5) => Insn::Sra { rd, rs1, rs2 },
            (0x00, 6) => Insn::Or { rd, rs1, rs2 },
            (0x00, 7) => Insn::And { rd, rs1, rs2 },
            (0x01, 0) => Insn::Mul { rd, rs1, rs2 },
            (0x01, 1) => Insn::Mulh { rd, rs1, rs2 },
            (0x01, 2) => Insn::Mulhsu { rd, rs1, rs2 },
            (0x01, 3) => Insn::Mulhu { rd, rs1, rs2 },
            (0x01, 4) => Insn::Div { rd, rs1, rs2 },
            (0x01, 5) => Insn::Divu { rd, rs1, rs2 },
            (0x01, 6) => Insn::Rem { rd, rs1, rs2 },
            (0x01, 7) => Insn::Remu { rd, rs1, rs2 },
            _ => Insn::Illegal,
        },
        0x3B => match (funct7, funct3) {
            (0x00, 0) => Insn::Addw { rd, rs1, rs2 },
            (0x20, 0) => Insn::Subw { rd, rs1, rs2 },
            (0x00, 1) => Insn::Sllw { rd, rs1, rs2 },
            (0x00, 5) => Insn::Srlw { rd, rs1, rs2 },
            (0x20, 5) => Insn::Sraw { rd, rs1, rs2 },
            (0x01, 0) => Insn::Mulw { rd, rs1, rs2 },
            (0x01, 4) => Insn::Divw { rd, rs1, rs2 },
            (0x01, 5) => Insn::Divuw { rd, rs1, rs2 },
            (0x01, 6) => Insn::Remw { rd, rs1, rs2 },
            (0x01, 7) => Insn::Remuw { rd, rs1, rs2 },
            _ => Insn::Illegal,
        },
        0x0F => match funct3 {
            0 => Insn::Fence,
            1 => Insn::FenceI,
            _ => Insn::Illegal,
        },
        0x73 => {
            let csr = ((insn >> 20) & 0xFFF) as u16;
            match funct3 {
                0 => match insn {
                    0x0000_0073 => Insn::Ecall,
                    0x0010_0073 => Insn::Ebreak,
                    0x1020_0073 => Insn::Sret,
                    0x3020_0073 => Insn::Mret,
                    0x1050_0073 => Insn::Wfi,
                    _ if funct7 == 0x09 && rd == 0 => Insn::SfenceVma { rs1, rs2 },
                    _ => Insn::Illegal,
                },
                1 => Insn::Csrrw { rd, rs1, csr },
                2 => Insn::Csrrs { rd, rs1, csr },
                3 => Insn::Csrrc { rd, rs1, csr },
                5 => Insn::Csrrwi { rd, uimm: rs1, csr },
                6 => Insn::Csrrsi { rd, uimm: rs1, csr },
                7 => Insn::Csrrci { rd, uimm: rs1, csr },
                _ => Insn::Illegal,
            }
        }
        0x2F => {
            let funct5 = funct7 >> 2;
            match (funct3, funct5) {
                (2, 0x02) if rs2 == 0 => Insn::LrW { rd, rs1 },
                (3, 0x02) if rs2 == 0 => Insn::LrD { rd, rs1 },
                (2, 0x03) => Insn::ScW { rd, rs1, rs2 },
                (3, 0x03) => Insn::ScD { rd, rs1, rs2 },
                (2, f5) => match decode_amo_op(f5) {
                    Some(op) => Insn::AmoW { op, rd, rs1, rs2 },
                    None => Insn::Illegal,
                },
                (3, f5) => match decode_amo_op(f5) {
                    Some(op) => Insn::AmoD { op, rd, rs1, rs2 },
                    None => Insn::Illegal,
                },
                _ => Insn::Illegal,
            }
        }
        0x07 => {
            let imm = imm_i(insn);
            match funct3 {
                2 => Insn::Flw { rd, rs1, imm },
                3 => Insn::Fld { rd, rs1, imm },
                _ => Insn::Illegal,
            }
        }
        0x27 => {
            let imm = imm_s(insn);
            match funct3 {
                2 => Insn::Fsw { rs1, rs2, imm },
                3 => Insn::Fsd { rs1, rs2, imm },
                _ => Insn::Illegal,
            }
        }
        0x43 | 0x47 | 0x4B | 0x4F => {
            let fmt = (insn >> 25) & 0x3;
            let w = match fmt {
                0 => FpWidth::Single,
                1 => FpWidth::Double,
                _ => return Insn::Illegal,
            };
            let rs3 = ((insn >> 27) & 0x1F) as u8;
            let rm = funct3 as u8;
            match opcode {
                0x43 => Insn::Fmadd { w, rd, rs1, rs2, rs3, rm },
                0x47 => Insn::Fmsub { w, rd, rs1, rs2, rs3, rm },
                0x4B => Insn::Fnmsub { w, rd, rs1, rs2, rs3, rm },
                0x4F => Insn::Fnmadd { w, rd, rs1, rs2, rs3, rm },
                _ => unreachable!(),
            }
        }
        0x53 => {
            let rm = funct3 as u8;
            match funct7 {
                0x00 => Insn::Fadd { w: FpWidth::Single, rd, rs1, rs2, rm },
                0x01 => Insn::Fadd { w: FpWidth::Double, rd, rs1, rs2, rm },
                0x04 => Insn::Fsub { w: FpWidth::Single, rd, rs1, rs2, rm },
                0x05 => Insn::Fsub { w: FpWidth::Double, rd, rs1, rs2, rm },
                0x08 => Insn::Fmul { w: FpWidth::Single, rd, rs1, rs2, rm },
                0x09 => Insn::Fmul { w: FpWidth::Double, rd, rs1, rs2, rm },
                0x0C => Insn::Fdiv { w: FpWidth::Single, rd, rs1, rs2, rm },
                0x0D => Insn::Fdiv { w: FpWidth::Double, rd, rs1, rs2, rm },
                0x2C if rs2 == 0 => Insn::Fsqrt { w: FpWidth::Single, rd, rs1, rm },
                0x2D if rs2 == 0 => Insn::Fsqrt { w: FpWidth::Double, rd, rs1, rm },
                0x10 => match funct3 {
                    0 => Insn::Fsgnj { w: FpWidth::Single, rd, rs1, rs2 },
                    1 => Insn::Fsgnjn { w: FpWidth::Single, rd, rs1, rs2 },
                    2 => Insn::Fsgnjx { w: FpWidth::Single, rd, rs1, rs2 },
                    _ => Insn::Illegal,
                },
                0x11 => match funct3 {
                    0 => Insn::Fsgnj { w: FpWidth::Double, rd, rs1, rs2 },
                    1 => Insn::Fsgnjn { w: FpWidth::Double, rd, rs1, rs2 },
                    2 => Insn::Fsgnjx { w: FpWidth::Double, rd, rs1, rs2 },
                    _ => Insn::Illegal,
                },
                0x14 => match funct3 {
                    0 => Insn::Fmin { w: FpWidth::Single, rd, rs1, rs2 },
                    1 => Insn::Fmax { w: FpWidth::Single, rd, rs1, rs2 },
                    _ => Insn::Illegal,
                },
                0x15 => match funct3 {
                    0 => Insn::Fmin { w: FpWidth::Double, rd, rs1, rs2 },
                    1 => Insn::Fmax { w: FpWidth::Double, rd, rs1, rs2 },
                    _ => Insn::Illegal,
                },
                0x20 if rs2 == 1 => Insn::FcvtSD { rd, rs1, rm },
                0x21 if rs2 == 0 => Insn::FcvtDS { rd, rs1, rm },
                0x50 => match funct3 {
                    0 => Insn::Fle { w: FpWidth::Single, rd, rs1, rs2 },
                    1 => Insn::Flt { w: FpWidth::Single, rd, rs1, rs2 },
                    2 => Insn::Feq { w: FpWidth::Single, rd, rs1, rs2 },
                    _ => Insn::Illegal,
                },
                0x51 => match funct3 {
                    0 => Insn::Fle { w: FpWidth::Double, rd, rs1, rs2 },
                    1 => Insn::Flt { w: FpWidth::Double, rd, rs1, rs2 },
                    2 => Insn::Feq { w: FpWidth::Double, rd, rs1, rs2 },
                    _ => Insn::Illegal,
                },
                0x60 => match decode_fp_int_kind(rs2) {
                    Some(kind) => Insn::FcvtToInt { w: FpWidth::Single, kind, rd, rs1, rm },
                    None => Insn::Illegal,
                },
                0x61 => match decode_fp_int_kind(rs2) {
                    Some(kind) => Insn::FcvtToInt { w: FpWidth::Double, kind, rd, rs1, rm },
                    None => Insn::Illegal,
                },
                0x68 => match decode_fp_int_kind(rs2) {
                    Some(kind) => Insn::FcvtFromInt { w: FpWidth::Single, kind, rd, rs1, rm },
                    None => Insn::Illegal,
                },
                0x69 => match decode_fp_int_kind(rs2) {
                    Some(kind) => Insn::FcvtFromInt { w: FpWidth::Double, kind, rd, rs1, rm },
                    None => Insn::Illegal,
                },
                0x70 if rs2 == 0 => match funct3 {
                    0 => Insn::FmvXW { rd, rs1 },
                    1 => Insn::Fclass { w: FpWidth::Single, rd, rs1 },
                    _ => Insn::Illegal,
                },
                0x71 if rs2 == 0 => match funct3 {
                    0 => Insn::FmvXD { rd, rs1 },
                    1 => Insn::Fclass { w: FpWidth::Double, rd, rs1 },
                    _ => Insn::Illegal,
                },
                0x78 if rs2 == 0 && funct3 == 0 => Insn::FmvWX { rd, rs1 },
                0x79 if rs2 == 0 && funct3 == 0 => Insn::FmvDX { rd, rs1 },
                _ => Insn::Illegal,
            }
        }
        _ => Insn::Illegal,
    }
}

#[inline]
fn decode_amo_op(funct5: u32) -> Option<AmoOp> {
    match funct5 {
        0x01 => Some(AmoOp::Swap),
        0x00 => Some(AmoOp::Add),
        0x04 => Some(AmoOp::Xor),
        0x0C => Some(AmoOp::And),
        0x08 => Some(AmoOp::Or),
        0x10 => Some(AmoOp::Min),
        0x14 => Some(AmoOp::Max),
        0x18 => Some(AmoOp::Minu),
        0x1C => Some(AmoOp::Maxu),
        _ => None,
    }
}

#[inline]
fn decode_fp_int_kind(rs2: u8) -> Option<FpIntKind> {
    match rs2 {
        0 => Some(FpIntKind::W),
        1 => Some(FpIntKind::Wu),
        2 => Some(FpIntKind::L),
        3 => Some(FpIntKind::Lu),
        _ => None,
    }
}

// ============================================================================
// RV64C (16-bit Compressed) -> 32-bit Instruction Expander
// ============================================================================

#[inline]
fn sign_ext(val: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((val << shift) as i32) >> shift
}

#[inline]
fn enc_r(opcode: u32, rd: u32, funct3: u32, rs1: u32, rs2: u32, funct7: u32) -> u32 {
    opcode | (rd << 7) | (funct3 << 12) | (rs1 << 15) | (rs2 << 20) | (funct7 << 25)
}

#[inline]
fn enc_i(opcode: u32, rd: u32, funct3: u32, rs1: u32, imm: i32) -> u32 {
    opcode | (rd << 7) | (funct3 << 12) | (rs1 << 15) | (((imm as u32) & 0xFFF) << 20)
}

#[inline]
fn enc_s(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let u = imm as u32;
    opcode
        | ((u & 0x1F) << 7)
        | (funct3 << 12)
        | (rs1 << 15)
        | (rs2 << 20)
        | (((u >> 5) & 0x7F) << 25)
}

#[inline]
fn enc_b(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let u = imm as u32;
    opcode
        | (((u >> 11) & 1) << 7)
        | (((u >> 1) & 0xF) << 8)
        | (funct3 << 12)
        | (rs1 << 15)
        | (rs2 << 20)
        | (((u >> 5) & 0x3F) << 25)
        | (((u >> 12) & 1) << 31)
}

#[inline]
fn enc_u(opcode: u32, rd: u32, imm_shifted: i32) -> u32 {
    opcode | (rd << 7) | ((imm_shifted as u32) & 0xFFFF_F000)
}

#[inline]
fn enc_j(opcode: u32, rd: u32, imm: i32) -> u32 {
    let u = imm as u32;
    opcode
        | (rd << 7)
        | (((u >> 12) & 0xFF) << 12)
        | (((u >> 11) & 1) << 20)
        | (((u >> 1) & 0x3FF) << 21)
        | (((u >> 20) & 1) << 31)
}

/// Expands a 16-bit RV64C compressed instruction into its equivalent 32-bit RV64IMAFD encoding.
///
/// Returns `None` if the 16-bit encoding is reserved or illegal.
pub fn expand_rvc(insn: u16) -> Option<u32> {
    if insn == 0 {
        return None;
    }
    let c = insn as u32;
    let op = c & 0x3;
    let funct3 = (c >> 13) & 0x7;

    match op {
        // Quadrant 0
        0b00 => {
            let rd_p = 8 + ((c >> 2) & 0x7);
            let rs1_p = 8 + ((c >> 7) & 0x7);
            match funct3 {
                // C.ADDI4SPN
                0b000 => {
                    let nzuimm = (((c >> 11) & 0x3) << 4)
                        | (((c >> 7) & 0xF) << 6)
                        | (((c >> 6) & 0x1) << 2)
                        | (((c >> 5) & 0x1) << 3);
                    if nzuimm == 0 {
                        return None;
                    }
                    Some(enc_i(0x13, rd_p, 0, 2, nzuimm as i32))
                }
                // C.FLD (RV64DC)
                0b001 => {
                    let uimm = (((c >> 10) & 0x7) << 3) | (((c >> 5) & 0x3) << 6);
                    Some(enc_i(0x07, rd_p, 3, rs1_p, uimm as i32))
                }
                // C.LW
                0b010 => {
                    let uimm = (((c >> 10) & 0x7) << 3)
                        | (((c >> 6) & 0x1) << 2)
                        | (((c >> 5) & 0x1) << 6);
                    Some(enc_i(0x03, rd_p, 2, rs1_p, uimm as i32))
                }
                // C.LD (RV64C)
                0b011 => {
                    let uimm = (((c >> 10) & 0x7) << 3) | (((c >> 5) & 0x3) << 6);
                    Some(enc_i(0x03, rd_p, 3, rs1_p, uimm as i32))
                }
                // C.FSD (RV64DC)
                0b101 => {
                    let uimm = (((c >> 10) & 0x7) << 3) | (((c >> 5) & 0x3) << 6);
                    Some(enc_s(0x27, 3, rs1_p, rd_p, uimm as i32))
                }
                // C.SW
                0b110 => {
                    let uimm = (((c >> 10) & 0x7) << 3)
                        | (((c >> 6) & 0x1) << 2)
                        | (((c >> 5) & 0x1) << 6);
                    Some(enc_s(0x23, 2, rs1_p, rd_p, uimm as i32))
                }
                // C.SD (RV64C)
                0b111 => {
                    let uimm = (((c >> 10) & 0x7) << 3) | (((c >> 5) & 0x3) << 6);
                    Some(enc_s(0x23, 3, rs1_p, rd_p, uimm as i32))
                }
                _ => None,
            }
        }

        // Quadrant 1
        0b01 => {
            let rd = (c >> 7) & 0x1F;
            let imm6 = sign_ext((((c >> 12) & 0x1) << 5) | ((c >> 2) & 0x1F), 6);
            match funct3 {
                // C.NOP / C.ADDI
                0b000 => Some(enc_i(0x13, rd, 0, rd, imm6)),
                // C.ADDIW (RV64C; rd == 0 is reserved)
                0b001 => {
                    if rd == 0 {
                        return None;
                    }
                    Some(enc_i(0x1B, rd, 0, rd, imm6))
                }
                // C.LI
                0b010 => Some(enc_i(0x13, rd, 0, 0, imm6)),
                // C.ADDI16SP (rd == 2) / C.LUI (rd != 2)
                0b011 => {
                    if rd == 2 {
                        let raw = (((c >> 12) & 0x1) << 9)
                            | (((c >> 6) & 0x1) << 4)
                            | (((c >> 5) & 0x1) << 6)
                            | (((c >> 3) & 0x3) << 7)
                            | (((c >> 2) & 0x1) << 5);
                        if raw == 0 {
                            return None;
                        }
                        let imm = sign_ext(raw, 10);
                        Some(enc_i(0x13, 2, 0, 2, imm))
                    } else {
                        let raw = (((c >> 12) & 0x1) << 5) | ((c >> 2) & 0x1F);
                        if raw == 0 {
                            return None;
                        }
                        let imm_shifted = sign_ext(raw, 6) << 12;
                        Some(enc_u(0x37, rd, imm_shifted))
                    }
                }
                // C.SRLI / C.SRAI / C.ANDI / C.SUB / C.XOR / C.OR / C.AND / C.SUBW / C.ADDW
                0b100 => {
                    let sub = (c >> 10) & 0x3;
                    let rd_p = 8 + ((c >> 7) & 0x7);
                    let shamt = (((c >> 12) & 0x1) << 5) | ((c >> 2) & 0x1F);
                    match sub {
                        0b00 => Some(enc_i(0x13, rd_p, 5, rd_p, shamt as i32)),
                        0b01 => Some(enc_i(0x13, rd_p, 5, rd_p, (shamt | 0x400) as i32)),
                        0b10 => Some(enc_i(0x13, rd_p, 7, rd_p, sign_ext(shamt, 6))),
                        0b11 => {
                            let bit12 = (c >> 12) & 0x1;
                            let op2 = (c >> 5) & 0x3;
                            let rs2_p = 8 + ((c >> 2) & 0x7);
                            match (bit12, op2) {
                                (0, 0b00) => Some(enc_r(0x33, rd_p, 0, rd_p, rs2_p, 0x20)), // SUB
                                (0, 0b01) => Some(enc_r(0x33, rd_p, 4, rd_p, rs2_p, 0x00)), // XOR
                                (0, 0b10) => Some(enc_r(0x33, rd_p, 6, rd_p, rs2_p, 0x00)), // OR
                                (0, 0b11) => Some(enc_r(0x33, rd_p, 7, rd_p, rs2_p, 0x00)), // AND
                                (1, 0b00) => Some(enc_r(0x3B, rd_p, 0, rd_p, rs2_p, 0x20)), // SUBW
                                (1, 0b01) => Some(enc_r(0x3B, rd_p, 0, rd_p, rs2_p, 0x00)), // ADDW
                                _ => None,
                            }
                        }
                        _ => None,
                    }
                }
                // C.J
                0b101 => {
                    let raw = (((c >> 12) & 0x1) << 11)
                        | (((c >> 11) & 0x1) << 4)
                        | (((c >> 9) & 0x3) << 8)
                        | (((c >> 8) & 0x1) << 10)
                        | (((c >> 7) & 0x1) << 6)
                        | (((c >> 6) & 0x1) << 7)
                        | (((c >> 3) & 0x7) << 1)
                        | (((c >> 2) & 0x1) << 5);
                    let imm = sign_ext(raw, 12);
                    Some(enc_j(0x6F, 0, imm))
                }
                // C.BEQZ / C.BNEZ
                0b110 | 0b111 => {
                    let rs1_p = 8 + ((c >> 7) & 0x7);
                    let raw = (((c >> 12) & 0x1) << 8)
                        | (((c >> 10) & 0x3) << 3)
                        | (((c >> 5) & 0x3) << 6)
                        | (((c >> 3) & 0x3) << 1)
                        | (((c >> 2) & 0x1) << 5);
                    let imm = sign_ext(raw, 9);
                    let b_funct3 = if funct3 == 0b110 { 0 } else { 1 };
                    Some(enc_b(0x63, b_funct3, rs1_p, 0, imm))
                }
                _ => None,
            }
        }

        // Quadrant 2
        0b10 => {
            let rd = (c >> 7) & 0x1F;
            let rs2 = (c >> 2) & 0x1F;
            match funct3 {
                // C.SLLI
                0b000 => {
                    let shamt = (((c >> 12) & 0x1) << 5) | rs2;
                    Some(enc_i(0x13, rd, 1, rd, shamt as i32))
                }
                // C.FLDSP (RV64DC)
                0b001 => {
                    let uimm = (((c >> 12) & 0x1) << 5)
                        | (((c >> 5) & 0x3) << 3)
                        | (((c >> 2) & 0x7) << 6);
                    Some(enc_i(0x07, rd, 3, 2, uimm as i32))
                }
                // C.LWSP (rd == 0 reserved)
                0b010 => {
                    if rd == 0 {
                        return None;
                    }
                    let uimm = (((c >> 12) & 0x1) << 5)
                        | (((c >> 4) & 0x7) << 2)
                        | (((c >> 2) & 0x3) << 6);
                    Some(enc_i(0x03, rd, 2, 2, uimm as i32))
                }
                // C.LDSP (RV64C; rd == 0 reserved)
                0b011 => {
                    if rd == 0 {
                        return None;
                    }
                    let uimm = (((c >> 12) & 0x1) << 5)
                        | (((c >> 5) & 0x3) << 3)
                        | (((c >> 2) & 0x7) << 6);
                    Some(enc_i(0x03, rd, 3, 2, uimm as i32))
                }
                // C.JR / C.MV / C.EBREAK / C.JALR / C.ADD
                0b100 => {
                    let bit12 = (c >> 12) & 0x1;
                    match (bit12, rd, rs2) {
                        (0, 0, 0) => None,                                 // Reserved
                        (0, _, 0) => Some(enc_i(0x67, 0, 0, rd, 0)),       // C.JR
                        (0, _, _) => Some(enc_r(0x33, rd, 0, 0, rs2, 0)),  // C.MV
                        (1, 0, 0) => Some(0x0010_0073),                    // C.EBREAK
                        (1, _, 0) => Some(enc_i(0x67, 1, 0, rd, 0)),       // C.JALR
                        (1, _, _) => Some(enc_r(0x33, rd, 0, rd, rs2, 0)), // C.ADD
                        _ => None,
                    }
                }
                // C.FSDSP (RV64DC)
                0b101 => {
                    let uimm = (((c >> 10) & 0x7) << 3) | (((c >> 7) & 0x7) << 6);
                    Some(enc_s(0x27, 3, 2, rs2, uimm as i32))
                }
                // C.SWSP
                0b110 => {
                    let uimm = (((c >> 9) & 0xF) << 2) | (((c >> 7) & 0x3) << 6);
                    Some(enc_s(0x23, 2, 2, rs2, uimm as i32))
                }
                // C.SDSP (RV64C)
                0b111 => {
                    let uimm = (((c >> 10) & 0x7) << 3) | (((c >> 7) & 0x7) << 6);
                    Some(enc_s(0x23, 3, 2, rs2, uimm as i32))
                }
                _ => None,
            }
        }

        _ => None,
    }
}
