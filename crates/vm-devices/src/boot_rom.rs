//! QEMU `virt`-compatible Boot ROM loaded at physical address `0x0000_1000`.
//!
//! Reset vector sequence executed at `0x0000_1000`:
//! ```asm
//! 0x00: auipc t0, 0           # t0 = 0x1000 (current PC)
//! 0x04: csrr  a0, mhartid     # a0 = hart ID (0)
//! 0x08: ld    a1, 0x28(t0)    # a1 = dtb_addr (64-bit physical address of FDT)
//! 0x0c: ld    t1, 0x20(t0)    # t1 = start_addr (e.g. 0x8000_0000 OpenSBI entry)
//! 0x10: jr    t1              # jump to start_addr
//! ...   zero padding to 0x20
//! 0x20: .dword start_addr
//! 0x28: .dword dtb_addr
//! ```

/// Byte offset of the 64-bit `start_addr` entry within the Boot ROM.
pub const BOOT_ROM_START_ADDR_OFFSET: usize = 0x20;
/// Byte offset of the 64-bit `dtb_addr` entry within the Boot ROM.
pub const BOOT_ROM_DTB_ADDR_OFFSET: usize = 0x28;
/// Total size in bytes of the generated Boot ROM image.
pub const BOOT_ROM_IMAGE_SIZE: usize = 0x30;

/// RV64I/Zicsr reset vector instruction words.
pub const RESET_VECTOR_INSNS: [u32; 5] = [
    0x0000_0297, // auipc t0, 0
    0xf140_2573, // csrr  a0, mhartid
    0x0282_b583, // ld    a1, 0x28(t0)
    0x0202_b303, // ld    t1, 0x20(t0)
    0x0003_0067, // jr    t1
];

/// Builds a QEMU `virt`-style Boot ROM image for loading at `0x0000_1000`.
///
/// The reset vector sets `a0 = mhartid`, loads `a1 = dtb_addr`, and jumps to `start_addr`.
pub fn build_boot_rom(start_addr: u64, dtb_addr: u64) -> Vec<u8> {
    let mut rom = Vec::with_capacity(BOOT_ROM_IMAGE_SIZE);

    for &insn in &RESET_VECTOR_INSNS {
        rom.extend_from_slice(&insn.to_le_bytes());
    }

    // Zero-pad up to offset 0x20.
    rom.resize(BOOT_ROM_START_ADDR_OFFSET, 0);

    // 0x20: 64-bit little-endian start address.
    rom.extend_from_slice(&start_addr.to_le_bytes());
    // 0x28: 64-bit little-endian DTB physical address.
    rom.extend_from_slice(&dtb_addr.to_le_bytes());

    debug_assert_eq!(rom.len(), BOOT_ROM_IMAGE_SIZE);
    rom
}

#[cfg(test)]
mod tests {
    use super::*;
    use rv64_core::{decode_32, memmap, Cpu, Insn, SystemBus};

    #[test]
    fn boot_rom_encodings_and_layout() {
        let start = memmap::DRAM_BASE;
        let dtb = 0x87e0_0000u64;
        let rom = build_boot_rom(start, dtb);

        assert_eq!(rom.len(), BOOT_ROM_IMAGE_SIZE);

        // Verify each instruction word and decode via rv64-core.
        let i0 = u32::from_le_bytes(rom[0x00..0x04].try_into().unwrap());
        let i1 = u32::from_le_bytes(rom[0x04..0x08].try_into().unwrap());
        let i2 = u32::from_le_bytes(rom[0x08..0x0c].try_into().unwrap());
        let i3 = u32::from_le_bytes(rom[0x0c..0x10].try_into().unwrap());
        let i4 = u32::from_le_bytes(rom[0x10..0x14].try_into().unwrap());

        assert_eq!(i0, 0x0000_0297);
        assert_eq!(i1, 0xf140_2573);
        assert_eq!(i2, 0x0282_b583);
        assert_eq!(i3, 0x0202_b303);
        assert_eq!(i4, 0x0003_0067);

        assert_eq!(decode_32(i0, i0, 4).op, Insn::Auipc { rd: 5, imm: 0 });
        assert_eq!(
            decode_32(i1, i1, 4).op,
            Insn::Csrrs {
                rd: 10,
                rs1: 0,
                csr: 0xf14
            }
        );
        assert_eq!(
            decode_32(i2, i2, 4).op,
            Insn::Ld {
                rd: 11,
                rs1: 5,
                imm: 0x28
            }
        );
        assert_eq!(
            decode_32(i3, i3, 4).op,
            Insn::Ld {
                rd: 6,
                rs1: 5,
                imm: 0x20
            }
        );
        assert_eq!(
            decode_32(i4, i4, 4).op,
            Insn::Jalr {
                rd: 0,
                rs1: 6,
                imm: 0
            }
        );

        // Padding region is zeroed.
        assert!(rom[0x14..0x20].iter().all(|&b| b == 0));

        // 64-bit little-endian table entries.
        let stored_start = u64::from_le_bytes(rom[0x20..0x28].try_into().unwrap());
        let stored_dtb = u64::from_le_bytes(rom[0x28..0x30].try_into().unwrap());
        assert_eq!(stored_start, start);
        assert_eq!(stored_dtb, dtb);
    }

    #[test]
    fn boot_rom_executes_on_rv64_cpu() {
        let start = memmap::DRAM_BASE;
        let dtb = memmap::DRAM_BASE + 0x000f_0000;
        let rom = build_boot_rom(start, dtb);

        let mut bus = SystemBus::new(1024 * 1024);
        bus.set_boot_rom(rom).unwrap();

        let mut cpu = Cpu::new(memmap::BOOT_ROM_BASE);
        cpu.x[10] = 0xdead_beef; // a0 should be overwritten with mhartid (0)
        cpu.x[11] = 0x1234_5678; // a1 should be overwritten with dtb

        for _ in 0..5 {
            cpu.step(&mut bus);
        }

        assert_eq!(cpu.pc, start);
        assert_eq!(cpu.x[10], 0);
        assert_eq!(cpu.x[11], dtb);
    }
}
