//! Embeds a standard Windows PE `VS_VERSION_INFO` resource into `isovm.exe`
//! when targeting Windows.
//!
//! Having `CompanyName`, `ProductName`, `OriginalFilename`, and `FileVersion`
//! inside the PE VersionInfo resource allows Windows AppLocker and WDAC /
//! App Control for Business `Publisher` and `FilePublisher` rules to match
//! the signed binary accurately.
//!
//! Implemented in pure Rust (emitting a standard COFF `.rsrc$01`/`.rsrc$02`
//! object file, identical to `cvtres`) so cross-compilation from Linux/macOS
//! and native Windows MSVC builds work without external `rc.exe`/`windres`.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let (machine, reloc_type): (u16, u16) = match target_arch.as_str() {
        "x86_64" => (0x8664, 0x0003),  // IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB
        "x86" => (0x014C, 0x0007),     // IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB
        "aarch64" => (0xAA64, 0x0002), // IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB
        _ => return,
    };

    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.3.0".to_string());
    let (major, minor, patch, build) = parse_version(&pkg_version);
    let version_str = format!("{major}.{minor}.{patch}.{build}");

    let version_info = build_vs_version_info(
        (major, minor, patch, build),
        &[
            ("CompanyName", "IsoVM Project"),
            ("FileDescription", "IsoVM Portable Virtual Machine"),
            ("FileVersion", &version_str),
            ("InternalName", "isovm"),
            ("LegalCopyright", "Copyright (c) IsoVM Project. MIT License."),
            ("OriginalFilename", "isovm.exe"),
            ("ProductName", "IsoVM"),
            ("ProductVersion", &version_str),
        ],
    );

    let coff = build_rsrc_coff(machine, reloc_type, &version_info);
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let obj_path = out_dir.join("isovm_version_info.o");
    fs::write(&obj_path, coff).expect("failed to write Windows resource object");

    println!("cargo:rustc-link-arg-bin=isovm={}", obj_path.display());
}

fn parse_version(v: &str) -> (u16, u16, u16, u16) {
    let base = v.split('-').next().unwrap_or(v);
    let mut parts = base.split('.').map(|p| p.parse::<u16>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    let build = parts.next().unwrap_or(0);
    (major, minor, patch, build)
}

fn utf16le_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn pad4(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn build_string_entry(key: &str, value: &str) -> Vec<u8> {
    let val_utf16 = utf16le_nul(value);
    let w_value_length = (val_utf16.len() / 2) as u16; // in UTF-16 code units incl. NUL
    let mut buf = Vec::new();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    buf.extend_from_slice(&w_value_length.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
    buf.extend_from_slice(&utf16le_nul(key));
    pad4(&mut buf);
    buf.extend_from_slice(&val_utf16);
    let len = buf.len() as u16;
    buf[0..2].copy_from_slice(&len.to_le_bytes());
    buf
}

fn build_string_table(lang_codepage: &str, entries: &[(&str, &str)]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    buf.extend_from_slice(&0u16.to_le_bytes()); // wValueLength = 0
    buf.extend_from_slice(&1u16.to_le_bytes()); // wType = 1
    buf.extend_from_slice(&utf16le_nul(lang_codepage));
    for &(k, v) in entries {
        pad4(&mut buf);
        buf.extend_from_slice(&build_string_entry(k, v));
    }
    let len = buf.len() as u16;
    buf[0..2].copy_from_slice(&len.to_le_bytes());
    buf
}

fn build_string_file_info(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    buf.extend_from_slice(&0u16.to_le_bytes()); // wValueLength = 0
    buf.extend_from_slice(&1u16.to_le_bytes()); // wType = 1
    buf.extend_from_slice(&utf16le_nul("StringFileInfo"));
    pad4(&mut buf);
    buf.extend_from_slice(&build_string_table("040904B0", entries));
    let len = buf.len() as u16;
    buf[0..2].copy_from_slice(&len.to_le_bytes());
    buf
}

fn build_var_file_info() -> Vec<u8> {
    let mut var = Vec::new();
    var.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    var.extend_from_slice(&4u16.to_le_bytes()); // wValueLength = 4 bytes
    var.extend_from_slice(&0u16.to_le_bytes()); // wType = 0 (binary)
    var.extend_from_slice(&utf16le_nul("Translation"));
    pad4(&mut var);
    var.extend_from_slice(&0x0409u16.to_le_bytes()); // US English
    var.extend_from_slice(&0x04B0u16.to_le_bytes()); // Unicode (1200)
    let var_len = var.len() as u16;
    var[0..2].copy_from_slice(&var_len.to_le_bytes());

    let mut vfi = Vec::new();
    vfi.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    vfi.extend_from_slice(&0u16.to_le_bytes()); // wValueLength = 0
    vfi.extend_from_slice(&1u16.to_le_bytes()); // wType = 1
    vfi.extend_from_slice(&utf16le_nul("VarFileInfo"));
    pad4(&mut vfi);
    vfi.extend_from_slice(&var);
    let vfi_len = vfi.len() as u16;
    vfi[0..2].copy_from_slice(&vfi_len.to_le_bytes());
    vfi
}

fn build_vs_version_info(
    ver: (u16, u16, u16, u16),
    strings: &[(&str, &str)],
) -> Vec<u8> {
    let (major, minor, patch, build) = ver;
    let ver_ms = ((major as u32) << 16) | (minor as u32);
    let ver_ls = ((patch as u32) << 16) | (build as u32);

    let mut fixed = Vec::with_capacity(52);
    for word in [
        0xFEEF_04BDu32, // dwSignature
        0x0001_0000,    // dwStrucVersion
        ver_ms,         // dwFileVersionMS
        ver_ls,         // dwFileVersionLS
        ver_ms,         // dwProductVersionMS
        ver_ls,         // dwProductVersionLS
        0x0000_003F,    // dwFileFlagsMask (VS_FFI_FILEFLAGSMASK)
        0x0000_0000,    // dwFileFlags
        0x0004_0004,    // dwFileOS (VOS_NT_WINDOWS32)
        0x0000_0001,    // dwFileType (VFT_APP)
        0x0000_0000,    // dwFileSubtype
        0x0000_0000,    // dwFileDateMS
        0x0000_0000,    // dwFileDateLS
    ] {
        fixed.extend_from_slice(&word.to_le_bytes());
    }
    assert_eq!(fixed.len(), 52);

    let mut buf = Vec::new();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    buf.extend_from_slice(&(fixed.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // wType = 0 (binary fixed info)
    buf.extend_from_slice(&utf16le_nul("VS_VERSION_INFO"));
    pad4(&mut buf);
    buf.extend_from_slice(&fixed);
    pad4(&mut buf);
    buf.extend_from_slice(&build_string_file_info(strings));
    pad4(&mut buf);
    buf.extend_from_slice(&build_var_file_info());

    let len = buf.len() as u16;
    buf[0..2].copy_from_slice(&len.to_le_bytes());
    buf
}

fn push_resource_dir(buf: &mut Vec<u8>, id: u32, offset_to_data: u32) {
    // IMAGE_RESOURCE_DIRECTORY (16 bytes)
    buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    buf.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    buf.extend_from_slice(&0u16.to_le_bytes()); // MajorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // MinorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // NumberOfNamedEntries
    buf.extend_from_slice(&1u16.to_le_bytes()); // NumberOfIdEntries
    // IMAGE_RESOURCE_DIRECTORY_ENTRY (8 bytes)
    buf.extend_from_slice(&id.to_le_bytes());
    buf.extend_from_slice(&offset_to_data.to_le_bytes());
}

fn build_rsrc_coff(machine: u16, reloc_type: u16, version_info: &[u8]) -> Vec<u8> {
    // Section 1: .rsrc$01 — 3-level resource directory + IMAGE_RESOURCE_DATA_ENTRY
    let mut rsrc01 = Vec::with_capacity(88);
    push_resource_dir(&mut rsrc01, 16, 0x8000_0000 | 24); // RT_VERSION (16)
    push_resource_dir(&mut rsrc01, 1, 0x8000_0000 | 48);  // ID 1
    push_resource_dir(&mut rsrc01, 0x0409, 72);           // Lang US English -> data entry
    assert_eq!(rsrc01.len(), 72);
    // IMAGE_RESOURCE_DATA_ENTRY (16 bytes) at offset 72
    rsrc01.extend_from_slice(&0u32.to_le_bytes()); // OffsetToData (relocated to $R000000)
    rsrc01.extend_from_slice(&(version_info.len() as u32).to_le_bytes()); // Size
    rsrc01.extend_from_slice(&0u32.to_le_bytes()); // CodePage
    rsrc01.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    assert_eq!(rsrc01.len(), 88);

    // Section 2: .rsrc$02 — raw VS_VERSION_INFO payload (4-byte aligned)
    let mut rsrc02 = version_info.to_vec();
    pad4(&mut rsrc02);

    // COFF layout:
    //   File Header:      20 bytes
    //   2 Section Hdrs:   80 bytes  (total header size = 100)
    //   .rsrc$01 data:    rsrc01.len()
    //   .rsrc$01 relocs:  10 bytes (1 relocation)
    //   .rsrc$02 data:    rsrc02.len()
    //   Symbol table:     18 bytes (1 symbol: $R000000 -> section 2, offset 0)
    //   String table:     4 bytes
    let rsrc01_off = 100u32;
    let reloc_off = rsrc01_off + rsrc01.len() as u32;
    let rsrc02_off = reloc_off + 10;
    let symtab_off = rsrc02_off + rsrc02.len() as u32;

    let mut out = Vec::with_capacity(symtab_off as usize + 22);

    // COFF File Header (20 bytes)
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes()); // NumberOfSections
    out.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    out.extend_from_slice(&symtab_off.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // NumberOfSymbols
    out.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    out.extend_from_slice(&0u16.to_le_bytes()); // Characteristics

    // Section Header 1: .rsrc$01 (40 bytes)
    out.extend_from_slice(b".rsrc$01");
    out.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
    out.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
    out.extend_from_slice(&(rsrc01.len() as u32).to_le_bytes());
    out.extend_from_slice(&rsrc01_off.to_le_bytes());
    out.extend_from_slice(&reloc_off.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // PointerToLinenumbers
    out.extend_from_slice(&1u16.to_le_bytes()); // NumberOfRelocations
    out.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
    out.extend_from_slice(&0x4000_0040u32.to_le_bytes()); // CNT_INITIALIZED_DATA | MEM_READ

    // Section Header 2: .rsrc$02 (40 bytes)
    out.extend_from_slice(b".rsrc$02");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(rsrc02.len() as u32).to_le_bytes());
    out.extend_from_slice(&rsrc02_off.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x4000_0040u32.to_le_bytes());

    assert_eq!(out.len() as u32, rsrc01_off);
    out.extend_from_slice(&rsrc01);

    // Relocation entry for .rsrc$01 offset 72 -> symbol 0 ($R000000)
    assert_eq!(out.len() as u32, reloc_off);
    out.extend_from_slice(&72u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&reloc_type.to_le_bytes());

    assert_eq!(out.len() as u32, rsrc02_off);
    out.extend_from_slice(&rsrc02);

    // Symbol table: 1 static symbol "$R000000" at section 2 (.rsrc$02), offset 0
    assert_eq!(out.len() as u32, symtab_off);
    out.extend_from_slice(b"$R000000");
    out.extend_from_slice(&0u32.to_le_bytes()); // Value
    out.extend_from_slice(&2i16.to_le_bytes()); // SectionNumber (1-based)
    out.extend_from_slice(&0u16.to_le_bytes()); // Type
    out.push(3); // StorageClass = IMAGE_SYM_CLASS_STATIC
    out.push(0); // NumberOfAuxSymbols

    // Empty COFF string table (4-byte size field = 4)
    out.extend_from_slice(&4u32.to_le_bytes());
    out
}
