use std::fs::File;
use std::io::Read;
use std::path::Path;

use rill_bridge_api::{Architecture, BridgeError, BridgeResult, ExecutableKind};

const DOS_MAGIC: &[u8; 2] = b"MZ";
const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";

const COFF_MACHINE_I386: u16 = 0x014c;
const COFF_MACHINE_ARM: u16 = 0x01c0;
const COFF_MACHINE_THUMB: u16 = 0x01c2;
const COFF_MACHINE_ARMNT: u16 = 0x01c4;
const COFF_MACHINE_AMD64: u16 = 0x8664;
const COFF_MACHINE_ARM64: u16 = 0xaa64;

const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
const IMAGE_FILE_DLL: u16 = 0x2000;

const OPT_MAGIC_PE32: u16 = 0x010b;
const OPT_MAGIC_PE32_PLUS: u16 = 0x020b;

const MAX_HEADER_READ: usize = 64 * 1024;

/// Parsed metadata extracted directly from a Windows PE/COFF executable header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeInfo {
    pub kind: ExecutableKind,
    pub architecture: Architecture,
    pub machine: u16,
    pub number_of_sections: u16,
    pub characteristics: u16,
    pub is_executable: bool,
    pub is_dll: bool,
    pub is_64bit: bool,
    pub subsystem_id: Option<u16>,
    pub subsystem: Option<&'static str>,
    pub entry_point_rva: Option<u32>,
    pub linker_version: Option<String>,
    pub file_size: u64,
}

/// Fast check returning `true` when the file starts with the DOS `MZ` signature.
pub fn has_mz_magic(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).is_ok() && &magic == DOS_MAGIC
}

/// Reads and validates actual PE headers from `path`.
pub fn parse_pe_file(path: &Path) -> BridgeResult<PeInfo> {
    let file = File::open(path)
        .map_err(|e| BridgeError::io(format!("opening executable {}", path.display()), e))?;
    let meta = file
        .metadata()
        .map_err(|e| BridgeError::io(format!("reading metadata for {}", path.display()), e))?;
    if !meta.is_file() {
        return Err(BridgeError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path is not a regular file".to_owned(),
        });
    }

    let file_size = meta.len();
    let read_len = file_size.min(MAX_HEADER_READ as u64) as usize;
    let mut buf = Vec::with_capacity(read_len);
    file.take(read_len as u64)
        .read_to_end(&mut buf)
        .map_err(|e| BridgeError::io(format!("reading headers from {}", path.display()), e))?;

    parse_pe_bytes(&buf, file_size, path)
}

/// Parses PE/COFF headers from an in-memory buffer with strict bounds checks.
pub fn parse_pe_bytes(bytes: &[u8], file_size: u64, path: &Path) -> BridgeResult<PeInfo> {
    let invalid = |reason: String| BridgeError::InvalidExecutable {
        path: path.to_path_buf(),
        reason,
    };

    if bytes.len() < 64 {
        return Err(invalid(
            "file is too small to contain a valid DOS header".to_owned(),
        ));
    }
    if &bytes[0..2] != DOS_MAGIC {
        return Err(invalid("missing DOS 'MZ' magic bytes".to_owned()));
    }

    let pe_offset = read_u32_le(bytes, 0x3c)? as usize;
    let pe_sig_end = pe_offset
        .checked_add(4)
        .ok_or_else(|| invalid("PE header offset overflow".to_owned()))?;
    if pe_sig_end > bytes.len() {
        return Err(invalid(format!(
            "PE header offset 0x{pe_offset:x} is out of bounds"
        )));
    }
    if &bytes[pe_offset..pe_sig_end] != PE_SIGNATURE {
        return Err(invalid(
            "missing 'PE\\0\\0' signature (file may be a DOS stub or non-PE MZ file)".to_owned(),
        ));
    }

    let coff_offset = pe_sig_end;
    let coff_end = coff_offset
        .checked_add(20)
        .ok_or_else(|| invalid("COFF header offset overflow".to_owned()))?;
    if coff_end > bytes.len() {
        return Err(invalid("truncated COFF header".to_owned()));
    }

    let machine = read_u16_le(bytes, coff_offset)?;
    let number_of_sections = read_u16_le(bytes, coff_offset + 2)?;
    let optional_header_size = read_u16_le(bytes, coff_offset + 16)? as usize;
    let characteristics = read_u16_le(bytes, coff_offset + 18)?;

    let architecture = match machine {
        COFF_MACHINE_I386 => Architecture::X86,
        COFF_MACHINE_AMD64 => Architecture::X86_64,
        COFF_MACHINE_ARM | COFF_MACHINE_THUMB | COFF_MACHINE_ARMNT => Architecture::Arm,
        COFF_MACHINE_ARM64 => Architecture::Arm64,
        _ => Architecture::Unknown,
    };

    let opt_offset = coff_end;
    let opt_end = opt_offset
        .checked_add(optional_header_size)
        .ok_or_else(|| invalid("optional header size overflow".to_owned()))?;
    if optional_header_size < 2 || opt_end > bytes.len() {
        return Err(invalid(
            "missing or truncated PE optional header".to_owned(),
        ));
    }

    let opt_magic = read_u16_le(bytes, opt_offset)?;
    let (kind, is_64bit) = match opt_magic {
        OPT_MAGIC_PE32 => (ExecutableKind::WindowsPe32, false),
        OPT_MAGIC_PE32_PLUS => (ExecutableKind::WindowsPe32Plus, true),
        other => {
            return Err(invalid(format!(
                "unrecognized PE optional header magic: 0x{other:04x}"
            )));
        }
    };

    let linker_version = if optional_header_size >= 4 {
        Some(format!(
            "{}.{}",
            bytes[opt_offset + 2],
            bytes[opt_offset + 3]
        ))
    } else {
        None
    };

    let entry_point_rva = if optional_header_size >= 20 {
        Some(read_u32_le(bytes, opt_offset + 16)?)
    } else {
        None
    };

    // Subsystem field sits at offset 68 in both PE32 and PE32+ optional headers.
    let subsystem_id = if optional_header_size >= 70 {
        Some(read_u16_le(bytes, opt_offset + 68)?)
    } else {
        None
    };

    let subsystem = subsystem_id.map(subsystem_name);

    Ok(PeInfo {
        kind,
        architecture,
        machine,
        number_of_sections,
        characteristics,
        is_executable: characteristics & IMAGE_FILE_EXECUTABLE_IMAGE != 0,
        is_dll: characteristics & IMAGE_FILE_DLL != 0,
        is_64bit,
        subsystem_id,
        subsystem,
        entry_point_rva,
        linker_version,
        file_size,
    })
}

fn subsystem_name(id: u16) -> &'static str {
    match id {
        1 => "native",
        2 => "windows_gui",
        3 => "windows_cui",
        5 => "os2_cui",
        7 => "posix_cui",
        9 => "windows_ce_gui",
        10 => "efi_application",
        11 => "efi_boot_service_driver",
        12 => "efi_runtime_driver",
        13 => "efi_rom",
        14 => "xbox",
        16 => "windows_boot_application",
        _ => "unknown",
    }
}

fn read_u16_le(bytes: &[u8], offset: usize) -> BridgeResult<u16> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| BridgeError::Internal {
            message: format!("unexpected EOF reading u16 at offset {offset}"),
        })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> BridgeResult<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| BridgeError::Internal {
            message: format!("unexpected EOF reading u32 at offset {offset}"),
        })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Builds an original minimal valid PE32 or PE32+ executable image for testing.
/// Contains real DOS, PE signature, COFF, and Optional headers.
pub fn build_minimal_pe_bytes(
    machine: u16,
    is_64bit: bool,
    subsystem: u16,
    is_dll: bool,
) -> Vec<u8> {
    let pe_offset: usize = 0x40;
    let opt_size: usize = if is_64bit { 112 } else { 96 };
    let total_size = pe_offset + 4 + 20 + opt_size;
    let mut buf = vec![0u8; total_size];

    // DOS header
    buf[0..2].copy_from_slice(DOS_MAGIC);
    buf[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());

    // PE signature
    buf[pe_offset..pe_offset + 4].copy_from_slice(PE_SIGNATURE);

    // COFF header
    let coff = pe_offset + 4;
    buf[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    buf[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
    let mut chars = IMAGE_FILE_EXECUTABLE_IMAGE;
    if is_dll {
        chars |= IMAGE_FILE_DLL;
    }
    buf[coff + 18..coff + 20].copy_from_slice(&chars.to_le_bytes());

    // Optional header
    let opt = coff + 20;
    let magic = if is_64bit {
        OPT_MAGIC_PE32_PLUS
    } else {
        OPT_MAGIC_PE32
    };
    buf[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
    buf[opt + 2] = 14; // MajorLinkerVersion
    buf[opt + 3] = 0; // MinorLinkerVersion
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    buf[opt + 68..opt + 70].copy_from_slice(&subsystem.to_le_bytes());

    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pe32_plus_x64_gui() {
        let bytes = build_minimal_pe_bytes(COFF_MACHINE_AMD64, true, 2, false);
        let info = parse_pe_bytes(&bytes, bytes.len() as u64, Path::new("app64.exe")).unwrap();
        assert_eq!(info.kind, ExecutableKind::WindowsPe32Plus);
        assert_eq!(info.architecture, Architecture::X86_64);
        assert!(info.is_64bit);
        assert!(info.is_executable);
        assert!(!info.is_dll);
        assert_eq!(info.subsystem, Some("windows_gui"));
        assert_eq!(info.entry_point_rva, Some(0x1000));
    }

    #[test]
    fn parses_pe32_x86_cui_dll() {
        let bytes = build_minimal_pe_bytes(COFF_MACHINE_I386, false, 3, true);
        let info = parse_pe_bytes(&bytes, bytes.len() as u64, Path::new("lib32.dll")).unwrap();
        assert_eq!(info.kind, ExecutableKind::WindowsPe32);
        assert_eq!(info.architecture, Architecture::X86);
        assert!(!info.is_64bit);
        assert!(info.is_dll);
        assert_eq!(info.subsystem, Some("windows_cui"));
    }

    #[test]
    fn rejects_elf_and_truncated_files() {
        let elf = b"\x7fELF\x02\x01\x01\x00".repeat(16);
        assert!(parse_pe_bytes(&elf, elf.len() as u64, Path::new("linux.bin")).is_err());
        assert!(parse_pe_bytes(b"MZ", 2, Path::new("tiny.exe")).is_err());
    }
}
