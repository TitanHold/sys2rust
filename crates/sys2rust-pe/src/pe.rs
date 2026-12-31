use sys2rust_core::binary::{read_u32_le, read_u64_le};
use sys2rust_core::{Sys2RustError, Sys2RustResult};
use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, Immutable, KnownLayout, Unaligned)]
pub struct DosHeaderRaw {
    pub e_magic: U16,
    pub _pad: [u8; 58],
    pub e_lfanew: U32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, Immutable, KnownLayout, Unaligned)]
pub struct CoffHeaderRaw {
    pub signature: U32,
    pub machine: U16,
    pub number_of_sections: U16,
    pub time_date_stamp: U32,
    pub pointer_to_symbol_table: U32,
    pub number_of_symbols: U32,
    pub size_of_optional_header: U16,
    pub characteristics: U16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, Immutable, KnownLayout, Unaligned)]
pub struct SectionHeaderRaw {
    pub name: [u8; 8],
    pub virtual_size: U32,
    pub virtual_address: U32,
    pub size_of_raw_data: U32,
    pub pointer_to_raw_data: U32,
    pub pointer_to_relocations: U32,
    pub pointer_to_linenumbers: U32,
    pub number_of_relocations: U16,
    pub number_of_linenumbers: U16,
    pub characteristics: U32,
}

pub const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
pub const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
pub const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;
pub const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;

pub const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
pub const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
pub const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;
pub const IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR: usize = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeKind {
    Pe32,
    Pe32Plus,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct CoffHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

#[derive(Debug, Clone)]
pub struct OptionalHeader {
    pub kind: PeKind,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub address_of_entry_point: u32,
    pub image_base: u64,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub data_directories: Vec<DataDirectory>,
}

#[derive(Debug, Clone)]
pub struct SectionHeader {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone)]
pub struct PeFile<'a> {
    pub bytes: &'a [u8],
    pub e_lfanew: usize,
    pub coff: CoffHeader,
    pub optional: OptionalHeader,
    pub sections: Vec<SectionHeader>,
}

impl<'a> PeFile<'a> {
    pub fn parse(bytes: &'a [u8]) -> Sys2RustResult<Self> {
        let (dos, _) = DosHeaderRaw::ref_from_prefix(bytes).map_err(|_| Sys2RustError::Parse {
            format: "PE",
            detail: "file smaller than 64-byte DOS header".to_string(),
        })?;
        let dos_magic = dos.e_magic.get();
        if dos_magic != IMAGE_DOS_SIGNATURE {
            return Err(Sys2RustError::Parse {
                format: "PE",
                detail: format!("invalid DOS magic {dos_magic:#06x}, expected 0x5A4D"),
            });
        }
        let e_lfanew = dos.e_lfanew.get() as usize;

        let nt_tail = bytes.get(e_lfanew..).ok_or_else(|| Sys2RustError::Parse {
            format: "PE",
            detail: format!("e_lfanew ({e_lfanew:#x}) out of bounds"),
        })?;
        let (coff_raw, _) = CoffHeaderRaw::ref_from_prefix(nt_tail).map_err(|_| Sys2RustError::Parse {
            format: "PE",
            detail: format!("e_lfanew ({e_lfanew:#x}) out of bounds"),
        })?;
        let pe_sig = coff_raw.signature.get();
        if pe_sig != IMAGE_NT_SIGNATURE {
            return Err(Sys2RustError::Parse {
                format: "PE",
                detail: format!("invalid PE signature {pe_sig:#010x}"),
            });
        }

        let machine = coff_raw.machine.get();
        let number_of_sections = coff_raw.number_of_sections.get();
        let time_date_stamp = coff_raw.time_date_stamp.get();
        let size_of_optional_header = coff_raw.size_of_optional_header.get();
        let characteristics = coff_raw.characteristics.get();

        let opt_off = e_lfanew + 24;
        let opt_end = opt_off
            .checked_add(usize::from(size_of_optional_header))
            .ok_or_else(|| Sys2RustError::Parse {
                format: "PE",
                detail: "optional header overflow".to_string(),
            })?;
        if opt_end > bytes.len() || size_of_optional_header < 96 {
            return Err(Sys2RustError::Parse {
                format: "PE",
                detail: format!("invalid optional header size {size_of_optional_header}"),
            });
        }

        let magic = U16::ref_from_prefix(&bytes[opt_off..])
            .map(|(v, _)| v.get())
            .map_err(|_| Sys2RustError::Parse {
                format: "PE",
                detail: "missing optional header magic".to_string(),
            })?;

        let major_linker_version = bytes[opt_off + 2];
        let minor_linker_version = bytes[opt_off + 3];
        let address_of_entry_point = read_u32_le(bytes, opt_off + 16).unwrap_or(0);

        let (kind, image_base, subsystem, dll_characteristics, num_rva_off, dd_off) = match magic {
            IMAGE_NT_OPTIONAL_HDR32_MAGIC => {
                let image_base = u64::from(read_u32_le(bytes, opt_off + 28).unwrap_or(0));
                let subsystem = U16::ref_from_prefix(&bytes[opt_off + 68..])
                    .map(|(v, _)| v.get())
                    .unwrap_or(0);
                let dll_chars = U16::ref_from_prefix(&bytes[opt_off + 70..])
                    .map(|(v, _)| v.get())
                    .unwrap_or(0);
                (
                    PeKind::Pe32,
                    image_base,
                    subsystem,
                    dll_chars,
                    opt_off + 92,
                    opt_off + 96,
                )
            }
            IMAGE_NT_OPTIONAL_HDR64_MAGIC => {
                if size_of_optional_header < 112 {
                    return Err(Sys2RustError::Parse {
                        format: "PE",
                        detail: "truncated PE32+ optional header".to_string(),
                    });
                }
                let image_base = read_u64_le(bytes, opt_off + 24).unwrap_or(0);
                let subsystem = U16::ref_from_prefix(&bytes[opt_off + 68..])
                    .map(|(v, _)| v.get())
                    .unwrap_or(0);
                let dll_chars = U16::ref_from_prefix(&bytes[opt_off + 70..])
                    .map(|(v, _)| v.get())
                    .unwrap_or(0);
                (
                    PeKind::Pe32Plus,
                    image_base,
                    subsystem,
                    dll_chars,
                    opt_off + 108,
                    opt_off + 112,
                )
            }
            other => {
                return Err(Sys2RustError::Parse {
                    format: "PE",
                    detail: format!("unsupported optional header magic {other:#06x}"),
                });
            }
        };

        let num_dirs = read_u32_le(bytes, num_rva_off).unwrap_or(0).min(16) as usize;
        let mut data_directories = Vec::with_capacity(16);
        for i in 0..16 {
            if i < num_dirs && dd_off + (i + 1) * 8 <= opt_end {
                let va = read_u32_le(bytes, dd_off + i * 8).unwrap_or(0);
                let sz = read_u32_le(bytes, dd_off + i * 8 + 4).unwrap_or(0);
                data_directories.push(DataDirectory {
                    virtual_address: va,
                    size: sz,
                });
            } else {
                data_directories.push(DataDirectory::default());
            }
        }

        let sec_table_off = opt_end;
        let sec_count = usize::from(number_of_sections);
        let sec_end = sec_table_off
            .checked_add(sec_count.saturating_mul(size_of::<SectionHeaderRaw>()))
            .ok_or_else(|| Sys2RustError::Parse {
                format: "PE",
                detail: "section table overflow".to_string(),
            })?;
        if sec_end > bytes.len() {
            return Err(Sys2RustError::Parse {
                format: "PE",
                detail: "section table extends past EOF".to_string(),
            });
        }

        let raw_sections = <[SectionHeaderRaw]>::ref_from_bytes_with_elems(&bytes[sec_table_off..sec_end], sec_count)
            .map_err(|_| Sys2RustError::Parse {
            format: "PE",
            detail: "invalid section table layout".to_string(),
        })?;
        let mut sections = Vec::with_capacity(sec_count);
        for raw_sec in raw_sections {
            let end_nul = raw_sec.name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_sec.name[..end_nul]).to_string();
            sections.push(SectionHeader {
                name,
                virtual_size: raw_sec.virtual_size.get(),
                virtual_address: raw_sec.virtual_address.get(),
                size_of_raw_data: raw_sec.size_of_raw_data.get(),
                pointer_to_raw_data: raw_sec.pointer_to_raw_data.get(),
                characteristics: raw_sec.characteristics.get(),
            });
        }

        Ok(Self {
            bytes,
            e_lfanew,
            coff: CoffHeader {
                machine,
                number_of_sections,
                time_date_stamp,
                size_of_optional_header,
                characteristics,
            },
            optional: OptionalHeader {
                kind,
                major_linker_version,
                minor_linker_version,
                address_of_entry_point,
                image_base,
                subsystem,
                dll_characteristics,
                data_directories,
            },
            sections,
        })
    }

    pub fn data_dir(&self, index: usize) -> DataDirectory {
        self.optional.data_directories.get(index).copied().unwrap_or_default()
    }

    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for sec in &self.sections {
            let span = sec.virtual_size.max(sec.size_of_raw_data);
            if span == 0 {
                continue;
            }
            let end_rva = sec.virtual_address.saturating_add(span);
            if rva >= sec.virtual_address && rva < end_rva {
                let delta = rva - sec.virtual_address;
                if delta < sec.size_of_raw_data {
                    let offset = usize::try_from(sec.pointer_to_raw_data.checked_add(delta)?).ok()?;
                    if offset < self.bytes.len() {
                        return Some(offset);
                    }
                }
            }
        }
        None
    }

    pub fn slice_rva(&self, rva: u32, len: usize) -> Option<&'a [u8]> {
        let off = self.rva_to_offset(rva)?;
        let end = off.checked_add(len)?;
        self.bytes.get(off..end)
    }

    pub fn read_cstr_rva(&self, rva: u32, max_len: usize) -> Option<String> {
        let off = self.rva_to_offset(rva)?;
        let tail = self.bytes.get(off..)?;
        let limit = tail.len().min(max_len);
        let end = tail[..limit].iter().position(|&b| b == 0).unwrap_or(limit);
        Some(String::from_utf8_lossy(&tail[..end]).to_string())
    }

    pub fn machine_name(&self) -> &'static str {
        machine_name(self.coff.machine)
    }

    pub fn subsystem_name(&self) -> &'static str {
        subsystem_name(self.optional.subsystem)
    }
}

pub fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x014C => "x86 (0x014C)",
        0x8664 => "x64 (0x8664)",
        0xAA64 => "ARM64 (0xAA64)",
        0x01C4 => "ARMv7 Thumb-2 (0x01C4)",
        0x0200 => "IA64 (0x0200)",
        _ => "Unknown",
    }
}

pub fn subsystem_name(sub: u16) -> &'static str {
    match sub {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows CUI",
        5 => "OS/2 CUI",
        7 => "POSIX CUI",
        9 => "Windows CE GUI",
        10 => "EFI Application",
        11 => "EFI Boot Service Driver",
        12 => "EFI Runtime Driver",
        14 => "Xbox",
        _ => "Unknown",
    }
}
