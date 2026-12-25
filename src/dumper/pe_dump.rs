use std::path::Path;
use crate::hypervisor::GuestMemoryManager;

pub struct PeDumper;

impl PeDumper {
    /// Fixes up PE section headers in a memory-mapped dump buffer so that
    /// PointerToRawData matches VirtualAddress and SizeOfRawData matches aligned VirtualSize.
    /// This allows standard PE parsers, IDA Pro, pefile, and DIE to parse the uncompressed
    /// and decrypted sections directly from the file without requiring special dump loaders.
    pub fn fix_pe_section_headers(buffer: &mut [u8]) {
        if buffer.len() < 0x40 || &buffer[0..2] != b"MZ" {
            return;
        }
        let e_lfanew = match buffer.get(0x3C..0x40) {
            Some(b) => u32::from_le_bytes(b.try_into().unwrap()) as usize,
            None => return,
        };
        if e_lfanew + 24 > buffer.len() || &buffer[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
            return;
        }
        let num_sections = u16::from_le_bytes(buffer[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
        let opt_hdr_size = u16::from_le_bytes(buffer[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
        let sec_tbl_offset = e_lfanew + 24 + opt_hdr_size;

        if opt_hdr_size >= 40 {
            let sec_align = u32::from_le_bytes(buffer[e_lfanew + 24 + 32..e_lfanew + 24 + 36].try_into().unwrap());
            if sec_align != 0 {
                buffer[e_lfanew + 24 + 36..e_lfanew + 24 + 40].copy_from_slice(&sec_align.to_le_bytes());
            }
        }

        for i in 0..num_sections {
            let sec_off = sec_tbl_offset + i * 40;
            if sec_off + 40 > buffer.len() {
                break;
            }
            let vsize = u32::from_le_bytes(buffer[sec_off + 8..sec_off + 12].try_into().unwrap());
            let vaddr = u32::from_le_bytes(buffer[sec_off + 12..sec_off + 16].try_into().unwrap());
            if vaddr != 0 {
                let aligned_vsize = if vsize > 0 { (vsize + 0xFFF) & !0xFFF } else { 0x1000 };
                buffer[sec_off + 16..sec_off + 20].copy_from_slice(&aligned_vsize.to_le_bytes());
                buffer[sec_off + 20..sec_off + 24].copy_from_slice(&vaddr.to_le_bytes());
            }
        }
    }

    pub fn dump_image(
        guest_mem: &GuestMemoryManager,
        image_base: u64,
        size: usize,
        out_path: &Path,
    ) -> std::io::Result<()> {
        let mut buffer = vec![0u8; size];
        if guest_mem.read_gva(image_base, &mut buffer) {
            Self::fix_pe_section_headers(&mut buffer);
            crate::sealed::write(out_path, &buffer)?;
            println!("[+] Successfully dumped decrypted PE image ({} bytes) to {:?}", size, out_path);
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to read guest virtual memory at {:#x} (size: {:#x})", image_base, size),
            ))
        }
    }
}
