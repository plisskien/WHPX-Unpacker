use windows_sys::Win32::System::Hypervisor::*;

pub const GDT_ENTRY_USER_CODE: u16 = 0x30 | 3; // 0x33: 64-bit User Code (Heaven's Gate compatibility)
pub const GDT_ENTRY_TSS: u16 = 0x40; // TSS (16 bytes at 0x40 & 0x48), the selector Windows uses

pub struct GdtBuilder {
    pub memory: Vec<u8>,
    pub gdt_gpa: u64,
    pub tss_gpa: u64,
}

impl GdtBuilder {
    pub fn new(base_gpa: u64) -> Self {
        let gdt_size = 128; // 16 entries of 8 bytes
        let tss_size = 104;
        let total_size = (gdt_size + tss_size + 4095) & !4095;
        let mut memory = vec![0u8; total_size];

        let gdt_gpa = base_gpa;
        let tss_gpa = base_gpa + gdt_size as u64;

        let gdt = unsafe { std::slice::from_raw_parts_mut(memory.as_mut_ptr() as *mut u64, 16) };

        gdt[0] = 0;
        gdt[1] = 0x00209B0000000000; // 0x08: Kernel code 64
        gdt[2] = 0x0000930000000000; // 0x10: Kernel data 64
        gdt[3] = 0x00CFF3000000FFFF; // 0x18: User data 32/64 (Selector 0x1B)
        gdt[4] = 0x00CFFB000000FFFF; // 0x20: User code 32 (Selector 0x23)
        gdt[5] = 0x00CFF3000000FFFF; // 0x28: User data 32/64 (Selector 0x2B)
        gdt[6] = 0x0020FB0000000000; // 0x30: User code 64 (Selector 0x33 - Heaven's Gate!)
        gdt[10] = Self::user_data32(0); // 0x50: 32-bit TEB (Selector 0x53), the base is set for a 32-bit program

        // TSS at 0x40 (Descriptors 8 & 9)
        let tss_base = tss_gpa;
        let tss_limit = 103u64;
        let tss_low = (tss_limit & 0xFFFF)
            | ((tss_base & 0xFFFF) << 16)
            | (((tss_base >> 16) & 0xFF) << 32)
            | (0x89u64 << 40)
            | (((tss_limit >> 16) & 0x0F) << 48)
            | (((tss_base >> 24) & 0xFF) << 56);
        let tss_high = tss_base >> 32;

        gdt[8] = tss_low;  // 0x40: TSS low
        gdt[9] = tss_high; // 0x48: TSS high

        let rsp0_gpa = 0x2F000u64;
        let tss_mem_offset = gdt_size;
        memory[tss_mem_offset + 4..tss_mem_offset + 12].copy_from_slice(&rsp0_gpa.to_le_bytes());

        Self {
            memory,
            gdt_gpa,
            tss_gpa,
        }
    }

    /// Descriptor of a 4 GB user data segment with a base address.
    pub fn user_data32(base: u32) -> u64 {
        let base = base as u64;
        0x00CF_F300_0000_FFFF | (base & 0xFF_FFFF) << 16 | (base >> 24) << 56
    }

    pub fn make_segment(selector: u16, base: u64, limit: u32, attributes: u16) -> WHV_X64_SEGMENT_REGISTER {
        WHV_X64_SEGMENT_REGISTER {
            Base: base,
            Limit: limit,
            Selector: selector,
            Anonymous: WHV_X64_SEGMENT_REGISTER_0 {
                Attributes: attributes,
            },
        }
    }
}
