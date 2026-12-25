use windows_sys::Win32::System::Hypervisor::*;

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct IdtEntry {
    pub offset_low: u16,
    pub selector: u16,
    pub ist_and_type: u16,
    pub offset_mid: u16,
    pub offset_high: u32,
    pub reserved: u32,
}

pub struct IdtBuilder {
    pub memory: Vec<u8>,
    pub idt_gpa: u64,
}

impl IdtBuilder {
    pub fn new(idt_gpa: u64, stub_base_gpa: u64) -> (Self, Vec<u8>) {
        let mut idt_memory = vec![0u8; 256 * 16];
        let mut stub_memory = vec![0u8; 256 * 16];

        for vec in 0..256u16 {
            let handler_gpa = stub_base_gpa + (vec as u64 * 16);

            let stub_offset = (vec as usize) * 16;
            stub_memory[stub_offset] = 0xE6;
            stub_memory[stub_offset + 1] = 0x78;
            let is_error_code = matches!(vec, 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30);
            if is_error_code {
                // add rsp, 8 (48 83 C4 08)
                stub_memory[stub_offset + 2] = 0x48;
                stub_memory[stub_offset + 3] = 0x83;
                stub_memory[stub_offset + 4] = 0xC4;
                stub_memory[stub_offset + 5] = 0x08;
                // iretq (48 CF)
                stub_memory[stub_offset + 6] = 0x48;
                stub_memory[stub_offset + 7] = 0xCF;
            } else {
                // iretq (48 CF)
                stub_memory[stub_offset + 2] = 0x48;
                stub_memory[stub_offset + 3] = 0xCF;
            }

            let ist_and_type = if vec == 3 || vec == 4 {
                0xEE00 // DPL = 3: Ring 3 User Mode allowed to trigger #BP and #OF
            } else {
                0x8E00 // DPL = 0: Ring 0 Kernel only
            };

            let entry = IdtEntry {
                offset_low: (handler_gpa & 0xFFFF) as u16,
                selector: 0x08,
                ist_and_type,
                offset_mid: ((handler_gpa >> 16) & 0xFFFF) as u16,
                offset_high: ((handler_gpa >> 32) & 0xFFFF_FFFF) as u32,
                reserved: 0,
            };

            let entry_bytes: [u8; 16] = unsafe { std::mem::transmute(entry) };
            idt_memory[vec as usize * 16..(vec as usize + 1) * 16].copy_from_slice(&entry_bytes);
        }

        (
            Self {
                memory: idt_memory,
                idt_gpa,
            },
            stub_memory,
        )
    }

    pub fn make_table_register(&self) -> WHV_X64_TABLE_REGISTER {
        WHV_X64_TABLE_REGISTER {
            Pad: [0; 3],
            Limit: (256 * 16 - 1) as u16,
            Base: self.idt_gpa,
        }
    }
}
