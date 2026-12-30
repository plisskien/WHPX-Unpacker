//! Descriptor tables and registers of a processor in ring 0.

use windows_sys::Win32::System::Hypervisor::*;

use crate::x64::driver::layout::*;
use crate::hypervisor::paging::PAGE_WRITABLE;
use crate::hypervisor::{GdtBuilder, GuestMemoryManager, IdtBuilder, Vcpu};

/// Selectors as on Windows: ring 0 code 0x10, ring 0 data 0x18.
const CODE: u16 = 0x10;
const DATA: u16 = 0x18;

/// State at an exception, taken from the frame the CPU has pushed.
pub struct Fault {
    pub vector: u64,
    pub error: u64,
    /// CR2, for a page fault
    pub address: u64,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
}

pub fn has_error_code(vector: u64) -> bool {
    matches!(vector, 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30)
}

pub fn get(vcpu: &Vcpu, name: WHV_REGISTER_NAME) -> u64 {
    let mut v = unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() };
    let _ = vcpu.get_registers(&[name], std::slice::from_mut(&mut v));
    unsafe { v.Reg64 }
}

pub fn set(vcpu: &Vcpu, name: WHV_REGISTER_NAME, value: u64) {
    let _ = vcpu.set_registers(&[name], &[WHV_REGISTER_VALUE { Reg64: value }]);
}

/// Continue at an address in ring 0, without returning from the exception.
pub fn go(vcpu: &Vcpu, rip: u64, rsp: u64, rflags: u64) {
    set(vcpu, WHvX64RegisterRip, rip);
    set(vcpu, WHvX64RegisterRsp, rsp);
    set(vcpu, WHvX64RegisterRflags, rflags);
}

/// Writes GDT, TSS, IDT and the exception stubs.
/// `stubs` lies in ntoskrnl.exe, because protectors read the IDT to find the kernel.
pub fn prepare_tables(mem: &mut GuestMemoryManager, stubs: u64) {
    mem.map_virtual_memory(GDT, (RETURNED + 0x1000 - GDT) as usize, None, PAGE_WRITABLE);
    let tss_low = 103 | (TSS & 0xFF_FFFF) << 16 | 0x8B << 40 | (TSS >> 24 & 0xFF) << 56;
    let gdt: [u64; 12] = [0, 0, 0x0020_9B00_0000_0000, 0x0040_9300_0000_0000, 0x00CF_FB00_0000_FFFF, 0x00CF_F300_0000_FFFF,
        0x0020_FB00_0000_0000, 0, tss_low, TSS >> 32, 0x0040_F300_0000_3C00, 0];
    for (i, e) in gdt.iter().enumerate() {
        mem.write_gva(GDT + i as u64 * 8, &e.to_le_bytes());
    }
    mem.write_gva(TSS + 4, &FAULT_STACK_TOP.to_le_bytes()); // RSP0
    mem.write_gva(TSS + 0x24, &FAULT_STACK_TOP.to_le_bytes()); // IST1
    mem.write_gva(TSS + 0x66, &0x68u16.to_le_bytes()); // no I/O permission map
    let (mut idt, code) = IdtBuilder::new(IDT, stubs);
    for gate in idt.memory.chunks_exact_mut(16) {
        gate[2..4].copy_from_slice(&CODE.to_le_bytes());
        gate[4] = 1; // IST1: a fault with a bad stack pointer must still arrive
    }
    mem.write_gva(IDT, &idt.memory);
    mem.write_gva(stubs, &code);
    mem.write_gva(RETURNED, &[0xE6, 0x78]); // out 0x78, al
}

pub fn start(vcpu: &Vcpu, mem: &GuestMemoryManager, system_call: u64) -> Result<(), String> {
    let segment = GdtBuilder::make_segment;
    let data = segment(DATA, 0, 0xFFFF_FFFF, 0xC093);
    let user_data = segment(0x2B, 0, 0xFFFF_FFFF, 0xC0F3);
    let r = |v: u64| WHV_REGISTER_VALUE { Reg64: v };
    let s = |v: WHV_X64_SEGMENT_REGISTER| WHV_REGISTER_VALUE { Segment: v };
    let t = |base: u64, limit: u16| WHV_REGISTER_VALUE { Table: WHV_X64_TABLE_REGISTER { Pad: [0; 3], Limit: limit, Base: base } };
    for (name, value) in [
        (WHvX64RegisterCr0, r(0x8005_0033)),
        (WHvX64RegisterCr3, r(mem.pml4_gpa)),
        (WHvX64RegisterCr4, r(0x0004_06F8)),
        (WHvX64RegisterXCr0, r(7)),
        (WHvX64RegisterEfer, r(0xD01)),
        (WHvX64RegisterRflags, r(0x202)),
        (WHvX64RegisterCs, s(segment(CODE, 0, 0, 0x209B))),
        (WHvX64RegisterSs, s(data)),
        (WHvX64RegisterDs, s(user_data)),
        (WHvX64RegisterEs, s(user_data)),
        (WHvX64RegisterFs, s(segment(0x53, 0, 0x3C00, 0x40F3))),
        (WHvX64RegisterGs, s(segment(0x2B, KPCR, 0xFFFF_FFFF, 0xC0F3))),
        (WHvX64RegisterTr, s(segment(0x40, TSS, 103, 0x8B))),
        (WHvX64RegisterGdtr, t(GDT, 0x57)),
        (WHvX64RegisterIdtr, t(IDT, 0xFFF)),
        (WHvX64RegisterStar, r(0x0023_0010_0000_0000)),
        (WHvX64RegisterLstar, r(system_call)),
        (WHvX64RegisterSfmask, r(0x4700)),
        (WHvX64RegisterDr7, r(0x400)),
    ] {
        vcpu.set_registers(&[name], &[value]).map_err(|hr| format!("cannot set CPU register {}: {:#x}", name, hr))?;
    }
    Ok(())
}

/// The exception whose stub has just run.
pub fn fault(vcpu: &Vcpu, mem: &GuestMemoryManager, vector: u64) -> Fault {
    let sp = get(vcpu, WHvX64RegisterRsp);
    let mut b = [0u8; 48];
    mem.read_gva(sp, &mut b);
    let q = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    let e = has_error_code(vector) as usize;
    Fault { vector, error: if e == 1 { q(0) } else { 0 }, address: if vector == 14 { get(vcpu, WHvX64RegisterCr2) } else { 0 },
        rip: q(e), rflags: q(e + 2), rsp: q(e + 3) }
}
