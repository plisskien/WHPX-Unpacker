//! Windows exceptions inside the guest (64-bit user mode).
//!
//! Protectors raise exceptions on purpose (trap flag, `int 2d`, `ud2`, writes to a guarded page) and look at what
//! their own handler receives: under a debugger the exception, its address or the debug registers differ. A real
//! kernel answers such a fault by building CONTEXT + EXCEPTION_RECORD on the user stack and jumping to
//! ntdll!KiUserExceptionDispatcher; from there the program's own SEH / VEH code runs and comes back through
//! NtContinue. This module does the kernel's part. Everything stays inside the guest.
//!
//! Stack built for KiUserExceptionDispatcher (checked against ntdll 10.0.26100, which adds 0x4F0 to RSP):
//!   +0x000 CONTEXT (0x4D0)   +0x4D0 CONTEXT_EX (0x18)   +0x4F0 EXCEPTION_RECORD (0x98)   +0x590 machine frame

use windows_sys::Win32::System::Hypervisor::*;

use crate::hypervisor::{GdtBuilder, GuestMemoryManager, Vcpu};

pub const CS_USER: u16 = 0x33;
pub const SS_USER: u16 = 0x2B;

pub const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const CONTEXT_FULL_WITH_DEBUG: u32 = 0x0010_001F; // AMD64 | CONTROL | INTEGER | SEGMENTS | FLOATING_POINT | DEBUG

/// RFLAGS bits a user program may choose (CF PF AF ZF SF TF DF OF NT RF AC ID).
const USER_FLAGS: u64 = 0x0025_4DD5;

const GPR: [(WHV_REGISTER_NAME, usize); 16] = [
    (WHvX64RegisterRax, 0x78), (WHvX64RegisterRcx, 0x80), (WHvX64RegisterRdx, 0x88), (WHvX64RegisterRbx, 0x90),
    (WHvX64RegisterRsp, 0x98), (WHvX64RegisterRbp, 0xA0), (WHvX64RegisterRsi, 0xA8), (WHvX64RegisterRdi, 0xB0),
    (WHvX64RegisterR8, 0xB8), (WHvX64RegisterR9, 0xC0), (WHvX64RegisterR10, 0xC8), (WHvX64RegisterR11, 0xD0),
    (WHvX64RegisterR12, 0xD8), (WHvX64RegisterR13, 0xE0), (WHvX64RegisterR14, 0xE8), (WHvX64RegisterR15, 0xF0),
];

#[repr(align(16))]
#[derive(Clone, Copy)]
struct Val(WHV_REGISTER_VALUE);

fn get(vcpu: &Vcpu, n: WHV_REGISTER_NAME) -> WHV_REGISTER_VALUE {
    let mut v = Val(unsafe { std::mem::zeroed() });
    let _ = vcpu.get_registers(&[n], std::slice::from_mut(&mut v.0));
    v.0
}

fn set(vcpu: &Vcpu, n: WHV_REGISTER_NAME, v: WHV_REGISTER_VALUE) {
    let v = Val(v);
    let _ = vcpu.set_registers(&[n], std::slice::from_ref(&v.0));
}

fn get64(vcpu: &Vcpu, n: WHV_REGISTER_NAME) -> u64 {
    unsafe { get(vcpu, n).Reg64 }
}

pub fn set64(vcpu: &Vcpu, n: WHV_REGISTER_NAME, v: u64) {
    set(vcpu, n, WHV_REGISTER_VALUE { Reg64: v });
}

/// What the interrupted code looked like: from the interrupt frame, or from the registers after a VM exit.
#[derive(Clone, Copy, Debug)]
pub struct Interrupted {
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
}

/// One Windows exception, ready for delivery.
#[derive(Clone, Debug)]
pub struct Exception {
    pub code: u32,
    pub address: u64,
    pub params: Vec<u64>,
}

impl Exception {
    fn new(code: u32, address: u64, params: &[u64]) -> Self {
        Self { code, address, params: params.to_vec() }
    }
}

/// CPU exception -> Windows exception, like the kernel's trap handlers do it. `at` is changed where Windows changes
/// the saved registers (trap flag cleared after a single step, RIP moved for `int 2d`).
pub fn from_cpu(vector: u64, error: u64, cr2: u64, at: &mut Interrupted) -> Option<Exception> {
    let rip = at.rip;
    Some(match vector {
        0 => Exception::new(0xC000_0094, rip, &[]), // integer divide by zero
        1 => {
            at.rflags &= !0x100;
            Exception::new(0x8000_0004, rip, &[]) // single step
        }
        3 => {
            at.rip = rip.wrapping_sub(1);
            Exception::new(0x8000_0003, at.rip, &[0]) // breakpoint: reported at the int3 itself
        }
        4 => Exception::new(0xC000_0095, rip, &[]), // integer overflow
        6 => Exception::new(0xC000_001D, rip, &[]), // illegal instruction
        // `int 2d` (debug service): vector 0x2D is a kernel gate here, so it arrives as #GP with the vector in the
        // error code. Without a debugger Windows reports a breakpoint and skips the byte after the instruction.
        13 if error == 0x2D * 8 + 2 => {
            at.rip = rip + 3;
            Exception::new(0x8000_0003, rip + 2, &[0])
        }
        13 => Exception::new(STATUS_ACCESS_VIOLATION, rip, &[0, u64::MAX]), // privileged instruction checked below
        14 => {
            let kind = if error & 0x10 != 0 { 8 } else if error & 2 != 0 { 1 } else { 0 };
            Exception::new(STATUS_ACCESS_VIOLATION, rip, &[kind, cr2])
        }
        16 => Exception::new(0xC000_0090, rip, &[0]), // x87 invalid operation
        17 => Exception::new(0x8000_0002, rip, &[]),  // datatype misalignment
        19 => Exception::new(0xC000_02B5, rip, &[0]), // multiple SSE faults
        _ => return None,
    })
}

/// #GP from an instruction only the kernel may use (in, out, hlt, cli, mov cr, rdmsr ...): Windows reports
/// STATUS_PRIVILEGED_INSTRUCTION instead of an access violation.
pub fn is_privileged(code: &[u8]) -> bool {
    let mut i = 0;
    while i < code.len() && matches!(code[i], 0x66 | 0x67 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0x40..=0x4F) {
        i += 1;
    }
    match code.get(i) {
        Some(0xF4 | 0xFA | 0xFB | 0xE4..=0xE7 | 0xEC..=0xEF | 0x6C..=0x6F) => true,
        Some(0x0F) => matches!(code.get(i + 1), Some(0x06 | 0x08 | 0x09 | 0x20..=0x23 | 0x30 | 0x32 | 0x33 | 0x35)),
        _ => false,
    }
}

/// Put a CONTEXT for the interrupted code into `c`.
fn capture(vcpu: &Vcpu, at: &Interrupted, c: &mut [u8]) {
    let mut p64 = |o: usize, v: u64| c[o..o + 8].copy_from_slice(&v.to_le_bytes());
    for (n, o) in GPR {
        p64(o, get64(vcpu, n));
    }
    p64(0x98, at.rsp);
    p64(0xF8, at.rip);
    c[0x30..0x34].copy_from_slice(&CONTEXT_FULL_WITH_DEBUG.to_le_bytes());
    for (o, s) in [(0x38, CS_USER), (0x3A, 0x2B), (0x3C, 0x2B), (0x3E, 0x53), (0x40, 0x2B), (0x42, SS_USER)] {
        c[o..o + 2].copy_from_slice(&s.to_le_bytes());
    }
    c[0x44..0x48].copy_from_slice(&(at.rflags as u32).to_le_bytes());
    // debug registers 0x48..0x78 stay zero: the emulator's own breakpoints are not shown to the program
    if crate::wrong::is("debug-registers") {
        c[0x48..0x50].copy_from_slice(&at.rip.to_le_bytes());
        c[0x70] = 1;
    }
    let mxcsr = unsafe { get(vcpu, WHvX64RegisterXmmControlStatus).XmmControlStatus.Anonymous.XmmStatusControl };
    c[0x34..0x38].copy_from_slice(&mxcsr.to_le_bytes());
    c[0x100..0x102].copy_from_slice(&0x027Fu16.to_le_bytes()); // x87 control word of a Windows thread
    c[0x118..0x11C].copy_from_slice(&mxcsr.to_le_bytes());
    c[0x11C..0x120].copy_from_slice(&0xFFFFu32.to_le_bytes());
    for i in 0..16 {
        let v = unsafe { get(vcpu, WHvX64RegisterXmm0 + i as i32).Reg128.Anonymous };
        c[0x1A0 + i * 16..0x1A8 + i * 16].copy_from_slice(&v.Low64.to_le_bytes());
        c[0x1A8 + i * 16..0x1B0 + i * 16].copy_from_slice(&v.High64.to_le_bytes());
    }
}

pub fn enter_user(vcpu: &Vcpu, rip: u64, rsp: u64, rflags: u64) {
    set(vcpu, WHvX64RegisterCs, WHV_REGISTER_VALUE { Segment: GdtBuilder::make_segment(CS_USER, 0, 0xFFFF_FFFF, 0x20FB) });
    set(vcpu, WHvX64RegisterSs, WHV_REGISTER_VALUE { Segment: GdtBuilder::make_segment(SS_USER, 0, 0xFFFF_FFFF, 0xC0F3) });
    set64(vcpu, WHvX64RegisterRip, rip);
    set64(vcpu, WHvX64RegisterRsp, rsp);
    set64(vcpu, WHvX64RegisterRflags, (rflags & USER_FLAGS) | 0x202);
}

/// Hand an exception to the program. False = the user stack is not usable (Windows would end the process).
pub fn deliver(vcpu: &Vcpu, mem: &mut GuestMemoryManager, dispatcher: u64, at: &Interrupted, ex: &Exception) -> bool {
    let mut f = vec![0u8; 0x5C0];
    capture(vcpu, at, &mut f[..0x4D0]);
    push_record(&mut f, ex);
    write_frame(vcpu, mem, dispatcher, at, f)
}

/// NtRaiseException(record, context): the program supplies both itself (RaiseException does).
pub fn deliver_given(vcpu: &Vcpu, mem: &mut GuestMemoryManager, dispatcher: u64, record: u64, context: u64) -> bool {
    let mut f = vec![0u8; 0x5C0];
    let (mut r, mut c) = ([0u8; 0x98], [0u8; 0x4D0]);
    if !mem.read_gva(record, &mut r) || !mem.read_gva(context, &mut c) {
        return false;
    }
    f[..0x4D0].copy_from_slice(&c);
    f[0x4F0..0x588].copy_from_slice(&r);
    let q = |o: usize| u64::from_le_bytes(c[o..o + 8].try_into().unwrap());
    let at = Interrupted { rip: q(0xF8), rsp: q(0x98), rflags: u32::from_le_bytes(c[0x44..0x48].try_into().unwrap()) as u64 };
    write_frame(vcpu, mem, dispatcher, &at, f)
}

fn push_record(f: &mut [u8], ex: &Exception) {
    f[0x4F0..0x4F4].copy_from_slice(&ex.code.to_le_bytes());
    f[0x500..0x508].copy_from_slice(&ex.address.to_le_bytes());
    f[0x508..0x50C].copy_from_slice(&(ex.params.len() as u32).to_le_bytes());
    for (i, p) in ex.params.iter().take(15).enumerate() {
        f[0x510 + i * 8..0x518 + i * 8].copy_from_slice(&p.to_le_bytes());
    }
}

fn write_frame(vcpu: &Vcpu, mem: &mut GuestMemoryManager, dispatcher: u64, at: &Interrupted, mut f: Vec<u8>) -> bool {
    // CONTEXT_EX: All, Legacy, XState as (offset, length) relative to itself
    for (o, v) in [(0x4D0, -0x4D0i32), (0x4D4, 0x4F0), (0x4D8, -0x4D0), (0x4DC, 0x4D0), (0x4E0, 0x18), (0x4E4, 0)] {
        f[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    for (o, v) in [(0x590, at.rip), (0x598, CS_USER as u64), (0x5A0, at.rflags), (0x5A8, at.rsp), (0x5B0, SS_USER as u64)] {
        f[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    let sp = (at.rsp.wrapping_sub(0x80 + f.len() as u64)) & !0xF;
    if dispatcher == 0 || !mem.write_gva(sp, &f) {
        return false;
    }
    enter_user(vcpu, dispatcher, sp, 0x202);
    true
}

/// Size of a 64-bit CONTEXT.
pub const CONTEXT_SIZE: usize = 0x4D0;

/// The CPU state of the interrupted code as a CONTEXT, to go on with it later. x87 registers are not kept.
pub fn save(vcpu: &Vcpu, at: &Interrupted) -> Vec<u8> {
    let mut c = vec![0u8; CONTEXT_SIZE];
    capture(vcpu, at, &mut c);
    c
}

/// Set the base of GS, where 64-bit code finds its TEB.
pub fn set_gs_base(vcpu: &Vcpu, base: u64) {
    let mut v = get(vcpu, WHvX64RegisterGs);
    v.Segment.Base = base;
    set(vcpu, WHvX64RegisterGs, v);
}

/// NtContinue / NtContinueEx: go on with the registers of a CONTEXT in guest memory.
pub fn resume_context(vcpu: &Vcpu, mem: &GuestMemoryManager, context: u64) -> Option<u64> {
    let mut c = [0u8; CONTEXT_SIZE];
    mem.read_gva(context, &mut c).then(|| load(vcpu, &c))
}

/// Go on with the registers of a CONTEXT. Returns its RIP.
pub fn load(vcpu: &Vcpu, c: &[u8]) -> u64 {
    let q = |o: usize| u64::from_le_bytes(c[o..o + 8].try_into().unwrap());
    let flags = u32::from_le_bytes(c[0x30..0x34].try_into().unwrap());
    if flags & 2 != 0 {
        for (n, o) in GPR {
            if n != WHvX64RegisterRsp {
                set64(vcpu, n, q(o));
            }
        }
    }
    if flags & 8 != 0 {
        for i in 0..16usize {
            let mut v: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
            v.Reg128 = WHV_UINT128 { Anonymous: WHV_UINT128_0 { Low64: q(0x1A0 + i * 16), High64: q(0x1A8 + i * 16) } };
            set(vcpu, WHvX64RegisterXmm0 + i as i32, v);
        }
    }
    let ef = u32::from_le_bytes(c[0x44..0x48].try_into().unwrap()) as u64;
    enter_user(vcpu, q(0xF8), q(0x98), ef);
    q(0xF8)
}

/// Address of ntdll!KiUserExceptionDispatcher. The guest's ntdll sits at the host's address (copied from the shadow
/// process), so the host's own ntdll answers.
pub fn dispatcher_address() -> u64 {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    unsafe {
        let h = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        GetProcAddress(h, b"KiUserExceptionDispatcher\0".as_ptr()).map(|f| f as usize as u64).unwrap_or(0)
    }
}
