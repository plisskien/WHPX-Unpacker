//! Windows exceptions inside the guest for 32-bit programs. Same idea as `x64/exception.rs`, x86 structures.
//!
//! Stack built for ntdll32!KiUserExceptionDispatcher (checked against SysWOW64 ntdll 10.0.26100, which starts with
//! `cld; mov ecx, [esp+4]; mov ebx, [esp]` and passes both on to RtlDispatchException, NtContinue, NtRaiseException):
//!   +0x000 pointer to EXCEPTION_RECORD   +0x004 pointer to CONTEXT
//!   +0x008 EXCEPTION_RECORD (0x50)       +0x058 CONTEXT (0x2CC)
//! The dispatcher takes both structures only through the pointers. There is no CONTEXT_EX, because ContextFlags does not
//! announce extended processor state (XSTATE).

use windows_sys::Win32::System::Hypervisor::*;

use crate::x64::exception::{Exception, Interrupted};
use crate::hypervisor::{GdtBuilder, GuestMemoryManager, Vcpu};
use crate::x86::layout::{CS32, DS32, FS32};

const CONTEXT_CONTROL: u32 = 0x1;
const CONTEXT_INTEGER: u32 = 0x2;
const CONTEXT_FLOATING_POINT: u32 = 0x8;
const CONTEXT_EXTENDED_REGISTERS: u32 = 0x20;
/// i386 | CONTROL | INTEGER | SEGMENTS | FLOATING_POINT | DEBUG_REGISTERS | EXTENDED_REGISTERS
const CONTEXT_ALL: u32 = 0x0001_003F;

/// EFLAGS bits a user program may choose (CF PF AF ZF SF TF DF OF NT RF AC ID).
const USER_FLAGS: u64 = 0x0025_4DD5;
/// Interrupts on and the bit that is always 1; trap and direction flag clear.
const ENTRY_FLAGS: u64 = 0x202;

const RECORD_SIZE: usize = 0x50;
const CONTEXT_SIZE: usize = 0x2CC;
const RECORD_AT: usize = 0x08;
const CONTEXT_AT: usize = RECORD_AT + RECORD_SIZE;
const FRAME_SIZE: usize = CONTEXT_AT + CONTEXT_SIZE;

// Offsets inside the x86 CONTEXT
const FLOAT_SAVE: usize = 0x1C;
const EBP: usize = 0xB4;
const EIP: usize = 0xB8;
const EFLAGS: usize = 0xC0;
const ESP: usize = 0xC4;
const FXSAVE: usize = 0xCC;

/// General registers without EBP and ESP, which belong to CONTEXT_CONTROL.
const INTEGER: [(WHV_REGISTER_NAME, usize); 6] = [
    (WHvX64RegisterRdi, 0x9C), (WHvX64RegisterRsi, 0xA0), (WHvX64RegisterRbx, 0xA4),
    (WHvX64RegisterRdx, 0xA8), (WHvX64RegisterRcx, 0xAC), (WHvX64RegisterRax, 0xB0),
];

/// x87 state. `tag` has one bit per register like FXSAVE: 1 = in use.
#[derive(Clone, Copy, Debug, PartialEq)]
struct X87 {
    control: u16,
    status: u16,
    tag: u8,
    st: [[u8; 10]; 8],
}

/// The registers a CONTEXT is made of, apart from what `Interrupted` holds.
#[derive(Clone, Debug, PartialEq)]
struct Registers {
    /// In the order of `INTEGER`.
    integer: [u32; 6],
    ebp: u32,
    x87: X87,
    mxcsr: u32,
    xmm: [[u8; 16]; 8],
}

/// What a CONTEXT asks for. None = its flag is not set, the register keeps its value.
#[derive(Clone, Debug, PartialEq)]
struct Resume {
    eip: u32,
    esp: u32,
    ebp: u32,
    eflags: u32,
    integer: Option<[u32; 6]>,
    x87: Option<X87>,
    sse: Option<(u32, [[u8; 16]; 8])>,
}

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn get16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}

fn get32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

/// CONTEXT for the interrupted code. The debug registers stay zero: the emulator's own breakpoints are not shown to
/// the program.
fn build_context(r: &Registers, at: &Interrupted) -> [u8; CONTEXT_SIZE] {
    let mut c = [0u8; CONTEXT_SIZE];
    put32(&mut c, 0, CONTEXT_ALL);
    if crate::wrong::is("debug-registers") {
        put32(&mut c, 0x04, at.rip as u32); // Dr0
        put32(&mut c, 0x18, 1); // Dr7
    }

    // FloatSave: the old FSAVE format, two tag bits per register (0 = valid, 3 = empty)
    let tags = (0..8).fold(0u32, |t, i| if r.x87.tag & (1 << i) != 0 { t } else { t | 3 << (i * 2) });
    put32(&mut c, FLOAT_SAVE, 0xFFFF_0000 | r.x87.control as u32);
    put32(&mut c, FLOAT_SAVE + 4, 0xFFFF_0000 | r.x87.status as u32);
    put32(&mut c, FLOAT_SAVE + 8, 0xFFFF_0000 | tags);
    for (i, st) in r.x87.st.iter().enumerate() {
        let o = FLOAT_SAVE + 0x1C + i * 10;
        c[o..o + 10].copy_from_slice(st);
    }

    for (o, s) in [(0x8C, DS32), (0x90, FS32), (0x94, DS32), (0x98, DS32), (0xBC, CS32), (0xC8, DS32)] {
        put32(&mut c, o, s as u32); // gs fs es ds cs ss
    }
    for ((_, o), v) in INTEGER.iter().zip(r.integer) {
        put32(&mut c, *o, v);
    }
    put32(&mut c, EBP, r.ebp);
    put32(&mut c, EIP, at.rip as u32);
    put32(&mut c, EFLAGS, at.rflags as u32);
    put32(&mut c, ESP, at.rsp as u32);

    // ExtendedRegisters: the FXSAVE format
    put16(&mut c, FXSAVE, r.x87.control);
    put16(&mut c, FXSAVE + 2, r.x87.status);
    c[FXSAVE + 4] = r.x87.tag;
    put32(&mut c, FXSAVE + 0x18, r.mxcsr);
    put32(&mut c, FXSAVE + 0x1C, 0xFFFF);
    for (i, st) in r.x87.st.iter().enumerate() {
        let o = FXSAVE + 0x20 + i * 16;
        c[o..o + 10].copy_from_slice(st);
    }
    for (i, x) in r.xmm.iter().enumerate() {
        let o = FXSAVE + 0xA0 + i * 16;
        c[o..o + 16].copy_from_slice(x);
    }
    c
}

fn build_record(ex: &Exception) -> [u8; RECORD_SIZE] {
    let mut r = [0u8; RECORD_SIZE];
    put32(&mut r, 0x00, ex.code);
    put32(&mut r, 0x0C, ex.address as u32);
    put32(&mut r, 0x10, ex.params.len().min(15) as u32);
    for (i, p) in ex.params.iter().take(15).enumerate() {
        put32(&mut r, 0x14 + i * 4, *p as u32);
    }
    r
}

/// Where the frame goes and its bytes. None = no room below `esp`.
fn build_frame(esp: u64, record: &[u8; RECORD_SIZE], context: &[u8; CONTEXT_SIZE]) -> Option<(u64, Vec<u8>)> {
    let sp = (esp & 0xFFFF_FFFF).checked_sub(FRAME_SIZE as u64)? & !0xF;
    let mut f = vec![0u8; FRAME_SIZE];
    put32(&mut f, 0, sp as u32 + RECORD_AT as u32);
    put32(&mut f, 4, sp as u32 + CONTEXT_AT as u32);
    f[RECORD_AT..CONTEXT_AT].copy_from_slice(record);
    f[CONTEXT_AT..].copy_from_slice(context);
    Some((sp, f))
}

/// None = the CONTEXT has no EIP and ESP (CONTEXT_CONTROL missing), so there is nowhere to go.
fn parse_context(c: &[u8; CONTEXT_SIZE]) -> Option<Resume> {
    let flags = get32(c, 0);
    if flags & CONTEXT_CONTROL == 0 {
        return None;
    }
    let extended = flags & CONTEXT_EXTENDED_REGISTERS != 0;
    // Both formats hold the x87 state. The FXSAVE one is complete, so it is taken when both are there.
    let x87 = if extended {
        Some(X87 {
            control: get16(c, FXSAVE),
            status: get16(c, FXSAVE + 2),
            tag: c[FXSAVE + 4],
            st: std::array::from_fn(|i| c[FXSAVE + 0x20 + i * 16..FXSAVE + 0x2A + i * 16].try_into().unwrap()),
        })
    } else if flags & CONTEXT_FLOATING_POINT != 0 {
        let tags = get16(c, FLOAT_SAVE + 8);
        Some(X87 {
            control: get16(c, FLOAT_SAVE),
            status: get16(c, FLOAT_SAVE + 4),
            tag: (0..8).fold(0u8, |t, i| if tags >> (i * 2) & 3 == 3 { t } else { t | 1 << i }),
            st: std::array::from_fn(|i| c[FLOAT_SAVE + 0x1C + i * 10..FLOAT_SAVE + 0x26 + i * 10].try_into().unwrap()),
        })
    } else {
        None
    };
    Some(Resume {
        eip: get32(c, EIP),
        esp: get32(c, ESP),
        ebp: get32(c, EBP),
        eflags: get32(c, EFLAGS),
        integer: (flags & CONTEXT_INTEGER != 0).then(|| INTEGER.map(|(_, o)| get32(c, o))),
        x87,
        sse: extended.then(|| (
            get32(c, FXSAVE + 0x18) & 0xFFFF, // a reserved bit would make the CPU refuse the value
            std::array::from_fn(|i| c[FXSAVE + 0xA0 + i * 16..FXSAVE + 0xB0 + i * 16].try_into().unwrap()),
        )),
    })
}

// ---------------------------------------------------------------- vCPU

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

fn set64(vcpu: &Vcpu, n: WHV_REGISTER_NAME, v: u64) {
    set(vcpu, n, WHV_REGISTER_VALUE { Reg64: v });
}

fn get128(vcpu: &Vcpu, n: WHV_REGISTER_NAME) -> [u8; 16] {
    let v = unsafe { get(vcpu, n).Reg128.Anonymous };
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&v.Low64.to_le_bytes());
    b[8..].copy_from_slice(&v.High64.to_le_bytes());
    b
}

fn set128(vcpu: &Vcpu, n: WHV_REGISTER_NAME, b: &[u8; 16]) {
    let mut v: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
    v.Reg128 = WHV_UINT128 { Anonymous: WHV_UINT128_0 {
        Low64: u64::from_le_bytes(b[..8].try_into().unwrap()),
        High64: u64::from_le_bytes(b[8..].try_into().unwrap()),
    } };
    set(vcpu, n, v);
}

fn read_registers(vcpu: &Vcpu) -> Registers {
    let r32 = |n| unsafe { get(vcpu, n).Reg64 as u32 };
    let fp = unsafe { get(vcpu, WHvX64RegisterFpControlStatus).FpControlStatus.Anonymous };
    Registers {
        integer: INTEGER.map(|(n, _)| r32(n)),
        ebp: r32(WHvX64RegisterRbp),
        x87: X87 {
            control: fp.FpControl,
            status: fp.FpStatus,
            tag: fp.FpTag,
            st: std::array::from_fn(|i| get128(vcpu, WHvX64RegisterFpMmx0 + i as i32)[..10].try_into().unwrap()),
        },
        mxcsr: unsafe { get(vcpu, WHvX64RegisterXmmControlStatus).XmmControlStatus.Anonymous.XmmStatusControl },
        xmm: std::array::from_fn(|i| get128(vcpu, WHvX64RegisterXmm0 + i as i32)),
    }
}

fn write_registers(vcpu: &Vcpu, r: &Resume) {
    if let Some(v) = &r.integer {
        for ((n, _), v) in INTEGER.iter().zip(v) {
            set64(vcpu, *n, *v as u64);
        }
    }
    set64(vcpu, WHvX64RegisterRbp, r.ebp as u64);
    if let Some(x) = &r.x87 {
        // the fields that are not in `X87` (last instruction and operand) keep their value
        let mut v = get(vcpu, WHvX64RegisterFpControlStatus);
        let mut fp = unsafe { v.FpControlStatus.Anonymous };
        fp.FpControl = x.control;
        fp.FpStatus = x.status;
        fp.FpTag = x.tag;
        v.FpControlStatus.Anonymous = fp;
        set(vcpu, WHvX64RegisterFpControlStatus, v);
        for (i, st) in x.st.iter().enumerate() {
            let mut b = [0u8; 16];
            b[..10].copy_from_slice(st);
            set128(vcpu, WHvX64RegisterFpMmx0 + i as i32, &b);
        }
    }
    if let Some((mxcsr, xmm)) = &r.sse {
        let mut v = get(vcpu, WHvX64RegisterXmmControlStatus);
        let mut s = unsafe { v.XmmControlStatus.Anonymous };
        s.XmmStatusControl = *mxcsr;
        v.XmmControlStatus.Anonymous = s;
        set(vcpu, WHvX64RegisterXmmControlStatus, v);
        for (i, x) in xmm.iter().enumerate() {
            set128(vcpu, WHvX64RegisterXmm0 + i as i32, x);
        }
    }
}

/// Go on in 32-bit user mode. FS is not touched: its base is the TEB.
pub fn enter_user(vcpu: &Vcpu, eip: u64, esp: u64, eflags: u64) {
    let data = GdtBuilder::make_segment(DS32, 0, 0xFFFF_FFFF, 0xC0F3);
    set(vcpu, WHvX64RegisterCs, WHV_REGISTER_VALUE { Segment: GdtBuilder::make_segment(CS32, 0, 0xFFFF_FFFF, 0xC0FB) });
    for n in [WHvX64RegisterSs, WHvX64RegisterDs, WHvX64RegisterEs] {
        set(vcpu, n, WHV_REGISTER_VALUE { Segment: data });
    }
    set64(vcpu, WHvX64RegisterRip, eip & 0xFFFF_FFFF);
    set64(vcpu, WHvX64RegisterRsp, esp & 0xFFFF_FFFF);
    set64(vcpu, WHvX64RegisterRflags, (eflags & USER_FLAGS) | ENTRY_FLAGS);
}

fn dispatch(vcpu: &Vcpu, mem: &mut GuestMemoryManager, dispatcher: u64, esp: u64, record: &[u8; RECORD_SIZE],
    context: &[u8; CONTEXT_SIZE]) -> bool {
    if dispatcher == 0 {
        return false;
    }
    let Some((sp, f)) = build_frame(esp, record, context) else { return false };
    if !mem.write_gva(sp, &f) {
        return false;
    }
    enter_user(vcpu, dispatcher, sp, ENTRY_FLAGS);
    true
}

/// Hand a CPU exception to ntdll32!KiUserExceptionDispatcher. False = the user stack is not usable.
pub fn deliver(vcpu: &Vcpu, mem: &mut GuestMemoryManager, dispatcher: u64, at: &Interrupted, ex: &Exception) -> bool {
    let context = build_context(&read_registers(vcpu), at);
    dispatch(vcpu, mem, dispatcher, at.rsp, &build_record(ex), &context)
}

pub type Context = [u8; CONTEXT_SIZE];

/// The registers of a thread that goes on at `at` later.
pub fn save(vcpu: &Vcpu, at: &Interrupted) -> Context {
    build_context(&read_registers(vcpu), at)
}

/// Go on with saved registers. Returns the new EIP.
pub fn load(vcpu: &Vcpu, c: &Context) -> Option<u64> {
    let r = parse_context(c)?;
    write_registers(vcpu, &r);
    enter_user(vcpu, r.eip as u64, r.esp as u64, r.eflags as u64);
    Some(r.eip as u64)
}

/// Start registers of a new thread: EIP, ESP and the FPU control words stay, everything else is zero.
pub fn new_thread(c: &Context) -> Context {
    let mut c = *c;
    for (_, o) in INTEGER {
        put32(&mut c, o, 0);
    }
    put32(&mut c, EBP, 0);
    put32(&mut c, 0x04, 0);
    put32(&mut c, 0x18, 0);
    put16(&mut c, FXSAVE, 0x27F);
    put16(&mut c, FXSAVE + 2, 0);
    c[FXSAVE + 4] = 0;
    c[FXSAVE + 0x20..FXSAVE + 0x120].fill(0);
    c
}

/// NtRaiseException(record, context): the program supplies both itself (RaiseException does).
pub fn deliver_given(vcpu: &Vcpu, mem: &mut GuestMemoryManager, dispatcher: u64, record: u64, context: u64) -> bool {
    let (mut r, mut c) = ([0u8; RECORD_SIZE], [0u8; CONTEXT_SIZE]);
    if !mem.read_gva(record, &mut r) || !mem.read_gva(context, &mut c) {
        return false;
    }
    dispatch(vcpu, mem, dispatcher, get32(&c, ESP) as u64, &r, &c)
}

/// NtContinue: go on with the registers of an x86 CONTEXT in guest memory. Returns the new EIP.
pub fn resume_context(vcpu: &Vcpu, mem: &GuestMemoryManager, context: u64) -> Option<u64> {
    let mut c = [0u8; CONTEXT_SIZE];
    if !mem.read_gva(context, &mut c) {
        return None;
    }
    let r = parse_context(&c)?;
    write_registers(vcpu, &r);
    enter_user(vcpu, r.eip as u64, r.esp as u64, r.eflags as u64);
    Some(r.eip as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registers() -> Registers {
        Registers {
            integer: [0xD1, 0x51, 0xB0, 0xD0, 0xC0, 0xA0],
            ebp: 0x0018_FF80,
            x87: X87 { control: 0x027F, status: 0x3800, tag: 0x81, st: std::array::from_fn(|i| [i as u8 + 1; 10]) },
            mxcsr: 0x1F80,
            xmm: std::array::from_fn(|i| [0x10 + i as u8; 16]),
        }
    }

    const AT: Interrupted = Interrupted { rip: 0x0040_1234, rsp: 0x0018_FF43, rflags: 0x246 };

    #[test]
    fn context_offsets() {
        let c = build_context(&registers(), &AT);
        // the offsets ntdll32!RtlCaptureContext writes to
        for (o, v) in [(0xB0, 0xA0), (0xAC, 0xC0), (0xA8, 0xD0), (0xA4, 0xB0), (0xA0, 0x51), (0x9C, 0xD1),
            (0xBC, 0x23), (0x98, 0x2B), (0x94, 0x2B), (0x90, 0x53), (0x8C, 0x2B), (0xC8, 0x2B),
            (0xC0, 0x246), (0xB8, 0x0040_1234), (0xB4, 0x0018_FF80), (0xC4, 0x0018_FF43), (0x00, 0x1_003F)] {
            assert_eq!(get32(&c, o), v, "offset {:#x}", o);
        }
        assert!(c[0x04..0x1C].iter().all(|b| *b == 0), "debug registers");
        assert_eq!(get32(&c, 0x1C), 0xFFFF_027F);
        assert_eq!(get32(&c, 0x24), 0xFFFF_3FFC); // registers 0 and 7 in use
        assert_eq!(c[0x38..0x42], [1; 10]);
        assert_eq!(get32(&c, 0xE4), 0x1F80);
        assert_eq!(c[0x16C..0x17C], [0x10; 16]);
        assert_eq!(c[0x1DC..0x1EC], [0x17; 16]);
    }

    #[test]
    fn record_truncates_to_32_bits() {
        let r = build_record(&Exception { code: 0xC000_0005, address: 0x0040_1234, params: vec![1, u64::MAX] });
        assert_eq!([0, 4, 8, 0xC, 0x10, 0x14, 0x18, 0x1C].map(|o| get32(&r, o)),
            [0xC000_0005, 0, 0, 0x0040_1234, 2, 1, 0xFFFF_FFFF, 0]);
        let many = build_record(&Exception { code: 1, address: 0, params: vec![7; 20] });
        assert_eq!(get32(&many, 0x10), 15);
        assert_eq!(get32(&many, 0x4C), 7);
    }

    #[test]
    fn frame_pointers() {
        let record = build_record(&Exception { code: 0x8000_0003, address: 0x0040_1234, params: vec![0] });
        let context = build_context(&registers(), &AT);
        let (sp, f) = build_frame(AT.rsp, &record, &context).unwrap();
        assert_eq!(sp % 16, 0);
        assert!(sp + f.len() as u64 <= AT.rsp);
        let at = |p: usize, n: usize| { let o = (get32(&f, p) as u64 - sp) as usize; &f[o..o + n] };
        assert_eq!(at(0, RECORD_SIZE), record);
        assert_eq!(at(4, CONTEXT_SIZE), context);
        assert!(build_frame(0x100, &record, &context).is_none());
    }

    #[test]
    fn context_round_trip() {
        let r = registers();
        let got = parse_context(&build_context(&r, &AT)).unwrap();
        assert_eq!(got, Resume { eip: 0x0040_1234, esp: 0x0018_FF43, ebp: r.ebp, eflags: 0x246,
            integer: Some(r.integer), x87: Some(r.x87), sse: Some((r.mxcsr, r.xmm)) });
    }

    #[test]
    fn context_flags_are_honoured() {
        let mut c = build_context(&registers(), &AT);
        put32(&mut c, 0, 0x1_0001);
        let got = parse_context(&c).unwrap();
        assert!(got.integer.is_none() && got.x87.is_none() && got.sse.is_none());
        put32(&mut c, 0, 0x1_0007 | CONTEXT_FLOATING_POINT);
        let got = parse_context(&c).unwrap();
        assert_eq!(got.x87, Some(registers().x87)); // from FloatSave
        assert!(got.integer.is_some() && got.sse.is_none());
        put32(&mut c, 0, 0x1_0002);
        assert!(parse_context(&c).is_none());
    }

    #[test]
    fn reserved_mxcsr_bits_are_dropped() {
        let mut c = build_context(&registers(), &AT);
        put32(&mut c, 0xE4, 0xFFFF_1F80);
        assert_eq!(parse_context(&c).unwrap().sse.unwrap().0, 0x1F80);
    }
}
