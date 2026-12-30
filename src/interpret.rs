//! Runs simple instructions of the protector without the guest, for `--follow`.
//!
//! One step in the guest costs an exit of the virtual processor, some 8 microseconds. The strongest virtual machines need
//! hundreds of millions of instructions for one line of code, so `follow.rs` carries out the ordinary ones here. The
//! arithmetic runs on the real CPU, so the flags are the same as in the guest, the undefined ones too.
//! Everything that is not ordinary (system calls, SSE, segment registers, divisions that fail, memory that is not there)
//! is refused, and nothing has changed then: the guest runs that instruction.

use std::arch::asm;

use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::follow::{condition_of, flow_of, holds, is_memory, place_of, Place, Registers};
use crate::hypervisor::GuestMemoryManager;

/// Carry, parity, adjust, zero, sign and overflow: the flags that arithmetic sets.
const ARITHMETIC: u64 = 0x8D5;
/// What `popf` may change in a program: those, the direction, and the bits that only exist to be tested.
const POPF: u64 = ARITHMETIC | 0x400 | 0x24_0000;
const TRAP: u64 = 0x100;

const RAX: usize = 0;
const RDX: usize = 2;
const RSP: usize = 4;
const RBP: usize = 5;

/// An operation on the real CPU, with the flags before and after it.
macro_rules! on_cpu {
    ($op:literal, $a:expr, $b:expr, $f:expr, $size:expr) => {{
        let (mut a, mut f): (u64, u64) = ($a, $f & ARITHMETIC | 2);
        let b: u64 = $b;
        // SAFETY: only the registers named here and the arithmetic flags change, the stack is as before
        unsafe {
            match $size {
                1 => asm!("push {f}", "popfq", concat!($op, " {a:l}, {b:l}"), "pushfq", "pop {f}", a = inout(reg) a, b = in(reg) b, f = inout(reg) f),
                2 => asm!("push {f}", "popfq", concat!($op, " {a:x}, {b:x}"), "pushfq", "pop {f}", a = inout(reg) a, b = in(reg) b, f = inout(reg) f),
                4 => asm!("push {f}", "popfq", concat!($op, " {a:e}, {b:e}"), "pushfq", "pop {f}", a = inout(reg) a, b = in(reg) b, f = inout(reg) f),
                _ => asm!("push {f}", "popfq", concat!($op, " {a}, {b}"), "pushfq", "pop {f}", a = inout(reg) a, b = in(reg) b, f = inout(reg) f),
            }
        }
        (a, $f & !ARITHMETIC | f & ARITHMETIC)
    }};
}

macro_rules! shift_on_cpu {
    ($op:literal, $a:expr, $count:expr, $f:expr, $size:expr) => {{
        let (mut a, mut f): (u64, u64) = ($a, $f & ARITHMETIC | 2);
        // SAFETY: as above
        unsafe {
            match $size {
                1 => asm!("push {f}", "popfq", concat!($op, " {a:l}, cl"), "pushfq", "pop {f}", a = inout(reg) a, in("rcx") $count, f = inout(reg) f),
                2 => asm!("push {f}", "popfq", concat!($op, " {a:x}, cl"), "pushfq", "pop {f}", a = inout(reg) a, in("rcx") $count, f = inout(reg) f),
                4 => asm!("push {f}", "popfq", concat!($op, " {a:e}, cl"), "pushfq", "pop {f}", a = inout(reg) a, in("rcx") $count, f = inout(reg) f),
                _ => asm!("push {f}", "popfq", concat!($op, " {a}, cl"), "pushfq", "pop {f}", a = inout(reg) a, in("rcx") $count, f = inout(reg) f),
            }
        }
        (a, $f & !ARITHMETIC | f & ARITHMETIC)
    }};
}

macro_rules! one_on_cpu {
    ($op:literal, $a:expr, $f:expr, $size:expr) => {{
        let (mut a, mut f): (u64, u64) = ($a, $f & ARITHMETIC | 2);
        // SAFETY: as above
        unsafe {
            match $size {
                1 => asm!("push {f}", "popfq", concat!($op, " {a:l}"), "pushfq", "pop {f}", a = inout(reg) a, f = inout(reg) f),
                2 => asm!("push {f}", "popfq", concat!($op, " {a:x}"), "pushfq", "pop {f}", a = inout(reg) a, f = inout(reg) f),
                4 => asm!("push {f}", "popfq", concat!($op, " {a:e}"), "pushfq", "pop {f}", a = inout(reg) a, f = inout(reg) f),
                _ => asm!("push {f}", "popfq", concat!($op, " {a}"), "pushfq", "pop {f}", a = inout(reg) a, f = inout(reg) f),
            }
        }
        (a, $f & !ARITHMETIC | f & ARITHMETIC)
    }};
}

/// `mul`, `imul` and `div` with RDX:RAX.
macro_rules! wide_on_cpu {
    ($op:literal, $a:expr, $d:expr, $b:expr, $f:expr, $size:expr) => {{
        let (mut a, mut d, mut f): (u64, u64, u64) = ($a, $d, $f & ARITHMETIC | 2);
        let b: u64 = $b;
        // SAFETY: as above, and the caller has made sure that a division does not fail
        unsafe {
            if $size == 4 {
                asm!("push {f}", "popfq", concat!($op, " {b:e}"), "pushfq", "pop {f}", b = in(reg) b, inout("rax") a, inout("rdx") d, f = inout(reg) f);
            } else {
                asm!("push {f}", "popfq", concat!($op, " {b}"), "pushfq", "pop {f}", b = in(reg) b, inout("rax") a, inout("rdx") d, f = inout(reg) f);
            }
        }
        (a, d, $f & !ARITHMETIC | f & ARITHMETIC)
    }};
}

fn mask(size: usize) -> u64 {
    if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 }
}

fn signed(v: u64, size: usize) -> u64 {
    let n = 64 - 8 * size.min(8) as u32;
    ((v << n) as i64 >> n) as u64
}

/// The machine while one instruction is worked out. Registers change only here, memory is written last.
struct Machine<'a> {
    mem: &'a mut GuestMemoryManager,
    /// Only work out what would be written.
    dry: bool,
    written: Vec<(u64, Vec<u8>)>,
    r: Registers,
    wide: bool,
}

impl Machine<'_> {
    fn place(&self, i: &Instruction, n: u32) -> Option<Place> {
        if i.op_kind(n) == OpKind::Register {
            return match place_of(i.op_register(n)) {
                p @ Place::Register(k, _, _) if k < 16 => Some(p),
                _ => None,
            };
        }
        if !is_memory(i, n) || matches!(i.memory_segment(), Register::FS | Register::GS) {
            return None;
        }
        Some(Place::Memory(self.address(i, n)?, i.memory_size().size()))
    }

    fn address(&self, i: &Instruction, n: u32) -> Option<u64> {
        let a = i.virtual_address(n, 0, |reg, _, _| match reg {
            Register::ES | Register::CS | Register::SS | Register::DS => Some(0),
            _ => match place_of(reg) { Place::Register(k, _, size) if k < 16 => Some(self.r[k] & mask(size)), _ => None },
        })?;
        Some(if self.wide { a } else { a & 0xFFFF_FFFF })
    }

    fn load(&self, p: Place) -> Option<u64> {
        match p {
            Place::Register(k, first, size) => Some(self.r[k] >> (8 * first) & mask(size)),
            Place::Memory(a, size @ 1..=8) => {
                let mut b = [0u8; 8];
                self.mem.read_gva(a, &mut b[..size]).then(|| u64::from_le_bytes(b))
            }
            _ => None,
        }
    }

    fn operand(&self, i: &Instruction, n: u32, size: usize) -> Option<u64> {
        match self.place(i, n) {
            Some(p) => self.load(p),
            None => i.try_immediate(n).ok().map(|v| v & mask(size)),
        }
    }

    fn store(&mut self, p: Place, v: u64) -> bool {
        match p {
            Place::Register(k, _, 4) => self.r[k] = v & 0xFFFF_FFFF,
            Place::Register(k, first, size) => {
                let m = mask(size) << (8 * first);
                self.r[k] = self.r[k] & !m | v << (8 * first) & m;
            }
            Place::Memory(a, size) if size <= 8 => return self.write(a, &v.to_le_bytes()[..size]),
            _ => return false,
        }
        true
    }

    fn write(&mut self, a: u64, b: &[u8]) -> bool {
        if self.dry {
            self.written.push((a, b.to_vec()));
            return self.mem.read_gva(a, &mut vec![0; b.len()]);
        }
        self.mem.write_gva(a, b)
    }

    fn push(&mut self, v: u64) -> bool {
        let slot = if self.wide { 8 } else { 4 };
        let to = self.r[RSP].wrapping_sub(slot) & mask(slot as usize);
        if !self.write(to, &v.to_le_bytes()[..slot as usize]) {
            return false;
        }
        self.r[RSP] = to;
        true
    }

    fn pop(&mut self) -> Option<u64> {
        let slot = if self.wide { 8 } else { 4 };
        let v = self.load(Place::Memory(self.r[RSP], slot))?;
        self.r[RSP] = self.r[RSP].wrapping_add(slot as u64) & mask(slot);
        Some(v)
    }
}

/// Carries out `i`. None = this one is for the guest, and nothing has changed. Else the address of the next instruction.
pub fn run(mem: &mut GuestMemoryManager, r: &mut Registers, flags: &mut u64, i: &Instruction, wide: bool) -> Option<u64> {
    if i.has_rep_prefix() || i.has_repne_prefix() {
        return None;
    }
    let mut m = Machine { mem, dry: false, written: Vec::new(), r: *r, wide };
    let mut f = *flags & !TRAP;
    let next = go(&mut m, &mut f, i)?;
    *r = m.r;
    *flags = f | *flags & TRAP;
    Some(if wide { next } else { next & 0xFFFF_FFFF })
}

/// What the CPU must hold after an instruction.
pub struct Expected {
    text: String,
    r: Registers,
    flags: u64,
    next: u64,
    written: Vec<(u64, Vec<u8>)>,
}

/// For `--wrong follow-check`: the guest runs the instruction, and this says what should come out.
pub fn expect(mem: &mut GuestMemoryManager, r: &Registers, flags: u64, i: &Instruction, wide: bool) -> Option<Expected> {
    if i.has_rep_prefix() || i.has_repne_prefix() {
        return None;
    }
    let mut m = Machine { mem, dry: true, written: Vec::new(), r: *r, wide };
    let mut f = flags & !TRAP;
    let next = go(&mut m, &mut f, i)?;
    Some(Expected { text: i.to_string(), r: m.r, flags: f, next: if wide { next } else { next & 0xFFFF_FFFF }, written: m.written })
}

impl Expected {
    /// The difference to what the guest did, if there is one.
    pub fn differs(&self, mem: &GuestMemoryManager, r: &Registers, flags: u64, rip: u64) -> Option<String> {
        let mut d = String::new();
        for n in 0..16 {
            if r[n] != self.r[n] { d += &format!(" register {}: {:#x}, guest {:#x};", n, self.r[n], r[n]); }
        }
        let kept = !(TRAP | 0x1_0000);
        if flags & kept != self.flags & kept { d += &format!(" flags {:#x}, guest {:#x};", self.flags & kept, flags & kept); }
        if rip != self.next { d += &format!(" next {:#x}, guest {:#x};", self.next, rip); }
        for (a, b) in &self.written {
            let mut is = vec![0; b.len()];
            mem.read_gva(*a, &mut is);
            if self.text.starts_with("pushf") && is.len() > 1 { is[1] &= !1; } // the trap flag of the tool, taken out afterwards
            if is != *b { d += &format!(" memory {:#x}: {:02x?}, guest {:02x?};", a, b, is); }
        }
        (!d.is_empty()).then(|| format!("{}:{}", self.text, d))
    }
}

fn go(m: &mut Machine, f: &mut u64, i: &Instruction) -> Option<u64> {
    let next = i.next_ip();
    let slot = if m.wide { 8 } else { 4 };
    let done = |ok: bool| ok.then_some(next);
    let op = i.mnemonic();
    match flow_of(i) {
        FlowControl::Next => {}
        FlowControl::UnconditionalBranch | FlowControl::Call if !matches!(i.op_kind(0), OpKind::NearBranch32 | OpKind::NearBranch64) => return None,
        FlowControl::UnconditionalBranch => return Some(i.near_branch_target()),
        FlowControl::IndirectBranch => return m.operand(i, 0, slot),
        FlowControl::ConditionalBranch => {
            use Mnemonic::*;
            if matches!(op, Loop | Loope | Loopne | Jcxz | Jecxz | Jrcxz) {
                return None;
            }
            return Some(if holds(condition_of(i), *f) { i.near_branch_target() } else { next });
        }
        FlowControl::Call => return m.push(next).then(|| i.near_branch_target()),
        FlowControl::IndirectCall => {
            let to = m.operand(i, 0, slot)?;
            return m.push(next).then_some(to);
        }
        FlowControl::Return => {
            if op != Mnemonic::Ret { return None; }
            let to = m.pop()?;
            if i.op_count() == 1 { m.r[RSP] = m.r[RSP].wrapping_add(i.immediate16() as u64) & mask(slot); }
            return Some(to);
        }
        _ => return None,
    }
    match op {
        Mnemonic::Nop | Mnemonic::Prefetchw => Some(next),
        Mnemonic::Mov => {
            let to = m.place(i, 0)?;
            let size = match to { Place::Register(_, _, n) | Place::Memory(_, n) => n, _ => return None };
            let v = m.operand(i, 1, size)?;
            done(m.store(to, v))
        }
        Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
            let (to, from) = (m.place(i, 0)?, m.place(i, 1)?);
            let size = match from { Place::Register(_, _, n) | Place::Memory(_, n) => n, _ => return None };
            let v = m.load(from)?;
            done(m.store(to, if op == Mnemonic::Movzx { v } else { signed(v, size) }))
        }
        Mnemonic::Lea => {
            let a = m.address(i, 1)?;
            let to = m.place(i, 0)?;
            done(m.store(to, a))
        }
        Mnemonic::Push => {
            if i.stack_pointer_increment() != -(slot as i32) || i.op_kind(0) == OpKind::Register && !i.op0_register().is_gpr() { return None; }
            let v = m.operand(i, 0, slot)?;
            done(m.push(v))
        }
        Mnemonic::Pop => {
            if i.stack_pointer_increment() != slot as i32 || i.op_kind(0) != OpKind::Register { return None; }
            let to = m.place(i, 0)?;
            let v = m.pop()?;
            done(m.store(to, v))
        }
        Mnemonic::Pushfd | Mnemonic::Pushfq if i.stack_pointer_increment() == -(slot as i32) => {
            let v = *f & !0x3_0000 | 2;
            done(m.push(v))
        }
        Mnemonic::Popfd | Mnemonic::Popfq if i.stack_pointer_increment() == slot as i32 => {
            let v = m.pop()?;
            if v & TRAP != 0 { return None; }
            *f = *f & !POPF | v & POPF;
            Some(next)
        }
        Mnemonic::Leave if i.stack_pointer_increment() == 0 || m.wide || i.code() == iced_x86::Code::Leaved => {
            m.r[RSP] = m.r[RBP];
            m.r[RBP] = m.pop()?;
            Some(next)
        }
        Mnemonic::Add | Mnemonic::Sub | Mnemonic::Adc | Mnemonic::Sbb | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor | Mnemonic::Cmp | Mnemonic::Test => {
            let to = m.place(i, 0)?;
            let size = match to { Place::Register(_, _, n) | Place::Memory(_, n) => n, _ => return None };
            let (a, b) = (m.load(to)?, m.operand(i, 1, size)?);
            let (v, new) = match op {
                Mnemonic::Add => on_cpu!("add", a, b, *f, size),
                Mnemonic::Sub => on_cpu!("sub", a, b, *f, size),
                Mnemonic::Adc => on_cpu!("adc", a, b, *f, size),
                Mnemonic::Sbb => on_cpu!("sbb", a, b, *f, size),
                Mnemonic::And => on_cpu!("and", a, b, *f, size),
                Mnemonic::Or => on_cpu!("or", a, b, *f, size),
                Mnemonic::Xor => on_cpu!("xor", a, b, *f, size),
                Mnemonic::Cmp => on_cpu!("cmp", a, b, *f, size),
                _ => on_cpu!("test", a, b, *f, size),
            };
            if !matches!(op, Mnemonic::Cmp | Mnemonic::Test) && !m.store(to, v) { return None; }
            *f = new;
            Some(next)
        }
        Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr | Mnemonic::Sar | Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Rcl | Mnemonic::Rcr => {
            let to = m.place(i, 0)?;
            let size = match to { Place::Register(_, _, n) | Place::Memory(_, n) => n, _ => return None };
            let (a, n) = (m.load(to)?, m.operand(i, 1, 1)?);
            let (v, new) = match op {
                Mnemonic::Shl | Mnemonic::Sal => shift_on_cpu!("shl", a, n, *f, size),
                Mnemonic::Shr => shift_on_cpu!("shr", a, n, *f, size),
                Mnemonic::Sar => shift_on_cpu!("sar", a, n, *f, size),
                Mnemonic::Rol => shift_on_cpu!("rol", a, n, *f, size),
                Mnemonic::Ror => shift_on_cpu!("ror", a, n, *f, size),
                Mnemonic::Rcl => shift_on_cpu!("rcl", a, n, *f, size),
                _ => shift_on_cpu!("rcr", a, n, *f, size),
            };
            if !m.store(to, v) { return None; }
            *f = new;
            Some(next)
        }
        Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Neg | Mnemonic::Not => {
            let to = m.place(i, 0)?;
            let size = match to { Place::Register(_, _, n) | Place::Memory(_, n) => n, _ => return None };
            let a = m.load(to)?;
            let (v, new) = match op {
                Mnemonic::Inc => one_on_cpu!("inc", a, *f, size),
                Mnemonic::Dec => one_on_cpu!("dec", a, *f, size),
                Mnemonic::Neg => one_on_cpu!("neg", a, *f, size),
                _ => (!a, *f),
            };
            if !m.store(to, v) { return None; }
            *f = new;
            Some(next)
        }
        Mnemonic::Imul if i.op_count() >= 2 => {
            let to = m.place(i, 0)?;
            let Place::Register(_, _, size @ 2..=8) = to else { return None };
            let (a, b) = if i.op_count() == 2 { (m.load(to)?, m.operand(i, 1, size)?) } else { (m.operand(i, 1, size)?, m.operand(i, 2, size)?) };
            let (v, new) = match size {
                2 => { let (v, new) = imul16(a, b, *f); (v, new) }
                4 => imul32(a, b, *f),
                _ => imul64(a, b, *f),
            };
            *f = new;
            done(m.store(to, v))
        }
        Mnemonic::Mul | Mnemonic::Imul | Mnemonic::Div => {
            let from = m.place(i, 0)?;
            let size = match from { Place::Register(_, _, n) | Place::Memory(_, n) if n == 4 || n == 8 => n, _ => return None };
            let b = m.load(from)?;
            let (a, d) = (m.r[RAX] & mask(size), m.r[RDX] & mask(size));
            let (a, d, new) = match op {
                Mnemonic::Mul => wide_on_cpu!("mul", a, d, b, *f, size),
                Mnemonic::Imul => wide_on_cpu!("imul", a, d, b, *f, size),
                _ if b > d => wide_on_cpu!("div", a, d, b, *f, size),
                _ => return None, // it raises an exception
            };
            (m.r[RAX], m.r[RDX]) = (a & mask(size), d & mask(size));
            *f = new;
            Some(next)
        }
        Mnemonic::Xchg => {
            let (p, q) = (m.place(i, 0)?, m.place(i, 1)?);
            let (a, b) = (m.load(p)?, m.load(q)?);
            // the one in memory first: only that can fail
            let ok = if matches!(q, Place::Memory(..)) { m.store(q, a) && m.store(p, b) } else { m.store(p, b) && m.store(q, a) };
            done(ok)
        }
        Mnemonic::Cmpxchg => {
            let to = m.place(i, 0)?;
            let size = match to { Place::Register(_, _, n) | Place::Memory(_, n) => n, _ => return None };
            let (old, new) = (m.load(to)?, m.operand(i, 1, size)?);
            let accumulator = Place::Register(RAX, 0, size);
            let a = m.load(accumulator)?;
            let (_, flags) = on_cpu!("cmp", a, old, *f, size);
            if !(if a == old { m.store(to, new) } else { m.store(accumulator, old) }) { return None; }
            *f = flags;
            Some(next)
        }
        Mnemonic::Bswap => {
            let to = m.place(i, 0)?;
            let v = m.load(to)?;
            match to {
                Place::Register(_, _, 4) => done(m.store(to, (v as u32).swap_bytes() as u64)),
                Place::Register(_, _, 8) => done(m.store(to, v.swap_bytes())),
                _ => None,
            }
        }
        Mnemonic::Cbw | Mnemonic::Cwde | Mnemonic::Cdqe => {
            let n = match op { Mnemonic::Cbw => 1, Mnemonic::Cwde => 2, _ => 4 };
            let v = signed(m.r[RAX], n);
            done(m.store(Place::Register(RAX, 0, 2 * n), v))
        }
        Mnemonic::Cwd | Mnemonic::Cdq | Mnemonic::Cqo => {
            let n = match op { Mnemonic::Cwd => 2, Mnemonic::Cdq => 4, _ => 8 };
            let v = if m.r[RAX] >> (8 * n - 1) & 1 != 0 { u64::MAX } else { 0 };
            done(m.store(Place::Register(RDX, 0, n), v))
        }
        Mnemonic::Lahf => done(m.store(Place::Register(RAX, 1, 1), *f & 0xD5 | 2)),
        Mnemonic::Sahf => {
            *f = *f & !0xD5 | m.r[RAX] >> 8 & 0xD5;
            Some(next)
        }
        Mnemonic::Stc => { *f |= 1; Some(next) }
        Mnemonic::Clc => { *f &= !1; Some(next) }
        Mnemonic::Cmc => { *f ^= 1; Some(next) }
        _ => {
            let cc = condition_of(i);
            if cc == iced_x86::ConditionCode::None { return None; }
            let to = m.place(i, 0)?;
            if i.op_count() == 1 {
                return if is_set(op) { done(m.store(to, holds(cc, *f) as u64)) } else { None };
            }
            // cmov reads its source in any case, and clears the upper half of a 64-bit register in any case
            let (a, b) = (m.load(to)?, m.load(m.place(i, 1)?)?);
            done(m.store(to, if holds(cc, *f) { b } else { a }))
        }
    }
}

fn is_set(op: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(op, Seta | Setae | Setb | Setbe | Sete | Setg | Setge | Setl | Setle | Setne | Setno | Setnp | Setns | Seto | Setp | Sets)
}

fn imul16(a: u64, b: u64, f: u64) -> (u64, u64) {
    let (mut a, mut g) = (a, f & ARITHMETIC | 2);
    // SAFETY: only these registers and the arithmetic flags change
    unsafe { asm!("push {f}", "popfq", "imul {a:x}, {b:x}", "pushfq", "pop {f}", a = inout(reg) a, b = in(reg) b, f = inout(reg) g) };
    (a, f & !ARITHMETIC | g & ARITHMETIC)
}

fn imul32(a: u64, b: u64, f: u64) -> (u64, u64) {
    let (mut a, mut g) = (a, f & ARITHMETIC | 2);
    // SAFETY: as above
    unsafe { asm!("push {f}", "popfq", "imul {a:e}, {b:e}", "pushfq", "pop {f}", a = inout(reg) a, b = in(reg) b, f = inout(reg) g) };
    (a, f & !ARITHMETIC | g & ARITHMETIC)
}

fn imul64(a: u64, b: u64, f: u64) -> (u64, u64) {
    let (mut a, mut g) = (a, f & ARITHMETIC | 2);
    // SAFETY: as above
    unsafe { asm!("push {f}", "popfq", "imul {a}, {b}", "pushfq", "pop {f}", a = inout(reg) a, b = in(reg) b, f = inout(reg) g) };
    (a, f & !ARITHMETIC | g & ARITHMETIC)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    const CODE: u64 = 0x40_1000;
    const STACK: u64 = 0x40_3F00;

    /// Runs the code to its end and gives the registers and flags.
    fn go_through(code: &[u8], start: Registers, wide: bool) -> (Registers, u64) {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x40_0000, 0x4000, None, 2);
        let (mut r, mut f, mut at) = (start, 0x202 | TRAP, CODE);
        r[RSP] = STACK;
        while at < CODE + code.len() as u64 {
            let i = Decoder::with_ip(if wide { 64 } else { 32 }, &code[(at - CODE) as usize..], at, DecoderOptions::NONE).decode();
            at = run(&mut mem, &mut r, &mut f, &i, wide).unwrap_or_else(|| panic!("refused: {}", i));
        }
        assert!(f & TRAP != 0, "the trap flag of the tool stays");
        (r, f)
    }

    #[test]
    fn arithmetic_and_flags() {
        // mov eax,-1; add eax,1; adc ebx,0; mov cl,4; mov dx,8001h; shl dx,cl; neg r8b
        let mut r: Registers = [0; 16];
        (r[0], r[8]) = (u64::MAX, 0x1234_5601);
        let (r, f) = go_through(&[0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0x83, 0xC0, 1, 0x83, 0xD3, 0, 0xB1, 4, 0x66, 0xBA, 1, 0x80, 0x66, 0xD3, 0xE2, 0x41, 0xF6, 0xD8], r, true);
        assert_eq!((r[0], r[3], r[2], r[8]), (0, 1, 0x10, 0x1234_56FF));
        assert_eq!(f & (0x81), 0x81, "carry and sign after neg");
    }

    #[test]
    fn stack_calls_and_jumps() {
        // push 5; call +1; hlt (never runs); pop rax (return address); pop rbx; cmp ebx,5; je +2; ud2; sete cl; xchg rbx,rcx
        let code = [0x6A, 5, 0xE8, 1, 0, 0, 0, 0xF4, 0x58, 0x5B, 0x83, 0xFB, 5, 0x74, 2, 0x0F, 0x0B, 0x0F, 0x94, 0xC1, 0x48, 0x87, 0xD9];
        let (r, _) = go_through(&code, [0; 16], true);
        assert_eq!((r[0], r[3], r[1], r[RSP]), (CODE + 7, 1, 5, STACK));
    }

    #[test]
    fn multiply_and_divide() {
        // imul ecx,ecx,0A0D3h; mov eax,ecx; xor edx,edx; mov esi,6311h; div esi
        let mut r: Registers = [0; 16];
        r[1] = 77;
        let code = [0x69, 0xC9, 0xD3, 0xA0, 0, 0, 0x8B, 0xC1, 0x33, 0xD2, 0xBE, 0x11, 0x63, 0, 0, 0xF7, 0xF6];
        for wide in [true, false] {
            let (r, _) = go_through(&code, r, wide);
            assert_eq!((r[0], r[2]), (77 * 0xA0D3 / 0x6311, 77 * 0xA0D3 % 0x6311));
        }
    }

    #[test]
    fn what_the_guest_must_do() {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x40_0000, 0x4000, None, 2);
        // syscall; cpuid; mov rax,gs:[30h]; div ecx (by zero); mov [rbx],eax (not in memory); pxor xmm0,xmm1; rep movsb
        for code in [&[0x0F, 0x05][..], &[0x0F, 0xA2], &[0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0, 0, 0], &[0xF7, 0xF1], &[0x89, 0x03], &[0x66, 0x0F, 0xEF, 0xC1], &[0xF3, 0xA4]] {
            let i = Decoder::with_ip(64, code, CODE, DecoderOptions::NONE).decode();
            let mut r: Registers = [7; 16];
            (r[1], r[3], r[RSP]) = (0, 0x9000_0000, STACK);
            let (before, mut f) = (r, 0x202);
            assert!(run(&mut mem, &mut r, &mut f, &i, true).is_none() && r == before && f == 0x202, "{}", i);
        }
    }
}
