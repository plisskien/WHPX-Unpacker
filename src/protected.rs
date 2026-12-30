//! Calls of virtualized functions, for the call log.
//!
//! What remains of a virtualized function is a jump or call into the protector: at its first instruction (VMProtect) or
//! behind its first instructions (Themida). With `--coverage` the tool sees every step from the program's code section into
//! the protector. If it starts at such a stub, the function and its arguments go into the call log, and when it comes back
//! also its result. Calls into DLLs that are made in between belong to that function, which the return addresses on the stack
//! do not tell.
//!
//! VMProtect replaces calls of imported functions by calls into the protector too. A function that starts with one looks the
//! same, but the next thing that happens is that DLL call, with the instruction behind the stub as the return address.
//!
//! Limit: virtualized functions that call each other inside the virtual machine (VMProtect) never pass a stub.

use std::collections::{HashMap, HashSet};

use windows_sys::Win32::System::Hypervisor::*;

use crate::hypervisor::{GuestMemoryManager, Vcpu};
use crate::watch::shown;

/// Of one function only so many calls are written down.
const MAX_CALLS: u32 = 200;

struct Entry {
    function: u64,
    back: u64,
    sp: u64,
    logged: bool,
    /// The length of the call log when it was called.
    line: usize,
}

/// How a function starts that leads into the protector.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Stub {
    pub function: u64,
    /// Bytes its first instructions have put on the stack.
    pub pushed: u64,
    /// The address behind the call into the protector, 0 for a jump.
    pub next: u64,
}

/// The protected functions that run now, the innermost last.
#[derive(Default)]
pub struct Stack {
    entries: Vec<Entry>,
    calls: HashMap<u64, u32>,
    /// Functions that only start with a replaced import call.
    ordinary: HashSet<u64>,
}

fn pointer(mem: &GuestMemoryManager, a: u64, wide: bool) -> u64 {
    let mut b = [0u8; 8];
    if mem.read_gva(a, &mut b[..if wide { 8 } else { 4 }]) { u64::from_le_bytes(b) } else { 0 }
}

/// The text at `a`, also an empty one. None = there is no text.
pub fn text_at(mem: &GuestMemoryManager, a: u64) -> Option<Vec<u8>> {
    let mut b = Vec::new();
    let mut c = [0u8; 1];
    while a >= 0x1_0000 && b.len() < 256 && mem.read_gva(a + b.len() as u64, &mut c) {
        if c[0] == 0 {
            return Some(b);
        }
        if !((0x20..0x7F).contains(&c[0]) || matches!(c[0], 9 | 10 | 13)) {
            return None;
        }
        b.push(c[0]);
    }
    None
}

/// RAX RCX RDX RBX RSP RBP RSI RDI R8..R15, with the stack pointer `sp` of the interrupted program.
pub fn all_registers(vcpu: &Vcpu, sp: u64) -> [u64; 16] {
    let names = [WHvX64RegisterRax, WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterRbx, WHvX64RegisterRsp, WHvX64RegisterRbp, WHvX64RegisterRsi,
        WHvX64RegisterRdi, WHvX64RegisterR8, WHvX64RegisterR9, WHvX64RegisterR10, WHvX64RegisterR11, WHvX64RegisterR12, WHvX64RegisterR13,
        WHvX64RegisterR14, WHvX64RegisterR15];
    let mut v = [unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() }; 16];
    let _ = vcpu.get_registers(&names, &mut v);
    let mut r = v.map(|x| unsafe { x.Reg64 });
    r[4] = sp;
    r
}

/// Sets them, except the stack pointer: that one is in the frame of the interrupt.
pub fn set_all_registers(vcpu: &Vcpu, r: &[u64; 16]) {
    let names = [WHvX64RegisterRax, WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterRbx, WHvX64RegisterRbp, WHvX64RegisterRsi,
        WHvX64RegisterRdi, WHvX64RegisterR8, WHvX64RegisterR9, WHvX64RegisterR10, WHvX64RegisterR11, WHvX64RegisterR12, WHvX64RegisterR13,
        WHvX64RegisterR14, WHvX64RegisterR15];
    let mut v = [unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() }; 15];
    for (to, from) in v.iter_mut().zip((0..16).filter(|n| *n != 4)) {
        to.Reg64 = r[from];
    }
    let _ = vcpu.set_registers(&names, &v);
}

fn registers(vcpu: &Vcpu) -> [u64; 5] {
    let names = [WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterR8, WHvX64RegisterR9, WHvX64RegisterRax];
    let mut v = [unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() }; 5];
    let _ = vcpu.get_registers(&names, &mut v);
    v.map(|x| unsafe { x.Reg64 })
}

/// Hardware breakpoints at up to four addresses. The program cannot see them: reading debug registers faults in user mode,
/// and the system call that reads them is answered with zeros.
fn set_breaks(vcpu: &Vcpu, list: &[u64]) {
    let names = [WHvX64RegisterDr0, WHvX64RegisterDr1, WHvX64RegisterDr2, WHvX64RegisterDr3];
    for (n, a) in names.iter().zip(list) {
        let _ = vcpu.set_registers(&[*n], &[WHV_REGISTER_VALUE { Reg64: *a }]);
    }
    let on = (0..list.len().min(4)).fold(0x400u64, |v, n| v | 1 << (2 * n));
    let _ = vcpu.set_registers(&[WHvX64RegisterDr7], &[WHV_REGISTER_VALUE { Reg64: on }]);
}

/// Do what `push register` or `pushf` does. Gives the new stack pointer.
pub fn carry_out_push(vcpu: &Vcpu, mem: &mut GuestMemoryManager, i: &iced_x86::Instruction, sp: u64, flags: u64, wide: bool) -> u64 {
    use iced_x86::Register::*;
    let value = if i.op_count() == 0 { flags & 0xFFFC_FFFF } else {
        let name = match i.op0_register().full_register() {
            RAX => WHvX64RegisterRax, RCX => WHvX64RegisterRcx, RDX => WHvX64RegisterRdx, RBX => WHvX64RegisterRbx, RBP => WHvX64RegisterRbp,
            RSI => WHvX64RegisterRsi, RDI => WHvX64RegisterRdi, R8 => WHvX64RegisterR8, R9 => WHvX64RegisterR9, R10 => WHvX64RegisterR10,
            R11 => WHvX64RegisterR11, R12 => WHvX64RegisterR12, R13 => WHvX64RegisterR13, R14 => WHvX64RegisterR14, R15 => WHvX64RegisterR15,
            _ => WHvX64RegisterRsp, // the CPU is in the exception handler: the program's stack pointer is `sp`
        };
        let mut v = unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() };
        let _ = vcpu.get_registers(&[name], std::slice::from_mut(&mut v));
        if name == WHvX64RegisterRsp { sp } else { unsafe { v.Reg64 } }
    };
    let size = if wide { 8 } else { 4 };
    mem.write_gva(sp - size, &value.to_le_bytes()[..size as usize]);
    sp - size
}

/// What happened when the program's code section and the protector changed places.
pub enum Step {
    /// A protected function was called: its arguments, for `--watch input`.
    Called { function: u64, arguments: Vec<u64>, sp: u64 },
    Returned,
    Nothing,
}

impl Stack {
    /// The CPU goes on at `rip`. `stub`: the function whose stub leads there.
    pub fn on_switch(&mut self, vcpu: &Vcpu, mem: &GuestMemoryManager, rip: u64, sp: u64, stub: Option<Stub>, base: u64, wide: bool, lines: &mut Vec<String>) -> Step {
        let size = if wide { 8 } else { 4 };
        let r = registers(vcpu);
        if let Some(Stub { function, pushed, .. }) = stub.filter(|s| !self.ordinary.contains(&s.function)) {
            let sp = sp + pushed;
            let back = pointer(mem, sp, wide);
            let arguments: Vec<u64> = if wide { r[..4].to_vec() } else { (1..5).map(|n| pointer(mem, sp + 4 * n, false)).collect() };
            if self.entries.last().is_some_and(|e| e.function == function && e.sp == sp && e.back == back && e.line == lines.len()) {
                return Step::Nothing; // seen at its first instruction already
            }
            self.entries.retain(|e| e.sp > sp || e.sp + 0x10_0000 < sp);
            let n = self.calls.entry(function).or_insert(0);
            *n += 1;
            let logged = *n <= MAX_CALLS && lines.len() < 200_000;
            if logged {
                let list: Vec<String> = arguments.iter().map(|a| match text_at(mem, *a) {
                    Some(t) => format!("{:#x} {}", a, if t.is_empty() { "\"\"".into() } else { shown(&t) }),
                    None => format!("{:#x}", a),
                }).collect();
                lines.push(format!("enter\t{:#x}\tprotected+{:#x}\t{}\t{:#x}", function, function - base, list.join(", "), back));
            }
            self.entries.push(Entry { function, back, sp, logged, line: lines.len() });
            return Step::Called { function, arguments, sp };
        }
        if let Some(n) = self.entries.iter().rposition(|e| e.back == rip && sp >= e.sp + size && sp - e.sp < 0x100) {
            let e = self.entries.remove(n);
            // what it had called on the same stack is over too
            self.entries.retain(|x| x.sp > e.sp || e.sp - x.sp > 0x10_0000);
            if e.logged && lines.len() < 200_000 {
                let value = if wide { r[4] } else { r[4] & 0xFFFF_FFFF };
                lines.push(format!("ret\t{:#x}\tprotected+{:#x}\t{:#x}\t", e.back, e.function - base, value));
            }
            return Step::Returned;
        }
        Step::Nothing
    }

    /// The program calls a DLL function that will return to `back`. If the last stub was a replaced import call (or jump, then
    /// `back` is the function's own return address), take back what was written about it.
    pub fn on_dll_call(&mut self, back: u64, lines: &mut Vec<String>) {
        if let Some(e) = self.entries.last().filter(|e| e.line == lines.len() && (back == e.back || back > e.function && back - e.function < 0x80)) {
            if e.logged { lines.pop(); }
            self.ordinary.insert(e.function);
            self.entries.pop();
        }
    }

    /// Hardware breakpoints where the innermost functions return to: that is not always a step out of the protector.
    pub fn break_at_returns(&self, vcpu: &Vcpu) -> Vec<u64> {
        let mut list: Vec<u64> = Vec::new();
        for e in self.entries.iter().rev().filter(|e| e.back >= 0x1_0000) {
            if list.len() < 4 && !list.contains(&e.back) { list.push(e.back); }
        }
        set_breaks(vcpu, &list);
        list
    }

    /// The protected function that a call belongs to, if one runs on this stack.
    pub fn around(&self, sp: u64) -> Option<u64> {
        self.entries.iter().rev().find(|e| e.sp >= sp && e.sp - sp < 0x10_0000).map(|e| e.function)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replaced_import_call_is_no_protected_function() {
        let mut s = Stack::default();
        let mut lines = vec!["enter".to_string()];
        let entry = |function, line| Entry { function, back: 0x40_2000, sp: 0x1000, logged: true, line };
        s.entries.push(entry(0x40_1000, 1));
        s.on_dll_call(0x40_1007, &mut lines); // VMProtect returns behind a filler byte
        assert!(lines.is_empty() && s.entries.is_empty() && s.ordinary.contains(&0x40_1000));
        lines.push("enter".into());
        s.entries.push(entry(0x40_1100, 1));
        s.on_dll_call(0x90_0000, &mut lines); // called by bytecode
        assert_eq!((lines.len(), s.around(0x800)), (1, Some(0x40_1100)));
    }
}
