//! Is the first code that runs in the original code section really the program?
//!
//! Not always. VMProtect 3.12 jumps through `ret` instructions that it finds in the original code, and it puts pieces of its
//! own virtual machine into the space that virtualized functions leave free. If the tool stopped there, the entry point
//! would be wrong, and `--coverage` would decode from the middle of something.
//!
//! `judge` decodes a few instructions. Code of the program calls something in its own section or in a DLL, or returns to
//! Windows with the stack as it found it. Code of the protector soon jumps back out, saves or loads the flags, returns to a
//! value it has pushed or to the protector, or has instructions that no compiler makes. `Gate` lets such a piece run: the
//! code section is executable, the rest of the image is not, so the way back faults and the search goes on.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::coverage;
use crate::hypervisor::GuestMemoryManager;

const NO_EXECUTE: u64 = 1 << 63;

#[derive(Debug, PartialEq)]
pub enum Code {
    Program,
    Protector,
}

/// `code`: the original code section. `image`: the whole image. `sp`: the stack pointer at `at`.
pub fn judge(mem: &GuestMemoryManager, at: u64, sp: u64, image: (u64, u64), code: (u64, u64), wide: bool) -> Code {
    let within = |a: u64, r: (u64, u64)| a >= r.0 && a < r.1;
    let mut back = [0u8; 8]; // the return address: a real entry point is called by Windows, or by nobody
    mem.read_gva(sp, &mut back[..if wide { 8 } else { 4 }]);
    let from_image = within(u64::from_le_bytes(back), image);
    let mut at = at;
    let mut depth = 0i64; // what was pushed since the first instruction
    let mut known = true; // is `depth` right?
    for n in 0..64 {
        let mut b = [0u8; 15];
        if !within(at, code) || !mem.read_gva(at, &mut b) {
            return Code::Protector;
        }
        let i = Decoder::with_ip(if wide { 64 } else { 32 }, &b, at, DecoderOptions::NONE).decode();
        if i.is_invalid() || !coverage::plausible(&i) || uses_flags(&i) {
            return Code::Protector;
        }
        if has_cookie(&i, wide) {
            return Code::Program;
        }
        let target = i.near_branch_target();
        match i.flow_control() {
            FlowControl::Return => return if n > 0 && !from_image && (depth == 0 || !known) { Code::Program } else { Code::Protector },
            FlowControl::Call if within(target, code) => return Code::Program,
            FlowControl::IndirectCall => {
                if slot(mem, &i, wide).is_some_and(|p| p > 0xFFFF && !within(p, image)) {
                    return Code::Program; // through the import table
                }
            }
            FlowControl::UnconditionalBranch => {
                at = target;
                continue;
            }
            FlowControl::ConditionalBranch if !within(target, code) => return Code::Protector,
            FlowControl::IndirectBranch => return Code::Protector,
            FlowControl::Interrupt | FlowControl::Exception => return Code::Protector,
            _ => {}
        }
        if !matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
            match stack_change(&i) {
                Some(c) => depth += c,
                None => known = false,
            }
        }
        at = i.next_ip();
    }
    Code::Program
}

/// The value the C runtime of Visual Studio compares its security cookie with. The first thing an entry point of it does is
/// `call __security_init_cookie`, and only that function has the value.
fn has_cookie(i: &Instruction, wide: bool) -> bool {
    let cookie = if wide { 0x2B99_2DDF_A232 } else { 0xBB40_E64E };
    (0..i.op_count()).any(|n| matches!(i.op_kind(n), OpKind::Immediate32 | OpKind::Immediate64) && i.immediate(n) == cookie)
}

/// The code starts in `__security_init_cookie`, called by the protector: it has taken over the entry point itself, which is
/// only that call and a jump. `sp`: the stack pointer at `at`.
pub fn entry_was_moved(mem: &GuestMemoryManager, at: u64, sp: u64, image: (u64, u64), code: (u64, u64), wide: bool) -> bool {
    let mut back = [0u8; 8];
    let mut b = [0u8; 0x60];
    mem.read_gva(sp, &mut back[..if wide { 8 } else { 4 }]);
    let back = u64::from_le_bytes(back);
    back >= image.0 && back < image.1 && !(back >= code.0 && back < code.1) && mem.read_gva(at, &mut b)
        && Decoder::with_ip(if wide { 64 } else { 32 }, &b, at, DecoderOptions::NONE).into_iter().take(20).any(|i| has_cookie(&i, wide))
}

/// Saves or loads the flags.
pub fn uses_flags(i: &Instruction) -> bool {
    matches!(i.mnemonic(), Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq | Mnemonic::Popf | Mnemonic::Popfd | Mnemonic::Popfq)
}

/// The pointer an instruction reads from a fixed address.
fn slot(mem: &GuestMemoryManager, i: &Instruction, wide: bool) -> Option<u64> {
    if i.op0_kind() != OpKind::Memory {
        return None;
    }
    let a = if i.is_ip_rel_memory_operand() { i.ip_rel_memory_address() }
        else if i.memory_base() == Register::None && i.memory_index() == Register::None { i.memory_displacement64() } else { return None };
    let mut b = [0u8; 8];
    mem.read_gva(a, &mut b[..if wide { 8 } else { 4 }]).then(|| u64::from_le_bytes(b))
}

/// How many bytes the instruction adds to the stack. None = cannot be said.
fn stack_change(i: &Instruction) -> Option<i64> {
    if i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register().full_register() == Register::RSP {
        return match i.mnemonic() {
            Mnemonic::Sub | Mnemonic::Add if i.op1_kind() != OpKind::Register && i.op1_kind() != OpKind::Memory =>
                Some(if i.mnemonic() == Mnemonic::Sub { i.immediate(1) as i64 } else { -(i.immediate(1) as i64) }),
            Mnemonic::Lea if i.memory_base().full_register() == Register::RSP && i.memory_index() == Register::None => Some(-(i.memory_displacement64() as i64)),
            Mnemonic::Cmp | Mnemonic::Test => Some(0),
            _ => None,
        };
    }
    if i.mnemonic() == Mnemonic::Leave { None } else { Some(-(i.stack_pointer_increment() as i64)) }
}

/// Lets a piece of the protector run that lies in the original code section.
pub struct Gate {
    code: Vec<u64>,
    others: Vec<u64>,
    pub open: bool,
}

impl Gate {
    pub fn new(mem: &GuestMemoryManager, image: (u64, u64), code: (u64, u64)) -> Self {
        let mut g = Self { code: Vec::new(), others: Vec::new(), open: false };
        for at in (image.0 & !0xFFF..image.1).step_by(0x1000) {
            let Some(e) = mem.entry_address(at) else { continue };
            if at + 0x1000 > code.0 && at < code.1 { g.code.push(e) } else if mem.entry(e) & NO_EXECUTE == 0 { g.others.push(e) }
        }
        g
    }

    /// The CPU's translations must be dropped afterwards.
    pub fn set(&mut self, mem: &mut GuestMemoryManager, open: bool) {
        for (list, run) in [(&self.code, open), (&self.others, !open)] {
            for e in list {
                let v = mem.entry(*e);
                mem.set_entry(*e, if run { v & !NO_EXECUTE } else { v | NO_EXECUTE });
            }
        }
        self.open = open;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const IMAGE: (u64, u64) = (0x40_0000, 0x40_4000);
    const CODE: (u64, u64) = (0x40_1000, 0x40_2000);

    fn check(bytes: &[u8], wide: bool) -> Code {
        check_from(bytes, wide, 0x7700_5678)
    }

    fn check_from(bytes: &[u8], wide: bool, back: u64) -> Code {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(IMAGE.0, 0x4000, None, 2);
        mem.write_gva(CODE.0, bytes);
        mem.write_gva(0x40_2000, &0x7700_1234u64.to_le_bytes()); // an import
        mem.write_gva(0x40_3000, &back.to_le_bytes());
        judge(&mem, CODE.0, 0x40_3000, IMAGE, CODE, wide)
    }

    #[test]
    fn code_of_the_program() {
        // sub rsp,28h; call +0x10
        assert_eq!(check(&[0x48, 0x83, 0xEC, 0x28, 0xE8, 0x10, 0, 0, 0], true), Code::Program);
        // push ebp; mov ebp,esp; call [402000h]
        assert_eq!(check(&[0x55, 0x8B, 0xEC, 0xFF, 0x15, 0, 0x20, 0x40, 0], false), Code::Program);
        // a function without calls: push rbx; xor eax,eax; pop rbx; ret
        assert_eq!(check(&[0x53, 0x31, 0xC0, 0x5B, 0xC3], true), Code::Program);
    }

    #[test]
    fn code_of_the_protector() {
        assert_eq!(check(&[0xC3, 0x53, 0xE8, 0, 0, 0, 0], true), Code::Protector); // a borrowed ret
        // push [rsp+40h]; popfq; lea rsp,[rsp+60h]; ret
        assert_eq!(check(&[0xFF, 0x74, 0x24, 0x40, 0x9D, 0x48, 0x8D, 0x64, 0x24, 0x60, 0xC3], true), Code::Protector);
        // lea rsp,[rsp+60h]; ret
        assert_eq!(check(&[0x48, 0x8D, 0x64, 0x24, 0x60, 0xC3], true), Code::Protector);
        // jg out of the section
        assert_eq!(check(&[0x0F, 0x8F, 0x47, 0x20, 0, 0, 0x48, 0xF7, 0xD1], true), Code::Protector);
        // cdqe; ret, called from the protector
        assert_eq!(check_from(&[0x48, 0x98, 0xC3], true, 0x40_2800), Code::Protector);
        assert_eq!(check(&[0x48, 0x98, 0xC3], true), Code::Program);
        // push rbp; call out of the section; int3
        assert_eq!(check(&[0x55, 0xE8, 0, 0x20, 0, 0, 0xCC], true), Code::Protector);
        // push ebp; mov ebp,esp; mov edi,0BB40E64Eh; pop ebp; ret, called from the protector: __security_init_cookie
        let cookie = [0x55, 0x8B, 0xEC, 0xBF, 0x4E, 0xE6, 0x40, 0xBB, 0x5D, 0xC3];
        assert_eq!(check_from(&cookie, false, 0x40_2800), Code::Program);
        assert_eq!(check_from(&[0x55, 0x8B, 0xEC, 0xBF, 0x4F, 0xE6, 0x40, 0xBB, 0x5D, 0xC3], false, 0x40_2800), Code::Protector);
        // setae [esp+eax-40013615h]; ret
        assert_eq!(check(&[0x0F, 0x93, 0x84, 0x04, 0xEB, 0xC9, 0xFE, 0xBF, 0xC3], false), Code::Protector);
        // push 12345678h; ret
        assert_eq!(check(&[0x68, 0x78, 0x56, 0x34, 0x12, 0xC3], false), Code::Protector);
    }

    #[test]
    fn gate_changes_what_can_run() {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(IMAGE.0, 0x4000, None, 2);
        mem.set_no_execute(CODE.0, 0x1000, true);
        let mut g = Gate::new(&mem, IMAGE, CODE);
        let runs = |mem: &GuestMemoryManager, a: u64| mem.entry(mem.entry_address(a).unwrap()) & NO_EXECUTE == 0;
        g.set(&mut mem, true);
        assert!(runs(&mem, CODE.0) && !runs(&mem, IMAGE.0) && !runs(&mem, CODE.1));
        g.set(&mut mem, false);
        assert!(!runs(&mem, CODE.0) && runs(&mem, IMAGE.0) && runs(&mem, CODE.1));
    }
}
