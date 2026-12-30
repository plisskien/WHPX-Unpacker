//! `--coverage` for EXE and DLL files: which code of the program ran, and which branches are still open.
//!
//! At the entry point the decrypted code section is decoded from what is certainly code: the entry point, exports, the
//! functions of the list, and everything they call or jump to. Pointers in data, `.pdata` and switch tables are only
//! followed if all code behind them decodes cleanly. Every basic block gets a one-shot `int3` at its first byte. When
//! it is hit, the byte is put back and the block counts as "ran".
//!
//! An open branch is a conditional jump that ran, but only ever went one way. For each one the report shows the compare,
//! the call before it, and which Windows functions and texts lie behind the side that never ran. That is the list of
//! places where another input can uncover something new.
//!
//! Limits: bytecode is not decoded, so a virtualized function is only its stub. Code behind a call into the protector
//! is added when that call returns there.
//!
//! Protectors check the code while the program runs (VMProtect 3.12 does). So the code section exists twice: the copy with
//! breakpoints is there only while the code section itself runs. Then nothing else of the image is executable, and the first
//! fetch in the protector or a DLL brings back the clean copy. A program that checks its code from inside its code section
//! still sees the breakpoints.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register};

use crate::hypervisor::GuestMemoryManager;
use crate::protected::Stub;

/// What a byte of the code section is.
const START: u8 = 1;
const INSIDE: u8 = 2;
const TABLE: u8 = 3;

pub struct Map {
    bits: u32,
    base: u64,
    /// The image as it was at the entry point, without breakpoints.
    image: Vec<u8>,
    code: (u64, u64),
    state: Vec<u8>,
    leaders: BTreeSet<u64>,
    functions: BTreeMap<u64, String>,
    /// Targets of switch tables, by the address of the jump.
    tables: HashMap<u64, Vec<u64>>,
    /// Breakpoints that were not hit yet: address -> original byte.
    armed: HashMap<u64, u8>,
    /// Blocks that ran, with the number of the next line of the call log.
    hit: BTreeMap<u64, usize>,
    /// Addresses found in instructions that may be functions.
    maybe: Vec<u64>,
    /// Code still to follow: address, strict, and the switch it is a case of (None = it is a function).
    todo: Vec<(u64, bool, Option<u64>)>,
    /// Pages of the code section: address, page table entry, clean page, page with breakpoints.
    pages: Vec<(u64, u64, u64, u64)>,
    /// Page table entries of the rest of the image.
    others: Vec<u64>,
    /// The copy with breakpoints is in place.
    marked: bool,
    /// Where the stubs of virtualized functions lead: address in the protector -> function.
    stubs: HashMap<u64, Vec<Stub>>,
    /// Virtualized functions that start with obfuscated code of the protector. Their breakpoint stays.
    obscured: HashSet<u64>,
}

const NO_EXECUTE: u64 = 1 << 63;
const DIRTY: u64 = 1 << 6;
const FRAME: u64 = 0x000F_FFFF_FFFF_F000;

struct Block {
    function: u64,
    next: Vec<u64>,
    /// Conditional jump at the end: its address, the compare and the jump as text, target, next instruction.
    branch: Option<(u64, String, u64, u64)>,
    calls: Vec<u64>,
    apis: Vec<String>,
    texts: Vec<String>,
    /// The last call before the end: name and return address.
    last_call: Option<(String, u64)>,
    protector: bool,
}

/// A branch of which only one side ran. Addresses are RVAs.
pub struct Open {
    pub at: u64,
    pub function: String,
    pub test: String,
    pub unseen: u64,
    pub jumped: bool,
    pub after: Option<(String, u64)>,
    /// Blocks that never ran and can be reached through this side, without those that many sides lead to.
    pub blocks: usize,
    pub apis: Vec<String>,
    pub texts: Vec<String>,
    /// Texts used right before the branch: often what the input is compared with.
    pub near: Vec<String>,
    pub score: usize,
}

pub struct Report {
    pub functions: (usize, usize),
    pub blocks: (usize, usize),
    pub open: Vec<Open>,
    pub lines: Vec<String>,
}

/// False for instructions that compilers do not make, but that the bytes of texts and tables often look like.
pub fn plausible(i: &Instruction) -> bool {
    use Mnemonic::*;
    let empty = i.code() == iced_x86::Code::Add_rm8_r8 && i.len() == 2 && i.op0_kind() == OpKind::Memory; // 00 00
    let far = (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory) && i.memory_base().full_register() == Register::RSP
        && (i.memory_displacement64() as i32).unsigned_abs() > 0x10_0000; // [esp+eax-60D3FFFEh]
    !empty && !far && !i.is_jmp_far() && !i.is_call_far() && !matches!(i.mnemonic(), Ud0 | Ud1 | Insb | Insd | Insw | Outsb | Outsd | Outsw | Arpl
        | Bound | Les | Lds | Into | Daa | Das | Aaa | Aas | Aam | Aad | Salc | Retf | Loopne | Loope | Enter)
}

/// Texts of the C runtime.
fn is_noise_text(t: &str) -> bool {
    matches!(t, "(null)" | "mscoree.dll" | "CorExitProcess" | "AppPolicyGetProcessTerminationMethod" | "e+000" | "runtime error" | "nan" | "inf" | "CONOUT$" | "log" | "log10"
        | "CompareStringEx" | "LCMapStringEx" | "LocaleNameToLCID" | "AreFileApisANSI" | "GetLocaleInfoEx" | "GetUserDefaultLocaleName" | "IsValidLocaleName")
        || t.starts_with("1#")
        || t.starts_with("api-ms-") || t.starts_with("ext-ms-")
}

/// A number that is compared, as the four characters it may stand for.
fn characters(i: &Instruction) -> Option<String> {
    if i.mnemonic() != Mnemonic::Cmp || !matches!(i.op1_kind(), OpKind::Immediate32 | OpKind::Immediate32to64) {
        return None;
    }
    let b = (i.immediate(1) as u32).to_le_bytes();
    b.iter().all(|c| c.is_ascii_graphic()).then(|| b.iter().map(|c| *c as char).collect())
}

/// Functions of the C runtime and the like: reaching them alone is no reason to open a branch.
pub fn is_noise(api: &str) -> bool {
    let f = api.rsplit('!').next().unwrap_or(api);
    const NOISE: &[&str] = &["CriticalSection", "Heap", "LastError", "Tls", "Fls", "Pointer", "ProcessorFeature", "RaiseException", "Unwind",
        "ExceptionFilter", "TerminateProcess", "GetCurrent", "GetStringType", "LCMapString", "ByteToWide", "WideCharToMulti", "GetCPInfo", "GetACP",
        "GetOEMCP", "IsValidCodePage", "GetModuleHandle", "GetStdHandle", "SetStdHandle", "Console", "GetFileType", "SetFilePointer",
        "FlushFileBuffers", "FreeLibrary", "EnvironmentStrings", "GetCommandLine", "GetStartupInfo", "SListHead", "FunctionEntry",
        "FunctionTable", "CaptureContext", "PcToFileHeader", "QueryPerformance", "SystemTimeAsFileTime", "IsDebuggerPresent", "AreFileApis",
        "ExitProcess", "GetModuleFileName", "FreeEnvironment", "SRWLock", "GetProcAddress", "UserDefaultL", "LocaleInfo", "ValidLocale",
        "CloseHandle", "LoadLibraryEx", "ConditionVariable", "InitOnce", "WriteFile", "VirtualProtect", "VirtualQuery", "memcpy", "memset",
        "EnumSystemLocales", "OutputDebugString", "LocalFree", "LocalAlloc", "GlobalFree", "SysFreeString", "RtlUserFiberStart"];
    f.starts_with('#') || api == "code in the protector" || NOISE.iter().any(|n| f.contains(n))
}

impl Map {
    /// Decode the program. `known`: function starts that are certain, with a name (the entry point, exports, the user's
    /// list). `pdata`: the exception directory (RVA, size) of a 64-bit file. `skip`: where not to look for pointers, that
    /// is the code of the protector: a few of its millions of random bytes always look like addresses in the program.
    pub fn new(mem: &GuestMemoryManager, base: u64, size: usize, code: (u64, u64), wide: bool, known: &[(u64, String)], pdata: (u32, u32), skip: &[(u64, u64)]) -> Self {
        let mut image = vec![0u8; size];
        for at in (0..size).step_by(0x1000) {
            let n = 0x1000.min(size - at);
            mem.read_gva(base + at as u64, &mut image[at..at + n]);
        }
        Self::of_image(image, base, code, wide, known, pdata, skip)
    }

    fn of_image(image: Vec<u8>, base: u64, code: (u64, u64), wide: bool, known: &[(u64, String)], pdata: (u32, u32), skip: &[(u64, u64)]) -> Self {
        let code = (code.0, code.1.min(base + image.len() as u64).max(code.0));
        let mut m = Self { bits: if wide { 64 } else { 32 }, base, image, code, state: vec![0; (code.1 - code.0) as usize], leaders: BTreeSet::new(),
            functions: BTreeMap::new(), tables: HashMap::new(), armed: HashMap::new(), hit: BTreeMap::new(), maybe: Vec::new(), todo: Vec::new(),
            pages: Vec::new(), others: Vec::new(), marked: false, stubs: HashMap::new(), obscured: HashSet::new() };
        for (at, name) in known {
            if m.in_code(*at) && m.walk(*at, false) {
                m.functions.insert(*at, name.clone());
            }
        }
        if wide {
            m.functions_of_pdata(pdata);
        }
        m.pointers_in_data(skip);
        m.follow_maybe();
        for f in m.functions.keys().copied().collect::<Vec<_>>() {
            m.add_stub(f);
        }
        m
    }

    /// VMProtect lets some virtualized functions start with obfuscated code: it saves a register and the flags, which no
    /// compiler does. What follows cannot be decoded (jumps that are never taken lead nowhere).
    fn is_obscured(&self, f: u64) -> bool {
        let mut at = f;
        for n in 0..4 {
            let Some(i) = self.decode(at) else { return false };
            let flags = matches!(i.mnemonic(), Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq);
            if flags { return true }
            if i.flow_control() != FlowControl::Next || n == 0 && !(i.mnemonic() == Mnemonic::Push && i.op0_kind() == OpKind::Register) {
                return false;
            }
            at = i.next_ip();
        }
        false
    }

    /// The first instruction of an obscured function, whose breakpoint has just been hit. The caller has to carry it out.
    pub fn first_of_obscured(&self, at: u64) -> Option<Instruction> {
        if self.obscured.contains(&at) { self.decode(at) } else { None }
    }

    /// The CPU has come from the code section to `target` in the protector. If a function that was not known starts with that
    /// call, add it: only bytecode knows the address of such a one, for example a callback for qsort.
    fn discover(&mut self, mem: &GuestMemoryManager, target: u64, sp: u64) {
        let slot = self.bits as u64 / 8;
        let word = |a: u64| { let mut b = [0u8; 8]; mem.read_gva(a, &mut b[..slot as usize]); u64::from_le_bytes(b) };
        let next = word(sp);
        if !self.in_code(next) || self.stubs.get(&target).is_some_and(|l| l.iter().any(|s| s.next == next)) {
            return;
        }
        let call = next - 5;
        if self.decode(call).is_none_or(|i| i.near_branch_target() != target || i.next_ip() != next) {
            return;
        }
        for (f, back) in [(call, sp + slot), (call.saturating_sub(5), sp + 2 * slot)] {
            let starts = f == call || self.decode(f).is_some_and(|i| i.mnemonic() == Mnemonic::Push && i.next_ip() == call);
            let back = word(back);
            // the protector calls pieces of its own in the space that virtualized functions leave free
            let own = back >= self.base && back < self.base + self.image.len() as u64 && !self.in_code(back);
            if starts && !own && self.after_call(mem, back) && self.add_stub(f).is_some() {
                self.functions.entry(f).or_default();
                return;
            }
        }
    }

    /// If the code from `f` leads into the protector before anything else can happen, it may be what remains of a virtualized
    /// function: Themida leaves the first instructions in place, VMProtect 64-bit sometimes puts a few of its own there.
    /// Gives the number of instructions before the jump.
    fn add_stub(&mut self, f: u64) -> Option<usize> {
        let (mut at, mut pushed) = (f, 0u64);
        for n in 0..32 {
            let i = self.decode(at)?;
            let target = i.near_branch_target();
            let out = !self.in_code(target) && target >= self.base && target < self.base + self.image.len() as u64;
            let call = i.flow_control() == FlowControl::Call;
            if (call || i.flow_control() == FlowControl::UnconditionalBranch) && out {
                let slot = self.bits as u64 / 8;
                let entry = Stub { function: f, pushed: pushed + if call { slot } else { 0 }, next: if call { i.next_ip() } else { 0 } };
                let list = self.stubs.entry(target).or_default();
                if !list.contains(&entry) { list.push(entry); }
                return Some(n);
            }
            if i.flow_control() != FlowControl::Next {
                return None;
            }
            let stack = i.op_count() > 0 && i.op0_kind() == OpKind::Register && i.op0_register().full_register() == Register::RSP;
            if stack && i.mnemonic() == Mnemonic::Sub && i.op1_kind() != OpKind::Register && i.op1_kind() != OpKind::Memory {
                pushed += i.immediate(1);
            } else if stack && !matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Cmp | Mnemonic::Test) || i.stack_pointer_increment() > 0 {
                return None;
            } else {
                pushed += (-i.stack_pointer_increment()) as u64;
            }
            at = i.next_ip();
        }
        None
    }

    /// The CPU has arrived at `target` in the protector: the function whose stub leads there.
    pub fn stub(&mut self, mem: &GuestMemoryManager, target: u64, sp: u64) -> Option<Stub> {
        self.discover(mem, target, sp);
        let list = self.stubs.get(&target)?;
        let mut b = [0u8; 8];
        mem.read_gva(sp, &mut b[..self.bits as usize / 8]);
        let back = u64::from_le_bytes(b);
        list.iter().find(|s| s.next == back).or_else(|| list.iter().find(|s| s.next == 0)).copied()
    }

    /// `a` lies behind a call instruction.
    fn after_call(&self, mem: &GuestMemoryManager, a: u64) -> bool {
        let mut b = [0u8; 7];
        a > 0x1_0000 && mem.read_gva(a - 7, &mut b) && (b[2] == 0xE8 || (2..=7).any(|n| b[7 - n] == 0xFF && {
            let i = Decoder::with_ip(self.bits, &b[7 - n..], a - n as u64, DecoderOptions::NONE).decode();
            i.len() == n && i.flow_control() == FlowControl::IndirectCall
        }))
    }

    fn in_code(&self, a: u64) -> bool {
        a >= self.code.0 && a < self.code.1
    }

    fn bytes(&self, a: u64, n: usize) -> Option<&[u8]> {
        let o = a.checked_sub(self.base)? as usize;
        self.image.get(o..o.checked_add(n)?)
    }

    fn u32(&self, a: u64) -> Option<u32> {
        self.bytes(a, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn pointer(&self, a: u64) -> Option<u64> {
        if self.bits == 32 { self.u32(a).map(|v| v as u64) } else { self.bytes(a, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap())) }
    }

    fn decode(&self, at: u64) -> Option<Instruction> {
        if !self.in_code(at) {
            return None;
        }
        let (from, to) = ((at - self.base) as usize, ((at + 15).min(self.code.1) - self.base) as usize);
        let i = Decoder::with_ip(self.bits, &self.image[from..to], at, DecoderOptions::NONE).decode();
        (!i.is_invalid()).then_some(i)
    }

    /// An address the instruction uses as data: absolute, or relative to RIP.
    fn data_address(&self, i: &Instruction) -> Option<u64> {
        if !(0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory) {
            return None;
        }
        if i.is_ip_rel_memory_operand() {
            return Some(i.ip_rel_memory_address());
        }
        (i.memory_base() == Register::None && i.memory_index() == Register::None && i.segment_prefix() == Register::None
            && i.memory_displacement64() != 0).then(|| i.memory_displacement64())
    }

    /// Follow the code from `start` and everything it calls. With `strict` the answer is false, and nothing has changed,
    /// if the code from `start` does not decode cleanly.
    fn walk(&mut self, start: u64, strict: bool) -> bool {
        let good = self.follow(start, strict);
        // a list instead of recursion: call chains can be long
        while let Some((at, strict, switch)) = self.todo.pop() {
            if (switch.is_none() && self.functions.contains_key(&at)) || !self.follow(at, strict) {
                continue;
            }
            match switch {
                Some(jump) => self.tables.entry(jump).or_default().push(at),
                None => { self.functions.insert(at, String::new()); }
            }
        }
        good
    }

    fn follow(&mut self, start: u64, strict: bool) -> bool {
        let mut undo: Vec<(u64, usize)> = Vec::new();
        let (mut leaders, mut calls, mut maybe) = (Vec::new(), Vec::new(), Vec::new());
        let mut tables: Vec<(u64, Vec<u64>)> = Vec::new();
        if self.in_code(start) && self.state[(start - self.code.0) as usize] == 0 && self.is_obscured(start) {
            self.state[(start - self.code.0) as usize] = START;
            self.leaders.insert(start);
            self.obscured.insert(start);
            return true;
        }
        let mut open = vec![start];
        let mut good = true;
        'paths: while let Some(path) = open.pop() {
            if !self.in_code(path) {
                continue;
            }
            match self.state[(path - self.code.0) as usize] {
                START => { leaders.push(path); continue; }
                0 => {}
                _ => { good = false; if strict { break 'paths } else { continue } }
            }
            leaders.push(path);
            let mut at = path;
            let mut before: VecDeque<Instruction> = VecDeque::new();
            loop {
                if self.in_code(at) && self.state[(at - self.code.0) as usize] == START {
                    break; // joins code that is known
                }
                let fits = self.decode(at).filter(|i| !strict || plausible(i)).filter(|i| at + i.len() as u64 <= self.code.1
                    && (0..i.len() as u64).all(|n| self.state[(at + n - self.code.0) as usize] == 0));
                let Some(i) = fits else {
                    good = false;
                    if strict { break 'paths } else { break }
                };
                for n in 0..i.len() {
                    self.state[(at - self.code.0) as usize + n] = if n == 0 { START } else { INSIDE };
                }
                undo.push((at, i.len()));
                let next = i.next_ip();
                let target = i.near_branch_target();
                for n in 0..i.op_count() {
                    if matches!(i.op_kind(n), OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64) && self.in_code(i.immediate(n)) {
                        maybe.push(i.immediate(n));
                    }
                }
                if i.mnemonic() == Mnemonic::Lea && i.is_ip_rel_memory_operand() {
                    maybe.push(i.ip_rel_memory_address());
                }
                match i.flow_control() {
                    FlowControl::ConditionalBranch => {
                        leaders.push(next);
                        open.push(target);
                    }
                    FlowControl::UnconditionalBranch => {
                        open.push(target);
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        let t = self.switch(&i, &before);
                        if !t.is_empty() {
                            tables.push((at, t));
                        }
                        break;
                    }
                    FlowControl::Call => {
                        if !self.in_code(target) {
                            break; // into the protector: it may return behind a filler byte, see `saw`
                        }
                        calls.push(target);
                    }
                    FlowControl::Return | FlowControl::Exception => break,
                    FlowControl::Interrupt if i.mnemonic() == Mnemonic::Int3 || i.immediate8() == 0x29 => break,
                    _ => {}
                }
                before.push_front(i);
                before.truncate(16);
                at = next;
            }
        }
        if strict && !good {
            for (at, n) in undo {
                let o = (at - self.code.0) as usize;
                self.state[o..o + n].fill(0);
            }
            return false;
        }
        self.leaders.extend(leaders);
        self.maybe.extend(maybe);
        for (jump, targets) in tables {
            self.todo.extend(targets.into_iter().rev().map(|t| (t, true, Some(jump))));
        }
        self.todo.extend(calls.into_iter().filter(|c| !self.functions.contains_key(c)).map(|c| (c, strict, None)));
        true
    }

    /// The targets of a switch: `jmp [table+reg*4]` (32-bit), or the 64-bit forms of MSVC (RVAs) and LLVM (offsets from
    /// the table). The number of entries comes from the compare before it.
    fn switch(&mut self, jump: &Instruction, before: &VecDeque<Instruction>) -> Vec<u64> {
        let count = before.iter().find(|i| i.mnemonic() == Mnemonic::Cmp && matches!(i.op1_kind(), OpKind::Immediate8 | OpKind::Immediate8to32
            | OpKind::Immediate8to64 | OpKind::Immediate32 | OpKind::Immediate32to64)).map(|i| i.immediate(1).saturating_add(1)).unwrap_or(0).min(1024);
        if count == 0 {
            return Vec::new();
        }
        let (table, kind) = if self.bits == 32 {
            if jump.op0_kind() != OpKind::Memory || jump.memory_base() != Register::None || jump.memory_index_scale() != 4 {
                return Vec::new();
            }
            (jump.memory_displacement64(), 0)
        } else {
            let Some(load) = before.iter().find(|i| matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Movsxd) && i.op1_kind() == OpKind::Memory
                && i.memory_index_scale() == 4 && i.memory_index() != Register::None) else { return Vec::new() };
            if load.memory_displacement64() != 0 {
                (self.base + load.memory_displacement64(), 1)
            } else {
                let Some(t) = before.iter().find(|i| i.mnemonic() == Mnemonic::Lea && i.is_ip_rel_memory_operand() && i.op0_register() == load.memory_base())
                    else { return Vec::new() };
                (t.ip_rel_memory_address(), 2)
            }
        };
        let mut out = Vec::new();
        for n in 0..count {
            let at = table + 4 * n;
            let Some(v) = self.u32(at) else { break };
            let target = match kind { 0 => v as u64, 1 => self.base + v as u64, _ => table.wrapping_add(v as i32 as i64 as u64) };
            if !self.in_code(target) {
                break;
            }
            if self.in_code(at) {
                let o = (at - self.code.0) as usize;
                if o + 4 > self.state.len() || self.state[o..o + 4].iter().any(|s| *s == START || *s == INSIDE) {
                    break;
                }
                self.state[o..o + 4].fill(TABLE);
            }
            if !out.contains(&target) {
                out.push(target);
            }
        }
        out
    }

    /// RUNTIME_FUNCTION { begin, end, unwind }. A chained entry is a part of another function.
    fn functions_of_pdata(&mut self, (rva, size): (u32, u32)) {
        for n in 0..(size as u64 / 12).min(0x4_0000) {
            let at = self.base + rva as u64 + 12 * n;
            let (Some(begin), Some(end), Some(unwind)) = (self.u32(at), self.u32(at + 4), self.u32(at + 8)) else { break };
            let start = self.base + begin as u64;
            if begin == 0 || end <= begin || !self.in_code(start) {
                continue;
            }
            let part = self.bytes(self.base + unwind as u64, 1).is_some_and(|b| b[0] >> 3 & 4 != 0);
            if !self.functions.contains_key(&start) && self.walk(start, true) && !part {
                self.functions.insert(start, String::new());
            }
        }
    }

    /// Pointers to code in the other sections: tables of functions, of handlers, of classes.
    fn pointers_in_data(&mut self, skip: &[(u64, u64)]) {
        let step = self.bits as u64 / 8;
        let end = self.base + self.image.len() as u64;
        let mut at = self.base + 0x1000;
        while at + step <= end {
            if let Some(end) = std::iter::once(&self.code).chain(skip).find(|r| at >= r.0 && at < r.1).map(|r| r.1) {
                at = (end + step - 1) & !(step - 1);
                continue;
            }
            if let Some(v) = self.pointer(at).filter(|v| self.in_code(*v)) {
                self.maybe.push(v);
            }
            at += step;
        }
    }

    /// Try the addresses that may be functions. Each one that is adds more.
    fn follow_maybe(&mut self) {
        let mut done = HashSet::new();
        while let Some(a) = self.maybe.pop() {
            if !done.insert(a) || !self.in_code(a) || self.functions.contains_key(&a) || self.state[(a - self.code.0) as usize] != 0 {
                continue;
            }
            // compilers align functions, or something that cannot run on comes before them
            let likely = a % 16 == 0 || a == self.code.0 || matches!(self.bytes(a - 1, 1), Some([0xCC | 0xC3 | 0x90]))
                || (self.bits == 32 && matches!(self.bytes(a - 3, 1), Some([0xC2])));
            if likely && self.walk(a, true) {
                self.functions.insert(a, String::new());
            }
        }
    }

    /// Make the second copy of the code section. The CPU's translations must be dropped afterwards.
    fn make_copies(&mut self, mem: &mut GuestMemoryManager) {
        let mut at = self.base;
        while at < self.base + self.image.len() as u64 {
            if let Some(e) = mem.entry_address(at) {
                if at + 0x1000 > self.code.0 && at < self.code.1 {
                    let clean = mem.entry(e) & FRAME;
                    let copy = mem.alloc_page();
                    let mut b = [0u8; 0x1000];
                    mem.read_phys(clean, &mut b);
                    mem.write_phys(copy, &b);
                    mem.set_entry(e, (mem.entry(e) & !DIRTY) | NO_EXECUTE);
                    self.pages.push((at, e, clean, copy));
                } else if mem.entry(e) & NO_EXECUTE == 0 {
                    self.others.push(e);
                }
            }
            at += 0x1000;
        }
    }

    /// The page of the copy with breakpoints that holds this address, and the offset in it.
    fn copy_of(&self, a: u64) -> Option<u64> {
        let i = self.pages.partition_point(|p| p.0 + 0x1000 <= a);
        self.pages.get(i).filter(|p| a >= p.0).map(|p| p.3 + (a & 0xFFF))
    }

    /// Put the copy with breakpoints in place (the code section is about to run) or the clean one (anything else is).
    /// True = something has changed, the CPU's translations must be dropped.
    pub fn show(&mut self, mem: &mut GuestMemoryManager, marked: bool) -> bool {
        if self.pages.is_empty() || marked == self.marked {
            return false;
        }
        for (gva, entry, clean, copy) in self.pages.clone() {
            let e = mem.entry(entry);
            if e & DIRTY != 0 {
                // the program has written into its code: the other copy gets it too, without the breakpoints
                let (mut new, mut old) = ([0u8; 0x1000], [0u8; 0x1000]);
                mem.read_phys(if self.marked { copy } else { clean }, &mut new);
                mem.read_phys(clean, &mut old);
                for n in 0..0x1000usize {
                    let a = gva + n as u64;
                    if self.marked {
                        if new[n] == 0xCC && self.armed.contains_key(&a) { new[n] = old[n]; }
                    } else if self.armed.get(&a).is_some_and(|b| *b != new[n]) {
                        self.armed.remove(&a); // other code is there now
                    }
                }
                mem.write_phys(clean, &new);
                for (n, b) in new.iter_mut().enumerate() {
                    if self.armed.contains_key(&(gva + n as u64)) { *b = 0xCC; }
                }
                mem.write_phys(copy, &new);
            }
            let keep = e & !(FRAME | DIRTY | NO_EXECUTE);
            mem.set_entry(entry, if marked { keep | copy } else { keep | clean | NO_EXECUTE });
        }
        for e in &self.others {
            let v = mem.entry(*e);
            mem.set_entry(*e, if marked { v | NO_EXECUTE } else { v & !NO_EXECUTE });
        }
        self.marked = marked;
        true
    }

    /// An instruction fetch at `at` faulted while the program was executable: the code section and the rest of the image
    /// change places. False = it is no address of the image, or nothing had to change.
    pub fn on_fetch(&mut self, mem: &mut GuestMemoryManager, at: u64) -> bool {
        at >= self.base && at < self.base + self.image.len() as u64 && self.show(mem, self.in_code(at))
    }

    /// Breakpoints on all blocks that have none and did not run. Only where the memory still holds the decoded code.
    pub fn arm(&mut self, mem: &mut GuestMemoryManager) {
        if self.pages.is_empty() {
            self.make_copies(mem);
        }
        let new: Vec<u64> = self.leaders.iter().copied().filter(|a| !self.armed.contains_key(a) && !self.hit.contains_key(a)).collect();
        for a in new {
            if self.state[(a - self.code.0) as usize] != START {
                continue;
            }
            let (mut b, was) = ([0u8; 1], self.bytes(a, 1).map(|b| b[0]));
            let Some(at) = self.copy_of(a) else { continue };
            mem.read_phys(at, &mut b);
            if Some(b[0]) == was && b[0] != 0xCC {
                mem.write_phys(at, &[0xCC]);
                self.armed.insert(a, b[0]);
            }
        }
    }

    /// An `int3` ran at `at`. True = it was one of ours, the original byte is back.
    pub fn on_break(&mut self, mem: &mut GuestMemoryManager, at: u64, line: usize) -> bool {
        if self.obscured.contains(&at) && self.armed.contains_key(&at) {
            self.hit.entry(at).or_insert(line);
            return true;
        }
        let Some(b) = self.armed.remove(&at) else { return false };
        if let Some(p) = self.copy_of(at) {
            mem.write_phys(p, &[b]);
        }
        self.hit.insert(at, line);
        true
    }

    /// A breakpoint that was not hit yet lies at `at`.
    pub fn is_armed(&self, at: u64) -> bool {
        self.armed.contains_key(&at)
    }

    /// The instruction at `at` faulted. Take out breakpoints that lie inside it. True = there were some.
    pub fn heal(&mut self, mem: &mut GuestMemoryManager, at: u64) -> bool {
        if !self.marked || !self.in_code(at) {
            return false;
        }
        let wrong: Vec<u64> = (at + 1..at + 15).filter(|a| self.armed.contains_key(a)).collect();
        let length = self.copy_of(at).map(|_| {
            // how long the instruction is without the breakpoints
            let mut b = [0u8; 15];
            mem.read_gva(at, &mut b);
            for a in &wrong { b[(a - at) as usize] = self.armed[a]; }
            Decoder::with_ip(self.bits, &b, at, DecoderOptions::NONE).decode().len() as u64
        }).unwrap_or(0);
        let mut any = false;
        for a in wrong.into_iter().filter(|a| *a < at + length) {
            if let (Some(b), Some(p)) = (self.armed.remove(&a), self.copy_of(a)) {
                mem.write_phys(p, &[b]);
                self.leaders.remove(&a);
                self.functions.remove(&a);
                any = true;
            }
        }
        any
    }

    /// The program goes on at `at` after a call, or is called there: certainly code, also if it was not found before.
    /// `called`: by a DLL.
    pub fn saw(&mut self, mem: &mut GuestMemoryManager, at: u64, sp: u64, called: bool) {
        if self.in_code(at) && !self.functions.contains_key(&at) && !self.stubs.values().flatten().any(|s| s.next == at) {
            // a function that only a DLL or bytecode calls. The protector also jumps to pieces of its own and to the ends of
            // virtualized functions here: these have no first instructions of a function and are not called
            let back = { let mut b = [0u8; 8]; mem.read_gva(sp, &mut b[..self.bits as usize / 8]); u64::from_le_bytes(b) };
            let starts = self.bits == 32 && !self.is_protector_piece(at) && self.decode(at).is_some_and(|i| i.mnemonic() == Mnemonic::Push
                && matches!(i.op0_register(), Register::EBP | Register::EBX | Register::ESI | Register::EDI));
            if called || self.in_code(back) && self.after_call(mem, back) || starts {
                if self.is_obscured(at) && self.follow(at, true) {
                    self.functions.insert(at, String::new());
                    self.arm(mem);
                } else if self.add_stub(at).is_some() {
                    self.functions.insert(at, String::new());
                }
            }
        }
        if self.in_code(at) && self.state[(at - self.code.0) as usize] == 0 && !self.is_protector_piece(at) && self.walk(at, true) {
            self.follow_maybe();
            // among the new functions may be virtualized ones. The first code is not `main` if the protector has taken over
            // the entry point, so nearly all functions are found here
            for f in self.functions.keys().copied().collect::<Vec<_>>() {
                self.add_stub(f);
            }
            self.arm(mem);
        }
    }

    /// VMProtect puts pieces of its virtual machine into the space that virtualized functions leave free. They are no code of
    /// the program, and what follows from them must not get breakpoints. Such a piece saves or loads the flags, or jumps out
    /// of the section. A jump out as the first instruction is the stub of a virtualized function, which is fine.
    fn is_protector_piece(&self, at: u64) -> bool {
        let mut at = at;
        for n in 0..64 {
            let Some(i) = self.decode(at).filter(plausible) else { return true };
            if crate::entry::uses_flags(&i) {
                return true;
            }
            match i.flow_control() {
                FlowControl::ConditionalBranch if !self.in_code(i.near_branch_target()) => return true,
                FlowControl::UnconditionalBranch if !self.in_code(i.near_branch_target()) => return n > 0,
                FlowControl::UnconditionalBranch => { at = i.near_branch_target(); continue; }
                FlowControl::Call if !self.in_code(i.near_branch_target()) => return false,
                FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Interrupt | FlowControl::Exception => return false,
                _ => {}
            }
            at = i.next_ip();
        }
        false
    }

    /// The clean copy is in place from now on (before a dump).
    pub fn disarm(&mut self, mem: &mut GuestMemoryManager) {
        self.show(mem, false);
    }

    /// Functions and blocks found.
    pub fn counts(&self) -> (usize, usize) {
        (self.functions.len(), self.leaders.len())
    }

    /// Starts of all functions (RVA and name), for a driver, whose functions only are counted.
    pub fn function_list(&self) -> Vec<(u64, String)> {
        self.functions.iter().map(|(a, n)| (a - self.base, n.clone())).collect()
    }

    fn text_at(&self, a: u64) -> Option<String> {
        if self.in_code(a) || a < self.base + 0x1000 {
            return None;
        }
        let b = &self.image[(a.checked_sub(self.base)? as usize).min(self.image.len())..];
        let b = &b[..b.len().min(400)];
        let printable = |c: u8| (0x20..0x7F).contains(&c) || matches!(c, 9 | 10 | 13);
        let one = b.iter().take_while(|c| printable(**c)).count();
        let two = b.chunks_exact(2).take_while(|c| c[1] == 0 && printable(c[0])).count();
        let s: String = if one >= 3 && b.get(one) == Some(&0) { b[..one].iter().map(|c| *c as char).collect() }
            else if two >= 2 && b.get(2 * two..2 * two + 2) == Some(&[0, 0]) { b.chunks_exact(2).take(two).map(|c| c[0] as char).collect() }
            else { return None };
        Some(s.trim().chars().take(80).collect::<String>().escape_debug().to_string()).filter(|s| !s.is_empty())
    }

    fn blocks(&self, name_of: &dyn Fn(u64) -> Option<String>) -> BTreeMap<u64, Block> {
        let mut format = IntelFormatter::new();
        format.options_mut().set_space_after_operand_separator(true);
        let mut text = |i: &Instruction| { let mut s = String::new(); format.format(i, &mut s); s };
        let mut out = BTreeMap::new();
        for &start in &self.leaders {
            let mut b = Block { function: 0, next: vec![], branch: None, calls: vec![], apis: vec![], texts: vec![], last_call: None, protector: false };
            let mut test: Option<Instruction> = None;
            let mut at = start;
            while self.in_code(at) && self.state[(at - self.code.0) as usize] == START {
                let Some(i) = self.decode(at) else { break };
                let next = i.next_ip();
                let slot = self.data_address(&i);
                let api = slot.and_then(|a| self.pointer(a)).and_then(name_of);
                if let Some(n) = &api {
                    b.apis.push(n.clone());
                }
                for a in slot.into_iter().chain((0..i.op_count()).filter(|n| matches!(i.op_kind(*n), OpKind::Immediate32 | OpKind::Immediate64
                    | OpKind::Immediate32to64)).map(|n| i.immediate(n)))
                    // the slot of a call holds an address (into the protector, if it has replaced the import), not a text
                    .filter(|_| api.is_none() && !matches!(i.flow_control(), FlowControl::IndirectCall | FlowControl::IndirectBranch)) {
                    b.texts.extend(self.text_at(a));
                }
                if matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
                    test = Some(i);
                }
                let target = i.near_branch_target();
                match i.flow_control() {
                    FlowControl::ConditionalBranch => {
                        let t = test.as_ref().map(|t| text(t) + &characters(t).map(|c| format!(" ('{}')", c)).unwrap_or_default() + " / ").unwrap_or_default() + &text(&i).split(' ').next().unwrap_or("").to_string();
                        b.next.extend([target, next]);
                        b.branch = Some((at, t, target, next));
                        break;
                    }
                    FlowControl::UnconditionalBranch => {
                        if self.in_code(target) { b.next.push(target) } else { b.protector = true }
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        b.next.extend(self.tables.get(&at).into_iter().flatten());
                        break;
                    }
                    FlowControl::Call => {
                        if self.in_code(target) {
                            if self.is_protected(target) { b.apis.push(format!("protected function +{:#x}", target - self.base)); }
                            b.calls.push(target);
                            b.last_call = Some((self.name(target), next));
                        } else {
                            b.protector = true;
                            b.last_call = Some(("the protector".into(), next));
                        }
                    }
                    FlowControl::IndirectCall => b.last_call = Some((api.unwrap_or_else(|| text(&i)), next)),
                    FlowControl::Return | FlowControl::Exception => break,
                    FlowControl::Interrupt if i.mnemonic() == Mnemonic::Int3 || i.immediate8() == 0x29 => break,
                    _ => {}
                }
                at = next;
                if self.leaders.contains(&at) {
                    b.next.push(at);
                    break;
                }
            }
            out.insert(start, b);
        }
        // each block belongs to the first function that reaches it without passing the start of another one
        for &f in self.functions.keys() {
            let mut open = vec![f];
            while let Some(a) = open.pop() {
                let Some(b) = out.get_mut(&a).filter(|b| b.function == 0) else { continue };
                b.function = f;
                open.extend(b.next.iter().copied().filter(|n| !self.functions.contains_key(n)));
            }
        }
        out
    }

    /// Only a stub is left of this function.
    fn is_protected(&self, f: u64) -> bool {
        self.obscured.contains(&f) || self.stubs.values().flatten().any(|s| s.function == f && s.next == 0)
    }

    fn name(&self, a: u64) -> String {
        match self.functions.get(&a) {
            Some(n) if !n.is_empty() => format!("{} (+{:#x})", n, a - self.base),
            _ => format!("+{:#x}", a.wrapping_sub(self.base)),
        }
    }

    /// `failed`: return addresses of calls that failed in this run; branches that decide on them come first. `asked`: of
    /// all calls that ask for something from outside. The functions around them are next: they check the answer.
    pub fn report(&self, name_of: &dyn Fn(u64) -> Option<String>, failed: &HashSet<u64>, asked: &HashSet<u64>) -> Report {
        let blocks = self.blocks(name_of);
        let checks: HashSet<u64> = asked.iter().filter(|a| self.in_code(**a)).filter_map(|a| blocks.range(..=*a).next_back()).map(|(_, b)| b.function).collect();
        let ran = |a: &u64| self.hit.contains_key(a);
        // the sides that never ran, each with the blocks behind it
        let mut found = Vec::new();
        let mut shared: HashMap<u64, usize> = HashMap::new();
        for (start, b) in blocks.iter().filter(|(a, _)| ran(a)) {
            let mut sides: Vec<(u64, String, u64, bool)> = Vec::new();
            if let Some((at, test, target, next)) = &b.branch {
                if ran(target) != ran(next) {
                    sides.push((*at, test.clone(), if ran(target) { *next } else { *target }, !ran(target)));
                }
            } else if b.next.len() > 1 {
                sides.extend(b.next.iter().filter(|n| !ran(n)).map(|n| (*start, "one case of a switch".to_string(), *n, true)));
            }
            for (at, test, unseen, jumped) in sides.into_iter().filter(|s| self.leaders.contains(&s.2)) {
                let mut behind = Vec::new();
                let mut seen = HashSet::from([unseen]);
                let mut todo = VecDeque::from([unseen]);
                while let Some(a) = todo.pop_front().filter(|_| behind.len() < 2000) {
                    let Some(x) = blocks.get(&a) else { continue };
                    behind.push(a);
                    *shared.entry(a).or_default() += 1;
                    for n in x.next.iter().chain(&x.calls) {
                        if !ran(n) && seen.insert(*n) {
                            todo.push_back(*n);
                        }
                    }
                }
                found.push((b, at, test, unseen, jumped, behind));
            }
        }
        // what many sides lead to (error handlers, the end of the process) says nothing about one of them
        let limit = (found.len() / 10).max(12);
        let mut open = Vec::new();
        for (b, at, test, unseen, jumped, behind) in found {
            {
                let (mut apis, mut texts): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
                for x in behind.iter().filter(|a| shared[a] <= limit).map(|a| &blocks[a]) {
                    for n in &x.apis { if !apis.contains(n) { apis.push(n.clone()) } }
                    for t in &x.texts { if !texts.contains(t) && !is_noise_text(t) { texts.push(t.clone()) } }
                    if x.protector && !apis.iter().any(|a| a == "code in the protector") {
                        apis.push("code in the protector".into());
                    }
                }
                let count = behind.iter().filter(|a| shared[a] <= limit).count();
                let decides = b.last_call.as_ref().is_some_and(|c| failed.contains(&c.1));
                let useful = apis.iter().filter(|a| !is_noise(a)).count();
                let interesting = useful + texts.len() + b.texts.iter().filter(|t| !is_noise_text(t)).count() > 0;
                let near: Vec<String> = b.texts.iter().filter(|t| !is_noise_text(t)).cloned().collect();
                let score = 100 * decides as usize + 50 * (interesting && checks.contains(&b.function)) as usize + 10 * useful.min(8)
                    + 2 * texts.len().min(8) + 8 * near.len().min(2);
                apis.sort_by_key(|a| is_noise(a)); // stable: the useful ones first
                open.push(Open { at: at - self.base, function: self.name(if b.function != 0 { b.function } else { self.functions.range(..=at).next_back().map_or(at, |f| *f.0) }), test, unseen: unseen - self.base, jumped,
                    after: b.last_call.clone(), blocks: count, apis, texts, near, score });
            }
        }
        open.sort_by(|a, b| b.score.cmp(&a.score).then(a.blocks.cmp(&b.blocks)).then(a.at.cmp(&b.at)));

        let done = self.functions.keys().filter(|f| ran(f)).count();
        let n = blocks.keys().filter(|a| ran(a)).count();
        let mut lines = vec![format!("# --coverage: {} of {} functions and {} of {} blocks ran (one-shot breakpoints, addresses are RVAs)",
            done, self.functions.len(), n, blocks.len())];
        let label = |f: &u64, n: &str| if n.is_empty() { format!("sub_{:x}", f) } else { n.to_string() };
        let mut first: Vec<_> = self.functions.iter().filter_map(|(f, n)| Some((self.hit.get(f)?, f, n))).collect();
        first.sort();
        lines.extend(first.iter().map(|(line, f, n)| format!("ran\t{:#x}\t{}\tline {} of the call log", *f - self.base, label(f, n), line)));
        lines.extend(self.functions.iter().filter(|(f, _)| !ran(f)).map(|(f, n)| format!("not run\t{:#x}\t{}\t", f - self.base, label(f, n))));
        lines.push("# open branches: address, function, side that never ran, compare, call before it, blocks behind it, functions, texts, texts used right before".into());
        for o in &open {
            lines.push(format!("open\t{:#x}\t{}\t{:#x} {}\t{}\t{}\t{}\t{}\t{}\t{}", o.at, o.function, o.unseen, if o.jumped { "never jumped to" } else { "always jumped over" },
                o.test, o.after.as_ref().map(|a| a.0.as_str()).unwrap_or(""), o.blocks, o.apis.join(", "),
                o.texts.iter().take(20).map(|t| format!("\"{}\"", t)).collect::<Vec<_>>().join(", "),
                o.near.iter().map(|t| format!("\"{}\"", t)).collect::<Vec<_>>().join(", ")));
        }
        lines.push("# blocks: address, function, ran or not".into());
        lines.extend(blocks.iter().map(|(a, b)| format!("block\t{:#x}\t{:#x}\t{}", a - self.base, b.function.saturating_sub(self.base), if ran(a) { "ran" } else { "not run" })));
        Report { functions: (done, self.functions.len()), blocks: (n, blocks.len()), open, lines }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: u64 = 0x40_0000;
    const CODE: (u64, u64) = (BASE + 0x1000, BASE + 0x2000);

    fn image(code: &[u8], data: &[(usize, &[u8])]) -> Vec<u8> {
        let mut v = vec![0u8; 0x3000];
        v[0x1000..0x2000].fill(0xCC);
        v[0x1000..0x1000 + code.len()].copy_from_slice(code);
        for (at, d) in data {
            v[*at..*at + d.len()].copy_from_slice(d);
        }
        v
    }

    /// call [slot]; cmp eax,-1; je +6; push text; ret; nop / xor eax,eax; ret
    fn program() -> Vec<u8> {
        let mut c = vec![0xFF, 0x15, 0x00, 0x20, 0x40, 0x00, 0x83, 0xF8, 0xFF, 0x74, 0x06];
        c.extend([0x68, 0x10, 0x20, 0x40, 0x00, 0xC3]);
        c.extend([0x31, 0xC0, 0xC3]);
        image(&c, &[(0x2000, &0x7700_1234u32.to_le_bytes()), (0x2010, b"secret text\0")])
    }

    #[test]
    fn finds_the_open_branch_and_what_is_behind_it() {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        let v = program();
        mem.map_virtual_memory(BASE, v.len(), Some(&v), 2);
        let mut m = Map::new(&mem, BASE, v.len(), CODE, false, &[(CODE.0, "entry".into())], (0, 0), &[]);
        assert_eq!(m.leaders.iter().map(|a| a - BASE).collect::<Vec<_>>(), [0x1000, 0x100B, 0x1011]);
        m.arm(&mut mem);
        let byte = |mem: &GuestMemoryManager, a: u64| { let mut b = [0u8; 1]; mem.read_gva(a, &mut b); b[0] };
        assert_eq!(byte(&mem, CODE.0), 0xFF, "whoever reads the code sees no breakpoint");
        assert!(m.on_fetch(&mut mem, CODE.0) && !m.on_fetch(&mut mem, CODE.0 + 4));
        assert_eq!(byte(&mem, CODE.0), 0xCC);
        assert!(m.on_break(&mut mem, CODE.0, 1) && m.on_break(&mut mem, BASE + 0x1011, 3));
        assert!(!m.on_break(&mut mem, CODE.0, 4), "only once");
        assert_eq!(byte(&mem, CODE.0), 0xFF);
        let r = m.report(&|a| (a == 0x7700_1234).then(|| "kernel32.dll!CreateFileW".to_string()), &HashSet::from([BASE + 0x1006]), &HashSet::new());
        assert_eq!((r.functions, r.blocks, r.open.len()), ((1, 1), (2, 3), 1));
        let o = &r.open[0];
        assert_eq!((o.at, o.unseen, o.jumped, o.blocks), (0x1009, 0x100B, false, 1));
        assert_eq!((o.after.as_ref().unwrap().0.as_str(), o.texts.as_slice()), ("kernel32.dll!CreateFileW", &["secret text".to_string()][..]));
        assert!(o.score >= 100, "it decides on a call that failed");
        m.disarm(&mut mem);
        let mut back = vec![0u8; v.len()];
        mem.read_gva(BASE, &mut back);
        assert!(back == v, "every byte is back");
    }

    #[test]
    fn code_that_changes_is_in_both_copies() {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        let v = program();
        mem.map_virtual_memory(BASE, v.len(), Some(&v), 2);
        let mut m = Map::new(&mem, BASE, v.len(), CODE, false, &[(CODE.0, "entry".into())], (0, 0), &[]);
        m.arm(&mut mem);
        let read = |mem: &GuestMemoryManager| { let mut b = [0u8; 0x14]; mem.read_gva(CODE.0, &mut b); b };
        // the CPU sets the dirty bit when the program writes
        let write = |mem: &mut GuestMemoryManager, a: u64, b: u8| { mem.write_gva(a, &[b]); let e = mem.entry_address(a).unwrap(); mem.set_entry(e, mem.entry(e) | DIRTY); };
        write(&mut mem, CODE.0 + 0x12, 0x90); // no block starts here
        write(&mut mem, CODE.0 + 0x0B, 0x90); // another instruction where a block started
        m.show(&mut mem, true);
        let b = read(&mem);
        assert_eq!((b[0], b[0x0B], b[0x11], b[0x12]), (0xCC, 0x90, 0xCC, 0x90));
        write(&mut mem, CODE.0 + 0x13, 0x91); // written by the code section itself
        m.show(&mut mem, false);
        let b = read(&mem);
        assert_eq!((b[0], b[0x0B], b[0x11], b[0x13]), (0xFF, 0x90, 0x31, 0x91));
    }

    #[test]
    fn stubs_of_virtualized_functions() {
        // push rbx; sub rsp,20h; mov rbx,rcx; jmp protector / push 5; call protector / cmp ecx,1; je +0; jmp protector
        let mut c = vec![0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9, 0xE9, 0xF3, 0x0F, 0x00, 0x00];
        c.resize(0x20, 0xCC);
        c.extend([0x6A, 0x05, 0xE8, 0xD9, 0x10, 0x00, 0x00]);
        c.resize(0x40, 0xCC);
        c.extend([0x83, 0xF9, 0x01, 0x74, 0x00, 0xE9, 0x00, 0x11, 0x00, 0x00]);
        let known: Vec<_> = [0x1000, 0x1020, 0x1040].map(|a| (BASE + a, String::new())).to_vec();
        let m = Map::of_image(image(&c, &[]), BASE, CODE, true, &known, (0, 0), &[]);
        let mut found: Vec<_> = m.stubs.iter().flat_map(|(t, l)| l.iter().map(move |s| (t - BASE, s.function - BASE, s.pushed, s.next))).collect();
        found.sort();
        // push r14; pushfq; mov r14,..: nothing behind the first instruction is taken for code
        let mut o = Map::of_image(image(&[0x41, 0x56, 0x9C, 0x49, 0xBE, 1, 2, 3, 4, 5, 6, 7, 8], &[]), BASE, CODE, true, &known[..1], (0, 0), &[]);
        assert!(o.first_of_obscured(CODE.0).is_some_and(|i| i.len() == 2) && o.leaders.len() == 1);
        o.armed.insert(CODE.0, 0x41);
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        assert!(o.on_break(&mut mem, CODE.0, 5) && o.on_break(&mut mem, CODE.0, 9) && o.hit[&CODE.0] == 5);
        assert_eq!(found, [(0x2000, 0x1000, 0x28, 0), (0x2100, 0x1020, 0x10, BASE + 0x1027)]);
    }

    #[test]
    fn data_is_not_taken_for_code() {
        // a pointer to text inside the code section, and one to a real function
        let mut c = vec![0xC3];
        c.resize(0x10, 0xCC);
        c.extend(b"\x0F\xFF text, not code\0");
        c.resize(0x40, 0xCC);
        c.extend([0x55, 0x8B, 0xEC, 0x5D, 0xC3]);
        let v = image(&c, &[(0x2000, &0x40_1010u32.to_le_bytes()), (0x2004, &0x40_1040u32.to_le_bytes())]);
        let m = Map::of_image(v, BASE, CODE, false, &[(CODE.0, String::new())], (0, 0), &[]);
        assert_eq!(m.functions.keys().map(|a| a - BASE).collect::<Vec<_>>(), [0x1000, 0x1040]);
        assert!(m.state[0x10..0x40].iter().all(|s| *s == 0));
    }

    #[test]
    fn switch_table_gives_its_cases() {
        // cmp eax,1; ja end; jmp [eax*4+table]; case0: ret; case1: nop; ret; end: ret; table follows
        let c = [0x83, 0xF8, 0x01, 0x77, 0x0A, 0xFF, 0x24, 0x85, 0x20, 0x10, 0x40, 0x00, 0xC3, 0x90, 0xC3, 0xC3];
        let v = image(&c, &[(0x1020, &0x40_100Cu32.to_le_bytes()), (0x1024, &0x40_100Du32.to_le_bytes())]);
        let m = Map::of_image(v, BASE, CODE, false, &[(CODE.0, String::new())], (0, 0), &[]);
        assert_eq!(m.tables[&(BASE + 0x1005)], [BASE + 0x100C, BASE + 0x100D]);
        assert!(m.leaders.contains(&(BASE + 0x100D)) && m.state[0x20] == TABLE);
    }
}
