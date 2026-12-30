//! `--follow`: what one function calculates from its input, also if it is bytecode.
//!
//! The function runs one instruction at a time. For every byte of the registers and of the memory the tool remembers which
//! calculation it came from, beginning with the arguments of the function, the texts they point to, and what calls give back.
//! Moving a value around costs nothing, so the work of a virtual machine (its own registers, its stack, decoding of the
//! bytecode) leaves no trace: none of it depends on the input. At the end only those calculations are written down that lead
//! to something: a decision, the argument of a call, a write into the program's data, or the result of the function.
//!
//! Limits: a decision shows what it depends on, but not what the other way would do. If a virtual machine picks its next
//! instruction with a calculated value, that value is a decision, and following it ends there. SSE calculations are only
//! named, and memory that a DLL writes counts as new input only for the calls that `watch::filled` knows.

use std::collections::{BTreeSet, HashMap, HashSet};

use iced_x86::{ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

use crate::hypervisor::GuestMemoryManager;
use crate::protected::text_at;

/// The strongest virtual machines need many millions of instructions for one line of code. --timeout ends it earlier.
const MAX_STEPS: usize = 2_000_000_000;
const MAX_NODES: usize = 1_000_000;
const MAX_SINKS: usize = 400;
/// From here on the report starts with the calculations that are surely those of the program.
const MANY_SINKS: usize = 100;
/// Bytes of a text argument that are followed one by one.
const MAX_TEXT: usize = 64;
const TRAP: u8 = 1; // bit 8 of the flags, in their second byte
/// Instructions that `interpret.rs` carries out before the guest runs one again and the time limit is looked at.
const AT_ONCE: usize = 200_000;
/// How far the stack of the function may reach below its first address.
const STACK: u64 = 0x1_0000;

/// The registers of the program: RAX RCX RDX RBX RSP RBP RSI RDI R8..R15.
pub type Registers = [u64; 16];
const RAX: usize = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RSP: usize = 4;

/// Where a byte came from: calculation and position in its result. Calculation 0 = it does not depend on the input.
type Origin = (u32, u8);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Value {
    Const(u64),
    Of(u32),
}

/// The operations, as they are written in the report.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Op {
    Nothing, Source, Add, Sub, Xor, And, Or, Mul, MulHigh, Div,
    Rest, Shl, Shr, Sar, Rol, Ror, Not, Negative, Bswap, Widened,
    Part, Sign, Flags, Result, Bytes, Joined, Read, Compared, AddCarry, SubCarry,
    SseCompared, SseXor, SseBits, DoubleShift, LowestBit, HighestBit, Bit, Other,
}

impl Op {
    fn text(self) -> &'static str {
        match self {
            Op::Nothing => "", Op::Source => "source", Op::Add => "+", Op::Sub => "-", Op::Xor => "^", Op::And => "&",
            Op::Or => "|", Op::Mul => "*", Op::MulHigh => "* (upper half)", Op::Div => "/", Op::Rest => "%", Op::Shl => "<<",
            Op::Shr => ">>", Op::Sar => "sar", Op::Rol => "rol", Op::Ror => "ror", Op::Not => "not", Op::Negative => "negative",
            Op::Bswap => "bswap", Op::Widened => "widened", Op::Part => "part", Op::Sign => "sign of", Op::Flags => "flags of", Op::Result => "result of",
            Op::Bytes => "bytes of", Op::Joined => "joined with", Op::Read => "read at", Op::Compared => "compared with", Op::AddCarry => "+ carry +", Op::SubCarry => "- carry -",
            Op::SseCompared => "SSE compared with", Op::SseXor => "SSE ^", Op::SseBits => "SSE bits of", Op::DoubleShift => "double shift", Op::LowestBit => "lowest bit of", Op::HighestBit => "highest bit of",
            Op::Bit => "bit of", Op::Other => "other calculation with",
        }
    }
}

struct Node {
    op: Op,
    a: Value,
    b: Value,
    value: u64,
    size: usize,
    /// It is made from the flags of a calculation: a virtual machine turns them into the address of its next instruction.
    flags: bool,
    dead: bool,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Place {
    Register(usize, usize, usize),
    Memory(u64, usize),
    None,
}

/// What an instruction does to the places it writes, once its results are known.
enum Effect {
    Copy(Place, Vec<Origin>),
    Calculate { op: Op, a: Value, b: Value, to: Place, sets_flags: bool },
    /// The flags as a value in memory or a register.
    SaveFlags(Place),
    LoadFlags(Value),
    NoFlags,
    /// The trap flag of the tool must not be in the flags that were saved.
    CleanFlags(u64),
}

/// Something that depends on the input and can be seen from outside.
struct Sink {
    at: u64,
    text: String,
    value: Value,
    times: usize,
}

enum State {
    Waiting,
    /// The function runs, but the DLL call after which it gets interesting has not returned yet.
    Paused,
    Running,
    /// Inside a DLL, which runs at full speed.
    Outside,
    Done,
}

/// What `--follow` asks for.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Target {
    pub rva: u64,
    /// The call to follow, counted from 1.
    pub call: usize,
    /// Only the part of the function between the return of one DLL function and the call of another.
    pub from: Option<String>,
    /// Which return of it, counted from 1.
    pub from_call: usize,
    pub until: Option<String>,
}

pub struct Follow {
    pub function: u64,
    from: Option<String>,
    /// How many returns of it are still to come, and the lines of the call log that were counted already.
    to_come: usize,
    counted: Option<usize>,
    until: Option<String>,
    /// Numbers of the command line. If the function is not followed from its start, they are looked for in its variables.
    numbers: Vec<u64>,
    /// The call to follow, counted from 1.
    call: usize,
    seen: usize,
    wide: bool,
    image: (u64, u64),
    /// The sections of the program itself. The rest of the image belongs to the protector.
    program: Vec<(u64, u64)>,
    state: State,
    back: u64,
    sp: u64,
    nodes: Vec<Node>,
    names: HashMap<u32, String>,
    cache: HashMap<(Op, Value, Value, usize), u32>,
    registers: Vec<Vec<Origin>>,
    memory: HashMap<u64, Origin>,
    /// The calculation that has set the flags.
    flags: Value,
    effects: Vec<Effect>,
    instruction: Instruction,
    /// Registers that hold input, one bit each, and 64-byte blocks of memory that did at any time. Most instructions of a
    /// protector touch neither, and nothing has to be noted for them.
    marked: u64,
    blocks: HashSet<u64>,
    ip: u64,
    expected: Option<crate::interpret::Expected>,
    wrong: usize,
    sinks: Vec<Sink>,
    /// The name of an instruction that has no operation of its own.
    others: HashMap<u32, String>,
    other: String,
    called: String,
    note: String,
    steps: usize,
    infos: InstructionInfoFactory,
}

/// `<RVA>`, `<RVA>#<call>` or `<RVA>@<DLL function>#<call>..<DLL function>`, RVA in hex.
pub fn parse(s: &str) -> Result<Target, String> {
    let (start, range) = s.split_once('@').unwrap_or((s, ""));
    let (from, until) = range.split_once("..").unwrap_or((range, ""));
    let (from, from_call) = from.split_once('#').unwrap_or((from, "1"));
    let name = |n: &str| Some(n.trim().rsplit('!').next().unwrap_or("").to_string()).filter(|n| !n.is_empty());
    let (at, call) = start.split_once('#').unwrap_or((start, "1"));
    let at = at.trim().trim_start_matches('+').trim_start_matches("0x");
    match (u64::from_str_radix(at, 16), call.trim().parse::<usize>(), from_call.trim().parse::<usize>()) {
        (Ok(rva), Ok(call), Ok(from_call)) if call > 0 && from_call > 0 => Ok(Target { rva, call, from: name(from), from_call, until: name(until) }),
        _ => Err(format!("--follow {}: use the RVA of a function in hex, #<number> for a later call of it, and @<DLL function>..<DLL function> for a part of it", s)),
    }
}

fn mask(size: usize) -> u64 {
    if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 }
}

#[inline(never)]
pub fn holds(c: ConditionCode, flags: u64) -> bool {
    let f = |n: u32| flags >> n & 1 != 0;
    let (cf, pf, zf, sf, of) = (f(0), f(2), f(6), f(7), f(11));
    match c {
        ConditionCode::o => of, ConditionCode::no => !of,
        ConditionCode::b => cf, ConditionCode::ae => !cf,
        ConditionCode::e => zf, ConditionCode::ne => !zf,
        ConditionCode::be => cf || zf, ConditionCode::a => !cf && !zf,
        ConditionCode::s => sf, ConditionCode::ns => !sf,
        ConditionCode::p => pf, ConditionCode::np => !pf,
        ConditionCode::l => sf != of, ConditionCode::ge => sf == of,
        ConditionCode::le => zf || sf != of, ConditionCode::g => !zf && sf == of,
        ConditionCode::None => false,
    }
}

#[inline(never)]
fn condition(c: ConditionCode) -> &'static str {
    match c {
        ConditionCode::o => "overflow", ConditionCode::no => "no overflow",
        ConditionCode::b => "below", ConditionCode::ae => "above or equal",
        ConditionCode::e => "equal/zero", ConditionCode::ne => "not equal/not zero",
        ConditionCode::be => "below or equal", ConditionCode::a => "above",
        ConditionCode::s => "negative", ConditionCode::ns => "not negative",
        ConditionCode::p => "parity even", ConditionCode::np => "parity odd",
        ConditionCode::l => "less", ConditionCode::ge => "greater or equal",
        ConditionCode::le => "less or equal", ConditionCode::g => "greater",
        ConditionCode::None => "?",
    }
}

// Kept out of line: they are tables over all instructions, and copies of them in one function take the compiler minutes.
#[inline(never)]
pub fn condition_of(i: &Instruction) -> ConditionCode {
    i.condition_code()
}

#[inline(never)]
pub fn flow_of(i: &Instruction) -> FlowControl {
    i.flow_control()
}

/// Operations with two operands of which the first one is the result, and if they set the flags.
#[inline(never)]
fn simple(m: Mnemonic) -> Option<(Op, bool)> {
    Some(match m {
        Mnemonic::Add => (Op::Add, true), Mnemonic::Sub => (Op::Sub, true), Mnemonic::Xor => (Op::Xor, true), Mnemonic::And => (Op::And, true), Mnemonic::Or => (Op::Or, true),
        Mnemonic::Shl | Mnemonic::Sal => (Op::Shl, true), Mnemonic::Shr => (Op::Shr, true), Mnemonic::Sar => (Op::Sar, true), Mnemonic::Rol => (Op::Rol, false),
        Mnemonic::Ror => (Op::Ror, false), Mnemonic::Adc => (Op::AddCarry, true), Mnemonic::Sbb => (Op::SubCarry, true),
        _ => return None,
    })
}

/// What an instruction does, as far as the origin of values goes.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Move, Widen,
    /// The accumulator to twice its size, or its sign into RDX: size in bytes.
    WidenRax(usize), SignOfRax(usize),
    Push, Pop, PushFlags, PopFlags, FlagsToAh, AhToFlags, Swap, SwapAdd, Address,
    Two(Op, bool), One(Op, u64, bool),
    Multiply, Divide, Compare, Test, StringMove, StringCompare, Leave, Nothing, Machine, Other(Op),
}

#[inline(never)]
fn kind_of(i: &Instruction) -> Kind {
    let m = i.mnemonic();
    if let Some((op, sets_flags)) = simple(m) {
        return Kind::Two(op, sets_flags);
    }
    let string = !i.op0_register().is_vector_register() && !i.op1_register().is_vector_register();
    match m {
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movaps | Mnemonic::Movups | Mnemonic::Movapd | Mnemonic::Movupd | Mnemonic::Movdqa | Mnemonic::Movdqu
            | Mnemonic::Movq | Mnemonic::Movd | Mnemonic::Lddqu => Kind::Move,
        Mnemonic::Movsx | Mnemonic::Movsxd => Kind::Widen,
        Mnemonic::Cbw => Kind::WidenRax(1), Mnemonic::Cwde => Kind::WidenRax(2), Mnemonic::Cdqe => Kind::WidenRax(4),
        Mnemonic::Cwd => Kind::SignOfRax(2), Mnemonic::Cdq => Kind::SignOfRax(4), Mnemonic::Cqo => Kind::SignOfRax(8),
        Mnemonic::Push => Kind::Push, Mnemonic::Pop => Kind::Pop,
        Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq => Kind::PushFlags,
        Mnemonic::Popf | Mnemonic::Popfd | Mnemonic::Popfq => Kind::PopFlags,
        Mnemonic::Lahf => Kind::FlagsToAh, Mnemonic::Sahf => Kind::AhToFlags,
        Mnemonic::Xchg => Kind::Swap, Mnemonic::Xadd => Kind::SwapAdd, Mnemonic::Lea => Kind::Address,
        Mnemonic::Inc => Kind::One(Op::Add, 1, true), Mnemonic::Dec => Kind::One(Op::Add, u64::MAX, true), Mnemonic::Neg => Kind::One(Op::Negative, 0, true),
        Mnemonic::Not => Kind::One(Op::Not, 0, false), Mnemonic::Bswap => Kind::One(Op::Bswap, 0, false),
        Mnemonic::Mul | Mnemonic::Imul => Kind::Multiply, Mnemonic::Div | Mnemonic::Idiv => Kind::Divide,
        Mnemonic::Cmp => Kind::Compare, Mnemonic::Test => Kind::Test,
        Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq | Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq
            | Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq if string => Kind::StringMove,
        Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq | Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd | Mnemonic::Cmpsq
            if string => Kind::StringCompare,
        Mnemonic::Nop | Mnemonic::Jmp | Mnemonic::Prefetchw => Kind::Nothing,
        Mnemonic::Leave => Kind::Leave,
        // what they give comes from the CPU, not from the input
        Mnemonic::Cpuid | Mnemonic::Rdtsc | Mnemonic::Rdtscp | Mnemonic::Xgetbv => Kind::Machine,
        Mnemonic::Pcmpeqb | Mnemonic::Pcmpeqw | Mnemonic::Pcmpeqd => Kind::Other(Op::SseCompared), Mnemonic::Pxor | Mnemonic::Xorps => Kind::Other(Op::SseXor),
        Mnemonic::Pmovmskb => Kind::Other(Op::SseBits), Mnemonic::Shld | Mnemonic::Shrd => Kind::Other(Op::DoubleShift),
        Mnemonic::Bsf | Mnemonic::Tzcnt => Kind::Other(Op::LowestBit), Mnemonic::Bsr | Mnemonic::Lzcnt => Kind::Other(Op::HighestBit), Mnemonic::Bt => Kind::Other(Op::Bit),
        _ => Kind::Other(Op::Other),
    }
}

#[inline(never)]
pub fn is_memory(i: &Instruction, n: u32) -> bool {
    !matches!(i.op_kind(n), OpKind::Register | OpKind::Immediate8 | OpKind::Immediate8_2nd | OpKind::Immediate16 | OpKind::Immediate32
        | OpKind::Immediate64 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 | OpKind::NearBranch16
        | OpKind::NearBranch32 | OpKind::NearBranch64 | OpKind::FarBranch16 | OpKind::FarBranch32)
}

#[inline(never)]
fn decode(b: &[u8], at: u64, wide: bool) -> Instruction {
    Decoder::with_ip(if wide { 64 } else { 32 }, b, at, DecoderOptions::NONE).decode()
}

/// Size of the first operand.
#[inline(never)]
fn size_of(i: &Instruction) -> usize {
    match i.op_count() { 0 => 1, _ => if is_memory(i, 0) { i.memory_size().size() } else { i.op0_register().size() } }.max(1)
}

/// Register as (number, first byte, size). XMM registers follow the 16 general ones.
#[inline(never)]
pub fn place_of(r: Register) -> Place {
    let first = matches!(r, Register::AH | Register::BH | Register::CH | Register::DH) as usize;
    if r.is_gpr() {
        Place::Register(r.full_register().number(), first, r.size())
    } else if r.is_vector_register() {
        Place::Register(16 + r.number(), 0, r.size())
    } else {
        Place::None
    }
}

impl Follow {
    pub fn new(wide: bool, image: (u64, u64), program: Vec<(u64, u64)>, target: Target, numbers: Vec<u64>) -> Self {
        let nothing = Node { op: Op::Nothing, a: Value::Const(0), b: Value::Const(0), value: 0, size: 0, flags: false, dead: true };
        Self { function: image.0 + target.rva, from: target.from, to_come: target.from_call, counted: None, until: target.until, numbers, call: target.call, seen: 0, wide, image, program, state: State::Waiting, back: 0, sp: 0, nodes: vec![nothing], names: HashMap::new(),
            cache: HashMap::new(), registers: vec![vec![(0, 0); 64]; 48], memory: HashMap::new(), flags: Value::Const(0), effects: Vec::new(), instruction: Instruction::default(), marked: 0, blocks: HashSet::new(), ip: 0, expected: None, wrong: 0, sinks: Vec::new(), others: HashMap::new(), other: String::new(),
            called: String::new(), note: String::new(), steps: 0, infos: InstructionInfoFactory::new() }
    }

    pub fn is_running(&self) -> bool {
        matches!(self.state, State::Running)
    }

    /// The instruction that has just run, or is about to.
    pub fn at(&self) -> u64 {
        self.ip
    }

    pub fn is_outside(&self) -> bool {
        matches!(self.state, State::Outside)
    }

    /// The bare name of the kernel function the followed code last stepped out into (no `module!` prefix). Empty when
    /// the followed code is not inside a call, or the call went to an address with no name.
    pub fn called(&self) -> &str {
        &self.called
    }

    /// A DLL comes back to the program, `lines` is the call log so far. True = here the interesting part starts.
    pub fn is_awaited(&mut self, lines: &[String]) -> bool {
        let Some(from) = self.from.as_ref().filter(|_| matches!(self.state, State::Paused)) else { return false };
        let start = self.counted.unwrap_or_else(|| {
            let enter = format!("enter\t{:#x}\t", self.function);
            lines.iter().rposition(|l| l.starts_with(&enter)).unwrap_or(0)
        });
        let is_it = |l: &String| l.starts_with("call\t") && l.split('\t').nth(2).and_then(|n| n.rsplit('!').next()).is_some_and(|n| n.eq_ignore_ascii_case(from));
        let new = lines[start.min(lines.len())..].iter().filter(|l| is_it(l)).count();
        self.counted = Some(lines.len());
        self.to_come = self.to_come.saturating_sub(new);
        new > 0 && self.to_come == 0
    }

    /// The numbers of the command line, wherever the function keeps them now: registers, its stack, else the data of the protector.
    fn find_numbers(&mut self, mem: &GuestMemoryManager, r: &Registers) {
        for value in self.numbers.clone() {
            let mut places: Vec<Place> = (0..16).filter(|n| *n != RSP && r[*n] == value).map(|n| Place::Register(n, 0, 4)).collect();
            let search = |from: u64, to: u64| {
                let mut found = Vec::new();
                let mut b = [0u8; 0x1000];
                let mut page = from & !0xFFF;
                while page < to {
                    if mem.read_gva(page, &mut b) {
                        found.extend(b.chunks_exact(4).enumerate().filter(|(_, c)| **c == (value as u32).to_le_bytes()).map(|(n, _)| page + 4 * n as u64).filter(|a| *a >= from && *a < to));
                    }
                    page += 0x1000;
                }
                found
            };
            let mut found = search(r[RSP], self.sp + 0x40);
            if found.is_empty() && places.is_empty() {
                found = search(self.image.0, self.image.1).into_iter().filter(|a| !self.is_program(*a)).take(64).collect();
            }
            places.extend(found.into_iter().map(|a| Place::Memory(a, 4)));
            if places.is_empty() {
                continue;
            }
            let id = self.named(format!("number {}", value), value, 4);
            for p in places {
                self.put(p, Value::Of(id));
            }
        }
    }

    /// The function is called: `sp` points to the return address, `rip` is the next instruction. True = follow this call.
    pub fn begin(&mut self, mem: &GuestMemoryManager, r: &Registers, rip: u64, sp: u64) -> bool {
        if !matches!(self.state, State::Waiting) {
            return false;
        }
        self.seen += 1;
        if self.seen != self.call {
            return false;
        }
        let slot = self.slot();
        self.state = State::Running;
        self.sp = sp;
        self.back = self.word(mem, sp);
        let mut r = *r;
        r[RSP] = sp;
        let arguments: Vec<(u64, Vec<Place>)> = if self.wide {
            // the first instructions may have run already and have copied an argument to another register
            [RCX, RDX, 8, 9].iter().map(|n| (r[*n], (0..16).filter(|m| m == n || *m != RSP && r[*m] == r[*n] && r[*n] > 0xF).map(|m| Place::Register(m, 0, 8)).collect())).collect()
        } else {
            (1..=6).map(|n| sp + n * slot).map(|a| (self.word(mem, a), vec![Place::Memory(a, 4)])).collect()
        };
        for (n, (v, places)) in arguments.into_iter().enumerate() {
            let name = format!("arg{}", n + 1);
            if let Some(t) = text_at(mem, v) {
                self.source(v, t.len() as u64 + 1, &name);
                continue;
            }
            let texts: Vec<(u64, usize)> = (0..8).map(|i| self.word(mem, v.wrapping_add(i * slot))).map_while(|p| text_at(mem, p).map(|t| (p, t.len() + 1))).collect();
            if v >= 0x1_0000 && !texts.is_empty() {
                for (i, (p, len)) in texts.into_iter().enumerate() {
                    self.source(p, len as u64, &format!("{}[{}]", name, i));
                }
                continue;
            }
            let mut b = [0u8; 1];
            if v >= 0x1_0000 && mem.read_gva(v, &mut b) || self.from.is_some() {
                continue; // a pointer to something else, or a register that means something else later
            }
            // only the bytes that hold something: a protector writes over the low ones and uses the register for its own work
            let size = self.slot() as usize;
            let used = [1, 2, 4].into_iter().find(|s| v & !mask(*s) == 0).unwrap_or(8).min(size);
            let id = self.named(name, v & mask(size), size);
            let bytes: Vec<Origin> = (0..used).map(|n| (id, n as u8)).collect();
            for p in places {
                self.put_bytes(p, &bytes);
            }
        }
        if self.from.is_some() {
            self.state = State::Paused;
            return false;
        }
        self.start_instruction(mem, &r, rip, 0);
        true
    }

    /// An address in the stack is work of the virtual machine, also if old bytes of the input took part in it.
    fn is_stack(&self, value: u64) -> bool {
        value >= self.sp.saturating_sub(STACK).max(1) && value < self.sp + 0x1000
    }

    fn slot(&self) -> u64 {
        if self.wide { 8 } else { 4 }
    }

    fn word(&self, mem: &GuestMemoryManager, a: u64) -> u64 {
        let mut b = [0u8; 8];
        if mem.read_gva(a, &mut b[..self.slot() as usize]) { u64::from_le_bytes(b) } else { 0 }
    }

    fn named(&mut self, name: String, value: u64, size: usize) -> u32 {
        self.nodes.push(Node { op: Op::Source, a: Value::Const(0), b: Value::Const(0), value, size, flags: false, dead: false });
        let id = self.nodes.len() as u32 - 1;
        self.names.insert(id, name);
        id
    }

    /// Memory that holds input: every byte of it is followed.
    pub fn source(&mut self, at: u64, len: u64, name: &str) {
        for n in 0..len.min(MAX_TEXT as u64) {
            let id = self.named(format!("{}[{}]", name, n), 0, 1);
            self.memory.insert(at + n, (id, 0));
            self.blocks.insert((at + n) >> 6);
        }
    }

    /// Seed up to 8 bytes at a guest address as one named numeric input, with the value they hold now. For input that
    /// does not arrive through the arguments: a program or driver reads it from a structure the caller passed, such as
    /// the IoControlCode of a device request. The caller gives the address, so no layout is known here.
    pub fn seed(&mut self, mem: &GuestMemoryManager, at: u64, size: usize, name: &str) {
        let size = size.clamp(1, 8);
        let mut b = [0u8; 8];
        mem.read_gva(at, &mut b[..size]);
        let id = self.named(name.to_string(), u64::from_le_bytes(b), size);
        for n in 0..size {
            self.memory.insert(at + n as u64, (id, n as u8));
            self.blocks.insert((at + n as u64) >> 6);
        }
    }

    /// Seed a value as one named numeric input, in RAX where a call returns it. For input that does not come from
    /// memory: the return value of a kernel call the followed code made, so the trace shows how the handler uses it
    /// (the caller-identity gate of a driver, for example `IoGetCurrentProcess` against a stored process pointer).
    /// The instruction right after the call was already looked at with RAX cleared by the call, so it is looked at
    /// once more now that RAX holds the input. Flags are not needed for that: a call does not leave a tracked flag.
    pub fn seed_value(&mut self, mem: &GuestMemoryManager, r: &Registers, value: u64, name: &str) {
        let size = if value <= u32::MAX as u64 || !self.wide { 4 } else { 8 };
        let id = self.named(name.to_string(), value, size);
        self.put(Place::Register(RAX, 0, size), Value::Of(id));
        self.start_instruction(mem, r, self.ip, 0);
    }

    // ---- places and values ----

    #[inline(never)]
    fn get(&self, p: Place) -> Vec<Origin> {
        match p {
            Place::Register(r, first, size) => self.registers[r][first..first + size].to_vec(),
            Place::Memory(a, size) => (0..size as u64).map(|n| self.memory.get(&(a + n)).copied().unwrap_or((0, 0))).collect(),
            Place::None => Vec::new(),
        }
    }

    #[inline(never)]
    fn put_bytes(&mut self, p: Place, bytes: &[Origin]) {
        match p {
            Place::Register(r, first, size) => {
                for n in 0..size {
                    self.registers[r][first + n] = bytes.get(n).copied().unwrap_or((0, 0));
                }
                if size == 4 && r < 16 {
                    self.registers[r][4..8].fill((0, 0)); // the upper half becomes zero
                }
                let any = self.registers[r].iter().any(|o| o.0 != 0);
                self.marked = self.marked & !(1 << r) | (any as u64) << r;
            }
            Place::Memory(a, size) => for n in 0..size {
                match bytes.get(n).copied().unwrap_or((0, 0)) {
                    (0, _) => { self.memory.remove(&(a + n as u64)); }
                    o => { self.memory.insert(a + n as u64, o); self.blocks.insert((a + n as u64) >> 6); }
                }
            },
            Place::None => {}
        }
    }

    fn put(&mut self, p: Place, v: Value) {
        let bytes: Vec<Origin> = match v {
            Value::Of(id) => (0..self.nodes[id as usize].size.min(64)).map(|n| (id, n as u8)).collect(),
            Value::Const(_) => Vec::new(),
        };
        self.put_bytes(p, &bytes);
    }

    fn read(&self, mem: &GuestMemoryManager, r: &Registers, p: Place) -> u64 {
        match p {
            Place::Register(n, first, size) if n < 16 => r[n] >> (8 * first) & mask(size),
            Place::Memory(a, size) => {
                let mut b = [0u8; 8];
                mem.read_gva(a, &mut b[..size.min(8)]);
                u64::from_le_bytes(b)
            }
            _ => 0,
        }
    }

    fn number(&self, v: Value) -> u64 {
        match v { Value::Const(c) => c, Value::Of(id) => self.nodes[id as usize].value }
    }

    fn has_flags(&self, v: Value) -> bool {
        matches!(v, Value::Of(id) if self.nodes[id as usize].flags)
    }

    /// What these bytes are together, `value` is the number they hold.
    #[inline(never)]
    fn gather(&mut self, bytes: &[Origin], value: u64) -> Value {
        let alive = |o: &Origin| o.0 != 0 && !self.nodes[o.0 as usize].dead;
        let Some(first) = bytes.iter().position(alive) else { return Value::Const(value) };
        let (id, off) = bytes[first];
        let size = self.nodes[id as usize].size;
        let used = bytes.iter().rposition(alive).map_or(0, |n| n + 1);
        let zeros = (used..bytes.len().min(8)).all(|n| value >> (8 * n) & 0xFF == 0);
        if first == 0 && zeros && bytes[..used].iter().enumerate().all(|(n, o)| *o == (id, off + n as u8)) {
            // the empty upper bytes of a number belong to it
            let whole = bytes.len().min(size);
            let used = if off == 0 && value == self.nodes[id as usize].value & mask(whole) { whole } else { used };
            return if off == 0 && used >= size { Value::Of(id) } else { self.make(Op::Part, Value::Of(id), Value::Const(off as u64), value & mask(used), used) };
        }
        // bytes of several calculations: put them together two at a time
        let mut ids: Vec<u32> = Vec::new();
        for o in bytes.iter().filter(|o| alive(o)) {
            if !ids.contains(&o.0) { ids.push(o.0); }
        }
        let mut v = Value::Of(ids[0]);
        if ids.len() == 1 {
            return self.make(Op::Bytes, v, Value::Const(0), value, bytes.len());
        }
        for id in ids.into_iter().skip(1).take(8) {
            v = self.make(Op::Joined, v, Value::Of(id), value, bytes.len());
        }
        v
    }

    fn node(&self, v: Value) -> Option<&Node> {
        if let Value::Of(id) = v { Some(&self.nodes[id as usize]) } else { None }
    }

    /// The result of a calculation. What cancels out disappears: virtual machines encrypt values between two instructions
    /// and make simple operations out of several others.
    #[inline(never)]
    fn make(&mut self, op: Op, a: Value, b: Value, value: u64, size: usize) -> Value {
        use Value::*;
        let value = value & mask(size);
        if !matches!(a, Of(_)) && !matches!(b, Of(_)) || size == self.slot() as usize && self.is_stack(value) {
            return Const(value);
        }
        let (mut op, mut a, mut b) = (op, a, b);
        let all = mask(size);
        if matches!(op, Op::Add | Op::Xor | Op::And | Op::Or | Op::Mul) && matches!(a, Const(_)) || (matches!((op, a, b), (Op::Add | Op::Xor | Op::And | Op::Or | Op::Mul, Of(x), Of(y)) if x > y)) {
            std::mem::swap(&mut a, &mut b);
        }
        if let (Of(_), Const(c), Op::Sub) = (a, b, op) {
            if !matches!(self.node(a), Some(n) if n.op == Op::Source) || c > all >> 1 { op = Op::Add; b = Const(c.wrapping_neg() & all); }
        }
        if let (Op::Xor, Const(c)) = (op, b) {
            if c & all == all { op = Op::Not; b = Const(0); }
        }
        let same_size = self.node(a).is_some_and(|n| n.size == size);
        let inner = self.node(a).map(|n| (n.op, n.a, n.b));
        match (op, a, b) {
            (Op::Add | Op::Xor | Op::Or | Op::Sub | Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror, Of(_), Const(0)) | (Op::Mul | Op::Div, Of(_), Const(1)) if same_size => return a,
            (Op::And, Of(_), Const(c)) if same_size && c & all == all => return a,
            (Op::And | Op::Or, Of(x), Of(y)) if x == y => return a,
            (Op::Xor | Op::Sub, Of(x), Of(y)) if x == y => return Const(value),
            (Op::And | Op::Mul, Of(_), Const(0)) => return Const(0),
            (Op::Widened | Op::Part, Of(_), _) if same_size => return a,
            _ => {}
        }
        if same_size {
            match (op, inner) {
                (Op::Add, Some((Op::Add, x, Const(k)))) => if let Const(c) = b { return self.make(Op::Add, x, Const(k.wrapping_add(c) & all), value, size); },
                (Op::Xor, Some((Op::Xor, x, Const(k)))) => if let Const(c) = b { return self.make(Op::Xor, x, Const((k ^ c) & all), value, size); },
                (Op::And, Some((Op::And, x, Const(k)))) => if let Const(c) = b { return self.make(Op::And, x, Const(k & c), value, size); },
                (Op::Not, Some((Op::Not, x, _))) | (Op::Bswap, Some((Op::Bswap, x, _))) | (Op::Negative, Some((Op::Negative, x, _))) => return x,
                // not(not(a) + b) = a - b
                (Op::Not, Some((Op::Add, x, y))) => for (p, q) in [(x, y), (y, x)] {
                    if let Some((Op::Not, z, _)) = self.node(p).filter(|n| n.size == size).map(|n| (n.op, n.a, n.b)) { return self.make(Op::Sub, z, q, value, size); }
                },
                (Op::Ror, Some((Op::Rol, x, k))) | (Op::Rol, Some((Op::Ror, x, k))) if k == b => return x,
                _ => {}
            }
        }
        let key = (op, a, b, size);
        if let Some(id) = self.cache.get(&key) {
            if self.nodes[*id as usize].value == value && !self.nodes[*id as usize].dead { return Of(*id); }
        }
        if self.nodes.len() >= MAX_NODES {
            self.note = format!("more than {} calculations, the rest was not followed", MAX_NODES);
            return Const(value);
        }
        let dead = [a, b].iter().any(|v| self.node(*v).is_some_and(|n| n.dead));
        let flags = op == Op::Flags || self.has_flags(a) || self.has_flags(b);
        self.nodes.push(Node { op, a, b, value, size, flags, dead });
        let id = self.nodes.len() as u32 - 1;
        self.cache.insert(key, id);
        Of(id)
    }

    // ---- what can be seen from outside ----

    #[inline(never)]
    fn sink(&mut self, at: u64, text: String, value: Value) {
        let Value::Of(_) = value else { return };
        if let Some(s) = self.sinks.iter_mut().rev().take(40).find(|s| s.value == value && s.text == text) {
            s.times += 1;
        } else if self.sinks.len() < MAX_SINKS || !(text.starts_with("jump if") || text.starts_with("choose if") || text.starts_with("set to") || text.starts_with("decides")) {
            self.sinks.push(Sink { at, text, value, times: 1 });
        }
    }

    /// The protector goes on somewhere that depends on this value. What it reads there is bytecode, not a result.
    #[inline(never)]
    fn decide(&mut self, at: u64, value: Value) {
        let Value::Of(id) = value else { return };
        if self.nodes[id as usize].dead {
            return;
        }
        self.sink(at, "decides where the virtual machine goes on".into(), value);
        let mut todo = vec![id];
        while let Some(id) = todo.pop() {
            let n = &mut self.nodes[id as usize];
            if n.dead { continue; }
            n.dead = true;
            for v in [n.a, n.b] {
                if let Value::Of(p) = v {
                    let q = &self.nodes[p as usize];
                    if q.flags && q.op != Op::Flags || q.op == Op::Read { todo.push(p); }
                }
            }
        }
        for n in id as usize + 1..self.nodes.len() {
            let dead = [self.nodes[n].a, self.nodes[n].b].iter().any(|v| self.node(*v).is_some_and(|x| x.dead));
            self.nodes[n].dead |= dead;
        }
    }

    // ---- one instruction ----

    #[inline(never)]
    fn place(&self, i: &Instruction, n: u32, r: &Registers) -> Place {
        match i.op_kind(n) {
            OpKind::Register => place_of(i.op_register(n)),
            OpKind::Immediate8 | OpKind::Immediate8_2nd | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate8to16
                | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 | OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                | OpKind::FarBranch16 | OpKind::FarBranch32 => Place::None,
            _ => {
                let value = |reg: Register, _: usize, _: usize| match reg {
                    Register::ES | Register::CS | Register::SS | Register::DS => Some(0),
                    Register::FS | Register::GS => None, // the thread's own block holds no input
                    _ => match place_of(reg) { Place::Register(n, _, size) if n < 16 => Some(r[n] & mask(size)), _ => None },
                };
                match i.virtual_address(n, 0, value) {
                    Some(a) => Place::Memory(if self.wide { a } else { a & 0xFFFF_FFFF }, i.memory_size().size().clamp(1, 64)),
                    None => Place::None,
                }
            }
        }
    }

    #[inline(never)]
    fn operand(&mut self, mem: &GuestMemoryManager, r: &Registers, i: &Instruction, n: u32, size: usize) -> Value {
        match self.place(i, n, r) {
            Place::None => Value::Const(if i.op_kind(n) == OpKind::Register { 0 } else { i.try_immediate(n).unwrap_or(0) & mask(size) }),
            p => self.value_at(mem, r, p),
        }
    }

    #[inline(never)]
    fn value_at(&mut self, mem: &GuestMemoryManager, r: &Registers, p: Place) -> Value {
        let value = self.read(mem, r, p);
        let bytes = self.get(p);
        self.gather(&bytes, value)
    }

    fn is_program(&self, a: u64) -> bool {
        self.program.iter().any(|p| a >= p.0 && a < p.1)
    }

    /// Look at the instruction that runs next, and note what it will do with values that depend on the input.
    fn start_instruction(&mut self, mem: &GuestMemoryManager, r: &Registers, rip: u64, flags: u64) {
        self.ip = rip;
        self.effects.clear();
        let mut b = [0u8; 15];
        if !mem.read_gva(rip, &mut b) {
            let n = 0x1000 - (rip & 0xFFF) as usize;
            mem.read_gva(rip, &mut b[..n.min(15)]);
        }
        let i = decode(&b, rip, self.wide);
        self.instruction = i;
        if i.is_invalid() || self.is_untouched(r, &i) {
            return;
        }
        let size = size_of(&i);
        let memory = (0..i.op_count()).find(|n| is_memory(&i, *n));

        let looked_up = self.address(mem, r, &i, memory);
        let mut e = Vec::new();
        self.effects_of(mem, r, &i, size, looked_up, flags, &mut e);
        self.effects = e;
    }

    /// The instruction has nothing to do with the input: no register holds any, and neither does the memory it uses.
    #[inline(never)]
    fn is_untouched(&self, r: &Registers, i: &Instruction) -> bool {
        if self.marked != 0 || matches!(self.flags, Value::Of(_)) || matches!(i.mnemonic(), Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq) {
            return false;
        }
        let clean = |a: u64, size: usize| (a >> 6..=(a + size as u64) >> 6).all(|b| !self.blocks.contains(&b));
        let operands = (0..i.op_count()).filter(|n| is_memory(i, *n)).all(|n| match self.place(i, n, r) {
            Place::Memory(a, size) => clean(a, size),
            _ => false,
        });
        operands && !i.has_rep_prefix() && !i.has_repne_prefix() && (i.stack_pointer_increment() == 0 || clean(r[RSP].wrapping_sub(16), 32))
    }

    /// An address that depends on the input: a decision of the protector, or a value that is looked up in a table.
    #[inline(never)]
    fn address(&mut self, mem: &GuestMemoryManager, r: &Registers, i: &Instruction, memory: Option<u32>) -> Option<Value> {
        let mut looked_up = None;
        if let Some(n) = memory.filter(|_| i.mnemonic() != Mnemonic::Lea && i.mnemonic() != Mnemonic::Nop) {
            for reg in [i.memory_base(), i.memory_index()] {
                let Place::Register(k, 0, s) = place_of(reg) else { continue };
                if k >= 16 { continue }
                let from = self.value_at(mem, r, Place::Register(k, 0, s));
                if !matches!(from, Value::Of(_)) { continue }
                let Place::Memory(a, _) = self.place(i, n, r) else { continue };
                // a small number is the index into a table: VMProtect calculates with tables, one digit at a time
                if self.has_flags(from) || self.number(from) >= 0x10_0000 && a >= self.image.0 && a < self.image.1 && !self.is_program(a) {
                    self.decide(i.ip(), from);
                } else {
                    looked_up = Some(from);
                }
            }
        }
        looked_up
    }

    #[allow(clippy::too_many_arguments)]
    fn effects_of(&mut self, mem: &GuestMemoryManager, r: &Registers, i: &Instruction, size: usize, looked_up: Option<Value>, flags: u64, e: &mut Vec<Effect>) {
        let slot = self.slot();
        use Effect::*;
        let p = |s: &Self, n: u32| s.place(i, n, r);
        let carry = |s: &Self| s.flags;
        let (cc, flow) = (condition_of(i), flow_of(i));
        if cc != ConditionCode::None || !matches!(flow, FlowControl::Next | FlowControl::UnconditionalBranch) {
            return self.effects_of_flow(mem, r, i, size, flags, cc, flow, e);
        }
        match kind_of(i) {
            Kind::Move => {
                let from = p(self, 1);
                let mut bytes = self.get(from);
                if let (Some(address), true) = (looked_up, is_memory(i, 1)) {
                    // the byte of a text at a calculated position is that byte; anything else is a table
                    if bytes.iter().all(|o| o.0 == 0) {
                        let v = self.read(mem, r, from);
                        if let Value::Of(id) = self.make(Op::Read, address, Value::Const(0), v, bytes.len()) { bytes = (0..bytes.len()).map(|n| (id, n as u8)).collect(); }
                    }
                }
                e.push(Copy(p(self, 0), bytes));
            }
            Kind::Widen => {
                let a = self.operand(mem, r, i, 1, size);
                e.push(Calculate { op: Op::Widened, a, b: Value::Const(0), to: p(self, 0), sets_flags: false });
            }
            Kind::WidenRax(n) => {
                let a = self.value_at(mem, r, Place::Register(RAX, 0, n));
                e.push(Calculate { op: Op::Widened, a, b: Value::Const(0), to: Place::Register(RAX, 0, 2 * n), sets_flags: false });
            }
            Kind::SignOfRax(n) => {
                let a = self.value_at(mem, r, Place::Register(RAX, 0, n));
                e.push(Calculate { op: Op::Sign, a, b: Value::Const(0), to: Place::Register(RDX, 0, n), sets_flags: false });
            }
            Kind::Push => {
                let n = (-i.stack_pointer_increment()) as u64;
                let from = p(self, 0);
                let bytes = self.get(from);
                e.push(Copy(Place::Memory(r[RSP].wrapping_sub(n), n as usize), bytes));
            }
            Kind::Pop => {
                let n = i.stack_pointer_increment() as usize;
                let bytes = self.get(Place::Memory(r[RSP], n));
                // the address of `pop [rsp+8]` is calculated after the pop
                let to = match p(self, 0) { Place::Memory(a, k) if i.memory_base().full_register() == Register::RSP => Place::Memory(a + n as u64, k), q => q };
                e.push(Copy(to, bytes));
            }
            Kind::PushFlags => {
                let n = (-i.stack_pointer_increment()) as u64;
                let at = r[RSP].wrapping_sub(n);
                e.push(CleanFlags(at));
                e.push(SaveFlags(Place::Memory(at, n as usize)));
            }
            Kind::PopFlags => {
                let v = self.value_at(mem, r, Place::Memory(r[RSP], i.stack_pointer_increment() as usize));
                e.push(LoadFlags(v));
            }
            Kind::FlagsToAh => e.push(SaveFlags(Place::Register(RAX, 1, 1))),
            Kind::AhToFlags => { let v = self.value_at(mem, r, Place::Register(RAX, 1, 1)); e.push(LoadFlags(v)); }
            Kind::Swap => {
                let (x, y) = (p(self, 0), p(self, 1));
                let (a, b) = (self.get(x), self.get(y));
                e.push(Copy(x, b));
                e.push(Copy(y, a));
            }
            Kind::SwapAdd => {
                let (x, y) = (p(self, 0), p(self, 1));
                let old = self.get(x);
                let (a, b) = (self.value_at(mem, r, x), self.value_at(mem, r, y));
                e.push(Copy(y, old));
                e.push(Calculate { op: Op::Add, a, b, to: x, sets_flags: true });
            }
            Kind::Address => {
                let full = if self.wide { 8 } else { 4 };
                let part = |s: &mut Self, reg: Register| match place_of(reg) { Place::Register(k, f, n) if k < 16 => s.value_at(mem, r, Place::Register(k, f, n)), _ => Value::Const(0) };
                let (base, index) = (part(self, i.memory_base()), part(self, i.memory_index()));
                let scale = i.memory_index_scale() as u64;
                let v = self.number(index).wrapping_mul(scale);
                let scaled = self.make(Op::Mul, index, Value::Const(scale), v, full);
                let v = self.number(base).wrapping_add(self.number(scaled));
                let sum = self.make(Op::Add, base, scaled, v, full);
                let off = i.memory_displacement64();
                let v = self.number(sum).wrapping_add(off);
                let sum = self.make(Op::Add, sum, Value::Const(off & mask(full)), v, full);
                e.push(Calculate { op: Op::Part, a: sum, b: Value::Const(0), to: p(self, 0), sets_flags: false });
            }
            Kind::Two(op, sets_flags) => {
                let (x, y) = (p(self, 0), p(self, 1));
                if matches!(op, Op::Xor | Op::Sub) && x == y && x != Place::None {
                    e.push(Copy(x, Vec::new()));
                    e.push(NoFlags);
                } else {
                    let a = self.operand(mem, r, i, 0, size);
                    let mut b = self.operand(mem, r, i, 1, size);
                    let op = match op {
                        Op::AddCarry if !matches!(carry(self), Value::Of(_)) && flags & 1 == 0 => Op::Add,
                        Op::SubCarry if !matches!(carry(self), Value::Of(_)) && flags & 1 == 0 => Op::Sub,
                        _ => op,
                    };
                    if matches!(op, Op::AddCarry | Op::SubCarry) && matches!(a, Value::Const(_)) && matches!(b, Value::Const(_)) {
                        b = carry(self);
                    }
                    let shift = matches!(op, Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror);
                    let b = if let (true, Value::Const(c)) = (shift, b) { Value::Const(c & if size == 8 { 63 } else { 31 }) } else { b };
                    e.push(Calculate { op, a, b, to: x, sets_flags });
                }
            }
            Kind::One(op, k, sets_flags) => {
                let a = self.operand(mem, r, i, 0, size);
                e.push(Calculate { op, a, b: Value::Const(k & mask(size)), to: p(self, 0), sets_flags });
            }
            Kind::Multiply if i.op_count() > 1 => {
                let first = i.op_count() - 2;
                let (a, b) = (self.operand(mem, r, i, first, size), self.operand(mem, r, i, first + 1, size));
                e.push(Calculate { op: Op::Mul, a, b, to: p(self, 0), sets_flags: true });
            }
            Kind::Multiply => {
                let (a, b) = (self.value_at(mem, r, Place::Register(RAX, 0, size)), self.operand(mem, r, i, 0, size));
                if size == 1 {
                    e.push(Calculate { op: Op::Mul, a, b, to: Place::Register(RAX, 0, 2), sets_flags: true });
                } else {
                    e.push(Calculate { op: Op::MulHigh, a, b, to: Place::Register(RDX, 0, size), sets_flags: false });
                    e.push(Calculate { op: Op::Mul, a, b, to: Place::Register(RAX, 0, size), sets_flags: true });
                }
            }
            Kind::Divide => {
                let b = self.operand(mem, r, i, 0, size);
                let (low, high) = if size == 1 { (Place::Register(RAX, 0, 2), Place::None) } else { (Place::Register(RAX, 0, size), Place::Register(RDX, 0, size)) };
                let mut a = self.value_at(mem, r, low);
                let top = self.value_at(mem, r, high);
                if let Value::Of(_) = top {
                    let plain = self.node(top).is_some_and(|n| n.op == Op::Sign && n.a == a);
                    if !plain { let v = self.number(a); a = self.make(Op::Joined, a, top, v, size); }
                }
                let (quotient, rest) = if size == 1 { (Place::Register(RAX, 0, 1), Place::Register(RAX, 1, 1)) } else { (low, high) };
                e.push(Calculate { op: Op::Div, a, b, to: quotient, sets_flags: false });
                e.push(Calculate { op: Op::Rest, a, b, to: rest, sets_flags: false });
                e.push(NoFlags);
            }
            k @ (Kind::Compare | Kind::Test) => {
                let (a, b) = (self.operand(mem, r, i, 0, size), self.operand(mem, r, i, 1, size));
                let (x, y) = (self.number(a), self.number(b));
                let n = if k == Kind::Compare { self.make(Op::Compared, a, b, x.wrapping_sub(y), size) } else { self.make(Op::And, a, b, x & y, size) };
                e.push(LoadFlags(n));
            }
            Kind::StringMove => {
                let from = p(self, 1);
                let bytes = self.get(from);
                e.push(Copy(p(self, 0), bytes));
            }
            Kind::StringCompare => {
                let (a, b) = (self.operand(mem, r, i, 0, size), self.operand(mem, r, i, 1, size));
                let v = self.number(a).wrapping_sub(self.number(b));
                let n = self.make(Op::Compared, a, b, v, size);
                e.push(LoadFlags(n));
            }
            Kind::Nothing => {}
            Kind::Machine => e.extend([RAX, RCX, RDX, 3].map(|n| Copy(Place::Register(n, 0, 8), Vec::new()))),
            Kind::Leave => {
                let bytes = self.get(Place::Memory(r[5], slot as usize));
                e.push(Copy(Place::Register(5, 0, slot as usize), bytes));
            }
            Kind::Other(op) => {
                self.other = format!("{:?}", i.mnemonic()).to_lowercase();
                self.effects_of_other(mem, r, i, op, e)
            }
        }
    }

    /// Jumps, calls, and instructions that depend on a condition.
    #[allow(clippy::too_many_arguments)]
    fn effects_of_flow(&mut self, mem: &GuestMemoryManager, r: &Registers, i: &Instruction, size: usize, flags: u64, cc: ConditionCode, flow: FlowControl, e: &mut Vec<Effect>) {
        use Effect::*;
        let (rip, slot) = (i.ip(), self.slot());
        let p = |s: &Self, n: u32| s.place(i, n, r);
        match flow {
            _ if cc != ConditionCode::None && flow == FlowControl::ConditionalBranch => {
                let taken = holds(cc, flags);
                let f = self.flags;
                self.sink(rip, format!("jump if {}: {}", condition(cc), if taken { "jumped" } else { "not jumped" }), f);
            }
            _ if cc != ConditionCode::None && i.op_count() == 1 => {
                // setcc
                let f = self.flags;
                let c = condition(cc);
                if matches!(f, Value::Of(_)) { self.sink(rip, format!("set to 1 if {}: {}", c, holds(cc, flags) as u8), f); }
                e.push(Calculate { op: Op::Result, a: f, b: Value::Const(0), to: p(self, 0), sets_flags: false });
            }
            _ if cc != ConditionCode::None && i.op_count() == 2 => {
                // cmovcc
                let (yes, f) = (holds(cc, flags), self.flags);
                self.sink(rip, format!("choose if {}: {}", condition(cc), if yes { "yes" } else { "no" }), f);
                if yes { let from = p(self, 1); let b = self.get(from); e.push(Copy(p(self, 0), b)); }
            }
            _ if matches!(flow, FlowControl::Call | FlowControl::IndirectCall) => {
                e.push(Copy(Place::Memory(r[RSP].wrapping_sub(slot), slot as usize), Vec::new()));
                if flow == FlowControl::IndirectCall { let v = self.operand(mem, r, i, 0, size); self.decide(rip, v); }
            }
            _ if flow == FlowControl::IndirectBranch => { let v = self.operand(mem, r, i, 0, size); self.decide(rip, v); }
            _ if flow == FlowControl::Return => { let v = self.value_at(mem, r, Place::Memory(r[RSP], slot as usize)); self.decide(rip, v); }
            _ => {}
        }
    }

    /// Anything else: the results depend on all that was read.
    fn effects_of_other(&mut self, mem: &GuestMemoryManager, r: &Registers, i: &Instruction, op: Op, e: &mut Vec<Effect>) {
        use Effect::*;
        let info = self.infos.info(i);
        let registers: Vec<_> = info.used_registers().iter().map(|u| (place_of(u.register()), u.access())).collect();
        let places: Vec<(Place, OpAccess)> = (0..i.op_count()).filter(|n| is_memory(i, *n)).map(|n| (n, self.infos.info(i).op_access(n))).collect::<Vec<_>>().into_iter()
            .map(|(n, a)| (self.place(i, n, r), a)).chain(registers).collect();
        let mut inputs = Vec::new();
        for (q, access) in &places {
            if matches!(access, OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite) && *q != Place::Register(RSP, 0, 8) {
                if let v @ Value::Of(_) = self.value_at(mem, r, *q) { if !inputs.contains(&v) { inputs.push(v); } }
            }
        }
        let a = inputs.first().copied().unwrap_or(Value::Const(0));
        let b = inputs.get(1).copied().unwrap_or(Value::Const(0));
        if inputs.is_empty() {
            e.extend(places.iter().filter(|(_, a)| !matches!(a, OpAccess::Read | OpAccess::CondRead | OpAccess::None | OpAccess::NoMemAccess)).map(|(q, _)| Copy(*q, Vec::new())));
            if i.rflags_modified() != 0 { e.push(NoFlags); }
        } else {
            let mut any = false;
            for (q, access) in &places {
                if matches!(access, OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite) && *q != Place::Register(RSP, 0, 8) {
                    e.push(Calculate { op, a, b, to: *q, sets_flags: i.rflags_modified() != 0 });
                    any = true;
                }
            }
            if !any && i.rflags_modified() != 0 { let n = self.make(op, a, b, 0, 4); e.push(LoadFlags(n)); }
        }
    }

    /// The instruction has run, `r` and the memory hold its results.
    fn finish_instruction(&mut self, mem: &mut GuestMemoryManager, r: &Registers) {
        for e in std::mem::take(&mut self.effects) {
            match e {
                Effect::Copy(to, bytes) => {
                    let had = bytes.iter().any(|o| o.0 != 0);
                    self.put_bytes(to, &bytes);
                    if had { self.written(mem, r, to); }
                }
                Effect::Calculate { op, a, b, to, sets_flags } => {
                    let size = match to { Place::Register(_, _, n) | Place::Memory(_, n) => n, Place::None => 4 };
                    let value = self.read(mem, r, to);
                    let v = self.make(op, a, b, value, size);
                    if let (Op::Other, Value::Of(id)) = (op, v) { self.others.insert(id, self.other.clone()); }
                    self.put(to, v);
                    if sets_flags { self.flags = v; }
                    if matches!(v, Value::Of(_)) { self.written(mem, r, to); }
                }
                Effect::SaveFlags(to) => {
                    let v = self.flags;
                    let v = match self.node(v) {
                        None => Value::Const(0),
                        Some(_) => {
                            let size = match to { Place::Register(_, _, n) | Place::Memory(_, n) => n, Place::None => 8 };
                            let value = self.read(mem, r, to);
                            self.make(Op::Flags, v, Value::Const(0), value, size)
                        }
                    };
                    self.put(to, v);
                }
                Effect::LoadFlags(v) => self.flags = match self.node(v).map(|n| (n.op, n.a)) { Some((Op::Flags, a)) => a, Some(_) => v, None => Value::Const(0) },
                Effect::NoFlags => self.flags = Value::Const(0),
                Effect::CleanFlags(at) => {
                    let mut b = [0u8; 1];
                    if mem.read_gva(at + 1, &mut b) { mem.write_gva(at + 1, &[b[0] & !TRAP]); }
                }
            }
        }
    }

    /// Something that depends on the input went into the data of the program.
    fn written(&mut self, mem: &GuestMemoryManager, r: &Registers, to: Place) {
        if let Place::Memory(a, _) = to {
            if self.is_program(a) {
                let v = self.value_at(mem, r, to);
                self.sink(self.ip, format!("written to +{:#x}", a - self.image.0), v);
            }
        }
    }

    /// The CPU stands before the instruction at `rip`. True = go on step by step. Ordinary instructions of the protector are
    /// carried out here, so the registers, `rip` and `flags` can be others afterwards; not at the addresses in `stop`.
    pub fn step(&mut self, mem: &mut GuestMemoryManager, r: &mut Registers, rip: &mut u64, flags: &mut u64, stop: &[u64], name: &dyn Fn(u64) -> Option<String>) -> bool {
        if let Some(d) = self.expected.take().and_then(|e| e.differs(mem, r, *flags, *rip)) {
            self.wrong += 1;
            if self.wrong <= 40 { println!("[!] --wrong follow-check, instruction {}: {}", self.steps, d); }
        }
        for n in 0..AT_ONCE {
            if !self.step_one(mem, r, *rip, *flags, name) {
                return false;
            }
            if n + 1 == AT_ONCE || self.is_program(*rip) || stop.contains(rip) {
                break;
            }
            let i = self.instruction;
            if crate::wrong::is("follow-check") {
                self.expected = crate::interpret::expect(mem, r, *flags, &i, self.wide);
                break;
            }
            let Some(next) = crate::interpret::run(mem, r, flags, &i, self.wide) else { break };
            *rip = next;
        }
        true
    }

    fn step_one(&mut self, mem: &mut GuestMemoryManager, r: &Registers, rip: u64, flags: u64, name: &dyn Fn(u64) -> Option<String>) -> bool {
        self.finish_instruction(mem, r);
        self.steps += 1;
        let sp = r[RSP];
        if rip == self.back && sp > self.sp && sp - self.sp < 0x1000 {
            let v = self.value_at(mem, r, Place::Register(RAX, 0, self.slot() as usize));
            self.sink(self.ip, "the function returns".into(), v);
            self.state = State::Done;
            return false;
        }
        if self.steps >= MAX_STEPS {
            self.note = format!("stopped after {} instructions", MAX_STEPS);
            self.state = State::Done;
            return false;
        }
        if rip < self.image.0 || rip >= self.image.1 {
            let f = name(rip).unwrap_or_else(|| format!("{:#x}", rip));
            let slot = self.slot();
            let list: Vec<Place> = if self.wide {
                [RCX, RDX, 8, 9].iter().map(|n| Place::Register(*n, 0, 8)).chain((5..7).map(|n| Place::Memory(sp + n * slot, 8))).collect()
            } else {
                (1..7).map(|n| Place::Memory(sp + n * slot, 4)).collect()
            };
            self.called = f.rsplit('!').next().unwrap_or("").to_string();
            for (n, p) in list.into_iter().enumerate() {
                let v = self.value_at(mem, r, p);
                self.sink(self.ip, format!("argument {} of {}", n + 1, self.called), v);
            }
            let last = self.until.as_ref().is_some_and(|u| u.eq_ignore_ascii_case(&self.called));
            self.state = if last { State::Done } else { State::Outside };
            return false;
        }
        self.start_instruction(mem, r, rip, flags);
        true
    }

    /// The program goes on at `rip` after a DLL. True = the function goes on.
    pub fn back_inside(&mut self, mem: &GuestMemoryManager, r: &Registers, rip: u64, flags: u64) -> bool {
        if r[RSP] > self.sp + 0x1000 || self.sp - r[RSP].min(self.sp) > 0x10_0000 {
            return false; // another thread
        }
        if matches!(self.state, State::Paused) {
            self.find_numbers(mem, r);
        }
        self.state = State::Running;
        for n in [RAX, RCX, RDX, 8, 9, 10, 11] {
            if self.wide || n < 8 { self.put_bytes(Place::Register(n, 0, 8), &[]); }
        }
        self.flags = Value::Const(0);
        if !self.called.is_empty() && !crate::coverage::is_noise(&self.called) {
            let size = if r[RAX] <= u32::MAX as u64 || !self.wide { 4 } else { 8 };
            let id = self.named(format!("result of {}", self.called), r[RAX] & mask(size), size);
            self.put(Place::Register(RAX, 0, size), Value::Of(id));
        }
        self.start_instruction(mem, r, rip, flags);
        true
    }

    // ---- the report ----

    fn text(&self, v: Value) -> String {
        match v {
            Value::Const(c) => format!("{:#x}", c),
            Value::Of(id) => self.names.get(&id).cloned().unwrap_or_else(|| format!("v{}", id)),
        }
    }

    /// The value that a "part" with nothing cut off, or a widened value, stands for.
    fn same_as(&self, v: Value) -> Value {
        let mut v = v;
        while let Value::Of(id) = v {
            let n = &self.nodes[id as usize];
            let same = matches!(n.op, Op::Part | Op::Widened) && self.number(n.b) == 0 && self.number(n.a) == n.value;
            if !same { break }
            v = n.a;
        }
        v
    }

    /// Whole numbers that were calculated one digit at a time with tables, as VMProtect 3.12 does: the last step puts the
    /// highest digit in place. Gives the number of bits. The digits themselves are not worth a line.
    fn numbers_from_digits(&self) -> (HashSet<u32>, HashMap<u32, u32>) {
        let mut digits: HashSet<u32> = HashSet::new();
        let is_digit = |digits: &HashSet<u32>, v: Value| matches!(v, Value::Of(id) if digits.contains(&id));
        for (id, n) in self.nodes.iter().enumerate().skip(1) {
            let cut = match (n.op, n.b) { (Op::And, Value::Const(k)) => k <= 0xF, (Op::Shr, Value::Const(k)) => k % 4 == 0, (Op::Read, _) => true, _ => false };
            let whole = matches!(n.op, Op::Mul | Op::MulHigh | Op::Div | Op::Rest);
            if cut || !whole && (is_digit(&digits, n.a) || is_digit(&digits, n.b)) { digits.insert(id as u32); }
        }
        let tables = self.nodes.iter().filter(|n| n.op == Op::Read && is_digit(&digits, n.a)).count();
        if tables < 24 {
            return (HashSet::new(), HashMap::new());
        }
        // rest | digit << k
        let place = |v: Value| self.node(v).filter(|n| n.op == Op::Shl).and_then(|n| if let Value::Const(k) = n.b { Some(k) } else { None });
        let step = |n: &Node| if n.op == Op::Or { match (place(n.a), place(n.b)) { (Some(x), Some(y)) => Some((if x > y { n.b } else { n.a }, x.max(y))),
            (Some(x), None) => Some((n.b, x)), (None, Some(y)) => Some((n.a, y)), _ => None } } else { None };
        let mut whole: HashMap<u32, u32> = HashMap::new();
        let mut unfinished: HashSet<u32> = HashSet::new();
        for (id, n) in self.nodes.iter().enumerate().skip(1) {
            let Some((rest, k)) = step(n).filter(|s| s.1 >= 28 && s.1 % 4 == 0 && s.1 < 64) else { continue };
            whole.insert(id as u32, k as u32 + 4);
            if let Value::Of(before) = rest { if whole.contains_key(&before) { unfinished.insert(before); } }
        }
        whole.retain(|id, _| !unfinished.contains(id));
        if whole.is_empty() {
            return (HashSet::new(), whole); // tables, but not for arithmetic
        }
        (digits, whole)
    }

    /// The numbers that a digit was calculated from.
    fn numbers_behind(&self, start: u32, digits: &HashSet<u32>, whole: &HashMap<u32, u32>) -> BTreeSet<u32> {
        let mut out = BTreeSet::new();
        let mut seen = HashSet::from([start]);
        let mut todo = vec![self.nodes[start as usize].a, self.nodes[start as usize].b];
        while let Some(v) = todo.pop() {
            let Value::Of(id) = self.same_as(v) else { continue };
            if !seen.insert(id) { continue }
            let n = &self.nodes[id as usize];
            // the lowest byte next to left over bytes of the machine
            let mixed = n.op == Op::Bytes && matches!(n.b, Value::Const(_)) && matches!(n.a, Value::Of(_));
            if mixed || digits.contains(&id) && !whole.contains_key(&id) {
                todo.extend([self.nodes[id as usize].a, self.nodes[id as usize].b]);
            } else {
                out.insert(id);
            }
        }
        out
    }

    /// What a number from digits may be: its difference to the numbers it was made from.
    fn guess(&self, id: u32, bits: u32, from: &BTreeSet<u32>) -> String {
        let all = mask(bits as usize / 8);
        let value = self.nodes[id as usize].value & all;
        let part = |id: u32| self.nodes[id as usize].value & all;
        let name = |id: u32| self.text(Value::Of(id));
        let from: Vec<u32> = from.iter().copied().collect();
        let mut out = Vec::new();
        if let [a, b] = from[..] {
            let (x, y) = (part(a), part(b));
            for (op, v) in [("+", x.wrapping_add(y)), ("-", x.wrapping_sub(y)), ("^", x ^ y), ("&", x & y), ("|", x | y)] {
                if v & all == value { out.push(format!("{} {} {}", name(a), op, name(b))); }
                else if !v & all == value { out.push(format!("not ({} {} {})", name(a), op, name(b))); }
            }
            if !y.wrapping_sub(x) & all == value && x != y { out.push(format!("not ({} - {})", name(b), name(a))); }
            if y.wrapping_sub(x) & all == value && x != y { out.push(format!("{} - {}", name(b), name(a))); }
        }
        if let [a] = from[..] {
            let x = part(a);
            let up = value.wrapping_sub(x) & all;
            if up == 0 { out.push(format!("{} itself", name(a))); }
            else if x ^ value == all { out.push(format!("not {}", name(a))); }
            else {
                out.push(if up > all >> 1 { format!("{} - {:#x}", name(a), up.wrapping_neg() & all) } else { format!("{} + {:#x}", name(a), up) });
                out.push(format!("{} ^ {:#x}", name(a), x ^ value));
                // a - b is calculated as not (not a + b)
                out.push(format!("not ({} - {:#x})", name(a), x.wrapping_sub(!value) & all));
            }
        }
        if out.is_empty() { String::new() } else { format!("    fits: {}", out.join(", or ")) }
    }

    /// The code that a protector adds to confuse adds, shifts and compares, but it hardly multiplies and divides: these
    /// calculations, a few steps before them and a few behind.
    fn real_arithmetic(&self) -> BTreeSet<u32> {
        let mut near: HashMap<u32, usize> = HashMap::new();
        for (id, n) in self.nodes.iter().enumerate().skip(1).filter(|(_, n)| n.size >= 4) {
            let id = id as u32;
            // times 1, 2, 4 or 8 is an address
            let big = matches!(n.op, Op::Mul | Op::MulHigh | Op::Div | Op::Rest) && ![n.a, n.b].iter().any(|v| matches!(v, Value::Const(c) if *c <= 8));
            let distance = [n.a, n.b].iter().filter_map(|v| if let Value::Of(p) = self.same_as(*v) { near.get(&p).copied() } else { None }).min();
            if big {
                near.insert(id, 0);
            } else if let Some(d) = distance.filter(|d| *d < 5 && !matches!(n.op, Op::Flags | Op::Joined | Op::Bytes | Op::Part)) {
                near.insert(id, d + 1);
            }
        }
        let mut list: Vec<(usize, u32)> = near.iter().map(|(id, d)| (*d, *id)).collect();
        list.sort_unstable();
        let mut out: BTreeSet<u32> = list.iter().take(60).map(|x| x.1).collect();
        let mut todo: Vec<u32> = near.iter().filter(|x| *x.1 == 0).map(|x| *x.0).collect();
        while let Some(id) = todo.pop().filter(|_| out.len() < 90) {
            for v in [self.nodes[id as usize].a, self.nodes[id as usize].b] {
                if let Value::Of(p) = self.same_as(v) {
                    if self.nodes[p as usize].op != Op::Source && out.insert(p) { todo.push(p); }
                }
            }
        }
        out
    }

    /// The lines of `<name>_follow.txt`.
    pub fn lines(&self) -> Vec<String> {
        let rva = |a: u64| if a >= self.image.0 && a < self.image.1 { format!("+{:#x}", a - self.image.0) } else { format!("{:#x}", a) };
        let mut out = vec![format!("# --follow {}, call {}: {} instructions, {} calculations with its input", rva(self.function), self.call, self.steps, self.nodes.len() - 1)];
        out.push("# v<number> = a calculation    [the value it had in this run]. Only those that lead to a decision, a call, a write or the result are listed.".into());
        if !self.note.is_empty() {
            out.push(format!("# {}", self.note));
        }
        match self.state {
            State::Waiting => out.push(format!("# this function was called {} times, so nothing was followed", self.seen)),
            State::Paused => out.push(format!("# {} was not called by this function, so nothing was followed", self.from.as_deref().unwrap_or(""))),
            State::Running | State::Outside => out.push("# the function did not return".into()),
            State::Done => {}
        }
        let (digits, whole) = self.numbers_from_digits();
        if !whole.is_empty() {
            out.push("# The virtual machine calculates one digit at a time with tables. Such a calculation is one line here, if it has 32 or 64 bits: which numbers went in, what came out,".into());
            out.push("# and which operations fit. Follow a second call, or the same one with other input, to see which of them is right.".into());
        }
        let is_digit = |id: u32| digits.contains(&id) && !whole.contains_key(&id);
        let mut known: HashSet<u32> = HashSet::new();
        let mut said: Vec<(String, usize, usize)> = Vec::new();
        // a loop over digits comes to the same place again and again: the first time is enough
        let mut places: HashMap<(u64, &str), usize> = HashMap::new();
        let mut left_out = 0;
        let name = |v: Value| match self.same_as(v) {
            Value::Of(id) if is_digit(id) => format!("(a digit of {})", self.numbers_behind(id, &digits, &whole).iter().map(|f| self.text(Value::Of(*f))).collect::<Vec<_>>().join(" and ")),
            v => self.text(v),
        };
        let describe = |id: u32| {
            let n = &self.nodes[id as usize];
            let one = matches!(n.op, Op::Not | Op::Negative | Op::Bswap | Op::Widened | Op::Sign | Op::Flags | Op::Result | Op::Bytes | Op::Read)
                || matches!(n.op, Op::SseCompared | Op::SseXor | Op::SseBits) && n.b == Value::Const(0);
            let (a, b) = (name(n.a), name(n.b));
            let how = if n.op == Op::Part { format!("{} byte{} of {} from byte {}", n.size, if n.size == 1 { "" } else { "s" }, a, self.number(n.b)) }
                else if let Some(o) = self.others.get(&id) { format!("{} ({}, {})", o, a, b) }
                else if one { format!("{} {}", n.op.text(), a) } else { format!("{} {} {}", a, n.op.text(), b) };
            format!("  v{} = {}    [{:#x}]", id, how, n.value)
        };
        if self.sinks.len() >= MANY_SINKS {
            let first = self.real_arithmetic();
            if !first.is_empty() {
                out.push("# Most of the jumps below only confuse. These are the multiplications and divisions, where their input comes from and what is done with the result:".into());
                out.extend(first.into_iter().map(describe));
                out.push("# Everything that can be seen from outside:".into());
            }
        }
        for s in &self.sinks {
            let value = self.same_as(s.value);
            let Value::Of(top) = value else { continue };
            // the jumps in the routines for digits are not those of the program
            let inner = is_digit(top) && !whole.is_empty() && (s.text.starts_with("jump if") || s.text.starts_with("set to") || s.text.starts_with("choose if"));
            if inner { left_out += s.times; }
            if is_digit(top) {
                if let Some(&line) = places.get(&(s.at, s.text.as_str())) {
                    said[line].2 += s.times;
                    continue;
                }
            }
            // a digit alone says nothing: name the numbers it comes from
            let ends: Vec<u32> = if is_digit(top) { self.numbers_behind(top, &digits, &whole).into_iter().collect() } else { vec![top] };
            let mut need: BTreeSet<u32> = BTreeSet::new();
            let mut todo: Vec<Value> = ends.iter().map(|id| Value::Of(*id)).collect();
            while let Some(v) = todo.pop() {
                let Value::Of(id) = self.same_as(v) else { continue };
                if known.contains(&id) || need.contains(&id) { continue }
                if is_digit(id) || whole.contains_key(&id) {
                    if whole.contains_key(&id) { need.insert(id); }
                    todo.extend(self.numbers_behind(id, &digits, &whole).into_iter().map(Value::Of));
                } else {
                    need.insert(id);
                    todo.extend([self.nodes[id as usize].a, self.nodes[id as usize].b]);
                }
            }
            for id in need {
                known.insert(id);
                let n = &self.nodes[id as usize];
                if let Some(bits) = whole.get(&id) {
                    let from = self.numbers_behind(id, &digits, &whole);
                    out.push(format!("  v{} = {} bits, digit by digit from {}    [{:#x}]{}", id, bits, from.iter().map(|f| self.text(Value::Of(*f))).collect::<Vec<_>>().join(" and "),
                        n.value, self.guess(id, *bits, &from)));
                    continue;
                }
                if n.op == Op::Source {
                    if n.size > 1 { out.push(format!("  {} = {:#x}", self.text(Value::Of(id)), n.value)); }
                    continue;
                }
                out.push(describe(id));
            }
            if inner { continue }
            let from = ends.iter().map(|id| self.text(Value::Of(*id))).collect::<Vec<_>>().join(" and ");
            let line = if ends == [top] { format!("{}: {}  <- {}", rva(s.at), s.text, from) } else { format!("{}: {}  <- a digit [{:#x}] from {}", rva(s.at), s.text, self.number(value), from) };
            match said.iter_mut().find(|x| x.0 == line) {
                Some(x) => x.2 += s.times,
                None => {
                    if is_digit(top) { places.insert((s.at, s.text.as_str()), said.len()); }
                    said.push((line.clone(), out.len(), s.times));
                    out.push(line);
                }
            }
        }
        for (line, at, times) in said.into_iter().filter(|x| x.2 > 1) {
            out[at] = format!("{}  ({} times)", line, times);
        }
        if left_out > 0 {
            out.push(format!("# left out: {} jumps that depend on one digit only", left_out));
        }
        if self.sinks.is_empty() && !matches!(self.state, State::Waiting) {
            out.push("nothing that can be seen from outside depends on the input".into());
        }
        out
    }

    /// Steps and lines, for the message at the end.
    pub fn summary(&self) -> (usize, usize) {
        (self.steps, self.sinks.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A machine that can do just enough to run the test code.
    fn run(code: &[u8], argument: u64, results: &[(usize, u64)]) -> Vec<String> {
        // `results`: register and value after each instruction, worked out by hand
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x40_0000, 0x4000, None, 2);
        mem.write_gva(0x40_1000, code);
        let sp = 0x40_3F00u64;
        mem.write_gva(sp, &0x40_1800u64.to_le_bytes());
        let mut f = Follow::new(true, (0x40_0000, 0x40_3000), vec![(0x40_0000, 0x40_2000)], Target { rva: 0x1000, call: 1, from_call: 1, ..Target::default() }, Vec::new());
        let mut r: Registers = [0; 16];
        r[RSP] = sp;
        r[RCX] = argument;
        assert!(f.begin(&mem, &r, 0x40_1000, sp));
        let mut ip = 0x40_1000;
        for (reg, value) in results {
            let i = Decoder::with_ip(64, &code[(ip - 0x40_1000) as usize..], ip, DecoderOptions::NONE).decode();
            ip = i.next_ip();
            if i.flow_control() == FlowControl::Return { ip = 0x40_1800; r[RSP] += 8; } else { r[*reg] = *value; }
            f.step(&mut mem, &mut r, &mut ip.clone(), &mut 0x46, &[], &|_| None);
        }
        f.lines()
    }

    #[test]
    fn a_calculation_is_shown_without_the_work_around_it() {
        // mov eax,ecx; xor eax,5555h; xor eax,5555h; not eax; not eax; imul eax,eax,7; mov edx,3; add eax,edx; ret
        let code = [0x8B, 0xC1, 0x35, 0x55, 0x55, 0, 0, 0x35, 0x55, 0x55, 0, 0, 0xF7, 0xD0, 0xF7, 0xD0, 0x6B, 0xC0, 0x07, 0xBA, 3, 0, 0, 0, 0x01, 0xD0, 0xC3];
        let l = run(&code, 9, &[(0, 9), (0, 0x555C), (0, 9), (0, 0xFFFF_FFF6), (0, 9), (0, 63), (2, 3), (0, 66), (0, 66)]);
        let text = l.join("\n");
        assert!(text.contains("* 0x7    [0x3f]") && text.contains("+ 0x3    [0x42]") && text.contains("the function returns"), "{}", text);
        assert!(!text.contains("^") && !text.contains("not "), "{}", text);
    }

    #[test]
    fn the_stack_is_not_a_calculation() {
        // mov cl,8; sub rsp,rcx; mov rax,rsp; ret: the upper bytes of the argument are still in RCX
        let code = [0xB1, 0x08, 0x48, 0x29, 0xCC, 0x48, 0x89, 0xE0, 0xC3];
        for (argument, rest) in [(0x4D, 0), (0x3039, 0x3000)] {
            let to = 0x40_3F00 - 8 - rest;
            let text = run(&code, argument, &[(1, rest + 8), (RSP, to), (0, to), (0, to)]).join("\n");
            assert!(text.contains("nothing that can be seen"), "{}", text);
        }
    }

    #[test]
    fn a_compare_made_of_other_instructions() {
        // mov eax,ecx; not eax; add eax,5; not eax (= ecx-5); je +0; ret
        let code = [0x8B, 0xC1, 0xF7, 0xD0, 0x83, 0xC0, 0x05, 0xF7, 0xD0, 0x85, 0xC0, 0x74, 0x00, 0x31, 0xC0, 0xC3];
        let l = run(&code, 5, &[(0, 5), (0, 0xFFFF_FFFA), (0, 0xFFFF_FFFF), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0)]);
        let text = l.join("\n");
        assert!(text.contains("+ 0xfffffffb    [0x0]") || text.contains("- 0x5    [0x0]"), "{}", text);
        assert!(text.contains("jump if equal/zero: jumped") && !text.contains("returns"), "{}", text);
    }

    #[test]
    fn seeded_memory_is_followed_like_an_argument() {
        // nop; mov eax,[rbx]; cmp eax,222000h; je +0; ret. rbx points at memory seeded as input, not at an argument.
        let code = [0x90, 0x8B, 0x03, 0x3D, 0x00, 0x20, 0x22, 0x00, 0x74, 0x00, 0xC3];
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x40_0000, 0x4000, None, 2);
        mem.write_gva(0x40_1000, &code);
        let at = 0x40_2800u64;
        mem.write_gva(at, &0x222000u32.to_le_bytes());
        let sp = 0x40_3F00u64;
        mem.write_gva(sp, &0x40_1800u64.to_le_bytes());
        let mut f = Follow::new(true, (0x40_0000, 0x40_3000), vec![(0x40_0000, 0x40_2000)], Target { rva: 0x1000, call: 1, from_call: 1, ..Target::default() }, Vec::new());
        let mut r: Registers = [0; 16];
        r[RSP] = sp;
        r[3] = at; // rbx, not an argument register, holds the pointer
        assert!(f.begin(&mem, &r, 0x40_1000, sp));
        f.seed(&mem, at, 4, "IoControlCode");
        let mut ip = 0x40_1000u64;
        for (reg, value) in [(0usize, 0u64), (0, 0x222000), (0, 0x222000), (0, 0x222000)] {
            let i = Decoder::with_ip(64, &code[(ip - 0x40_1000) as usize..], ip, DecoderOptions::NONE).decode();
            ip = i.next_ip();
            r[reg] = value;
            f.step(&mut mem, &mut r, &mut ip.clone(), &mut 0x46, &[], &|_| None);
        }
        let text = f.lines().join("\n");
        assert!(text.contains("IoControlCode compared with 0x222000"), "{}", text);
    }

    #[test]
    fn a_seeded_return_value_is_followed_like_a_call_result() {
        // nop; cmp eax,222000h; je +0; ret. rax holds the return value of a kernel call, seeded with seed_value.
        let code = [0x90, 0x3D, 0x00, 0x20, 0x22, 0x00, 0x74, 0x00, 0xC3];
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x40_0000, 0x4000, None, 2);
        mem.write_gva(0x40_1000, &code);
        let sp = 0x40_3F00u64;
        mem.write_gva(sp, &0x40_1800u64.to_le_bytes());
        let mut f = Follow::new(true, (0x40_0000, 0x40_3000), vec![(0x40_0000, 0x40_2000)], Target { rva: 0x1000, call: 1, from_call: 1, ..Target::default() }, Vec::new());
        let mut r: Registers = [0; 16];
        r[RSP] = sp;
        assert!(f.begin(&mem, &r, 0x40_1000, sp));
        r[0] = 0x222000; // rax, as a kernel call returned it
        f.seed_value(&mem, &r, 0x222000, "IoGetCurrentProcess return");
        let mut ip = 0x40_1000u64;
        for (reg, value) in [(0usize, 0x222000u64), (0, 0x222000), (0, 0x222000)] {
            let i = Decoder::with_ip(64, &code[(ip - 0x40_1000) as usize..], ip, DecoderOptions::NONE).decode();
            ip = i.next_ip();
            r[reg] = value;
            f.step(&mut mem, &mut r, &mut ip.clone(), &mut 0x46, &[], &|_| None);
        }
        let text = f.lines().join("\n");
        assert!(text.contains("IoGetCurrentProcess return compared with 0x222000"), "{}", text);
    }

    #[test]
    fn options() {
        let target = |rva, call, from: &str, until: &str| Target { rva, call, from_call: 1, from: Some(from.to_string()).filter(|s| !s.is_empty()), until: Some(until.to_string()).filter(|s| !s.is_empty()) };
        assert_eq!(parse("+0x11b0").unwrap(), target(0x11B0, 1, "", ""));
        assert_eq!(parse("11b0#3").unwrap(), target(0x11B0, 3, "", ""));
        assert_eq!(parse("+0x11b0@RegOpenKeyExA").unwrap(), target(0x11B0, 1, "RegOpenKeyExA", ""));
        assert_eq!(parse("+0x11b0#2@advapi32.dll!RegOpenKeyExA..GetTempPathA").unwrap(), target(0x11B0, 2, "RegOpenKeyExA", "GetTempPathA"));
        assert_eq!(parse("+0x11b0@RtlFreeHeap#3..").unwrap(), Target { from_call: 3, ..target(0x11B0, 1, "RtlFreeHeap", "") });
        assert!(parse("name").is_err() && parse("11b0#0").is_err());
    }
}
