//! `--watch`: who reads and writes a piece of memory, and what was there.
//!
//! Bytecode of a virtualized function cannot be read, but what it does to memory can be seen: which byte of the input it
//! takes, and which constant of the program it takes next. If a password is compared in bytecode, both show up side by side.
//! Before the entry point it shows which fields of its environment a protector looks at (`peb`, `shared`).
//!
//! The pages are hidden from the program (the user bit of the page table entry is cleared). An access faults, is written
//! down, and that one instruction runs with the page visible and the trap flag set. Then the page is hidden again. No byte of
//! the program's memory changes, so a protector that checks its code sees nothing.

use std::collections::HashMap;

use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpAccess, OpKind};

use crate::hypervisor::paging::PAGE_USER;
use crate::hypervisor::GuestMemoryManager;

/// Accesses after which the pages stay visible: each one costs two exits from the guest.
const MAX_ACCESSES: usize = 1_000_000;
const MAX_LINES: usize = 50_000;
/// A page is given up after so many accesses in a row to other things in it: the virtual machine of a protector works on the
/// same stack page as a text of the program.
const MAX_MISSES: usize = 40_000;
/// So many of the last lines can still grow. A compare loop reads two texts in turns.
const RECENT: usize = 8;
const MAX_BYTES: usize = 96;

struct Area {
    from: u64,
    to: u64,
    name: String,
    /// It lies on the stack of a function that runs: gone when that function returns.
    stack: bool,
}

struct Access {
    at: u64,
    size: usize,
    write: bool,
    rip: u64,
    what: Mnemonic,
}

const TRAP: u8 = 1; // bit 8 of the flags, in their second byte

/// What to do after the one instruction has run.
#[derive(Debug, PartialEq)]
pub enum After {
    /// The trap was only for this.
    Clear,
    /// The instruction has loaded new flags: they are the program's.
    Keep,
    /// The program has set the trap flag too, so it must get its exception.
    Deliver,
}

/// Neighbouring accesses of one kind.
pub struct Run {
    pub write: bool,
    /// "bytecode" is all code of the image outside the program's code section.
    pub who: &'static str,
    pub area: String,
    /// Offset in the area.
    pub offset: u64,
    pub address: u64,
    pub bytes: Vec<u8>,
    pub size: usize,
    pub times: usize,
    pub from: Vec<u64>,
    /// Number of the next line of the call log.
    pub line: usize,
    /// The protected function that ran.
    pub function: Option<u64>,
    /// The text that starts here, if only its first characters were read: a compare stops at the first difference.
    pub whole: Option<String>,
}

pub struct Watch {
    wide: bool,
    image: (u64, u64),
    code: (u64, u64),
    areas: Vec<Area>,
    /// Hidden pages: address -> page table entry.
    pages: HashMap<u64, u64>,
    /// Pages that are visible for the instruction that runs now.
    open: Vec<u64>,
    now: Vec<Access>,
    /// The program had the trap flag set itself.
    own_trap: bool,
    line: usize,
    function: Option<u64>,
    /// The stack pointer of the program, as last seen.
    pub sp: u64,
    misses: HashMap<u64, usize>,
    /// What was given up.
    busy: Vec<String>,
    pub runs: Vec<Run>,
    pub accesses: usize,
}

/// What `--watch` names: the environment is known from the start, the rest at the entry point.
pub enum What {
    Peb,
    Teb,
    Shared,
    Heap,
    Data,
    Input,
    At(u64, u64),
    Rva(u64, u64),
}

pub fn parse(s: &str) -> Result<Vec<What>, String> {
    let number = |v: &str| u64::from_str_radix(v.trim().trim_start_matches("0x").trim_start_matches("0X"), 16).map_err(|_| format!("--watch: {} is no hex number", v));
    Ok(match s.trim() {
        "auto" => vec![What::Data, What::Input],
        "peb" => vec![What::Peb],
        "teb" => vec![What::Teb],
        "shared" => vec![What::Shared],
        "heap" => vec![What::Heap],
        "data" => vec![What::Data],
        "input" => vec![What::Input],
        t => {
            let (a, n) = t.split_once(':').ok_or_else(|| format!("--watch {}: use auto, data, input, peb, teb, shared, heap, or <address>:<length> or +<RVA>:<length> in hex", t))?;
            vec![match a.strip_prefix('+') {
                Some(r) => What::Rva(number(r)?, number(n)?),
                None => What::At(number(a)?, number(n)?),
            }]
        }
    })
}

/// Bytes as a text if they are one, or as a number, or in hex.
pub fn shown(b: &[u8]) -> String {
    let printable = |c: &u8| (0x20..0x7F).contains(c) || matches!(c, 9 | 10 | 13);
    let end = b.iter().rposition(|c| *c != 0).map_or(0, |n| n + 1);
    // one character in four or eight bytes is a number
    let number = end == 1 && matches!(b.len(), 4 | 8);
    if end > 0 && !number && b[..end].iter().all(printable) {
        return format!("\"{}\"", String::from_utf8_lossy(&b[..end]).escape_debug());
    }
    if b.len() >= 4 && b.len() % 2 == 0 && end > 0 && !number && b.chunks(2).take(end.div_ceil(2)).all(|c| c[1] == 0 && printable(&c[0])) {
        return format!("L\"{}\"", b.chunks(2).take(end.div_ceil(2)).map(|c| c[0] as char).collect::<String>().escape_debug());
    }
    if b.len() <= 8 {
        return format!("{:#x}", b.iter().rev().fold(0u64, |v, x| v << 8 | *x as u64));
    }
    b.iter().map(|x| format!("{:02x}", x)).collect::<Vec<_>>().join(" ")
}

impl Watch {
    pub fn new(wide: bool, image: (u64, u64), code: (u64, u64)) -> Self {
        Self { wide, image, code, areas: Vec::new(), pages: HashMap::new(), open: Vec::new(), now: Vec::new(), own_trap: false, line: 0, function: None, sp: 0,
            misses: HashMap::new(), busy: Vec::new(), runs: Vec::new(), accesses: 0 }
    }

    /// Watch a piece of memory. The CPU's translations must be dropped afterwards.
    pub fn add(&mut self, mem: &mut GuestMemoryManager, from: u64, size: u64, name: &str) {
        if size == 0 || self.accesses >= MAX_ACCESSES || self.areas.iter().any(|a| from >= a.from && from + size <= a.to) {
            return;
        }
        // memory that is used again belongs to the new owner
        self.areas.retain(|a| !(a.from >= from && a.to <= from + size));
        let stack = self.sp != 0 && from >= self.sp && from - self.sp < 0x10_0000;
        self.areas.insert(0, Area { from, to: from + size, name: name.to_string(), stack });
        for page in (from & !0xFFF..from + size).step_by(0x1000) {
            if let Some(e) = mem.entry_address(page) {
                self.pages.insert(page, e);
                mem.set_entry(e, mem.entry(e) & !PAGE_USER);
            }
        }
    }

    /// The arguments of a virtualized function that are texts, or lists of texts as `argv`: often copies of the input.
    pub fn add_arguments(&mut self, mem: &mut GuestMemoryManager, function: u64, arguments: &[u64]) {
        let size = if self.wide { 8 } else { 4 };
        let image = self.image;
        for (n, a) in arguments.iter().enumerate() {
            let mut found = Vec::new();
            match crate::protected::text_at(mem, *a) {
                Some(t) => found.push((*a, t.len() as u64 + 1, String::new())),
                None => for i in 0..8u64 {
                    let mut b = [0u8; 8];
                    if *a < 0x1_0000 || !mem.read_gva(a + i * size, &mut b[..size as usize]) { break }
                    let p = u64::from_le_bytes(b);
                    let Some(t) = crate::protected::text_at(mem, p) else { break };
                    found.push((p, t.len() as u64 + 1, format!("[{}]", i)));
                },
            }
            // constants of the program are watched as such
            for (at, len, index) in found.into_iter().filter(|f| f.1 > 3 && (f.0 < image.0 || f.0 >= image.1)) {
                self.add(mem, at, len, &format!("argument {}{} of +{:#x}", n + 1, index, function - image.0));
            }
        }
    }

    pub fn is_idle(&self) -> bool {
        self.open.is_empty()
    }

    /// A page fault. Some = a hidden page was used, the instruction can run now: true = with the trap flag set, false = the
    /// page is of no interest any more. `trap`: the flag is set already.
    pub fn on_fault(&mut self, mem: &mut GuestMemoryManager, rip: u64, address: u64, trap: bool, line: usize, function: Option<u64>) -> Option<bool> {
        let page = address & !0xFFF;
        let e = self.pages.get(&page).copied()?;
        if mem.entry_address(page) != Some(e) || mem.entry(e) & PAGE_USER != 0 {
            return None;
        }
        mem.set_entry(e, mem.entry(e) | PAGE_USER);
        let sp = self.sp;
        self.areas.retain(|a| !(a.stack && a.to <= sp && sp - a.to < 0x10_0000));
        let hit = self.areas.iter().any(|a| address < a.to && address + 64 > a.from);
        let misses = self.misses.entry(page).or_insert(0);
        *misses = if hit { 0 } else { *misses + 1 };
        if *misses > MAX_MISSES {
            for a in self.areas.iter().filter(|a| a.from < page + 0x1000 && a.to > page) {
                if !self.busy.contains(&a.name) { self.busy.push(a.name.clone()); }
            }
            self.areas.retain(|a| !(a.from >= page && a.to <= page + 0x1000));
            self.pages.remove(&page);
            return Some(!self.open.is_empty());
        }
        if !self.areas.iter().any(|a| a.from < page + 0x1000 && a.to > page) {
            self.pages.remove(&page);
            return Some(!self.open.is_empty());
        }
        if self.open.is_empty() {
            self.own_trap = trap;
            self.line = line;
            self.function = function;
            self.accesses += 1;
        }
        self.open.push(page);
        let mut b = [0u8; 15];
        if !mem.read_gva(rip, &mut b) {
            mem.read_gva(rip, &mut b[..1]);
        }
        let i = Decoder::with_ip(if self.wide { 64 } else { 32 }, &b, rip, DecoderOptions::NONE).decode();
        let mut info = iced_x86::InstructionInfoFactory::new();
        let write = (0..i.op_count()).any(|n| matches!(i.op_kind(n), OpKind::Memory | OpKind::MemoryESDI | OpKind::MemoryESEDI | OpKind::MemoryESRDI)
            && matches!(info.info(&i).op_access(n), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite));
        // movs reads one place and writes another one
        let write = if matches!(i.op1_kind(), OpKind::MemorySegSI | OpKind::MemorySegESI | OpKind::MemorySegRSI) && !self.now.is_empty() { true }
            else if matches!(i.op1_kind(), OpKind::MemorySegSI | OpKind::MemorySegESI | OpKind::MemorySegRSI) { false } else { write };
        self.now.push(Access { at: address, size: i.memory_size().size().clamp(1, 64), write, rip, what: i.mnemonic() });
        Some(true)
    }

    /// The instruction has run. None = that was not ours.
    pub fn on_step(&mut self, mem: &mut GuestMemoryManager) -> Option<After> {
        if self.open.is_empty() {
            return None;
        }
        let now = std::mem::take(&mut self.now);
        let any = |list: &[Mnemonic]| now.iter().any(|a| list.contains(&a.what));
        let loads = any(&[Mnemonic::Popf, Mnemonic::Popfd, Mnemonic::Popfq, Mnemonic::Iret, Mnemonic::Iretd, Mnemonic::Iretq]);
        if !self.own_trap && any(&[Mnemonic::Pushf, Mnemonic::Pushfd, Mnemonic::Pushfq]) {
            // our trap flag is in the flags that were saved
            let (at, mut b) = (now[0].at + 1, [0u8; 1]);
            if mem.read_gva(at, &mut b) { mem.write_gva(at, &[b[0] & !TRAP]); }
        }
        for a in now {
            let mut b = vec![0u8; a.size];
            if mem.read_gva(a.at, &mut b) {
                let whole = if !a.write && a.size <= 8 { crate::protected::text_at(mem, a.at).filter(|t| t.len() >= 3).map(|t| shown(&t)) } else { None };
                self.note(&a, &b, whole);
            }
        }
        self.close(mem);
        Some(if self.own_trap { After::Deliver } else if loads { After::Keep } else { After::Clear })
    }

    /// Hide the pages again.
    pub fn close(&mut self, mem: &mut GuestMemoryManager) {
        self.now.clear();
        let hide = self.accesses < MAX_ACCESSES;
        for page in std::mem::take(&mut self.open) {
            let e = self.pages[&page];
            if hide && mem.entry_address(page) == Some(e) {
                mem.set_entry(e, mem.entry(e) & !PAGE_USER);
            }
        }
        if !hide {
            for (page, e) in std::mem::take(&mut self.pages) {
                if mem.entry_address(page) == Some(e) {
                    mem.set_entry(e, mem.entry(e) | PAGE_USER);
                }
            }
        }
    }

    fn note(&mut self, a: &Access, b: &[u8], whole: Option<String>) {
        let Some(area) = self.areas.iter().find(|r| a.at < r.to && a.at + a.size as u64 > r.from) else { return };
        let inside = |r: (u64, u64)| a.rip >= r.0 && a.rip < r.1;
        let who = if inside(self.code) { "program" } else if inside(self.image) { "bytecode" } else { "DLL" };
        let first = self.runs.len().saturating_sub(RECENT);
        if let Some(r) = self.runs[first..].iter_mut().rev().find(|r| r.write == a.write && r.who == who && r.area == area.name && r.function == self.function
            && a.at >= r.address && a.at <= r.address + r.bytes.len() as u64) {
            let o = (a.at - r.address) as usize;
            // the same place with another value is news
            let same = r.bytes[o..].iter().zip(b).all(|(x, y)| x == y);
            if same && o + b.len() <= MAX_BYTES {
                if o + b.len() > r.bytes.len() {
                    r.bytes.extend_from_slice(&b[r.bytes.len() - o..]);
                }
                r.times += 1;
                if r.from.len() < 4 && !r.from.contains(&a.rip) {
                    r.from.push(a.rip);
                }
                return;
            }
        }
        if self.runs.len() < MAX_LINES {
            self.runs.push(Run { write: a.write, who, area: area.name.clone(), offset: a.at.saturating_sub(area.from), address: a.at, bytes: b.to_vec(),
                size: a.size, times: 1, from: vec![a.rip], line: self.line, function: self.function, whole });
        }
    }

    /// This piece of memory has been freed.
    pub fn forget(&mut self, at: u64) {
        self.areas.retain(|a| a.from != at || !a.name.starts_with("heap block"));
    }

    /// Bytecode and tables of the protector in the sections of the program: larger pieces that are not texts and that only
    /// bytecode reads. Gives (area, first and last offset, number of lines).
    fn own_data(&self) -> Vec<(String, u64, u64, usize)> {
        let mut reads: Vec<&Run> = self.runs.iter().filter(|r| !r.write && r.who == "bytecode" && r.area.starts_with("image+")).collect();
        reads.sort_by(|a, b| (&a.area, a.offset).cmp(&(&b.area, b.offset)));
        let mut out: Vec<(String, u64, u64, usize)> = Vec::new();
        for r in reads {
            let end = r.offset + r.bytes.len() as u64;
            match out.last_mut().filter(|o| o.0 == r.area && r.offset <= o.2 + 16) {
                Some(o) => { o.2 = o.2.max(end); o.3 += 1; }
                None => out.push((r.area.clone(), r.offset, end, 1)),
            }
        }
        out.retain(|o| o.2 - o.1 >= 64 && {
            let inside: Vec<&Run> = self.runs.iter().filter(|r| r.area == o.0 && r.offset >= o.1 && r.offset < o.2).collect();
            let bytes: usize = inside.iter().map(|r| r.bytes.len()).sum();
            let printable: usize = inside.iter().map(|r| r.bytes.iter().filter(|c| (0x20..0x7F).contains(*c)).count()).sum();
            let zero: usize = inside.iter().map(|r| r.bytes.iter().filter(|c| **c == 0).count()).sum();
            printable * 10 < bytes * 6 && zero * 10 < bytes * 3
        });
        out
    }

    /// The value of a line, with the whole text if only a part of it was read.
    fn value(r: &Run) -> String {
        let read = shown(&r.bytes);
        match r.whole.as_ref().filter(|w| w.len() > read.len()) {
            Some(w) => format!("{} of {}", read, w),
            // the last bytes of a text are read together with what lies behind it
            None => r.whole.clone().filter(|_| !read.contains('"')).unwrap_or(read),
        }
    }

    /// Left out of the list: reading an import slot (every call does that; Themida's lead into the protector), the
    /// protector's own data, and what the heap or a decryption does to a block.
    fn is_plain(&self, r: &Run, own: &[(String, u64, u64, usize)], is_function: &dyn Fn(u64) -> bool) -> bool {
        let pointer = r.bytes.iter().take(8).rev().fold(0, |v, x| v << 8 | *x as u64);
        let slot = !r.write && r.size == if self.wide { 8 } else { 4 } && r.area.starts_with("image+")
            && (is_function(pointer) || r.who == "bytecode" && pointer >= self.image.0 && pointer < self.image.1 && !(pointer >= self.code.0 && pointer < self.code.1));
        let own = !r.write && r.who == "bytecode" && own.iter().any(|o| o.0 == r.area && r.offset >= o.1 && r.offset < o.2);
        let text = r.bytes.iter().any(|c| *c != 0) && r.bytes.iter().all(|c| (0x20..0x7F).contains(c) || *c == 0);
        slot || own || r.area == "heap block" && (r.write || !text)
    }

    /// Input that was read next to something the program knows: what it is compared with. Gives the protected function.
    pub fn compared(&self, is_function: &dyn Fn(u64) -> bool) -> Vec<(Option<u64>, String)> {
        let own = self.own_data();
        let good: Vec<&Run> = self.runs.iter().filter(|r| !r.write && r.who != "DLL" && !self.is_plain(r, &own, is_function)).collect();
        let is_input = |r: &Run| r.area.starts_with("input") || r.area.starts_with("argument");
        let mut out: Vec<(Option<u64>, String)> = Vec::new();
        for (n, i) in good.iter().enumerate().filter(|(_, r)| is_input(r)) {
            let near = good[n.saturating_sub(2)..(n + 3).min(good.len())].iter().filter(|c| (c.area.starts_with("image+") || c.area == "heap block") && c.function == i.function && c.line == i.line && c.size == i.size);
            let is_text = i.whole.is_some();
            for c in near.filter(|c| c.whole.is_some() || !is_text && c.bytes.iter().any(|b| *b != 0)) {
                let line = format!("{} ({}) with {} ({}+{:#x})", Self::value(i), i.area, Self::value(c), c.area, c.offset);
                if !out.contains(&(i.function, line.clone())) && out.len() < 60 { out.push((i.function, line)); }
            }
        }
        out
    }

    /// The lines of `<name>_watch.txt`. `is_function`: the address of a DLL function. 
    pub fn lines(&self, is_function: &dyn Fn(u64) -> bool) -> Vec<String> {
        let place = |a: &u64| if *a >= self.image.0 && *a < self.image.1 { format!("+{:#x}", a - self.image.0) } else { format!("{:#x}", a) };
        let mut out = vec![format!("# --watch: {} accesses{}. Kind, who, where, value, how often, line of the call log, instructions, protected function", self.accesses,
            if self.accesses >= MAX_ACCESSES { ", then it was switched off" } else { "" })];
        out.extend(self.busy.iter().map(|b| format!("# given up, the protector uses the same page all the time: {}", b)));
        let own = self.own_data();
        out.extend(own.iter().map(|o| format!("# left out: {} reads by bytecode in {}+{:#x}..{:#x}, no text: bytecode, or a table that it uses", o.3, o.0, o.1, o.2)));
        out.extend(self.runs.iter().filter(|r| !self.is_plain(r, &own, is_function)).map(|r| format!("{}\t{}\t{}+{:#x}\t{}\t{} x {} bytes\tline {}\t{}\t{}", if r.write { "write" } else { "read" }, r.who, r.area,
            r.offset, Self::value(r), r.times, r.size, r.line, r.from.iter().map(place).collect::<Vec<_>>().join(" "), r.function.map(|f| place(&f)).unwrap_or_default())));
        out
    }
}

/// The buffer that a call has filled with something from outside: address and length in bytes. `args` can be short.
pub fn filled(mem: &GuestMemoryManager, name: &str, args: &[u64], value: u64, wide: bool) -> Option<(u64, u64)> {
    let f = name.rsplit('!').next()?;
    let unit = if f.ends_with('W') { 2 } else { 1 };
    let arg = |n: usize| args.get(n).copied().filter(|a| *a != 0);
    let count = |n: usize| {
        let mut b = [0u8; 4];
        arg(n).filter(|a| mem.read_gva(*a, &mut b)).map(|_| u32::from_le_bytes(b) as u64)
    };
    let value32 = value & 0xFFFF_FFFF;
    let name = if f.len() > 1 && f.ends_with(['A', 'W']) { &f[..f.len() - 1] } else { f };
    let found = match name {
        "ReadFile" | "InternetReadFile" | "WinHttpReadData" if value32 != 0 => (arg(1)?, count(3).unwrap_or(64)),
        "recv" | "recvfrom" if value32 as i32 > 0 => (arg(1)?, value32),
        "RegQueryValueEx" if value32 == 0 => (arg(4)?, count(5)?),
        "GetEnvironmentVariable" if value32 != 0 => (arg(1)?, value32 * unit),
        "GetWindowText" | "GetPrivateProfileString" if value32 != 0 => (arg(if name == "GetWindowText" { 1 } else { 3 })?, value32 * unit),
        "GetDlgItemText" if value32 != 0 => (arg(2)?, value32 * unit),
        "GetComputerName" | "GetUserName" if value32 != 0 => (arg(0)?, count(1)? * unit),
        "HeapAlloc" | "RtlAllocateHeap" if value != 0 => (value, args.get(2).copied()?),
        "GetCommandLine" if value != 0 => {
            let at = if wide { value } else { value32 };
            let mut n = 0;
            let mut b = [0u8; 2];
            while n < 4096 && mem.read_gva(at + n, &mut b[..unit as usize]) && b != [0, 0] { n += unit; }
            (at, n)
        }
        _ => return None,
    };
    (found.1 > 0 && found.1 <= 0x10_0000).then_some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_compare_loop_shows_both_texts() {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x40_0000, 0x4000, None, 2);
        mem.write_gva(0x40_1000, &[0x8A, 0x06, 0x3A, 0x07]); // mov al,[esi]; cmp al,[edi]
        mem.write_gva(0x40_2000, b"opal\0");
        mem.write_gva(0x40_3000, b"opxx\0");
        let mut w = Watch::new(false, (0x40_0000, 0x40_4000), (0x40_0000, 0x40_1000));
        w.add(&mut mem, 0x40_2000, 0x100, "data");
        w.add(&mut mem, 0x40_3000, 5, "input");
        let hidden = |mem: &GuestMemoryManager, a: u64| mem.entry(mem.entry_address(a).unwrap()) & PAGE_USER == 0;
        assert!(hidden(&mem, 0x40_2000) && hidden(&mem, 0x40_3000) && !hidden(&mem, 0x40_1000));
        for n in 0..3 {
            for (rip, at) in [(0x40_1000, 0x40_3000 + n), (0x40_1002, 0x40_2000 + n)] {
                assert!(w.on_fault(&mut mem, rip, at, false, 7, None) == Some(true) && !hidden(&mem, at));
                assert_eq!(w.on_step(&mut mem), Some(After::Clear));
                assert!(hidden(&mem, at));
            }
        }
        assert!(w.on_fault(&mut mem, 0x40_1000, 0x40_1000, false, 7, None).is_none() && w.on_step(&mut mem).is_none());
        assert!(w.compared(&|_| false).is_empty(), "a constant lies in an area of the image");
        w.runs.iter_mut().filter(|r| r.area == "data").for_each(|r| r.area = "image+0x2000".into());
        assert_eq!(w.compared(&|_| false), [(None, "\"opx\" of \"opxx\" (input) with \"opa\" of \"opal\" (image+0x2000+0x0)".to_string())]);
        w.runs.iter_mut().filter(|r| r.area != "input").for_each(|r| r.area = "data".into());
        let l = w.lines(&|_| false);
        assert_eq!(l.len(), 3);
        assert_eq!(l[1], "read\tbytecode\tinput+0x0\t\"opx\" of \"opxx\"\t3 x 1 bytes\tline 7\t+0x1000\t");
        assert_eq!(l[2], "read\tbytecode\tdata+0x0\t\"opa\" of \"opal\"\t3 x 1 bytes\tline 7\t+0x1002\t");
    }

    #[test]
    fn flags_on_a_hidden_stack_page() {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x40_0000, 0x4000, None, 2);
        mem.write_gva(0x40_1000, &[0x9C, 0x9D]); // pushfd; popfd
        let mut w = Watch::new(false, (0x40_0000, 0x40_2000), (0x40_0000, 0x40_1000));
        w.sp = 0x40_3000;
        w.add(&mut mem, 0x40_3100, 4, "text on the stack");
        assert_eq!(w.on_fault(&mut mem, 0x40_1000, 0x40_3010, false, 1, None), Some(true));
        mem.write_gva(0x40_3010, &0x346u32.to_le_bytes()); // what the CPU saves while our trap flag is set
        assert_eq!(w.on_step(&mut mem), Some(After::Clear));
        let mut b = [0u8; 4];
        mem.read_gva(0x40_3010, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x246);
        assert_eq!(w.on_fault(&mut mem, 0x40_1001, 0x40_3010, false, 1, None), Some(true));
        assert_eq!(w.on_step(&mut mem), Some(After::Keep));
        // the function with this text has returned
        w.sp = 0x40_3200;
        assert_eq!(w.on_fault(&mut mem, 0x40_1000, 0x40_3010, false, 1, None), Some(false));
        assert_eq!(w.on_fault(&mut mem, 0x40_1000, 0x40_3010, false, 1, None), None);
    }

    #[test]
    fn values() {
        assert_eq!((shown(b"(\0\0\0"), shown(b"(")), ("0x28".to_string(), "\"(\"".to_string()));
        assert_eq!(shown(&[1, 0, 0, 0]), "0x1");
        assert_eq!(shown(b"ab\0"), "\"ab\"");
        assert_eq!(shown(b"a\0b\0\0\0"), "L\"ab\"");
        assert_eq!(shown(&[0]), "0x0");
        assert!(parse("+16000:100").is_ok() && parse("peb").is_ok() && parse("nonsense").is_err());
    }
}
