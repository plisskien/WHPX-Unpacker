//! Runs a driver: DriverEntry until its original code, then on request everything it has started.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use goblin::pe::PE;
use windows_sys::Win32::System::Hypervisor::*;

use crate::x64::driver::answers::{answer, argument_count, file_note, Answer, Call};
use crate::x64::driver::cpu::{self, Fault};
use crate::x64::driver::events;
use crate::x64::driver::image;
use crate::x64::driver::kernel::{q, Kernel};
use crate::x64::driver::layout::*;
use crate::dumper::PeDumper;
use crate::hypervisor::paging::PAGE_WRITABLE;
use crate::hypervisor::{GuestMemoryManager, Partition, Vcpu};
use crate::{follow, handlers, protected, runner, Args};

/// Kernel files every driver gets. Those it imports from are added.
const KERNEL_FILES: [&str; 5] = ["ntoskrnl.exe", "hal.dll", "CI.dll", "cng.sys", "FLTMGR.SYS"];
/// Sections in which the entry point of a driver without a protector lies.
const PLAIN_SECTIONS: [&str; 5] = [".text", "INIT", "PAGE", "init", ".init"];
const CALLS_PER_SITE: u32 = 500;
const MAX_LINES: usize = 300_000;
/// Value of an uninitialised __security_cookie. Windows replaces it before DriverEntry.
const DEFAULT_COOKIE: u64 = 0x0000_2B99_2DDF_A232;
/// Trap flag, bit 8 of RFLAGS. Set to make the processor single-step the followed function (--follow).
const TRAP: u64 = 0x100;

enum Stop {
    Returned(u64),
    /// First instruction of the original code.
    OriginalCode(u64),
    Ended(&'static str),
    Failed(String),
    TimeLimit,
}

struct Pending {
    back: u64,
    rsp: u64,
    name: String,
    logged: bool,
}

struct Machine<'a> {
    vcpu: Vcpu<'a>,
    mem: GuestMemoryManager,
    kernel: Kernel,
    /// True while the kernel is executable and the driver is not.
    kernel_runs: bool,
    /// Address of the exception stubs.
    stubs: u64,
    pending: Vec<Pending>,
    seen: HashMap<(u64, String), u32>,
    lines: Vec<String>,
    /// Functions without an answer and how often they were called.
    unknown: BTreeMap<String, u32>,
    exits: u64,
    max_exits: u64,
    calls: u64,
    msrs: u64,
    /// --coverage: one-shot breakpoints not hit yet: address -> (original byte, name from the list)
    breaks: HashMap<u64, (u8, String)>,
    /// --coverage: breakpoints hit, in order: (address, name, step of the run)
    hits: Vec<(u64, String, String)>,
    /// The step of the run that is going on (DriverEntry, a thread, an event), for --coverage.
    phase: String,
    /// --follow: trace one function (also virtualized) instruction by instruction.
    follow: Option<follow::Follow>,
    /// --follow: the int3 at the function to follow and the byte it replaced, until the function begins.
    follow_break: Option<(u64, u8)>,
    /// --follow and --coverage: the name of the followed function in the coverage list until it runs. Its int3 belongs
    /// to --follow, so it is counted here and not in `breaks`.
    follow_listed: Option<String>,
    /// --follow: a call that is not the one to follow runs its first instruction with the trap flag set, then this
    /// address gets its int3 back for the next call.
    follow_over: Option<u64>,
    /// --follow: the outside input of the step that is about to run (address, length, name), seeded when the followed
    /// function begins. Empty unless a device request set it.
    follow_inputs: Vec<(u64, u64, String)>,
    /// --follow-return: bare kernel function names, lowercased, whose return value is seeded as a follow input when
    /// the followed code calls them. Empty = off.
    follow_return: HashSet<String>,
}

/// --coverage list: one function per line, `<RVA in hex> [name]`; `#` starts a comment.
pub fn parse_coverage_list(text: &str) -> Result<Vec<(u64, String)>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let a = parts.next().unwrap_or("");
        let a = a.strip_prefix("0x").or_else(|| a.strip_prefix("0X")).unwrap_or(a);
        let rva = u64::from_str_radix(a, 16).map_err(|_| format!("--coverage line {}: not a hex address: {}", i + 1, line))?;
        out.push((rva, parts.next().unwrap_or("").trim().to_string()));
    }
    Ok(out)
}

impl Machine<'_> {
    /// --coverage: an `int3` at the start of every listed function. Each is hit at most once: the original byte is
    /// put back and the function goes on as if nothing happened.
    fn arm(&mut self, base: u64, size: u64, list: &[(u64, String)]) -> usize {
        for (rva, name) in list {
            let at = base + rva;
            // skip the --follow address: that int3 is armed on its own and must keep the true original byte
            if *rva >= size || self.breaks.contains_key(&at) || self.follow_break.is_some_and(|(a, _)| a == at) {
                continue;
            }
            let mut b = [0u8; 1];
            if self.mem.read_gva(at, &mut b) {
                self.breaks.insert(at, (b[0], name.clone()));
                self.mem.write_gva(at, &[0xCC]);
            }
        }
        self.breaks.len()
    }

    /// Puts back every byte of a breakpoint that was not hit (before a dump and at the end), the --follow one included.
    fn disarm(&mut self) {
        for (at, (b, _)) in self.breaks.iter() {
            self.mem.write_gva(*at, &[*b]);
        }
        if let Some((at, b)) = self.follow_break {
            self.mem.write_gva(at, &[b]);
        }
    }

    /// --patch: writes the bytes over the driver. The RVA is relative to the driver base, like --follow. Call it before
    /// `arm` and `arm_follow`, which save the bytes they replace.
    fn patch(&mut self, base: u64, patches: &[(u64, Vec<u8>)]) {
        for (rva, bytes) in patches {
            let mut old = vec![0u8; bytes.len()];
            let done = self.mem.read_gva(base + rva, &mut old) && self.mem.write_gva(base + rva, bytes);
            println!("[*] --patch: +{:#x} {:02x?} -> {:02x?}{}", rva, old, bytes, if done { "" } else { "  FAILED, this address is not in memory" });
        }
    }

    /// Makes either the driver or the kernel executable.
    fn allow(&mut self, kernel: bool) {
        self.kernel_runs = kernel;
        self.mem.set_no_execute_blocks(self.kernel.driver.0, self.kernel.driver.1, kernel);
        for (at, size) in self.kernel.modules.iter().flat_map(|m| m.code_blocks()) {
            self.mem.set_no_execute_blocks(at, size, !kernel);
        }
        cpu::set(&self.vcpu, WHvX64RegisterCr3, self.mem.pml4_gpa); // drops cached translations
    }

    fn log(&mut self, line: String) {
        if self.lines.len() < MAX_LINES {
            self.lines.push(line);
        }
    }

    fn show(&self, v: u64) -> String {
        if self.kernel.in_driver(v) || self.kernel.module_at(v).is_some() {
            let text = handlers::describe_arg(&self.mem, v).map(|t| format!(" {}", t)).unwrap_or_default();
            return format!("{}{}", self.kernel.name(v), text);
        }
        match handlers::describe_arg(&self.mem, v) {
            Some(t) => format!("{:#x} {}", v, t),
            None => format!("{:#x}", v),
        }
    }

    /// Start a function of the driver.
    fn start(&mut self, address: u64, args: [u64; 4]) {
        for (r, v) in [WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterR8, WHvX64RegisterR9].into_iter().zip(args) {
            cpu::set(&self.vcpu, r, v);
        }
        cpu::set(&self.vcpu, WHvX64RegisterCr8, 0);
        let rsp = STACK_TOP - 0x28;
        self.mem.write_gva(rsp, &RETURNED.to_le_bytes());
        self.pending.clear();
        self.kernel.waits = 0;
        self.allow(false);
        cpu::go(&self.vcpu, address, rsp, 0x202);
    }

    /// Runs until the started function has returned or something else ends it.
    fn go_on(&mut self, timed_out: &AtomicBool) -> Stop {
        loop {
            let exit = match self.vcpu.run() {
                Ok(e) => e,
                Err(hr) => return Stop::Failed(format!("the virtual processor failed: {:#x}", hr)),
            };
            self.exits += 1;
            if self.exits > self.max_exits {
                return Stop::Failed(format!("limit of {} VM exits reached (--max-exits)", self.max_exits));
            }
            if timed_out.load(Ordering::SeqCst) {
                return Stop::TimeLimit;
            }
            #[allow(non_upper_case_globals)]
            let done = match exit.ExitReason {
                WHvRunVpExitReasonX64Cpuid => handlers::handle_cpuid(&self.vcpu, &exit),
                WHvRunVpExitReasonX64MsrAccess => {
                    self.msrs += 1;
                    handlers::handle_msr(&self.vcpu, &exit, self.msrs)
                }
                WHvRunVpExitReasonX64IoPortAccess => {
                    let rip = cpu::get(&self.vcpu, WHvX64RegisterRip);
                    if rip == RETURNED {
                        return Stop::Returned(cpu::get(&self.vcpu, WHvX64RegisterRax));
                    }
                    if (self.stubs..self.stubs + 0x1000).contains(&rip) {
                        let f = cpu::fault(&self.vcpu, &self.mem, (rip - self.stubs) / 16);
                        if let Some(stop) = self.on_fault(&f, rip) {
                            return stop;
                        }
                        Ok(())
                    } else {
                        handlers::handle_io_port(&self.vcpu, &exit)
                    }
                }
                reason => {
                    let rip = cpu::get(&self.vcpu, WHvX64RegisterRip);
                    return Stop::Failed(format!("the virtual processor stopped (reason {:#x}) at {}", reason, self.kernel.name(rip)));
                }
            };
            if let Err(hr) = done {
                return Stop::Failed(format!("cannot change the registers: {:#x}", hr));
            }
        }
    }

    fn on_fault(&mut self, f: &Fault, stub: u64) -> Option<Stop> {
        // --coverage: a function of the list runs for the first time
        if f.vector == 3 {
            if let Some((b, name)) = self.breaks.remove(&f.rip.wrapping_sub(1)) {
                let at = f.rip - 1;
                self.mem.write_gva(at, &[b]);
                self.log(format!("enter\t{}\t{}\tfirst run (--coverage)\t", self.kernel.name(at), name));
                self.hits.push((at, name, self.phase.clone()));
                cpu::go(&self.vcpu, at, f.rsp, f.rflags);
                return None;
            }
            // --follow: the function to follow starts here
            if self.on_follow_break(f) {
                return None;
            }
        }
        // --follow: single-step through the followed function, also its bytecode
        if f.vector == 1 && self.on_follow_step(f) {
            return None;
        }
        if f.vector != 14 || f.error & 0x10 == 0 {
            let mut b = [0u8; 12];
            self.mem.read_gva(f.rip, &mut b);
            let address = if f.vector == 14 { format!(", address {}", self.kernel.name(f.address)) } else { String::new() };
            return Some(Stop::Failed(format!("exception {} at {}{}, error {:#x}, bytes {:02x?}", f.vector, self.kernel.name(f.rip), address, f.error, b)));
        }
        if self.kernel.in_driver(f.rip) {
            if !self.kernel_runs {
                return Some(Stop::OriginalCode(f.rip));
            }
            // a kernel function returns, or calls a function the driver has passed
            if let Some(i) = self.pending.iter().rposition(|p| p.back == f.rip && f.rsp > p.rsp) {
                let p = self.pending.swap_remove(i);
                self.pending.truncate(i);
                if p.logged {
                    let value = self.show(cpu::get(&self.vcpu, WHvX64RegisterRax));
                    self.log(format!("ret\t{}\t{}\t{}\treal code", self.kernel.name(p.back), p.name, value));
                }
                self.follow_back_frame(f); // --follow: resume if the call was being followed
            } else {
                self.log(format!("enter\t{}\t\t\t", self.kernel.name(f.rip)));
            }
            self.allow(false);
            cpu::set(&self.vcpu, WHvX64RegisterRip, stub + 2);
            return None;
        }
        if self.kernel.module_at(f.rip).is_none() || self.kernel_runs {
            return Some(Stop::Failed(format!("jump to {}, called from {}", self.kernel.name(f.rip), self.kernel.name(q(&self.mem, f.rsp)))));
        }
        self.on_call(f, stub)
    }

    /// The driver calls a kernel function.
    fn on_call(&mut self, f: &Fault, stub: u64) -> Option<Stop> {
        self.calls += 1;
        let back = q(&self.mem, f.rsp);
        let full = self.kernel.name(f.rip);
        let short = full.split_once('!').map(|x| x.1).unwrap_or("").to_string();
        let args = [WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterR8, WHvX64RegisterR9].map(|r| cpu::get(&self.vcpu, r));
        let call = Call { name: &short, args, rsp: f.rsp };
        let times = self.seen.entry((back, short.clone())).or_insert(0);
        *times += 1;
        let logged = *times <= CALLS_PER_SITE && self.lines.len() < MAX_LINES;
        if logged {
            let shown: Vec<String> = (0..argument_count(&short)).map(|i| self.show(call.arg(&self.mem, i))).collect();
            // the opened, created, read or written file path goes in the note column, so it shows even when the
            // OBJECT_ATTRIBUTES is not recognised by describe_arg
            let note = file_note(&short, &self.kernel, &self.mem, &call).unwrap_or_default();
            self.log(format!("call\t{}\t{}\t{}\t{}", self.kernel.name(back), full, shown.join(", "), note));
        }
        // an address inside a kernel file that is no export runs as it is, too
        let answer = if short.is_empty() { Answer::Real } else { answer(&mut self.kernel, &mut self.mem, &call) };
        let (value, note) = match answer {
            Answer::Real => {
                self.pending.push(Pending { back, rsp: f.rsp, name: full, logged });
                self.allow(true);
                cpu::set(&self.vcpu, WHvX64RegisterRip, stub + 2);
                return None;
            }
            Answer::End(why) => return Some(Stop::Ended(why)),
            Answer::Value(v) => (v, ""),
            Answer::Unknown => {
                let n = self.unknown.entry(full.clone()).or_insert(0);
                *n += 1;
                if *n == 1 {
                    println!("[!] No answer for {}, it returns 0 (called from {})", full, self.kernel.name(back));
                }
                (0, "no answer")
            }
        };
        if logged {
            let value = self.show(value);
            self.log(format!("ret\t{}\t{}\t{}\t{}", self.kernel.name(back), full, value, note));
        }
        cpu::set(&self.vcpu, WHvX64RegisterRax, value);
        let rflags = self.follow_back(back, f.rsp + 8, f.rflags); // --follow: resume if the call was being followed
        cpu::go(&self.vcpu, back, f.rsp + 8, rflags);
        None
    }

    /// The dispatch functions and the unload function the driver has set.
    fn driver_functions(&self) -> Vec<String> {
        let o = self.kernel.driver_object;
        let mut out = Vec::new();
        for (at, name) in std::iter::once((0x68, "unload".to_string())).chain((0..28).map(|i| (0x70 + i * 8, format!("device request {:#x}{}", i,
            match i { 0 => " (open)", 2 => " (close)", 3 => " (read)", 4 => " (write)", 14 => " (DeviceIoControl)", 16 => " (shutdown)", _ => "" })))) {
            let f = q(&self.mem, o + at);
            if self.kernel.in_driver(f) {
                out.push(format!("function for {}: {}", name, self.kernel.name(f)));
            }
        }
        out
    }

    /// --follow: put an int3 at the function to follow, so execution stops there. It is taken out again when the
    /// function begins. Does nothing when there is nothing to follow or the int3 is already set.
    fn arm_follow(&mut self) {
        if let Some(f) = self.follow.as_ref() {
            if self.follow_break.is_none() {
                let at = f.function;
                // --coverage may already have an int3 here. Then the true original byte is saved in self.breaks, not
                // in memory, so take it from there and let the follow break own this address (a hit runs follow).
                if let Some((b, name)) = self.breaks.remove(&at) {
                    self.follow_break = Some((at, b));
                    self.follow_listed = Some(name);
                } else {
                    let mut b = [0u8; 1];
                    if self.mem.read_gva(at, &mut b) {
                        self.follow_break = Some((at, b[0]));
                        self.mem.write_gva(at, &[0xCC]);
                    }
                }
            }
        }
    }

    /// --follow: the int3 at the function was hit. Begin following when this is the call to follow, else run its first
    /// instruction and put the int3 back for the next call. True = it was this breakpoint.
    fn on_follow_break(&mut self, f: &Fault) -> bool {
        let Some((at, byte)) = self.follow_break.filter(|(at, _)| *at == f.rip.wrapping_sub(1)) else { return false };
        self.mem.write_gva(at, &[byte]);
        // the function is in the --coverage list too: this is its first run
        if let Some(name) = self.follow_listed.take() {
            self.log(format!("enter\t{}\t{}\tfirst run (--coverage)\t", self.kernel.name(at), name));
            self.hits.push((at, name, self.phase.clone()));
        }
        let r = protected::all_registers(&self.vcpu, f.rsp);
        if self.follow.as_mut().unwrap().begin(&self.mem, &r, at, f.rsp) {
            self.follow_break = None; // now following, the int3 is not needed again
            // seed the outside input this step brought in (IoControlCode, input buffer), so the dispatch's compares show
            let inputs = std::mem::take(&mut self.follow_inputs);
            for (addr, len, name) in &inputs {
                if *len <= 8 {
                    self.follow.as_mut().unwrap().seed(&self.mem, *addr, *len as usize, name);
                } else {
                    self.follow.as_mut().unwrap().source(*addr, *len, name);
                }
            }
        } else {
            self.follow_over = Some(at); // another call, let it run and arm the int3 again afterwards
        }
        cpu::go(&self.vcpu, at, f.rsp, f.rflags | TRAP);
        true
    }

    /// --follow: one single step. The engine runs the ordinary instructions itself and hands the rest back here one at
    /// a time. True = it belonged to the follow.
    fn on_follow_step(&mut self, f: &Fault) -> bool {
        if let Some(at) = self.follow_over.take() {
            self.mem.write_gva(at, &[0xCC]); // the int3 is back for the next call
            cpu::go(&self.vcpu, f.rip, f.rsp, f.rflags & !TRAP);
            return true;
        }
        if self.follow.as_ref().is_none_or(|fl| !fl.is_running()) {
            return false;
        }
        let kernel = &self.kernel;
        let name = |a: u64| Some(kernel.name(a));
        let mut r = protected::all_registers(&self.vcpu, f.rsp);
        let (mut at, mut flags) = (f.rip, f.rflags);
        let more = self.follow.as_mut().unwrap().step(&mut self.mem, &mut r, &mut at, &mut flags, &[], &name);
        let flags = if more { flags | TRAP } else { flags & !TRAP };
        protected::set_all_registers(&self.vcpu, &r);
        cpu::go(&self.vcpu, at, r[4], flags);
        true
    }

    /// --follow-return: the followed code has just returned from a kernel call. When its name was named with
    /// --follow-return, seed the value it gave back (RAX) as a follow input, so the trace shows how the handler uses
    /// it. `r` is the state at the return, so `r[0]` is RAX, the same value the tool handed to the driver.
    fn seed_follow_return(&mut self, r: &follow::Registers) {
        if self.follow_return.is_empty() {
            return;
        }
        let called = match self.follow.as_ref() {
            Some(f) => f.called().to_string(),
            None => return,
        };
        if !called.is_empty() && self.follow_return.contains(&called.to_ascii_lowercase()) {
            self.follow.as_mut().unwrap().seed_value(&self.mem, r, r[0], &format!("{} return", called));
        }
    }

    /// --follow: execution comes back into the driver after a kernel call that was answered at once. Resume the follow
    /// with the trap flag when it was outside. The RFLAGS to go on with come back.
    fn follow_back(&mut self, back: u64, rsp: u64, rflags: u64) -> u64 {
        if self.follow.as_ref().is_some_and(|fl| fl.is_outside()) && self.kernel.in_driver(back) {
            let r = protected::all_registers(&self.vcpu, rsp);
            if self.follow.as_mut().unwrap().back_inside(&self.mem, &r, back, rflags) {
                self.seed_follow_return(&r);
                return rflags | TRAP;
            }
        }
        rflags
    }

    /// --follow: a kernel function that ran its real code has returned into the driver. Resume the follow by setting
    /// the trap flag in the exception frame that iretq restores.
    fn follow_back_frame(&mut self, f: &Fault) {
        if self.follow.as_ref().is_some_and(|fl| fl.is_outside()) && self.kernel.in_driver(f.rip) {
            let r = protected::all_registers(&self.vcpu, f.rsp);
            if self.follow.as_mut().unwrap().back_inside(&self.mem, &r, f.rip, f.rflags) {
                self.seed_follow_return(&r);
                // vector 14 pushes an error code, so the frame is [err, rip, cs, rflags, ...] and rflags is at sp + 0x18
                let sp = cpu::get(&self.vcpu, WHvX64RegisterRsp);
                let mut b = [0u8; 8];
                if self.mem.read_gva(sp + 0x18, &mut b) {
                    self.mem.write_gva(sp + 0x18, &(u64::from_le_bytes(b) | TRAP).to_le_bytes());
                }
            }
        }
    }
}

/// --follow-return: the names to look for, lowercased, and those that no kernel file exports. Several exports can share
/// one address (PsGetCurrentProcess and IoGetCurrentProcess), and the log knows only one of them, so that one is added.
fn return_names(kernel: &Kernel, wanted: &[String]) -> (HashSet<String>, Vec<String>) {
    let (mut names, mut missing) = (HashSet::new(), Vec::new());
    for name in wanted.iter().map(|s| s.rsplit('!').next().unwrap_or(s).trim()).filter(|s| !s.is_empty()) {
        names.insert(name.to_ascii_lowercase());
        let mut found = false;
        for m in &kernel.modules {
            for at in m.by_name.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, at)| at) {
                found = true;
                names.extend(m.exports.get(at).map(|n| n.to_ascii_lowercase()));
            }
        }
        if !found {
            missing.push(name.to_string());
        }
    }
    (names, missing)
}

/// Writes the addresses of the imported functions, as the Windows loader does.
fn bind_imports(mem: &mut GuestMemoryManager, kernel: &Kernel, pe: &PE, base: u64) -> usize {
    let mut missing = 0;
    for i in &pe.imports {
        let own = kernel.modules.iter().find(|m| m.name.eq_ignore_ascii_case(i.dll)).and_then(|m| m.by_name.get(&*i.name).copied());
        match own.or_else(|| kernel.export(&i.name)) {
            Some(a) => { mem.write_gva(base + i.offset as u64, &a.to_le_bytes()); }
            None => {
                missing += 1;
                println!("[!] Import {}!{} not found", i.dll, i.name);
            }
        }
    }
    missing
}

fn set_cookie(mem: &mut GuestMemoryManager, pe: &PE, base: u64, size: u64, seed: u64) {
    let Some(dir) = pe.header.optional_header.and_then(|h| h.data_directories.get_load_config_table().copied()) else { return };
    let at = q(mem, base + dir.virtual_address as u64 + 0x58);
    if dir.virtual_address != 0 && at >= base && at < base + size && q(mem, at) == DEFAULT_COOKIE {
        mem.write_gva(at, &((seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 16) | 1).to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_coverage_list, return_names};
    use crate::hypervisor::GuestMemoryManager;
    use crate::x64::driver::{image::Module, kernel::Kernel, layout::{DRIVER, KERNEL}};

    #[test]
    fn follow_return_knows_two_names_of_one_function() {
        let mut mem = GuestMemoryManager::new(128 << 20).unwrap();
        let at = KERNEL + 0x100;
        let module = Module { name: "ntoskrnl.exe".into(), path: "ntoskrnl.exe".into(), base: KERNEL, size: 0x1000, free_page: None,
            exports: [(at, "IoGetCurrentProcess".to_string())].into(),
            by_name: [("IoGetCurrentProcess".to_string(), at), ("PsGetCurrentProcess".to_string(), at)].into() };
        // without modules, so that Kernel::new does not read variables from a file that is not there
        let mut k = Kernel::new(&mut mem, Vec::new(), (DRIVER, 0x1000), "test.sys", DRIVER, &[]);
        k.modules.push(module);
        let (names, missing) = return_names(&k, &["ntoskrnl.exe!PsGetCurrentProcess".into(), "NoSuchName".into()]);
        assert!(names.contains("iogetcurrentprocess") && names.contains("psgetcurrentprocess"), "{:?}", names);
        assert_eq!(missing, vec!["NoSuchName".to_string()]);
    }

    #[test]
    fn coverage_list_reads_rva_and_name() {
        let l = parse_coverage_list("# functions\n0x12ab DriverEntry\n1000\tworker thread\n\n  0X2E000  # no name\n").unwrap();
        assert_eq!(l, vec![(0x12ab, "DriverEntry".to_string()), (0x1000, "worker thread".to_string()), (0x2e000, String::new())]);
        assert!(parse_coverage_list("zz name").is_err());
    }
}

/// Is the entry point the driver's own, unprotected code?
fn is_plain(pe: &PE, bytes: &[u8]) -> bool {
    pe.sections.iter().find(|s| pe.entry as u32 >= s.virtual_address && (pe.entry as u32) < s.virtual_address + s.virtual_size.max(s.size_of_raw_data))
        .is_some_and(|s| {
            let from = (s.pointer_to_raw_data as usize).min(bytes.len());
            let to = (from + s.size_of_raw_data as usize).min(bytes.len());
            PLAIN_SECTIONS.contains(&s.name().unwrap_or("")) && to > from && crate::shannon_entropy(&bytes[from..to]) < 7.0
        })
}

pub fn run(args: &Args, pe: &PE, bytes: &[u8], log_path: &Path) -> Result<(), Box<dyn Error>> {
    if pe.header.coff_header.machine != 0x8664 {
        return Err("only 64-bit drivers for Intel and AMD processors (x64) are supported".into());
    }
    let stem = args.target.file_stem().unwrap_or_default().to_string_lossy().to_string();
    let plain = is_plain(pe, bytes);
    println!("[*] Target is a kernel driver. It runs in ring 0 of the guest only, nothing is loaded into this Windows.");

    let mut mem = GuestMemoryManager::new(3 << 30)?;
    let mut files: Vec<String> = KERNEL_FILES.iter().map(|s| s.to_string()).collect();
    files.extend(pe.libraries.iter().map(|s| s.to_string()));
    let modules = image::load_kernel(&mut mem, &files)?;
    println!("[+] Kernel files in the guest: {}", modules.iter().map(|m| format!("{} at {:#x}", m.name, m.base)).collect::<Vec<_>>().join(", "));

    let stubs = modules.first().and_then(|m| m.free_page).ok_or("no free page found in ntoskrnl.exe")?;
    cpu::prepare_tables(&mut mem, stubs);

    let (base, img) = match image::relocated(pe, bytes, DRIVER) {
        Ok(img) => (DRIVER, img),
        Err(why) => {
            println!("[!] The driver cannot be moved ({}), it stays at {:#x}", why, pe.image_base);
            (pe.image_base as u64, image::relocated(pe, bytes, pe.image_base as u64)?)
        }
    };
    let size = img.len() as u64;
    mem.map_virtual_memory(base, img.len(), Some(&img), PAGE_WRITABLE);
    drop(img);
    let entry = base + pe.entry as u64;
    // a name that Windows would use, without what is not allowed in the name of a service
    let name: String = stem.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).take(40).collect::<String>() + ".sys";
    let kernel = Kernel::new(&mut mem, modules, (base, size), &name, entry, bytes);
    let missing = bind_imports(&mut mem, &kernel, pe, base);
    let seed = kernel.time;
    set_cookie(&mut mem, pe, base, size, seed);
    println!("[+] Driver at {:#x} (size {:#x}), entry point {}, {} imports, {} not found", base, size, kernel.name(entry), pe.imports.len(), missing);

    let code = crate::original_code_bounds(pe, base, entry);
    let mut outcome = runner::Outcome { oep: None, text_filled: 0, reason: "stopped before the original code".into(), trace: Vec::new() };
    if plain {
        println!("[*] The entry point is plain code: this driver is not packed.");
    } else {
        let n = mem.set_no_execute(code.0, code.1 - code.0, true);
        println!("[+] Original code [{}..{}] set no-execute ({} pages)", kernel.name(code.0), kernel.name(code.1), n);
    }

    let partition = Partition::new().map_err(|hr| format!("WHPX is not available: {:#x}", hr))?;
    partition.map_memory(0, mem.host_ptr(), mem.size(), WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute)
        .map_err(|hr| format!("WHvMapGpaRange failed: {:#x}", hr))?;
    let vcpu = Vcpu::new(&partition, 0).map_err(|hr| format!("Failed to create virtual processor: {:#x}", hr))?;
    let system_call = kernel.export("KeBugCheckEx").unwrap_or(KERNEL) + 0x4000; // an address in the kernel, never called
    cpu::start(&vcpu, &mem, system_call)?;

    let timed_out = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(AtomicBool::new(false));
    let limit = args.timeout.unwrap_or(60);
    let watchdog = {
        let (timed_out, finished, handle) = (timed_out.clone(), finished.clone(), partition.handle);
        std::thread::spawn(move || {
            let start = Instant::now();
            while !finished.load(Ordering::SeqCst) {
                if limit != 0 && start.elapsed() >= Duration::from_secs(limit) {
                    timed_out.store(true, Ordering::SeqCst);
                    unsafe { WHvCancelRunVirtualProcessor(handle, 0, 0) };
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };

    let begin = Instant::now();
    let (driver_object, registry_path) = (kernel.driver_object, kernel.registry_path);
    let mut m = Machine { vcpu, mem, kernel, kernel_runs: false, stubs, pending: Vec::new(), seen: HashMap::new(), lines: Vec::new(), unknown: BTreeMap::new(),
        exits: 0, max_exits: args.max_exits, calls: 0, msrs: 0, breaks: HashMap::new(), hits: Vec::new(), phase: "DriverEntry".into(),
        follow: None, follow_break: None, follow_listed: None, follow_over: None, follow_inputs: Vec::new(), follow_return: HashSet::new() };
    let listed = crate::coverage_list(args)?;
    let auto = listed.as_ref().is_some_and(|l| l.is_empty());
    let mut coverage = listed.unwrap_or_default();
    // --coverage auto: each executable section is searched for functions; of a packed driver only the original code
    let find = |mem: &GuestMemoryManager, start: u64, all: bool| -> Vec<(u64, String)> {
        let pdata = pe.header.optional_header.and_then(|o| o.data_directories.get_exception_table().copied()).map(|d| (d.virtual_address, d.size)).unwrap_or((0, 0));
        let sections: Vec<(u64, u64)> = if all {
            pe.sections.iter().filter(|s| s.characteristics & 0x2000_0000 != 0).map(|s| (base + s.virtual_address as u64, base + (s.virtual_address + s.virtual_size) as u64)).collect()
        } else { vec![code] };
        let mut v: Vec<(u64, String)> = sections.into_iter()
            .flat_map(|c| crate::coverage::Map::new(mem, base, size as usize, c, true, &[(start, "DriverEntry".into())], pdata, &[]).function_list()).collect();
        v.sort();
        v.dedup_by_key(|x| x.0);
        for (rva, name) in v.iter_mut().filter(|x| x.1.is_empty()) {
            *name = format!("sub_{:x}", base + *rva);
        }
        v
    };
    // --patch: write bytes over the driver before its own code runs on, the same as for EXE and DLL files (src/main.rs).
    // A packed driver has that code only at its entry point (below). It only acts with --run-original. main.rs returns to
    // this path before it parses --patch, so the warning is not printed there for a driver.
    let patches: Vec<(u64, Vec<u8>)> = args.patch.iter().map(|p| crate::parse_patch(p)).collect::<Result<_, _>>()?;
    if !patches.is_empty() && !args.run_original {
        eprintln!("[!] --patch only acts behind the entry point: add --run-original");
    }
    if args.events && !args.run_original {
        eprintln!("[!] --events needs --run-original");
    }
    if !args.events && (!args.ioctl.is_empty() || args.events_image.is_some() || args.ioctl_input.is_some() || args.ioctl_caller != Default::default()) {
        eprintln!("[!] --ioctl, --events-image, --ioctl-caller and --ioctl-input need --events");
    }
    if !args.follow_return.is_empty() && args.follow.is_none() {
        eprintln!("[!] --follow-return needs --follow");
    }
    let mut patched = patches.is_empty() || !args.run_original;
    if plain && !patched {
        m.patch(base, &patches);
        patched = true;
    }
    if auto && plain {
        coverage = find(&m.mem, entry, true);
    }
    if !coverage.is_empty() && plain {
        let n = m.arm(base, size, &coverage);
        println!("[+] --coverage: {} one-shot breakpoints set", n);
    }
    let dump =|mem: &GuestMemoryManager, kind: &str| PeDumper::dump_image(mem, base, size as usize, &args.out.join(format!("{}_{}_0x{:x}.bin", stem, kind, base)));

    // --follow: trace one function (also virtualized) instruction by instruction, like for EXE and DLL files. The
    // function runs after DriverEntry, during the device requests of --events or the rest of DriverEntry's own code.
    // TODO: --watch is not wired up for drivers. It would need the on-fault watch handling of src/main.rs (hidden
    // pages, watch::Watch, the single-step on_step path) ported to the driver's own fault loop here and in on_fault.
    let to_follow = args.follow.as_deref().map(follow::parse).transpose()?;
    if to_follow.is_some() && !args.run_original {
        println!("[!] --follow needs --run-original (the function runs after DriverEntry). For the device dispatch add --events and --ioctl");
    }
    if let Some(mut target) = to_follow.filter(|_| args.run_original) {
        if target.from.is_some() || target.until.is_some() {
            // the @<call>..<call> part range reads the DLL call log of an EXE or DLL, which a driver does not have
            println!("[!] --follow @<function>..<function> is not supported for drivers, the whole function at +{:#x} is followed", target.rva);
            target.from = None;
            target.until = None;
        }
        let (rva, call) = (target.rva, target.call);
        let numbers = args.command_line.iter().flat_map(|c| c.split_whitespace()).filter_map(|w| w.parse::<u32>().ok()).filter(|n| *n > 0xFF).map(u64::from).collect();
        // the driver's own sections, so the engine can tell the program's code and data from the protector's
        let own: Vec<(u64, u64)> = pe.sections.iter()
            .map(|s| (s.name().unwrap_or("").trim_end_matches('\0').to_string(), base + s.virtual_address as u64, s.virtual_size as u64))
            .filter(|s| s.1 == code.0 || matches!(s.0.as_str(), ".rdata" | ".data" | ".bss" | ".tls" | "") || s.0.trim().is_empty())
            .map(|s| (s.1, s.1 + s.2)).collect();
        m.follow = Some(follow::Follow::new(true, (base, base + size), own, target, numbers));
        let (names, missing) = return_names(&m.kernel, &args.follow_return);
        m.follow_return = names;
        for name in missing {
            eprintln!("[!] --follow-return: no kernel file in the guest exports {}, check the spelling", name);
        }
        if !m.follow_return.is_empty() {
            println!("[+] --follow-return: seed what these kernel calls return: {}", args.follow_return.join(", "));
        }
        println!("[+] --follow: trace driver+{:#x}, call {} (instruction by instruction, also its bytecode)", rva, call);
    }

    // --ioctl-input: bytes written over the start of the buffer of each --events DeviceIoControl, read and write request.
    let ioctl_input: Vec<u8> = match args.ioctl_input.as_deref() {
        Some(s) => crate::parse_hex_bytes(s)?,
        None => Vec::new(),
    };
    if ioctl_input.len() > 0x100 {
        return Err(format!("--ioctl-input: {} bytes is more than the 0x100 byte input buffer", ioctl_input.len()).into());
    }

    let mut report: Vec<String> = Vec::new();
    let mut ran_on = plain && args.run_original;
    let mut full_dump = false;
    if plain && !args.run_original {
        outcome.oep = Some(entry);
        outcome.reason = "not packed, nothing was run (add --run-original to run it)".into();
        println!("[*] Nothing to unpack. Add --run-original to run the driver in the guest and see what it does.");
    } else {
        // --follow: a plain driver runs its own code during DriverEntry, so the int3 can go in now; a packed driver
        // gets it only after its code is unpacked (below)
        if plain {
            m.arm_follow();
        }
        m.start(entry, [driver_object, registry_path, 0, 0]);
        let mut stop = m.go_on(&timed_out);
        if let Stop::OriginalCode(at) = stop {
            println!("\n=======================================================");
            println!("[*** OEP REACHED at {:#x} ({}), first instruction of the original code ***]", at, m.kernel.name(at));
            println!("=======================================================");
            outcome.oep = Some(at);
            outcome.reason = format!("first original instruction at {:#x}", at);
            m.mem.set_no_execute(code.0, code.1 - code.0, false);
            if args.run_original {
                dump(&m.mem, "unpacked")?;
                full_dump = true;
                ran_on = true;
                // --patch: the original code is in memory now and has not run yet. The dump above is not changed.
                m.patch(base, &patches);
                patched = true;
                if auto {
                    coverage = find(&m.mem, at, false);
                }
                if !coverage.is_empty() {
                    // a packed driver: its code exists only now
                    let n = m.arm(base, size, &coverage);
                    println!("[+] --coverage: {} one-shot breakpoints set", n);
                }
                m.arm_follow(); // --follow: the function's code exists now, put the int3 in
                m.allow(false);
                // return from the fault
                let rip = cpu::get(&m.vcpu, WHvX64RegisterRip);
                cpu::set(&m.vcpu, WHvX64RegisterRip, rip + 2);
                stop = m.go_on(&timed_out);
            }
        }
        if !patched {
            eprintln!("[!] --patch: nothing was written, because the original code of the driver was never reached");
        }
        let text = |s: &Stop| match s {
            Stop::Returned(v) => format!("returned {:#x}{}", v, if *v as u32 == 0 { " (success)" } else { "" }),
            Stop::OriginalCode(a) => format!("stopped at the original code {:#x}", a),
            Stop::Ended(why) => format!("ended: {}", why),
            Stop::Failed(why) => format!("FAILED: {}", why),
            Stop::TimeLimit => "FAILED: time limit".into(),
        };
        if !matches!(stop, Stop::OriginalCode(_)) {
            if outcome.oep.is_none() && !plain {
                // a virtualized DriverEntry may never touch the original code section
                outcome.reason = format!("DriverEntry {} without running code from the original code section", text(&stop));
            }
            if plain {
                outcome.oep = Some(entry);
                outcome.reason = format!("not packed, DriverEntry {}", text(&stop));
            }
            report.push(format!("DriverEntry {}", text(&stop)));
            println!("[*] DriverEntry {}", text(&stop));
        }
        let good = matches!(stop, Stop::Returned(v) if (v as i32) >= 0);
        if ran_on && good {
            report.extend(m.driver_functions());
            let mut done = 0;
            let queued = |m: &mut Machine, report: &mut Vec<String>, done: &mut u32| {
                while let Some(work) = m.kernel.work.pop_front().filter(|_| *done < 64 && !timed_out.load(Ordering::SeqCst)) {
                    *done += 1;
                    m.phase = work.what.clone();
                    m.log(format!("start\t{}\t\t\t", work.what));
                    m.follow_inputs.clear(); // queued work brings no outside input to seed for --follow
                    m.start(work.start, work.args);
                    let stop = m.go_on(&timed_out);
                    let line = format!("{}: {}", work.what, text(&stop));
                    println!("[*] {}", line);
                    report.push(line);
                }
            };
            queued(&mut m, &mut report, &mut done);
            if args.events {
                let steps = events::steps(&mut m.kernel, &mut m.mem, &args.ioctl, args.events_image.as_deref(), args.ioctl_caller, &ioctl_input);
                let shown = args.events_image.as_deref().and_then(|s| s.rsplit('\\').next()).filter(|p| !p.is_empty()).unwrap_or(events::IMAGE);
                let from = match args.ioctl_caller {
                    crate::IoctlCaller::Parent => "parent".to_string(),
                    crate::IoctlCaller::Child => format!("child ({})", shown),
                    crate::IoctlCaller::System => "system".to_string(),
                };
                println!("[*] --events: {} made-up events for what the driver registered (process {}, pid {:#x}), device requests from: {}", steps.len(), shown, crate::x64::driver::kernel::OTHER_PID, from);
                if !ioctl_input.is_empty() {
                    println!("[*] --ioctl-input: {} bytes written at the start of each DeviceIoControl, read and write buffer", ioctl_input.len());
                }
                report.push(String::new());
                for s in steps {
                    if timed_out.load(Ordering::SeqCst) {
                        break;
                    }
                    m.phase = s.work.what.clone();
                    m.log(format!("start\t{}\t\t\t", s.work.what));
                    m.kernel.set_current(&mut m.mem, s.context);
                    m.follow_inputs = s.input.clone(); // --follow: the input this event brings in, seeded when the function begins
                    m.start(s.work.start, s.work.args);
                    let stop = m.go_on(&timed_out);
                    m.kernel.set_current(&mut m.mem, None);
                    let after = s.check.as_ref().map(|c| format!(", {}", events::result(&m.mem, c))).unwrap_or_default();
                    let how = if s.void && matches!(stop, Stop::Returned(_)) { "ran to its end".to_string() } else { text(&stop) };
                    let line = format!("{}: {}{}", s.work.what, how, after);
                    println!("[*] {}", line);
                    m.log(format!("info\t{}\t\t\t", line));
                    report.push(line);
                    // work the callback has queued (threads, work items, timers)
                    queued(&mut m, &mut report, &mut done);
                }
            }
        }
    }
    finished.store(true, Ordering::SeqCst);
    let _ = watchdog.join();
    m.disarm();
    if !coverage.is_empty() {
        // the followed function is not in `breaks`, its int3 belongs to --follow
        let followed = m.follow.as_ref().map(|f| f.function).zip(m.follow_listed.clone());
        let mut rest: Vec<_> = m.breaks.iter().map(|(at, (_, name))| (*at, name.clone())).chain(followed).collect();
        rest.sort();
        let listed = m.hits.len() + rest.len();
        let mut out = vec![format!("# --coverage: {} of {} listed functions ran (one-shot breakpoints; a function counts \
            the first time its first instruction runs)", m.hits.len(), listed)];
        out.extend(m.hits.iter().map(|(at, name, phase)| format!("ran\t{:#x}\t{}\t{}", at - base, name, phase)));
        out.extend(rest.iter().map(|(at, name)| format!("not run\t{:#x}\t{}\t", at - base, name)));
        let path = args.out.join(format!("{}_coverage.txt", stem));
        fs::write(&path, out.join("\n") + "\n")?;
        println!("[+] --coverage: {} of {} listed functions ran, written to {:?}", m.hits.len(), listed, path);
    }
    if let Some(f) = &m.follow {
        let p = args.out.join(format!("{}_follow.txt", stem));
        fs::write(&p, f.lines().join("\n") + "\n")?;
        println!("[+] --follow: {} instructions followed, {} results written to {:?}", f.summary().0, f.summary().1, p);
    }

    if !plain {
        let mut t = vec![0u8; (code.1 - code.0) as usize];
        if m.mem.read_gva(code.0, &mut t) && !t.is_empty() {
            outcome.text_filled = (t.iter().filter(|&&x| x != 0).count() * 100 / t.len()) as u32;
        }
    }
    println!("\n[+] Finished in {:.2} seconds: {} kernel calls, {} VM exits, {} MSR accesses", begin.elapsed().as_secs_f64(), m.calls, m.exits, m.msrs);
    if !m.kernel.registered.is_empty() || !report.is_empty() {
        println!("[+] What the driver did:");
        for l in report.iter().chain(&m.kernel.registered) {
            println!("    {}", l);
        }
    }
    let mut text = report;
    text.push(String::new());
    text.extend(m.kernel.registered.iter().cloned());
    if !m.unknown.is_empty() {
        text.push(String::new());
        text.extend(m.unknown.iter().map(|(n, c)| format!("no answer, returned 0: {} ({} calls)", n, c)));
    }
    fs::write(args.out.join(format!("{}_driver.txt", stem)), text.join("\n") + "\n")?;
    let calls = args.out.join(format!("{}_calls.txt", stem));
    fs::write(&calls, m.lines.join("\n"))?;
    println!("[+] {} calls and returns logged to {:?}", m.lines.len(), calls);
    dump(&m.mem, if full_dump || ran_on { "ran" } else { "unpacked" })?;
    if args.dump_allocations {
        for (a, n) in m.kernel.allocations().into_iter().filter(|x| x.1 >= 0x1000) {
            let mut b = vec![0u8; n as usize];
            m.mem.read_gva(a, &mut b);
            crate::sealed::write(args.out.join(format!("{}_alloc_0x{:x}.bin", stem, a)), &b)?;
        }
    }
    runner::write_result(&args.out, &stem, "driver", &outcome);
    println!("[+] Execution log saved to {:?}", log_path);
    Ok(())
}
