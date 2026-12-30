//! Log of the calls a 64-bit program makes into DLLs after its entry point (`--run-original`), the 64-bit
//! counterpart of `x86/api_trace.rs`.
//!
//! Either the program or the DLLs are executable, never both, so each call into a DLL and each return faults
//! once. Arguments are RCX, RDX, R8, R9 and two stack values (the last ones may belong to the caller), the result
//! is RAX. Calls of one DLL into another are not logged. `--answer` works as for 32-bit files; the argument count
//! is ignored (the caller cleans the stack).
//!
//! Memory in the same 2 MB block as a DLL counts as part of it. VMProtect puts the start of a function that it hooks there.

use std::collections::HashMap;

use crate::bypasses::loader::list_modules64;
use crate::x64::exception;
use crate::hypervisor::{GuestMemoryManager, Vcpu};
use crate::x86::api_trace::{self, Fetch};
use crate::{needs, network};
use windows_sys::Win32::System::Hypervisor::*;

const MAX_LINES: usize = 200_000;
const LARGE_PAGE: u64 = 0x20_0000;
/// Nothing is mapped here. The service's main function, run for StartServiceCtrlDispatcher, returns to it.
const SERVICE_DONE: u64 = 0x7FF0_0000_0000;
/// Calls further apart than this belong to different threads.
const STACK_SPAN: u64 = 0x10_0000;

/// --service: StartServiceCtrlDispatcher runs the service's main function itself.
pub static RUN_SERVICE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

struct Pending {
    back: u64,
    rsp: u64,
    name: String,
    shown: Vec<String>,
    args: Vec<u64>,
    logged: bool,
}

pub struct ApiTrace64 {
    pub names: HashMap<u64, String>,
    dlls: Vec<(u64, u64, String)>,
    image: (u64, u64),
    text: (u64, u64),
    pending: Vec<Pending>,
    seen: HashMap<(u64, String), u32>,
    /// Return address and stack of the StartServiceCtrlDispatcher call whose service main function runs.
    dispatch: Option<(u64, u64)>,
    /// The DLLs are executable, not the program.
    pub in_dll: bool,
    /// The virtualized functions that run now.
    pub protected: crate::protected::Stack,
    /// Buffers that calls have filled with input, for `--watch`: address, length, name.
    pub inputs: Vec<(u64, u64, String)>,
    /// TEB of the thread that runs.
    pub teb: u64,
    pub lines: Vec<String>,
}

fn u32_at(mem: &GuestMemoryManager, a: u64) -> u32 {
    let mut b = [0u8; 4];
    if mem.read_gva(a, &mut b) { u32::from_le_bytes(b) } else { 0 }
}

fn u64_at(mem: &GuestMemoryManager, a: u64) -> u64 {
    let mut b = [0u8; 8];
    if mem.read_gva(a, &mut b) { u64::from_le_bytes(b) } else { 0 }
}

fn text_at(mem: &GuestMemoryManager, a: u64) -> String {
    let mut b = Vec::new();
    let mut c = [0u8; 1];
    while b.len() < 256 && mem.read_gva(a + b.len() as u64, &mut c) && c[0] != 0 {
        b.push(c[0]);
    }
    String::from_utf8_lossy(&b).to_string()
}

/// SizeOfImage of a PE image in the guest; 0 = no image there.
fn image_size(mem: &GuestMemoryManager, base: u64) -> u64 {
    let nt = base + u32_at(mem, base + 0x3C) as u64;
    if u32_at(mem, nt) != 0x4550 { 0 } else { u32_at(mem, nt + 24 + 56) as u64 }
}

/// Exported functions of a 64-bit image in the guest: address -> "dll!name" (or "dll!#ordinal").
fn exports(mem: &GuestMemoryManager, base: u64, dll: &str, out: &mut HashMap<u64, String>) {
    let nt = base + u32_at(mem, base + 0x3C) as u64;
    if u32_at(mem, nt) != 0x4550 || u32_at(mem, nt + 24) & 0xFFFF != 0x20B {
        return;
    }
    let (dir, size) = (u32_at(mem, nt + 24 + 112) as u64, u32_at(mem, nt + 24 + 116) as u64);
    if dir == 0 {
        return;
    }
    let d = base + dir;
    let (first, functions, names) = (u32_at(mem, d + 16), u32_at(mem, d + 20).min(0x1_0000), u32_at(mem, d + 24).min(0x1_0000));
    let (functions_at, names_at, indexes_at) = (base + u32_at(mem, d + 28) as u64, base + u32_at(mem, d + 32) as u64, base + u32_at(mem, d + 36) as u64);
    let code = |i: u32| -> Option<u64> {
        let rva = u32_at(mem, functions_at + 4 * i as u64) as u64;
        // forwarders point into the export directory, they are no code
        (rva != 0 && !(rva >= dir && rva < dir + size)).then_some(base + rva)
    };
    for i in 0..functions {
        if let Some(a) = code(i) {
            out.entry(a).or_insert_with(|| format!("{}!#{}", dll, first + i));
        }
    }
    let mut named: Vec<(String, u64)> = (0..names as u64).filter_map(|i| {
        let n = text_at(mem, base + u32_at(mem, names_at + 4 * i) as u64);
        let index = { let mut b = [0u8; 2]; mem.read_gva(indexes_at + 2 * i, &mut b).then(|| u16::from_le_bytes(b))? };
        Some((n, code(index as u32)?))
    }).collect();
    named.sort(); // several names for one address: always the same one wins
    for (n, a) in named.into_iter().rev() {
        out.insert(a, format!("{}!{}", dll, n));
    }
}

/// Address of an exported function of an image in the guest.
pub fn export(mem: &GuestMemoryManager, base: u64, function: &str) -> Option<u64> {
    let mut names = HashMap::new();
    exports(mem, base, "", &mut names);
    names.into_iter().find(|(_, n)| n[1..] == *function).map(|(a, _)| a)
}

/// The names of all exported functions of an image in the guest, sorted, for an error message.
pub fn export_names(mem: &GuestMemoryManager, base: u64) -> Vec<String> {
    let mut names = HashMap::new();
    exports(mem, base, "", &mut names);
    let mut v: Vec<String> = names.into_values().map(|n| n.trim_start_matches('!').to_string()).collect();
    v.sort();
    v.dedup();
    v
}

/// The value, and the text it points to if there is one.
fn show(mem: &GuestMemoryManager, v: u64) -> String {
    let mut b = Vec::new();
    let mut byte = [0u8; 1];
    while v >= 0x1_0000 && b.len() < 400 && mem.read_gva(v + b.len() as u64, &mut byte) {
        b.push(byte[0]);
        let n = b.len();
        if (byte[0] == 0 && n > 1 && b[1] != 0) || (n >= 2 && n % 2 == 0 && b[n - 2..] == [0, 0]) {
            break;
        }
    }
    let printable = |c: &u8| (0x20..0x7F).contains(c) || matches!(c, 9 | 10 | 13);
    let ascii = b.iter().take_while(|c| printable(c)).count();
    if ascii >= 3 {
        return format!("{:#x} \"{}\"", v, String::from_utf8_lossy(&b[..ascii]).escape_debug());
    }
    let wide = b.chunks_exact(2).take_while(|c| c[1] == 0 && printable(&c[0])).count();
    if wide >= 2 {
        let s: String = b.chunks_exact(2).take(wide).map(|c| c[0] as char).collect();
        return format!("{:#x} L\"{}\"", v, s.escape_debug());
    }
    format!("{:#x}", v)
}

/// Up to 512 bytes at `a` as hex.
fn hex(mem: &GuestMemoryManager, a: u64, n: u64) -> String {
    let mut b = vec![0u8; n.min(512) as usize];
    if a == 0 || !mem.read_gva(a, &mut b) {
        return String::from("(not readable)");
    }
    b.iter().map(|x| format!("{:02x}", x)).collect::<Vec<_>>().join(" ")
}

/// UNICODE_STRING { Length, MaximumLength, Buffer } at `a`.
fn unicode(mem: &GuestMemoryManager, a: u64) -> String {
    let len = u32_at(mem, a) as u64 & 0xFFFF;
    let mut b = vec![0u8; len.min(1024) as usize];
    mem.read_gva(u64_at(mem, a + 8), &mut b);
    String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
}

fn reg(vcpu: &Vcpu, n: WHV_REGISTER_NAME) -> u64 {
    let mut v = unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() };
    let _ = vcpu.get_registers(&[n], std::slice::from_mut(&mut v));
    unsafe { v.Reg64 }
}

impl ApiTrace64 {
    /// Call it while the program is about to run. None = the program shares a 2 MB block with a DLL.
    pub fn start(mem: &mut GuestMemoryManager, teb: u64, image: (u64, u64), text: (u64, u64)) -> Option<Self> {
        let mut dlls = Vec::new();
        let mut names = HashMap::new();
        for (name, base) in list_modules64(mem, teb) {
            let size = image_size(mem, base);
            if base != image.0 && size != 0 {
                let dll = name.to_lowercase();
                exports(mem, base, &dll, &mut names);
                dlls.push((base, size, dll));
            }
        }
        eprintln!("[api_trace] modules: {}", dlls.iter().map(|d| format!("{}@{:#x}+{:#x}", d.2, d.0, d.1)).collect::<Vec<_>>().join(", "));
        let block = |a: u64| a / LARGE_PAGE;
        if dlls.is_empty() || dlls.iter().any(|d| block(d.0) <= block(image.0 + image.1 - 1) && block(image.0) <= block(d.0 + d.1 - 1)) {
            return None;
        }
        let mut t = Self { names, dlls, image, text, pending: Vec::new(), seen: HashMap::new(), dispatch: None, in_dll: false, protected: Default::default(), inputs: Vec::new(), teb, lines: Vec::new() };
        t.allow(mem, true);
        Some(t)
    }

    /// Name of the DLL function at this address.
    pub fn name_at(&self, a: u64) -> Option<String> {
        self.names.get(&a).cloned()
    }

    /// The DLL at this address, or whose 2 MB blocks hold it.
    fn dll_at(&self, a: u64) -> Option<(u64, String, bool)> {
        let block = |a: u64| a / LARGE_PAGE;
        self.dlls.iter().find(|d| a >= d.0 && a < d.0 + d.1).map(|d| (d.0, d.2.clone(), true))
            .or_else(|| self.dlls.iter().find(|d| block(a) >= block(d.0) && block(a) <= block(d.0 + d.1 - 1)).map(|d| (d.0, d.2.clone(), false)))
    }

    fn allow(&mut self, mem: &mut GuestMemoryManager, program: bool) {
        self.in_dll = !program;
        mem.set_no_execute_blocks(self.image.0, self.image.1, !program);
        for (base, size, _) in &self.dlls {
            mem.set_no_execute_blocks(*base, *size, program);
        }
    }

    /// `callers`, and the protected function around the call.
    fn whose(&self, mem: &GuestMemoryManager, sp: u64) -> String {
        let mut c = self.callers(mem, sp);
        c.extend(self.protected.around(sp).map(|f| format!("protected+{:#x}", f - self.image.0)));
        c.join(" ")
    }

    /// Return addresses into the original code on the stack: which functions the call came from.
    fn callers(&self, mem: &GuestMemoryManager, rsp: u64) -> Vec<String> {
        let mut out = Vec::new();
        for i in 0..0x200u64 {
            let v = u64_at(mem, rsp + i * 8);
            if v <= self.text.0 + 6 || v >= self.text.1 {
                continue;
            }
            let mut b = [0u8; 6];
            mem.read_gva(v - 6, &mut b);
            // call rel32, call [rip+x], call reg, call [reg+x]
            if b[1] == 0xE8 || (b[0] == 0xFF && b[1] == 0x15) || (b[4] == 0xFF && b[5] & 0xF8 == 0xD0) || (b[3] == 0xFF && b[4] & 0xF8 == 0x50) {
                out.push(format!("{:#x}", v));
                if out.len() == 5 {
                    break;
                }
            }
        }
        out
    }

    /// An instruction fetch faulted. Handles changes between program and DLL. `switched_to`: where a thread goes on
    /// that has just got its turn.
    pub fn on_fetch(&mut self, vcpu: &Vcpu, mem: &mut GuestMemoryManager, rip: u64, rsp: u64, switched_to: Option<u64>) -> Fetch {
        if rip == SERVICE_DONE {
            let Some((back, at)) = self.dispatch.take() else { return Fetch::NotMine };
            self.log(format!("info\t{:#x}\tservice main function returned\t\t", back));
            exception::set64(vcpu, WHvX64RegisterRax, 1);
            self.allow(mem, false);
            flush(vcpu);
            exception::enter_user(vcpu, back, at + 8, 0x202);
            return Fetch::Moved;
        }
        let in_image = rip >= self.image.0 && rip < self.image.0 + self.image.1;
        let mut ends = false;
        if switched_to == Some(rip) && !in_image && self.dll_at(rip).is_some() {
            self.allow(mem, false); // it goes on inside a DLL, this is no call
            flush(vcpu);
            return Fetch::Again;
        }
        if in_image {
            let rax = reg(vcpu, WHvX64RegisterRax);
            match self.pending.iter().rposition(|p| p.back == rip && rsp > p.rsp && rsp - p.rsp < STACK_SPAN) {
                Some(i) => {
                    let p = self.pending.remove(i);
                    // calls of the same stack that never returned (exceptions, longjmp)
                    self.pending.retain(|q| q.rsp > p.rsp || p.rsp - q.rsp > STACK_SPAN);
                    if p.logged && (p.name.ends_with("!ReadFile") || p.name.ends_with("!DeviceIoControl")) {
                        // ReadFile(h, buffer, size, *read), DeviceIoControl(h, code, in, in size, out, out size, *returned)
                        let (buf, done) = if p.name.ends_with("!ReadFile") { (p.args[1], p.args[3]) } else { (p.args[4], u64_at(mem, rsp + 0x38 - 8)) };
                        let n = if done != 0 { u32_at(mem, done) as u64 } else { 64 };
                        self.log(format!("info\t{:#x}\t{}\tresult {}\t", p.back, p.name, hex(mem, buf, n)));
                    }
                    if let Some((at, n)) = crate::watch::filled(mem, &p.name, &p.args, rax, true) {
                        let name = p.name.rsplit('!').next().unwrap_or("");
                        // bytecode decrypts texts into heap blocks
                        let own = p.back < self.text.0 || p.back >= self.text.1;
                        if !name.contains("Alloc") { self.inputs.push((at, n, format!("input from {}", name))); }
                        else if own && n <= 0x1000 { self.inputs.push((at, n, "heap block".into())); }
                    }
                    if p.logged {
                        let filled: Vec<String> = p.args.iter().enumerate().map(|(n, a)| (n, show(mem, *a)))
                            .filter(|(n, s)| *s != p.shown[*n] && s.contains('"')).map(|(n, s)| format!("arg{} now {}", n + 1, s)).collect();
                        let error = needs::error_column(&p.name, rax, u32_at(mem, self.teb + 0x68)); // TEB64.LastErrorValue
                        self.log(format!("ret\t{:#x}\t{}\t{}\t{}{}", p.back, p.name, show(mem, rax), filled.join(", "), error));
                    }
                }
                None => self.log(format!("enter\t{:#x}\t\t\t", rip)),
            }
        } else {
            // next to a DLL only while the DLLs are not executable: otherwise the page itself is not, a real fault
            let Some((base, dll, inside)) = self.dll_at(rip).filter(|d| d.2 || !self.in_dll) else { return Fetch::NotMine };
            let name = self.names.get(&rip).cloned().unwrap_or_else(|| if inside { format!("{}+{:#x}", dll, rip - base) } else { format!("memory next to {} ({:#x})", dll, rip) });
            let back = u64_at(mem, rsp);
            self.protected.on_dll_call(back, &mut self.lines);
            let args: Vec<u64> = [WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterR8, WHvX64RegisterR9].iter().map(|r| reg(vcpu, *r))
                .chain([u64_at(mem, rsp + 0x28), u64_at(mem, rsp + 0x30)]).collect();
            let shown: Vec<String> = args.iter().map(|a| show(mem, *a)).collect();
            if name.ends_with("!RtlFreeHeap") || name.ends_with("!HeapFree") { self.inputs.push((args[2], 0, String::new())); }
            let times = self.seen.entry((back, name.clone())).or_insert(0);
            *times += 1;
            let logged = *times <= if name.contains("!Sleep") { 3 } else { 500 };
            if logged {
                self.log(format!("call\t{:#x}\t{}\t{}\t{}", back, name, shown.join(", "), self.whose(mem, rsp)));
                let f = name.rsplit('!').next().unwrap_or("");
                let extra = match f {
                    "WriteFile" | "WriteFileEx" => Some(format!("data {}", hex(mem, args[1], args[2] & 0xFFFF_FFFF))),
                    "DeviceIoControl" => Some(format!("code {:#x} input {}", args[1], hex(mem, args[2], args[3] & 0xFFFF_FFFF))),
                    "LdrLoadDll" => Some(format!("dll {}", unicode(mem, args[2]))),
                    "LoadLibraryExW" | "LoadLibraryW" | "LoadLibraryA" | "LoadLibraryExA" => None,
                    _ => None,
                };
                if let Some(e) = extra {
                    self.log(format!("info\t{:#x}\t{}\t{}\t", back, name, e));
                }
            }
            let teb = self.teb;
            let answer = api_trace::user_answer64(mem, &name, &args, teb).or_else(|| {
                let r = network::answer(mem, &network::Call { name: &name, wide: true, sp: rsp, args: &args })?;
                if let (Some(e), true) = (r.error, teb != 0) {
                    mem.write_gva(teb + 0x68, &e.to_le_bytes()); // TEB64.LastErrorValue
                }
                Some(r.value)
            });
            let dispatcher = name.ends_with("!StartServiceCtrlDispatcherA") || name.ends_with("!StartServiceCtrlDispatcherW");
            let table = args[0];
            ends = api_trace::ends_thread(&name).is_some();
            self.pending.push(Pending { back, rsp, name, shown, args, logged });
            if dispatcher && answer.is_none() && RUN_SERVICE.load(std::sync::atomic::Ordering::Relaxed) && self.dispatch.is_none() {
                // SERVICE_TABLE_ENTRY { name, main }: main(1, { name, NULL }) on a fresh part of the stack
                let (service, main) = (u64_at(mem, table), u64_at(mem, table + 8));
                let at = (rsp - 0x800) & !0xF;
                let argv = at + 0x100;
                mem.write_gva(argv, &service.to_le_bytes());
                mem.write_gva(argv + 8, &0u64.to_le_bytes());
                mem.write_gva(at - 8, &SERVICE_DONE.to_le_bytes());
                self.log(format!("info\t{:#x}\tStartServiceCtrlDispatcher: run service {} main {:#x}\t\t", back, show(mem, service), main));
                self.dispatch = Some((back, rsp));
                exception::set64(vcpu, WHvX64RegisterRcx, 1);
                exception::set64(vcpu, WHvX64RegisterRdx, argv);
                self.allow(mem, true);
                flush(vcpu);
                exception::enter_user(vcpu, main, at - 8, 0x202);
                return Fetch::Moved;
            }
            if let Some(value) = answer {
                exception::set64(vcpu, WHvX64RegisterRax, value);
                // the program must not be executable yet, so that the return is logged
                self.allow(mem, false);
                flush(vcpu);
                exception::enter_user(vcpu, back, rsp + 8, 0x202);
                return Fetch::Moved;
            }
        }
        self.allow(mem, in_image);
        flush(vcpu);
        if ends { Fetch::ThreadEnds } else { Fetch::Again }
    }

    fn log(&mut self, line: String) {
        if self.lines.len() < MAX_LINES {
            self.lines.push(line);
        }
    }
}

fn flush(vcpu: &Vcpu) {
    api_trace::flush(vcpu);
}
