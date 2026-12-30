//! Log of the calls a 32-bit program makes into DLLs after its entry point (`--run-original`).
//!
//! Either the program or the DLLs are executable, never both. So each call into a DLL and each return faults once. No
//! byte of the program is changed, and calls from virtualized code are seen like all others.
//!
//! Calls of one DLL into another are not logged. Of each call site the first 500 calls are logged, of Sleep the first 3. The number of arguments is not known, so the first six stack values
//! are shown, and the last of them may belong to the caller.

use std::collections::HashMap;

use crate::bypasses::loader::parse_peb32_modules;
use crate::hypervisor::{GuestMemoryManager, Vcpu};
use crate::x86::window::{self, Answer};
use crate::{needs, network};
use crate::x86::{exception, loader};
use windows_sys::Win32::System::Hypervisor::*;

const ARGUMENTS: usize = 6;
const MAX_LINES: usize = 200_000;
const LARGE_PAGE: u64 = 0x20_0000;
/// Calls further apart than this belong to different threads.
const STACK_SPAN: u32 = 0x8_0000;
/// Nothing is mapped here. A function called for `window.rs` returns to it.
const ANSWER_READY: u64 = 0x2FF8_0000;

/// A function answered with a fixed value instead of running it (--answer).
struct UserAnswer {
    arguments: u32,
    /// Only when argument n (1-based) has this value.
    when: Option<(usize, u64)>,
    value: u32,
    /// GetLastError() after the call (=result!error).
    error: Option<u32>,
    /// UTF-16 text written to the buffer argument n (1-based) points to.
    text: Vec<(usize, u32, String)>,
    /// Only for the first n matching calls (dll!Function@n:...); then the function runs again.
    times: Option<u32>,
    /// The entry as the user wrote it.
    entry: String,
    used: std::sync::atomic::AtomicU32,
}

static USER_ANSWERS: std::sync::OnceLock<HashMap<String, Vec<UserAnswer>>> = std::sync::OnceLock::new();

/// "n:rest" with n an argument number 1..=6
fn pair(w: &str) -> Option<(usize, &str)> {
    let (n, v) = w.split_once(':')?;
    Some((n.parse::<usize>().ok().filter(|n| (1..=ARGUMENTS).contains(n))?, v))
}

/// Read --answer entries `dll!Function:arguments[?n:value]=result[&n:text]`, for example
/// `advapi32.dll!OpenSCManagerW:3=0x5c0001` or `shell32.dll!SHGetFolderPathW:5?2:0x802b=0&5:C:\Program Files\Common Files`.
/// The function does not run; it returns `result` and removes `arguments` stack values (stdcall).
pub fn set_answers(list: &[String]) -> Result<(), String> {
    let _ = USER_ANSWERS.set(parse_answers(list)?);
    Ok(())
}

/// The --answer entries by lower-case "dll!function".
fn parse_answers(list: &[String]) -> Result<HashMap<String, Vec<UserAnswer>>, String> {
    let mut m: HashMap<String, Vec<UserAnswer>> = HashMap::new();
    let num = |s: &str| if let Some(h) = s.strip_prefix("0x") { u32::from_str_radix(h, 16).ok() } else { s.parse::<i64>().ok().map(|v| v as u32) };
    let num64 = |s: &str| if let Some(h) = s.strip_prefix("0x") { u64::from_str_radix(h, 16).ok() } else { s.parse::<i64>().ok().map(|v| v as u64) };
    for e in list {
        let bad = || format!("--answer {}: expected dll!Function:arguments[?n:value]=result[&n:text]", e);
        let mut parts = e.split('&');
        let head = parts.next().unwrap_or("");
        let (name, rest) = head.split_once(':').filter(|(n, _)| n.contains('!')).ok_or_else(bad)?;
        let (name, times) = match name.split_once('@') { Some((n, t)) => (n, Some(t.parse::<u32>().map_err(|_| bad())?)), None => (name, None) };
        let (left, value) = rest.rsplit_once('=').ok_or_else(bad)?;
        let (value, error) = match value.split_once('!') { Some((v, e)) => (v, Some(num(e).ok_or_else(bad)?)), None => (value, None) };
        let (count, when) = match left.split_once('?') { Some((c, w)) => (c, Some(w)), None => (left, None) };
        let when = match when { Some(w) => { let (n, v) = pair(w).ok_or_else(bad)?; Some((n, num64(v).ok_or_else(bad)?)) } None => None };
        let mut text = Vec::new();
        for t in parts {
            // n:text or n+offset:text
            let (at, v) = t.split_once(':').ok_or_else(bad)?;
            let (n, off) = match at.split_once('+') { Some((n, o)) => (n, num(o).ok_or_else(bad)?), None => (at, 0) };
            let (n, _) = pair(&format!("{}:", n)).ok_or_else(bad)?;
            text.push((n, off, v.to_string()));
        }
        m.entry(name.to_lowercase()).or_default().push(UserAnswer { arguments: count.parse().map_err(|_| bad())?, when, value: num(value).ok_or_else(bad)?, error, text, times, entry: e.clone(), used: Default::default() });
    }
    Ok(m)
}

/// The answer the user gave for this call, after writing its text. None = run the function.
fn user_answer(mem: &mut GuestMemoryManager, name: &str, args: &[u32]) -> Option<(u32, u32)> {
    let wide: Vec<u64> = args.iter().map(|a| *a as u64).collect();
    let a = find_answer(name, &wide)?;
    write_answer(mem, a, &wide);
    Some((a.arguments, a.value))
}

/// The same for a 64-bit program: the value goes to RAX (zero-extended); `teb` gets the last error if one is given.
pub fn user_answer64(mem: &mut GuestMemoryManager, name: &str, args: &[u64], teb: u64) -> Option<u64> {
    let a = find_answer(name, args)?;
    write_answer(mem, a, args);
    if let (Some(e), true) = (a.error, teb != 0) {
        mem.write_gva(teb + 0x68, &e.to_le_bytes()); // TEB64.LastErrorValue
    }
    Some(a.value as u64)
}

fn find_answer(name: &str, args: &[u64]) -> Option<&'static UserAnswer> {
    pick(USER_ANSWERS.get()?, name, args)
}

/// The first answer for this function whose condition holds and that is not used up. Counts the use.
fn pick<'a>(m: &'a HashMap<String, Vec<UserAnswer>>, name: &str, args: &[u64]) -> Option<&'a UserAnswer> {
    let a = m.get(&name.to_lowercase())?.iter().find(|a| a.when.map_or(true, |(n, v)| args[n - 1] == v || (v >> 32 == 0 && args[n - 1] as u32 == v as u32 && args[n - 1] >> 32 == 0))
        && a.times.map_or(true, |t| a.used.load(std::sync::atomic::Ordering::Relaxed) < t))?;
    a.used.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Some(a)
}

/// The --answer entries that no call has used.
pub fn unused_answers() -> Vec<String> {
    let mut v: Vec<String> = USER_ANSWERS.get().into_iter().flat_map(|m| m.values().flatten())
        .filter(|a| a.used.load(std::sync::atomic::Ordering::Relaxed) == 0).map(|a| format!("--answer \"{}\"", a.entry)).collect();
    v.sort();
    v
}

/// What `&n:text` writes: `#value` a 32-bit number, `x:hex` raw bytes, anything else text with its 0: UTF-16,
/// or one byte per character for the ANSI form of a function. At most 4 KB.
fn answer_bytes(t: &str, ansi: bool) -> Vec<u8> {
    let number = t.strip_prefix('#').and_then(|v| if let Some(h) = v.strip_prefix("0x") { u32::from_str_radix(h, 16).ok() } else { v.parse::<i64>().ok().map(|v| v as u32) });
    let raw = t.strip_prefix("x:").map(|h| { let h: String = h.chars().filter(|c| c.is_ascii_hexdigit()).collect(); (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect::<Vec<u8>>() });
    let mut b: Vec<u8> = match (raw, number) { (Some(r), _) => r, (None, Some(v)) => v.to_le_bytes().to_vec(), (None, None) if ansi => t.chars().map(|c| if (c as u32) < 0x100 { c as u8 } else { b'?' }).chain([0]).collect(),
        (None, None) => t.encode_utf16().chain([0]).flat_map(|c| c.to_le_bytes()).collect() };
    b.truncate(0x1000);
    b
}

fn write_answer(mem: &mut GuestMemoryManager, a: &UserAnswer, args: &[u64]) {
    for (n, off, t) in &a.text {
        mem.write_gva(args[n - 1] + *off as u64, &answer_bytes(t, is_ansi(&a.entry)));
    }
}

/// "dll!GetComputerNameA:2=...": the ANSI form of a function ends with an A behind a small letter or a digit.
fn is_ansi(entry: &str) -> bool {
    let name = entry.split([':', '@']).next().unwrap_or("").as_bytes();
    name.len() > 1 && name[name.len() - 1] == b'A' && (name[name.len() - 2].is_ascii_lowercase() || name[name.len() - 2].is_ascii_digit())
}

/// What to do with the vCPU after a fetch fault.
pub enum Fetch {
    NotMine,
    /// Return from the fault, the instruction runs now.
    Again,
    /// The registers are set, the fault does not return.
    Moved,
    /// 64-bit: as `Again`, but the program is about to end its thread.
    ThreadEnds,
}

/// The function with which a thread ends itself, and the number of the argument with its exit code.
pub fn ends_thread(name: &str) -> Option<usize> {
    match name.rsplit('!').next()? {
        "RtlExitUserThread" | "ExitThread" => Some(0),
        "FreeLibraryAndExitThread" => Some(1), // from _endthreadex
        _ => None,
    }
}

struct Pending {
    back: u32,
    esp: u32,
    name: String,
    shown: Vec<String>,
    args: Vec<u32>,
    logged: bool,
}

pub struct ApiTrace {
    pub names: HashMap<u32, String>,
    dlls: Vec<(u64, u64, String)>,
    image: (u64, u64),
    text: (u64, u64),
    /// kernel32!Sleep
    sleep: u32,
    /// ntdll!NtTerminateThread
    end_thread: u32,
    pending: Vec<Pending>,
    seen: HashMap<(u32, String), u32>,
    /// Stack pointer of a call answered by `window.rs` -> number of arguments, value.
    answers: HashMap<u64, (u32, u32)>,
    /// The DLLs are executable, not the program.
    pub in_dll: bool,
    /// The virtualized functions that run now.
    pub protected: crate::protected::Stack,
    /// Buffers that calls have filled with input, for `--watch`: address, length, name.
    pub inputs: Vec<(u64, u64, String)>,
    pub lines: Vec<String>,
}

fn u32_at(mem: &GuestMemoryManager, a: u64) -> u32 {
    let mut b = [0u8; 4];
    if mem.read_gva(a, &mut b) { u32::from_le_bytes(b) } else { 0 }
}

/// The value, and the text it points to if there is one.
fn show(mem: &GuestMemoryManager, v: u32) -> String {
    let mut b = Vec::new();
    let mut byte = [0u8; 1];
    while v >= 0x1_0000 && b.len() < 400 && mem.read_gva(v as u64 + b.len() as u64, &mut byte) {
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

impl ApiTrace {
    /// Call it while the program is about to run. None = the program shares a 2 MB block with a DLL or the tool's own memory.
    pub fn start(mem: &mut GuestMemoryManager, peb: u64, image: (u64, u64), text: (u64, u64)) -> Option<Self> {
        let mut dlls = Vec::new();
        for (name, base) in parse_peb32_modules(mem, peb) {
            let size = loader::guest_image_size(mem, base as u64);
            // The first block holds the tool's own exception code. Windows can put the helper's notepad.exe there.
            if base as u64 != image.0 && size != 0 && base as u64 >= LARGE_PAGE {
                dlls.push((base as u64, size, name));
            }
        }
        let block = |a: u64| a / LARGE_PAGE;
        if block(image.0) == 0 || dlls.iter().any(|d| block(d.0) <= block(image.0 + image.1 - 1) && block(image.0) <= block(d.0 + d.1 - 1)) {
            return None;
        }
        let names = loader::export_names(mem, peb);
        let find = |f: &str| names.iter().find(|n| n.1 == f).map(|n| *n.0).unwrap_or(0);
        let (sleep, end_thread) = (find("kernel32.dll!Sleep"), find("ntdll.dll!NtTerminateThread"));
        let mut t = Self { sleep, end_thread, names, dlls, image, text, pending: Vec::new(), seen: HashMap::new(), answers: HashMap::new(), in_dll: false, protected: Default::default(), inputs: Vec::new(), lines: Vec::new() };
        t.allow(mem, true);
        Some(t)
    }

    /// Name of the DLL function at this address.
    pub fn name_at(&self, a: u64) -> Option<String> {
        self.names.get(&(a as u32)).cloned()
    }

    /// The DLL at this address, or whose 2 MB blocks hold it (see x64/api_trace.rs).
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
    fn callers(&self, mem: &GuestMemoryManager, esp: u64) -> Vec<String> {
        let mut out = Vec::new();
        for i in 0..0x200u64 {
            let v = u32_at(mem, esp + i * 4) as u64;
            if v <= self.text.0 + 6 || v >= self.text.1 {
                continue;
            }
            let mut b = [0u8; 6];
            mem.read_gva(v - 6, &mut b);
            if b[1] == 0xE8 || (b[0] == 0xFF && b[1] == 0x15) || (b[4] == 0xFF && b[5] & 0xF8 == 0xD0) || (b[3] == 0xFF && b[4] & 0xF8 == 0x50) {
                out.push(format!("{:#x}", v));
                if out.len() == 5 {
                    break;
                }
            }
        }
        out
    }

    /// An instruction fetch faulted. Handles changes between program and DLL.
    pub fn on_fetch(&mut self, vcpu: &Vcpu, mem: &mut GuestMemoryManager, rip: u64, rsp: u64, switched_to: Option<u64>) -> Fetch {
        let (rip, esp) = (rip & 0xFFFF_FFFF, rsp & 0xFFFF_FFFF);
        if rip == ANSWER_READY {
            let Some((count, value)) = self.answers.remove(&esp) else { return Fetch::NotMine };
            return self.finish(vcpu, mem, esp, count, value);
        }
        let in_image = rip >= self.image.0 && rip < self.image.0 + self.image.1;
        if switched_to == Some(rip) && !in_image {
            // another thread got its turn, that is no call
        } else if in_image {
            let mut v = unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() };
            let _ = vcpu.get_registers(&[WHvX64RegisterRax], std::slice::from_mut(&mut v));
            let eax = unsafe { v.Reg64 } as u32;
            match self.pending.iter().rposition(|p| p.back as u64 == rip && esp > p.esp as u64 && esp - (p.esp as u64) < STACK_SPAN as u64) {
                Some(i) => {
                    let p = self.pending.remove(i);
                    // calls of the same stack that never returned (exceptions, longjmp)
                    self.pending.retain(|q| q.esp > p.esp || p.esp - q.esp > STACK_SPAN);
                    if let Some((at, n)) = crate::watch::filled(mem, &p.name, &p.args.iter().map(|a| *a as u64).collect::<Vec<_>>(), eax as u64, false) {
                        let name = p.name.rsplit('!').next().unwrap_or("");
                        // bytecode decrypts texts into heap blocks
                        let own = (p.back as u64) < self.text.0 || (p.back as u64) >= self.text.1;
                        if !name.contains("Alloc") { self.inputs.push((at, n, format!("input from {}", name))); }
                        else if own && n <= 0x1000 { self.inputs.push((at, n, "heap block".into())); }
                    }
                    if p.logged {
                        let filled: Vec<String> = p.args.iter().enumerate().map(|(n, a)| (n, show(mem, *a)))
                            .filter(|(n, s)| *s != p.shown[*n] && s.contains('"')).map(|(n, s)| format!("arg{} now {}", n + 1, s)).collect();
                        let error = needs::error_column(&p.name, eax as u64, u32_at(mem, teb32(vcpu) + 0x34)); // TEB32.LastErrorValue
                        self.log(format!("ret\t{:#x}\t{}\t{}\t{}{}", p.back, p.name, show(mem, eax), filled.join(", "), error));
                    }
                }
                None => self.log(format!("enter\t{:#x}\t\t\t", rip)),
            }
        } else {
            let Some((base, dll, inside)) = self.dll_at(rip).filter(|d| d.2 || !self.in_dll) else { return Fetch::NotMine };
            let name = self.names.get(&(rip as u32)).cloned().unwrap_or_else(|| if inside { format!("{}+{:#x}", dll, rip - base) } else { format!("memory next to {} ({:#x})", dll, rip) });
            let back = u32_at(mem, esp);
            self.protected.on_dll_call(back as u64, &mut self.lines);
            let args: Vec<u32> = (0..ARGUMENTS as u64).map(|i| u32_at(mem, esp + 4 + 4 * i)).collect();
            let shown: Vec<String> = args.iter().map(|a| show(mem, *a)).collect();
            if name.ends_with("!RtlFreeHeap") || name.ends_with("!HeapFree") { self.inputs.push((args[2] as u64, 0, String::new())); }
            let times = self.seen.entry((back, name.clone())).or_insert(0);
            *times += 1;
            let logged = *times <= if name.contains("!Sleep") { 3 } else { 500 };
            if logged {
                self.log(format!("call\t{:#x}\t{}\t{}\t{}", back, name, shown.join(", "), self.whose(mem, esp)));
            }
            if logged && name.ends_with("!CreateServiceW") {
                // arguments 7 to 13: ErrorControl, BinaryPathName, LoadOrderGroup, TagId, Dependencies, ServiceStartName, Password
                let f: Vec<String> = (6..13u64).map(|i| show(mem, u32_at(mem, esp + 4 + 4 * i))).collect();
                self.log(format!("info\t{:#x}\t{}\terror_control={} binary={} group={} tag={} dependencies={} account={}\t", back, name, f[0], f[1], f[2], f[3], f[4], f[5]));
            }
            if logged && name.contains("!ShellExecuteEx") {
                // SHELLEXECUTEINFO: cbSize, fMask, hwnd, lpVerb, lpFile, lpParameters, lpDirectory, nShow
                let wide = |a: u32| { let mut v = Vec::new(); let mut b = [0u8; 2]; while a != 0 && v.len() < 400 && mem.read_gva(a as u64 + 2 * v.len() as u64, &mut b) && b != [0, 0] { v.push(u16::from_le_bytes(b)); } format!("{:#x} L\"{}\"", a, String::from_utf16_lossy(&v).escape_debug()) };
                let f: Vec<String> = (3..8u64).map(|i| u32_at(mem, args[0] as u64 + 4 * i)).enumerate().map(|(k, v)| if k < 4 { wide(v) } else { format!("{}", v) }).collect();
                self.log(format!("info\t{:#x}\t{}\tverb={} file={} parameters={} directory={} show={}\t", back, name, f[0], f[1], f[2], f[3], f[4]));
            }
            if let Some(code) = ends_thread(&name).filter(|_| self.end_thread != 0) {
                // without telling the DLLs, see threads.rs: NtTerminateThread(0, code)
                let _ = mem.write_gva(esp + 4, &0u32.to_le_bytes()) && mem.write_gva(esp + 8, &args[code].to_le_bytes());
                self.allow(mem, false);
                flush(vcpu);
                exception::enter_user(vcpu, self.end_thread as u64, esp, 0x202);
                return Fetch::Moved;
            }
            let mut answer = user_answer(mem, &name, &args).map(|(c, v)| (c, Answer::Value(v)));
            if answer.is_none() {
                let wide: Vec<u64> = args.iter().map(|a| *a as u64).collect();
                if let Some(r) = network::answer(mem, &network::Call { name: &name, wide: false, sp: esp, args: &wide }) {
                    if let Some(e) = r.error {
                        // TEB32.LastErrorValue, which WSAGetLastError reads
                        mem.write_gva(teb32(vcpu) + 0x34, &e.to_le_bytes());
                    }
                    answer = Some((r.count, if r.wait { Answer::Wait(r.value as u32) } else { Answer::Value(r.value as u32) }));
                }
            }
            let answer = answer.or_else(|| window::answer(&name));
            self.pending.push(Pending { back, esp: esp as u32, name, shown, args: args.clone(), logged });
            if let Some((count, answer)) = answer {
                let (function, list, value) = match answer {
                    Answer::Value(v) => return self.finish(vcpu, mem, esp, count, v),
                    Answer::Dialog { procedure, parameter, value } =>
                        (args[procedure], vec![window::WINDOW, 0x110, window::WINDOW, args[parameter]], value),
                    Answer::Message => {
                        mem.write_gva(args[0] as u64, &[0u8; 28]);
                        (self.sleep, vec![1], 1)
                    }
                    Answer::Wait(v) => (self.sleep, vec![1], v),
                };
                if function == 0 {
                    return self.finish(vcpu, mem, esp, count, value);
                }
                self.answers.insert(esp, (count, value));
                let mut at = esp;
                for v in list.iter().rev().chain([&(ANSWER_READY as u32)]) {
                    at -= 4;
                    mem.write_gva(at, &v.to_le_bytes());
                }
                self.allow(mem, function as u64 >= self.image.0 && (function as u64) < self.image.0 + self.image.1);
                flush(vcpu);
                exception::enter_user(vcpu, function as u64, at, 0x202);
                return Fetch::Moved;
            }
        }
        self.allow(mem, in_image);
        flush(vcpu);
        Fetch::Again
    }

    /// Return from the call whose return address is at `esp`.
    fn finish(&mut self, vcpu: &Vcpu, mem: &mut GuestMemoryManager, esp: u64, count: u32, value: u32) -> Fetch {
        let back = u32_at(mem, esp) as u64;
        crate::x64::exception::set64(vcpu, WHvX64RegisterRax, value as u64);
        // the program must not be executable yet, so that the return is logged
        self.allow(mem, false);
        flush(vcpu);
        exception::enter_user(vcpu, back, esp + 4 + 4 * count as u64, 0x202);
        Fetch::Moved
    }

    fn log(&mut self, line: String) {
        if self.lines.len() < MAX_LINES {
            self.lines.push(line);
        }
    }
}

/// Base of FS: the 32-bit TEB of the running thread.
fn teb32(vcpu: &Vcpu) -> u64 {
    let mut v = unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() };
    let _ = vcpu.get_registers(&[WHvX64RegisterFs], std::slice::from_mut(&mut v));
    unsafe { v.Segment.Base }
}

/// Writing CR3 drops the address translations the CPU has cached.
pub fn flush(vcpu: &Vcpu) {
    let mut v = unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() };
    if vcpu.get_registers(&[WHvX64RegisterCr3], std::slice::from_mut(&mut v)).is_ok() {
        let _ = vcpu.set_registers(&[WHvX64RegisterCr3], &[v]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_for_ansi_functions_are_plain_text() {
        assert!(is_ansi("kernel32.dll!GetComputerNameA:2=1&1:MAZE") && is_ansi("a.dll!RegQueryValueExA@1:6=0"));
        assert!(!is_ansi("kernel32.dll!GetComputerNameW:2=1") && !is_ansi("ntdll.dll!NTA:1=0"));
        assert_eq!(answer_bytes("ab", true), b"ab\0");
        assert_eq!(answer_bytes("ab", false), b"a\0b\0\0\0");
        assert_eq!(answer_bytes("#0x1", true), [1, 0, 0, 0]);
    }

    #[test]
    fn shows_text_behind_pointers() {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x10_0000, 0x1000, None, 2);
        mem.write_gva(0x10_0010, b"abc\0");
        mem.write_gva(0x10_0020, b"x\0y\0z\0\0\0");
        mem.write_gva(0x10_0030, &[1, 2, 3, 0]);
        assert_eq!(show(&mem, 0x10_0010), "0x100010 \"abc\"");
        assert_eq!(show(&mem, 0x10_0020), "0x100020 L\"xyz\"");
        assert_eq!(show(&mem, 0x10_0030), "0x100030");
        assert_eq!(show(&mem, 5), "0x5");
        assert_eq!(show(&mem, 0x90_0000), "0x900000");
    }

    fn list(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn answers_are_read() {
        let m = parse_answers(&list(&[
            "advapi32.dll!OpenSCManagerW:3=0x5c0001",
            "shell32.dll!SHGetFolderPathW:5?2:0x802b=0&5:C:\\Program Files (x86)\\Common Files",
            "Advapi32.dll!QueryServiceStatus:2=1&2+4:#4",
            "kernel32.dll!CreateFileW@2:7=-1!2",
        ])).unwrap();
        let a = &m["advapi32.dll!openscmanagerw"][0];
        assert_eq!((a.arguments, a.value, a.when, a.error, a.times), (3, 0x5c0001, None, None, None));
        let a = &m["shell32.dll!shgetfolderpathw"][0];
        assert_eq!((a.arguments, a.when), (5, Some((2, 0x802b))));
        assert_eq!(a.text, vec![(5, 0, "C:\\Program Files (x86)\\Common Files".to_string())]);
        let a = &m["advapi32.dll!queryservicestatus"][0];
        assert_eq!(a.text, vec![(2, 4, "#4".to_string())]);
        let a = &m["kernel32.dll!createfilew"][0];
        assert_eq!((a.value, a.error, a.times), (0xFFFF_FFFF, Some(2), Some(2)));
    }

    #[test]
    fn wrong_answers_are_refused() {
        for e in ["kernel32.dll!Sleep=1", "Sleep:1=1", "a.dll!b:1?7:1=0", "a.dll!b:x=1", "a.dll!b:1", "a.dll!b:1=1&9:x", "a.dll!b:1=1&2", "a.dll!b@x:1=1"] {
            assert!(parse_answers(&list(&[e])).is_err(), "{}", e);
        }
    }

    #[test]
    fn answer_is_picked_by_condition_and_count() {
        let m = parse_answers(&list(&["a.dll!F@1:2?1:5=7", "a.dll!F:2?1:5=8", "a.dll!F:2=9"])).unwrap();
        // the name is not case sensitive; the first fitting entry wins until it is used up
        assert_eq!(pick(&m, "A.DLL!f", &[5, 0]).map(|a| a.value), Some(7));
        assert_eq!(pick(&m, "a.dll!F", &[5, 0]).map(|a| a.value), Some(8));
        assert_eq!(pick(&m, "a.dll!F", &[6, 0]).map(|a| a.value), Some(9));
        assert!(pick(&m, "a.dll!G", &[5, 0]).is_none());
        // a 32-bit condition also fits a 64-bit argument with the same low half only if the high half is 0
        let m = parse_answers(&list(&["a.dll!F:1?1:0x802b=1"])).unwrap();
        assert!(pick(&m, "a.dll!F", &[0x802b]).is_some());
        assert!(pick(&m, "a.dll!F", &[0x1_0000_802b]).is_none());
    }

    #[test]
    fn answer_writes_numbers_bytes_and_text() {
        assert_eq!(answer_bytes("#4", false), vec![4, 0, 0, 0]);
        assert_eq!(answer_bytes("#0x10000", false), vec![0, 0, 1, 0]);
        assert_eq!(answer_bytes("x:01 ff-20", false), vec![1, 0xFF, 0x20]);
        assert_eq!(answer_bytes("ab", false), vec![b'a', 0, b'b', 0, 0, 0]);
        assert_eq!(answer_bytes(&"y".repeat(5000), false).len(), 0x1000);
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x10_0000, 0x1000, None, 2);
        let m = parse_answers(&list(&["a.dll!F:2=1&2+4:#7&1:hi"])).unwrap();
        let a = pick(&m, "a.dll!F", &[0x10_0100, 0x10_0200]).unwrap();
        write_answer(&mut mem, a, &[0x10_0100, 0x10_0200]);
        let mut b = [0u8; 8];
        mem.read_gva(0x10_0200, &mut b);
        assert_eq!(b, [0, 0, 0, 0, 7, 0, 0, 0]);
        mem.read_gva(0x10_0100, &mut b[..6]);
        assert_eq!(&b[..6], &[b'h', 0, b'i', 0, 0, 0]);
    }
}
