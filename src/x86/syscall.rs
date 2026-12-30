//! System calls of 32-bit programs.
//!
//! The answers are those of the 64-bit handler (`x64/syscall.rs`). Arguments are 4 bytes each and every pointer,
//! handle and size in a structure is 4 bytes, so nothing here may write 8 bytes where the program has room for 4.
//! Call numbers and argument order were checked against SysWOW64 ntdll 10.0.26100, structure sizes and length rules
//! against the answers a 32-bit process gets on that build.
//!
//! Nothing the guest supplies reaches the host. Names are compared and logged. The only files read are the target
//! (already in memory) and the DLLs of the fixed list in `layout::VIEWS`, from SysWOW64.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::x64::syscall::{
    host_query_system_information, VadEntry, MEM_COMMIT, MEM_FREE, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEM_RELEASE,
    MEM_RESERVE, STATUS_BUFFER_TOO_SMALL, STATUS_CONFLICTING_ADDRESSES, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_PORT_NOT_SET, STATUS_SUCCESS,
};
use crate::x64::syscall::SyscallHandler;
use crate::hypervisor::paging::PAGE_WRITABLE;
use crate::hypervisor::GuestMemoryManager;
use crate::wrong;
use crate::x86::layout::{OWN_FILE, USER_SPACE_END, VIEWS};

const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
const STATUS_PARTIAL_COPY: u32 = 0x8000_000D;
const STATUS_END_OF_FILE: u32 = 0xC000_0011;
const STATUS_NO_MEMORY: u32 = 0xC000_0017;

const CURRENT_PROCESS: u32 = 0xFFFF_FFFF;
/// IOCTL_CONDRV_ISSUE_USER_IO
pub const CONSOLE_REQUEST: u32 = 0x50_0016;
const PAGE: u64 = 0x1000;
const GRANULARITY: u64 = 0x1_0000;

/// Handles, the same values as in the 64-bit handler.
const OWN_FILE_HANDLE: u32 = 0xba5e_0001;
const OWN_FILE_SECTION: u32 = 0xcafe_0000;
const NTDLL_SECTION: u32 = 0xcafe_0001;
/// ntdll.dll opened as a file. (`OWN_FILE_HANDLE` takes the place it would have in the numbering of the others.)
const NTDLL_FILE_HANDLE: u32 = 0xba5e_0010;
const ANON_SECTION: u32 = 0xcafe_1001;
const VIRTUAL_FILE: u32 = 0xf11e_0000;
/// Files read from the folder given with --files.
const INPUT_FILE: u32 = 0xf12e_0000;

/// Folder whose files the guest may read (--files). Only read, never written.
static INPUT_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Let the guest read the files of dir: a path the guest opens is looked up by its longest ending that exists there.
pub fn set_input_dir(dir: std::path::PathBuf) {
    let _ = INPUT_DIR.set(dir);
}

/// The host file (or folder) for a guest path, from the folder of --files. \??\C:\any\where\MyApp\Text\en.ini
/// finds <folder>\MyApp\Text\en.ini, and if that is missing <folder>\Text\en.ini, then <folder>\en.ini.
pub fn find_input(name: &str) -> Option<std::path::PathBuf> {
    find_in(INPUT_DIR.get()?, name)
}

/// Set at the entry point with --run-original. Before it, the protector's questions about files are all answered with
/// yes. The program itself gets an honest answer.
pub static PROGRAM_RUNS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn program_runs() -> bool {
    PROGRAM_RUNS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Handles for what a console program prints. They are set at the entry point.
pub const STDOUT: u32 = 0x7E00_0F04;
pub const STDERR: u32 = 0x7E00_0F08;
static PRINTED: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

/// Keep what the program writes to its standard output or error.
pub fn print(handle: u64, data: &[u8]) {
    if handle == STDOUT as u64 || handle == STDERR as u64 {
        if let Ok(mut p) = PRINTED.lock() {
            let room = 0x4_0000usize.saturating_sub(p.len());
            p.extend(&data[..data.len().min(room)]);
        }
    }
}

pub fn printed() -> String {
    PRINTED.lock().map(|p| String::from_utf8_lossy(&p).into_owned()).unwrap_or_default()
}

/// Give a console program its output handles, in the process parameters of its PEB.
pub fn set_output(mem: &mut GuestMemoryManager, peb: u64, wide: bool) {
    let mut b = [0u8; 8];
    if wide {
        if mem.read_gva(peb + 0x20, &mut b) {
            let p = u64::from_le_bytes(b);
            let _ = mem.write_gva(p + 0x28, &(STDOUT as u64).to_le_bytes()) && mem.write_gva(p + 0x30, &(STDERR as u64).to_le_bytes());
        }
    } else {
        let p = get32(mem, peb + 0x10);
        put32(mem, p + 0x1C, STDOUT);
        put32(mem, p + 0x20, STDERR);
    }
}

/// File name of the target, in lower case.
static OWN_NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_own_name(name: &str) {
    let _ = OWN_NAME.set(name.to_lowercase());
}

/// True if opening this .exe, .dll or .sys gives the target itself. The protector always means itself; the program can
/// ask for others too, and those are not in the guest.
pub fn is_own_file(name: &str) -> bool {
    let lower = name.to_lowercase();
    let last = lower.rsplit(['\\', '/']).next().unwrap_or("");
    if program_runs() {
        OWN_NAME.get().is_some_and(|n| n == last)
    } else {
        ["notepad", ".exe", ".dll", ".sys"].iter().any(|e| lower.contains(e))
    }
}

/// File attributes of a path as the program sees it. None = there is no such file.
pub fn attributes_of(name: &str) -> Option<u32> {
    const DIRECTORY: u32 = 0x10;
    const ARCHIVE: u32 = 0x20;
    if let Some(p) = find_input(name) {
        return Some(if p.is_dir() { DIRECTORY } else { ARCHIVE });
    }
    if !program_runs() {
        return Some(ARCHIVE);
    }
    let lower = name.to_lowercase();
    let last = lower.rsplit(['\\', '/']).next().unwrap_or("");
    let system = lower.contains("\\windows\\") && (VIEWS.iter().any(|v| v.1 == last) || crate::bypasses::loader::is_safe_system_dll(last)
        || matches!(last, "ntdll.dll" | "explorer.exe" | "notepad.exe" | "cmd.exe" | "svchost.exe" | "rundll32.exe" | "regsvr32.exe"));
    if system || is_own_file(name) {
        return Some(ARCHIVE);
    }
    // folders every Windows has
    let parts: Vec<&str> = lower.split(['\\', '/']).filter(|p| !p.is_empty() && *p != "??" && !p.ends_with(':')).collect();
    let known = match parts.as_slice() {
        [] => true,
        [a] => matches!(*a, "windows" | "users" | "programdata" | "program files" | "program files (x86)"),
        ["windows", b] => matches!(*b, "system32" | "syswow64" | "temp" | "fonts"),
        _ => false,
    };
    known.then_some(DIRECTORY)
}

fn find_in(dir: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
    // A drive ("C:") is dropped. Any other part with ':' (for example "C:Windows", which a join would treat as a path of
    // its own, or "file:stream") and ".." are refused, so the result cannot leave the folder.
    let drive = |p: &str| p.len() == 2 && p.ends_with(':');
    let parts: Vec<&str> = name.split(['\\', '/']).filter(|p| !p.is_empty() && *p != "??" && *p != "." && !drive(p)).collect();
    if parts.iter().any(|p| *p == ".." || p.contains([':', '*', '?', '<', '>', '|', '"'])) {
        return None;
    }
    // links inside the folder must not lead out of it either
    let root = dir.canonicalize().ok()?;
    (0..parts.len()).filter_map(|i| parts[i..].iter().fold(root.clone(), |p, x| p.join(x)).canonicalize().ok()).find(|p| p.starts_with(&root))
}
const PRODUCT_OPTIONS_KEY: u32 = 0xa001;

/// Free ranges for allocations once `next_alloc_vaddr` reaches the emulator's own pages at 0x70000000. They lie
/// between the fixed addresses of `layout.rs`.
const ALLOC_END: u64 = 0x7000_0000;
const MORE_ALLOC: [(u64, u64); 3] = [(0x4800_0000, 0x5000_0000), (0x5F00_0000, 0x6000_0000), (0x1000_0000, 0x2F00_0000)];

pub struct Call32 {
    /// System call number without the WOW64 bits (low 16 bits of EAX).
    pub ssn: u32,
    /// Guest address of the first argument; argument n is the u32 at `args + 4 * n`.
    pub args: u64,
    /// 32-bit TEB of the calling thread.
    pub teb: u64,
}

#[derive(Default)]
struct State {
    /// File positions by handle, for reads without a ByteOffset.
    positions: HashMap<u32, u64>,
    /// SizeOfImage and file contents of the DLLs in `layout::VIEWS`.
    image_sizes: HashMap<&'static str, u64>,
    files: HashMap<&'static str, Rc<Vec<u8>>>,
    /// Contents of files opened from the folder of --files, by handle.
    inputs: HashMap<u32, Rc<Vec<u8>>>,
}

thread_local! {
    /// All system calls come from the one thread that runs the vCPU.
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn get32(mem: &GuestMemoryManager, a: u64) -> u32 {
    let mut b = [0u8; 4];
    if mem.read_gva(a, &mut b) { u32::from_le_bytes(b) } else { 0 }
}

/// Write to a pointer the program supplied; a null pointer is an output it does not want.
fn put(mem: &mut GuestMemoryManager, a: u32, data: &[u8]) {
    if a != 0 {
        mem.write_gva(a as u64, data);
    }
}

fn put32(mem: &mut GuestMemoryManager, a: u32, v: u32) {
    put(mem, a, &v.to_le_bytes());
}

fn set32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn page_up(v: u64) -> u64 {
    (v + PAGE - 1) & !(PAGE - 1)
}

fn arg(mem: &GuestMemoryManager, c: &Call32, n: u64) -> u32 {
    get32(mem, c.args + 4 * n)
}

/// The first N arguments.
fn args<const N: usize>(mem: &GuestMemoryManager, c: &Call32) -> [u32; N] {
    std::array::from_fn(|n| arg(mem, c, n as u64))
}

/// UNICODE_STRING { Length: u16, MaximumLength: u16, Buffer: u32 }
fn unicode_string(mem: &GuestMemoryManager, a: u32) -> String {
    let mut s = [0u8; 8];
    if a == 0 || !mem.read_gva(a as u64, &mut s) {
        return String::new();
    }
    let len = u16::from_le_bytes([s[0], s[1]]) as usize;
    let buf = u32::from_le_bytes(s[4..8].try_into().unwrap());
    let mut text = vec![0u8; len.min(2048)];
    if buf == 0 || !mem.read_gva(buf as u64, &mut text) {
        return String::new();
    }
    String::from_utf16_lossy(&text.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
}

/// ObjectName of OBJECT_ATTRIBUTES { Length, RootDirectory, ObjectName, Attributes, SecurityDescriptor, SecurityQos }
fn object_name(mem: &GuestMemoryManager, attributes: u32) -> String {
    if attributes == 0 { String::new() } else { unicode_string(mem, get32(mem, attributes as u64 + 8)) }
}

/// IO_STATUS_BLOCK { Status, Information }, 8 bytes
fn put_iosb(mem: &mut GuestMemoryManager, a: u32, status: u32, information: u32) {
    let mut b = [0u8; 8];
    set32(&mut b, 0, status);
    set32(&mut b, 4, information);
    put(mem, a, &b);
}

/// Fixed-size answer of a query call. Windows compares the length exactly and reports the right one on a mismatch.
fn answer(mem: &mut GuestMemoryManager, buf: u32, len: u32, ret: u32, data: &[u8]) -> u32 {
    put32(mem, ret, data.len() as u32);
    if len as usize != data.len() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    put(mem, buf, data);
    STATUS_SUCCESS
}

/// (process id, thread id) from the ClientId of the TEB32
fn client_id(mem: &GuestMemoryManager, teb: u64) -> (u32, u32) {
    (get32(mem, teb + 0x20), get32(mem, teb + 0x24))
}

fn peb(mem: &GuestMemoryManager, teb: u64) -> u32 {
    get32(mem, teb + 0x30)
}

fn view_of(section: u32) -> Option<(&'static str, u64)> {
    VIEWS.iter().find(|v| v.0 == section as u64).map(|v| (v.1, v.2))
}

fn view_size(dll: &'static str) -> u64 {
    if let Some(n) = STATE.with(|s| s.borrow().image_sizes.get(dll).copied()) {
        return n;
    }
    let n = crate::x86::loader::image_size(dll) as u64;
    STATE.with(|s| s.borrow_mut().image_sizes.insert(dll, n));
    n
}

/// Section handle of the DLL a path names. "ole32" must not match "oleaut32", so the whole file name is compared.
fn section_of_name(name: &str) -> Option<u32> {
    let file = name.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase();
    VIEWS.iter().find(|v| v.1 == file).map(|v| v.0 as u32)
}

fn section_of_file(handle: u32) -> Option<u32> {
    match handle {
        OWN_FILE_HANDLE => Some(OWN_FILE_SECTION),
        NTDLL_FILE_HANDLE => Some(NTDLL_SECTION),
        _ => Some(handle.wrapping_sub(0xba5e_0000).wrapping_add(OWN_FILE_SECTION))
            .filter(|s| *s != NTDLL_SECTION && view_of(*s).is_some()),
    }
}

/// Contents behind a file handle: the target, a DLL of the fixed list, or nothing for a file the program created.
fn file_data(h: &SyscallHandler, handle: u32) -> Option<FileData<'_>> {
    if handle == OWN_FILE_HANDLE {
        return Some(FileData::Target(&h.target_bytes));
    }
    if handle > VIRTUAL_FILE && handle <= VIRTUAL_FILE + h.next_virtual_file {
        return Some(FileData::Target(&[]));
    }
    if let Some(d) = STATE.with(|s| s.borrow().inputs.get(&handle).cloned()) {
        return Some(FileData::Dll(d));
    }
    let (dll, _) = view_of(section_of_file(handle)?)?;
    let cached = STATE.with(|s| s.borrow().files.get(dll).cloned());
    let data = cached.unwrap_or_else(|| {
        let d = Rc::new(std::fs::read(crate::system::syswow64(dll)).unwrap_or_default());
        STATE.with(|s| s.borrow_mut().files.insert(dll, d.clone()));
        d
    });
    Some(FileData::Dll(data))
}

enum FileData<'a> {
    Target(&'a [u8]),
    Dll(Rc<Vec<u8>>),
}

impl FileData<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            FileData::Target(b) => b,
            FileData::Dll(b) => b,
        }
    }
}

// ---- address space ----

/// MEMORY_BASIC_INFORMATION as the fields of a region that starts at `page`.
struct Region {
    alloc_base: u64,
    alloc_protect: u32,
    size: u64,
    state: u32,
    protect: u32,
    mem_type: u32,
}

/// The run of equal pages from `page` on, inside one allocation.
fn region_at(h: &SyscallHandler, mem: &GuestMemoryManager, page: u64) -> Region {
    // An entry added later can start inside an older one (NtProtectVirtualMemory does that), so stop at every start.
    let piece_end = |e: &VadEntry, at: u64| (e.base + e.size).min(h.vad_next_start(at));
    if let Some(e) = h.vad_find(page) {
        let mut end = piece_end(&e, page);
        while let Some(n) = h.vad_find(end) {
            if (n.alloc_base, n.protect, n.state, n.mem_type) != (e.alloc_base, e.protect, e.state, e.mem_type) {
                break;
            }
            end = piece_end(&n, end);
        }
        let protect = if e.state == MEM_COMMIT { e.protect } else { 0 };
        return Region { alloc_base: e.alloc_base, alloc_protect: e.alloc_protect, size: end - page, state: e.state,
            protect, mem_type: e.mem_type };
    }
    if mem.translate_gva(page).is_some() && !was_allocated(h, page) {
        // mapped by the emulator but not described (its own helper pages): one committed private page
        return Region { alloc_base: page, alloc_protect: 0x04, size: PAGE, state: MEM_COMMIT, protect: 0x04, mem_type: MEM_PRIVATE };
    }
    let size = h.vad_next_start(page).min(USER_SPACE_END).saturating_sub(page).max(PAGE);
    Region { alloc_base: 0, alloc_protect: 0, size, state: MEM_FREE, protect: 0x01, mem_type: 0 }
}

/// Handed out by NtAllocateVirtualMemory before. Its pages stay mapped after a release.
fn was_allocated(h: &SyscallHandler, page: u64) -> bool {
    h.alloc_log.iter().any(|(b, s)| page >= *b && page < b + s)
}

fn is_free(h: &SyscallHandler, mem: &GuestMemoryManager, base: u64, size: u64) -> bool {
    base >= GRANULARITY && base + size <= USER_SPACE_END && h.vad_overlaps(base, size).is_none()
        && (base..base + size).step_by(PAGE as usize).all(|p| mem.translate_gva(p).is_none() || was_allocated(h, p))
}

/// Address for `size` bytes, at `next_alloc_vaddr` or in the next gap that is large enough.
fn find_free(h: &mut SyscallHandler, mem: &GuestMemoryManager, size: u64) -> Option<u64> {
    let first = (h.next_alloc_vaddr, ALLOC_END);
    for (i, (from, to)) in std::iter::once(first).chain(MORE_ALLOC).enumerate() {
        let mut base = (from + GRANULARITY - 1) & !(GRANULARITY - 1);
        while base + size <= to {
            if is_free(h, mem, base, size) {
                if i == 0 {
                    h.next_alloc_vaddr = base + ((size + GRANULARITY - 1) & !(GRANULARITY - 1));
                }
                return Some(base);
            }
            // behind the region that is in the way, or one step on when it is a page without a description
            let next = h.vad_overlaps(base, size).map(|e| e.base + e.size).unwrap_or(0).max(base + GRANULARITY);
            base = (next + GRANULARITY - 1) & !(GRANULARITY - 1);
        }
    }
    None
}

/// Enough guest memory for `size` more bytes and their page tables?
fn has_memory(mem: &GuestMemoryManager, size: u64) -> bool {
    mem.next_alloc_gpa + size + size / 256 + 0x1_0000 <= mem.size() as u64
}

/// Map the pages that are not committed yet, filled with zeros. Committed ones keep their contents.
fn commit_pages(h: &SyscallHandler, mem: &mut GuestMemoryManager, base: u64, size: u64) {
    for p in (base..base + size).step_by(PAGE as usize) {
        if h.vad_find(p).map(|e| e.state == MEM_COMMIT).unwrap_or(false) {
            continue;
        }
        if mem.translate_gva(p).is_some() {
            mem.write_gva(p, &[0u8; PAGE as usize]);
        } else {
            mem.ensure_virtual_memory(p, PAGE as usize, PAGE_WRITABLE);
        }
    }
}

/// NtAllocateVirtualMemory(Process, *Base, ZeroBits, *Size, Type, Protect)
fn allocate(h: &mut SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [_process, p_base, _zero_bits, p_size, kind, protect] = args(mem, c);
    if p_base == 0 || p_size == 0 {
        return STATUS_ACCESS_VIOLATION;
    }
    let (want, bytes) = (get32(mem, p_base as u64) as u64, get32(mem, p_size as u64) as u64);
    if bytes == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let protect = if protect == 0 { 0x04 } else { protect };
    let reserve = kind & MEM_RESERVE != 0 || want == 0;
    let state = if kind & MEM_COMMIT != 0 || kind == 0 { MEM_COMMIT } else { MEM_RESERVE };
    let end = page_up(want + bytes);
    let (base, size) = if want == 0 {
        let size = page_up(bytes);
        match find_free(h, mem, size) {
            Some(b) => (b, size),
            None => {
                eprintln!("[Syscall 0x18] NtAllocateVirtualMemory({:#x} bytes): no free addresses -> STATUS_NO_MEMORY", size);
                return STATUS_NO_MEMORY;
            }
        }
    } else {
        let b = if reserve { want & !(GRANULARITY - 1) } else { want & !(PAGE - 1) };
        (b, end - b)
    };
    let mut alloc = (base, protect);
    if want != 0 && reserve {
        if !is_free(h, mem, base, size) {
            eprintln!("[Syscall 0x18] NtAllocateVirtualMemory reserve at {:#x}+{:#x}: not free -> STATUS_CONFLICTING_ADDRESSES", base, size);
            return STATUS_CONFLICTING_ADDRESSES;
        }
    } else if want != 0 {
        match h.vad_find(base) {
            // the whole range has to lie in one allocation
            Some(e) if e.mem_type == MEM_PRIVATE && (base..base + size).step_by(PAGE as usize)
                .all(|p| h.vad_find(p).map(|n| n.alloc_base) == Some(e.alloc_base)) => alloc = (e.alloc_base, e.alloc_protect),
            // A section made with SEC_RESERVE is committed through its view (CreateToolhelp32Snapshot does that). Its pages are
            // all there from the start.
            Some(e) if e.mem_type == MEM_MAPPED && state == MEM_COMMIT && base + size <= e.base + e.size
                && h.anon_section_views.iter().any(|v| v.1 == e.alloc_base) => {
                put32(mem, p_base, base as u32);
                put32(mem, p_size, size as u32);
                eprintln!("[Syscall 0x18] NtAllocateVirtualMemory commit at {:#x}+{:#x} in a view of a section", base, size);
                return STATUS_SUCCESS;
            }
            Some(e) => {
                eprintln!("[Syscall 0x18] NtAllocateVirtualMemory commit at {:#x} inside {:#x} type {:#x} -> STATUS_CONFLICTING_ADDRESSES", base, e.base, e.mem_type);
                return STATUS_CONFLICTING_ADDRESSES;
            }
            None if is_free(h, mem, base, size) => {
                eprintln!("[Syscall 0x18] NtAllocateVirtualMemory commit at {:#x} without reservation -> treated as reserve+commit", base);
            }
            None => return STATUS_CONFLICTING_ADDRESSES,
        }
    }
    if state == MEM_COMMIT {
        if !has_memory(mem, size) {
            eprintln!("[Syscall 0x18] NtAllocateVirtualMemory({:#x} bytes): guest memory is used up -> STATUS_NO_MEMORY", size);
            return STATUS_NO_MEMORY;
        }
        commit_pages(h, mem, base, size);
    }
    put32(mem, p_base, base as u32);
    put32(mem, p_size, size as u32);
    h.vad.push(VadEntry { base, size, alloc_base: alloc.0, alloc_protect: alloc.1, protect, state, mem_type: MEM_PRIVATE });
    h.alloc_log.push((base, size));
    eprintln!("[Syscall 0x18] NtAllocateVirtualMemory(req={:#x}, size={:#x}, type={:#x}, prot={:#x}) -> {:#x}+{:#x}",
        want, bytes, kind, protect, base, size);
    STATUS_SUCCESS
}

/// NtFreeVirtualMemory(Process, *Base, *Size, Type)
fn free(h: &mut SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [_process, p_base, p_size, kind] = args(mem, c);
    let base = get32(mem, p_base as u64) as u64 & !(PAGE - 1);
    let bytes = if p_size != 0 { get32(mem, p_size as u64) as u64 } else { 0 };
    let found = h.vad_find(base).filter(|e| e.mem_type == MEM_PRIVATE);
    let all = h.vad.iter().filter(|e| e.mem_type == MEM_PRIVATE && found.map(|f| f.alloc_base) == Some(e.alloc_base))
        .map(|e| e.base + e.size).max().unwrap_or(base);
    let size = if bytes == 0 { all.saturating_sub(base) } else { page_up(bytes) };
    if kind & MEM_RELEASE != 0 {
        let before = h.vad.len();
        h.vad.retain(|e| !(e.mem_type == MEM_PRIVATE && e.alloc_base == base));
        eprintln!("[Syscall 0x1E] NtFreeVirtualMemory(MEM_RELEASE {:#x}) -> {} region(s) released", base, before - h.vad.len());
    } else {
        if let Some(e) = found {
            h.vad.push(VadEntry { base, size: size.min(all - base), state: MEM_RESERVE, ..e });
        }
        eprintln!("[Syscall 0x1E] NtFreeVirtualMemory(decommit {:#x}+{:#x}, type {:#x})", base, size, kind);
    }
    if found.is_some() {
        put32(mem, p_base, base as u32);
        put32(mem, p_size, size as u32);
    }
    STATUS_SUCCESS
}

/// NtProtectVirtualMemory(Process, *Base, *Size, NewProtect, *OldProtect)
fn protect(h: &mut SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [_process, p_base, p_size, new, p_old] = args(mem, c);
    let (want, bytes) = (get32(mem, p_base as u64) as u64, get32(mem, p_size as u64) as u64);
    let base = want & !(PAGE - 1);
    let end = page_up(want + bytes.max(1));
    let old = h.vad_find(base).map(|e| e.protect).unwrap_or(0x40);
    let mut at = base;
    while let Some(e) = h.vad_find(at).filter(|_| at < end) {
        let stop = (e.base + e.size).min(h.vad_next_start(at)).min(end);
        h.vad.push(VadEntry { base: at, size: stop - at, protect: new, ..e });
        at = stop;
    }
    put32(mem, p_base, base as u32);
    put32(mem, p_size, (end - base) as u32);
    put32(mem, p_old, old);
    eprintln!("[Syscall 0x50] NtProtectVirtualMemory({:#x}+{:#x}, new={:#x}) old={:#x}", want, bytes, new, old);
    STATUS_SUCCESS
}

/// NtQueryVirtualMemory(Process, Address, Class, Buffer, Length, *ReturnLength)
fn query_memory(h: &SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [_process, address, class, buf, len, p_ret] = args(mem, c);
    if address as u64 >= USER_SPACE_END {
        return STATUS_INVALID_PARAMETER;
    }
    // 0 = MemoryBasicInformation, 8 = MemoryPrivilegedBasicInformation with the same layout
    if !matches!(class, 0 | 8) || buf == 0 {
        eprintln!("[Syscall 0x23] NtQueryVirtualMemory(addr={:#x}, class={}, buf={:#x}, len={:#x}): class not modelled -> STATUS_SUCCESS (buffer untouched)",
            address, class, buf, len);
        return STATUS_SUCCESS;
    }
    if len < 0x1C {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let page = address as u64 & !(PAGE - 1);
    let r = region_at(h, mem, page);
    let mut m = [0u8; 0x1C];
    for (i, v) in [page as u32, r.alloc_base as u32, r.alloc_protect, r.size as u32, r.state, r.protect, r.mem_type].into_iter().enumerate() {
        set32(&mut m, i * 4, v);
    }
    put(mem, buf, &m);
    put32(mem, p_ret, 0x1C);
    eprintln!("[Syscall 0x23] NtQueryVirtualMemory({:#x}) -> base={:#x} alloc={:#x} size={:#x} state={:#x} prot={:#x} type={:#x}",
        address, page, r.alloc_base, r.size, r.state, r.protect, r.mem_type);
    STATUS_SUCCESS
}

/// NtWriteVirtualMemory / NtReadVirtualMemory(Process, Address, Buffer, Size, *Done). Only the guest's own process
/// exists, copies stay inside guest memory.
fn copy_memory(mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let write = c.ssn == 0x3a;
    let [process, address, buffer, size, p_done] = args(mem, c);
    let name = if write { "NtWriteVirtualMemory" } else { "NtReadVirtualMemory" };
    if process != CURRENT_PROCESS {
        eprintln!("[Syscall {:#x}] {} on foreign process handle {:#x} -> STATUS_INVALID_HANDLE", c.ssn, name, process);
        return STATUS_INVALID_HANDLE;
    }
    if size > 0x1000_0000 {
        return STATUS_INVALID_PARAMETER;
    }
    let (from, to) = if write { (buffer, address) } else { (address, buffer) };
    let mut data = vec![0u8; size as usize];
    if !mem.read_gva(from as u64, &mut data) || !mem.write_gva(to as u64, &data) {
        put32(mem, p_done, 0);
        return STATUS_PARTIAL_COPY;
    }
    put32(mem, p_done, size);
    eprintln!("[Syscall {:#x}] {}(self, {:#x} -> {:#x}, {:#x} bytes) first bytes {:02x?}", c.ssn, name, from, to, size, &data[..data.len().min(16)]);
    STATUS_SUCCESS
}

// ---- files and sections ----

/// NtOpenFile(*Handle, Access, Attributes, *Iosb, Share, Options)
/// NtCreateFile(*Handle, Access, Attributes, *Iosb, *Size, FileAttributes, Share, Disposition, Options, *Ea, EaLength)
fn open_file(h: &mut SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let create = c.ssn == 0x55;
    let [p_handle, _access, attributes, p_iosb] = args(mem, c);
    let name = object_name(mem, attributes);
    eprintln!("[Syscall File Probe] SSN: {:#x}, Path: '{}'", c.ssn, name);
    let lower = name.to_lowercase();
    if lower.contains("titanhide") {
        return if wrong::is("titanhide") { STATUS_SUCCESS } else { STATUS_OBJECT_NAME_NOT_FOUND };
    }
    let dll = section_of_name(&lower);
    let (handle, information) = if dll == Some(NTDLL_SECTION) {
        (NTDLL_FILE_HANDLE, 1)
    } else if let Some(s) = dll {
        (s - OWN_FILE_SECTION + 0xba5e_0000, 1)
    } else if let Some(path) = find_input(&name) {
        let data = Rc::new(if path.is_file() { std::fs::read(&path).unwrap_or_default() } else { Vec::new() });
        let handle = STATE.with(|s| {
            let mut s = s.borrow_mut();
            let handle = INPUT_FILE + 1 + s.inputs.len() as u32;
            s.inputs.insert(handle, data.clone());
            handle
        });
        eprintln!("[Syscall {:#x}] '{}' -> {} from --files: {} ({} bytes), handle {:#x}", c.ssn, name,
            if path.is_dir() { "folder" } else { "file" }, path.display(), data.len(), handle);
        (handle, 1)
    } else if is_own_file(&lower) {
        (OWN_FILE_HANDLE, 1)
    } else {
        // A disposition that creates (FILE_SUPERSEDE 0, FILE_CREATE 2, FILE_OPEN_IF 3, FILE_OVERWRITE_IF 5) succeeds
        // on Windows, so hand out a virtual handle. Nothing is created on the host, reads of it find an empty file.
        let (disposition, options) = if create { (arg(mem, c, 7), arg(mem, c, 8)) } else { (1, 0) };
        if name.is_empty() || !matches!(disposition, 0 | 2 | 3 | 5) {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        h.next_virtual_file += 1;
        let handle = VIRTUAL_FILE + h.next_virtual_file;
        eprintln!("[Syscall 0x55] NtCreateFile('{}', disposition={}) -> virtual {} {:#x} (nothing written to the host)",
            name, disposition, if options & 1 != 0 { "directory" } else { "file" }, handle);
        (handle, 2) // FILE_CREATED
    };
    STATE.with(|s| s.borrow_mut().positions.remove(&handle));
    put32(mem, p_handle, handle);
    put_iosb(mem, p_iosb, STATUS_SUCCESS, information);
    STATUS_SUCCESS
}

/// NtQueryAttributesFile(Attributes, *FILE_BASIC_INFORMATION)
fn query_attributes(mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [attributes, p_info] = args(mem, c);
    let name = object_name(mem, attributes);
    eprintln!("[Syscall 0x3D] NtQueryAttributesFile Path: '{}'", name);
    if name.to_lowercase().contains("titanhide") {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    let Some(attributes) = attributes_of(&name) else { return STATUS_OBJECT_NAME_NOT_FOUND };
    if p_info != 0 {
        put32(mem, p_info.wrapping_add(0x20), attributes);
    }
    STATUS_SUCCESS
}

/// NtReadFile(File, Event, Apc, ApcContext, *Iosb, Buffer, Length, *ByteOffset, *Key)
fn read_file(h: &SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [file, _event, _apc, _context, p_iosb, buf, len, p_offset] = args(mem, c);
    let Some(data) = file_data(h, file) else {
        eprintln!("[Syscall 0x06] NtReadFile on unknown handle {:#x} -> STATUS_INVALID_HANDLE", file);
        return STATUS_INVALID_HANDLE;
    };
    let mut o = [0u8; 8];
    let given = p_offset != 0 && mem.read_gva(p_offset as u64, &mut o);
    let position = STATE.with(|s| s.borrow().positions.get(&file).copied().unwrap_or(0));
    // -2 in the low part is FILE_USE_FILE_POINTER_POSITION
    let offset = if given && o != (-2i64).to_le_bytes() { u64::from_le_bytes(o) } else { position };
    let data = data.bytes();
    let start = offset.min(data.len() as u64) as usize;
    let n = (len as usize).min(data.len() - start);
    eprintln!("[Syscall 0x06] NtReadFile handle={:#x}, buf={:#x}, len={:#x}, offset={:#x} -> {:#x} bytes", file, buf, len, offset, n);
    if n == 0 && len != 0 {
        put_iosb(mem, p_iosb, STATUS_END_OF_FILE, 0);
        return STATUS_END_OF_FILE;
    }
    if n != 0 && !mem.write_gva(buf as u64, &data[start..start + n]) {
        return STATUS_ACCESS_VIOLATION;
    }
    STATE.with(|s| s.borrow_mut().positions.insert(file, offset + n as u64));
    put_iosb(mem, p_iosb, STATUS_SUCCESS, n as u32);
    STATUS_SUCCESS
}

/// NtWriteFile(File, Event, Apc, ApcContext, *Iosb, Buffer, Length, *ByteOffset, *Key): text is shown, nothing is stored.
fn write_file(mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [file, _event, _apc, _context, p_iosb, buf, len] = args(mem, c);
    if is_bad_handle(file) {
        return STATUS_INVALID_HANDLE;
    }
    if buf != 0 && len > 0 && len < 4096 {
        let mut data = vec![0u8; len as usize];
        if mem.read_gva(buf as u64, &mut data) {
            print(file as u64, &data);
            println!("\n=======================================================");
            println!(">>> [APPLICATION OUTPUT CAPTURED (NtWriteFile)]: {} <<<", String::from_utf8_lossy(&data).trim());
            let hex: Vec<String> = data.chunks(16).map(|c| c.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ")).collect();
            eprintln!("[Syscall 0x08] NtWriteFile handle={:#x} {} bytes:\n  {}", file, len, hex.join("\n  "));
            println!("=======================================================\n");
        }
    }
    put_iosb(mem, p_iosb, STATUS_SUCCESS, len);
    STATUS_SUCCESS
}

/// NtQueryInformationFile(File, *Iosb, Buffer, Length, Class)
fn query_file(h: &SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [file, p_iosb, buf, len, class] = args(mem, c);
    eprintln!("[Syscall 0x11] NtQueryInformationFile handle={:#x}, class={}", file, class);
    let info = match class {
        5 => { // FileStandardInformation { AllocationSize, EndOfFile, NumberOfLinks, DeletePending, Directory }
            let size = file_data(h, file).map(|d| d.bytes().len()).unwrap_or(h.target_bytes.len()) as u64;
            let mut b = [0u8; 24];
            b[0..8].copy_from_slice(&size.to_le_bytes());
            b[8..16].copy_from_slice(&size.to_le_bytes());
            b[16] = 1;
            b.to_vec()
        }
        14 => STATE.with(|s| s.borrow().positions.get(&file).copied().unwrap_or(0)).to_le_bytes().to_vec(), // FilePositionInformation
        _ => {
            eprintln!("    class {} not modelled -> STATUS_SUCCESS (buffer untouched)", class);
            Vec::new()
        }
    };
    if (len as usize) < info.len() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    put(mem, buf, &info);
    put_iosb(mem, p_iosb, STATUS_SUCCESS, info.len() as u32);
    STATUS_SUCCESS
}

/// NtSetInformationFile(File, *Iosb, Buffer, Length, Class): only the file position has an effect.
fn set_file(mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [file, p_iosb, buf, len, class] = args(mem, c);
    let mut b = [0u8; 8];
    if class == 14 && len >= 8 && mem.read_gva(buf as u64, &mut b) {
        STATE.with(|s| s.borrow_mut().positions.insert(file, u64::from_le_bytes(b)));
    }
    eprintln!("[Syscall 0x27] NtSetInformationFile handle={:#x}, class={}", file, class);
    put_iosb(mem, p_iosb, STATUS_SUCCESS, 0);
    STATUS_SUCCESS
}

/// NtQueryVolumeInformationFile(File, *Iosb, Buffer, Length, Class): GetFileType asks for the device type.
fn query_volume(h: &SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [file, p_iosb, buf, len, class] = args(mem, c);
    eprintln!("[Syscall 0x49] NtQueryVolumeInformationFile handle={:#x}, class={}", file, class);
    if class == 4 {
        if len < 8 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let mut b = [0u8; 8];
        set32(&mut b, 0, if file_data(h, file).is_some() { 0x07 } else { 0x50 }); // FILE_DEVICE_DISK, FILE_DEVICE_CONSOLE
        put(mem, buf, &b);
        put_iosb(mem, p_iosb, STATUS_SUCCESS, 8);
    }
    STATUS_SUCCESS
}

/// NtOpenSection(*Handle, Access, Attributes): \KnownDlls32\name
fn open_section(mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [p_handle, _access, attributes] = args(mem, c);
    let name = object_name(mem, attributes);
    let known = section_of_name(&name);
    if known.is_none() && program_runs() {
        eprintln!("[Syscall 0x37] NtOpenSection('{}') -> not found", name);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    let handle = known.unwrap_or_else(|| {
        eprintln!("[Syscall 0x37] NtOpenSection('{}'): not one of the known DLLs, answered with ntdll", name);
        NTDLL_SECTION
    });
    eprintln!("[Syscall 0x37] NtOpenSection('{}') -> {:#x}", name, handle);
    put32(mem, p_handle, handle);
    STATUS_SUCCESS
}

/// NtCreateSection(*Handle, Access, Attributes, *MaximumSize, Protect, Attributes, File)
fn create_section(h: &mut SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [p_handle, _access, _object, p_max, _protect, _kind, file] = args(mem, c);
    let handle = if file == 0 {
        // pagefile-backed: fresh zeroed memory
        let mut b = [0u8; 8];
        let size = if p_max != 0 && mem.read_gva(p_max as u64, &mut b) { u64::from_le_bytes(b) } else { 0 };
        if size == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        if size > 0x1000_0000 {
            return STATUS_NO_MEMORY;
        }
        h.anon_sections.push(page_up(size));
        ANON_SECTION + h.anon_sections.len() as u32 - 1
    } else {
        match section_of_file(file) {
            Some(s) => s,
            None => return STATUS_INVALID_HANDLE,
        }
    };
    eprintln!("[Syscall 0x4A] NtCreateSection FileHandle={:#x} -> SecHandle={:#x}", file, handle);
    put32(mem, p_handle, handle);
    STATUS_SUCCESS
}

/// NtMapViewOfSection(Section, Process, *Base, ZeroBits, CommitSize, *Offset, *ViewSize, Inherit, Type, Protect)
fn map_view(h: &mut SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [section, _process, p_base, _zero_bits, _commit, _p_offset, p_size] = args(mem, c);
    let index = section.wrapping_sub(ANON_SECTION) as usize;
    let (base, size) = if let Some(&size) = h.anon_sections.get(index) {
        // All views of one section share its memory: the first view allocates it, later ones return the same pages.
        let known = h.anon_section_views.iter().find(|(i, _)| *i == index).map(|v| v.1);
        let base = match known {
            Some(b) => b,
            None => {
                let Some(b) = find_free(h, mem, size).filter(|_| has_memory(mem, size)) else { return STATUS_NO_MEMORY };
                commit_pages(h, mem, b, size);
                h.vad.push(VadEntry { base: b, size, alloc_base: b, alloc_protect: 0x04, protect: 0x04,
                    state: MEM_COMMIT, mem_type: MEM_MAPPED });
                h.anon_section_views.push((index, b));
                b
            }
        };
        (base, size)
    } else {
        let (base, size, kind) = if section == OWN_FILE_SECTION {
            (OWN_FILE, page_up(h.target_bytes.len() as u64), MEM_MAPPED)
        } else if let Some((dll, base)) = view_of(section) {
            (base, page_up(view_size(dll)), MEM_IMAGE)
        } else {
            eprintln!("[Syscall 0x28] NtMapViewOfSection of unknown handle {:#x} -> STATUS_INVALID_HANDLE", section);
            return STATUS_INVALID_HANDLE;
        };
        if mem.translate_gva(base).is_none() {
            eprintln!("[Syscall 0x28] NtMapViewOfSection {:#x}: no clean copy was mapped at {:#x} -> STATUS_NO_MEMORY", section, base);
            return STATUS_NO_MEMORY;
        }
        if h.vad_find(base).is_none() {
            h.vad.push(VadEntry { base, size, alloc_base: base, alloc_protect: 0x80, protect: 0x02, state: MEM_COMMIT, mem_type: kind });
        }
        (base, size)
    };
    put32(mem, p_base, base as u32);
    put32(mem, p_size, size as u32);
    eprintln!("[Syscall 0x28] NtMapViewOfSection SecHandle={:#x} -> Base={:#x}, Size={:#x}", section, base, size);
    STATUS_SUCCESS
}

// ---- registry ----

/// NtOpenKey(*Handle, Access, Attributes)
fn open_key(mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [p_handle, _access, attributes] = args(mem, c);
    let name = object_name(mem, attributes);
    eprintln!("[Syscall Reg Probe] SSN: 0x12 (NtOpenKey), Path: '{}'", name);
    if !name.to_lowercase().contains("productoptions") {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    put32(mem, p_handle, PRODUCT_OPTIONS_KEY);
    STATUS_SUCCESS
}

/// NtQueryValueKey(Key, Name, Class, Buffer, Length, *ResultLength)
fn query_value(mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [key, _name, class, buf, len, p_ret] = args(mem, c);
    eprintln!("[Syscall 0x17] NtQueryValueKey handle={:#x}, class={:#x}, buf={:#x}", key, class, buf);
    if key != PRODUCT_OPTIONS_KEY {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    // KEY_VALUE_PARTIAL_INFORMATION { TitleIndex, Type = REG_SZ, DataLength, "WinNT" }
    let mut b = vec![0u8; 12];
    b[4] = 1;
    b[8] = 12;
    b.extend("WinNT\0".encode_utf16().flat_map(|u| u.to_le_bytes()));
    put32(mem, p_ret, b.len() as u32);
    if (len as usize) < b.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    put(mem, buf, &b);
    STATUS_SUCCESS
}

// ---- processes and threads ----

/// Path of the program from ProcessParameters.ImagePathName in the PEB32
fn image_path(mem: &GuestMemoryManager, teb: u64) -> String {
    let params = get32(mem, peb(mem, teb) as u64 + 0x10);
    if params == 0 { String::new() } else { unicode_string(mem, params.wrapping_add(0x38)) }
}

/// Affinity mask as Windows would report it: one bit per processor of this PC, 32 at most.
fn affinity() -> u32 {
    let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(32);
    (u64::MAX >> (64 - n)) as u32
}

/// Id of the process that started the program
const PARENT_PROCESS: u32 = 0x1000;

/// NtQueryInformationProcess(Process, Class, Buffer, Length, *ReturnLength)
fn query_process(mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [process, class, buf, len, p_ret] = args(mem, c);
    eprintln!("[Syscall 0x19] NtQueryInformationProcess proc={:#x}, class={} ({:#x}), buf={:#x}, len={}, ret_ptr={:#x}",
        process, class, class, buf, len, p_ret);
    // Order of the kernel's checks: alignment of the buffer, then the return pointer, then the length
    if buf & 3 != 0 {
        return STATUS_DATATYPE_MISALIGNMENT;
    }
    if p_ret != 0 && (p_ret < 0x10000 || p_ret & 3 != 0) {
        return STATUS_ACCESS_VIOLATION;
    }
    let one = |v: u32| v.to_le_bytes().to_vec();
    let data = match class {
        0 => { // PROCESS_BASIC_INFORMATION { ExitStatus, Peb, AffinityMask, BasePriority, Pid, ParentPid }
            let pid = client_id(mem, c.teb).0;
            [0x103, peb(mem, c.teb), affinity(), 8, pid, PARENT_PROCESS].iter().flat_map(|v| v.to_le_bytes()).collect()
        }
        7 => one(if wrong::is("debug-port") { u32::MAX } else { 0 }),
        12 => one(1),                 // ProcessDefaultHardErrorMode: SEM_FAILCRITICALERRORS
        26 => one(peb(mem, c.teb)),   // ProcessWow64Information
        27 | 43 => return query_image_name(mem, c, class == 27, buf, len, p_ret),
        30 => {
            // Without a debug object Windows still writes a zero handle and the length
            let found = wrong::is("debug-object");
            let status = answer(mem, buf, len, p_ret, &one(if found { 0x1c4 } else { 0 }));
            return if status == STATUS_SUCCESS && !found { STATUS_PORT_NOT_SET } else { status };
        }
        31 => one(1),                 // ProcessDebugFlags: not debugged
        34 => one(0x0D),              // ProcessExecuteFlags: data is not executable, permanent
        36 => one(0x5A17_C3E9),       // ProcessCookie: any value that stays the same
        _ => {
            eprintln!("    class {} not modelled -> STATUS_SUCCESS (buffer untouched)", class);
            return STATUS_SUCCESS;
        }
    };
    answer(mem, buf, len, p_ret, &data)
}

/// ProcessImageFileName (\Device\...) and ProcessImageFileNameWin32 (C:\...): a UNICODE_STRING and its text behind it
fn query_image_name(mem: &mut GuestMemoryManager, c: &Call32, device: bool, buf: u32, len: u32, p_ret: u32) -> u32 {
    let mut path = image_path(mem, c.teb);
    if device && path.as_bytes().get(1) == Some(&b':') {
        path.replace_range(..2, "\\Device\\HarddiskVolume3");
    }
    let text: Vec<u8> = path.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect();
    put32(mem, p_ret, 8 + text.len() as u32);
    if (len as usize) < 8 + text.len() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let mut b = vec![0u8; 8];
    b[0..2].copy_from_slice(&(text.len() as u16 - 2).to_le_bytes());
    b[2..4].copy_from_slice(&(text.len() as u16).to_le_bytes());
    set32(&mut b, 4, buf.wrapping_add(8));
    b.extend(text);
    put(mem, buf, &b);
    STATUS_SUCCESS
}

/// NtQueryInformationThread(Thread, Class, Buffer, Length, *ReturnLength)
fn query_thread(mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [thread, class, buf, len, p_ret] = args(mem, c);
    eprintln!("[Syscall 0x25] NtQueryInformationThread handle={:#x}, class={} ({:#x}), buf={:#x}, len={:#x}, ret_ptr={:#x}",
        thread, class, class, buf, len, p_ret);
    if p_ret != 0 && (p_ret < 0x10000 || p_ret & 3 != 0) {
        return STATUS_ACCESS_VIOLATION;
    }
    let data = match class {
        0 => { // THREAD_BASIC_INFORMATION { ExitStatus, Teb, ClientId, AffinityMask, Priority, BasePriority }
            let (pid, tid) = client_id(mem, c.teb);
            [0x103, c.teb as u32, pid, tid, affinity(), 8, 0].iter().flat_map(|v| v.to_le_bytes()).collect()
        }
        9 => { // ThreadQuerySetWin32StartAddress: the entry point of the image in the PEB32
            let base = get32(mem, peb(mem, c.teb) as u64 + 8) as u64;
            let nt = base + get32(mem, base + 0x3C) as u64;
            (base as u32).wrapping_add(get32(mem, nt + 0x28)).to_le_bytes().to_vec()
        }
        12 => 1u32.to_le_bytes().to_vec(), // ThreadAmILastThread: the guest has one thread
        16 => 0u32.to_le_bytes().to_vec(), // ThreadIsIoPending
        0x11 => vec![!wrong::is("thread-hidden") as u8], // ThreadHideFromDebugger: hidden
        _ => {
            eprintln!("    class {} not modelled -> STATUS_SUCCESS (buffer untouched)", class);
            return STATUS_SUCCESS;
        }
    };
    answer(mem, buf, len, p_ret, &data)
}

/// NtCreateThreadEx(*Handle, Access, Attributes, Process, Start, Argument, Flags, ...). The thread is not run (one
/// vCPU), its start address is logged.
fn create_thread(h: &mut SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [p_handle, _access, _attributes, process, start, argument, flags] = args(mem, c);
    let suspended = flags & 1 != 0;
    println!("[Syscall 0xC9] NtCreateThreadEx(process={:#x}, start={:#x}, arg={:#x}, flags={:#x}) -> {}",
        process, start, argument, flags, if program_runs() { "a thread of the program" } else if suspended { "created SUSPENDED: never run" } else { "queued, not run" });
    if !suspended && process == CURRENT_PROCESS {
        h.pending_threads.push((start as u64, argument as u64));
    }
    put32(mem, p_handle, 0x7e00_0004);
    STATUS_SUCCESS
}

/// NtGetContextThread(Thread, *Context): Dr0..Dr3, Dr6 and Dr7 (0x04..0x1C) are zero, the rest is left alone.
fn get_context(mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let p_context = arg(mem, c, 1);
    if p_context != 0 {
        put(mem, p_context.wrapping_add(4), &[0u8; 0x18]);
    }
    STATUS_SUCCESS
}

// ---- system information ----

/// NtQuerySystemInformation(Class, Buffer, Length, *ReturnLength)
fn query_system(h: &SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [class, buf, len, p_ret] = args(mem, c);
    eprintln!("[Syscall 0x36] NtQuerySystemInformation class: {} ({:#x}), buf={:#x}, len={:#x}, ret_ptr={:#x}", class, class, buf, len, p_ret);
    let data = match class {
        0 => match basic_information() {
            Some(b) => return answer(mem, buf, len, p_ret, &b),
            None => return STATUS_NOT_IMPLEMENTED,
        },
        1 => match host_query_system_information(1, 12) { // SYSTEM_PROCESSOR_INFORMATION, same layout
            Some(mut b) => {
                b[0..2].copy_from_slice(&0u16.to_le_bytes()); // PROCESSOR_ARCHITECTURE_INTEL, what a 32-bit program sees
                b
            }
            None => return STATUS_NOT_IMPLEMENTED,
        },
        3 => match host_query_system_information(3, len.min(0x30) as usize) { // SystemTimeOfDayInformation
            Some(b) => b,
            None => return STATUS_INFO_LENGTH_MISMATCH,
        },
        5 => process_list(mem, c, buf),
        11 => driver_list(),
        0x23 => { // SystemKernelDebuggerInformation { Enabled, NotPresent }
            let debugger = wrong::is("kernel-debugger");
            vec![debugger as u8, !debugger as u8]
        }
        0x32 => return answer(mem, buf, len, p_ret, &0x7FFF_0000u32.to_le_bytes()), // SystemRangeStartInformation
        0x4C => return firmware_table(h, mem, buf, len, p_ret),
        // SystemCodeIntegrityUnlockInformation does not exist for 32-bit programs
        0x95 => return STATUS_INVALID_INFO_CLASS,
        _ => {
            eprintln!("    class {} not modelled -> STATUS_SUCCESS (buffer untouched)", class);
            return STATUS_SUCCESS;
        }
    };
    put32(mem, p_ret, data.len() as u32);
    if (len as usize) < data.len() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    put(mem, buf, &data);
    STATUS_SUCCESS
}

/// SYSTEM_BASIC_INFORMATION in the 32-bit layout (0x2C bytes) from the host's 64-bit one (0x40 bytes)
fn basic_information() -> Option<[u8; 0x2C]> {
    let host = host_query_system_information(0, 0x40)?;
    let mut b = [0u8; 0x2C];
    b[..0x1C].copy_from_slice(&host[..0x1C]); // timer, page size, memory, allocation granularity
    set32(&mut b, 0x1C, 0x1_0000); // MinimumUserModeAddress
    set32(&mut b, 0x20, USER_SPACE_END as u32 - 1); // MaximumUserModeAddress
    b[0x24..0x28].copy_from_slice(&host[0x30..0x34]); // ActiveProcessorsAffinityMask
    b[0x28] = host[0x38]; // NumberOfProcessors
    Some(b)
}

/// SystemProcessInformation: the idle process, the system, the Explorer that started the program (its id is the parent id
/// NtQueryInformationProcess gives) and the program, each with one thread. SYSTEM_PROCESS_INFORMATION (0xB8),
/// SYSTEM_THREAD_INFORMATION (0x40) and the image name.
fn process_list(mem: &GuestMemoryManager, c: &Call32, buf: u32) -> Vec<u8> {
    let (pid, tid) = client_id(mem, c.teb);
    let path = image_path(mem, c.teb);
    let own = path.rsplit('\\').next().filter(|n| !n.is_empty()).unwrap_or("target.exe").to_string();
    let list = [("", 0, 0, 0), ("System", 4, 0, 8), ("explorer.exe", PARENT_PROCESS, 0x0F00, 0x1004), (own.as_str(), pid, PARENT_PROCESS, tid)];
    let mut out = Vec::new();
    for (i, (name, pid, parent, tid)) in list.into_iter().enumerate() {
        let name: Vec<u8> = name.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect();
        let mut b = vec![0u8; (0xF8 + name.len() + 7) & !7];
        set32(&mut b, 0x04, 1); // NumberOfThreads
        if name.len() > 2 {
            b[0x38..0x3A].copy_from_slice(&(name.len() as u16 - 2).to_le_bytes());
            b[0x3A..0x3C].copy_from_slice(&(name.len() as u16).to_le_bytes());
            set32(&mut b, 0x3C, buf.wrapping_add((out.len() + 0xF8) as u32)); // ImageName.Buffer
        }
        set32(&mut b, 0x40, 8); // BasePriority
        set32(&mut b, 0x44, pid);
        set32(&mut b, 0x48, parent);
        set32(&mut b, 0xB8 + 0x20, pid);
        set32(&mut b, 0xB8 + 0x24, tid);
        set32(&mut b, 0xB8 + 0x28, 8); // Priority
        set32(&mut b, 0xB8 + 0x34, if i == 3 { 2 } else { 5 }); // ThreadState: Running, Waiting
        b[0xF8..0xF8 + name.len()].copy_from_slice(&name);
        if i < 3 {
            let size = b.len() as u32;
            set32(&mut b, 0, size); // NextEntryOffset
        }
        out.extend(b);
    }
    out
}

/// SystemModuleInformation: the drivers the 64-bit handler lists, as RTL_PROCESS_MODULES with entries of 0x11C bytes.
/// Load addresses are zero, as Windows 11 24H2 answers a program without debug rights.
fn driver_list() -> Vec<u8> {
    let mut names = vec!["ntoskrnl.exe", "hal.dll", "kd.dll", "CI.dll", "Ntfs.sys", "ndis.sys", "tcpip.sys", "win32k.sys"];
    if wrong::is("driver-list") {
        names.extend(["sice.sys", "ntice.sys", "syser.sys"]);
    }
    let mut b = vec![0u8; 4 + names.len() * 0x11C];
    set32(&mut b, 0, names.len() as u32);
    for (i, n) in names.iter().enumerate() {
        let e = &mut b[4 + i * 0x11C..4 + (i + 1) * 0x11C];
        let dir = if n.ends_with(".sys") { "\\SystemRoot\\System32\\drivers\\" } else { "\\SystemRoot\\system32\\" };
        let full = format!("{}{}", dir, n);
        set32(e, 0x0C, 0x10_0000); // ImageSize
        e[0x14..0x16].copy_from_slice(&(i as u16).to_le_bytes()); // LoadOrderIndex
        e[0x18..0x1A].copy_from_slice(&1u16.to_le_bytes()); // LoadCount
        e[0x1A..0x1C].copy_from_slice(&(dir.len() as u16).to_le_bytes()); // OffsetToFileName
        e[0x1C..0x1C + full.len()].copy_from_slice(full.as_bytes());
    }
    b
}

/// SystemFirmwareTableInformation { Provider, Action, TableId, BufferLength, table }: the same 16-byte header in both
/// worlds. Windows returns the needed size and STATUS_BUFFER_TOO_SMALL until the buffer is large enough.
fn firmware_table(h: &SyscallHandler, mem: &mut GuestMemoryManager, buf: u32, len: u32, p_ret: u32) -> u32 {
    if get32(mem, buf as u64) != 0x5253_4D42 { // 'RSMB'
        return STATUS_NOT_IMPLEMENTED;
    }
    let size = h.smbios_data.len() as u32;
    put32(mem, p_ret, 16 + size);
    if len >= 16 {
        put32(mem, buf.wrapping_add(12), size);
    }
    if len < 16 + size {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let mut table = h.smbios_data.clone();
    if wrong::is("smbios-vm") && table.len() > 0x200 {
        // same length, vendor texts of a virtual machine
        let mut i = 8;
        while i + 12 < table.len() {
            if table[i..i + 10].iter().all(|x| (0x20..0x7f).contains(x)) {
                table[i..i + 10].copy_from_slice(b"VMware, In");
                i += 10;
            }
            i += 1;
        }
    }
    put(mem, buf.wrapping_add(16), &table);
    STATUS_SUCCESS
}

// ---- objects and the rest ----

/// Handle values protectors use to see if closing them raises an exception (it does under a debugger).
fn is_bad_handle(handle: u32) -> bool {
    matches!(handle, 0xdead_c0de | 0xefee_edec | 0xebea_e9e8)
}

/// NtQueryObject(Handle, Class, Buffer, Length, *ReturnLength)
fn query_object(mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [handle, class, buf, len, p_ret] = args(mem, c);
    eprintln!("[Syscall 0x10] NtQueryObject handle={:#x}, class={} ({:#x}), buf={:#x}, len={:#x}", handle, class, class, buf, len);
    let data = match class {
        2 => debug_object_type(buf),
        3 => { // ObjectTypesInformation: a count and the types, here only the one protectors look for
            let mut b = 1u32.to_le_bytes().to_vec();
            b.extend(debug_object_type(buf.wrapping_add(4)));
            b
        }
        4 => vec![0, 0], // ObjectHandleFlagInformation { Inherit, ProtectFromClose }
        _ => {
            eprintln!("    class {} not modelled -> STATUS_SUCCESS (buffer untouched)", class);
            return STATUS_SUCCESS;
        }
    };
    put32(mem, p_ret, data.len() as u32);
    if (len as usize) < data.len() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    put(mem, buf, &data);
    STATUS_SUCCESS
}

/// OBJECT_TYPE_INFORMATION (0x60 bytes) of "DebugObject" and the name behind it, for a buffer at `at`
fn debug_object_type(at: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0x60];
    b[0..4].copy_from_slice(&[0x16, 0, 0x18, 0]); // TypeName.Length, MaximumLength
    set32(&mut b, 0x04, at.wrapping_add(0x60));
    if !wrong::is("debug-object-type") { // no object, no handle: a tool hides them
        set32(&mut b, 0x08, 1); // TotalNumberOfObjects
        set32(&mut b, 0x0C, 1); // TotalNumberOfHandles
    }
    set32(&mut b, 0x20, 1); // HighWaterNumberOfObjects
    set32(&mut b, 0x24, 1); // HighWaterNumberOfHandles
    for (i, v) in [0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_000F, 0x001F_000F].into_iter().enumerate() {
        set32(&mut b, 0x3C + i * 4, v); // GenericMapping, ValidAccessMask
    }
    b[0x50..0x53].copy_from_slice(&[1, 0, 0x14]); // SecurityRequired, MaintainHandleCount, TypeIndex
    set32(&mut b, 0x54, 0x200); // PoolType
    set32(&mut b, 0x5C, 0x58); // DefaultNonPagedPoolCharge
    b.extend("DebugObject\0".encode_utf16().flat_map(|u| u.to_le_bytes()));
    b
}

/// NtRaiseHardError(Status, Count, UnicodeMask, *Parameters, Options, *Response): a message box of the protector
fn hard_error(h: &mut SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [status, count, mask, p_params] = args(mem, c);
    let text = if p_params != 0 && count > 0 && (mask & 1 != 0 || mask == 0) {
        unicode_string(mem, get32(mem, p_params as u64))
    } else {
        String::new()
    };
    eprintln!("\n[!!! Message box of the protector: NtRaiseHardError (0x176) !!!]");
    eprintln!("  Status={:#x}, Message='{}'", status, text);
    eprintln!("  Stack from the arguments at {:#x}:", c.args);
    for i in 0..16 {
        eprintln!("    [+{:02x}] {:#x}", i * 4, get32(mem, c.args + i * 4));
    }
    eprintln!();
    h.last_message = text;
    STATUS_SUCCESS
}

/// NtQueryPerformanceCounter(*Counter, *Frequency): 10 MHz, both are 8-byte integers
fn performance_counter(h: &SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let [p_counter, p_frequency] = args(mem, c);
    let ticks = (h.qpc_start.elapsed().as_nanos() / 100) as u64 + 0x1_0000_0000;
    put(mem, p_counter, &ticks.to_le_bytes());
    put(mem, p_frequency, &10_000_000u64.to_le_bytes());
    STATUS_SUCCESS
}

/// Answer one system call and return the NTSTATUS. NtContinue, NtContinueEx and NtRaiseException never come here.
pub fn handle(h: &mut SyscallHandler, mem: &mut GuestMemoryManager, c: &Call32) -> u32 {
    let status = match c.ssn {
        0x06 => read_file(h, mem, c),
        0x08 => write_file(mem, c),
        0x0F => if is_bad_handle(arg(mem, c, 0)) { STATUS_INVALID_HANDLE } else { STATUS_SUCCESS }, // NtClose
        0x10 => query_object(mem, c),
        0x11 => query_file(h, mem, c),
        n if n == 0x12 || Some(n) == crate::trace_id::number_of("NtOpenKeyEx") => open_key(mem, c),
        0x15 => { put32(mem, arg(mem, c, 1), 0x409); STATUS_SUCCESS } // NtQueryDefaultLocale(User, *Locale)
        0x17 => query_value(mem, c),
        0x18 => allocate(h, mem, c),
        0x19 => query_process(mem, c),
        0x1E => free(h, mem, c),
        0x23 => query_memory(h, mem, c),
        0x25 => query_thread(mem, c),
        0x27 => set_file(mem, c),
        0x28 => map_view(h, mem, c),
        0x2C => {
            println!("[*] Guest called NtTerminateProcess (ExitStatus = {:#x})", arg(mem, c, 1));
            h.process_terminated = true;
            STATUS_SUCCESS
        }
        0x31 => performance_counter(h, mem, c),
        0x33 | 0x55 => open_file(h, mem, c),
        0x36 => query_system(h, mem, c),
        0x37 => open_section(mem, c),
        0x3A | 0x3F => copy_memory(mem, c),
        0x3D => query_attributes(mem, c),
        0x48 => { put32(mem, arg(mem, c, 0), 0x7e00_0008); STATUS_SUCCESS } // NtCreateEvent(*Handle, ...)
        0x49 => query_volume(h, mem, c),
        0x4A => create_section(h, mem, c),
        0x50 => protect(h, mem, c),
        0xAB => { put32(mem, arg(mem, c, 0), 0xd001); STATUS_SUCCESS } // NtCreateDebugObject(*Handle, ...)
        0xC9 => create_thread(h, mem, c),
        0xFB => get_context(mem, c),
        0x176 => hard_error(h, mem, c),
        // Nothing to answer: NtWaitForSingleObject, NtSetInformationThread, NtSetInformationProcess,
        // NtUnmapViewOfSection, NtDelayExecution, NtYieldExecution, NtSetContextThread
        0x04 | 0x0D | 0x1C | 0x2A | 0x34 | 0x46 | 0x19B => STATUS_SUCCESS,
        // NtDeviceIoControlFile to the console driver: there is no console, so the program must use its output handles
        0x07 if program_runs() && arg(mem, c, 5) == CONSOLE_REQUEST => STATUS_INVALID_HANDLE,
        n if program_runs() && crate::trace_id::opens_by_name(n) => {
            eprintln!("[Syscall] {:#x} opens '{}' -> not found", n, object_name(mem, arg(mem, c, 2)));
            STATUS_OBJECT_NAME_NOT_FOUND
        }
        n if crate::token::handles(n) => {
            let a: [u32; 8] = args(mem, c);
            crate::token::handle(mem, n, a.map(|v| v as u64), false).unwrap_or(STATUS_SUCCESS)
        }
        _ => {
            let a: [u32; 6] = args(mem, c);
            let texts = crate::handlers::describe::texts_of(mem, &a.map(|v| v as u64), false, c.ssn >= 0x1000);
            let list: Vec<String> = a.iter().map(|v| format!("{:#x}", v)).collect();
            eprintln!("[Syscall] Unhandled SSN: {:#x} (32-bit, arguments {}{}) -> STATUS_SUCCESS, outputs untouched", c.ssn, list.join(", "),
                if texts.is_empty() { String::new() } else { format!(", texts: {}", texts.join(" | ")) });
            if c.ssn >= 0x1000 && !texts.is_empty() {
                h.last_message = texts.join(" | ");
            }
            STATUS_SUCCESS
        }
    };
    eprintln!("[Syscall Return] SSN: {:#x} -> status: {:#x}", c.ssn, status);
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: u64 = 0x2_0000;
    const ARGS: u64 = 0x3_0000 + 0x20_0000;
    const TEB: u64 = 0x40_0000;
    const PEB: u64 = 0x41_0000;
    const D: u32 = 0x50_0000;
    const CANARY: u32 = 0xA5A5_A5A5;

    #[test]
    fn input_files_are_found_by_their_ending_and_stay_in_the_folder() {
        let dir = std::env::temp_dir().join(format!("whpx-files-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("MyApp").join("Text")).unwrap();
        std::fs::write(dir.join("MyApp").join("Text").join("en.ini"), b"x").unwrap();
        std::fs::write(dir.join("config.dat"), b"y").unwrap();
        let root = dir.canonicalize().unwrap();
        let en = root.join("MyApp").join("Text").join("en.ini");
        assert_eq!(find_in(&dir, "\\??\\C:\\Program Files\\Some Program\\MyApp\\Text\\en.ini"), Some(en.clone()));
        assert_eq!(find_in(&dir, "\\??\\D:\\other\\place\\MyApp\\Text\\en.ini"), Some(en.clone()));
        // endings are looked up right under the folder, not searched for deeper inside it
        assert_eq!(find_in(&dir, "\\??\\D:\\other\\Text\\en.ini"), None);
        assert_eq!(find_in(&dir, "C:/x/y/config.dat"), Some(root.join("config.dat")));
        assert_eq!(find_in(&dir, "\\??\\C:\\x\\MyApp"), Some(root.join("MyApp")));
        assert_eq!(find_in(&dir, "\\??\\C:\\x\\missing.ini"), None);
        // nothing outside the folder: "..", a part that is a path of its own, streams, wildcards
        assert_eq!(find_in(&dir, "\\??\\C:\\x\\..\\..\\Windows\\win.ini"), None);
        assert_eq!(find_in(&dir, "\\??\\C:\\x\\C:Windows\\win.ini"), None);
        assert_eq!(find_in(&dir, "\\??\\C:\\x\\C:..\\Cargo.toml"), None);
        assert_eq!(find_in(&dir, "\\??\\C:\\x\\config.dat:stream"), None);
        assert_eq!(find_in(&dir, "\\??\\C:\\x\\*.dat"), None);
        assert_eq!(find_in(&dir, "\\??\\C:\\Windows\\win.ini"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct Guest {
        h: SyscallHandler,
        mem: GuestMemoryManager,
    }

    impl Guest {
        fn new() -> Self {
            let mut mem = GuestMemoryManager::new(64 << 20).unwrap();
            for a in [ARGS, TEB, PEB] {
                mem.map_virtual_memory(a, 0x1000, None, PAGE_WRITABLE);
            }
            mem.map_virtual_memory(D as u64, 0x4000, None, PAGE_WRITABLE);
            let mut h = SyscallHandler::new(vec![0x41; 0x300], 0, 0, 0, (0..5000u32).map(|i| i as u8).collect());
            h.vad.clear(); // VAD_SEED is shared by all tests
            let mut g = Guest { h, mem };
            for (a, v) in [(TEB + 0x18, TEB), (TEB + 0x20, 0x1234), (TEB + 0x24, 0x5678), (TEB + 0x30, PEB)] {
                g.set(a as u32, v as u32);
            }
            g.mem.write_gva(D as u64, &[0xA5; 0x4000]);
            g
        }

        fn set(&mut self, a: u32, v: u32) {
            assert!(self.mem.write_gva(a as u64, &v.to_le_bytes()));
        }

        fn get(&self, a: u32) -> u32 {
            get32(&self.mem, a as u64)
        }

        fn call(&mut self, ssn: u32, a: &[u32]) -> u32 {
            for (i, v) in a.iter().enumerate() {
                self.set(ARGS as u32 + i as u32 * 4, *v);
            }
            handle(&mut self.h, &mut self.mem, &Call32 { ssn, args: ARGS, teb: TEB })
        }

        /// OBJECT_ATTRIBUTES for `name` at D + 0x3000
        fn name(&mut self, name: &str) -> u32 {
            let at = D + 0x3000;
            let text: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            for (i, v) in [24, 0, at + 0x20, 0x40, 0, 0].into_iter().enumerate() {
                self.set(at + i as u32 * 4, v);
            }
            self.set(at + 0x20, text.len() as u32 | (text.len() as u32) << 16);
            self.set(at + 0x24, at + 0x40);
            self.mem.write_gva(at as u64 + 0x40, &text);
            at
        }

        /// Fields of MEMORY_BASIC_INFORMATION
        fn query(&mut self, a: u32) -> [u32; 7] {
            assert_eq!(self.call(0x23, &[CURRENT_PROCESS, a, 0, D + 0x100, 0x1C, D + 0x200]), 0);
            assert_eq!((self.get(D + 0x11C), self.get(D + 0x200), self.get(D + 0x204)), (CANARY, 0x1C, CANARY));
            std::array::from_fn(|i| self.get(D + 0x100 + i as u32 * 4))
        }

        fn allocate(&mut self, base: u32, size: u32, kind: u32) -> (u32, u32, u32) {
            self.set(D, base);
            self.set(D + 8, size);
            let s = self.call(0x18, &[CURRENT_PROCESS, D, 0, D + 8, kind, 0x04]);
            assert_eq!((self.get(D + 4), self.get(D + 12)), (CANARY, CANARY));
            (s, self.get(D), self.get(D + 8))
        }
    }

    #[test]
    fn memory_life_cycle() {
        let mut g = Guest::new();
        let (s, base, size) = g.allocate(0, 0x2345, 0x3000);
        assert_eq!((s, size, base & 0xFFFF), (0, 0x3000, 0));
        assert_eq!(g.query(base + 0x1010), [base + 0x1000, base, 0x04, 0x2000, MEM_COMMIT, 0x04, MEM_PRIVATE]);

        g.set(D, base + 0x1004);
        g.set(D + 8, 0x10);
        assert_eq!(g.call(0x50, &[CURRENT_PROCESS, D, D + 8, 0x20, D + 16]), 0);
        assert_eq!([0, 4, 8, 12, 16, 20].map(|o| g.get(D + o)), [base + 0x1000, CANARY, 0x1000, CANARY, 0x04, CANARY]);
        assert_eq!(g.query(base)[3], 0x1000); // ends where the protection changes
        assert_eq!(g.query(base + 0x1000)[3..6], [0x1000, MEM_COMMIT, 0x20]);

        g.set(base, 0x1122_3344);
        g.set(D, base);
        g.set(D + 8, 0);
        assert_eq!(g.call(0x1E, &[CURRENT_PROCESS, D, D + 8, MEM_RELEASE]), 0);
        assert_eq!((g.get(D + 8), g.get(D + 4), g.get(D + 12)), (0x3000, CANARY, CANARY));
        assert_eq!(g.query(base)[4], MEM_FREE);
        // the same addresses can be used again and are zero
        assert_eq!(g.allocate(base, 0x1000, 0x3000), (0, base, 0x1000));
        assert_eq!(g.get(base), 0);
    }

    #[test]
    fn reserve_then_commit() {
        let mut g = Guest::new();
        let (_, base, _) = g.allocate(0, 0x10_0000, MEM_RESERVE);
        assert!(g.mem.translate_gva(base as u64).is_none());
        assert_eq!(g.query(base), [base, base, 0x04, 0x10_0000, MEM_RESERVE, 0, MEM_PRIVATE]);
        assert_eq!(g.allocate(base + 0x2_3000, 0x1000, MEM_COMMIT), (0, base + 0x2_3000, 0x1000));
        assert_eq!(g.query(base + 0x2_3000)[1..5], [base, 0x04, 0x1000, MEM_COMMIT]);
        assert_eq!(g.query(base)[3], 0x2_3000);
        g.set(base + 0x2_3000, 7);
        assert_eq!(g.allocate(base + 0x2_3000, 0x2000, MEM_COMMIT).0, 0);
        assert_eq!(g.get(base + 0x2_3000), 7); // a second commit keeps the contents
        assert_eq!(g.allocate(base, 0x1000, 0x3000).0, STATUS_CONFLICTING_ADDRESSES);
        assert_eq!(g.allocate(base + 0xF_F000, 0x2000, MEM_COMMIT).0, STATUS_CONFLICTING_ADDRESSES); // past its end
    }

    #[test]
    fn addresses_stay_in_range() {
        let mut g = Guest::new();
        let mut seen: Vec<(u32, u32)> = Vec::new();
        loop {
            let (s, base, size) = g.allocate(0, 0x0700_0000, MEM_RESERVE);
            if s != 0 {
                assert_eq!(s, STATUS_NO_MEMORY);
                break;
            }
            assert!(base as u64 + size as u64 <= ALLOC_END);
            assert!(seen.iter().all(|(b, n)| base + size <= *b || b + n <= base));
            seen.push((base, size));
        }
        assert!(seen.len() >= 4);
        assert_eq!(g.allocate(0, 0x0600_0000, 0x3000).0, STATUS_NO_MEMORY); // more than the guest has
        assert_eq!(g.call(0x23, &[CURRENT_PROCESS, 0x7FFF_0000, 0, D + 0x100, 0x1C, 0]), STATUS_INVALID_PARAMETER);
        let free = g.query(0x7F00_0000);
        assert_eq!((free[4], free[0] as u64 + free[3] as u64), (MEM_FREE, USER_SPACE_END));
        assert_eq!(g.call(0x23, &[CURRENT_PROCESS, D, 0, D + 0x100, 0x18, 0]), STATUS_INFO_LENGTH_MISMATCH);
    }

    #[test]
    fn own_file() {
        let mut g = Guest::new();
        let n = g.name("\\??\\C:\\x\\packed.exe");
        assert_eq!(g.call(0x33, &[D, 0, n, D + 8, 0, 0]), 0);
        assert_eq!([0, 4, 8, 12, 16].map(|o| g.get(D + o)), [OWN_FILE_HANDLE, CANARY, 0, 1, CANARY]);
        // without an offset reads go on where the last one ended
        for start in [0u32, 0x10] {
            assert_eq!(g.call(0x06, &[OWN_FILE_HANDLE, 0, 0, 0, D + 8, D + 0x100, 0x10, 0, 0]), 0);
            assert_eq!((g.get(D + 0x100), g.get(D + 0x110)), (u32::from_le_bytes([0, 1, 2, 3].map(|i| i + start as u8)), CANARY));
            assert_eq!([8, 12, 16].map(|o| g.get(D + o)), [0, 0x10, CANARY]);
        }
        g.mem.write_gva(D as u64 + 0x20, &4998u64.to_le_bytes());
        assert_eq!(g.call(0x06, &[OWN_FILE_HANDLE, 0, 0, 0, D + 8, D + 0x100, 0x10, D + 0x20, 0]), 0);
        assert_eq!(g.get(D + 12), 2);
        assert_eq!(g.call(0x06, &[OWN_FILE_HANDLE, 0, 0, 0, D + 8, D + 0x100, 0x10, 0, 0]), STATUS_END_OF_FILE);
        assert_eq!(g.call(0x11, &[OWN_FILE_HANDLE, D + 8, D + 0x200, 24, 5]), 0);
        assert_eq!((g.get(D + 0x208), g.get(D + 0x218)), (5000, CANARY));

        g.mem.map_virtual_memory(OWN_FILE, 0x2000, None, PAGE_WRITABLE);
        assert_eq!(g.call(0x4A, &[D, 0, 0, 0, 2, 0x800_0000, OWN_FILE_HANDLE]), 0);
        g.set(D + 0x40, 0);
        assert_eq!(g.call(0x28, &[OWN_FILE_SECTION, CURRENT_PROCESS, D + 0x40, 0, 0, 0, D + 0x48, 1, 0, 2]), 0);
        assert_eq!([0x40, 0x44, 0x48, 0x4C].map(|o| g.get(D + o)), [OWN_FILE as u32, CANARY, 0x2000, CANARY]);
    }

    #[test]
    fn created_files_are_virtual() {
        let mut g = Guest::new();
        let n = g.name("\\??\\C:\\x\\log.txt");
        assert_eq!(g.call(0x55, &[D, 0, n, D + 8, 0, 0, 0, 1, 0, 0, 0]), STATUS_OBJECT_NAME_NOT_FOUND);
        assert_eq!(g.call(0x55, &[D, 0, n, D + 8, 0, 0, 0, 2, 0, 0, 0]), 0);
        assert_eq!((g.get(D), g.get(D + 4), g.get(D + 12)), (VIRTUAL_FILE + 1, CANARY, 2));
        assert_eq!(g.call(0x06, &[VIRTUAL_FILE + 1, 0, 0, 0, D + 8, D + 0x100, 4, 0, 0]), STATUS_END_OF_FILE);
        let n = g.name("\\??\\TitanHide");
        assert_eq!(g.call(0x33, &[D, 0, n, D + 8, 0, 0]), STATUS_OBJECT_NAME_NOT_FOUND);
    }

    #[test]
    fn known_dll_section() {
        let mut g = Guest::new();
        let (_, dll, base) = VIEWS[0];
        let n = g.name("\\KnownDlls32\\ntdll.dll");
        assert_eq!(g.call(0x37, &[D, 4, n]), 0);
        assert_eq!((g.get(D), g.get(D + 4)), (NTDLL_SECTION, CANARY));
        let map = [NTDLL_SECTION, CURRENT_PROCESS, D + 0x40, 0, 0, 0, D + 0x48, 1, 0, 2];
        assert_eq!(g.call(0x28, &map), STATUS_NO_MEMORY); // the loader did not map a copy
        g.mem.map_virtual_memory(base, 0x1000, None, PAGE_WRITABLE);
        assert_eq!(g.call(0x28, &map), 0);
        let size = page_up(crate::x86::loader::image_size(dll) as u64) as u32;
        assert!(size > 0x10_0000);
        assert_eq!([0x40, 0x44, 0x48, 0x4C].map(|o| g.get(D + o)), [base as u32, CANARY, size, CANARY]);
        let q = g.query(base as u32);
        assert_eq!((q[1], q[3], q[6]), (base as u32, size, MEM_IMAGE));
        assert_eq!(section_of_name("C:\\Windows\\SysWOW64\\OleAut32.dll"), Some(0xcafe_000d));
        assert_eq!(section_of_file(0xba5e_0002), Some(0xcafe_0002));
        assert_eq!(section_of_file(0x44), None);
    }

    #[test]
    fn pagefile_section_views_share_memory() {
        let mut g = Guest::new();
        g.mem.write_gva(D as u64 + 0x20, &0x1800u64.to_le_bytes());
        assert_eq!(g.call(0x4A, &[D, 0, 0, D + 0x20, 4, 0x800_0000, 0]), 0);
        let section = g.get(D);
        let mut bases = [0u32; 2];
        for b in &mut bases {
            assert_eq!(g.call(0x28, &[section, CURRENT_PROCESS, D + 0x40, 0, 0, 0, D + 0x48, 1, 0, 4]), 0);
            assert_eq!((g.get(D + 0x44), g.get(D + 0x48)), (CANARY, 0x2000));
            *b = g.get(D + 0x40);
        }
        assert_eq!(bases[0], bases[1]);
    }

    #[test]
    fn debugger_checks() {
        let mut g = Guest::new();
        let mut ask = |class: u32, len: u32| {
            g.set(D + 0x20, CANARY);
            g.set(D + 0x28, CANARY);
            let s = g.call(0x19, &[CURRENT_PROCESS, class, D + 0x20, len, D + 0x28]);
            assert_eq!((g.get(D + 0x24), g.get(D + 0x2C)), (CANARY, CANARY));
            (s, g.get(D + 0x20), g.get(D + 0x28))
        };
        assert_eq!(ask(7, 4), (0, 0, 4));
        assert_eq!(ask(7, 8).0, STATUS_INFO_LENGTH_MISMATCH);
        assert_eq!(ask(30, 4), (STATUS_PORT_NOT_SET, 0, 4));
        assert_eq!(ask(31, 4), (0, 1, 4));
        assert_eq!(ask(26, 4), (0, PEB as u32, 4));
        assert_eq!(g.call(0x19, &[CURRENT_PROCESS, 7, D + 0x21, 4, 0]), STATUS_DATATYPE_MISALIGNMENT);
        assert_eq!(g.call(0x19, &[CURRENT_PROCESS, 7, D + 0x20, 4, 1]), STATUS_ACCESS_VIOLATION);

        assert_eq!(g.call(0x36, &[0x23, D + 0x80, 2, D + 0x90]), 0);
        assert_eq!((g.get(D + 0x80), g.get(D + 0x90), g.get(D + 0x94)), (0xA5A5_0100, 2, CANARY));
        assert_eq!(g.call(0x25, &[0xFFFF_FFFE, 0x11, D + 0x98, 1, 0]), 0);
        assert_eq!(g.get(D + 0x98), 0xA5A5_A501);
        assert_eq!(g.call(0x25, &[0xFFFF_FFFE, 0x11, D + 0x98, 4, 0]), STATUS_INFO_LENGTH_MISMATCH);
        assert_eq!(g.call(0x0F, &[0xdead_c0de]), STATUS_INVALID_HANDLE);
        assert_eq!(g.call(0xAB, &[D + 0xA0, 0, 0, 0]), 0);
        assert_eq!((g.get(D + 0xA0), g.get(D + 0xA4)), (0xd001, CANARY));

        assert_eq!(g.call(0x10, &[0xd001, 2, D + 0x100, 0x60, D + 0x90]), STATUS_INFO_LENGTH_MISMATCH);
        assert_eq!(g.get(D + 0x90), 0x78);
        assert_eq!(g.call(0x10, &[0xd001, 2, D + 0x100, 0x78, D + 0x90]), 0);
        assert_eq!((unicode_string(&g.mem, D + 0x100), g.get(D + 0x178)), ("DebugObject".to_string(), CANARY));

        assert_eq!(g.call(0xFB, &[0xFFFF_FFFE, D + 0x400]), 0);
        assert_eq!([0x400, 0x404, 0x418, 0x41C].map(|o| g.get(D + o)), [CANARY, 0, 0, CANARY]);
    }

    #[test]
    fn process_and_thread_information() {
        let mut g = Guest::new();
        assert_eq!(g.call(0x19, &[CURRENT_PROCESS, 0, D, 0x18, D + 0x20]), 0);
        assert_eq!([0, 4, 16, 0x18, 0x20].map(|o| g.get(D + o)), [0x103, PEB as u32, 0x1234, CANARY, 0x18]);
        assert_eq!(g.call(0x25, &[0xFFFF_FFFE, 0, D + 0x40, 0x1C, 0]), 0);
        assert_eq!([0x44, 0x48, 0x4C, 0x5C].map(|o| g.get(D + o)), [TEB as u32, 0x1234, 0x5678, CANARY]);

        let (params, path) = (DATA as u32 + 0x40_1000, "C:\\x\\a.exe");
        assert_eq!(params, PEB as u32 + 0x1_1000);
        g.mem.map_virtual_memory(params as u64, 0x1000, None, PAGE_WRITABLE);
        g.set(PEB as u32 + 0x10, params);
        g.set(params + 0x38, path.len() as u32 * 2);
        g.set(params + 0x3C, params + 0x100);
        let text: Vec<u8> = path.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        g.mem.write_gva(params as u64 + 0x100, &text);
        assert_eq!(g.call(0x19, &[CURRENT_PROCESS, 43, D + 0x800, 0x100, 0]), 0);
        assert_eq!(unicode_string(&g.mem, D + 0x800), path);
        assert_eq!(g.call(0x19, &[CURRENT_PROCESS, 27, D + 0x800, 0x100, 0]), 0);
        assert_eq!(unicode_string(&g.mem, D + 0x800), "\\Device\\HarddiskVolume3\\x\\a.exe");
        assert_eq!(g.call(0x19, &[CURRENT_PROCESS, 27, D + 0x800, 8, 0]), STATUS_INFO_LENGTH_MISMATCH);
    }

    /// What CreateToolhelp32Snapshot does: a reserved section, whose view is committed piece by piece
    #[test]
    fn a_view_of_a_reserved_section_can_be_committed() {
        let mut g = Guest::new();
        g.set(D, 0x10_0000);
        g.set(D + 4, 0);
        assert_eq!(g.call(0x4A, &[D + 8, 0xF001F, 0, D, 4, 0x0400_0000, 0]), 0);
        let section = g.get(D + 8);
        g.set(D + 0x10, 0);
        g.set(D + 0x14, 0);
        assert_eq!(g.call(0x28, &[section, CURRENT_PROCESS, D + 0x10, 0, 0, 0, D + 0x14, 1, 0, 4]), 0);
        let base = g.get(D + 0x10);
        g.set(D + 0x18, base + 0x1000);
        g.set(D + 0x1C, 0x2000);
        assert_eq!(g.call(0x18, &[CURRENT_PROCESS, D + 0x18, 0, D + 0x1C, MEM_COMMIT, 4]), 0);
        assert_eq!((g.get(D + 0x18), g.get(D + 0x1C)), (base + 0x1000, 0x2000));
        g.set(D + 0x1C, 0x20_0000); // more than the view has
        assert_eq!(g.call(0x18, &[CURRENT_PROCESS, D + 0x18, 0, D + 0x1C, MEM_COMMIT, 4]), STATUS_CONFLICTING_ADDRESSES);
    }

    #[test]
    fn system_information() {
        let mut g = Guest::new();
        assert_eq!(g.call(0x36, &[0, D, 0x2C, D + 0x80]), 0);
        assert_eq!([8, 0x18, 0x1C, 0x20, 0x2C, 0x80, 0x84].map(|o| g.get(D + o)),
            [0x1000, 0x1_0000, 0x1_0000, 0x7FFE_FFFF, CANARY, 0x2C, CANARY]);
        assert_ne!(g.get(D + 0x28), 0);
        assert_eq!(g.call(0x36, &[0, D, 0x40, 0]), STATUS_INFO_LENGTH_MISMATCH);

        assert_eq!(g.call(0x36, &[5, D + 0x100, 0, D + 0x80]), STATUS_INFO_LENGTH_MISMATCH);
        let need = g.get(D + 0x80);
        assert_eq!(g.call(0x36, &[5, D + 0x100, need, 0]), 0);
        let mut list = Vec::new();
        let mut at = D + 0x100;
        loop {
            list.push((unicode_string(&g.mem, at + 0x38), g.get(at + 0x44), g.get(at + 0x48)));
            if g.get(at) == 0 { break }
            at += g.get(at);
        }
        let entry = |n: &str, id: u32, parent: u32| (n.to_string(), id, parent);
        assert_eq!(list, [entry("", 0, 0), entry("System", 4, 0), entry("explorer.exe", PARENT_PROCESS, 0x0F00), entry("target.exe", 0x1234, PARENT_PROCESS)]);
        assert_eq!(g.get(D + 0x100 + need), CANARY);

        assert_eq!(g.call(0x36, &[11, D + 0x800, 0x1000, D + 0x80]), 0);
        assert_eq!((g.get(D + 0x800), g.get(D + 0x80)), (8, 4 + 8 * 0x11C));
        let mut s = [0u8; 21];
        g.mem.read_gva(D as u64 + 0x800 + 4 + 0x1C, &mut s);
        assert_eq!(&s, b"\\SystemRoot\\system32\\");

        g.set(D, 0x5253_4D42);
        assert_eq!(g.call(0x36, &[0x4C, D, 16, D + 0x80]), STATUS_BUFFER_TOO_SMALL);
        assert_eq!((g.get(D + 12), g.get(D + 0x80)), (0x300, 0x310));
    }

    /// Pointers the program made up must give an error or nothing, not stop the emulator.
    #[test]
    fn bad_pointers() {
        let mut g = Guest::new();
        for ssn in (0..0x200).filter(|s| *s != 0x2C) {
            for v in [0, 1, 0xFFFF_FFFC, 0xFFFF_FFFF] {
                for class in [0, 2, 3, 5, 9, 11, 27, 0x4C] {
                    g.call(ssn, &[v, class, v, v, v, v, v, v, v, v, v]);
                    g.call(ssn, &[class, v, v, v, class, v, v, v, v, v, v]);
                }
            }
        }
        assert_eq!(g.get(TEB as u32 + 0x30), PEB as u32);
    }

    #[test]
    fn copies_messages_and_exit() {
        let mut g = Guest::new();
        g.set(D + 0x100, 0x1234_5678);
        assert_eq!(g.call(0x3A, &[CURRENT_PROCESS, D + 0x200, D + 0x100, 4, D + 0x300]), 0);
        assert_eq!([0x200, 0x204, 0x300, 0x304].map(|o| g.get(D + o)), [0x1234_5678, CANARY, 4, CANARY]);
        assert_eq!(g.call(0x3F, &[CURRENT_PROCESS, 0x0900_0000, D + 0x200, 4, D + 0x300]), STATUS_PARTIAL_COPY);
        assert_eq!(g.call(0x3F, &[0x44, D, D + 0x200, 4, 0]), STATUS_INVALID_HANDLE);

        let n = g.name("File corrupted!") + 0x20;
        g.set(D, n);
        assert_eq!(g.call(0x176, &[0x5000_0018, 1, 1, D, 0, 0]), 0);
        assert_eq!(g.h.last_message, "File corrupted!");
        assert!(!g.h.process_terminated);
        g.call(0x2C, &[CURRENT_PROCESS, 0]);
        assert!(g.h.process_terminated);
        assert_eq!(g.call(0xC9, &[D, 0, 0, CURRENT_PROCESS, 0x40_1000, 7, 0, 0, 0, 0, 0]), 0);
        assert_eq!((g.get(D + 4), g.h.pending_threads.clone()), (CANARY, vec![(0x40_1000, 7)]));
    }
}
