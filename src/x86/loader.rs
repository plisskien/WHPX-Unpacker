//! What the 32-bit Windows loader does before the first instruction of a program runs.
//!
//! The guest starts as a copy of a 32-bit notepad.exe. This module puts the protected file in its place (PEB32 and
//! loader lists), adds the system DLLs notepad does not use, fills the import tables and maps the clean DLL copies
//! protectors compare with.
//!
//! * Only DLLs of the fixed system list are added, only from SysWOW64, never anything next to the sample.
//! * **The entry points of added DLLs are not run**, and neither are their TLS callbacks. A DLL that needs its
//!   DllMain before its functions work (msvcp140, comctl32 ...) is mapped and bound but not initialised.
//! * Exports are read from the modules in guest memory, not from the files: notepad can have another version of a DLL
//!   loaded (comctl32 from WinSxS).
//!
//! Structure offsets were read from a running SysWOW64\notepad.exe on Windows 11 24H2.

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use crate::bypasses::loader::{is_safe_system_dll, parse_peb32_modules, SYNTHETIC_TRAMPOLINE_BASE_32};
use crate::x64::modules::name_hash;
use crate::x64::syscall::{section_protect, vad_seed, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE};
use crate::hypervisor::paging::PAGE_WRITABLE;
use crate::hypervisor::GuestMemoryManager;
use crate::template::{GuestSetupContext, TargetType};
use crate::x86::layout::{EXTRA_DLLS, EXTRA_DLLS_END, LOADER_DATA, LOADER_DATA_SIZE, OWN_FILE, VIEWS};

// PEB32
const PEB_LDR: u64 = 0x0C;
const PEB_PARAMETERS: u64 = 0x10;
const PEB_HEAP: u64 = 0x18;
const PEB_NT_GLOBAL_FLAG: u64 = 0x68;
const PEB_OS_VERSION: u64 = 0xA4;
// RTL_USER_PROCESS_PARAMETERS32
const PARAM_IMAGE_PATH: u64 = 0x38;
const PARAM_COMMAND_LINE: u64 = 0x40;
const PARAM_WINDOW_FLAGS: u64 = 0x68;
// HEAP32
const HEAP_FLAGS: u64 = 0x40;
const HEAP_FORCE_FLAGS: u64 = 0x44;
/// KUSER_SHARED_DATA.Cookie, which ntdll encodes pointers with.
const SHARED_DATA_COOKIE: u64 = 0x7FFE_0330;
// PEB_LDR_DATA32: list heads. The same list links sit at 0x00, 0x08 and 0x10 of an entry.
const LDR_LISTS: [u64; 3] = [0x0C, 0x14, 0x1C];
// LDR_DATA_TABLE_ENTRY32
const ENTRY_DLL_BASE: u64 = 0x18;
const ENTRY_POINT: u64 = 0x1C;
const ENTRY_IMAGE_SIZE: u64 = 0x20;
const ENTRY_FULL_NAME: u64 = 0x24;
const ENTRY_BASE_NAME: u64 = 0x2C;
const ENTRY_HASH_LINKS: u64 = 0x3C;
const ENTRY_TIMESTAMP: u64 = 0x44;
const ENTRY_BASE_NODE: u64 = 0x68; // tree by address: left, right, parent
const ENTRY_MAPPING_NODE: u64 = 0x74;
const ENTRY_ORIGINAL_BASE: u64 = 0x80;
const ENTRY_NAME_HASH: u64 = 0x90;
const ENTRY_SIZE: usize = 0xA8;

/// Strings of the target in LOADER_DATA: one slot each for path, command line, module path, module name and
/// the ANSI command line.
const STRING_SLOT: u64 = 0x2000;
/// Loader entries of added modules with their names behind them.
const NEW_ENTRIES: u64 = LOADER_DATA + 0x1_0000;
const NEW_ENTRY_STEP: u64 = 0x400;

/// Forwarders and API sets may lead from one DLL to the next. Real chains have two or three steps.
const MAX_FORWARDS: u32 = 8;

fn r32(mem: &GuestMemoryManager, a: u64) -> u32 {
    let mut b = [0u8; 4];
    if mem.read_gva(a, &mut b) { u32::from_le_bytes(b) } else { 0 }
}

fn w32(mem: &mut GuestMemoryManager, a: u64, v: u32) {
    mem.write_gva(a, &v.to_le_bytes());
}

/// UNICODE_STRING32 { u16 length, u16 maximum, u32 buffer } and its text. Too long texts are cut to `room` bytes.
fn write_unicode_string32(mem: &mut GuestMemoryManager, at: u64, buffer: u64, text: &str, room: usize) {
    let mut raw: Vec<u8> = text.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    raw.truncate((room.min(0xFFFE) & !1) - 2);
    let len = raw.len() as u16;
    raw.extend_from_slice(&[0, 0]);
    mem.write_gva(buffer, &raw);
    mem.write_gva(at, &len.to_le_bytes());
    mem.write_gva(at + 2, &(len + 2).to_le_bytes());
    w32(mem, at + 4, buffer as u32);
}

// ---------------------------------------------------------------------------------------------------------------------
// PE32 images

/// Symbol of an import table.
#[derive(Clone, Debug, PartialEq)]
enum Symbol {
    Name(String),
    Ordinal(u32),
}

impl std::fmt::Display for Symbol {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Symbol::Name(n) => write!(f, "{}", n),
            Symbol::Ordinal(o) => write!(f, "#{}", o),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Export {
    Rva(u32),
    Forward(String, Symbol),
}

#[derive(Default)]
struct Exports {
    names: HashMap<String, Export>,
    ordinals: HashMap<u32, Export>,
}

impl Exports {
    fn get(&self, s: &Symbol) -> Option<&Export> {
        match s {
            Symbol::Name(n) => self.names.get(n),
            Symbol::Ordinal(o) => self.ordinals.get(o),
        }
    }
}

/// A PE32 file laid out as in memory: index = RVA.
struct Image {
    data: Vec<u8>,
}

impl Image {
    /// Lay out a file like the loader. None = not a 32-bit x86 PE file.
    fn from_file(file: &[u8]) -> Option<Self> {
        let head = Image { data: file.get(..0x1000.min(file.len()))?.to_vec() };
        let nt = head.nt()?;
        let size = head.u32(nt + 24 + 56)? as usize;
        if !(0x1000..0x7000_0000).contains(&size) {
            return None;
        }
        let headers = (head.u32(nt + 24 + 60)? as usize).min(file.len()).min(size);
        let mut data = vec![0u8; size];
        data[..headers].copy_from_slice(&file[..headers]);
        let laid_out = Image { data };
        let sections = laid_out.sections();
        let mut data = laid_out.data;
        for s in &sections {
            let (va, off) = (s.rva as usize, s.raw_offset as usize);
            if va >= size || off >= file.len() {
                continue;
            }
            // pages behind VirtualSize are not mapped, file data there is not loaded
            let room = if s.size != 0 { (s.size as usize + 0xFFF) & !0xFFF } else { s.raw_size as usize };
            let n = (s.raw_size as usize).min(room).min(file.len() - off).min(size - va);
            data[va..va + n].copy_from_slice(&file[off..off + n]);
        }
        Some(Image { data })
    }

    /// A DLL from SysWOW64. `name` must be a plain file name.
    fn from_system(name: &str) -> Option<Self> {
        if name.contains(['\\', '/', ':']) {
            return None;
        }
        Self::from_file(&fs::read(crate::system::syswow64(name)).ok()?)
    }

    /// A module as it is in the guest. Pages that are not there read as zero.
    fn from_guest(mem: &GuestMemoryManager, base: u64) -> Option<Self> {
        let mut head = vec![0u8; 0x1000];
        if !mem.read_gva(base, &mut head) {
            return None;
        }
        let head = Image { data: head };
        let size = head.u32(head.nt()? + 24 + 56)? as usize;
        if !(0x1000..0x1000_0000).contains(&size) {
            return None;
        }
        let mut data = vec![0u8; size];
        for (i, page) in data.chunks_mut(0x1000).enumerate() {
            mem.read_gva(base + i as u64 * 0x1000, page);
        }
        Some(Image { data })
    }

    fn u16(&self, o: usize) -> Option<u16> {
        Some(u16::from_le_bytes(self.data.get(o..o.checked_add(2)?)?.try_into().unwrap()))
    }

    fn u32(&self, o: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.data.get(o..o.checked_add(4)?)?.try_into().unwrap()))
    }

    fn text(&self, o: usize) -> Option<String> {
        let b = self.data.get(o..)?;
        let end = b.iter().take(512).position(|c| *c == 0)?;
        Some(String::from_utf8_lossy(&b[..end]).to_string())
    }

    /// Offset of the PE header of an x86 PE32 image.
    fn nt(&self) -> Option<usize> {
        let nt = self.u32(0x3C)? as usize;
        let ok = self.u16(0)? == 0x5A4D && self.u32(nt)? == 0x4550 && self.u16(nt + 4)? == 0x14C && self.u16(nt + 24)? == 0x10B;
        ok.then_some(nt)
    }

    fn header(&self, field: usize) -> u32 {
        self.nt().and_then(|nt| self.u32(nt + field)).unwrap_or(0)
    }

    fn timestamp(&self) -> u32 { self.header(8) }
    fn entry(&self) -> u32 { self.header(24 + 16) }
    fn base(&self) -> u32 { self.header(24 + 28) }

    /// Data directory (RVA, size); (0, 0) = not there.
    fn directory(&self, index: usize) -> (u32, u32) {
        if index as u32 >= self.header(24 + 92) {
            return (0, 0);
        }
        (self.header(24 + 96 + index * 8), self.header(24 + 100 + index * 8))
    }

    fn sections(&self) -> Vec<Section> {
        let Some(nt) = self.nt() else { return Vec::new() };
        let count = self.u16(nt + 6).unwrap_or(0) as usize;
        let table = nt + 24 + self.u16(nt + 20).unwrap_or(0) as usize;
        (0..count).map_while(|i| {
            let o = table + i * 40;
            Some(Section { size: self.u32(o + 8)?, rva: self.u32(o + 12)?, raw_size: self.u32(o + 16)?,
                raw_offset: self.u32(o + 20)?, flags: self.u32(o + 36)? })
        }).collect()
    }

    /// Apply the base relocations for a load address and write that address into the header, as Windows does.
    /// False = the image has to move but has no (or a broken) relocation table.
    fn relocate(&mut self, to: u32) -> bool {
        let delta = to.wrapping_sub(self.base());
        if delta == 0 {
            return true;
        }
        let (start, size) = self.directory(5);
        if start == 0 || size == 0 {
            return false;
        }
        let (mut at, end) = (start as usize, start as usize + size as usize);
        while at + 8 <= end {
            let (Some(page), Some(block)) = (self.u32(at), self.u32(at + 4)) else { return false };
            if block == 0 {
                break;
            }
            if block < 8 || at + block as usize > end {
                return false;
            }
            for o in (at + 8..at + block as usize).step_by(2) {
                let Some(e) = self.u16(o) else { return false };
                match e >> 12 {
                    0 => {} // padding
                    3 => {
                        let a = page as usize + (e & 0xFFF) as usize;
                        let Some(v) = self.u32(a) else { return false };
                        self.data[a..a + 4].copy_from_slice(&v.wrapping_add(delta).to_le_bytes());
                    }
                    _ => return false,
                }
            }
            at += block as usize;
        }
        if let Some(nt) = self.nt() {
            self.data[nt + 24 + 28..nt + 24 + 32].copy_from_slice(&to.to_le_bytes());
        }
        true
    }

    fn exports(&self) -> Exports {
        let mut out = Exports::default();
        let (dir, dir_size) = self.directory(0);
        if dir == 0 {
            return out;
        }
        let d = dir as usize;
        let field = |o: usize| self.u32(d + o).unwrap_or(0);
        let (first, functions, names) = (field(16), field(20).min(0x1_0000), field(24).min(0x1_0000));
        let (functions_at, names_at, indexes_at) = (field(28) as usize, field(32) as usize, field(36) as usize);
        let export = |i: u32| -> Option<Export> {
            let rva = self.u32(functions_at + i as usize * 4)?;
            if rva == 0 {
                return None;
            }
            if rva < dir || rva >= dir.saturating_add(dir_size) {
                return Some(Export::Rva(rva));
            }
            let text = self.text(rva as usize)?;
            let (dll, symbol) = text.rsplit_once('.')?;
            let symbol = match symbol.strip_prefix('#') {
                Some(o) => Symbol::Ordinal(o.parse().ok()?),
                None => Symbol::Name(symbol.to_string()),
            };
            Some(Export::Forward(dll_name(dll), symbol))
        };
        for i in 0..functions {
            if let Some(e) = export(i) {
                out.ordinals.insert(first + i, e);
            }
        }
        for i in 0..names as usize {
            let name = self.u32(names_at + i * 4).and_then(|n| self.text(n as usize));
            let index = self.u16(indexes_at + i * 2);
            if let (Some(name), Some(index)) = (name, index) {
                if let Some(e) = out.ordinals.get(&(first + index as u32)) {
                    let e = e.clone();
                    out.names.insert(name, e);
                }
            }
        }
        out
    }

    /// Import table: DLL and (RVA of the address slot, symbol) for each import.
    fn imports(&self) -> Vec<(String, Vec<(u32, Symbol)>)> {
        let mut out = Vec::new();
        let (dir, _) = self.directory(1);
        if dir == 0 {
            return out;
        }
        for i in 0..4096 {
            let d = dir as usize + i * 20;
            let (Some(lookup), Some(name), Some(slots)) = (self.u32(d), self.u32(d + 12), self.u32(d + 16)) else { break };
            if name == 0 && slots == 0 {
                break;
            }
            let Some(dll) = self.text(name as usize) else { continue };
            if name == 0 || slots == 0 {
                continue;
            }
            // files bound by old linkers have no lookup table, the slots hold the names then
            let lookup = if lookup != 0 { lookup } else { slots };
            let mut symbols = Vec::new();
            for n in 0..0x1_0000u32 {
                let v = self.u32(lookup as usize + n as usize * 4).unwrap_or(0);
                if v == 0 {
                    break;
                }
                let symbol = if v & 0x8000_0000 != 0 {
                    Symbol::Ordinal(v & 0xFFFF)
                } else {
                    Symbol::Name(self.text(v as usize + 2).unwrap_or_default())
                };
                symbols.push((slots + n * 4, symbol));
            }
            out.push((dll_name(&dll), symbols));
        }
        out
    }

    /// Copy the image into guest memory and describe it for NtQueryVirtualMemory.
    fn map(&self, mem: &mut GuestMemoryManager, base: u64) {
        mem.map_virtual_memory(base, self.data.len(), Some(&self.data), PAGE_WRITABLE);
        vad_seed(base, 0x1000, base, 0x80, 0x02, MEM_COMMIT, MEM_IMAGE);
        for s in self.sections() {
            let size = (s.size.max(1) as u64 + 0xFFF) & !0xFFF;
            vad_seed(base + s.rva as u64, size, base, 0x80, section_protect(s.flags), MEM_COMMIT, MEM_IMAGE);
        }
    }
}

struct Section {
    rva: u32,
    size: u32,
    raw_offset: u32,
    raw_size: u32,
    flags: u32,
}

/// Lower case, with ".dll" if there is no extension (forwarders have none).
fn dll_name(name: &str) -> String {
    let n = name.trim().to_lowercase();
    if n.ends_with(".dll") || n.ends_with(".drv") || n.ends_with(".exe") { n } else { format!("{}.dll", n) }
}

fn is_api_set(dll: &str) -> bool {
    dll.starts_with("api-ms-") || dll.starts_with("ext-ms-")
}

/// DLLs that can implement an API set, the most likely one first. The first that has the function is taken.
fn api_set_hosts(dll: &str) -> Vec<&'static str> {
    let first: &[&'static str] = if dll.starts_with("api-ms-win-crt-") {
        return vec!["ucrtbase.dll"];
    } else if dll.contains("-ntuser-") {
        &["user32.dll"]
    } else if dll.contains("-gdi-") {
        &["gdi32.dll", "gdi32full.dll"]
    } else if dll.contains("-com-") || dll.contains("-winrt-") {
        &["combase.dll", "ole32.dll"]
    } else if dll.contains("-security-") || dll.contains("-service-") || dll.contains("-eventing-") {
        &["kernelbase.dll", "sechost.dll", "advapi32.dll"]
    } else if dll.contains("-shcore-") {
        &["shcore.dll"]
    } else {
        &[]
    };
    let mut out = first.to_vec();
    for h in ["kernelbase.dll", "kernel32.dll", "ntdll.dll", "ucrtbase.dll", "user32.dll", "gdi32.dll", "advapi32.dll",
              "sechost.dll", "combase.dll", "shcore.dll", "shlwapi.dll", "rpcrt4.dll"] {
        if !out.contains(&h) {
            out.push(h);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// The module lists of the guest

fn insert_before(mem: &mut GuestMemoryManager, head: u64, node: u64) {
    let last = r32(mem, head + 4);
    w32(mem, node, head as u32);
    w32(mem, node + 4, last);
    w32(mem, last as u64, node as u32);
    w32(mem, head + 4, node as u32);
}

fn unlink(mem: &mut GuestMemoryManager, node: u64) {
    let (next, last) = (r32(mem, node), r32(mem, node + 4));
    w32(mem, last as u64, next);
    w32(mem, next as u64 + 4, last);
}

/// Entries of the load order list.
fn entries(mem: &GuestMemoryManager, peb32: u64) -> Vec<u64> {
    let ldr = r32(mem, peb32 + PEB_LDR) as u64;
    let head = ldr + LDR_LISTS[0];
    let mut out = Vec::new();
    let mut e = r32(mem, head) as u64;
    while ldr != 0 && e != 0 && e != head && out.len() < 300 {
        out.push(e);
        e = r32(mem, e) as u64;
    }
    out
}

fn entry_name(mem: &GuestMemoryManager, entry: u64) -> String {
    let len = (r32(mem, entry + ENTRY_BASE_NAME) & 0xFFFF) as usize;
    let mut n = vec![0u8; len.min(520)];
    mem.read_gva(r32(mem, entry + ENTRY_BASE_NAME + 4) as u64, &mut n);
    String::from_utf16_lossy(&n.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
}

/// ntdll's hash table of module names, 32 list heads inside ntdll. An existing entry leads to its own head, and that
/// gives the table. Only accepted if two entries agree on it.
fn hash_table(mem: &GuestMemoryManager, peb32: u64) -> Option<u64> {
    let ntdll = module_base(mem, peb32, "ntdll.dll");
    let size = Image::from_guest(mem, ntdll)?.data.len() as u64;
    let mut found: Option<u64> = None;
    for e in entries(mem, peb32) {
        let hash = r32(mem, e + ENTRY_NAME_HASH);
        if hash != name_hash(&entry_name(mem, e)) {
            continue;
        }
        let mut l = r32(mem, e + ENTRY_HASH_LINKS) as u64;
        for _ in 0..64 {
            if l >= ntdll && l < ntdll + size {
                break;
            }
            l = r32(mem, l) as u64;
        }
        if l < ntdll || l >= ntdll + size {
            continue;
        }
        let table = l - (hash as u64 & 31) * 8;
        match found {
            Some(t) if t == table => return found,
            Some(_) => return None,
            None => found = Some(table),
        }
    }
    None
}

/// Put an entry into the tree by address: from any node up to the root, then down to a free place. Not balanced, which
/// lookups do not need.
fn insert_in_tree(mem: &mut GuestMemoryManager, known: u64, new: u64) -> bool {
    let base = r32(mem, new + ENTRY_DLL_BASE);
    let mut node = known + ENTRY_BASE_NODE;
    for _ in 0..64 {
        let parent = r32(mem, node + 8) as u64 & !7;
        if parent == 0 {
            break;
        }
        node = parent;
    }
    for _ in 0..64 {
        let side = if base < r32(mem, node - ENTRY_BASE_NODE + ENTRY_DLL_BASE) { 0 } else { 4 };
        let child = r32(mem, node + side) as u64;
        if child == 0 {
            let n = new + ENTRY_BASE_NODE;
            w32(mem, node + side, n as u32);
            w32(mem, n, 0);
            w32(mem, n + 4, 0);
            w32(mem, n + 8, node as u32 | 1);
            return true;
        }
        node = child;
    }
    false
}

/// Handler table and number of handlers of an image, as Windows notes them: -1 for "has no exception handlers", 0 for
/// "does not say" (no SafeSEH).
fn exception_values(image: &Image) -> (u32, u32) {
    if image.header(24 + 70) & 0x400 != 0 {
        return (u32::MAX, u32::MAX); // IMAGE_DLLCHARACTERISTICS_NO_SEH
    }
    let config = image.directory(10).0 as usize;
    if config != 0 && image.u32(config).unwrap_or(0) >= 0x48 {
        let (table, count) = (image.u32(config + 0x40).unwrap_or(0), image.u32(config + 0x44).unwrap_or(0));
        if table != 0 && count != 0 {
            return (table, count);
        }
    }
    (0, 0)
}

/// ntdll's table of all images (KiUserInvertedFunctionTable, without an export in 32-bit): header { count, max, epoch,
/// overflow }, then { handler table, base, size, handlers }. Entry 0 is ntdll. The others are sorted by base, and their
/// first value is encoded.
/// GetProcAddress ends the process (fast fail 0x18) for a module that is not in it.
fn register_exception_data(mem: &mut GuestMemoryManager, peb32: u64, image: &Image, base: u32) -> Result<(), &'static str> {
    let at = module_base(mem, peb32, "ntdll.dll");
    let ntdll = Image::from_guest(mem, at).ok_or("ntdll was not found")?;
    let size = ntdll.data.len() as u32;
    let cookie = r32(mem, SHARED_DATA_COOKIE);
    let encode = |v: u32| (v ^ cookie).rotate_right(cookie & 31);
    let own = exception_values(&ntdll);
    let first: Vec<u8> = [own.0, at as u32, size, own.1].iter().flat_map(|v| v.to_le_bytes()).collect();
    let table = ntdll.sections().iter().filter(|s| s.flags & 0x2000_0000 == 0)
        .flat_map(|s| (s.rva as usize..(s.rva as usize + s.size as usize).min(ntdll.data.len()).saturating_sub(0x20)).step_by(4))
        .find(|o| ntdll.data[o + 0x10..o + 0x20] == first[..]).ok_or("ntdll's table of images was not recognised")? as u64 + at;
    let (count, max) = (r32(mem, table), r32(mem, table + 4));
    if count == 0 || count >= max || max > 0x1000 {
        return Err("ntdll's table of images is full or not recognised");
    }
    let mut raw = vec![0u8; count as usize * 0x10];
    mem.read_gva(table + 0x10, &mut raw);
    let mut all: Vec<[u8; 0x10]> = raw.chunks_exact(0x10).map(|c| c.try_into().unwrap()).collect();
    let value = |e: &[u8; 0x10], i: usize| u32::from_le_bytes(e[4 * i..4 * i + 4].try_into().unwrap());
    let base_of = |e: &[u8; 0x10]| value(e, 1);
    // a DLL with handlers has their table inside itself: that checks the encoding
    let inside = |e: &[u8; 0x10]| (value(e, 0).rotate_left(cookie & 31) ^ cookie).wrapping_sub(value(e, 1)) < value(e, 2);
    if !all.iter().skip(1).filter(|e| !matches!(value(e, 3), 0 | u32::MAX)).all(inside) {
        return Err("ntdll encodes its table of images in another way");
    }
    // notepad.exe is gone if the target lies over it. Its entry would answer for the target's handlers there and refuse them.
    let end = base.saturating_add(image.data.len() as u32);
    let ntdll_entry = all.remove(0);
    all.retain(|e| base_of(e) >= end || base_of(e).saturating_add(value(e, 2)) <= base);
    all.insert(0, ntdll_entry);
    let (mut handlers, number) = exception_values(image);
    // an image read from its file still has the address the file asks for
    if handlers.wrapping_sub(image.base()) < image.data.len() as u32 {
        handlers = handlers.wrapping_sub(image.base()).wrapping_add(base);
    }
    let mut new = [0u8; 0x10];
    for (i, v) in [encode(handlers), base, image.data.len() as u32, number].iter().enumerate() {
        new[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    let place = all.iter().skip(1).position(|e| base_of(e) > base).map(|i| i + 1).unwrap_or(all.len());
    all.insert(place, new);
    mem.write_gva(table + 0x10, &all.concat());
    w32(mem, table, all.len() as u32);
    Ok(())
}

struct Module<'a> {
    name: &'a str,
    path: &'a str,
    base: u32,
    entry: u32,
    size: u32,
    timestamp: u32,
}

/// Add a module to the three loader lists, the hash table by name (GetModuleHandle) and the tree by address
/// (RtlPcToFileHeader). `index` counts the entries made so far.
fn add_entry(mem: &mut GuestMemoryManager, peb32: u64, m: &Module, index: u64) -> Result<(), String> {
    let ldr = r32(mem, peb32 + PEB_LDR) as u64;
    let all = entries(mem, peb32);
    // the last loaded module is an ordinary DLL; the first two are the program and ntdll
    let model = *all.iter().skip(2).last().ok_or("no loader entry to copy")?;
    let new = NEW_ENTRIES + index * NEW_ENTRY_STEP;
    if new + NEW_ENTRY_STEP > LOADER_DATA + LOADER_DATA_SIZE {
        return Err("no room for another loader entry".into());
    }
    let table = hash_table(mem, peb32);
    let mut b = [0u8; ENTRY_SIZE];
    mem.read_gva(model, &mut b);
    mem.write_gva(new, &b);
    write_unicode_string32(mem, new + ENTRY_FULL_NAME, new + 0x100, m.path, 0x200);
    write_unicode_string32(mem, new + ENTRY_BASE_NAME, new + 0x300, m.name, 0x100);
    w32(mem, new + ENTRY_DLL_BASE, m.base);
    w32(mem, new + ENTRY_POINT, if m.entry != 0 { m.base + m.entry } else { 0 });
    w32(mem, new + ENTRY_IMAGE_SIZE, m.size);
    w32(mem, new + ENTRY_TIMESTAMP, m.timestamp);
    w32(mem, new + ENTRY_ORIGINAL_BASE, m.base);
    mem.write_gva(new + ENTRY_MAPPING_NODE, &[0u8; 12]); // tree by file, used only while loading
    for (i, list) in LDR_LISTS.iter().enumerate() {
        insert_before(mem, ldr + list, new + i as u64 * 8);
    }
    let hash = name_hash(m.name);
    w32(mem, new + ENTRY_NAME_HASH, hash);
    let links = new + ENTRY_HASH_LINKS;
    match table {
        Some(t) => insert_before(mem, t + (hash as u64 & 31) * 8, links),
        None => {
            // an empty list of its own, so that unlinking it does no harm
            w32(mem, links, links as u32);
            w32(mem, links + 4, links as u32);
        }
    }
    if !insert_in_tree(mem, model, new) {
        return Err("the tree of modules by address was not recognised".into());
    }
    if table.is_none() {
        return Err("ntdll's module hash table was not recognised, GetModuleHandle will not find it".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------------
// Loading and binding

struct Linker<'a> {
    mem: &'a mut GuestMemoryManager,
    peb32: u64,
    modules: HashMap<String, u32>,
    exports: HashMap<String, Rc<Exports>>,
    next_base: u64,
    added: u64,
    /// DLLs that could not be added, so that the reason is logged once.
    refused: Vec<String>,
}

impl<'a> Linker<'a> {
    fn new(mem: &'a mut GuestMemoryManager, peb32: u64) -> Self {
        let modules = parse_peb32_modules(mem, peb32);
        Self { mem, peb32, modules, exports: HashMap::new(), next_base: EXTRA_DLLS, added: 0, refused: Vec::new() }
    }

    /// Base of a module, loaded from SysWOW64 if it is not there yet.
    fn ensure(&mut self, dll: &str) -> Option<u32> {
        if let Some(b) = self.modules.get(dll) {
            return Some(*b);
        }
        if self.refused.iter().any(|r| r == dll) {
            return None;
        }
        match self.load(dll) {
            Ok(b) => Some(b),
            Err(e) => {
                println!("[-] Guest loader (x86): {} not added: {}", dll, e);
                self.refused.push(dll.to_string());
                None
            }
        }
    }

    fn load(&mut self, dll: &str) -> Result<u32, String> {
        if is_api_set(dll) || !is_safe_system_dll(dll) {
            return Err("not on the list of system DLLs".into());
        }
        let mut image = Image::from_system(dll).ok_or("no 32-bit DLL of this name in SysWOW64")?;
        let size = image.data.len() as u64;
        let base = self.next_base;
        if base + size > EXTRA_DLLS_END {
            return Err("no address space left for it".into());
        }
        if !image.relocate(base as u32) {
            return Err("its relocation table is missing or broken".into());
        }
        self.next_base = (base + size + 0xFFFF) & !0xFFFF;
        image.map(self.mem, base);
        // known before its own imports are bound: DLLs that import each other end here
        self.modules.insert(dll.to_string(), base as u32);
        self.exports.insert(dll.to_string(), Rc::new(image.exports()));
        self.bind(&image, base, dll);
        let index = self.added;
        self.added += 1;
        let m = Module { name: dll, path: &crate::system::system32(dll), base: base as u32,
            entry: image.entry(), size: size as u32, timestamp: image.timestamp() };
        println!("[+] Guest loader (x86): {} added at {:#x} (its DllMain is not run)", dll, base);
        if let Err(e) = add_entry(self.mem, self.peb32, &m, index) {
            println!("[-] Guest loader (x86): {}: {}", dll, e);
        }
        if let Err(e) = register_exception_data(self.mem, self.peb32, &image, base as u32) {
            println!("[-] Guest loader (x86): {}: {}, so GetProcAddress will not work on it", dll, e);
        }
        Ok(base as u32)
    }

    fn exports_of(&mut self, dll: &str) -> Option<Rc<Exports>> {
        if let Some(e) = self.exports.get(dll) {
            return Some(e.clone());
        }
        let base = self.ensure(dll)?;
        if let Some(e) = self.exports.get(dll) {
            return Some(e.clone()); // just loaded
        }
        let e = Rc::new(Image::from_guest(self.mem, base as u64).map(|i| i.exports()).unwrap_or_default());
        self.exports.insert(dll.to_string(), e.clone());
        Some(e)
    }

    /// Address of an export, through API sets and forwarders.
    fn resolve(&mut self, dll: &str, symbol: &Symbol, depth: u32) -> Option<u32> {
        if depth > MAX_FORWARDS {
            return None;
        }
        if is_api_set(dll) {
            // ordinals mean something else in every DLL, API sets are imported by name
            let Symbol::Name(_) = symbol else { return None };
            for host in api_set_hosts(dll) {
                if !self.modules.contains_key(host) && !is_safe_system_dll(host) {
                    continue;
                }
                if let Some(a) = self.resolve(host, symbol, depth + 1) {
                    return Some(a);
                }
            }
            return None;
        }
        let export = self.exports_of(dll)?.get(symbol).cloned()?;
        match export {
            Export::Rva(rva) => Some(self.modules.get(dll)? + rva),
            Export::Forward(to, symbol) => self.resolve(&to, &symbol, depth + 1),
        }
    }

    /// Fill the import table of an image mapped at `base`. Returns (found, missing).
    fn bind(&mut self, image: &Image, base: u64, what: &str) -> (usize, usize) {
        let (mut found, mut missing) = (0, 0);
        for (dll, symbols) in image.imports() {
            if !is_api_set(&dll) {
                self.ensure(&dll);
            }
            let mut not_found = Vec::new();
            for (slot, symbol) in symbols {
                let address = self.resolve(&dll, &symbol, 0);
                w32(self.mem, base + slot as u64, address.unwrap_or(SYNTHETIC_TRAMPOLINE_BASE_32 as u32));
                match address {
                    Some(_) => found += 1,
                    None => not_found.push(symbol.to_string()),
                }
            }
            if !not_found.is_empty() {
                missing += not_found.len();
                println!("[-] Guest loader (x86): {} imports from {} not found, answered with 0: {}", what, dll, not_found.join(", "));
            }
        }
        (found, missing)
    }
}

/// Security products hook the system DLLs of every process, so also those of the helper process. Put the code from
/// disk back, relocated to where the DLL is.
fn restore_clean_code(mem: &mut GuestMemoryManager, name: &str, base: u64) {
    let (Some(mut disk), Some(loaded)) = (Image::from_system(name), Image::from_guest(mem, base)) else { return };
    if disk.data.len() != loaded.data.len() || disk.timestamp() != loaded.timestamp() || !disk.relocate(base as u32) {
        println!("[-] {} in the guest is not the file in SysWOW64, its code is left as it is", name);
        return;
    }
    let iat = disk.directory(12);
    let mut changed = 0;
    for s in disk.sections() {
        // an import address table inside the code would be overwritten with the values from disk
        let holds_iat = iat.0 != 0 && iat.0 >= s.rva && iat.0 < s.rva.saturating_add(s.size);
        if s.flags & 0x2000_0000 == 0 || holds_iat {
            continue;
        }
        let start = s.rva as usize;
        let end = (start + s.size as usize).min(disk.data.len());
        if start < end {
            changed += (start..end).filter(|i| disk.data[*i] != loaded.data[*i]).count();
            mem.write_gva(base + start as u64, &disk.data[start..end]);
        }
    }
    println!("[+] Restored clean code of SysWOW64\\{} at {:#x} ({} bytes were different)", name, base, changed);
}

/// Clean copies of the system DLLs, which protectors map from \KnownDlls32 and compare with the loaded ones.
///
/// The copies hold the relocated code for the address where the DLL is **loaded**, not for the address of the copy.
/// Windows relocates an image section once, when it is created, for the address it chose for the whole system. A second
/// view at another address (STATUS_IMAGE_NOT_AT_BASE) shows the same pages. So copy and loaded DLL are equal byte for
/// byte, except for data that changed and hooks. A DLL that is not loaded is relocated for the address of its copy.
fn map_clean_views(mem: &mut GuestMemoryManager, peb32: u64) {
    for (_, name, at) in VIEWS.iter().take(5) {
        let Some(mut image) = Image::from_system(name) else {
            println!("[-] Clean view of SysWOW64\\{} not mapped: no such 32-bit DLL", name);
            continue;
        };
        let loaded = module_base(mem, peb32, name);
        if !image.relocate(if loaded != 0 { loaded as u32 } else { *at as u32 }) {
            println!("[-] Clean view of SysWOW64\\{} not mapped: its relocation table is missing or broken", name);
            continue;
        }
        image.map(mem, *at);
    }
}

/// The 64-bit PEB of a 32-bit process: the page below the 32-bit one. Its loader list pointer lies in the 64-bit ntdll, so
/// it does not fit into 32 bits; that tells it from another page.
fn peb64_of(mem: &GuestMemoryManager, peb32: u64) -> Option<u64> {
    let at = peb32.checked_sub(0x1000)?;
    let ldr_high = r32(mem, at + 0x1C);
    (ldr_high != 0 && ldr_high < 0x8000).then_some(at)
}

/// PEB32 fields a debugger or a test run changes.
fn clean_peb(mem: &mut GuestMemoryManager, peb32: u64) {
    use crate::wrong::is;
    mem.write_gva(peb32 + 0x02, &[is("peb-debugged") as u8]);
    w32(mem, peb32 + PEB_NT_GLOBAL_FLAG, if is("nt-global-flag") { 0x70 } else { 0 });
    // A 32-bit process has a 64-bit PEB as well, one page below its own. Themida 3.2 looks at NtGlobalFlag in both.
    if let Some(peb64) = peb64_of(mem, peb32) {
        mem.write_gva(peb64 + 0x02, &[is("peb-debugged") as u8]);
        w32(mem, peb64 + 0xBC, if is("nt-global-flag") { 0x70 } else { 0 });
    }
    let heap = r32(mem, peb32 + PEB_HEAP) as u64;
    if heap != 0 {
        let (flags, force) = if is("heap-flags") { (0x4000_0062, 0x4000_0060) } else { (2, 0) }; // 2 = HEAP_GROWABLE
        w32(mem, heap + HEAP_FLAGS, flags);
        w32(mem, heap + HEAP_FORCE_FLAGS, force);
        println!("[+] Patched ProcessHeap32 at {:#x}: Flags={:#x}, ForceFlags={:#x}", heap, flags, force);
    }
    w32(mem, peb32 + PEB_OS_VERSION, 10); // major
    w32(mem, peb32 + PEB_OS_VERSION + 4, 0); // minor
    mem.write_gva(peb32 + PEB_OS_VERSION + 8, &26100u16.to_le_bytes());
    mem.write_gva(peb32 + PEB_OS_VERSION + 10, &0u16.to_le_bytes()); // service pack
    w32(mem, peb32 + PEB_OS_VERSION + 12, 2); // platform NT
}

/// Words after the program's path on its command line (--command-line).
static EXTRA_ARGUMENTS: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_command_line(extra: &str) {
    let _ = EXTRA_ARGUMENTS.set(extra.to_string());
}

/// System DLLs to add although the program does not import them (--load-dll).
static EXTRA_DLL_NAMES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

pub fn set_extra_dlls(names: &[String]) {
    let _ = EXTRA_DLL_NAMES.set(names.iter().map(|n| dll_name(n)).collect());
}

/// "path" followed by the words of --command-line.
pub fn command_line(path: &str) -> String {
    join_command_line(path, EXTRA_ARGUMENTS.get().map(|s| s.as_str()))
}

fn join_command_line(path: &str, extra: Option<&str>) -> String {
    match extra.filter(|e| !e.is_empty()) {
        Some(e) => format!("\"{}\" {}", path, e),
        None => format!("\"{}\"", path),
    }
}

/// Process parameters and the first loader entry describe the protected file instead of the helper process.
fn describe_target(mem: &mut GuestMemoryManager, peb32: u64, path: &str, name: &str, m: &Module) {
    let params = r32(mem, peb32 + PEB_PARAMETERS) as u64;
    let slot = |i: u64| LOADER_DATA + i * STRING_SLOT;
    let room = STRING_SLOT as usize;
    if params != 0 {
        write_unicode_string32(mem, params + PARAM_IMAGE_PATH, slot(0), path, room);
        write_unicode_string32(mem, params + PARAM_COMMAND_LINE, slot(1), &command_line(path), room);
        // the helper was started with a hidden window, the guest must not see that
        mem.write_gva(params + PARAM_WINDOW_FLAGS, &[0u8; 8]);
    }
    // GetCommandLineA/W return pointers that kernelbase took from the helper process: mov eax, [pointer]; ret
    let kernelbase = module_base(mem, peb32, "kernelbase.dll");
    let mut ansi: Vec<u8> = command_line(path).chars().map(|c| if c.is_ascii() { c as u8 } else { b'?' }).take(room - 1).collect();
    ansi.push(0);
    mem.write_gva(slot(4), &ansi);
    for (function, text) in [("GetCommandLineW", slot(1)), ("GetCommandLineA", slot(4))] {
        let Some(at) = export_rva("kernelbase.dll", function).filter(|_| kernelbase != 0) else { continue };
        let mut code = [0u8; 6];
        if mem.read_gva(kernelbase + at as u64, &mut code) && code[0] == 0xA1 && code[5] == 0xC3 {
            w32(mem, u32::from_le_bytes(code[1..5].try_into().unwrap()) as u64, text as u32);
        }
    }
    let Some(first) = entries(mem, peb32).first().copied() else {
        println!("[-] Guest loader (x86): no loader entry for the program itself");
        return;
    };
    let table = hash_table(mem, peb32);
    write_unicode_string32(mem, first + ENTRY_FULL_NAME, slot(2), path, room);
    write_unicode_string32(mem, first + ENTRY_BASE_NAME, slot(3), name, room);
    w32(mem, first + ENTRY_DLL_BASE, m.base);
    w32(mem, first + ENTRY_POINT, m.base + m.entry);
    w32(mem, first + ENTRY_IMAGE_SIZE, m.size);
    w32(mem, first + ENTRY_TIMESTAMP, m.timestamp);
    w32(mem, first + ENTRY_ORIGINAL_BASE, m.base);
    // GetModuleHandle("own name.exe") looks in the list for the hash of the new name
    let hash = name_hash(name);
    w32(mem, first + ENTRY_NAME_HASH, hash);
    if let Some(t) = table {
        unlink(mem, first + ENTRY_HASH_LINKS);
        insert_before(mem, t + (hash as u64 & 31) * 8, first + ENTRY_HASH_LINKS);
    }
}

/// Base of a loaded module (lower-case name) from the PEB32 loader list, 0 = not loaded.
pub fn module_base(mem: &GuestMemoryManager, peb32: u64, name: &str) -> u64 {
    parse_peb32_modules(mem, peb32).get(name).map(|b| *b as u64).unwrap_or(0)
}

/// RVA of an export of a DLL in SysWOW64 (by name, not forwarded).
pub fn export_rva(dll: &str, name: &str) -> Option<u32> {
    match Image::from_system(dll)?.exports().names.get(name)? {
        Export::Rva(r) => Some(*r),
        Export::Forward(..) => None,
    }
}

/// SizeOfImage of a module in guest memory, 0 = no 32-bit image there.
pub fn guest_image_size(mem: &GuestMemoryManager, base: u64) -> u64 {
    Image::from_guest(mem, base).map(|i| i.data.len() as u64).unwrap_or(0)
}

/// Address -> "dll!Export" for all modules in guest memory.
pub fn export_names(mem: &GuestMemoryManager, peb32: u64) -> HashMap<u32, String> {
    let mut out = HashMap::new();
    for (dll, base) in parse_peb32_modules(mem, peb32) {
        let Some(exports) = Image::from_guest(mem, base as u64).map(|i| i.exports()) else { continue };
        for (o, e) in &exports.ordinals {
            if let Export::Rva(r) = e { out.insert(base.wrapping_add(*r), format!("{}!#{}", dll, o)); }
        }
        let mut names: Vec<_> = exports.names.iter().collect();
        names.sort_by(|a, b| b.0.cmp(a.0)); // several names for one address: always the same one wins
        for (n, e) in names {
            if let Export::Rva(r) = e { out.insert(base.wrapping_add(*r), format!("{}!{}", dll, n)); }
        }
    }
    out
}

/// SizeOfImage of a DLL in SysWOW64, 0 = not there.
pub fn image_size(dll: &str) -> usize {
    Image::from_system(dll).map(|i| i.data.len()).unwrap_or(0)
}

/// Everything the templates' `standard_setup` does for 64-bit files, for a 32-bit file.
pub fn setup(ctx: &mut GuestSetupContext) -> Result<(), Box<dyn Error>> {
    let target = Image::from_file(ctx.target_bytes).ok_or("not a 32-bit x86 PE file")?;
    let peb32 = ctx.peb_address;
    let mem = &mut *ctx.guest_mem;

    mem.map_virtual_memory(LOADER_DATA, LOADER_DATA_SIZE as usize, None, PAGE_WRITABLE);
    vad_seed(LOADER_DATA, LOADER_DATA_SIZE, LOADER_DATA, 0x04, 0x04, MEM_COMMIT, MEM_PRIVATE);
    let mut stub = vec![0x90u8; 4096];
    stub[..3].copy_from_slice(&[0x31, 0xC0, 0xC3]); // xor eax, eax; ret
    mem.map_virtual_memory(SYNTHETIC_TRAMPOLINE_BASE_32, 4096, Some(&stub), PAGE_WRITABLE);

    // The protected file as it is on disk: protectors map their own file and check it.
    let own_size = (ctx.target_bytes.len() as u64 + 0xFFF) & !0xFFF;
    if OWN_FILE + own_size > VIEWS[0].2 {
        return Err(format!("the file is too large for the 32-bit guest ({} bytes)", ctx.target_bytes.len()).into());
    }
    mem.map_virtual_memory(OWN_FILE, ctx.target_bytes.len(), Some(ctx.target_bytes), PAGE_WRITABLE);
    vad_seed(OWN_FILE, own_size, OWN_FILE, 0x02, 0x02, MEM_COMMIT, MEM_MAPPED);
    if crate::wrong::is("own-file") {
        mem.write_gva(OWN_FILE + ctx.target_bytes.len() as u64 / 2, &[0xCC; 16]);
    }

    if peb32 == 0 {
        return Err("the 32-bit PEB of the helper process was not found".into());
    }
    for (_, name, _) in VIEWS.iter() {
        let base = module_base(mem, peb32, name);
        if base != 0 {
            restore_clean_code(mem, name, base);
        }
    }

    clean_peb(mem, peb32);
    let path = fs::canonicalize(ctx.target_path).map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| ctx.target_path.to_string_lossy().to_string());
    let path = path.trim_start_matches(r"\\?\").to_string();
    let name = Path::new(&path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let module = Module { name: &name, path: &path, base: ctx.image_base as u32, entry: target.entry(),
        size: ctx.image_size as u32, timestamp: target.timestamp() };
    if ctx.target_type == TargetType::Exe {
        describe_target(mem, peb32, &path, &name, &module);
    }

    let mut linker = Linker::new(mem, peb32);
    if ctx.target_type == TargetType::Dll {
        linker.added = 1;
        if let Err(e) = add_entry(linker.mem, peb32, &module, 0) {
            println!("[-] Guest loader (x86): {}: {}", name, e);
        }
    }
    let (found, missing) = linker.bind(&target, ctx.image_base, &name);
    for dll in EXTRA_DLL_NAMES.get().into_iter().flatten() {
        linker.ensure(dll);
    }
    let dlls = linker.added - (ctx.target_type == TargetType::Dll) as u64;
    println!("[+] Guest loader (x86): {} imports bound, {} not found, {} DLLs added", found, missing, dlls);
    if let Err(e) = register_exception_data(mem, peb32, &target, ctx.image_base as u32) {
        println!("[-] Guest loader (x86): {}: {}, so its exception handlers will not run", name, e);
    }

    // After the imports, because a DLL that was just added decides the relocation of its clean copy.
    map_clean_views(mem, peb32);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEB: u64 = 0x20_0000;
    const LDR: u64 = 0x20_1000;

    fn put(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// A laid-out PE32 image without sections: base 0x1000_0000, size 0x3000.
    fn blank() -> Image {
        let mut d = vec![0u8; 0x3000];
        d[0..2].copy_from_slice(b"MZ");
        put(&mut d, 0x3C, 0x80);
        put(&mut d, 0x80, 0x4550);
        put(&mut d, 0x84, 0x14C);
        put(&mut d, 0x80 + 20, 0xE0);
        put(&mut d, 0x98, 0x10B);
        put(&mut d, 0x98 + 28, 0x1000_0000);
        put(&mut d, 0x98 + 56, 0x3000);
        put(&mut d, 0x98 + 60, 0x400);
        put(&mut d, 0x98 + 92, 16);
        Image { data: d }
    }

    fn set_directory(i: &mut Image, index: usize, rva: u32, size: u32) {
        put(&mut i.data, 0x98 + 96 + index * 8, rva);
        put(&mut i.data, 0x98 + 100 + index * 8, size);
    }

    /// Exports "Plain" (ordinal 5, RVA 0x1234) and "Forwarded" (ordinal 6) to `target`.
    fn with_exports(target: &str) -> Image {
        let mut i = blank();
        set_directory(&mut i, 0, 0x2000, 0x200);
        for (o, v) in [(16, 5), (20, 2), (24, 2), (28, 0x2040), (32, 0x2050), (36, 0x2060)] {
            put(&mut i.data, 0x2000 + o, v);
        }
        put(&mut i.data, 0x2040, 0x1234);
        put(&mut i.data, 0x2044, 0x2100);
        put(&mut i.data, 0x2050, 0x2080);
        put(&mut i.data, 0x2054, 0x2090);
        i.data[0x2062] = 1;
        i.data[0x2080..0x2085].copy_from_slice(b"Plain");
        i.data[0x2090..0x2099].copy_from_slice(b"Forwarded");
        i.data[0x2100..0x2100 + target.len()].copy_from_slice(target.as_bytes());
        i
    }

    fn memory() -> GuestMemoryManager {
        let mut m = GuestMemoryManager::new(0x1000_0000).unwrap();
        m.map_virtual_memory(PEB, 0x1_0000, None, PAGE_WRITABLE);
        m.map_virtual_memory(LOADER_DATA, LOADER_DATA_SIZE as usize, None, PAGE_WRITABLE);
        m
    }

    /// PEB32 with loader lists, hash table inside a fake ntdll and a tree, for modules in ascending address order.
    fn fake_process(mem: &mut GuestMemoryManager, modules: &[(&str, u32)]) {
        w32(mem, PEB + PEB_LDR, LDR as u32);
        for l in LDR_LISTS {
            w32(mem, LDR + l, (LDR + l) as u32);
            w32(mem, LDR + l + 4, (LDR + l) as u32);
        }
        let ntdll = modules.iter().find(|m| m.0 == "ntdll.dll").unwrap().1 as u64;
        for (_, b) in modules {
            mem.map_virtual_memory(*b as u64, 0x3000, Some(&blank().data), PAGE_WRITABLE);
        }
        let table = ntdll + 0x2800;
        for i in 0..32 {
            w32(mem, table + i * 8, (table + i * 8) as u32);
            w32(mem, table + i * 8 + 4, (table + i * 8) as u32);
        }
        for (i, (name, base)) in modules.iter().enumerate() {
            let e = PEB + 0x2000 + i as u64 * 0x400;
            for (l, list) in LDR_LISTS.iter().enumerate() {
                insert_before(mem, LDR + list, e + l as u64 * 8);
            }
            write_unicode_string32(mem, e + ENTRY_BASE_NAME, e + 0x300, name, 0x100);
            w32(mem, e + ENTRY_DLL_BASE, *base);
            let h = name_hash(name);
            w32(mem, e + ENTRY_NAME_HASH, h);
            insert_before(mem, table + (h as u64 & 31) * 8, e + ENTRY_HASH_LINKS);
            if i > 0 {
                assert!(insert_in_tree(mem, PEB + 0x2000, e));
            }
        }
    }

    fn walk(mem: &GuestMemoryManager, node: u64, out: &mut Vec<u32>) {
        if node != 0 {
            walk(mem, r32(mem, node) as u64, out);
            out.push(r32(mem, node - ENTRY_BASE_NODE + ENTRY_DLL_BASE));
            walk(mem, r32(mem, node + 4) as u64, out);
        }
    }

    /// Find a module like GetModuleHandle: hash bucket, then name.
    fn find_by_hash(mem: &GuestMemoryManager, table: u64, name: &str) -> Option<u32> {
        let head = table + (name_hash(name) as u64 & 31) * 8;
        let mut l = r32(mem, head) as u64;
        for _ in 0..50 {
            if l == head { return None; }
            let e = l - ENTRY_HASH_LINKS;
            if entry_name(mem, e).eq_ignore_ascii_case(name) { return Some(r32(mem, e + ENTRY_DLL_BASE)); }
            l = r32(mem, l) as u64;
        }
        None
    }

    #[test]
    fn relocation_moves_pointers_and_the_header() {
        let mut i = blank();
        put(&mut i.data, 0x1010, 0x1000_1234);
        put(&mut i.data, 0x1020, 0x1000_5678); // no relocation entry: must stay
        set_directory(&mut i, 5, 0x2000, 12);
        put(&mut i.data, 0x2000, 0x1000);
        put(&mut i.data, 0x2004, 12);
        i.data[0x2008..0x200A].copy_from_slice(&0x3010u16.to_le_bytes());
        assert!(i.relocate(0x5000_0000));
        assert_eq!(i.u32(0x1010), Some(0x5000_1234));
        assert_eq!(i.u32(0x1020), Some(0x1000_5678));
        assert_eq!(i.base(), 0x5000_0000);
        assert!(!blank().relocate(0x5000_0000), "moving without a table must fail");
        assert!(blank().relocate(0x1000_0000));
    }

    #[test]
    fn broken_relocation_blocks_are_refused() {
        for (block, entry) in [(4u32, 0u16), (0x4000, 0), (12, 0x3FFF), (12, 0xA010)] {
            let mut i = blank();
            set_directory(&mut i, 5, 0x2000, 12);
            put(&mut i.data, 0x2000, if entry == 0x3FFF { 0x2000 } else { 0x1000 });
            put(&mut i.data, 0x2004, block);
            i.data[0x2008..0x200A].copy_from_slice(&entry.to_le_bytes());
            assert!(!i.relocate(0x5000_0000), "block {:#x} entry {:#x}", block, entry);
        }
    }

    #[test]
    fn exports_by_name_ordinal_and_forwarder() {
        let e = with_exports("API-MS-Win-Core-Heap-L1-1-0.HeapAlloc").exports();
        assert_eq!(e.get(&Symbol::Name("Plain".into())), Some(&Export::Rva(0x1234)));
        assert_eq!(e.get(&Symbol::Ordinal(5)), Some(&Export::Rva(0x1234)));
        assert_eq!(e.get(&Symbol::Name("Forwarded".into())),
            Some(&Export::Forward("api-ms-win-core-heap-l1-1-0.dll".into(), Symbol::Name("HeapAlloc".into()))));
        let e = with_exports("other.#17").exports();
        assert_eq!(e.get(&Symbol::Ordinal(6)), Some(&Export::Forward("other.dll".into(), Symbol::Ordinal(17))));
    }

    #[test]
    fn resolve_follows_forwarders_and_api_sets_and_ends_in_a_loop() {
        let mut mem = memory();
        fake_process(&mut mem, &[("a.exe", 0x40_0000), ("ntdll.dll", 0x7000_0000 + 0x10_0000), ("kernelbase.dll", 0x7100_0000),
            ("loop.dll", 0x7200_0000), ("kernel32.dll", 0x7300_0000)]);
        mem.write_gva(0x7100_0000, &with_exports("loop.Forwarded").data);
        mem.write_gva(0x7200_0000, &with_exports("loop.Forwarded").data);
        mem.write_gva(0x7300_0000, &with_exports("api-ms-win-core-x-l1-1-0.Plain").data);
        let mut l = Linker::new(&mut mem, PEB);
        let name = |n: &str| Symbol::Name(n.into());
        assert_eq!(l.resolve("kernel32.dll", &name("Plain"), 0), Some(0x7300_1234));
        assert_eq!(l.resolve("kernel32.dll", &name("Forwarded"), 0), Some(0x7100_1234));
        assert_eq!(l.resolve("ext-ms-win-anything-l1-1-0.dll", &name("Plain"), 0), Some(0x7100_1234));
        assert_eq!(l.resolve("loop.dll", &name("Forwarded"), 0), None);
        assert_eq!(l.resolve("evil.dll", &name("Plain"), 0), None);
        assert_eq!(l.added, 0);
    }

    #[test]
    fn command_line_gets_the_extra_words() {
        assert_eq!(join_command_line("C:\\a b\\x.exe", None), "\"C:\\a b\\x.exe\"");
        assert_eq!(join_command_line("C:\\a b\\x.exe", Some("")), "\"C:\\a b\\x.exe\"");
        assert_eq!(join_command_line("C:\\x.exe", Some("3 -silent")), "\"C:\\x.exe\" 3 -silent");
    }

    #[test]
    fn unicode_string32_layout() {
        let mut mem = memory();
        mem.write_gva(PEB + 0x100, &[0xEE; 12]);
        write_unicode_string32(&mut mem, PEB + 0x100, PEB + 0x200, "ab\u{17c}", 0x100);
        let mut b = [0u8; 12];
        mem.read_gva(PEB + 0x100, &mut b);
        assert_eq!(b, [6, 0, 8, 0, 0, 2, 0x20, 0, 0xEE, 0xEE, 0xEE, 0xEE]);
        let mut t = [0u8; 8];
        mem.read_gva(PEB + 0x200, &mut t);
        assert_eq!(t, [b'a', 0, b'b', 0, 0x7C, 1, 0, 0]);
        write_unicode_string32(&mut mem, PEB + 0x100, PEB + 0x200, &"x".repeat(100), 0x10);
        assert_eq!(r32(&mem, PEB + 0x100), 0x10 << 16 | 0xE);
    }

    #[test]
    fn new_module_is_in_all_lists() {
        let mut mem = memory();
        fake_process(&mut mem, &[("a.exe", 0x40_0000), ("ntdll.dll", 0x7000_0000 + 0x10_0000), ("kernel32.dll", 0x7300_0000)]);
        let table = 0x7010_0000 + 0x2800;
        assert_eq!(hash_table(&mem, PEB), Some(table));
        let m = Module { name: "vcruntime140.dll", path: "C:\\Windows\\System32\\vcruntime140.dll", base: 0x5000_0000,
            entry: 0x10, size: 0x3000, timestamp: 7 };
        add_entry(&mut mem, PEB, &m, 0).unwrap();
        assert_eq!(module_base(&mem, PEB, "vcruntime140.dll"), 0x5000_0000);
        assert_eq!(find_by_hash(&mem, table, "VCRUNTIME140.dll"), Some(0x5000_0000));
        for (i, l) in LDR_LISTS.iter().enumerate() {
            let head = LDR + l;
            let (mut n, mut x) = (0, r32(&mem, head) as u64);
            while x != head && n < 20 {
                assert_eq!(r32(&mem, r32(&mem, x + 4) as u64) as u64, x, "list {} back link", i);
                n += 1;
                x = r32(&mem, x) as u64;
            }
            assert_eq!(n, 4);
        }
        let mut order = Vec::new();
        walk(&mem, PEB + 0x2000 + ENTRY_BASE_NODE, &mut order);
        assert_eq!(order, [0x40_0000, 0x5000_0000, 0x7010_0000, 0x7300_0000]);
        assert_eq!(r32(&mem, NEW_ENTRIES + ENTRY_POINT), 0x5000_0010);
    }

    #[test]
    fn target_takes_the_place_of_the_helper() {
        let mut mem = memory();
        fake_process(&mut mem, &[("notepad.exe", 0x40_0000), ("ntdll.dll", 0x7010_0000), ("kernel32.dll", 0x7300_0000)]);
        let params = PEB + 0x8000;
        w32(&mut mem, PEB + PEB_PARAMETERS, params as u32);
        let m = Module { name: "my.exe", path: "C:\\x\\my.exe", base: 0x100_0000, entry: 0x1000, size: 0x9000, timestamp: 1 };
        describe_target(&mut mem, PEB, m.path, m.name, &m);
        let table = 0x7010_0000 + 0x2800;
        assert_eq!(find_by_hash(&mem, table, "my.exe"), Some(0x100_0000));
        assert_eq!(find_by_hash(&mem, table, "notepad.exe"), None);
        assert_eq!(r32(&mem, params + PARAM_IMAGE_PATH) & 0xFFFF, 22);
        assert_eq!(r32(&mem, params + PARAM_COMMAND_LINE) & 0xFFFF, 26);
        assert_eq!(module_base(&mem, PEB, "my.exe"), 0x100_0000);
    }

    /// The real SysWOW64 DLLs of this PC, read as data.
    #[test]
    fn real_system_dll_is_loaded_and_bound() {
        let mut mem = memory();
        fake_process(&mut mem, &[("a.exe", 0x40_0000), ("ntdll.dll", 0x7010_0000), ("x.dll", 0x7300_0000)]);
        mem.map_virtual_memory(0x7010_0000, 0x3000, None, PAGE_WRITABLE); // hides the fake ntdll from the linker
        let mut l = Linker::new(&mut mem, PEB);
        l.modules.clear();
        let base = l.ensure("vcruntime140.dll").expect("SysWOW64\\vcruntime140.dll");
        assert_eq!(base as u64 & 0xFFFF, 0);
        let kernel32 = l.modules["kernel32.dll"];
        let heap = l.resolve("kernel32.dll", &Symbol::Name("HeapAlloc".into()), 0).unwrap();
        let ntdll = l.modules["ntdll.dll"];
        assert_eq!(heap, ntdll + export_rva("ntdll.dll", "RtlAllocateHeap").unwrap(), "forwarder to ntdll");
        assert_eq!(l.resolve("kernel32.dll", &Symbol::Name("GetProcAddress".into()), 0),
            Some(kernel32 + export_rva("kernel32.dll", "GetProcAddress").unwrap()));
        let image = Image::from_system("vcruntime140.dll").unwrap();
        let mut n = 0;
        for (dll, symbols) in image.imports() {
            for (slot, s) in symbols {
                let a = r32(l.mem, base as u64 + slot as u64);
                assert!(a != SYNTHETIC_TRAMPOLINE_BASE_32 as u32 && a >= EXTRA_DLLS as u32, "{} {}", dll, s);
                n += 1;
            }
        }
        assert!(n > 10);
        assert_eq!(image_size("vcruntime140.dll"), image.data.len());
    }

    /// The whole set-up on a copy of a real 32-bit helper process. Starts (and ends) SysWOW64\notepad.exe like the
    /// tool does, so it only runs on request: cargo test -- --ignored
    #[test]
    #[ignore]
    fn setup_on_a_real_helper_process() {
        let shadow = crate::shadow::ShadowProcess::spawn_and_initialize_ldr(false, &[]).unwrap();
        shadow.suspend();
        let (peb, teb) = shadow.get_wow64_peb_teb();
        let (peb, teb) = (peb.unwrap(), teb.unwrap());
        let mut mem = GuestMemoryManager::new(0x4000_0000).unwrap();
        for r in shadow.read_committed_regions() {
            if r.base_address < 0x8000_0000 {
                mem.map_virtual_memory(r.base_address, r.size, Some(&r.data), PAGE_WRITABLE);
            }
        }
        drop(shadow);
        // a harmless 32-bit program of Windows, used as data only
        let path = crate::system::syswow64("where.exe");
        let path = Path::new(&path);
        let bytes = fs::read(path).unwrap();
        let mut target = Image::from_file(&bytes).unwrap();
        let base = 0x1000_0000u64;
        assert!(target.relocate(base as u32));
        mem.map_virtual_memory(base, target.data.len(), Some(&target.data), PAGE_WRITABLE);
        let before = entries(&mem, peb).len();
        let mut ctx = GuestSetupContext { guest_mem: &mut mem, target_path: path, target_bytes: &bytes, target_type: TargetType::Exe,
            image_base: base, entry_point: base + target.entry() as u64, image_size: target.data.len(), peb_address: peb, teb_address: teb };
        setup(&mut ctx).unwrap();

        let table = hash_table(&mem, peb).expect("hash table");
        assert_eq!(find_by_hash(&mem, table, "where.exe"), Some(base as u32));
        for (_, name, at) in VIEWS.iter().take(3) {
            let loaded = module_base(&mem, peb, name);
            let (a, b) = (Image::from_guest(&mem, loaded).unwrap(), Image::from_guest(&mem, *at).unwrap());
            for s in a.sections().iter().filter(|s| s.flags & 0x2000_0000 != 0) {
                let r = s.rva as usize..(s.rva + s.size) as usize;
                assert!(a.data[r.clone()] == b.data[r], "{}: the clean copy differs from the loaded code", name);
            }
            assert_eq!(b.base() as u64, loaded);
        }
        let mut slots = 0;
        for (dll, symbols) in target.imports() {
            for (slot, s) in symbols {
                assert_ne!(r32(&mem, base + slot as u64), SYNTHETIC_TRAMPOLINE_BASE_32 as u32, "{} {}", dll, s);
                slots += 1;
            }
        }
        assert!(slots > 20);

        let mut l = Linker::new(&mut mem, peb);
        l.added = 100; // behind the entries `setup` made
        l.next_base = 0x5800_0000;
        let v = l.ensure("vcruntime140.dll").unwrap();
        assert_eq!(find_by_hash(&mem, table, "vcruntime140.dll"), Some(v));
        assert!(entries(&mem, peb).len() > before);
        let mut root = entries(&mem, peb)[1] + ENTRY_BASE_NODE;
        while r32(&mem, root + 8) & !7 != 0 {
            root = (r32(&mem, root + 8) & !7) as u64;
        }
        let mut order = Vec::new();
        walk(&mem, root, &mut order);
        assert!(order.contains(&v) && order.len() == entries(&mem, peb).len());
        // ntdll's table of images takes the new DLL and stays sorted
        let image = Image::from_guest(&mem, v as u64).unwrap();
        assert_eq!(register_exception_data(&mut mem, peb, &image, v + 0x10_0000), Ok(()));
        let ntdll = module_base(&mem, peb, "ntdll.dll");
        let size = Image::from_guest(&mem, ntdll).unwrap().data.len() as u32;
        let first = (ntdll..ntdll + size as u64).step_by(4).find(|a| r32(&mem, *a) == ntdll as u32 && r32(&mem, a + 4) == size && r32(&mem, a - 0x10) > 0x40).unwrap() - 4;
        let bases: Vec<u32> = (1..r32(&mem, first - 0x10) as u64).map(|i| r32(&mem, first + i * 0x10 + 4)).collect();
        assert!(bases.contains(&v) && bases.contains(&(v + 0x10_0000)) && bases.windows(2).all(|w| w[0] < w[1]), "{:x?}", bases);

        let heap = r32(&mem, peb + PEB_HEAP) as u64;
        assert_eq!((r32(&mem, heap + HEAP_FLAGS), r32(&mem, heap + HEAP_FORCE_FLAGS)), (2, 0));
    }
}
