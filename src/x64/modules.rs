//! Adds system DLLs the protected file imports to the guest, the way the Windows loader would have loaded them.
//!
//! The guest is a copy of a plain notepad.exe, so a DLL that notepad does not use (vcruntime140.dll ...) is missing.
//! It is taken from the emulator's own process: only DLLs of the fixed system list, only from System32, never
//! anything next to the sample. Windows maps a system DLL at the same address in every process, so the copy fits.
//! No thread is started in another process for this.
//!
//! A module is known to ntdll in five places, and all of them are filled here: the three lists of PEB_LDR_DATA, the
//! hash table by name (GetModuleHandle) and the tree by address (RtlPcToFileHeader, exception unwinding).

use std::ffi::CString;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, LoadLibraryExA};
use windows_sys::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION};

use crate::bypasses::loader::{is_safe_system_dll, list_modules64};
use crate::x64::syscall::{vad_seed, MEM_COMMIT, MEM_IMAGE};
use crate::hypervisor::paging::PAGE_WRITABLE;
use crate::hypervisor::GuestMemoryManager;

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;
/// New loader entries and their names live here.
const ENTRY_AREA: u64 = 0x5002_0000;
const ENTRY_STEP: u64 = 0x800;
const ENTRY_SPACE: u64 = 0x1_0000;
const ENTRY_SIZE: usize = 0x140;

fn q(mem: &GuestMemoryManager, a: u64) -> u64 {
    let mut b = [0u8; 8];
    if mem.read_gva(a, &mut b) { u64::from_le_bytes(b) } else { 0 }
}

fn w(mem: &mut GuestMemoryManager, a: u64, v: u64) {
    mem.write_gva(a, &v.to_le_bytes());
}

/// Handle of a system DLL in the emulator's own process.
pub fn host_module(name: &str) -> u64 {
    if !is_safe_system_dll(name) {
        return 0;
    }
    let Ok(c) = CString::new(name) else { return 0 };
    unsafe {
        let h = GetModuleHandleA(c.as_ptr() as *const u8);
        if !h.is_null() {
            return h as u64;
        }
        LoadLibraryExA(c.as_ptr() as *const u8, std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) as u64
    }
}

/// ntdll's hash of a module name: x65599 over the upper-case characters.
pub fn name_hash(name: &str) -> u32 {
    name.encode_utf16().fold(0u32, |h, c| {
        let c = if (0x61..=0x7A).contains(&c) { c - 0x20 } else { c };
        h.wrapping_mul(65599).wrapping_add(c as u32)
    })
}

fn insert_before(mem: &mut GuestMemoryManager, head: u64, node: u64) {
    let last = q(mem, head + 8);
    w(mem, node, head);
    w(mem, node + 8, last);
    w(mem, last, node);
    w(mem, head + 8, node);
}

/// Make `dll` (as named in an import table) part of the guest. Ok(true) = added, Ok(false) = was there already.
pub fn ensure(mem: &mut GuestMemoryManager, teb: u64, dll: &str, count: &mut u64) -> Result<bool, String> {
    let host = host_module(dll);
    if host == 0 {
        return Err(format!("{} is not on the list of system DLLs or not installed", dll));
    }
    let mods = list_modules64(mem, teb);
    if mods.iter().any(|(_, b)| *b == host) {
        return Ok(false); // also the case for api-ms-win-* names, which resolve to an existing module
    }
    let head = |o: usize| unsafe { std::ptr::read_unaligned((host as usize + o) as *const u32) };
    let nt = head(0x3C) as usize;
    let size = head(nt + 24 + 56) as u64;
    let entry = head(nt + 24 + 16) as u64;
    if mods.iter().any(|(_, b)| *b >= host && *b < host + size) {
        return Err(format!("{}: its address range is used by another module", dll));
    }

    // memory, region by region with the real protections
    let mut a = host;
    while a < host + size {
        let mut m: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { VirtualQuery(a as *const _, &mut m, std::mem::size_of_val(&m)) } == 0 {
            break;
        }
        let end = (m.BaseAddress as u64 + m.RegionSize as u64).min(host + size);
        if m.State == MEM_COMMIT && m.Protect & 0x101 == 0 {
            let data = unsafe { std::slice::from_raw_parts(a as *const u8, (end - a) as usize) };
            mem.map_virtual_memory(a, data.len(), Some(data), PAGE_WRITABLE);
            vad_seed(a, end - a, host, m.AllocationProtect, m.Protect, MEM_COMMIT, MEM_IMAGE);
        }
        a = end;
    }

    let (pdata, pdata_size) = (head(nt + 24 + 112 + 3 * 8), head(nt + 24 + 112 + 3 * 8 + 4));
    register_unwind_data(mem, host, size as u32, host + pdata as u64, pdata_size, 0);

    // loader entry: a copy of an ordinary module's entry with the new names, addresses and links
    let peb = q(mem, teb + 0x60);
    let ldr = q(mem, peb + 0x18);
    let mut model = 0;
    let mut e = q(mem, ldr + 0x10);
    let mut n = 0;
    while e != 0 && e != ldr + 0x10 && n < 300 {
        if mods.iter().any(|(name, b)| *b == q(mem, e + 0x30) && name.eq_ignore_ascii_case("ucrtbase.dll")) {
            model = e;
        }
        e = q(mem, e);
        n += 1;
    }
    if model == 0 {
        return Err("no loader entry to copy".into());
    }
    if *count == 0 {
        mem.map_virtual_memory(ENTRY_AREA, ENTRY_SPACE as usize, None, PAGE_WRITABLE);
    }
    if *count >= ENTRY_SPACE / ENTRY_STEP {
        return Err(format!("{}: no room for more DLLs", dll));
    }
    let new = ENTRY_AREA + *count * ENTRY_STEP;
    *count += 1;
    let mut buf = [0u8; ENTRY_SIZE];
    mem.read_gva(model, &mut buf);
    mem.write_gva(new, &buf);
    crate::write_unicode_string(mem, new + 0x48, new + 0x200, &crate::system::system32(dll));
    crate::write_unicode_string(mem, new + 0x58, new + 0x600, dll);
    w(mem, new + 0x30, host);
    w(mem, new + 0x38, if entry != 0 { host + entry } else { 0 });
    mem.write_gva(new + 0x40, &(size as u32).to_le_bytes());
    insert_before(mem, ldr + 0x10, new); // load order
    insert_before(mem, ldr + 0x20, new + 0x10); // memory order
    insert_before(mem, ldr + 0x30, new + 0x20); // initialisation order

    // hash table: 32 list heads inside ntdll. An existing entry leads to its own head, and that gives the table.
    let ntdll = mods.iter().find(|(n, _)| n.eq_ignore_ascii_case("ntdll.dll")).map(|x| x.1).unwrap_or(0);
    let model_hash = u32::from_le_bytes(buf[0x108..0x10C].try_into().unwrap());
    let mut l = q(mem, model + 0x70);
    for _ in 0..64 {
        if l >= ntdll && l < ntdll + 0x30_0000 {
            break;
        }
        l = q(mem, l);
    }
    let hash = name_hash(dll);
    if model_hash == name_hash("ucrtbase.dll") && l >= ntdll && l < ntdll + 0x30_0000 {
        let table = l - (model_hash as u64 & 31) * 16;
        insert_before(mem, table + (hash as u64 & 31) * 16, new + 0x70);
    } else {
        return Err(format!("{}: ntdll's module hash table was not recognised", dll));
    }
    mem.write_gva(new + 0x108, &hash.to_le_bytes());

    // tree by address: go up to the root, then down to a free place (not balanced, which lookups do not need)
    let mut node = model + 0xC8;
    for _ in 0..64 {
        let parent = q(mem, node + 0x10) & !7;
        if parent == 0 {
            break;
        }
        node = parent;
    }
    for _ in 0..64 {
        let side = if host < q(mem, node - 0xC8 + 0x30) { 0 } else { 8 };
        let child = q(mem, node + side);
        if child == 0 {
            w(mem, node + side, new + 0xC8);
            w(mem, new + 0xC8, 0);
            w(mem, new + 0xD0, 0);
            w(mem, new + 0xD8, node | 1);
            break;
        }
        node = child;
    }
    Ok(true)
}

/// ntdll!KiUserInvertedFunctionTable: where the exception code looks up which module an address belongs to and where
/// that module's unwind data (.pdata) is. Without an entry no `__except` handler of the module is ever found.
/// Header { count, max, epoch, overflow }, then { .pdata address, image base, image size, .pdata size } of 0x18 bytes;
/// entry 0 is ntdll, the rest is sorted by image base. `replaces` = base of an entry that goes away.
pub fn register_unwind_data(mem: &mut GuestMemoryManager, base: u64, size: u32, pdata: u64, pdata_size: u32, replaces: u64) -> bool {
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
    let table = unsafe {
        let h = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        GetProcAddress(h, b"KiUserInvertedFunctionTable\0".as_ptr()).map(|f| f as usize as u64).unwrap_or(0)
    };
    let mut head = [0u8; 16];
    if table == 0 || !mem.read_gva(table, &mut head) {
        return false;
    }
    let d = |o: usize| u32::from_le_bytes(head[o..o + 4].try_into().unwrap());
    let (count, max) = (d(0) as usize, d(4) as usize);
    if count == 0 || count >= max || max > 0x1000 {
        return false;
    }
    let mut raw = vec![0u8; count * 0x18];
    mem.read_gva(table + 0x10, &mut raw);
    let mut e: Vec<[u8; 0x18]> = raw.chunks_exact(0x18).map(|c| c.try_into().unwrap()).collect();
    let base_of = |x: &[u8; 0x18]| u64::from_le_bytes(x[8..16].try_into().unwrap());
    e.retain(|x| base_of(x) != base && (replaces == 0 || base_of(x) != replaces));
    let mut n = [0u8; 0x18];
    n[0..8].copy_from_slice(&pdata.to_le_bytes());
    n[8..16].copy_from_slice(&base.to_le_bytes());
    n[16..20].copy_from_slice(&size.to_le_bytes());
    n[20..24].copy_from_slice(&pdata_size.to_le_bytes());
    let at = e.iter().skip(1).position(|x| base_of(x) > base).map(|i| i + 1).unwrap_or(e.len());
    e.insert(at, n);
    mem.write_gva(table + 0x10, &e.concat());
    mem.write_gva(table, &(e.len() as u32).to_le_bytes());
    true
}

/// GetCommandLineW/A return pointers that kernelbase took from the helper process: `mov rax, [rip+x]; ret`. Let them
/// show the command line of the program, which the templates write into the process parameters.
pub fn set_command_line(mem: &mut GuestMemoryManager, teb: u64) {
    const ANSI: u64 = 0x5001_1000;
    let q = |mem: &GuestMemoryManager, a: u64| { let mut b = [0u8; 8]; if mem.read_gva(a, &mut b) { u64::from_le_bytes(b) } else { 0 } };
    let parameters = q(mem, q(mem, teb + 0x60) + 0x20);
    let (length, wide) = ((q(mem, parameters + 0x70) & 0xFFFF).min(0x800), q(mem, parameters + 0x78));
    let Some((_, base)) = crate::bypasses::loader::list_modules64(mem, teb).into_iter().find(|m| m.0.eq_ignore_ascii_case("kernelbase.dll")) else { return };
    if parameters == 0 || wide == 0 || base == 0 {
        return;
    }
    let mut text = vec![0u8; length as usize];
    mem.read_gva(wide, &mut text);
    let mut ansi: Vec<u8> = text.chunks_exact(2).map(|c| if c[1] == 0 && c[0] < 0x80 { c[0] } else { b'?' }).collect();
    ansi.push(0);
    mem.write_gva(ANSI, &ansi);
    for (function, text) in [("GetCommandLineW", wide), ("GetCommandLineA", ANSI)] {
        let Some(at) = crate::x64::api_trace::export(mem, base, function) else { continue };
        let mut code = [0u8; 8];
        if mem.read_gva(at, &mut code) && code[..3] == [0x48, 0x8B, 0x05] && code[7] == 0xC3 {
            let slot = (at + 7).wrapping_add(i32::from_le_bytes(code[3..7].try_into().unwrap()) as i64 as u64);
            mem.write_gva(slot, &text.to_le_bytes());
        }
    }
}

/// Add these DLLs to the guest, for example all DLLs in the import table of the protected file.
pub fn ensure_imports(mem: &mut GuestMemoryManager, teb: u64, dlls: &[&str]) {
    let mut names: Vec<String> = dlls.iter().map(|d| d.to_lowercase()).collect();
    names.sort();
    names.dedup();
    // entries made by an earlier call (the imports come first, --load-dll later) must stay
    let mut count = (0..ENTRY_SPACE / ENTRY_STEP).take_while(|n| q(mem, ENTRY_AREA + n * ENTRY_STEP) != 0).count() as u64;
    for d in names {
        match ensure(mem, teb, &d, &mut count) {
            Ok(true) => println!("[+] Guest loader: {} added at {:#x}", d, host_module(&d)),
            Ok(false) => {}
            Err(e) => println!("[-] Guest loader: {}", e),
        }
    }
}
