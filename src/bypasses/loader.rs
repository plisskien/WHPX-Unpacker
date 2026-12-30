use std::collections::HashMap;
use std::error::Error;
use std::ffi::CString;
use std::fs;
use std::path::Path;
use goblin::pe::PE;
use crate::hypervisor::GuestMemoryManager;
use crate::hypervisor::paging::PAGE_WRITABLE;
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

pub const SYNTHETIC_TRAMPOLINE_BASE: u64 = 0x0000_7FFF_FFFF_2000;
pub const SYNTHETIC_TRAMPOLINE_BASE_32: u64 = 0x2FF0_0000;

/// Safe system DLL whitelist: ensures ZERO arbitrary sample code is ever executed or loaded on the host,
/// while dynamically providing full API resolution for standard Windows runtime dependencies.
pub fn is_safe_system_dll(name: &str) -> bool {
    let lower = name.to_lowercase();
    const SAFE_SYSTEM_DLLS: &[&str] = &[
        "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll", "gdi32.dll",
        "advapi32.dll", "shell32.dll", "ole32.dll", "oleaut32.dll", "ws2_32.dll",
        "d3d9.dll", "d3d11.dll", "dxgi.dll", "version.dll", "shlwapi.dll",
        "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "ucrtbase.dll",
        "msvcrt.dll", "comctl32.dll", "comdlg32.dll", "imm32.dll", "winmm.dll",
        "crypt32.dll", "bcrypt.dll", "wldap32.dll", "dnsapi.dll", "iphlpapi.dll",
        "netapi32.dll", "secur32.dll", "psapi.dll", "userenv.dll", "dwmapi.dll",
        "uxtheme.dll", "winhttp.dll", "wininet.dll", "wintrust.dll",
    ];
    SAFE_SYSTEM_DLLS.contains(&lower.as_str())
        || lower.starts_with("api-ms-win-")
        || lower.starts_with("ext-ms-win-")
}

/// SizeOfImage of a DLL in System32, the size Windows reports for a mapped view of it.
pub fn system_image_size(dll: &str) -> usize {
    fs::read(crate::system::system32(dll)).ok()
        .and_then(|b| Some(PE::parse(&b).ok()?.header.optional_header?.windows_fields.size_of_image as usize))
        .unwrap_or(0x20_0000)
}

/// Maps a PE image file from disk into guest memory at target_base.
pub fn map_pe_image(guest_mem: &mut GuestMemoryManager, file_path: &str, target_base: u64) -> Result<usize, Box<dyn Error>> {
    let bytes = crate::sealed::read(file_path)?;
    let pe = PE::parse(&bytes)?;
    let header_size = pe.header.optional_header.map(|h| h.windows_fields.size_of_headers as usize).unwrap_or(0x1000);

    guest_mem.map_virtual_memory(target_base, header_size, Some(&bytes[..header_size.min(bytes.len())]), PAGE_WRITABLE);

    for sec in &pe.sections {
        let sec_vaddr = target_base + sec.virtual_address as u64;
        let sec_vsize = sec.virtual_size as usize;
        let sec_raw_offset = sec.pointer_to_raw_data as usize;
        let sec_raw_size = sec.size_of_raw_data as usize;

        let data = if sec_raw_offset < bytes.len() {
            let copy_len = sec_raw_size.min(bytes.len() - sec_raw_offset);
            Some(&bytes[sec_raw_offset..sec_raw_offset + copy_len])
        } else {
            None
        };
        guest_mem.map_virtual_memory(sec_vaddr, sec_vsize.max(4096), data, PAGE_WRITABLE);
    }

    let total_size = pe.header.optional_header.map(|h| h.windows_fields.size_of_image as usize).unwrap_or(0x400000);
    Ok(total_size)
}

/// Parses the 32-bit PEB_LDR_DATA InLoadOrderModuleList in guest memory to obtain base addresses of 32-bit DLLs.
pub fn parse_peb32_modules(guest_mem: &GuestMemoryManager, peb32: u64) -> HashMap<String, u32> {
    let mut map = HashMap::new();
    if peb32 == 0 {
        return map;
    }

    let mut ldr_bytes = [0u8; 4];
    if !guest_mem.read_gva(peb32 + 0x0C, &mut ldr_bytes) {
        return map;
    }
    let ldr = u32::from_le_bytes(ldr_bytes) as u64;
    let mut list_entry = [0u8; 8];
    if !guest_mem.read_gva(ldr + 0x0C, &mut list_entry) {
        return map;
    }
    let head = (ldr + 0x0C) as u32;
    let mut curr = u32::from_le_bytes(list_entry[0..4].try_into().unwrap());

    let mut depth = 0;
    while curr != head && curr != 0 && depth < 200 {
        depth += 1;
        let mut entry_bytes = [0u8; 0x38];
        if !guest_mem.read_gva(curr as u64, &mut entry_bytes) {
            break;
        }
        let dll_base = u32::from_le_bytes(entry_bytes[0x18..0x1C].try_into().unwrap());
        let name_len = u16::from_le_bytes(entry_bytes[0x2C..0x2E].try_into().unwrap()) as usize;
        let name_ptr = u32::from_le_bytes(entry_bytes[0x30..0x34].try_into().unwrap()) as u64;

        if dll_base != 0 && name_len > 0 && name_ptr != 0 && name_len < 256 {
            let mut name_buf = vec![0u8; name_len];
            if guest_mem.read_gva(name_ptr, &mut name_buf) {
                let u16_chars: Vec<u16> = name_buf.chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                if let Ok(s) = String::from_utf16(&u16_chars) {
                    map.insert(s.to_lowercase(), dll_base);
                }
            }
        }
        curr = u32::from_le_bytes(entry_bytes[0..4].try_into().unwrap());
    }

    map
}

/// Names and bases in the 64-bit PEB_LDR_DATA load order list, what GetModuleHandle sees in the guest.
pub fn list_modules64(mem: &GuestMemoryManager, teb: u64) -> Vec<(String, u64)> {
    let q = |a: u64| { let mut b = [0u8; 8]; if mem.read_gva(a, &mut b) { u64::from_le_bytes(b) } else { 0 } };
    let ldr = q(q(teb + 0x60) + 0x18);
    let mut out = Vec::new();
    let mut e = q(ldr + 0x10);
    while e != 0 && e != ldr + 0x10 && out.len() < 300 {
        let len = (q(e + 0x58) & 0xFFFF) as usize;
        let mut n = vec![0u8; len.min(520)];
        mem.read_gva(q(e + 0x60), &mut n);
        out.push((String::from_utf16_lossy(&n.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()), q(e + 0x30)));
        e = q(e);
    }
    out
}

/// Resolves a 32-bit imported symbol (by name or ordinal), properly handling
/// API-set redirection, forwarder re-exports, and on-demand module mapping into guest virtual memory.
fn resolve_symbol_32(
    dll_name: &str,
    fn_name: Option<&str>,
    ordinal: Option<u16>,
    dll_bytes_cache: &mut HashMap<String, Vec<u8>>,
    mod_map: &mut HashMap<String, u32>,
    next_alloc_base: &mut u32,
    guest_mem: &mut GuestMemoryManager,
    depth: usize,
) -> Option<u32> {
    if depth > 5 {
        return None;
    }

    // Map Windows API set pseudo-DLL names to standard system implementations
    let effective_dll = if dll_name.starts_with("api-ms-win-crt-") {
        "ucrtbase.dll".to_string()
    } else if dll_name.starts_with("api-ms-win-core-") || dll_name.starts_with("api-ms-win-") {
        "kernelbase.dll".to_string()
    } else if dll_name.starts_with("ext-ms-win-") {
        "user32.dll".to_string()
    } else {
        dll_name.to_lowercase()
    };

    // Ensure DLL is mapped into guest memory
    let mod_base = if let Some(&base) = mod_map.get(&effective_dll) {
        base
    } else {
        let syswow_path = crate::system::syswow64(&effective_dll);
        if !Path::new(&syswow_path).exists() {
            return None;
        }
        let alloc_base = *next_alloc_base;
        match map_pe_image(guest_mem, &syswow_path, alloc_base as u64) {
            Ok(total_sz) => {
                let aligned_sz = ((total_sz + 0x1FFFF) & !0x1FFFF) as u32;
                *next_alloc_base += aligned_sz;
                mod_map.insert(effective_dll.clone(), alloc_base);
                println!("[*] Synthetic Loader (x86): Dynamically mapped {} at {:#x} (size {:#x})",
                    effective_dll, alloc_base, aligned_sz);
                alloc_base
            }
            Err(_) => return None,
        }
    };

    // Ensure raw disk PE bytes are cached for export analysis
    if !dll_bytes_cache.contains_key(&effective_dll) {
        let syswow_path = crate::system::syswow64(&effective_dll);
        if let Ok(bytes) = fs::read(&syswow_path) {
            dll_bytes_cache.insert(effective_dll.clone(), bytes);
        } else {
            return None;
        }
    }

    enum FoundExport {
        Address(u32),
        ForwardName { export: String, lib: String },
        ForwardOrdinal { ordinal: u16, lib: String },
    }

    let found = {
        let bytes = dll_bytes_cache.get(&effective_dll)?;
        let pe = PE::parse(bytes).ok()?;
        let mut res = None;

        if let Some(ord) = ordinal {
            let rva_to_offset = |rva: usize| -> Option<usize> {
                for s in &pe.sections {
                    let va = s.virtual_address as usize;
                    let sz = s.virtual_size as usize;
                    let raw_sz = s.size_of_raw_data as usize;
                    let raw_off = s.pointer_to_raw_data as usize;
                    if rva >= va && rva < va + sz.max(raw_sz) {
                        let diff = rva - va;
                        if diff < raw_sz && raw_off + diff < bytes.len() {
                            return Some(raw_off + diff);
                        }
                    }
                }
                None
            };

            if let Some(opt) = pe.header.optional_header {
                if let Some(exp_dir_dd) = opt.data_directories.get_export_table() {
                    let exp_rva = exp_dir_dd.virtual_address as usize;
                    let exp_size = exp_dir_dd.size as usize;
                    if let Some(exp_off) = rva_to_offset(exp_rva) {
                        if exp_off + 32 <= bytes.len() {
                            let ord_base = u32::from_le_bytes(bytes[exp_off + 16..exp_off + 20].try_into().unwrap());
                            let num_funcs = u32::from_le_bytes(bytes[exp_off + 20..exp_off + 24].try_into().unwrap());
                            let eat_rva = u32::from_le_bytes(bytes[exp_off + 28..exp_off + 32].try_into().unwrap());
                            let eat_index = (ord as u32).saturating_sub(ord_base);
                            if eat_index < num_funcs {
                                let func_rva_rva = eat_rva as usize + (eat_index as usize * 4);
                                if let Some(func_rva_off) = rva_to_offset(func_rva_rva) {
                                    if func_rva_off + 4 <= bytes.len() {
                                        let func_rva = u32::from_le_bytes(bytes[func_rva_off..func_rva_off + 4].try_into().unwrap());
                                        if (func_rva as usize) >= exp_rva && (func_rva as usize) < exp_rva + exp_size {
                                            if let Some(fwd_off) = rva_to_offset(func_rva as usize) {
                                                let mut fwd_bytes = Vec::new();
                                                for b in &bytes[fwd_off..] {
                                                    if *b == 0 { break; }
                                                    fwd_bytes.push(*b);
                                                }
                                                let fwd_str = String::from_utf8_lossy(&fwd_bytes);
                                                if let Some(dot_idx) = fwd_str.find('.') {
                                                    let lib = &fwd_str[..dot_idx];
                                                    let export = &fwd_str[dot_idx + 1..];
                                                    if export.starts_with('#') {
                                                        if let Ok(fwd_ord) = export[1..].parse::<u16>() {
                                                            res = Some(FoundExport::ForwardOrdinal { ordinal: fwd_ord, lib: lib.to_string() });
                                                        }
                                                    } else {
                                                        res = Some(FoundExport::ForwardName { export: export.to_string(), lib: lib.to_string() });
                                                    }
                                                }
                                            }
                                        } else if func_rva != 0 {
                                            res = Some(FoundExport::Address(mod_base + func_rva));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            for exp in &pe.exports {
                if exp.name == fn_name {
                    if let Some(reexp) = &exp.reexport {
                        match reexp {
                            goblin::pe::export::Reexport::DLLName { export, lib } => {
                                res = Some(FoundExport::ForwardName {
                                    export: export.to_string(),
                                    lib: lib.to_string(),
                                });
                                break;
                            }
                            goblin::pe::export::Reexport::DLLOrdinal { ordinal: ord, lib } => {
                                res = Some(FoundExport::ForwardOrdinal {
                                    ordinal: *ord as u16,
                                    lib: lib.to_string(),
                                });
                                break;
                            }
                        }
                    } else {
                        res = Some(FoundExport::Address(mod_base + exp.rva as u32));
                        break;
                    }
                }
            }
        }
        res
    };

    match found {
        Some(FoundExport::Address(addr)) => return Some(addr),
        Some(FoundExport::ForwardName { export, lib }) => {
            let forward_dll = if lib.to_lowercase().ends_with(".dll") {
                lib.to_lowercase()
            } else {
                format!("{}.dll", lib.to_lowercase())
            };
            return resolve_symbol_32(
                &forward_dll,
                Some(&export),
                None,
                dll_bytes_cache,
                mod_map,
                next_alloc_base,
                guest_mem,
                depth + 1,
            );
        }
        Some(FoundExport::ForwardOrdinal { ordinal: ord, lib }) => {
            let forward_dll = if lib.to_lowercase().ends_with(".dll") {
                lib.to_lowercase()
            } else {
                format!("{}.dll", lib.to_lowercase())
            };
            return resolve_symbol_32(
                &forward_dll,
                None,
                Some(ord),
                dll_bytes_cache,
                mod_map,
                next_alloc_base,
                guest_mem,
                depth + 1,
            );
        }
        None => {}
    }

    // Fallback: if symbol not found in kernelbase.dll, try kernel32.dll
    if effective_dll == "kernelbase.dll" {
        return resolve_symbol_32(
            "kernel32.dll",
            fn_name,
            ordinal,
            dll_bytes_cache,
            mod_map,
            next_alloc_base,
            guest_mem,
            depth + 1,
        );
    }

    None
}

/// Binds the Import Address Table (IAT) for user-mode PE targets inside guest virtual memory.
/// Walks the official PE IMAGE_IMPORT_DESCRIPTOR array to write resolved function addresses
/// directly into the FirstThunk (IAT) slots for both 64-bit and 32-bit (x86) targets.
pub fn bind_pe_imports(
    guest_mem: &mut GuestMemoryManager,
    pe: &PE,
    image_base: u64,
    peb_address: u64,
) -> Result<usize, Box<dyn Error>> {
    let opt = match pe.header.optional_header {
        Some(opt) => opt,
        None => {
            println!("[!] Synthetic Loader: No optional header, skipping import binding");
            return Ok(0);
        }
    };

    let import_dir = match opt.data_directories.get_import_table() {
        Some(dir) if dir.virtual_address != 0 && dir.size != 0 => dir,
        _ => {
            println!("[*] Synthetic Loader: No import directory present");
            return Ok(0);
        }
    };

    let import_dir_gva = image_base + import_dir.virtual_address as u64;
    println!(
        "[*] Synthetic Loader: Binding Import Address Table at {:#x} (is_64: {})...",
        import_dir_gva, pe.is_64
    );

    let mut resolved_count = 0;
    let mut fallback_count = 0;

    if pe.is_64 {
        // Allocate 64-bit synthetic trampoline page (xor eax, eax; ret)
        let dummy_stub = [0x31u8, 0xC0, 0xC3];
        let stub_page = vec![0x90u8; 4096];
        guest_mem.map_virtual_memory(SYNTHETIC_TRAMPOLINE_BASE, 4096, Some(&stub_page), PAGE_WRITABLE);
        guest_mem.write_gva(SYNTHETIC_TRAMPOLINE_BASE, &dummy_stub);

        let mut desc_offset = 0u64;
        loop {
            let desc_gva = import_dir_gva + desc_offset;
            let mut desc_buf = [0u8; 20];
            if !guest_mem.read_gva(desc_gva, &mut desc_buf) {
                break;
            }

            let original_first_thunk = u32::from_le_bytes(desc_buf[0..4].try_into().unwrap());
            let name_rva = u32::from_le_bytes(desc_buf[12..16].try_into().unwrap());
            let first_thunk = u32::from_le_bytes(desc_buf[16..20].try_into().unwrap());

            if original_first_thunk == 0 && first_thunk == 0 && name_rva == 0 {
                break; // Null descriptor terminator
            }
            desc_offset += 20;

            if first_thunk == 0 || name_rva == 0 {
                continue;
            }

            let mut dll_bytes = Vec::new();
            let mut off = 0u64;
            while off < 256 {
                let mut b = [0u8; 1];
                if !guest_mem.read_gva(image_base + name_rva as u64 + off, &mut b) || b[0] == 0 {
                    break;
                }
                dll_bytes.push(b[0]);
                off += 1;
            }
            let dll_raw = String::from_utf8_lossy(&dll_bytes).trim().to_lowercase();
            let dll_clean = if dll_raw.ends_with(".dll") {
                dll_raw
            } else {
                format!("{}.dll", dll_raw)
            };

            let lookup_rva = if original_first_thunk != 0 {
                original_first_thunk
            } else {
                first_thunk
            };

            let mut h_mod: *mut std::ffi::c_void = std::ptr::null_mut();
            if is_safe_system_dll(&dll_clean) {
                h_mod = crate::x64::modules::host_module(&dll_clean) as *mut _; // System32 only
            }

            let mut slot_idx = 0u64;
            loop {
                let thunk_gva = image_base + lookup_rva as u64 + slot_idx * 8;
                let iat_slot_gva = image_base + first_thunk as u64 + slot_idx * 8;

                let mut thunk_buf = [0u8; 8];
                if !guest_mem.read_gva(thunk_gva, &mut thunk_buf) {
                    break;
                }
                let thunk_val = u64::from_le_bytes(thunk_buf);
                if thunk_val == 0 {
                    break;
                }

                let mut target_func_addr = 0u64;
                let is_ordinal = (thunk_val & 0x8000_0000_0000_0000) != 0;

                if !h_mod.is_null() {
                    if is_ordinal {
                        let ord = (thunk_val & 0xFFFF) as usize;
                        let proc_ptr = unsafe { GetProcAddress(h_mod, ord as *const u8) };
                        if let Some(p) = proc_ptr {
                            target_func_addr = p as u64;
                        }
                    } else {
                        let hint_name_rva = (thunk_val & 0x7FFF_FFFF) as u64;
                        let mut fn_bytes = Vec::new();
                        let mut f_off = 0u64;
                        while f_off < 256 {
                            let mut b = [0u8; 1];
                            if !guest_mem.read_gva(image_base + hint_name_rva + 2 + f_off, &mut b) || b[0] == 0 {
                                break;
                            }
                            fn_bytes.push(b[0]);
                            f_off += 1;
                        }
                        let fn_name = String::from_utf8_lossy(&fn_bytes);
                        if let Ok(c_sym) = CString::new(fn_name.as_ref()) {
                            let proc_ptr = unsafe { GetProcAddress(h_mod, c_sym.as_ptr() as *const u8) };
                            if let Some(p) = proc_ptr {
                                target_func_addr = p as u64;
                            }
                        }
                    }
                }

                if target_func_addr != 0 {
                    guest_mem.write_gva(iat_slot_gva, &target_func_addr.to_le_bytes());
                    resolved_count += 1;
                } else {
                    guest_mem.write_gva(iat_slot_gva, &SYNTHETIC_TRAMPOLINE_BASE.to_le_bytes());
                    fallback_count += 1;
                }

                slot_idx += 1;
            }
        }

        println!(
            "[+] Synthetic Loader (x64): IAT binding complete ({} resolved, {} synthetic fallbacks)",
            resolved_count, fallback_count
        );
        Ok(resolved_count)
    } else {
        // Allocate 32-bit synthetic trampoline page in low memory (xor eax, eax; ret)
        let dummy_stub = [0x31u8, 0xC0, 0xC3];
        let stub_page = vec![0x90u8; 4096];
        guest_mem.map_virtual_memory(SYNTHETIC_TRAMPOLINE_BASE_32, 4096, Some(&stub_page), PAGE_WRITABLE);
        guest_mem.write_gva(SYNTHETIC_TRAMPOLINE_BASE_32, &dummy_stub);

        let mut mod_map = parse_peb32_modules(guest_mem, peb_address);
        println!("[*] Synthetic Loader (x86): Resolved {} 32-bit modules from PEB->Ldr", mod_map.len());
        for (name, base) in &mod_map {
            println!("    [Module 32] {} -> {:#x}", name, base);
        }

        let mut dll_bytes_cache: HashMap<String, Vec<u8>> = HashMap::new();
        let mut next_alloc_base = 0x5000_0000u32;

        let mut desc_offset = 0u64;
        loop {
            let desc_gva = import_dir_gva + desc_offset;
            let mut desc_buf = [0u8; 20];
            if !guest_mem.read_gva(desc_gva, &mut desc_buf) {
                break;
            }

            let original_first_thunk = u32::from_le_bytes(desc_buf[0..4].try_into().unwrap());
            let name_rva = u32::from_le_bytes(desc_buf[12..16].try_into().unwrap());
            let first_thunk = u32::from_le_bytes(desc_buf[16..20].try_into().unwrap());

            if original_first_thunk == 0 && first_thunk == 0 && name_rva == 0 {
                break; // Null descriptor terminator
            }
            desc_offset += 20;

            if first_thunk == 0 || name_rva == 0 {
                continue;
            }

            let mut dll_bytes = Vec::new();
            let mut off = 0u64;
            while off < 256 {
                let mut b = [0u8; 1];
                if !guest_mem.read_gva(image_base + name_rva as u64 + off, &mut b) || b[0] == 0 {
                    break;
                }
                dll_bytes.push(b[0]);
                off += 1;
            }
            let dll_raw = String::from_utf8_lossy(&dll_bytes).trim().to_lowercase();
            let dll_clean = if dll_raw.ends_with(".dll") {
                dll_raw
            } else {
                format!("{}.dll", dll_raw)
            };

            let lookup_rva = if original_first_thunk != 0 {
                original_first_thunk
            } else {
                first_thunk
            };

            let mut slot_idx = 0u64;
            loop {
                let thunk_gva = image_base + lookup_rva as u64 + slot_idx * 4;
                let iat_slot_gva = image_base + first_thunk as u64 + slot_idx * 4;

                let mut thunk_buf = [0u8; 4];
                if !guest_mem.read_gva(thunk_gva, &mut thunk_buf) {
                    break;
                }
                let thunk_val = u32::from_le_bytes(thunk_buf);
                if thunk_val == 0 {
                    break;
                }

                let is_ordinal = (thunk_val & 0x8000_0000) != 0;
                let (fn_name_opt, ordinal_opt) = if is_ordinal {
                    (None, Some((thunk_val & 0xFFFF) as u16))
                } else {
                    let hint_name_rva = thunk_val as u64;
                    let mut fn_bytes = Vec::new();
                    let mut f_off = 0u64;
                    while f_off < 256 {
                        let mut b = [0u8; 1];
                        if !guest_mem.read_gva(image_base + hint_name_rva + 2 + f_off, &mut b) || b[0] == 0 {
                            break;
                        }
                        fn_bytes.push(b[0]);
                        f_off += 1;
                    }
                    (Some(String::from_utf8_lossy(&fn_bytes).to_string()), None)
                };

                let target_func_addr = resolve_symbol_32(
                    &dll_clean,
                    fn_name_opt.as_deref(),
                    ordinal_opt,
                    &mut dll_bytes_cache,
                    &mut mod_map,
                    &mut next_alloc_base,
                    guest_mem,
                    0,
                );

                if let Some(addr) = target_func_addr {
                    guest_mem.write_gva(iat_slot_gva, &addr.to_le_bytes());
                    resolved_count += 1;
                } else {
                    guest_mem.write_gva(iat_slot_gva, &(SYNTHETIC_TRAMPOLINE_BASE_32 as u32).to_le_bytes());
                    fallback_count += 1;
                }

                slot_idx += 1;
            }
        }

        println!(
            "[+] Synthetic Loader (x86): IAT binding complete ({} resolved, {} synthetic fallbacks)",
            resolved_count, fallback_count
        );
        Ok(resolved_count)
    }
}
