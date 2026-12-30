// VMProtect 3.9.4 or 3.10.4 template (one template for both; they behave the same).
//
// Tested with:   one small x64 hello world per version, packed, all options on, no function
//                virtualized. Compared with the original, unprotected program. Both stop at the original entry point.
// Recognised by: 0x88 free bytes after the import address table in the small writable section
//                (static_fingerprint). 3.8.1 and 3.8.4 leave 0x8F8, 3.12.0 leaves 0x90.
// Note:          with one sample each, 3.9.4 and 3.10.4 cannot be told apart, so this one template
//                answers for both and the tool reports the version as "3.9.4 or 3.10.4".
//
// What the start-up code checks and how it is answered (the answers live in the set-up functions
// at the bottom of this file and in the core):
//   - Debugger in this process: PEB BeingDebugged and NtGlobalFlag, NtQueryInformationProcess
//     DebugPort / DebugObjectHandle / DebugFlags, and NtClose of a bad handle -> all say "no debugger".
//   - Hidden-from-debugger: NtSetInformationThread ThreadHideFromDebugger -> accepted.
//   - Virtual machine: the CPUID hypervisor bit is cleared and the SMBIOS firmware table is answered
//     from the --smbios file, so the "cannot run under a Virtual Machine" message is avoided.
//   - Tampering: VMProtect opens and maps its own file and checks the checksum; the real file is
//     mapped in, so the "File corrupted!" message is avoided.
//   - API hooks: a clean ntdll / kernel32 is mapped from \KnownDlls and NtAreMappedFilesTheSame
//     answers "same", so no hook is reported.
//   - Its own exceptions are delivered to its handlers; imports are bound and a PEB / loader module
//     list is built, so the first call through the import table works.
//   - Kernel debugger: NtQuerySystemInformation KernelDebuggerInformation and the kernel-debugger
//     flag in shared user data (KUSER_SHARED_DATA) -> none present.
//   - Debug object: NtCreateDebugObject then NtQueryObject on its type, plus a ThreadHideFromDebugger
//     read-back -> made to look as if no debugger is attached (not done by 3.8.1 and 3.8.4).
//   - TitanHide driver: opens \??\TitanHide -> reported "not found".
//
// Set-up:        the functions at the bottom of this file (inlined so the template is self-contained,
//                identical in every template):
//                  - map clean ntdll / kernel32 / KernelBase / vcruntime140 / ucrtbase from \KnownDlls, which
//                    VMProtect compares with the loaded copies to find hooks and reads syscall numbers from;
//                  - map the file's own bytes so its self-checksum matches ("File corrupted!" avoided);
//                  - register the file's unwind data so ntdll finds its exception handlers;
//                  - describe the file in the PEB (path, image base / size) as the main image;
//                  - load imported DLLs the guest lacks and bind the import table before the first instruction;
//                  - standard_syscall: NtClose of a bad handle -> error not exception, NtAreMappedFilesTheSame -> yes.
//                The original .text stays non-executable, so the first instruction fetched there is the
//                real entry point and the dump is taken exactly there.
// Still open:    virtualised functions stay virtualised; the import table is not rebuilt; 32-bit, DLL
//                and driver targets were not tested with this template.

use std::error::Error;
use std::fs;
use std::path::Path;

use crate::template::{GuestSetupContext, PackerAddon, SyscallContext, TargetType};
use crate::bypasses::loader::{bind_pe_imports, map_pe_image};
use crate::hypervisor::paging::PAGE_WRITABLE;
use crate::hypervisor::GuestMemoryManager;
use crate::write_unicode_string;

pub struct Vmp3910;

impl PackerAddon for Vmp3910 {
    fn name(&self) -> &'static str {
        "vmp3_9_4_and_3_10_4"
    }

    fn family(&self) -> &'static str {
        "VMProtect"
    }

    fn description(&self) -> &'static str {
        "VMProtect 3.9.4 or 3.10.4, packed, all protection options on"
    }

    fn covers(&self) -> &'static str {
        "3.9.4 or 3.10.4"
    }

    fn on_guest_setup(&self, ctx: &mut GuestSetupContext) -> Result<(), Box<dyn Error>> {
        standard_setup(ctx)
    }

    fn on_syscall(&mut self, ctx: &SyscallContext, _mem: &mut GuestMemoryManager) -> Option<u32> {
        standard_syscall(ctx)
    }

    fn static_fingerprint(&self, pe: &goblin::pe::PE, _bytes: &[u8]) -> (u32, String) {
        layout_fit(pe, 0x88)
    }
}


// ------------------------------------------------------------------------------------------------------------
// Environment set-up, inlined, identical in every template, so each template is a
// single self-contained file you can read top to bottom.
// ------------------------------------------------------------------------------------------------------------

const STATUS_SUCCESS: u32 = 0x0000_0000;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;

/// DLLs the file imports that are not yet present in the guest (vcruntime140.dll ...).
fn add_imported_dlls(ctx: &mut GuestSetupContext) -> Result<(), Box<dyn Error>> {
    let pe = goblin::pe::PE::parse(ctx.target_bytes)?;
    let mut dlls: Vec<&str> = pe.imports.iter().map(|i| i.dll).collect();
    dlls.extend(pe.libraries.iter().copied());
    crate::x64::modules::ensure_imports(ctx.guest_mem, ctx.teb_address, &dlls);
    Ok(())
}

/// Clean copies of the system DLLs. VMProtect maps them from \KnownDlls and compares them with the loaded ones to
/// find hooks, and reads system call numbers from the clean ntdll. The addresses are the ones
/// `x64/syscall.rs` returns for NtMapViewOfSection.
fn map_clean_system_dlls(ctx: &mut GuestSetupContext) {
    let views: &[(&str, u64)] =
        &[("ntdll.dll", 0x2_0000_0000), ("kernel32.dll", 0x2_1000_0000), ("KernelBase.dll", 0x2_2000_0000),
          ("vcruntime140.dll", 0x2_4000_0000), ("ucrtbase.dll", 0x2_5000_0000)];
    for (name, base) in views {
        if let Err(e) = map_pe_image(ctx.guest_mem, &crate::system::system32(name), *base) {
            eprintln!("[-] Clean view of {} not mapped: {}", name, e);
        }
    }
}

/// The protected file as it is on disk. VMProtect opens its own file, maps it and checks its checksum
/// ("File corrupted!" if it differs).
fn map_own_file(ctx: &mut GuestSetupContext) {
    ctx.guest_mem.map_virtual_memory(0x2_3000_0000, ctx.target_bytes.len(), Some(ctx.target_bytes), PAGE_WRITABLE);
}

/// PEB: process parameters and the first loader entry describe the protected file instead of the shadow process.
/// VMProtect takes the path of its own file from here.
fn describe_target_in_peb(ctx: &mut GuestSetupContext) {
    let read = |mem: &GuestMemoryManager, a: u64| -> u64 {
        let mut b = [0u8; 8];
        if mem.read_gva(a, &mut b) { u64::from_le_bytes(b) } else { 0 }
    };
    if ctx.peb_address == 0 {
        return;
    }
    ctx.guest_mem.map_virtual_memory(0x5001_0000, 0x10000, None, PAGE_WRITABLE);
    let path = fs::canonicalize(ctx.target_path).map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| ctx.target_path.to_string_lossy().to_string());
    let path = path.trim_start_matches(r"\\?\").to_string();
    let name = Path::new(&path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();

    let params = read(ctx.guest_mem, ctx.peb_address + 0x20);
    if params != 0 {
        write_unicode_string(ctx.guest_mem, params + 0x60, 0x5001_0000, &path); // ImagePathName
        write_unicode_string(ctx.guest_mem, params + 0x70, 0x5001_0400, &crate::x86::loader::command_line(&path)); // CommandLine
    }
    let ldr = read(ctx.guest_mem, ctx.peb_address + 0x18);
    let first = if ldr != 0 { read(ctx.guest_mem, ldr + 0x10) } else { 0 };
    if first != 0 {
        write_unicode_string(ctx.guest_mem, first + 0x48, 0x5001_0800, &path); // FullDllName
        write_unicode_string(ctx.guest_mem, first + 0x58, 0x5001_0C00, &name); // BaseDllName
        ctx.guest_mem.write_gva(first + 0x30, &ctx.image_base.to_le_bytes());
        ctx.guest_mem.write_gva(first + 0x38, &ctx.entry_point.to_le_bytes());
        ctx.guest_mem.write_gva(first + 0x40, &(ctx.image_size as u32).to_le_bytes());
    }
}

/// The file's unwind data, so ntdll finds the exception handlers of the protector's own code. An .exe takes the place
/// of the helper process (call it before `describe_target_in_peb`); a DLL is added instead.
fn register_exception_handlers(ctx: &mut GuestSetupContext) -> Result<(), Box<dyn Error>> {
    let pe = goblin::pe::PE::parse(ctx.target_bytes)?;
    let Some(dir) = pe.header.optional_header.and_then(|o| o.data_directories.get_exception_table().copied()) else { return Ok(()) };
    let q = |mem: &GuestMemoryManager, a: u64| { let mut b = [0u8; 8]; if mem.read_gva(a, &mut b) { u64::from_le_bytes(b) } else { 0 } };
    let first = q(ctx.guest_mem, q(ctx.guest_mem, ctx.peb_address + 0x18) + 0x10);
    let old = if ctx.target_type == TargetType::Exe { q(ctx.guest_mem, first + 0x30) } else { 0 };
    if !crate::x64::modules::register_unwind_data(ctx.guest_mem, ctx.image_base, ctx.image_size as u32,
        ctx.image_base + dir.virtual_address as u64, dir.size, old) {
        eprintln!("[-] ntdll's function table was not recognised: the file's exception handlers will not be found");
    }
    Ok(())
}

/// Fill the import table like the Windows loader does before the first instruction of the file runs.
fn bind_imports(ctx: &mut GuestSetupContext) -> Result<usize, Box<dyn Error>> {
    let pe = goblin::pe::PE::parse(ctx.target_bytes)?;
    bind_pe_imports(ctx.guest_mem, &pe, ctx.image_base, ctx.peb_address)
}

/// Everything above, in the order the Windows loader would have done it.
fn standard_setup(ctx: &mut GuestSetupContext) -> Result<(), Box<dyn Error>> {
    if !ctx.pe_is_64() {
        return crate::x86::loader::setup(ctx);
    }
    map_clean_system_dlls(ctx);
    map_own_file(ctx);
    register_exception_handlers(ctx)?;
    describe_target_in_peb(ctx);
    add_imported_dlls(ctx)?;
    bind_imports(ctx)?;
    Ok(())
}

/// Answers to system calls that are the same for every version. None = the core's own answer.
fn standard_syscall(ctx: &SyscallContext) -> Option<u32> {
    match ctx.ssn {
        // NtClose with an invalid handle: under a debugger Windows raises an exception, otherwise it just fails.
        0x0F if ctx.r10 == 0xdead_c0de || ctx.r10 == 0xefee_edec_ebea_e9e8 => Some(STATUS_INVALID_HANDLE),
        // NtAreMappedFilesTheSame: "is the loaded DLL the one on disk?" - yes.
        0x90 => Some(STATUS_SUCCESS),
        _ => None,
    }
}

/// Version group from the file on disk. VMProtect puts the import address table at the start of its own small writable
/// section; the bytes left after the table have a fixed size per version group, whatever the program imports.
/// 100 = equal to the size seen in the sample of that version, 0 = different or no such section.
fn layout_fit(pe: &goblin::pe::PE, rest: u32) -> (u32, String) {
    match layout_rest(pe) {
        Some(r) if r == rest => (100, format!("import section has {:#x} extra bytes, as in the sample", r)),
        Some(r) => (0, format!("import section has {:#x} extra bytes, the sample has {:#x}", r, rest)),
        None => (0, "no separate writable import section".into()),
    }
}

fn layout_rest(pe: &goblin::pe::PE) -> Option<u32> {
    let iat = pe.header.optional_header?.data_directories.get_import_address_table().copied()?;
    pe.sections.iter()
        .find(|s| s.virtual_address == iat.virtual_address && s.characteristics & 0x8000_0000 != 0)
        .and_then(|s| s.virtual_size.checked_sub(iat.size))
}
