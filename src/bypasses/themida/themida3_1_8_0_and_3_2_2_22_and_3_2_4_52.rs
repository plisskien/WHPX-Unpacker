// Themida 3.1.8.0, 3.2.2.22 and 3.2.4.52 template (one template for all three, they behave the same).
//
// Tested with:   one small x64 hello world per version, packed, all options on, no function
//                virtualized. Compared with the original, unprotected program. No other Themida version was tested.
// Result:        .text in the dump is identical to the original except for 18 bytes at the original entry point.
//                That function is virtualised and now starts with a jump into .themida.
// Stops at:      the first TLS callback of the program, because TLS callbacks run before the entry point. All
//                original sections are already decrypted there.
// Layout:        the PE entry point lies in .boot. The original sections are present on disk but encrypted, and are
//                decrypted in place at run time.
// Recognised by: the ".themida" and ".boot" sections (static_fingerprint); no VMProtect layout.
//
// What the start-up code checks and how it is answered (same machinery as the VMProtect templates - the answers
// live in the inlined set-up below and in the emulator core; this file turns them on with standard_setup /
// standard_syscall):
//   - Debugger in this process: PEB BeingDebugged / NtGlobalFlag, NtQueryInformationProcess DebugPort (class 7) /
//     DebugObjectHandle (class 30), NtSetInformationThread ThreadHideFromDebugger (class 17) -> "no debugger".
//   - Virtual machine: CPUID hypervisor bit cleared and the SMBIOS firmware table (NtQuerySystemInformation
//     class 76) answered from the --smbios file, so the anti-VM path is avoided.
//   - Tampering / self-integrity: Themida opens and maps its OWN file (CreateFile on its module path, then
//     CreateSection / MapViewOfSection) and checksums it. Without the set-up below the PEB image path is the
//     shadow name "notepad.exe", so Themida mapped the wrong file, the checksum failed and it terminated before
//     decrypting. standard_setup writes the real image path into the PEB and maps the file's own bytes, so the
//     checksum matches.
//   - Kernel debugger / driver list: NtQuerySystemInformation KernelDebuggerInformation and the loaded-driver
//     list (class 11) -> none.
//   - Control Flow Guard: Themida makes guarded indirect calls into ntdll; the CFG bitmap region is mapped
//     permissively (all-targets-valid) by the #PF handler in the core, so LdrpValidateUserCallTarget does not
//     __fastfail(0xA) and loop.
//
// Set-up:        standard_setup (inlined below, identical to the VMProtect templates):
//                  - map clean ntdll / kernel32 / KernelBase / vcruntime140 / ucrtbase from \KnownDlls;
//                  - map the file's own bytes so the self-checksum matches;
//                  - register the file's unwind data so ntdll finds its exception handlers;
//                  - describe the file in the PEB (path, image base / size) as the main image - without this
//                    the self-checksum opens the wrong file;
//                  - load imported DLLs the guest lacks and bind the import table before the first instruction.
//                The original code section stays non-executable, so the first instruction fetched there
//                is the real entry point and the dump is taken exactly there.
// Still open:    virtualised functions stay virtualised; the import table is not rebuilt.

use std::error::Error;
use std::fs;
use std::path::Path;

use crate::template::{GuestSetupContext, PackerAddon, SyscallContext, TargetType};
use crate::bypasses::loader::{bind_pe_imports, map_pe_image};
use crate::hypervisor::paging::PAGE_WRITABLE;
use crate::hypervisor::GuestMemoryManager;
use crate::write_unicode_string;

pub struct Themida3;

impl PackerAddon for Themida3 {
    fn name(&self) -> &'static str {
        "themida3_1_8_0_and_3_2_2_22_and_3_2_4_52"
    }

    fn family(&self) -> &'static str {
        "Themida"
    }

    fn description(&self) -> &'static str {
        "Themida 3.1.8.0, 3.2.2.22 or 3.2.4.52, packed (SecureEngine)"
    }

    fn covers(&self) -> &'static str {
        "3.x (exact version unknown, tested with 3.1.8.0, 3.2.2.22 and 3.2.4.52)"
    }

    fn on_guest_setup(&self, ctx: &mut GuestSetupContext) -> Result<(), Box<dyn Error>> {
        standard_setup(ctx)
    }

    fn on_syscall(&mut self, ctx: &SyscallContext, _mem: &mut GuestMemoryManager) -> Option<u32> {
        standard_syscall(ctx)
    }

    fn static_fingerprint(&self, pe: &goblin::pe::PE, _bytes: &[u8]) -> (u32, String) {
        let mut has_themida = false;
        let mut has_boot = false;
        for s in &pe.sections {
            let n = s.name().unwrap_or("").to_lowercase();
            if n.contains("themida") {
                has_themida = true;
            }
            if n == ".boot" {
                has_boot = true;
            }
        }
        match (has_themida, has_boot) {
            (true, true) => (100, "has .themida and .boot sections".into()),
            (true, false) => (90, "has a .themida section".into()),
            (false, true) => (40, "has a .boot section".into()),
            _ => (0, "no Themida section names".into()),
        }
    }
}


// ------------------------------------------------------------------------------------------------------------
// Environment set-up, inlined (identical to the VMProtect templates), so the template is one self-contained file.
// ------------------------------------------------------------------------------------------------------------

const STATUS_SUCCESS: u32 = 0x0000_0000;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;

/// DLLs the file imports that are not yet present in the guest.
fn add_imported_dlls(ctx: &mut GuestSetupContext) -> Result<(), Box<dyn Error>> {
    let pe = goblin::pe::PE::parse(ctx.target_bytes)?;
    let mut dlls: Vec<&str> = pe.imports.iter().map(|i| i.dll).collect();
    dlls.extend(pe.libraries.iter().copied());
    crate::x64::modules::ensure_imports(ctx.guest_mem, ctx.teb_address, &dlls);
    Ok(())
}

/// Clean copies of the system DLLs from \KnownDlls (hook comparison + syscall numbers).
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

/// The protected file as it is on disk (self-checksum).
fn map_own_file(ctx: &mut GuestSetupContext) {
    ctx.guest_mem.map_virtual_memory(0x2_3000_0000, ctx.target_bytes.len(), Some(ctx.target_bytes), PAGE_WRITABLE);
}

/// PEB: process parameters and the first loader entry describe the protected file (real image path).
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

/// The file's unwind data, so ntdll finds the exception handlers of the protector's own code.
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

/// Fill the import table like the Windows loader does before the first instruction runs.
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
        0x0F if ctx.r10 == 0xdead_c0de || ctx.r10 == 0xefee_edec_ebea_e9e8 => Some(STATUS_INVALID_HANDLE),
        0x90 => Some(STATUS_SUCCESS),
        _ => None,
    }
}
