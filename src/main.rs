use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use clap::Parser;
use windows_sys::Win32::System::Hypervisor::*;

pub static LOG_FILE: Mutex<Option<File>> = Mutex::new(None);

pub fn init_logger(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(file) = File::create(path) {
        if let Ok(mut lock) = LOG_FILE.lock() {
            *lock = Some(file);
        }
    }
}

pub fn append_log(s: &str) {
    if let Ok(mut lock) = LOG_FILE.lock() {
        if let Some(ref mut file) = *lock {
            use std::io::Write;
            let _ = writeln!(file, "{}", s);
        }
    }
}

pub fn append_log_empty() {
    if let Ok(mut lock) = LOG_FILE.lock() {
        if let Some(ref mut file) = *lock {
            use std::io::Write;
            let _ = writeln!(file);
        }
    }
}

macro_rules! println {
    () => {
        std::println!();
        $crate::append_log_empty();
    };
    ($($arg:tt)*) => {{
        let s = format!($($arg)*);
        std::println!("{}", s);
        $crate::append_log(&s);
    }};
}

macro_rules! eprintln {
    () => {
        std::eprintln!();
        $crate::append_log_empty();
    };
    ($($arg:tt)*) => {{
        let s = format!($($arg)*);
        std::eprintln!("{}", s);
        $crate::append_log(&s);
    }};
}

mod hypervisor;
mod shadow;
mod handlers;
mod dumper;
mod runner;
mod trace_id;
mod sealed;
mod guest_exception;
mod guest_modules;
mod wrong;
pub mod template;
pub mod bypasses;

pub use template::TargetType;

pub const DLL_RETURN_TRAP: u64 = 0x0000_7FFF_FFFF_0000;
pub const DLL_RETURN_TRAP_32: u64 = 0x7000_1000;

#[derive(Parser, Debug)]
#[command(name = "whpx-unpacker")]
#[command(about = "Malware analysis tool: runs a VMProtect or Themida file in a small WHPX guest and dumps it at its original entry point")]
pub struct Args {
    /// Path to the target executable (.exe) or DLL (.dll)
    #[arg(short, long)]
    pub target: PathBuf,

    /// Target type override: "auto", "exe", "dll"
    #[arg(long, default_value = "auto")]
    pub target_type: String,

    /// Output directory for decrypted memory dumps
    #[arg(short, long, default_value = "./dumps")]
    pub out: PathBuf,

    /// Path to SMBIOS dump file for host fingerprint spoofing
    #[arg(short, long, default_value = "host_smbios.bin")]
    pub smbios: PathBuf,

    /// "auto" tries every template until one works. Or name one: "vmp3_8_1_and_3_8_4", "vmp3_9_4_and_3_10_4", "vmp3_12_0", "themida" (short for the Themida template)
    #[arg(short, long, default_value = "auto")]
    pub addon: String,

    /// Profile alias for --addon
    #[arg(long)]
    pub profile: Option<String>,

    /// Protector signature match from DIE (e.g. "VMProtect(2.XX-3.XX)", "Themida")
    #[arg(long)]
    pub die: Option<String>,

    /// Protector family hint ("vmprotect", "themida")
    #[arg(long)]
    pub family: Option<String>,

    /// Enable single-step instruction tracing (Trap Flag)
    #[arg(long, default_value_t = false)]
    pub step: bool,

    /// Optional hex breakpoint address (e.g. 0x140015bd0 for OEP)
    #[arg(short, long)]
    pub breakpoint: Option<String>,

    /// Optional path to execution log file (defaults to <out>/<target>_execution.log)
    #[arg(short, long)]
    pub log: Option<PathBuf>,

    /// Maximum VM-exits before terminating (default 2,000,000 to fail fast in seconds)
    #[arg(long, default_value_t = 2_000_000)]
    pub max_exits: u64,

    /// Time limit in seconds for one template (0 = no limit). Default: 15 in auto mode, 60 when you name a template
    #[arg(long)]
    pub timeout: Option<u64>,

    /// Auto mode: time limit in seconds for all templates together
    #[arg(long, default_value_t = 90)]
    pub total_timeout: u64,

    /// Sample the guest RIP every N milliseconds and keep running until --timeout
    /// (0 = disabled). Prints a hot-spot histogram at exit.
    #[arg(long, default_value_t = 0)]
    pub sample_ms: u64,

    /// Do not keep KUSER_SHARED_DATA time fields live (InterruptTime / SystemTime / TickCount)
    #[arg(long, default_value_t = false)]
    pub no_time_synth: bool,

    /// Extra logging hardware breakpoints (comma separated hex, max 3). Each hit logs registers
    /// and the memory behind RCX/RDX/R8 and then resumes the guest.
    #[arg(long, value_delimiter = ',')]
    pub trace_bp: Vec<String>,

    /// Start single-step tracing after N seconds of free-running execution (0 = off).
    /// Records RIP/RSP/RFLAGS and 15 GPRs per instruction to <out>/trace.bin (144 bytes/step).
    #[arg(long, default_value_t = 0)]
    pub trace_after: u64,

    /// Number of instructions to single-step and record once --trace-after elapsed
    #[arg(long, default_value_t = 100_000)]
    pub trace_count: u64,

    /// Record the single-step trace from the very first guest instruction (see --trace-count)
    #[arg(long, default_value_t = false)]
    pub trace_from_start: bool,

    /// Emulate even when the entry point and all TLS callbacks already lie in plain (not packed) code.
    /// Default: such an image (VMProtect without "pack the output file") is dumped at its entry point
    /// without executing anything, because there is no unpacking stage to run.
    #[arg(long, default_value_t = false)]
    pub force_emulation: bool,

    /// After a DLL's entry point returns, run the threads it created (NtCreateThreadEx without CREATE_SUSPENDED),
    /// one after another on their own stack, until each returns or --timeout. Threads created suspended are only
    /// logged and never run. Default off (deep-dive option, e.g. for loaders that map their payload in a thread).
    #[arg(long, default_value_t = false)]
    pub run_threads: bool,

    /// Also write every region the guest allocated (NtAllocateVirtualMemory) as <stem>_alloc_0x<base>.bin next to
    /// the image dump (payloads mapped outside the image). Default off.
    #[arg(long, default_value_t = false)]
    pub dump_allocations: bool,

    /// Answer these checks wrongly on purpose (test which checks a protector makes; names in src/wrong.rs)
    #[arg(long, value_delimiter = ',')]
    pub wrong: Vec<String>,
}

/// Stack for threads run with --run-threads (below the main guest stack 0x7FED0000..0x7FFD0000).
const THREAD_STACK_TOP: u64 = 0x0000_0000_7FE0_0000;
const THREAD_STACK_SIZE: u64 = 0x10_0000;

/// Shannon entropy (bits per byte) of a buffer.
fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let n = data.len() as f64;
    counts.iter().filter(|c| **c > 0).map(|c| {
        let p = *c as f64 / n;
        -p * p.log2()
    }).sum()
}

/// File offset of an RVA (headers or section raw data).
fn rva_to_file_offset(pe: &goblin::pe::PE, bytes_len: usize, rva: u64) -> Option<usize> {
    let hdr = pe.header.optional_header.map(|h| h.windows_fields.size_of_headers as u64).unwrap_or(0x400);
    if rva < hdr {
        return if (rva as usize) < bytes_len { Some(rva as usize) } else { None };
    }
    for s in &pe.sections {
        let va = s.virtual_address as u64;
        let span = (s.virtual_size as u64).max(s.size_of_raw_data as u64);
        if rva >= va && rva < va + span && rva - va < s.size_of_raw_data as u64 {
            let off = s.pointer_to_raw_data as u64 + (rva - va);
            if (off as usize) < bytes_len {
                return Some(off as usize);
            }
        }
    }
    None
}

/// Checks that `rva` lies in a standard, file-backed, executable code section with ordinary code
/// entropy (i.e. not a protector / packer section such as .vmp0/.vmp1). Returns the section name.
fn plain_code_section_of(pe: &goblin::pe::PE, bytes: &[u8], rva: u64, what: &str) -> Result<String, String> {
    const STD_CODE: [&str; 3] = [".text", ".code", "CODE"];
    let sec = pe.sections.iter().find(|s| {
        let va = s.virtual_address as u64;
        let span = (s.virtual_size as u64).max(s.size_of_raw_data as u64);
        rva >= va && rva < va + span
    }).ok_or_else(|| format!("{} RVA {:#x} is in no section", what, rva))?;
    let name = sec.name().unwrap_or("").to_string();
    if !STD_CODE.contains(&name.as_str()) {
        return Err(format!("{} RVA {:#x} is in non-standard section '{}' (protector stub)", what, rva, name));
    }
    if sec.characteristics & (0x20 | 0x2000_0000) == 0 {
        return Err(format!("{} section '{}' is not marked as code/executable", what, name));
    }
    let raw = sec.size_of_raw_data as u64;
    let vsz = sec.virtual_size as u64;
    if raw == 0 || raw + 0x1000 < vsz {
        return Err(format!("{} section '{}' is (partly) virtual-only (raw {:#x} < virtual {:#x}): filled at runtime", what, name, raw, vsz));
    }
    let off = sec.pointer_to_raw_data as usize;
    let end = (off + raw as usize).min(bytes.len());
    if off >= end {
        return Err(format!("{} section '{}' has no file data", what, name));
    }
    let ent = shannon_entropy(&bytes[off..end]);
    if ent >= 7.0 {
        return Err(format!("{} section '{}' has entropy {:.2} (packed/encrypted)", what, name, ent));
    }
    if rva - sec.virtual_address as u64 >= raw {
        return Err(format!("{} RVA {:#x} lies past the file data of '{}'", what, rva, name));
    }
    Ok(format!("{} (entropy {:.2})", name, ent))
}

/// A user-mode image whose entry point and TLS callbacks are all plain code is not packed: no protector
/// code runs before the program's own entry (VMProtect without packing keeps only virtualised functions
/// in .vmp*, called later by the program). Its OEP is the entry point and its image at OEP is the file as
/// mapped by the Windows loader. Returns the proof text, or why the image must be emulated.
fn plain_entry_check(pe: &goblin::pe::PE, bytes: &[u8]) -> Result<String, String> {
    // A packed image keeps its original code section in the table with no file data (VMProtect "pack the output
    // file", also with renamed protector sections). Its entry point can still be plain code (a wrapper stub added on
    // top), so a plain entry point alone does not prove the image is unpacked.
    for s in &pe.sections {
        let name = s.name().unwrap_or("").to_lowercase();
        if (name == ".text" || name == "code" || name == ".code") && s.size_of_raw_data == 0 && s.virtual_size > 0 {
            return Err(format!("original code section {} has no file data (virtual size {:#x}): packed", name, s.virtual_size));
        }
    }
    let ep = pe.entry as u64;
    let ep_sec = plain_code_section_of(pe, bytes, ep, "entry point")?;
    let mut proof = format!("entry point RVA {:#x} in {}", ep, ep_sec);

    let opt = pe.header.optional_header.ok_or("no optional header")?;
    if let Some(tls) = opt.data_directories.get_tls_table() {
        if tls.virtual_address != 0 && tls.size != 0 {
            let image_base = pe.image_base as u64;
            let off = rva_to_file_offset(pe, bytes.len(), tls.virtual_address as u64)
                .ok_or("TLS directory not in file data")?;
            let ptr = |o: usize| -> Option<u64> {
                if pe.is_64 {
                    bytes.get(o..o + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                } else {
                    bytes.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as u64)
                }
            };
            let psz = if pe.is_64 { 8 } else { 4 };
            let cb_va = ptr(off + 3 * psz).ok_or("TLS directory truncated")?;
            let mut n = 0;
            if cb_va != 0 {
                let mut cb_off = rva_to_file_offset(pe, bytes.len(), cb_va.wrapping_sub(image_base))
                    .ok_or("TLS callback array not in file data (written at runtime)")?;
                loop {
                    let cb = ptr(cb_off).ok_or("TLS callback array truncated")?;
                    if cb == 0 {
                        break;
                    }
                    let sec = plain_code_section_of(pe, bytes, cb.wrapping_sub(image_base), "TLS callback")?;
                    proof.push_str(&format!(", TLS callback {:#x} in {}", cb, sec));
                    n += 1;
                    if n > 64 {
                        return Err("more than 64 TLS callbacks".into());
                    }
                    cb_off += psz;
                }
            }
            if n == 0 {
                proof.push_str(", no TLS callbacks");
            }
        }
    }
    Ok(proof)
}

/// The section that holds the original program code: .text by name, otherwise (names removed) the first executable
/// section that does not contain the entry point.
fn original_code_bounds(pe: &goblin::pe::PE, image_base: u64, target_entry: u64) -> (u64, u64) {
    let range = |s: &goblin::pe::section_table::SectionTable| {
        let start = image_base + s.virtual_address as u64;
        (start, start + s.virtual_size as u64)
    };
    let named = pe.sections.iter().find(|s| {
        let n = s.name().unwrap_or("").to_lowercase();
        n == ".text" || n == "code"
    });
    named.map(range)
        .or_else(|| pe.sections.iter().filter(|s| s.characteristics & 0x2000_0000 != 0).map(range)
            .find(|r| target_entry < r.0 || target_entry >= r.1))
        .unwrap_or((image_base + 0x1000, image_base + 0x11000))
}

/// Describe the mapped target image for NtQueryVirtualMemory: MEM_IMAGE, AllocationBase = image base, headers
/// read-only, each section with the protection of its characteristics.
fn seed_image_vad(pe: &goblin::pe::PE, image_base: u64, img_size: u64) {
    use handlers::syscall::{vad_seed, section_protect, MEM_COMMIT, MEM_IMAGE};
    let hdr = pe.header.optional_header.map(|h| h.windows_fields.size_of_headers as u64).unwrap_or(0x1000);
    vad_seed(image_base, (hdr + 0xFFF) & !0xFFF, image_base, 0x80, 0x02, MEM_COMMIT, MEM_IMAGE);
    for s in &pe.sections {
        let start = image_base + s.virtual_address as u64;
        let size = ((s.virtual_size.max(s.size_of_raw_data) as u64) + 0xFFF) & !0xFFF;
        let end = (start + size).min(image_base + img_size);
        if end > start {
            vad_seed(start, end - start, image_base, 0x80, section_protect(s.characteristics), MEM_COMMIT, MEM_IMAGE);
        }
    }
}

/// The image as the Windows loader maps it (headers + every section's file data at its RVA, rest zero).
fn loader_mapped_image(pe: &goblin::pe::PE, bytes: &[u8]) -> Vec<u8> {
    let size = pe.header.optional_header.map(|h| h.windows_fields.size_of_image as usize).unwrap_or(0);
    let hdr = pe.header.optional_header.map(|h| h.windows_fields.size_of_headers as usize).unwrap_or(0x400);
    let mut img = vec![0u8; size];
    let h = hdr.min(bytes.len()).min(size);
    img[..h].copy_from_slice(&bytes[..h]);
    for s in &pe.sections {
        let va = s.virtual_address as usize;
        let off = s.pointer_to_raw_data as usize;
        if va >= size || off >= bytes.len() {
            continue;
        }
        let vsz = if s.virtual_size != 0 { ((s.virtual_size as usize) + 0xFFF) & !0xFFF } else { s.size_of_raw_data as usize };
        let len = (s.size_of_raw_data as usize).min(bytes.len() - off).min(size - va).min(vsz);
        img[va..va + len].copy_from_slice(&bytes[off..off + len]);
    }
    dumper::PeDumper::fix_pe_section_headers(&mut img);
    img
}

/// Helper to write a UTF-16LE UNICODE_STRING into guest memory.
pub fn write_unicode_string(
    guest_mem: &mut hypervisor::GuestMemoryManager,
    struct_addr: u64,
    buffer_addr: u64,
    text: &str,
) {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = ((wide.len() - 1) * 2) as u16;
    let max_len = (wide.len() * 2) as u16;

    let mut raw_bytes = Vec::with_capacity(wide.len() * 2);
    for w in &wide {
        raw_bytes.extend_from_slice(&w.to_le_bytes());
    }
    guest_mem.write_gva(buffer_addr, &raw_bytes);

    guest_mem.write_gva(struct_addr, &byte_len.to_le_bytes());
    guest_mem.write_gva(struct_addr + 2, &max_len.to_le_bytes());
    guest_mem.write_gva(struct_addr + 4, &0u32.to_le_bytes());
    guest_mem.write_gva(struct_addr + 8, &buffer_addr.to_le_bytes());
}

fn restore_clean_dll_text(guest_mem: &mut hypervisor::GuestMemoryManager, file_path: &str, dll_base: u64) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = crate::sealed::read(file_path)?;
    let pe = goblin::pe::PE::parse(&bytes)?;
    for sec in &pe.sections {
        let name = sec.name().unwrap_or("");
        if name == ".text" {
            let sec_vaddr = dll_base + sec.virtual_address as u64;
            let sec_raw_offset = sec.pointer_to_raw_data as usize;
            let sec_raw_size = sec.size_of_raw_data as usize;
            if sec_raw_offset < bytes.len() {
                let copy_len = sec_raw_size.min(bytes.len() - sec_raw_offset);
                let clean_data = &bytes[sec_raw_offset..sec_raw_offset + copy_len];
                guest_mem.write_gva(sec_vaddr, clean_data);
                println!("[+] Restored clean .text for {} at {:#x} (size: {:#x})", file_path, sec_vaddr, copy_len);
            }
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = Args::parse();
    wrong::init(&args.wrong)?;
    if args.trace_after > 0 && args.sample_ms == 0 {
        // The sampler thread is what interrupts the free-running guest to arm single-stepping
        args.sample_ms = 20;
    }
    fs::create_dir_all(&args.out)?;

    let log_path = match &args.log {
        Some(p) => p.clone(),
        None => {
            let stem = args.target.file_stem().unwrap_or_default().to_string_lossy();
            args.out.join(format!("{}_execution.log", stem))
        }
    };
    init_logger(&log_path);

    println!("=======================================================");
    println!("  Fast Hardware Hypervisor Packer Emulator & Unpacker (WHPX)");
    println!("  VMProtect and Themida, 64-bit EXE and DLL");
    println!("=======================================================");
    println!("[*] Execution log file: {:?}", log_path);

    println!("[*] Parsing target binary: {:?}", args.target);
    let target_bytes = sealed::read(&args.target)?;
    let pe = goblin::pe::PE::parse(&target_bytes)?;

    // 1. Initialize Addon Profile / Protector Template
    let selected_addon_name = args.profile.as_deref().unwrap_or(&args.addon);
    let (mut addon, detection_info) = if selected_addon_name == "auto" {
        bypasses::auto_detect_addon_with_hints(&args.target, &target_bytes, &pe, args.die.as_deref(), args.family.as_deref())
    } else {
        let det = bypasses::check_protector_with_hints(&args.target, &target_bytes, &pe, args.die.as_deref(), args.family.as_deref());
        let add = bypasses::get_profile(selected_addon_name).ok_or_else(|| {
            let available = bypasses::list_profiles()
                .iter()
                .map(|(n, _)| *n)
                .collect::<Vec<_>>()
                .join(", ");
            format!("Unknown addon profile: '{}'. Available profiles: {}", selected_addon_name, available)
        })?;
        (add, det)
    };

    println!("[*] Protector Analysis: {}", detection_info.reason);

    if !detection_info.is_64bit {
        println!("[*] Target is a 32-bit (x86) binary. Initializing IA-32e compatibility mode in WHPX long-mode hypervisor.");
    }

    let target_type = TargetType::from_str_override(&args.target_type, TargetType::detect(&args.target, &pe));
    if target_type == TargetType::Driver {
        return Err("kernel drivers are not supported".into());
    }
    let not_packed = matches!(detection_info.protector, bypasses::ProtectorType::NotPacked | bypasses::ProtectorType::Vmp3Min);
    let code_bounds = original_code_bounds(&pe, pe.image_base as u64, pe.image_base as u64 + pe.entry as u64);
    let will_emulate = pe.is_64 && !args.force_emulation
        && (selected_addon_name != "auto" || !not_packed || plain_entry_check(&pe, &target_bytes).is_err());
    if will_emulate && (code_bounds.0..code_bounds.1).contains(&(pe.image_base as u64 + pe.entry as u64)) {
        // The trap on the original code would fire on the very first instruction and look like a success.
        return Err("the entry point already lies in the program's own code section, so there is no unpacking stage to catch: \
the file is not packed, or an unsupported packer runs from that section".into());
    }
    if selected_addon_name == "auto" && pe.is_64
        && !args.step && args.breakpoint.is_none() && args.trace_bp.is_empty() && !args.trace_from_start && args.trace_after == 0 && !args.run_threads {
        let detected = match detection_info.protector {
            bypasses::ProtectorType::VmpPacked | bypasses::ProtectorType::VmpPattern => Some("VMProtect"),
            bypasses::ProtectorType::Themida => Some("Themida"),
            _ => None,
        };
        if detected.is_some() || will_emulate {
            return runner::run_all(&args, detected, &pe, &target_bytes);
        }
    }
    if !pe.is_64 && !not_packed {
        return Err("packed 32-bit files are not supported".into());
    }
    if selected_addon_name == "auto" && detection_info.protector == bypasses::ProtectorType::Unknown {
        return Err("the protector was not recognised: trace and breakpoint options then need a template, name one with --addon".into());
    }
    println!("[*] Active Addon Profile: '{}' - {}", addon.name(), addon.description());

    println!("[*] Verifying Windows Hypervisor Platform capability...");
    let mut hypervisor_present = 0u64;
    let mut written = 0u32;
    let hr = unsafe {
        WHvGetCapability(
            WHvCapabilityCodeHypervisorPresent,
            &mut hypervisor_present as *mut _ as *mut _,
            std::mem::size_of::<u64>() as u32,
            &mut written,
        )
    };
    if hr != 0 || hypervisor_present == 0 {
        return Err(format!("WHPX not available or Hyper-V not running (HRESULT {:#x})", hr).into());
    }
    println!("[+] Windows Hypervisor Platform active and confirmed available.");

    let smbios_data = if args.smbios.exists() {
        println!("[*] Loading host SMBIOS table from {:?}", args.smbios);
        fs::read(&args.smbios)?
    } else {
        println!("[!] SMBIOS file {:?} not found, using empty spoof buffer", args.smbios);
        Vec::new()
    };

    println!("[*] Initializing WHPX Partition...");
    let partition = hypervisor::Partition::new().map_err(|hr| {
        format!("Failed to create WHPX partition: {:#x}", hr)
    })?;
    println!("[+] Partition created successfully (ProcessorCount = 1)");

    println!("[*] Initializing Guest Memory Manager with 4-level paging (PML4)...");
    let phys_ram_size = 3 * 1024 * 1024 * 1024usize; // 3 GB: Themida's SecureEngine maps far more than VMProtect
    let mut guest_mem = hypervisor::GuestMemoryManager::new(phys_ram_size)?;
    let pml4_gpa = guest_mem.pml4_gpa;
    println!("[+] Guest physical memory allocated (3 GB), PML4 at GPA {:#x}", pml4_gpa);

    let gdt_gpa = 0x20000;
    let gdt_builder = hypervisor::GdtBuilder::new(gdt_gpa);
    guest_mem.write_phys(gdt_gpa, &gdt_builder.memory);
    println!("[+] GDT configured at GPA {:#x}, TSS at GPA {:#x}", gdt_gpa, gdt_builder.tss_gpa);

    let syscall_stub_gpa = 0x30000;
    let syscall_stub = [0xE6, 0x77, 0x48, 0x0F, 0x07]; // out 0x77, al; sysretq
    guest_mem.write_phys(syscall_stub_gpa, &syscall_stub);
    println!("[+] Ring 0 Syscall trampoline configured at GPA {:#x}", syscall_stub_gpa);

    let idt_gpa = 0x21000;
    let idt_stubs_gpa = 0x31000;
    let (idt_builder, idt_stubs) = hypervisor::IdtBuilder::new(idt_gpa, idt_stubs_gpa);
    guest_mem.write_phys(idt_gpa, &idt_builder.memory);
    guest_mem.write_phys(idt_stubs_gpa, &idt_stubs);
    let idtr = idt_builder.make_table_register();
    println!("[+] IDT configured at GPA {:#x}, Exception Stubs at GPA {:#x}", idt_gpa, idt_stubs_gpa);

    println!("\n=======================================================");
    println!("[*] Target Type: {:?} ({})", target_type, match target_type {
        TargetType::Exe => "Win32 Executable (.exe) - User Mode Ring 3",
        TargetType::Dll => "Dynamic Link Library (.dll) - DllMain Invocation (Ring 3)",
        TargetType::Driver => unreachable!("refused above"),
    });
    println!("=======================================================\n");

    let image_base = pe.image_base as u64;
    let entry_point_rva = pe.entry as u64;
    let target_entry = image_base + entry_point_rva;
    let img_size = pe.header.optional_header.map(|h| h.windows_fields.size_of_image as usize).unwrap_or(0x1000000);
    println!("[+] Target ImageBase: {:#x}, EntryPoint: {:#x} (RVA +{:#x})", image_base, target_entry, entry_point_rva);
    println!("[*] Target PE Imports ({} entries):", pe.imports.len());
    for (i, imp) in pe.imports.iter().enumerate().take(30) {
        println!("    [{:02}] {}!{} (rva: {:#x})", i, imp.dll, imp.name, imp.rva);
    }

    addon.set_target_info(image_base, target_entry, code_bounds.0, code_bounds.1);

    // Not-packed fast path (user mode): the emulator does not implement the Windows loader
    // (no import binding), so an image whose entry is ordinary compiler code faults on its first IAT call
    // and loops until killed. Such an image has nothing to unpack: dump it at the entry point (= OEP).
    if selected_addon_name == "auto" && not_packed && !args.force_emulation {
        match plain_entry_check(&pe, &target_bytes) {
            Ok(proof) => {
                println!("\n=======================================================");
                println!("[+] Image is not packed: {}.", proof);
                println!("[+] No protector code runs before the entry point, so OEP = entry point {:#x}.", target_entry);
                println!("[+] Dumping the loader-mapped image at OEP without executing the target (--force-emulation to emulate anyway).");
                println!("=======================================================");
                let img = loader_mapped_image(&pe, &target_bytes);
                let dump_path = args.out.join(format!("{}_unpacked_0x{:x}.bin", args.target.file_stem().unwrap().to_string_lossy(), image_base));
                sealed::write(&dump_path, &img)?;
                println!("[+] Successfully dumped PE image at OEP ({} bytes) to {:?}", img.len(), dump_path);
                println!("[+] Execution log saved to {:?}", log_path);
                return Ok(());
            }
            Err(why) => {
                return Err(format!("no supported protector found, but the file is not plain either: {}", why).into());
            }
        }
    }

    let (entry_rsp, _teb_address, _peb_address, cs_segment, ss_segment, ds_segment, fs_segment, gs_segment, initial_rcx, initial_rdx, initial_r8) = match target_type {
        TargetType::Driver => unreachable!("refused above"),
        TargetType::Exe | TargetType::Dll => {
            println!("[*] Spawning shadow host process (notepad.exe) and running to NTDLL loader breakpoint (is_64: {})...", pe.is_64);
            let shadow = shadow::ShadowProcess::spawn_and_initialize_ldr(pe.is_64)
                .map_err(|e| format!("Failed to spawn shadow process: Windows Error {}", e))?;
            println!("[+] Shadow process active with fully populated Ldr (PID: {})", shadow.pid);

            // Target binary is strictly mapped inside guest memory only (ZERO host execution).
            // Freeze the helper before its memory is copied: a copy taken while it runs can hold a half-changed heap.
            shadow.suspend();

            if pe.is_64 {
                let teb_address = shadow.get_teb_address().unwrap_or(0x7354fc0000);
                println!("[+] Host TEB base resolved: {:#x}", teb_address);

                println!("[*] Reflecting committed memory pages from shadow process...");
                let regions = shadow.read_committed_regions();
                for r in &regions {
                    guest_mem.map_virtual_memory(r.base_address, r.size, Some(&r.data), hypervisor::paging::PAGE_WRITABLE);
                    handlers::syscall::vad_seed(r.base_address, r.size as u64, r.alloc_base, r.alloc_protect, r.protect,
                        handlers::syscall::MEM_COMMIT, r.mem_type);
                }
                println!("[+] Reflected committed host memory regions into guest page tables");

                println!("[*] Modules of the shadow process: {}", bypasses::loader::list_modules64(&guest_mem, teb_address)
                    .iter().map(|(n, b)| format!("{}@{:#x}", n, b)).collect::<Vec<_>>().join(", "));

                // Restore pristine on-disk .text for core DLLs to strip any inline hooks
                let h_ntdll = unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleA(b"ntdll.dll\0".as_ptr()) } as u64;
                let h_kbase = unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleA(b"KernelBase.dll\0".as_ptr()) } as u64;
                if h_ntdll != 0 {
                    let _ = restore_clean_dll_text(&mut guest_mem, "C:\\Windows\\System32\\ntdll.dll", h_ntdll);
                }
                if h_kbase != 0 {
                    let _ = restore_clean_dll_text(&mut guest_mem, "C:\\Windows\\System32\\KernelBase.dll", h_kbase);
                }

                let mut peb_ptr_bytes = [0u8; 8];
                let peb_address = if guest_mem.read_gva(teb_address + 0x60, &mut peb_ptr_bytes) {
                    u64::from_le_bytes(peb_ptr_bytes)
                } else {
                    0
                };

                if peb_address != 0 {
                    guest_mem.write_gva(peb_address + 0x02, &[0]); // Clear BeingDebugged
                    guest_mem.write_gva(peb_address + 0xBC, &[0, 0, 0, 0]); // Clear NtGlobalFlag
                    println!("[+] PEB at {:#x}: Cleared BeingDebugged & NtGlobalFlag", peb_address);
                    // The helper was started with a hidden window. The guest must not see that in its start-up information.
                    let mut p = [0u8; 8];
                    if guest_mem.read_gva(peb_address + 0x20, &mut p) && u64::from_le_bytes(p) != 0 {
                        guest_mem.write_gva(u64::from_le_bytes(p) + 0xA4, &[0u8; 8]); // WindowFlags, ShowWindowFlags
                    }
                }

                let mut kuser = [0u8; 4096];
                unsafe {
                    std::ptr::copy_nonoverlapping(0x7FFE_0000 as *const u8, kuser.as_mut_ptr(), 4096);
                }
                kuser[0x2D4] = 0; // Clear KdDebuggerEnabled
                guest_mem.map_virtual_memory(0x7FFE_0000, 0x20000, Some(&kuser), hypervisor::paging::PAGE_WRITABLE);
                handlers::syscall::vad_seed(0x7FFE_0000, 0x1000, 0x7FFE_0000, 0x02, 0x02, handlers::syscall::MEM_COMMIT, handlers::syscall::MEM_PRIVATE);
                guest_mem.map_virtual_memory(0xFFFF_F780_0000_0000, 4096, Some(&kuser), hypervisor::paging::PAGE_WRITABLE);
                println!("[+] Mapped KUSER_SHARED_DATA at 0x7FFE0000 and 0xFFFFF78000000000 (KdDebuggerEnabled = 0)");

                if peb_address != 0 {
                    if target_type == TargetType::Exe {
                        guest_mem.write_gva(peb_address + 0x10, &image_base.to_le_bytes());
                        println!("[+] PEB at {:#x}: Set ImageBaseAddress to {:#x}", peb_address, image_base);
                    }

                    let mut proc_heap_bytes = [0u8; 8];
                    if guest_mem.read_gva(peb_address + 0x30, &mut proc_heap_bytes) {
                        let proc_heap = u64::from_le_bytes(proc_heap_bytes);
                        if proc_heap != 0 {
                            guest_mem.write_gva(proc_heap + 0x70, &2u32.to_le_bytes()); // HEAP_GROWABLE
                            guest_mem.write_gva(proc_heap + 0x74, &0u32.to_le_bytes()); // ForceFlags = 0
                            println!("[+] Patched ProcessHeap at {:#x}: Flags=0x2, ForceFlags=0", proc_heap);
                        }
                    }

                    guest_mem.write_gva(peb_address + 0x118, &10u32.to_le_bytes());
                    guest_mem.write_gva(peb_address + 0x11C, &0u32.to_le_bytes());
                    guest_mem.write_gva(peb_address + 0x120, &26100u16.to_le_bytes());
                    guest_mem.write_gva(peb_address + 0x122, &0u16.to_le_bytes());
                    guest_mem.write_gva(peb_address + 0x124, &2u32.to_le_bytes());

                }

                // Map target PE headers & sections into guest virtual memory
                let header_size = pe.header.optional_header.map(|h| h.windows_fields.size_of_headers as usize).unwrap_or(0x1000);
                guest_mem.map_virtual_memory(image_base, header_size, Some(&target_bytes[..header_size.min(target_bytes.len())]), hypervisor::paging::PAGE_WRITABLE);
                for section in &pe.sections {
                    let sec_vaddr = image_base + section.virtual_address as u64;
                    let sec_vsize = section.virtual_size as usize;
                    let sec_raw_offset = section.pointer_to_raw_data as usize;
                    let sec_raw_size = section.size_of_raw_data as usize;
                    let data = if sec_raw_offset < target_bytes.len() {
                        let copy_len = sec_raw_size.min(target_bytes.len() - sec_raw_offset);
                        Some(&target_bytes[sec_raw_offset..sec_raw_offset + copy_len])
                    } else {
                        None
                    };
                    guest_mem.map_virtual_memory(sec_vaddr, sec_vsize.max(4096), data, hypervisor::paging::PAGE_WRITABLE);
                }
                println!("[+] Target PE mapped into guest virtual memory at {:#x}", image_base);

                // Addon Hook: on_guest_setup
                let mut setup_ctx = template::GuestSetupContext {
                    guest_mem: &mut guest_mem,
                    target_path: &args.target,
                    target_bytes: &target_bytes,
                    target_type,
                    image_base,
                    entry_point: target_entry,
                    image_size: img_size,
                    peb_address,
                    teb_address,
                };
                addon.on_guest_setup(&mut setup_ctx)?;

                if peb_address != 0 {
                    if wrong::is("peb-debugged") { guest_mem.write_gva(peb_address + 2, &[1]); }
                    if wrong::is("nt-global-flag") { guest_mem.write_gva(peb_address + 0xBC, &[0x70]); }
                    if wrong::is("heap-flags") {
                        let mut h = [0u8; 8];
                        guest_mem.read_gva(peb_address + 0x30, &mut h);
                        let h = u64::from_le_bytes(h);
                        guest_mem.write_gva(h + 0x70, &0x4000_0062u32.to_le_bytes());
                        guest_mem.write_gva(h + 0x74, &0x4000_0060u32.to_le_bytes());
                    }
                }
                if wrong::is("shared-kd") { guest_mem.write_gva(0x7FFE_02D4, &[3]); }
                if wrong::is("own-file") { guest_mem.write_gva(0x2_3000_0000 + target_bytes.len() as u64 / 2, &[0xCC; 16]); }
                if wrong::is("image-memory") {
                    // the last file-backed section, in the middle: protector code or packed data
                    if let Some(s) = pe.sections.iter().rev().find(|s| s.size_of_raw_data > 0x10000) {
                        guest_mem.write_gva(image_base + s.virtual_address as u64 + s.size_of_raw_data as u64 / 2, &[0xCC; 4]);
                    }
                }

                // Stack top below KUSER_SHARED_DATA (0x7FFE0000..0x80000000). It was 0x7FFF0000, so mapping the stack
                // replaced KUSER_SHARED_DATA with zero pages (Cookie = 0: every RtlDecodeSystemPointer in the guest's
                // ntdll returned the encoded value and the loader jumped to it; also NtMajorVersion, NtSystemRoot ...).
                let guest_stack = 0x0000_0000_7FFD_0000u64;
                guest_mem.map_virtual_memory(guest_stack - 0x100000, 0x100000, None, hypervisor::paging::PAGE_WRITABLE);
                // The TEB is a copy of the shadow process's TEB, so NT_TIB still describes notepad's stack. MSVC
                // __chkstk (gs:[10h] = StackLimit) then probes page by page from notepad's StackLimit down to the guest
                // RSP through unmapped memory: endless #PF. Describe the guest stack.
                if teb_address != 0 {
                    guest_mem.write_gva(teb_address + 0x08, &guest_stack.to_le_bytes());              // StackBase
                    guest_mem.write_gva(teb_address + 0x10, &(guest_stack - 0x100000).to_le_bytes()); // StackLimit
                    guest_mem.write_gva(teb_address + 0x1478, &(guest_stack - 0x100000).to_le_bytes()); // DeallocationStack
                    println!("[+] TEB NT_TIB stack set to guest stack [{:#x}..{:#x}]", guest_stack - 0x100000, guest_stack);
                }
                handlers::syscall::vad_seed(guest_stack - 0x100000, 0x100000, guest_stack - 0x100000, 0x04, 0x04,
                    handlers::syscall::MEM_COMMIT, handlers::syscall::MEM_PRIVATE);
                seed_image_vad(&pe, image_base, img_size as u64);
                handlers::syscall::vad_seed(DLL_RETURN_TRAP, 0x1000, DLL_RETURN_TRAP, 0x20, 0x20,
                    handlers::syscall::MEM_COMMIT, handlers::syscall::MEM_PRIVATE);

                let (entry_rsp, rcx_val, rdx_val, r8_val) = if target_type == TargetType::Dll {
                    let entry_rsp = guest_stack - 0x28;
                    guest_mem.map_virtual_memory(DLL_RETURN_TRAP, 4096, None, hypervisor::paging::PAGE_WRITABLE);
                    guest_mem.write_gva(DLL_RETURN_TRAP, &[0xE6, 0x78]); // out 0x78, al
                    guest_mem.write_gva(entry_rsp, &DLL_RETURN_TRAP.to_le_bytes());
                    println!("[+] DllMain invocation configured: RCX={:#x}, RDX=1 (DLL_PROCESS_ATTACH), Return Trap={:#x}",
                        image_base, DLL_RETURN_TRAP);
                    (entry_rsp, image_base, 1u64, 0u64)
                } else {
                    // kernel32!BaseThreadInitThunk CALLs the entry point: RSP = 8 mod 16, RCX = PEB, RDX = entry point.
                    // With RSP = 0 mod 16 every aligned SSE save (movaps) in a Windows DLL raises #GP.
                    let entry_rsp = guest_stack - 0x58;
                    guest_mem.map_virtual_memory(DLL_RETURN_TRAP, 4096, None, hypervisor::paging::PAGE_WRITABLE);
                    guest_mem.write_gva(DLL_RETURN_TRAP, &[0xE6, 0x78]); // out 0x78, al
                    guest_mem.write_gva(entry_rsp, &DLL_RETURN_TRAP.to_le_bytes());
                    (entry_rsp, peb_address, target_entry, 0u64)
                };

                println!("[+] Guest stack initialized at {:#x}", entry_rsp);

                let cs = hypervisor::GdtBuilder::make_segment(hypervisor::gdt::GDT_ENTRY_USER_CODE, 0, 0xFFFF_FFFF, 0x20FB);
                let ss = hypervisor::GdtBuilder::make_segment(guest_exception::SS_USER, 0, 0xFFFF_FFFF, 0xC0F3);
                let ds = ss;
                let fs = ss;
                let gs = hypervisor::GdtBuilder::make_segment(guest_exception::SS_USER, teb_address, 0xFFFF_FFFF, 0xC0F3);

                (entry_rsp, teb_address, peb_address, cs, ss, ds, fs, gs, rcx_val, rdx_val, r8_val)
            } else {
                // 32-bit (x86) Protected Mode within WHPX long-mode hypervisor
                let (peb32_opt, teb32_opt) = shadow.get_wow64_peb_teb();
                let peb_address = peb32_opt.unwrap_or(0x0021_0000);
                let teb_address = teb32_opt.unwrap_or(0x0020_0000);
                println!("[+] 32-bit TEB resolved: {:#x}, PEB resolved: {:#x}", teb_address, peb_address);

                println!("[*] Reflecting 32-bit committed memory pages from SysWOW64 shadow process...");
                let regions = shadow.read_committed_regions();
                for r in &regions {
                    if r.base_address < 0x8000_0000 {
                        guest_mem.map_virtual_memory(r.base_address, r.size, Some(&r.data), hypervisor::paging::PAGE_WRITABLE);
                    handlers::syscall::vad_seed(r.base_address, r.size as u64, r.alloc_base, r.alloc_protect, r.protect,
                        handlers::syscall::MEM_COMMIT, r.mem_type);
                    }
                }
                println!("[+] Reflected 32-bit committed host memory regions into guest page tables");

                if peb_address != 0 {
                    guest_mem.write_gva(peb_address + 0x02, &[0]); // Clear BeingDebugged
                    guest_mem.write_gva(peb_address + 0x68, &[0, 0, 0, 0]); // Clear NtGlobalFlag
                    if target_type == TargetType::Exe {
                        guest_mem.write_gva(peb_address + 0x08, &(image_base as u32).to_le_bytes());
                        println!("[+] PEB32 at {:#x}: Set ImageBaseAddress to {:#x}", peb_address, image_base);
                    }
                    println!("[+] PEB32 at {:#x}: Cleared BeingDebugged & NtGlobalFlag", peb_address);
                }

                let mut kuser = [0u8; 4096];
                unsafe {
                    std::ptr::copy_nonoverlapping(0x7FFE_0000 as *const u8, kuser.as_mut_ptr(), 4096);
                }
                kuser[0x2D4] = 0; // Clear KdDebuggerEnabled
                guest_mem.map_virtual_memory(0x7FFE_0000, 0x20000, Some(&kuser), hypervisor::paging::PAGE_WRITABLE);
                handlers::syscall::vad_seed(0x7FFE_0000, 0x1000, 0x7FFE_0000, 0x02, 0x02, handlers::syscall::MEM_COMMIT, handlers::syscall::MEM_PRIVATE);
                println!("[+] Mapped KUSER_SHARED_DATA at 0x7FFE0000 (KdDebuggerEnabled = 0)");

                // Map target PE headers & sections into guest virtual memory
                let header_size = pe.header.optional_header.map(|h| h.windows_fields.size_of_headers as usize).unwrap_or(0x1000);
                guest_mem.map_virtual_memory(image_base, header_size, Some(&target_bytes[..header_size.min(target_bytes.len())]), hypervisor::paging::PAGE_WRITABLE);
                for section in &pe.sections {
                    let sec_vaddr = image_base + section.virtual_address as u64;
                    let sec_vsize = section.virtual_size as usize;
                    let sec_raw_offset = section.pointer_to_raw_data as usize;
                    let sec_raw_size = section.size_of_raw_data as usize;
                    let data = if sec_raw_offset < target_bytes.len() {
                        let copy_len = sec_raw_size.min(target_bytes.len() - sec_raw_offset);
                        Some(&target_bytes[sec_raw_offset..sec_raw_offset + copy_len])
                    } else {
                        None
                    };
                    guest_mem.map_virtual_memory(sec_vaddr, sec_vsize.max(4096), data, hypervisor::paging::PAGE_WRITABLE);
                }
                println!("[+] Target 32-bit PE mapped into guest virtual memory at {:#x}", image_base);

                // Addon Hook: on_guest_setup
                let mut setup_ctx = template::GuestSetupContext {
                    guest_mem: &mut guest_mem,
                    target_path: &args.target,
                    target_bytes: &target_bytes,
                    target_type,
                    image_base,
                    entry_point: target_entry,
                    image_size: img_size,
                    peb_address,
                    teb_address,
                };
                addon.on_guest_setup(&mut setup_ctx)?;

                // 32-bit Guest Stack
                let guest_stack = 0x0019_0000u64;
                guest_mem.map_virtual_memory(guest_stack - 0x80000, 0x80000, None, hypervisor::paging::PAGE_WRITABLE);
                // Same as the 64-bit path: NT_TIB of the copied TEB must describe the guest stack (__chkstk probes).
                if teb_address != 0 {
                    guest_mem.write_gva(teb_address + 0x04, &(guest_stack as u32).to_le_bytes());             // StackBase
                    guest_mem.write_gva(teb_address + 0x08, &((guest_stack - 0x80000) as u32).to_le_bytes()); // StackLimit
                    guest_mem.write_gva(teb_address + 0xE0C, &((guest_stack - 0x80000) as u32).to_le_bytes()); // DeallocationStack
                    println!("[+] TEB32 NT_TIB stack set to guest stack [{:#x}..{:#x}]", guest_stack - 0x80000, guest_stack);
                }
                handlers::syscall::vad_seed(guest_stack - 0x80000, 0x80000, guest_stack - 0x80000, 0x04, 0x04,
                    handlers::syscall::MEM_COMMIT, handlers::syscall::MEM_PRIVATE);
                seed_image_vad(&pe, image_base, img_size as u64);
                handlers::syscall::vad_seed(DLL_RETURN_TRAP_32, 0x1000, DLL_RETURN_TRAP_32, 0x20, 0x20,
                    handlers::syscall::MEM_COMMIT, handlers::syscall::MEM_PRIVATE);

                // Map 32-bit DLL return trap page
                guest_mem.map_virtual_memory(DLL_RETURN_TRAP_32, 4096, None, hypervisor::paging::PAGE_WRITABLE);
                guest_mem.write_gva(DLL_RETURN_TRAP_32, &[0xE6, 0x78]); // out 0x78, al

                let (entry_rsp, rcx_val, rdx_val, r8_val) = if target_type == TargetType::Dll {
                    let entry_rsp = guest_stack - 0x1000;
                    // stdcall parameters on stack for BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID):
                    // [esp + 0x00] = return address (DLL_RETURN_TRAP_32)
                    // [esp + 0x04] = hinstDLL (image_base)
                    // [esp + 0x08] = fdwReason (DLL_PROCESS_ATTACH = 1)
                    // [esp + 0x0C] = lpvReserved (0)
                    guest_mem.write_gva(entry_rsp + 0x00, &(DLL_RETURN_TRAP_32 as u32).to_le_bytes());
                    guest_mem.write_gva(entry_rsp + 0x04, &(image_base as u32).to_le_bytes());
                    guest_mem.write_gva(entry_rsp + 0x08, &1u32.to_le_bytes());
                    guest_mem.write_gva(entry_rsp + 0x0C, &0u32.to_le_bytes());
                    println!("[+] 32-bit DllMain stdcall configured: stack args at {:#x}, Return Trap={:#x}",
                        entry_rsp, DLL_RETURN_TRAP_32);
                    (entry_rsp, image_base, 1u64, 0u64)
                } else {
                    let entry_rsp = guest_stack - 0x1000;
                    guest_mem.write_gva(entry_rsp, &(DLL_RETURN_TRAP_32 as u32).to_le_bytes());
                    (entry_rsp, 0u64, 0u64, 0u64)
                };

                println!("[+] 32-bit Guest stack initialized at {:#x}", entry_rsp);

                // 32-bit Segments (IA-32e Compatibility Mode)
                let cs = hypervisor::GdtBuilder::make_segment(hypervisor::gdt::GDT_ENTRY_USER_CODE_32, 0, 0xFFFF_FFFF, 0xC0FB);
                let ss = hypervisor::GdtBuilder::make_segment(hypervisor::gdt::GDT_ENTRY_USER_DATA_32, 0, 0xFFFF_FFFF, 0xC0F3);
                let ds = ss;
                let fs = hypervisor::GdtBuilder::make_segment(hypervisor::gdt::GDT_ENTRY_USER_DATA_32, teb_address, 0xFFFF_FFFF, 0xC0F3);
                let gs = ss;

                (entry_rsp, teb_address, peb_address, cs, ss, ds, fs, gs, rcx_val, rdx_val, r8_val)
            }
        }
    };

    // The original code section is no-execute, its first instruction fetch is the OEP.
    let own_name = args.target.file_name().unwrap_or_default().to_string_lossy().to_string();
    let mut outcome = runner::Outcome { oep: None, text_filled: 0, reason: "stopped before the entry point".into(), trace: Vec::new() };
    let n = guest_mem.set_no_execute(code_bounds.0, code_bounds.1 - code_bounds.0, true);
    println!("[+] Original code [{:#x}..{:#x}] set no-execute ({} pages): the first fetch from it is the entry point", code_bounds.0, code_bounds.1, n);

    let mem_flags = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
    partition.map_memory(0, guest_mem.host_ptr(), guest_mem.size(), mem_flags).map_err(|hr| {
        format!("WHvMapGpaRange failed: {:#x}", hr)
    })?;
    println!("[+] Guest physical memory successfully mapped into WHPX EPT partition");

    println!("[*] Initializing virtual processor (vCPU 0)...");
    let vcpu = hypervisor::Vcpu::new(&partition, 0).map_err(|hr| {
        eprintln!("[!] Failed to create vcpu: {:#x}", hr); format!("Failed to create virtual processor: {:#x}", hr)
    })?;

    let bp_addr = args.breakpoint.as_deref().and_then(|s| {
        let clean = s.trim_start_matches("0x");
        u64::from_str_radix(clean, 16).ok()
    });

    let reg_names = [
        WHvX64RegisterCr0,
        WHvX64RegisterCr3,
        WHvX64RegisterCr4,
        WHvX64RegisterXCr0,
        WHvX64RegisterEfer,
        WHvX64RegisterRip,
        WHvX64RegisterRsp,
        WHvX64RegisterRcx,
        WHvX64RegisterRdx,
        WHvX64RegisterR8,
        WHvX64RegisterRflags,
        WHvX64RegisterCs,
        WHvX64RegisterSs,
        WHvX64RegisterDs,
        WHvX64RegisterEs,
        WHvX64RegisterFs,
        WHvX64RegisterGs,
        WHvX64RegisterTr,
        WHvX64RegisterGdtr,
        WHvX64RegisterIdtr,
        WHvX64RegisterStar,
        WHvX64RegisterLstar,
        WHvX64RegisterSfmask,
        WHvX64RegisterDr0,
        WHvX64RegisterDr7,
    ];

    let rflags = if args.step || args.trace_from_start { 0x302 } else { 0x202 };
    let es = ds_segment;
    let fs = fs_segment;
    let tr = hypervisor::GdtBuilder::make_segment(hypervisor::gdt::GDT_ENTRY_TSS, gdt_builder.tss_gpa, 103, 0x0089);
    let gdtr = WHV_X64_TABLE_REGISTER {
        Pad: [0; 3],
        Limit: 127,
        Base: gdt_builder.gdt_gpa,
    };
    // sysretq: CS = 0x23 + 16 = 0x33, SS = 0x23 + 8 = 0x2B, the selectors of a 64-bit Windows program
    let star_val = (0x0023u64 << 48) | (0x0008u64 << 32);
    let lstar_val = syscall_stub_gpa;
    let sfmask_val = 0x47700u64;

    let (dr0_val, mut dr7_val) = if let Some(target_bp) = bp_addr {
        println!("[+] Hardware execution breakpoint set at DR0 = {:#x}", target_bp);
        (target_bp, 0x00000001u64)
    } else {
        (0u64, 0u64)
    };

    // DR1..DR3 are used for non-stopping logging breakpoints (--trace-bp)
    let trace_bps: Vec<u64> = args.trace_bp.iter()
        .filter_map(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .take(3)
        .collect();
    let trace_dr_names = [WHvX64RegisterDr1, WHvX64RegisterDr2, WHvX64RegisterDr3];
    for (i, addr) in trace_bps.iter().enumerate() {
        vcpu.set_registers(&[trace_dr_names[i]], &[WHV_REGISTER_VALUE { Reg64: *addr }])
            .map_err(|hr| format!("Failed to set DR{}: {:#x}", i + 1, hr))?;
        dr7_val |= 1u64 << ((i + 1) * 2); // local enable, execute-only, 1-byte length
        println!("[+] Logging hardware breakpoint set at DR{} = {:#x}", i + 1, addr);
    }

    let reg_vals = [
        WHV_REGISTER_VALUE { Reg64: 0x80050033 },
        WHV_REGISTER_VALUE { Reg64: pml4_gpa },
        WHV_REGISTER_VALUE { Reg64: 0x000406F8 },
        WHV_REGISTER_VALUE { Reg64: 0x00000007 },
        WHV_REGISTER_VALUE { Reg64: 0x00000D01 },
        WHV_REGISTER_VALUE { Reg64: target_entry },
        WHV_REGISTER_VALUE { Reg64: entry_rsp },
        WHV_REGISTER_VALUE { Reg64: initial_rcx },
        WHV_REGISTER_VALUE { Reg64: initial_rdx },
        WHV_REGISTER_VALUE { Reg64: initial_r8 },
        WHV_REGISTER_VALUE { Reg64: rflags },
        WHV_REGISTER_VALUE { Segment: cs_segment },
        WHV_REGISTER_VALUE { Segment: ss_segment },
        WHV_REGISTER_VALUE { Segment: ds_segment },
        WHV_REGISTER_VALUE { Segment: es },
        WHV_REGISTER_VALUE { Segment: fs },
        WHV_REGISTER_VALUE { Segment: gs_segment },
        WHV_REGISTER_VALUE { Segment: tr },
        WHV_REGISTER_VALUE { Table: gdtr },
        WHV_REGISTER_VALUE { Table: idtr },
        WHV_REGISTER_VALUE { Reg64: star_val },
        WHV_REGISTER_VALUE { Reg64: lstar_val },
        WHV_REGISTER_VALUE { Reg64: sfmask_val },
        WHV_REGISTER_VALUE { Reg64: dr0_val },
        WHV_REGISTER_VALUE { Reg64: dr7_val },
    ];

    // Set initial registers individually to prevent alignment crash in release mode
    for (name, val) in reg_names.iter().zip(reg_vals.iter()) {
        vcpu.set_registers(&[*name], &[*val]).map_err(|hr| {
            eprintln!("[!] Failed to set register {:?}: {:#x}", name, hr);
            format!("Failed to set initial vCPU register: {:#x}", hr)
        })?;
    }
    println!("[+] Initial vCPU state configured: RIP = {:#x}, RSP = {:#x}, RCX = {:#x}, RDX = {:#x}",
        target_entry, entry_rsp, initial_rcx, initial_rdx);

    let stop_flag = Arc::new(AtomicBool::new(false));
    let timed_out = Arc::new(AtomicBool::new(false));
    // Virtual clock skew (100ns units) accumulated by skipped waits; shared with the time synthesizer
    let virtual_time_skew = Arc::new(AtomicU64::new(0));

    // Watchdog / sampler: cancels the vCPU every --sample-ms (sampling) and once at --timeout
    let part_handle = partition.handle;
    let mut sampler_thread = None;
    let time_limit = args.timeout.unwrap_or(60);
    if time_limit > 0 || args.sample_ms > 0 {
        let t = time_limit;
        let sample_ms = args.sample_ms;
        let stop = stop_flag.clone();
        let timed_out = timed_out.clone();
        sampler_thread = Some(std::thread::spawn(move || {
            let start = std::time::Instant::now();
            loop {
                let nap = if sample_ms > 0 { sample_ms } else { 50 };
                std::thread::sleep(std::time::Duration::from_millis(nap));
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                if t > 0 && start.elapsed().as_secs() >= t {
                    println!("\n[!] Watchdog: Timeout reached ({}s). Canceling vCPU execution...", t);
                    timed_out.store(true, Ordering::SeqCst);
                    unsafe { WHvCancelRunVirtualProcessor(part_handle, 0, 0); }
                    return;
                }
                if sample_ms > 0 {
                    unsafe { WHvCancelRunVirtualProcessor(part_handle, 0, 0); }
                }
            }
        }));
    }

    // Live KUSER_SHARED_DATA time: the guest page is a snapshot, so a protector that polls
    // InterruptTime / SystemTime / TickCount would otherwise wait on a clock that never moves.
    let mut time_thread = None;
    if !args.no_time_synth {
        let host_base = guest_mem.host_ptr() as usize;
        let kuser_gpas: Vec<u64> = [0x7FFE_0000u64, 0xFFFF_F780_0000_0000u64]
            .iter()
            .filter_map(|gva| guest_mem.translate_gva(*gva))
            .collect();
        let stop = stop_flag.clone();
        let skew = virtual_time_skew.clone();
        println!("[+] Live KUSER_SHARED_DATA time synthesis active for {} guest page(s)", kuser_gpas.len());
        time_thread = Some(std::thread::spawn(move || {
            // KSYSTEM_TIME { LowPart: u32, High1Time: i32, High2Time: i32 }
            unsafe fn read_ksystem_time(src: *const u8) -> u64 {
                loop {
                    let high1 = std::ptr::read_volatile(src.add(4) as *const u32);
                    let low = std::ptr::read_volatile(src as *const u32);
                    let high2 = std::ptr::read_volatile(src.add(8) as *const u32);
                    if high1 == high2 {
                        return ((high1 as u64) << 32) | low as u64;
                    }
                }
            }
            unsafe fn write_ksystem_time(dst: *mut u8, value: u64) {
                // Writer protocol: High2Time first, LowPart, then High1Time
                std::ptr::write_volatile(dst.add(8) as *mut u32, (value >> 32) as u32);
                std::ptr::write_volatile(dst as *mut u32, value as u32);
                std::ptr::write_volatile(dst.add(4) as *mut u32, (value >> 32) as u32);
            }

            let host_kuser = 0x7FFE_0000usize as *const u8;
            while !stop.load(Ordering::Relaxed) {
                let skew_100ns = skew.load(Ordering::Relaxed);
                let skew_ticks = skew_100ns / 156_250; // 15.625 ms per tick
                unsafe {
                    let interrupt_time = read_ksystem_time(host_kuser.add(0x08)) + skew_100ns;
                    let system_time = read_ksystem_time(host_kuser.add(0x14)) + skew_100ns;
                    let tick_low = std::ptr::read_volatile(host_kuser as *const u32);
                    let tick_count = read_ksystem_time(host_kuser.add(0x320)) + skew_ticks;
                    for gpa in &kuser_gpas {
                        let page = (host_base + *gpa as usize) as *mut u8;
                        write_ksystem_time(page.add(0x08), interrupt_time);
                        write_ksystem_time(page.add(0x14), system_time);
                        write_ksystem_time(page.add(0x320), tick_count);
                        std::ptr::write_volatile(page as *mut u32, tick_low.wrapping_add(skew_ticks as u32));
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }));
    }

    let mut rip_hist: HashMap<u64, u64> = HashMap::new();
    let mut sample_count = 0u64;

    let mut syscall_handler = handlers::SyscallHandler::new(smbios_data, bypasses::loader::system_image_size("ntdll.dll"),
        bypasses::loader::system_image_size("kernel32.dll"), bypasses::loader::system_image_size("KernelBase.dll"), target_bytes.clone());
    // --run-threads state: threads started so far, TEB whose NT_TIB stack fields follow the running thread
    let mut threads_started = 0u32;
    let teb_for_threads = _teb_address;
    {
        let mut ck = [0u8; 4];
        let ok = guest_mem.read_gva(0x7FFE_0330, &mut ck);
        let host_ck = unsafe { std::ptr::read_volatile(0x7FFE_0330usize as *const u32) };
        println!("[*] Guest SharedUserData->Cookie at start = {:#x} (mapped {}, host {:#x}){}", u32::from_le_bytes(ck), ok, host_ck,
            if u32::from_le_bytes(ck) != host_ck { "  [!] MISMATCH: KUSER_SHARED_DATA was overwritten during setup" } else { "" });
    }


    println!("\n=======================================================");
    println!("[*] Beginning Hardware Virtualization Execution...");
    if args.step {
        println!("[*] Mode: Step-by-Step (Hardware Trap Flag active)");
    } else {
        println!("[*] Mode: Full Hardware Speed (VT-x / WHPX Passthrough)");
    }
    println!("=======================================================\n");

    let exception_dispatcher = guest_exception::dispatcher_address();
    let call_names = trace_id::syscall_names();
    let mut step_count = 0u64;
    let mut cpuid_count = 0u64;
    let mut ioport_count = 0u64;
    let mut syscall_count = 0u64;
    let mut other_count = 0u64;
    let mut msr_count = 0u64;
    let mut exception_count = 0u64;
    // Single-step trace window: 0 = idle, 1 = recording, 2 = finished
    let mut trace_state = 0u8;
    let mut trace_remaining = 0u64;
    let mut trace_buf: Vec<u8> = Vec::new();
    if args.trace_from_start {
        trace_state = 1;
        trace_remaining = args.trace_count;
        trace_buf.reserve(args.trace_count as usize * 144);
        println!("[TRACE] Recording single-step trace from the first instruction ({} steps)", args.trace_count);
    }
    let t_start = std::time::Instant::now();
    let mut last_fault_rip = 0u64;
    let mut repeat_fault_count = 0u64;

    loop {
        let exit_ctx = match vcpu.run() {
            Ok(ctx) => ctx,
            Err(hr) => {
                eprintln!("[-] Virtual processor run failed with HRESULT: {:#x}", hr);
                break;
            }
        };

        if exit_ctx.ExitReason == WHvRunVpExitReasonException {
            let mut rip_val = unsafe { std::mem::zeroed() };
            let _ = vcpu.get_registers(&[WHvX64RegisterRip], std::slice::from_mut(&mut rip_val));
            let rip = unsafe { rip_val.Reg64 };
            if rip == last_fault_rip {
                repeat_fault_count += 1;
                if repeat_fault_count >= 50_000 {
                    eprintln!("\n[-] Execution stall detected: trapped in unhandled exception loop at RIP {:#x} ({} consecutive faults).", rip, repeat_fault_count);
                    eprintln!("[-] Aborting in seconds (incompatible protector template or unsupported instruction).");
                    break;
                }
            } else {
                last_fault_rip = rip;
                repeat_fault_count = 0;
            }
        } else {
            repeat_fault_count = 0;
        }

        step_count += 1;
        if step_count <= 25 && exit_ctx.ExitReason != WHvRunVpExitReasonCanceled {
            let mut regs = [unsafe { std::mem::zeroed() }; 6];
            let names = [
                WHvX64RegisterRip,
                WHvX64RegisterRsp,
                WHvX64RegisterRax,
                WHvX64RegisterRcx,
                WHvX64RegisterRdx,
                WHvX64RegisterR10,
            ];
            let _ = vcpu.get_registers(&names, &mut regs);
            eprintln!("[Step #{:02}] Reason: {:?} | RIP: {:#x} | RSP: {:#x} | RAX: {:#x} | RCX: {:#x}",
                step_count, exit_ctx.ExitReason,
                unsafe { regs[0].Reg64 }, unsafe { regs[1].Reg64 },
                unsafe { regs[2].Reg64 }, unsafe { regs[3].Reg64 });
        }

        #[allow(non_upper_case_globals)]
        match exit_ctx.ExitReason {
            WHvRunVpExitReasonX64Cpuid => {
                cpuid_count += 1;
                handlers::handle_cpuid(&vcpu, &exit_ctx).map_err(|e| format!("CPUID handler error: {:#x}", e))?;
                // CPUID leaves the virtual machine, so the CPU does not raise the single-step trap that is due after
                // it. Protectors run `pushfq / or TF / popfq / cpuid` and look at where the trap arrives.
                let mut v = [unsafe { std::mem::zeroed() }; 3];
                let _ = vcpu.get_registers(&[WHvX64RegisterRip, WHvX64RegisterRsp, WHvX64RegisterRflags], &mut v);
                let mut at = unsafe { guest_exception::Interrupted { rip: v[0].Reg64, rsp: v[1].Reg64, rflags: v[2].Reg64 } };
                if trace_state != 1 && at.rflags & 0x100 != 0 && !wrong::is("trap-cpuid") {
                    exception_count += 1;
                    println!("[Exception] single step after CPUID -> {:#x} (RVA +{:#x})", at.rip, at.rip.wrapping_sub(image_base));
                    if let Some(ex) = guest_exception::from_cpu(1, 0, 0, &mut at) {
                        guest_exception::deliver(&vcpu, &mut guest_mem, exception_dispatcher, &at, &ex);
                    }
                }
            }

            WHvRunVpExitReasonX64IoPortAccess => {
                let io_access = unsafe { exit_ctx.Anonymous.IoPortAccess };
                if io_access.PortNumber == 0x77 {
                    syscall_count += 1;

                    // Read syscall registers
                    let names = [
                        WHvX64RegisterRax,
                        WHvX64RegisterR10,
                        WHvX64RegisterRdx,
                        WHvX64RegisterR8,
                        WHvX64RegisterR9,
                        WHvX64RegisterRip,
                        WHvX64RegisterRsp,
                    ];
                    let mut vals = [unsafe { std::mem::zeroed() }; 7];
                    let _ = vcpu.get_registers(&names, &mut vals);

                    let ssn = unsafe { vals[0].Reg64 } as u32;
                    let mut r10 = unsafe { vals[1].Reg64 };
                    let mut rdx = unsafe { vals[2].Reg64 };
                    let mut r8  = unsafe { vals[3].Reg64 };
                    let mut r9  = unsafe { vals[4].Reg64 };
                    let rip = unsafe { vals[5].Reg64 };
                    let rsp = unsafe { vals[6].Reg64 };

                    if !pe.is_64 {
                        let mut stack_top = [0u8; 16];
                        guest_mem.read_gva(rsp, &mut stack_top);
                        if syscall_count >= 20 && syscall_count <= 40 {
                            println!("    [SYSCALL #{}] SSN={:#x} RIP={:#x} RSP={:#x} Stack: {:02x?}", syscall_count, ssn, rip, rsp, stack_top);
                        }
                        let mut args32 = [0u8; 16];
                        if guest_mem.read_gva(rsp + 4, &mut args32) {
                            r10 = u32::from_le_bytes(args32[0..4].try_into().unwrap()) as u64;
                            rdx = u32::from_le_bytes(args32[4..8].try_into().unwrap()) as u64;
                            r8  = u32::from_le_bytes(args32[8..12].try_into().unwrap()) as u64;
                            r9  = u32::from_le_bytes(args32[12..16].try_into().unwrap()) as u64;
                        }
                    }

                    let sys_ctx = template::SyscallContext {
                        ssn,
                        r10,
                        rdx,
                        r8,
                        r9,
                        rsp,
                        target_image_base: image_base,
                        target_image_size: img_size,
                    };

                    let mut rcx = unsafe { std::mem::zeroed() };
                    let _ = vcpu.get_registers(&[WHvX64RegisterRcx], std::slice::from_mut(&mut rcx));
                    let from = unsafe { rcx.Reg64 };
                    let own = from >= image_base && from < image_base + img_size as u64;
                    println!("[Call {:>4}] {:<30} {} ({:#x}, {:#x}, {:#x}, {:#x})", syscall_count, call_names.get(&ssn).map(|s| s.as_str()).unwrap_or("?"),
                        if own { "by the protector directly" } else { "through a Windows DLL    " }, r10, rdx, r8, r9);
                    if let Some(t) = trace_id::token(&sys_ctx, &guest_mem, &own_name) {
                        trace_id::push(&mut outcome.trace, t);
                    }

                    // a debugger makes NtClose raise an exception for an invalid handle
                    if ssn == 0x0F && r10 == 0xdead_c0de && wrong::is("close-exception") {
                        let mut v = [unsafe { std::mem::zeroed() }; 2];
                        let _ = vcpu.get_registers(&[WHvX64RegisterRcx, WHvX64RegisterR11], &mut v);
                        let at = unsafe { guest_exception::Interrupted { rip: v[0].Reg64, rsp, rflags: v[1].Reg64 } };
                        let ex = guest_exception::Exception { code: 0xC000_0008, address: at.rip, params: vec![] };
                        if guest_exception::deliver(&vcpu, &mut guest_mem, exception_dispatcher, &at, &ex) { continue; }
                    }

                    // NtContinue / NtContinueEx / NtRaiseException replace the whole register set
                    if pe.is_64 && matches!(ssn, 0x43 | 0xA5 | 0x175) {
                        let ok = if ssn == 0x175 {
                            let mut c = [0u8; 4];
                            guest_mem.read_gva(r10, &mut c);
                            println!("[Exception] NtRaiseException code {:#x}, first chance {}", u32::from_le_bytes(c), r8 != 0);
                            r8 & 0xFF != 0 && guest_exception::deliver_given(&vcpu, &mut guest_mem, exception_dispatcher, r10, rdx)
                        } else {
                            guest_exception::resume_context(&vcpu, &guest_mem, r10)
                                .map(|to| println!("[Exception] NtContinue -> {:#x} (RVA {:+#x})", to, to.wrapping_sub(image_base) as i64)).is_some()
                        };
                        if !ok {
                            outcome.reason = "an exception nobody handled (second chance)".into();
                            println!("[-] TEMPLATE FAILED: {}", outcome.reason);
                            break;
                        }
                        continue;
                    }

                    // 1. Check if the active addon intercepts this syscall
                    let addon_status = addon.on_syscall(&sys_ctx, &mut guest_mem);

                    if let Some(status) = addon_status {
                        let write_names = [WHvX64RegisterRax, WHvX64RegisterRip];
                        let write_vals = [
                            WHV_REGISTER_VALUE { Reg64: status as u64 },
                            WHV_REGISTER_VALUE { Reg64: rip + 2 },
                        ];
                        for (n, v) in write_names.iter().zip(write_vals.iter()) {
                            vcpu.set_registers(&[*n], &[*v]).map_err(|hr| format!("Failed to set register: {:#x}", hr))?;
                        }
                    } else if !pe.is_64 {
                        // Default 32-bit fallback: return STATUS_SUCCESS
                        let _ = vcpu.set_registers(&[WHvX64RegisterRax, WHvX64RegisterRip], &[
                            WHV_REGISTER_VALUE { Reg64: 0 },
                            WHV_REGISTER_VALUE { Reg64: rip + 2 },
                        ]);
                    } else {
                        // 2. Fall back to default hypervisor syscall handler
                        syscall_handler.handle_syscall(&vcpu, &mut guest_mem).map_err(|e| format!("Syscall handler error: {:#x}", e))?;
                    }

                    if ssn == 0x176 || syscall_handler.process_terminated {
                        outcome.reason = if ssn == 0x176 { format!("the protector showed an error message: '{}'", syscall_handler.last_message.replace(['\r', '\n'], " ")) }
                            else { "the protector ended the process".into() };
                        println!("[-] TEMPLATE FAILED: {}", outcome.reason);
                        break;
                    }

                } else if io_access.PortNumber == 0x78 {
                    let mut rip_val = unsafe { std::mem::zeroed() };
                    let _ = vcpu.get_registers(&[WHvX64RegisterRip], std::slice::from_mut(&mut rip_val));
                    let rip = unsafe { rip_val.Reg64 };

                    // Check if DLL return trap was reached (both 64-bit and 32-bit)
                    if target_type == TargetType::Dll && ((rip >= DLL_RETURN_TRAP && rip <= DLL_RETURN_TRAP + 8) || (rip >= DLL_RETURN_TRAP_32 && rip <= DLL_RETURN_TRAP_32 + 8)) {
                        let mut rax_v = unsafe { std::mem::zeroed() };
                        let _ = vcpu.get_registers(&[WHvX64RegisterRax], std::slice::from_mut(&mut rax_v));
                        let rax = unsafe { rax_v.Reg64 };
                        if threads_started == 0 {
                            println!("\n=======================================================");
                            println!("[*** DllMain(DLL_PROCESS_ATTACH) RETURNED (Status in RAX)! DLL INITIALIZATION COMPLETE ***]");
                            println!("=======================================================\n");
                        } else {
                            println!("\n[*** Thread #{} RETURNED (exit code {:#x}) ***]\n", threads_started, rax);
                        }
                        // --run-threads (64-bit): start the next queued thread on the thread stack, same return trap
                        if args.run_threads && pe.is_64 && !syscall_handler.pending_threads.is_empty() {
                            let (start, arg) = syscall_handler.pending_threads.remove(0);
                            threads_started += 1;
                            if threads_started == 1 {
                                guest_mem.map_virtual_memory(THREAD_STACK_TOP - THREAD_STACK_SIZE, THREAD_STACK_SIZE as usize, None,
                                    hypervisor::paging::PAGE_WRITABLE);
                                syscall_handler.vad.push(handlers::syscall::VadEntry { base: THREAD_STACK_TOP - THREAD_STACK_SIZE,
                                    size: THREAD_STACK_SIZE, alloc_base: THREAD_STACK_TOP - THREAD_STACK_SIZE, alloc_protect: 0x04,
                                    protect: 0x04, state: handlers::syscall::MEM_COMMIT, mem_type: handlers::syscall::MEM_PRIVATE });
                            }
                            // thread entry: RSP = 8 mod 16, return address = the trap
                            let rsp = THREAD_STACK_TOP - 0x38;
                            guest_mem.write_gva(rsp, &DLL_RETURN_TRAP.to_le_bytes());
                            if teb_for_threads != 0 {
                                guest_mem.write_gva(teb_for_threads + 0x08, &THREAD_STACK_TOP.to_le_bytes());
                                guest_mem.write_gva(teb_for_threads + 0x10, &(THREAD_STACK_TOP - THREAD_STACK_SIZE).to_le_bytes());
                            }
                            println!("[*** --run-threads: starting thread #{} at {:#x} (arg {:#x}) ***]", threads_started, start, arg);
                            let _ = vcpu.set_registers(&[WHvX64RegisterRip, WHvX64RegisterRsp, WHvX64RegisterRcx], &[
                                WHV_REGISTER_VALUE { Reg64: start },
                                WHV_REGISTER_VALUE { Reg64: rsp },
                                WHV_REGISTER_VALUE { Reg64: arg },
                            ]);
                            continue;
                        }
                        break;
                    }

                    let vec = (rip.saturating_sub(idt_stubs_gpa)) / 16;
                    let mut kernel_rsp_val = unsafe { std::mem::zeroed() };
                    let _ = vcpu.get_registers(&[WHvX64RegisterRsp], std::slice::from_mut(&mut kernel_rsp_val));
                    let krsp = unsafe { kernel_rsp_val.Reg64 };
                    let is_error_code = matches!(vec, 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30);
                    let rip_offset = if is_error_code { 8 } else { 0 };
                    let mut user_rip_bytes = [0u8; 8];
                    if krsp >= 0x100000 {
                        guest_mem.read_gva(krsp + rip_offset, &mut user_rip_bytes);
                    } else {
                        guest_mem.read_phys(krsp + rip_offset, &mut user_rip_bytes);
                    }
                    let user_rip = u64::from_le_bytes(user_rip_bytes);

                    if user_rip == last_fault_rip {
                        repeat_fault_count += 1;
                        if repeat_fault_count >= 100 {
                            outcome.reason = format!("stuck: the instruction at {:#x} faulted {} times in a row", user_rip, repeat_fault_count);
                            println!("[-] TEMPLATE FAILED: {}", outcome.reason);
                            break;
                        }
                    } else {
                        last_fault_rip = user_rip;
                        repeat_fault_count = 0;
                    }

                    let rsp_offset = rip_offset + 0x18;
                    let mut interrupted_rsp_bytes = [0u8; 8];
                    if krsp >= 0x100000 {
                        guest_mem.read_gva(krsp + rsp_offset, &mut interrupted_rsp_bytes);
                    } else {
                        guest_mem.read_phys(krsp + rsp_offset, &mut interrupted_rsp_bytes);
                    }
                    let interrupted_rsp = u64::from_le_bytes(interrupted_rsp_bytes);
                    if !(vec == 1 && (trace_state == 1 || args.step || trace_bps.contains(&user_rip) || bp_addr == Some(user_rip))) {
                        exception_count += 1;
                        let (mut cr2, mut err) = (0u64, 0u64);
                        if vec == 14 {
                            let mut v = unsafe { std::mem::zeroed() };
                            let _ = vcpu.get_registers(&[WHvX64RegisterCr2], std::slice::from_mut(&mut v));
                            cr2 = unsafe { v.Reg64 };
                            let mut b = [0u8; 8];
                            if krsp >= 0x100000 { guest_mem.read_gva(krsp, &mut b); } else { guest_mem.read_phys(krsp, &mut b); }
                            err = u64::from_le_bytes(b);
                        }
                        if vec == 14 && err & 0x10 != 0 && user_rip >= code_bounds.0 && user_rip < code_bounds.1 {
                            let mut head = [0u8; 16];
                            guest_mem.read_gva(user_rip, &mut head);
                            println!("\n=======================================================");
                            println!("[*** OEP REACHED at {:#x} (RVA +{:#x}), first instruction of the original code: {:02x?} ***]",
                                user_rip, user_rip - image_base, head);
                            println!("=======================================================");
                            outcome.oep = Some(user_rip);
                            outcome.reason = format!("first original instruction at {:#x}", user_rip);
                            break;
                        }
                        // Themida: map the protector's DATA page faults on demand, so SecureEngine can run to the OEP
                        // instead of taking an access violation. Only data reads and writes (err bit 4 clear) to pages outside the original code are mapped on demand; instruction
                        // fetches are left alone so a runaway never executes through a freshly-mapped zero page, and the
                        // OEP fetch above is the one fetch into code that we want. The CFG bitmap region is filled with
                        // 0xFF (every target valid) so LdrpValidateUserCallTarget does not __fastfail(0xA) and loop.
                        if vec == 14 && err & 0x10 == 0
                            && !(cr2 >= code_bounds.0 && cr2 < code_bounds.1)
                            && cr2 >= 0x1000 && cr2 < 0xFFFF_8000_0000_0000
                            && guest_mem.translate_gva(cr2 & !0xFFF).is_none()
                        {
                            let cfg_bitmap = (0x7df0_0000_0000u64..0x7e00_0000_0000u64).contains(&cr2);
                            guest_mem.ensure_virtual_memory(cr2 & !0xFFF, 4096, hypervisor::paging::PAGE_WRITABLE);
                            if cfg_bitmap {
                                guest_mem.write_gva(cr2 & !0xFFF, &[0xFFu8; 4096]);
                                println!("[#PF CFG BITMAP] Permissive CFG page at {:#x} (all targets valid)", cr2 & !0xFFF);
                            } else {
                                println!("[#PF MAP] On-demand data page at {:#x} (fault RIP {:#x})", cr2 & !0xFFF, user_rip);
                            }
                            let _ = vcpu.set_registers(&[WHvX64RegisterRip], &[WHV_REGISTER_VALUE { Reg64: rip + 2 }]);
                            continue;
                        }
                        if !addon.on_exception(vec, user_rip, &mut guest_mem) {
                            let mut b = [0u8; 16];
                            guest_mem.read_gva(user_rip, &mut b);
                            outcome.reason = format!("unhandled exception {} at {:#x} (RVA {:+#x}), address {:#x}, error {:#x}, bytes {:02x?}",
                                vec, user_rip, user_rip.wrapping_sub(image_base) as i64, cr2, err, b);
                            // give the fault to the program's own handlers, as Windows does
                            let mut fl = [0u8; 8];
                            if krsp >= 0x100000 { guest_mem.read_gva(krsp + rip_offset + 0x10, &mut fl); } else { guest_mem.read_phys(krsp + rip_offset + 0x10, &mut fl); }
                            if is_error_code && vec != 14 {
                                let mut e = [0u8; 8];
                                if krsp >= 0x100000 { guest_mem.read_gva(krsp, &mut e); } else { guest_mem.read_phys(krsp, &mut e); }
                                err = u64::from_le_bytes(e);
                            }
                            let mut at = guest_exception::Interrupted { rip: user_rip, rsp: interrupted_rsp, rflags: u64::from_le_bytes(fl) };
                            if vec == 1 && wrong::is("trap-lost") {
                                // a debugger swallows the single step
                                let f = (at.rflags & !0x100).to_le_bytes();
                                if krsp >= 0x100000 { guest_mem.write_gva(krsp + 0x10, &f); } else { guest_mem.write_phys(krsp + 0x10, &f); }
                                let _ = vcpu.set_registers(&[WHvX64RegisterRip], &[WHV_REGISTER_VALUE { Reg64: rip + 2 }]);
                                continue;
                            }
                            if pe.is_64 && exception_count < 2000 {
                                if let Some(mut ex) = guest_exception::from_cpu(vec, err, cr2, &mut at) {
                                    if vec == 13 && ex.code == guest_exception::STATUS_ACCESS_VIOLATION && guest_exception::is_privileged(&b) {
                                        ex.code = 0xC000_0096; // STATUS_PRIVILEGED_INSTRUCTION
                                        ex.params.clear();
                                    }
                                    println!("[Exception] #{} vector {} at {:#x} (RVA {:+#x}), address {:#x}, error {:#x}, bytes {:02x?} -> {:#x}",
                                        exception_count, vec, user_rip, user_rip.wrapping_sub(image_base) as i64, cr2, err, &b[..8], ex.code);
                                    if guest_exception::deliver(&vcpu, &mut guest_mem, exception_dispatcher, &at, &ex) {
                                        continue;
                                    }
                                }
                            }
                            println!("[-] TEMPLATE FAILED: {}", outcome.reason);
                            let mut st = [0u8; 0x80];
                            if guest_mem.read_gva(interrupted_rsp, &mut st) {
                                println!("    stack at {:#x}: {}", interrupted_rsp, st.chunks_exact(8)
                                    .map(|c| format!("{:#x}", u64::from_le_bytes(c.try_into().unwrap()))).collect::<Vec<_>>().join(" "));
                            }
                            break;
                        }
                        let _ = vcpu.set_registers(&[WHvX64RegisterRip], &[WHV_REGISTER_VALUE { Reg64: rip + 2 }]);
                        continue;
                    }

                    if step_count % 50000 == 0 {
                        println!("[Step #{}] RIP = {:#x}", step_count, user_rip);
                    }

                    exception_count += 1;

                    let mut handled = false;

                    // From here on only #DB: logging breakpoints, single-step recording, --step and --breakpoint
                    if vec == 1 && trace_bps.contains(&user_rip) {
                        let names = [
                            WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterR8,
                            WHvX64RegisterR9, WHvX64RegisterRax,
                        ];
                        let mut vals = [unsafe { std::mem::zeroed() }; 5];
                        let _ = vcpu.get_registers(&names, &mut vals);
                        let a = [
                            unsafe { vals[0].Reg64 }, unsafe { vals[1].Reg64 },
                            unsafe { vals[2].Reg64 }, unsafe { vals[3].Reg64 },
                        ];
                        // Exception frame: RIP, CS, RFLAGS, RSP, SS -> interrupted RSP is at +0x18
                        let mut rsp_bytes = [0u8; 8];
                        if krsp >= 0x100000 {
                            guest_mem.read_gva(krsp + 0x18, &mut rsp_bytes);
                        } else {
                            guest_mem.read_phys(krsp + 0x18, &mut rsp_bytes);
                        }
                        let mut ret_bytes = [0u8; 8];
                        guest_mem.read_gva(u64::from_le_bytes(rsp_bytes), &mut ret_bytes);
                        let caller = u64::from_le_bytes(ret_bytes);
                        println!("[TRACE BP] {:#x} (RVA +{:#x}) rcx={:#x} rdx={:#x} r8={:#x} r9={:#x} rax={:#x} [rsp]={:#x}",
                            user_rip, user_rip.wrapping_sub(image_base), a[0], a[1], a[2], a[3],
                            unsafe { vals[4].Reg64 }, caller);
                        for (i, v) in a.iter().enumerate() {
                            if let Some(desc) = handlers::describe_arg(&guest_mem, *v) {
                                println!("    arg{} -> {}", i, desc);
                            }
                        }

                        // Set RF in saved RFLAGS so iretq does not re-trigger instruction breakpoint
                        let mut fl = [0u8; 8];
                        if krsp >= 0x100000 {
                            guest_mem.read_gva(krsp + 16, &mut fl);
                        } else {
                            guest_mem.read_phys(krsp + 16, &mut fl);
                        }
                        let flags = u64::from_le_bytes(fl) | (1 << 16);
                        if krsp >= 0x100000 {
                            guest_mem.write_gva(krsp + 16, &flags.to_le_bytes());
                        } else {
                            guest_mem.write_phys(krsp + 16, &flags.to_le_bytes());
                        }
                        handled = true;
                    }

                    // Single-step recording, 18 x u64 (144 bytes) per instruction, in this order:
                    //   rip rsp rflags | rax rcx rdx rbx rbp rsi rdi | r8 r9 r10 r11 r12 r13 r14 r15
                    // (rip/rsp/rflags are the interrupted values taken from the exception frame)
                    if vec == 1 && trace_state == 1 {
                        let names = [
                            WHvX64RegisterRax, WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterRbx,
                            WHvX64RegisterRbp, WHvX64RegisterRsi, WHvX64RegisterRdi,
                            WHvX64RegisterR8, WHvX64RegisterR9, WHvX64RegisterR10, WHvX64RegisterR11,
                            WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
                        ];
                        let mut vals = [unsafe { std::mem::zeroed() }; 15];
                        let _ = vcpu.get_registers(&names, &mut vals);
                        let mut insn_bytes = [0u8; 8];
                        guest_mem.read_gva(user_rip, &mut insn_bytes);
                        let should_log = trace_remaining % 50 == 0;
                        if should_log {
                            let step_num = (trace_buf.len() / 144) + 1;
                            println!("[Trace Step #{}] RIP={:#x} RSP={:#x} Insn={:02x?}", step_num, user_rip, interrupted_rsp, insn_bytes);
                        }

                        // Exception frame: RIP, CS, RFLAGS, RSP, SS
                        let mut frame = [0u8; 40];
                        if krsp >= 0x100000 {
                            guest_mem.read_gva(krsp, &mut frame);
                        } else {
                            guest_mem.read_phys(krsp, &mut frame);
                        }
                        let frame_u64 = |i: usize| u64::from_le_bytes(frame[i * 8..i * 8 + 8].try_into().unwrap());
                        trace_buf.extend_from_slice(&frame_u64(0).to_le_bytes()); // rip
                        trace_buf.extend_from_slice(&frame_u64(3).to_le_bytes()); // rsp
                        trace_buf.extend_from_slice(&frame_u64(2).to_le_bytes()); // rflags
                        for v in &vals {
                            trace_buf.extend_from_slice(&unsafe { v.Reg64 }.to_le_bytes());
                        }
                        trace_remaining -= 1;
                        if trace_remaining == 0 {
                            // Clear TF in the saved RFLAGS so iretq resumes at full speed
                            let flags = frame_u64(2) & !0x100;
                            if krsp >= 0x100000 {
                                guest_mem.write_gva(krsp + 16, &flags.to_le_bytes());
                            } else {
                                guest_mem.write_phys(krsp + 16, &flags.to_le_bytes());
                            }
                            trace_state = 2;
                            let trace_path = args.out.join("trace.bin");
                            match fs::write(&trace_path, &trace_buf) {
                                Ok(_) => println!("[TRACE] Recorded {} instructions to {:?}", trace_buf.len() / 144, trace_path),
                                Err(e) => eprintln!("[TRACE] Failed to write trace: {}", e),
                            }
                        } else {
                            // Keep TF set
                            let flags = frame_u64(2) | 0x100;
                            if krsp >= 0x100000 {
                                guest_mem.write_gva(krsp + 16, &flags.to_le_bytes());
                            } else {
                                guest_mem.write_phys(krsp + 16, &flags.to_le_bytes());
                            }
                        }
                        handled = true;
                    }


                    if !handled && args.step {
                        let mut insn_bytes = [0u8; 8];
                        guest_mem.read_gva(user_rip, &mut insn_bytes);
                        eprintln!("[Step Trap] RIP={:#x}, Insn={:02x?}", user_rip, insn_bytes);
                    }

                    if let Some(target_bp) = bp_addr {
                        if user_rip == target_bp {
                            println!("\n[*** HARDWARE BREAKPOINT HIT AT {:#x} ***]", user_rip);
                            break;
                        }
                    }

                    let next_rip = rip + 2;
                    let _ = vcpu.set_registers(&[WHvX64RegisterRip], &[WHV_REGISTER_VALUE { Reg64: next_rip }]);
                } else {
                    ioport_count += 1;
                    handlers::handle_io_port(&vcpu, &exit_ctx).map_err(|e| format!("IO handler error: {:#x}", e))?;
                }
            }

            WHvRunVpExitReasonX64Halt => {
                println!("[+] Guest executed HLT (execution halted)");
                break;
            }

            WHvRunVpExitReasonMemoryAccess => {
                let mem_access = unsafe { exit_ctx.Anonymous.MemoryAccess };
                let gpa = mem_access.Gpa;
                let mut rip_val = unsafe { std::mem::zeroed() };
                let _ = vcpu.get_registers(&[WHvX64RegisterRip], std::slice::from_mut(&mut rip_val));
                let rip = unsafe { rip_val.Reg64 };
                eprintln!("\n[-] Unmapped GPA access at {:#x} (Guest RIP = {:#x})", gpa, rip);
                break;
            }

            WHvRunVpExitReasonX64MsrAccess => {
                msr_count += 1;
                handlers::handle_msr(&vcpu, &exit_ctx, msr_count).map_err(|e| format!("MSR handler error: {:#x}", e))?;
            }

            WHvRunVpExitReasonCanceled if args.sample_ms > 0 && !timed_out.load(Ordering::SeqCst) => {
                // Full GPR snapshot: lets register trends (counters, walking pointers) be spotted
                let names = [
                    WHvX64RegisterRip, WHvX64RegisterRsp, WHvX64RegisterRax, WHvX64RegisterRbx,
                    WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterRsi, WHvX64RegisterRdi,
                    WHvX64RegisterRbp, WHvX64RegisterR8, WHvX64RegisterR9, WHvX64RegisterR10,
                    WHvX64RegisterR11, WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14,
                    WHvX64RegisterR15,
                ];
                let mut regs = [unsafe { std::mem::zeroed() }; 17];
                let _ = vcpu.get_registers(&names, &mut regs);
                let r = |i: usize| unsafe { regs[i].Reg64 };
                *rip_hist.entry(r(0) & !0x3F).or_insert(0) += 1;
                sample_count += 1;

                // Arm the single-step trace window: TF makes every instruction raise #DB, which
                // reaches the exception path below through the IDT stub.
                if args.trace_after > 0 && trace_state == 0 && t_start.elapsed().as_secs() >= args.trace_after {
                    let mut fl = unsafe { std::mem::zeroed() };
                    let _ = vcpu.get_registers(&[WHvX64RegisterRflags], std::slice::from_mut(&mut fl));
                    let armed = unsafe { fl.Reg64 } | 0x100;
                    let _ = vcpu.set_registers(&[WHvX64RegisterRflags], &[WHV_REGISTER_VALUE { Reg64: armed }]);
                    trace_state = 1;
                    trace_remaining = args.trace_count;
                    trace_buf.reserve(args.trace_count as usize * 144);
                    println!("[TRACE] Single-step recording armed at RIP {:#x} ({} instructions)", r(0), args.trace_count);
                }
                // ~one line per 200 ms
                if sample_count % (200 / args.sample_ms.max(1)).max(1) == 1 {
                    println!("[S{:05} t={:6.2}s] rip={:#x} rsp={:#x} rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} rbp={:#x} r8={:#x} r9={:#x} r10={:#x} r11={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x}",
                        sample_count, t_start.elapsed().as_secs_f64(),
                        r(0), r(1), r(2), r(3), r(4), r(5), r(6), r(7), r(8), r(9), r(10), r(11), r(12), r(13), r(14), r(15), r(16));
                }
            }

            WHvRunVpExitReasonCanceled => {
                let reg_names = [
                    WHvX64RegisterRip, WHvX64RegisterRsp, WHvX64RegisterRbp,
                    WHvX64RegisterRax, WHvX64RegisterRbx, WHvX64RegisterRcx, WHvX64RegisterRdx,
                    WHvX64RegisterRsi, WHvX64RegisterRdi,
                    WHvX64RegisterR8,  WHvX64RegisterR9,  WHvX64RegisterR10, WHvX64RegisterR11,
                    WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
                    WHvX64RegisterRflags,
                ];
                let mut reg_vals = [unsafe { std::mem::zeroed() }; 18];
                let _ = vcpu.get_registers(&reg_names, &mut reg_vals);
                let rip = unsafe { reg_vals[0].Reg64 };
                let rsp = unsafe { reg_vals[1].Reg64 };
                let rbp = unsafe { reg_vals[2].Reg64 };
                let rax = unsafe { reg_vals[3].Reg64 };
                let rbx = unsafe { reg_vals[4].Reg64 };
                let rcx = unsafe { reg_vals[5].Reg64 };
                let rdx = unsafe { reg_vals[6].Reg64 };

                let rsi = unsafe { reg_vals[7].Reg64 };
                let rdi = unsafe { reg_vals[8].Reg64 };
                let r8  = unsafe { reg_vals[9].Reg64 };
                let r9  = unsafe { reg_vals[10].Reg64 };
                let r10 = unsafe { reg_vals[11].Reg64 };
                let r11 = unsafe { reg_vals[12].Reg64 };
                let r12 = unsafe { reg_vals[13].Reg64 };
                let r13 = unsafe { reg_vals[14].Reg64 };
                let r14 = unsafe { reg_vals[15].Reg64 };
                let r15 = unsafe { reg_vals[16].Reg64 };
                let rflags = unsafe { reg_vals[17].Reg64 };

                println!("\n[!] Execution interrupted by timeout watchdog.");
                println!("    RIP: {:#x} | RSP: {:#x} | RBP: {:#x} | RFLAGS: {:#x}", rip, rsp, rbp, rflags);
                println!("    RAX: {:#x} | RBX: {:#x} | RCX: {:#x} | RDX: {:#x}", rax, rbx, rcx, rdx);
                println!("    RSI: {:#x} | RDI: {:#x} | R8:  {:#x} | R9:  {:#x}", rsi, rdi, r8, r9);
                println!("    R10: {:#x} | R11: {:#x} | R12: {:#x} | R13: {:#x}", r10, r11, r12, r13);
                println!("    R14: {:#x} | R15: {:#x}", r14, r15);

                let mut insn_bytes = [0u8; 16];
                guest_mem.read_gva(rip, &mut insn_bytes);
                println!("    Insn bytes: {:02x?}", insn_bytes);

                if r12 >= 0x1000 && r12 < 0xFFFF_FFFF_FFFF_0000 {
                    println!("[*] VM Context at R12 ({:#x}):", r12);
                    for i in 0..16 {
                        let mut ctx_bytes = [0u8; 8];
                        if guest_mem.read_gva(r12 + i * 8, &mut ctx_bytes) {
                            let val = u64::from_le_bytes(ctx_bytes);
                            if val != 0 {
                                println!("    [+{:03x}] -> {:#x}", i * 8, val);
                            }
                        }
                    }
                }

                println!("[*] Guest Call Stack (at RSP = {:#x}):", rsp);
                for i in 0..64 {
                    let mut addr_bytes = [0u8; 8];
                    if !guest_mem.read_gva(rsp + i * 8, &mut addr_bytes) {
                        break;
                    }
                    let val = u64::from_le_bytes(addr_bytes);
                    if val >= image_base && val < image_base + img_size as u64 {
                        println!("    [{:03}] +{:#04x} -> {:#x} (Target RVA +{:#x})", i * 8, i * 8, val, val - image_base);
                    } else if val >= 0xFFFF_F800_0000_0000 {
                        println!("    [{:03}] +{:#04x} -> {:#x} (Kernel GVA)", i * 8, i * 8, val);
                    } else if val != 0 {
                        println!("    [{:03}] +{:#04x} -> {:#x}", i * 8, i * 8, val);
                    }
                }
                break;
            }

            WHvRunVpExitReasonUnrecoverableException => {
                let mut rip_val = unsafe { std::mem::zeroed() };
                let _ = vcpu.get_registers(&[WHvX64RegisterRip], std::slice::from_mut(&mut rip_val));
                let rip = unsafe { rip_val.Reg64 };
                eprintln!("\n[-] Unrecoverable Exception (Triple Fault) at RIP {:#x}! Halting vCPU execution.", rip);
                break;
            }

            _ => {
                other_count += 1;
                if other_count <= 10 {
                    let mut rip_val = unsafe { std::mem::zeroed() };
                    let _ = vcpu.get_registers(&[WHvX64RegisterRip], std::slice::from_mut(&mut rip_val));
                    let rip = unsafe { rip_val.Reg64 };
                    eprintln!("[DEBUG] Other ExitReason: {} (0x{:x}), RIP: {:#x}", exit_ctx.ExitReason, exit_ctx.ExitReason, rip);
                } else if other_count > 50 {
                    eprintln!("[!] Exceeded 50 unhandled VM exits (ExitReason: {}). Halting to prevent CPU spin.", exit_ctx.ExitReason);
                    break;
                }
                if syscall_handler.process_terminated {
                    println!("[+] Process termination confirmed.");
                    break;
                }
            }
        }

        if step_count >= args.max_exits {
            println!("\n[!] Limit of {} VM exits reached (--max-exits)", args.max_exits);
            outcome.reason = format!("limit of {} VM exits", args.max_exits);
            break;
        }
    }

    stop_flag.store(true, Ordering::SeqCst);
    if let Some(h) = sampler_thread.take() { let _ = h.join(); }
    if let Some(h) = time_thread.take() { let _ = h.join(); }

    if trace_state == 1 && !trace_buf.is_empty() {
        // the run ended before --trace-count instructions were recorded
        let trace_path = args.out.join("trace.bin");
        match fs::write(&trace_path, &trace_buf) {
            Ok(_) => println!("[TRACE] Recorded {} instructions to {:?}", trace_buf.len() / 144, trace_path),
            Err(e) => eprintln!("[TRACE] Failed to write trace: {}", e),
        }
    }
    if timed_out.load(Ordering::SeqCst) && outcome.oep.is_none() {
        outcome.reason = "time limit".into();
    }
    if code_bounds.1 > code_bounds.0 {
        let mut t = vec![0u8; (code_bounds.1 - code_bounds.0) as usize];
        if guest_mem.read_gva(code_bounds.0, &mut t) {
            outcome.text_filled = (t.iter().filter(|&&x| x != 0).count() * 100 / t.len()) as u32;
        }
    }
    println!("[*] Start-up code system calls ({}): {}", outcome.trace.len(), outcome.trace.join("|"));

    let elapsed = t_start.elapsed();
    println!("\n=======================================================");
    println!("[+] Execution finished in {:.3} seconds! (Total VM-Exits: {})", elapsed.as_secs_f64(), step_count);
    println!("    Telemetry: CPUID = {}, MSR = {}, Syscall = {}, I/O Port = {}, Exceptions = {}, Other = {}",
        cpuid_count, msr_count, syscall_count, ioport_count, exception_count, other_count);

    if sample_count > 0 {
        let mut buckets: Vec<(u64, u64)> = rip_hist.iter().map(|(k, v)| (*k, *v)).collect();
        buckets.sort_by(|a, b| b.1.cmp(&a.1));
        println!("\n[*] RIP sampling histogram ({} samples, {} distinct 64-byte buckets):", sample_count, buckets.len());
        for (addr, n) in buckets.iter().take(40) {
            println!("    {:#x} (RVA +{:#x})  {:>6} samples ({:.1}%)", addr, addr.wrapping_sub(image_base), n, *n as f64 * 100.0 / sample_count as f64);
        }
        let mut pages: HashMap<u64, u64> = HashMap::new();
        for (addr, n) in &buckets {
            *pages.entry(addr & !0xFFF).or_insert(0) += n;
        }
        let mut pages: Vec<(u64, u64)> = pages.into_iter().collect();
        pages.sort_by(|a, b| b.1.cmp(&a.1));
        println!("[*] Hottest 4KB pages:");
        for (addr, n) in pages.iter().take(10) {
            println!("    {:#x} (RVA +{:#x})  {:>6} samples", addr, addr.wrapping_sub(image_base), n);
        }
    }

    println!("=======================================================");

    let dump_path = args.out.join(format!("{}_unpacked_0x{:x}.bin", args.target.file_stem().unwrap().to_string_lossy(), image_base));
    let img_size = pe.header.optional_header.map(|h| h.windows_fields.size_of_image as usize).unwrap_or(0x1000000);
    dumper::PeDumper::dump_image(&guest_mem, image_base, img_size, &dump_path)?;
    runner::write_result(&args.out, &args.target.file_stem().unwrap_or_default().to_string_lossy(), addon.name(), &outcome);
    if args.dump_allocations {
        // merge adjacent allocations, then write each region (unreadable pages stay zero)
        let mut regs: Vec<(u64, u64)> = syscall_handler.alloc_log.iter().map(|&(b, s)| (b, s)).collect();
        regs.sort();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (b, s) in regs {
            if let Some(last) = merged.last_mut() {
                if b <= last.0 + last.1 {
                    last.1 = last.1.max(b + s - last.0);
                    continue;
                }
            }
            merged.push((b, s));
        }
        let stem = args.target.file_stem().unwrap().to_string_lossy().to_string();
        let mut total = 0u64;
        for (b, s) in merged {
            if s > 0x1000_0000 {
                println!("[!] Allocation {:#x}+{:#x} larger than 256 MB: not dumped", b, s);
                continue;
            }
            let mut buf = vec![0u8; s as usize];
            for off in (0..s).step_by(0x1000) {
                let n = 0x1000.min(s - off) as usize;
                let _ = guest_mem.read_gva(b + off, &mut buf[off as usize..off as usize + n]);
            }
            let nonzero = buf.iter().filter(|&&x| x != 0).count();
            let p = args.out.join(format!("{}_alloc_0x{:x}.bin", stem, b));
            sealed::write(&p, &buf)?;
            total += s;
            println!("[+] Allocation dump {:#x}+{:#x} ({} non-zero bytes) -> {:?}", b, s, nonzero, p);
        }
        println!("[+] --dump-allocations: {} bytes written", total);
    }
    println!("[+] Execution log saved to {:?}", log_path);

    Ok(())
}
