//! The interface every template in `bypasses` implements, and the data the emulator core passes to it.

use std::error::Error;
use std::path::Path;
use crate::hypervisor::GuestMemoryManager;

/// Type of binary being emulated
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetType {
    Exe,
    Dll,
    Driver,
}

impl TargetType {
    pub fn detect(path: &Path, pe: &goblin::pe::PE) -> Self {
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
        if ext == "sys" {
            return TargetType::Driver;
        }
        if ext == "dll" {
            return TargetType::Dll;
        }
        if let Some(opt) = pe.header.optional_header {
            if opt.windows_fields.subsystem == 1 {
                return TargetType::Driver;
            }
        }
        if (pe.header.coff_header.characteristics & 0x2000) != 0 {
            return TargetType::Dll;
        }
        TargetType::Exe
    }

    pub fn from_str_override(s: &str, detected: Self) -> Self {
        match s.to_lowercase().as_str() {
            "exe" => TargetType::Exe,
            "dll" => TargetType::Dll,
            "sys" | "driver" => TargetType::Driver,
            _ => detected,
        }
    }
}

/// Context passed to the addon during initial guest environment configuration.
pub struct GuestSetupContext<'a> {
    pub guest_mem: &'a mut GuestMemoryManager,
    pub target_path: &'a Path,
    pub target_bytes: &'a [u8],
    pub target_type: TargetType,
    pub image_base: u64,
    pub entry_point: u64,
    pub image_size: usize,
    pub peb_address: u64,
    pub teb_address: u64,
}

impl<'a> GuestSetupContext<'a> {
    pub fn pe_is_64(&self) -> bool {
        goblin::pe::PE::parse(self.target_bytes).map(|p| p.is_64).unwrap_or(true)
    }
}

/// Context passed to the addon on each guest system call VM-Exit.
pub struct SyscallContext {
    pub ssn: u32,
    pub r10: u64,
    pub rdx: u64,
    pub r8: u64,
    pub r9: u64,
    pub rsp: u64,
    pub target_image_base: u64,
    pub target_image_size: usize,
}

/// The core extensible trait that every template implements.
pub trait PackerAddon: Send + Sync {
    /// Unique name of this addon (e.g. "vmp3_12_0", "themida")
    fn name(&self) -> &'static str;

    /// The protector this template is made for: "VMProtect", "Themida", "Enigma"
    fn family(&self) -> &'static str;

    /// Detailed description of the target protector / profile
    fn description(&self) -> &'static str;

    /// Hook executed during guest environment configuration (KnownDlls, PEB, TEB, integrity views)
    fn on_guest_setup(&self, ctx: &mut GuestSetupContext) -> Result<(), Box<dyn Error>> {
        let _ = ctx;
        Ok(())
    }

    /// Hook executed on each syscall before default handling.
    /// Return Some(ntstatus) to override, or None to fall through to default hypervisor syscall dispatch.
    fn on_syscall(&mut self, ctx: &SyscallContext, guest_mem: &mut GuestMemoryManager) -> Option<u32> {
        let _ = (ctx, guest_mem);
        None
    }

    /// Hook executed on hardware exception / trap (Vector 1 #DB, Vector 14 #PF, etc.)
    /// Return true if handled.
    fn on_exception(&mut self, vector: u64, user_rip: u64, guest_mem: &mut GuestMemoryManager) -> bool {
        let _ = (vector, user_rip, guest_mem);
        false
    }

    /// Human-readable version(s) this template was tested against, e.g. "3.8.1 or 3.8.4".
    /// Empty = let the runner derive it from the profile name.
    fn covers(&self) -> &'static str {
        ""
    }

    /// How well the file on disk fits this version, 0..=100, and why. Used to order the templates and to
    /// name the probable version. Use only facts that do not change from build to build
    /// (section names, sizes and addresses are random per build).
    fn static_fingerprint(&self, pe: &goblin::pe::PE, bytes: &[u8]) -> (u32, String) {
        let _ = (pe, bytes);
        (0, String::new())
    }

    /// Configure target information (image base, entry point, original code section bounds)
    fn set_target_info(&mut self, image_base: u64, entry_point: u64, code_start: u64, code_end: u64) {
        let _ = (image_base, entry_point, code_start, code_end);
    }
}
