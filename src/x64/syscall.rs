use windows_sys::Win32::System::Hypervisor::*;

use crate::hypervisor::GuestMemoryManager;

pub const STATUS_SUCCESS: u32 = 0x00000000;

pub const STATUS_PORT_NOT_SET: u32 = 0xC0000353;

pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC0000034;

pub const STATUS_INVALID_HANDLE: u32 = 0xC0000008;

pub const STATUS_NOT_IMPLEMENTED: u32 = 0xC0000002;

pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xC0000023;

pub const STATUS_INVALID_PARAMETER: u32 = 0xC000000D;

pub const STATUS_CONFLICTING_ADDRESSES: u32 = 0xC0000018;

pub const STATUS_END_OF_FILE: u32 = 0xC0000011;

/// Handle of the protected file itself.
const OWN_FILE_HANDLE: u64 = 0xba5e_0001;
const INPUT_FILE: u64 = 0xf12e_0000;

pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
pub const MEM_RELEASE: u32 = 0x8000;
pub const MEM_FREE: u32 = 0x10000;
pub const MEM_PRIVATE: u32 = 0x20000;
pub const MEM_MAPPED: u32 = 0x40000;
pub const MEM_IMAGE: u32 = 0x100_0000;

/// Highest user-mode address answered by NtQueryVirtualMemory (x64 user space end).
const USER_SPACE_END: u64 = 0x7FFF_FFFF_0000;

/// One region of the guest's user address space, as NtQueryVirtualMemory reports it (a minimal VAD).
/// Packers query the real layout: VMProtect's resource-protection hooks (LdrFindResource_U ...) need ntdll's code to
/// be MEM_IMAGE with its real AllocationBase and need MEM_FREE gaps near ntdll for their trampolines; the old answer
/// (every address = 64 KB MEM_PRIVATE RWX) made VMProtect stop with "Error at hooking API".
#[derive(Clone, Copy, Debug)]
pub struct VadEntry {
    pub base: u64,
    pub size: u64,
    pub alloc_base: u64,
    pub alloc_protect: u32,
    pub protect: u32,
    pub state: u32,
    pub mem_type: u32,
}

/// Regions mapped by the setup code before the SyscallHandler exists (shadow regions, target image, stack ...).
pub static VAD_SEED: std::sync::Mutex<Vec<VadEntry>> = std::sync::Mutex::new(Vec::new());

/// Record a region mapped during guest setup.
pub fn vad_seed(base: u64, size: u64, alloc_base: u64, alloc_protect: u32, protect: u32, state: u32, mem_type: u32) {
    if size == 0 {
        return;
    }
    if let Ok(mut v) = VAD_SEED.lock() {
        v.push(VadEntry { base, size, alloc_base, alloc_protect, protect, state, mem_type });
    }
}

/// The host's answer to NtQuerySystemInformation for a read-only information class (used for classes 0 / 1 only).
/// Returns exactly `len` bytes, or None when the host rejects the length.
pub(crate) fn host_query_system_information(class: u32, len: usize) -> Option<Vec<u8>> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    type NtQsi = unsafe extern "system" fn(u32, *mut u8, u32, *mut u32) -> i32;
    if len == 0 || len > 0x1000 {
        return None;
    }
    unsafe {
        let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        let f = GetProcAddress(ntdll, b"NtQuerySystemInformation\0".as_ptr())?;
        let f: NtQsi = std::mem::transmute(f);
        let mut buf = vec![0u8; len];
        let mut ret = 0u32;
        if f(class, buf.as_mut_ptr(), len as u32, &mut ret) >= 0 {
            Some(buf)
        } else {
            None
        }
    }
}

/// Page protection of a PE section from its characteristics.
pub fn section_protect(characteristics: u32) -> u32 {
    let x = characteristics & 0x2000_0000 != 0;
    let r = characteristics & 0x4000_0000 != 0;
    let w = characteristics & 0x8000_0000 != 0;
    match (x, w, r) {
        (true, true, _) => 0x80,      // PAGE_EXECUTE_WRITECOPY
        (true, false, true) => 0x20,  // PAGE_EXECUTE_READ
        (true, false, false) => 0x10, // PAGE_EXECUTE
        (false, true, _) => 0x08,     // PAGE_WRITECOPY
        (false, false, true) => 0x02, // PAGE_READONLY
        _ => 0x01,                    // PAGE_NOACCESS
    }
}

pub struct SyscallHandler {

    pub smbios_data: Vec<u8>,

    pub process_terminated: bool,

    /// Text of the last message box (NtRaiseHardError).
    pub last_message: String,

    pub next_alloc_vaddr: u64,

    pub ntdll_size: usize,

    pub k32_size: usize,

    pub kbase_size: usize,
    pub target_bytes: Vec<u8>,

    /// Guest user address space layout (seeded from VAD_SEED, kept current by allocate / free / protect / map view).
    pub vad: Vec<VadEntry>,

    /// Start of the guest's performance counter (NtQueryPerformanceCounter, 10 MHz like Windows 10/11).
    pub qpc_start: std::time::Instant,

    /// Threads created without CREATE_SUSPENDED: (start routine, argument), run by --run-threads.
    pub pending_threads: Vec<(u64, u64)>,

    /// Every region NtAllocateVirtualMemory returned: (base, size), written by --dump-allocations.
    pub alloc_log: Vec<(u64, u64)>,

    /// Counter for virtual file / directory handles NtCreateFile hands out for newly created objects.
    pub next_virtual_file: u32,

    /// Read position in the protected file, for reads without an offset.
    pub own_file_position: u64,

    /// Files opened from the folder of --files (contents, read position): handle INPUT_FILE + index.
    pub inputs: Vec<(Vec<u8>, u64)>,

    /// Sizes of pagefile-backed sections (handle 0xcafe1001 + index).
    pub anon_sections: Vec<u64>,

    /// (section index, guest address of its shared memory) once a view of it was mapped.
    pub anon_section_views: Vec<(usize, u64)>,

}

impl SyscallHandler {

    pub fn new(smbios_data: Vec<u8>, ntdll_size: usize, k32_size: usize, kbase_size: usize, target_bytes: Vec<u8>) -> Self {

        Self {

            smbios_data,

            process_terminated: false,

            last_message: String::new(),

            next_alloc_vaddr: 0x0000_0000_6000_0000,

            ntdll_size,

            k32_size,

            kbase_size,
            target_bytes,

            vad: VAD_SEED.lock().map(|v| v.clone()).unwrap_or_default(),

            qpc_start: std::time::Instant::now(),

            pending_threads: Vec::new(),

            alloc_log: Vec::new(),

            next_virtual_file: 0,

            own_file_position: 0,

            inputs: Vec::new(),

            anon_sections: Vec::new(),

            anon_section_views: Vec::new(),

        }

    }

    /// A file of --files by its handle.
    fn input(&mut self, handle: u64) -> Option<&mut (Vec<u8>, u64)> {
        self.inputs.get_mut(handle.checked_sub(INPUT_FILE)? as usize)
    }

    /// Region containing `addr`; later entries (allocations, views) win over earlier seeds.
    pub(crate) fn vad_find(&self, addr: u64) -> Option<VadEntry> {
        self.vad.iter().rev().find(|e| addr >= e.base && addr < e.base + e.size).copied()
    }

    /// Start of the first region above `addr` (end of the free gap at `addr`).
    pub(crate) fn vad_next_start(&self, addr: u64) -> u64 {
        self.vad.iter().filter(|e| e.base > addr).map(|e| e.base).min().unwrap_or(USER_SPACE_END)
    }

    pub(crate) fn vad_overlaps(&self, base: u64, size: u64) -> Option<VadEntry> {
        self.vad.iter().rev().find(|e| base < e.base + e.size && e.base < base + size).copied()
    }

    /// MEMORY_BASIC_INFORMATION for `addr` (64-bit layout, 0x30 bytes).
    pub(crate) fn query_mbi(&self, guest_mem: &GuestMemoryManager, addr: u64) -> [u8; 0x30] {
        let page = addr & !0xFFF;
        let mut m = [0u8; 0x30];
        let put64 = |m: &mut [u8; 0x30], o: usize, v: u64| m[o..o + 8].copy_from_slice(&v.to_le_bytes());
        let put32 = |m: &mut [u8; 0x30], o: usize, v: u32| m[o..o + 4].copy_from_slice(&v.to_le_bytes());
        if let Some(e) = self.vad_find(addr) {
            put64(&mut m, 0x00, page);
            put64(&mut m, 0x08, e.alloc_base);
            put32(&mut m, 0x10, e.alloc_protect);
            put64(&mut m, 0x18, e.base + e.size - page);
            put32(&mut m, 0x20, e.state);
            put32(&mut m, 0x24, if e.state == MEM_COMMIT { e.protect } else { 0 });
            put32(&mut m, 0x28, e.mem_type);
        } else if guest_mem.translate_gva(page).is_some() {
            // mapped by the emulator but not described (its own helper pages): one committed private page
            put64(&mut m, 0x00, page);
            put64(&mut m, 0x08, page);
            put32(&mut m, 0x10, 0x04);
            put64(&mut m, 0x18, 0x1000);
            put32(&mut m, 0x20, MEM_COMMIT);
            put32(&mut m, 0x24, 0x04);
            put32(&mut m, 0x28, MEM_PRIVATE);
        } else {
            put64(&mut m, 0x00, page);
            put64(&mut m, 0x18, self.vad_next_start(page).saturating_sub(page).max(0x1000));
            put32(&mut m, 0x20, MEM_FREE);
            put32(&mut m, 0x24, 0x01); // PAGE_NOACCESS
        }
        m
    }

    pub fn handle_syscall(

        &mut self,

        vcpu: &crate::hypervisor::Vcpu,

        guest_mem: &mut GuestMemoryManager,

    ) -> Result<u32, i32> {

        let reg_names = [

            WHvX64RegisterRax,

            WHvX64RegisterR10,

            WHvX64RegisterRdx,

            WHvX64RegisterR8,

            WHvX64RegisterR9,

            WHvX64RegisterRip,

            WHvX64RegisterRsp,

        ];

        let mut reg_vals: [WHV_REGISTER_VALUE; 7] = unsafe { std::mem::zeroed() };

        vcpu.get_registers(&reg_names, &mut reg_vals)?;

        let ssn = unsafe { reg_vals[0].Reg64 } as u32;

        let r10 = unsafe { reg_vals[1].Reg64 };

        let rdx = unsafe { reg_vals[2].Reg64 };

        let r8  = unsafe { reg_vals[3].Reg64 };

        let r9  = unsafe { reg_vals[4].Reg64 };

        let rip = unsafe { reg_vals[5].Reg64 };

        let rsp = unsafe { reg_vals[6].Reg64 };

        let mut status = STATUS_SUCCESS;

        match ssn {

            // NtCreateDebugObject

            0xAB => {

                eprintln!("[Syscall 0xAB] NtCreateDebugObject r10={:#x}, rdx={:#x}, r8={:#x}, r9={:#x}", r10, rdx, r8, r9);

                if r10 != 0 {

                    Self::write_guest_u64(guest_mem, r10, 0xd001);

                }

                status = STATUS_SUCCESS;

            }

            // NtQueryObject

            0x10 => {

                eprintln!("[Syscall 0x10] NtQueryObject handle={:#x}, class={} ({:#x}), buf={:#x}, len={:#x}", r10, rdx, rdx, r8, r9);

                let mut ret_len_bytes = [0u8; 8];

                let p_ret = if guest_mem.read_gva(rsp + 0x28, &mut ret_len_bytes) { u64::from_le_bytes(ret_len_bytes) } else { 0 };

                if p_ret != 0 && p_ret > 0x10000 {

                    Self::write_guest_u32(guest_mem, p_ret, 0x80);

                }

                if r9 < 0x80 {

                    status = 0xC0000004; // STATUS_INFO_LENGTH_MISMATCH

                } else {

                    let mut obj_type_info = [

                        0x16, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00,

                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,

                        0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,

                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,

                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,

                        0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,

                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,

                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,

                        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,

                        0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x12, 0x00,

                        0x0f, 0x00, 0x1f, 0x00, 0x0f, 0x00, 0x1f, 0x00,

                        0x01, 0x00, 0x14, 0x00, 0x00, 0x02, 0x00, 0x00,

                        0x00, 0x00, 0x00, 0x00, 0x58, 0x00, 0x00, 0x00,

                        0x44, 0x00, 0x65, 0x00, 0x62, 0x00, 0x75, 0x00,

                        0x67, 0x00, 0x4f, 0x00, 0x62, 0x00, 0x6a, 0x00,

                        0x65, 0x00, 0x63, 0x00, 0x74, 0x00, 0x00, 0x00,

                    ];

                    let str_ptr = (r8 + 0x68).to_le_bytes();

                    obj_type_info[8..16].copy_from_slice(&str_ptr);

                    if crate::wrong::is("debug-object-type") {
                        obj_type_info[0x10..0x18].fill(0); // no object, no handle: a tool hides them
                    }

                    guest_mem.write_gva(r8, &obj_type_info);

                    status = STATUS_SUCCESS;

                }

            }

            // NtQueryInformationThread

            0x25 => {

                let mut ret_ptr_bytes = [0u8; 8];

                let p_ret = if guest_mem.read_gva(rsp + 0x28, &mut ret_ptr_bytes) { u64::from_le_bytes(ret_ptr_bytes) } else { 0 };

                eprintln!("[Syscall 0x25] NtQueryInformationThread handle={:#x}, class={} ({:#x}), buf={:#x}, len={:#x}, ret_ptr={:#x}",

                    r10, rdx, rdx, r8, r9, p_ret);

                if p_ret != 0 && (p_ret < 0x10000 || (p_ret & 3) != 0) {

                    status = 0xC0000005; // STATUS_ACCESS_VIOLATION

                } else if rdx == 0x11 { // ThreadHideFromDebugger

                    if r9 < 1 {

                        status = 0xC0000004; // STATUS_INFO_LENGTH_MISMATCH

                    } else {

                        if r8 != 0 { Self::write_guest_u8(guest_mem, r8, !crate::wrong::is("thread-hidden") as u8); } // Return 1 (Thread is hidden!)

                        if p_ret != 0 { Self::write_guest_u32(guest_mem, p_ret, 1); }

                        status = STATUS_SUCCESS;

                    }

                } else {

                    status = STATUS_SUCCESS;

                }

            }

            // NtOpenKey

            0x12 => {

                let mut path = String::new();

                if r8 != 0 {

                    let mut obj_attr = [0u8; 48];

                    if guest_mem.read_gva(r8, &mut obj_attr) {

                        let uni_str_ptr = u64::from_le_bytes(obj_attr[16..24].try_into().unwrap());

                        if uni_str_ptr != 0 {

                            let mut uni_str = [0u8; 16];

                            if guest_mem.read_gva(uni_str_ptr, &mut uni_str) {

                                let len = u16::from_le_bytes(uni_str[0..2].try_into().unwrap()) as usize;

                                let buf_ptr = u64::from_le_bytes(uni_str[8..16].try_into().unwrap());

                                if buf_ptr != 0 && len > 0 && len < 512 {

                                    let mut name_bytes = vec![0u8; len];

                                    if guest_mem.read_gva(buf_ptr, &mut name_bytes) {

                                        path = String::from_utf16_lossy(

                                            &name_bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()

                                        );

                                        eprintln!("[Syscall Reg Probe] SSN: 0x12 (NtOpenKey), Path: '{}'", path);

                                    }

                                }

                            }

                        }

                    }

                }

                if path.to_lowercase().contains("productoptions") {

                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, 0xa001); }

                    status = STATUS_SUCCESS;

                } else {

                    status = STATUS_OBJECT_NAME_NOT_FOUND;

                }

            }

            // NtQueryValueKey

            0x17 => {

                eprintln!("[Syscall 0x17] NtQueryValueKey handle={:#x}, class={:#x}, buf={:#x}", r10, r8, r9);

                if r10 == 0xa001 {

                    // Return "WinNT" (KEY_VALUE_PARTIAL_INFORMATION)

                    let info_bytes = [

                        0x00, 0x00, 0x00, 0x00, // TitleIndex = 0

                        0x01, 0x00, 0x00, 0x00, // Type = REG_SZ (1)

                        0x0C, 0x00, 0x00, 0x00, // DataLength = 12 bytes

                        0x57, 0x00, 0x69, 0x00, 0x6E, 0x00, 0x4E, 0x00, 0x54, 0x00, 0x00, 0x00, // L"WinNT\0"

                    ];

                    if r9 != 0 {

                        guest_mem.write_gva(r9, &info_bytes);

                    }

                    let mut ret_len_bytes = [0u8; 8];

                    if guest_mem.read_gva(rsp + 0x30, &mut ret_len_bytes) {

                        let p_ret = u64::from_le_bytes(ret_len_bytes);

                        if p_ret != 0 && p_ret > 0x10000 {

                            Self::write_guest_u32(guest_mem, p_ret, 24);

                        }

                    }

                    status = STATUS_SUCCESS;

                } else {

                    status = STATUS_OBJECT_NAME_NOT_FOUND;

                }

            }

            // NtQueryInformationProcess

            0x19 => {

                let mut ret_ptr_bytes = [0u8; 8];

                let p_ret = if guest_mem.read_gva(rsp + 0x28, &mut ret_ptr_bytes) { u64::from_le_bytes(ret_ptr_bytes) } else { 0 };

                eprintln!("[Syscall 0x19] NtQueryInformationProcess proc={:#x}, class={} ({:#x}), buf={:#x}, len={}, ret_ptr={:#x}",

                    r10, rdx, rdx, r8, r9, p_ret);

                let info_class = rdx;

                // Genuine Windows kernel validation order:

                // 1. Probe buffer alignment

                let align_mask = match info_class {

                    7 | 30 => 7u64, // sizeof(HANDLE) - 1

                    _ => 3u64,

                };

                if r8 != 0 && (r8 & align_mask) != 0 {

                    status = 0x80000002; // STATUS_DATATYPE_MISALIGNMENT

                } else if p_ret != 0 && (p_ret < 0x10000 || (p_ret & 3) != 0) {

                    status = 0xC0000005; // STATUS_ACCESS_VIOLATION

                } else {

                    match info_class {

                        7 => {

                            if r9 < 8 {

                                status = 0xC0000004; // STATUS_INFO_LENGTH_MISMATCH

                            } else {

                                Self::write_guest_u64(guest_mem, r8, if crate::wrong::is("debug-port") { u64::MAX } else { 0 });

                                if p_ret != 0 { Self::write_guest_u32(guest_mem, p_ret, 8); }

                                status = STATUS_SUCCESS;

                            }

                        }

                        30 => {

                            if r9 < 8 {

                                status = 0xC0000004; // STATUS_INFO_LENGTH_MISMATCH

                            } else {

                                Self::write_guest_u64(guest_mem, r8, if crate::wrong::is("debug-object") { 0x1c4 } else { 0 });

                                if p_ret != 0 { Self::write_guest_u32(guest_mem, p_ret, 8); }

                                status = if crate::wrong::is("debug-object") { STATUS_SUCCESS } else { STATUS_PORT_NOT_SET };

                            }

                        }

                        31 => {

                            if r9 < 4 {

                                status = 0xC0000004; // STATUS_INFO_LENGTH_MISMATCH

                            } else {

                                Self::write_guest_u32(guest_mem, r8, 1);

                                if p_ret != 0 { Self::write_guest_u32(guest_mem, p_ret, 4); }

                                status = STATUS_SUCCESS;

                            }

                        }

                        12 => { // ProcessDefaultHardErrorMode
                            if r9 >= 4 && r8 != 0 {
                                Self::write_guest_u32(guest_mem, r8, 1); // SEM_FAILCRITICALERRORS
                                if p_ret != 0 { Self::write_guest_u32(guest_mem, p_ret, 4); }
                            }
                            status = STATUS_SUCCESS;
                        }

                        _ => {

                            status = STATUS_SUCCESS;

                        }

                    }

                }

            }

            // NtQuerySystemInformation

            0x36 => {

                eprintln!("[Syscall 0x36] NtQuerySystemInformation class: {} ({:#x}), rdx: {:#x}, r8: {:#x}, r9: {:#x}", r10, r10, rdx, r8, r9);

                if r10 == 0x23 {

                    // SystemKernelDebuggerInformation

                    Self::write_guest_u8(guest_mem, rdx, crate::wrong::is("kernel-debugger") as u8);     // KernelDebuggerEnabled = 0

                    Self::write_guest_u8(guest_mem, rdx + 1, !crate::wrong::is("kernel-debugger") as u8); // KernelDebuggerNotPresent = 1

                    if r9 != 0 && r9 > 0x10000 { Self::write_guest_u32(guest_mem, r9, 2); }

                    status = STATUS_SUCCESS;

                } else if (r10 == 0 || r10 == 1) && rdx != 0 {

                    // SystemBasicInformation / SystemProcessorInformation: read-only machine facts (page size,
                    // allocation granularity, processor count ...). Answered with the host's real values; a zero
                    // buffer made GetSystemInfo report page size 0 and the guest divided by it.
                    match host_query_system_information(r10 as u32, r8 as usize) {
                        Some(buf) => {
                            guest_mem.write_gva(rdx, &buf);
                            if r9 != 0 { Self::write_guest_u32(guest_mem, r9, buf.len() as u32); }
                            status = STATUS_SUCCESS;
                        }
                        None => status = 0xC0000004, // STATUS_INFO_LENGTH_MISMATCH
                    }

                } else if r10 == 5 && rdx != 0 {

                    // SystemProcessInformation: the guest is one process with one thread. One
                    // SYSTEM_PROCESS_INFORMATION (0x100 bytes) + one SYSTEM_THREAD_INFORMATION (0x50) + image name.
                    // (An empty buffer made CreateToolhelp32Snapshot fail, so e.g. MinHook could not enable hooks.)
                    let need = 0x100u64 + 0x50 + 0x20;
                    if r8 < need {
                        if r9 != 0 { Self::write_guest_u32(guest_mem, r9, need as u32); }
                        status = 0xC0000004; // STATUS_INFO_LENGTH_MISMATCH
                    } else {
                        let mut gs: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
                        let _ = vcpu.get_registers(&[WHvX64RegisterGs], std::slice::from_mut(&mut gs));
                        let teb = unsafe { gs.Segment.Base };
                        let mut cid = [0u8; 16];
                        guest_mem.read_gva(teb + 0x40, &mut cid);
                        let pid = u64::from_le_bytes(cid[0..8].try_into().unwrap());
                        let tid = u64::from_le_bytes(cid[8..16].try_into().unwrap());
                        let mut b = vec![0u8; need as usize];
                        b[0x04..0x08].copy_from_slice(&1u32.to_le_bytes());              // NumberOfThreads
                        let name: Vec<u8> = "target.exe".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
                        b[0x38..0x3A].copy_from_slice(&(name.len() as u16).to_le_bytes()); // ImageName.Length
                        b[0x3A..0x3C].copy_from_slice(&(name.len() as u16 + 2).to_le_bytes());
                        b[0x40..0x48].copy_from_slice(&(rdx + 0x150).to_le_bytes());     // ImageName.Buffer
                        b[0x48..0x4C].copy_from_slice(&8u32.to_le_bytes());              // BasePriority
                        b[0x50..0x58].copy_from_slice(&pid.to_le_bytes());               // UniqueProcessId
                        b[0x128..0x130].copy_from_slice(&pid.to_le_bytes());             // thread ClientId.UniqueProcess
                        b[0x130..0x138].copy_from_slice(&tid.to_le_bytes());             // thread ClientId.UniqueThread
                        b[0x138..0x13C].copy_from_slice(&8u32.to_le_bytes());            // Priority
                        b[0x144..0x148].copy_from_slice(&2u32.to_le_bytes());            // ThreadState = Running
                        b[0x150..0x150 + name.len()].copy_from_slice(&name);
                        guest_mem.write_gva(rdx, &b);
                        if r9 != 0 { Self::write_guest_u32(guest_mem, r9, need as u32); }
                        eprintln!("[Syscall 0x36] SystemProcessInformation -> 1 process (pid {:#x}) with 1 thread (tid {:#x})", pid, tid);
                        status = STATUS_SUCCESS;
                    }

                } else if r10 == 11 {

                    // SystemModuleInformation: loaded drivers. Protectors look for kernel debuggers in it. A short plain
                    // list; the load addresses are zero, as Windows 11 24H2 answers a program without debug rights.
                    let mut names = vec!["ntoskrnl.exe", "hal.dll", "kd.dll", "CI.dll", "Ntfs.sys", "ndis.sys", "tcpip.sys", "win32k.sys"];
                    if crate::wrong::is("driver-list") { names.extend(["sice.sys", "ntice.sys", "syser.sys"]); }
                    let need = 8 + names.len() as u64 * 0x128;
                    if r9 != 0 { Self::write_guest_u32(guest_mem, r9, need as u32); }
                    if r8 < need {
                        status = 0xC0000004; // STATUS_INFO_LENGTH_MISMATCH
                    } else {
                        let mut b = vec![0u8; need as usize];
                        b[0..4].copy_from_slice(&(names.len() as u32).to_le_bytes());
                        for (i, n) in names.iter().enumerate() {
                            let o = 8 + i * 0x128;
                            let dir = if n.ends_with(".sys") { "\\SystemRoot\\System32\\drivers\\" } else { "\\SystemRoot\\system32\\" };
                            b[o + 0x18..o + 0x1C].copy_from_slice(&0x10_0000u32.to_le_bytes());   // ImageSize
                            b[o + 0x20..o + 0x22].copy_from_slice(&(i as u16).to_le_bytes());      // LoadOrderIndex
                            b[o + 0x24..o + 0x26].copy_from_slice(&1u16.to_le_bytes());            // LoadCount
                            b[o + 0x26..o + 0x28].copy_from_slice(&(dir.len() as u16).to_le_bytes()); // OffsetToFileName
                            let full = format!("{}{}", dir, n);
                            b[o + 0x28..o + 0x28 + full.len()].copy_from_slice(full.as_bytes());
                        }
                        guest_mem.write_gva(rdx, &b);
                        status = STATUS_SUCCESS;
                    }

                } else if r10 == 0x95 {

                    // SystemCodeIntegrityUnlockInformation

                    Self::write_guest_u8(guest_mem, rdx, 0);

                    Self::write_guest_u8(guest_mem, rdx + 1, 0);

                    Self::write_guest_u8(guest_mem, rdx + 2, 0);

                    status = STATUS_SUCCESS;

                } else if r10 == 0x4C {

                    // SystemFirmwareTableInformation

                    let sig = Self::read_guest_u32(guest_mem, rdx);

                    if sig == 0x4649524D { // 'FIRM'

                        status = STATUS_NOT_IMPLEMENTED;

                    } else if sig == 0x52534D42 { // 'RSMB'

                        // SYSTEM_FIRMWARE_TABLE_INFORMATION: 16 bytes header + the table. Windows returns the needed size
                        // and STATUS_BUFFER_TOO_SMALL until the buffer is large enough. (It answered "20 bytes" and then
                        // wrote the whole table: heap corruption in every VMProtect file with the VM check.)
                        let table = self.smbios_data.len() as u32;
                        if r9 != 0 { Self::write_guest_u32(guest_mem, r9, 16 + table); }
                        if r8 >= 16 { Self::write_guest_u32(guest_mem, rdx + 12, table); }
                        if r8 < 16 + table as u64 {
                            status = STATUS_BUFFER_TOO_SMALL;
                        } else {
                            let mut t = self.smbios_data.clone();
                            if crate::wrong::is("smbios-vm") && t.len() > 0x200 {
                                // same length, vendor texts of a virtual machine
                                let mut i = 8;
                                while i + 12 < t.len() { if t[i..i + 10].iter().all(|c| (0x20..0x7f).contains(c)) { t[i..i + 10].copy_from_slice(b"VMware, In"); i += 10; } i += 1; }
                            }
                            guest_mem.write_gva(rdx + 16, &t);
                            status = STATUS_SUCCESS;
                        }

                    } else {

                        status = STATUS_NOT_IMPLEMENTED;

                    }

                }

            }

            // NtQueryVirtualMemory

            0x23 => {

                // NtQueryVirtualMemory(Process=r10, BaseAddress=rdx, Class=r8, Buffer=r9, Length=[rsp+0x28], ReturnLength=[rsp+0x30])
                let mut len_b = [0u8; 8];
                let length = if guest_mem.read_gva(rsp + 0x28, &mut len_b) { u64::from_le_bytes(len_b) } else { 0x30 };
                let mut rl_b = [0u8; 8];
                let ret_len_ptr = if guest_mem.read_gva(rsp + 0x30, &mut rl_b) { u64::from_le_bytes(rl_b) } else { 0 };

                // 0 = MemoryBasicInformation; 8 = MemoryPrivilegedBasicInformation, same MEMORY_BASIC_INFORMATION layout,
                // used by KernelBase!WriteProcessMemory on Windows 11 24H2 (VMProtect writes its API hooks with it)
                if (r8 == 0 || r8 == 8) && r9 != 0 {
                    if rdx >= USER_SPACE_END {
                        status = STATUS_INVALID_PARAMETER;
                    } else if length < 0x30 {
                        status = 0xC0000004; // STATUS_INFO_LENGTH_MISMATCH
                    } else {
                        let mbi = self.query_mbi(guest_mem, rdx);
                        guest_mem.write_gva(r9, &mbi);
                        if ret_len_ptr != 0 {
                            Self::write_guest_u64(guest_mem, ret_len_ptr, 0x30);
                        }
                        eprintln!("[Syscall 0x23] NtQueryVirtualMemory({:#x}) -> base={:#x} alloc={:#x} size={:#x} state={:#x} prot={:#x} type={:#x}",
                            rdx,
                            u64::from_le_bytes(mbi[0..8].try_into().unwrap()),
                            u64::from_le_bytes(mbi[8..16].try_into().unwrap()),
                            u64::from_le_bytes(mbi[0x18..0x20].try_into().unwrap()),
                            u32::from_le_bytes(mbi[0x20..0x24].try_into().unwrap()),
                            u32::from_le_bytes(mbi[0x24..0x28].try_into().unwrap()),
                            u32::from_le_bytes(mbi[0x28..0x2c].try_into().unwrap()));
                        status = STATUS_SUCCESS;
                    }
                } else {
                    let mut code = [0u8; 48];
                    guest_mem.read_gva(rip.saturating_sub(32), &mut code);
                    let mut ret = [0u8; 8];
                    guest_mem.read_gva(rsp, &mut ret);
                    let mut buf_before = [0u8; 32];
                    if r9 != 0 { guest_mem.read_gva(r9, &mut buf_before); }
                    eprintln!("[Syscall 0x23] NtQueryVirtualMemory(proc={:#x}, addr={:#x}, class={}, buf={:#x}, len={:#x}, retlen_ptr={:#x}) rip={:#x} [rsp]={:#x}",
                        r10, rdx, r8, r9, length, ret_len_ptr, rip, u64::from_le_bytes(ret));
                    eprintln!("    code[rip-32..rip+16]: {:02x?}", code);
                    eprintln!("    buffer before: {:02x?}", buf_before);
                    eprintln!("    class {} not modelled -> STATUS_SUCCESS (buffer untouched)", r8);
                    status = STATUS_SUCCESS;
                }

            }

            // NtAllocateVirtualMemory

            0x18 => {

                // NtAllocateVirtualMemory(Process=r10, *BaseAddress=rdx, ZeroBits=r8, *RegionSize=r9,
                //                         AllocationType=[rsp+0x28], Protect=[rsp+0x30])
                if rdx != 0 && r9 != 0 {

                    let mut base_buf = [0u8; 8];

                    let mut size_buf = [0u8; 8];

                    guest_mem.read_gva(rdx, &mut base_buf);

                    guest_mem.read_gva(r9, &mut size_buf);

                    let req_base = u64::from_le_bytes(base_buf);

                    let req_sz = u64::from_le_bytes(size_buf);

                    let alloc_type = Self::read_guest_u32(guest_mem, rsp + 0x28);

                    let protect = Self::read_guest_u32(guest_mem, rsp + 0x30);

                    let mut cur_base = req_base & !0xFFF;

                    let end = ((req_base + req_sz.max(1) + 0xFFF) & !0xFFF).max(cur_base + 0x1000);

                    let mut alloc_sz = end - cur_base;

                    let mut ok = true;

                    if req_base == 0 {

                        alloc_sz = ((req_sz + 0xFFF) & !0xFFF).max(0x1000);

                        cur_base = self.next_alloc_vaddr;

                        // keep 64 KB allocation granularity like Windows
                        self.next_alloc_vaddr += (alloc_sz + 0xFFFF) & !0xFFFF;

                    } else if alloc_type & MEM_RESERVE != 0 {

                        cur_base = req_base & !0xFFFF;

                        alloc_sz = end - cur_base;

                        if let Some(e) = self.vad_overlaps(cur_base, alloc_sz) {

                            eprintln!("[Syscall 0x18] NtAllocateVirtualMemory reserve at {:#x}+{:#x} overlaps {:#x}+{:#x} -> STATUS_CONFLICTING_ADDRESSES",
                                cur_base, alloc_sz, e.base, e.size);

                            ok = false;

                        }

                    } else {

                        // commit inside an existing private reservation
                        match self.vad_find(cur_base) {
                            Some(e) if e.mem_type == MEM_PRIVATE => {}
                            Some(e) => {
                                eprintln!("[Syscall 0x18] NtAllocateVirtualMemory commit at {:#x} inside {:#x} type {:#x} -> STATUS_CONFLICTING_ADDRESSES", cur_base, e.base, e.mem_type);
                                ok = false;
                            }
                            None => {
                                eprintln!("[Syscall 0x18] NtAllocateVirtualMemory commit at {:#x} without reservation -> treated as reserve+commit", cur_base);
                            }
                        }

                    }

                    if ok {

                        if req_base == 0 || alloc_type & MEM_RESERVE != 0 {
                            Self::write_guest_u64(guest_mem, rdx, cur_base);
                        }

                        Self::write_guest_u64(guest_mem, r9, alloc_sz);

                        guest_mem.ensure_virtual_memory(cur_base, alloc_sz as usize, crate::hypervisor::paging::PAGE_WRITABLE);

                        let prot = if protect == 0 { 0x04 } else { protect };

                        let state = if alloc_type & MEM_COMMIT != 0 || alloc_type == 0 { MEM_COMMIT } else { MEM_RESERVE };

                        self.vad.push(VadEntry { base: cur_base, size: alloc_sz, alloc_base: cur_base & !0xFFFF,
                            alloc_protect: prot, protect: prot, state, mem_type: MEM_PRIVATE });

                        self.alloc_log.push((cur_base, alloc_sz));

                        eprintln!("[Syscall 0x18] NtAllocateVirtualMemory(req={:#x}, size={:#x}, type={:#x}, prot={:#x}) -> {:#x}+{:#x}",
                            req_base, req_sz, alloc_type, protect, cur_base, alloc_sz);

                        status = STATUS_SUCCESS;

                    } else {

                        status = STATUS_CONFLICTING_ADDRESSES;

                    }

                } else {

                    status = STATUS_SUCCESS;

                }

            }

            // NtFreeVirtualMemory(Process=r10, *BaseAddress=rdx, *RegionSize=r8, FreeType=r9)
            0x1e => {

                let base = if rdx != 0 { let mut b = [0u8; 8]; guest_mem.read_gva(rdx, &mut b); u64::from_le_bytes(b) } else { 0 };

                if r9 as u32 & MEM_RELEASE != 0 {
                    let before = self.vad.len();
                    self.vad.retain(|e| !(e.mem_type == MEM_PRIVATE && e.alloc_base == (base & !0xFFFF) && e.base >= (base & !0xFFF)));
                    eprintln!("[Syscall 0x1E] NtFreeVirtualMemory(MEM_RELEASE {:#x}) -> {} region(s) released", base, before - self.vad.len());
                } else {
                    eprintln!("[Syscall 0x1E] NtFreeVirtualMemory(decommit {:#x}, type {:#x})", base, r9);
                }

                status = STATUS_SUCCESS;

            }

            // NtWriteVirtualMemory(Process=r10, BaseAddress=rdx, Buffer=r8, Size=r9, *Written=[rsp+0x28])
            // NtReadVirtualMemory (Process=r10, BaseAddress=rdx, Buffer=r8, Size=r9, *Read=[rsp+0x28])
            // Only the guest's own process (-1) exists here; copies stay inside guest memory.
            0x3a | 0x3f => {

                let write = ssn == 0x3a;

                let mut p_done_b = [0u8; 8];
                let p_done = if guest_mem.read_gva(rsp + 0x28, &mut p_done_b) { u64::from_le_bytes(p_done_b) } else { 0 };

                if r10 != 0xFFFF_FFFF_FFFF_FFFF {
                    eprintln!("[Syscall {:#x}] Nt{}VirtualMemory on foreign process handle {:#x} -> STATUS_INVALID_HANDLE",
                        ssn, if write { "Write" } else { "Read" }, r10);
                    status = STATUS_INVALID_HANDLE;
                } else if r9 > 0x1000_0000 {
                    status = STATUS_INVALID_PARAMETER;
                } else {
                    let (src, dst) = if write { (r8, rdx) } else { (rdx, r8) };
                    let mut buf = vec![0u8; r9 as usize];
                    if guest_mem.read_gva(src, &mut buf) {
                        guest_mem.write_gva(dst, &buf);
                        if p_done != 0 {
                            Self::write_guest_u64(guest_mem, p_done, r9);
                        }
                        eprintln!("[Syscall {:#x}] Nt{}VirtualMemory(self, {:#x} -> {:#x}, {:#x} bytes) first bytes {:02x?}",
                            ssn, if write { "Write" } else { "Read" }, src, dst, r9, &buf[..buf.len().min(16)]);
                        status = STATUS_SUCCESS;
                    } else {
                        if p_done != 0 {
                            Self::write_guest_u64(guest_mem, p_done, 0);
                        }
                        status = 0x8000_000D; // STATUS_PARTIAL_COPY
                    }
                }

            }

            // NtCreateThreadEx(*ThreadHandle=r10, Access=rdx, ObjAttr=r8, Process=r9, StartRoutine=[rsp+0x28],
            //                  Argument=[rsp+0x30], CreateFlags=[rsp+0x38], ...). The thread is NOT run (single vCPU);
            // its start routine is logged: for a DLL it is usually the program's main thread (analysis pointer).
            0xc9 => {

                let rd = |o: u64| -> u64 { let mut b = [0u8; 8]; if guest_mem.read_gva(rsp + o, &mut b) { u64::from_le_bytes(b) } else { 0 } };
                let start = rd(0x28);
                let arg = rd(0x30);
                let flags = rd(0x38);
                let suspended = flags & 1 != 0;
                println!("[Syscall 0xC9] NtCreateThreadEx(process={:#x}, start={:#x}, arg={:#x}, flags={:#x}) -> {}",
                    r9, start, arg, flags,
                    if crate::x86::syscall::program_runs() { "a thread of the program" } else if suspended { "created SUSPENDED: never run" } else { "queued (runs only with --run-threads)" });
                if !suspended && r9 == 0xFFFF_FFFF_FFFF_FFFF {
                    self.pending_threads.push((start, arg));
                }
                if r10 != 0 {
                    Self::write_guest_u64(guest_mem, r10, 0x7e00_0004);
                }
                status = STATUS_SUCCESS;

            }

            // NtQueryPerformanceCounter(*Counter=r10, *Frequency=rdx): 10 MHz, monotonic from emulator start
            0x31 => {

                let ticks = (self.qpc_start.elapsed().as_nanos() / 100) as u64 + 0x1_0000_0000;

                if r10 != 0 {
                    Self::write_guest_u64(guest_mem, r10, ticks);
                }

                if rdx != 0 {
                    Self::write_guest_u64(guest_mem, rdx, 10_000_000);
                }

                status = STATUS_SUCCESS;

            }

            // NtProtectVirtualMemory

            0x50 => {

                // NtProtectVirtualMemory(Process=r10, *BaseAddress=rdx, *RegionSize=r8, NewProtect=r9, *OldProtect=[rsp+0x28])
                let base = if rdx != 0 { let mut b = [0u8; 8]; guest_mem.read_gva(rdx, &mut b); u64::from_le_bytes(b) } else { 0 };

                let size = if r8 != 0 { let mut b = [0u8; 8]; guest_mem.read_gva(r8, &mut b); u64::from_le_bytes(b) } else { 0 };

                let old = self.vad_find(base).map(|e| e.protect).unwrap_or(0x40);

                let mut stack_args = [0u8; 8];

                if guest_mem.read_gva(rsp + 0x28, &mut stack_args) {

                    let p_old = u64::from_le_bytes(stack_args);

                    if p_old != 0 {

                        Self::write_guest_u32(guest_mem, p_old, old);

                    }

                }

                // record the new protection for the touched pages (split off as their own entry; the newest wins)
                if let Some(e) = self.vad_find(base) {
                    let pb = base & !0xFFF;
                    let pe_ = ((base + size.max(1) + 0xFFF) & !0xFFF).min(e.base + e.size);
                    self.vad.push(VadEntry { base: pb, size: pe_ - pb, protect: r9 as u32, ..e });
                }

                eprintln!("[Syscall 0x50] NtProtectVirtualMemory({:#x}+{:#x}, new={:#x}) old={:#x}", base, size, r9, old);

                status = STATUS_SUCCESS;

            }

            // NtOpenSection

            0x37 => {

                let mut handle = 0xcafe0001u64; // default to ntdll

                let mut found = !crate::x86::syscall::program_runs();

                if r8 != 0 {

                    let mut obj_attr = [0u8; 48];

                    if guest_mem.read_gva(r8, &mut obj_attr) {

                        let uni_str_ptr = u64::from_le_bytes(obj_attr[16..24].try_into().unwrap());

                        if uni_str_ptr != 0 {

                            let mut uni_str = [0u8; 16];

                            if guest_mem.read_gva(uni_str_ptr, &mut uni_str) {

                                let len = u16::from_le_bytes(uni_str[0..2].try_into().unwrap()) as usize;

                                let buf_ptr = u64::from_le_bytes(uni_str[8..16].try_into().unwrap());

                                if buf_ptr != 0 && len > 0 && len < 512 {

                                    let mut name_bytes = vec![0u8; len];

                                    if guest_mem.read_gva(buf_ptr, &mut name_bytes) {

                                        let name = String::from_utf16_lossy(

                                            &name_bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()

                                        ).to_lowercase();

                                        found |= ["ntdll", "kernel32", "kernelbase", "vcruntime140", "ucrtbase", "ole32", "combase", "user32", "advapi32",
                                            "ws2_32", "bcrypt", "shell32", "oleaut32"].iter().any(|d| name.ends_with(&format!("\\{}.dll", d)));

                                        if name.contains("kernel32") {
                                            handle = 0xcafe0002;
                                        } else if name.contains("kernelbase") {
                                            handle = 0xcafe0003;
                                        } else if name.contains("vcruntime140") {
                                            handle = 0xcafe0004;
                                        } else if name.contains("ucrtbase") {
                                            handle = 0xcafe0005;
                                        } else if name.contains("ole32") {
                                            handle = 0xcafe0006;
                                        } else if name.contains("combase") {
                                            handle = 0xcafe0007;
                                        } else if name.contains("user32") {
                                            handle = 0xcafe0008;
                                        } else if name.contains("advapi32") {
                                            handle = 0xcafe0009;
                                        } else if name.contains("ws2_32") {
                                            handle = 0xcafe000a;
                                        } else if name.contains("bcrypt") {
                                            handle = 0xcafe000b;
                                        } else if name.contains("shell32") {
                                            handle = 0xcafe000c;
                                        } else if name.contains("oleaut32") {
                                            handle = 0xcafe000d;
                                        }

                                    }

                                }

                            }

                        }

                    }

                }

                if !found {

                    // the program asks for a DLL or a shared memory that is not in the guest

                    status = STATUS_OBJECT_NAME_NOT_FOUND;

                    return self.finish_syscall(vcpu, ssn, status, rip);

                }

                if r10 != 0 {

                    Self::write_guest_u64(guest_mem, r10, handle);

                }

                status = STATUS_SUCCESS;

            }

            // NtMapViewOfSection
            0x28 => {
                // a pagefile-backed section from NtCreateSection: map a fresh zeroed view (one view per section)
                if r10 > 0xcafe_1000 && r10 <= 0xcafe_1000 + self.anon_sections.len() as u64 {
                    let idx = (r10 - 0xcafe_1001) as usize;
                    let size = self.anon_sections[idx];
                    // all views of one section share its memory: the first view allocates it, later views (after an
                    // unmap, which is a no-op here) return the same pages, so data written through one view is seen
                    // through the next (CreateToolhelp32Snapshot writes, Thread32First maps again and reads)
                    let base = match self.anon_section_views.iter().find(|(i, _)| *i == idx) {
                        Some(&(_, b)) => b,
                        None => {
                            let b = self.next_alloc_vaddr;
                            self.next_alloc_vaddr += (size + 0xFFFF) & !0xFFFF;
                            guest_mem.ensure_virtual_memory(b, size as usize, crate::hypervisor::paging::PAGE_WRITABLE);
                            self.vad.push(VadEntry { base: b, size, alloc_base: b, alloc_protect: 0x04, protect: 0x04,
                                state: MEM_COMMIT, mem_type: MEM_MAPPED });
                            self.anon_section_views.push((idx, b));
                            b
                        }
                    };
                    if r8 != 0 { Self::write_guest_u64(guest_mem, r8, base); }
                    let mut vs_b = [0u8; 8];
                    if guest_mem.read_gva(rsp + 0x38, &mut vs_b) {
                        let vs_ptr = u64::from_le_bytes(vs_b);
                        if vs_ptr != 0 { Self::write_guest_u64(guest_mem, vs_ptr, size); }
                    }
                    eprintln!("[Syscall 0x28] NtMapViewOfSection(pagefile section {:#x}) -> view {:#x}+{:#x}", r10, base, size);
                    status = STATUS_SUCCESS;
                    return self.finish_syscall(vcpu, ssn, status, rip);
                }
                let (base, size) = match r10 {
                    0xcafe0000 => (0x2_3000_0000u64, self.target_bytes.len()),
                    0xcafe0002 => (0x2_1000_0000u64, self.k32_size),
                    0xcafe0003 => (0x2_2000_0000u64, self.kbase_size),
                    0xcafe0004 => (0x2_4000_0000u64, 0x2c000),
                    0xcafe0005 => (0x2_5000_0000u64, 0x14b000),
                    0xcafe0006 => (0x2_6000_0000u64, 0x1a0000), // ole32
                    0xcafe0007 => (0x2_7000_0000u64, 0x390000), // combase
                    0xcafe0008 => (0x2_8000_0000u64, 0x1d0000), // user32
                    0xcafe0009 => (0x2_9000_0000u64, 0xc0000),  // advapi32
                    0xcafe000a => (0x2_a000_0000u64, 0x80000),  // ws2_32
                    0xcafe000b => (0x2_b000_0000u64, 0x30000),  // bcrypt
                    0xcafe000c => (0x2_c000_0000u64, 0x760000), // shell32
                    0xcafe000d => (0x2_d000_0000u64, 0xe0000),  // oleaut32
                    _ => (0x2_0000_0000u64, self.ntdll_size),
                };
                eprintln!("[Syscall 0x28] NtMapViewOfSection SecHandle={:#x} -> Base={:#x}, Size={:#x}", r10, base, size);
                if r8 != 0 {
                    Self::write_guest_u64(guest_mem, r8, base);
                }
                if self.vad_find(base).is_none() {
                    self.vad.push(VadEntry { base, size: ((size as u64) + 0xFFF) & !0xFFF, alloc_base: base,
                        alloc_protect: 0x80, protect: 0x02, state: MEM_COMMIT,
                        mem_type: if r10 == 0xcafe0000 { MEM_MAPPED } else { MEM_IMAGE } });
                }
                let mut view_size_ptr_bytes = [0u8; 8];
                if guest_mem.read_gva(rsp + 0x38, &mut view_size_ptr_bytes) {
                    let view_size_ptr = u64::from_le_bytes(view_size_ptr_bytes);
                    if view_size_ptr != 0 {
                        Self::write_guest_u64(guest_mem, view_size_ptr, size as u64);
                    }
                }
                status = STATUS_SUCCESS;
            }
            // NtQueryInformationFile
            0x11 => {
                let mut info_class_bytes = [0u8; 4];
                let info_class = if guest_mem.read_gva(rsp + 0x28, &mut info_class_bytes) {
                    u32::from_le_bytes(info_class_bytes)
                } else {
                    0
                };
                eprintln!("[Syscall 0x11] NtQueryInformationFile handle={:#x}, class={}", r10, info_class);
                if info_class == 5 { // FileStandardInformation
                    if r8 != 0 && r9 >= 24 {
                        let sz = self.input(r10).map(|f| f.0.len()).unwrap_or(self.target_bytes.len()) as u64;
                        Self::write_guest_u64(guest_mem, r8, sz);       // AllocationSize
                        Self::write_guest_u64(guest_mem, r8 + 8, sz);   // EndOfFile
                        Self::write_guest_u32(guest_mem, r8 + 16, 1);   // NumberOfLinks
                        Self::write_guest_u8(guest_mem, r8 + 20, 0);    // DeletePending
                        Self::write_guest_u8(guest_mem, r8 + 21, 0);    // Directory
                    }
                }
                if info_class == 14 && r8 != 0 && r9 >= 8 { // FilePositionInformation
                    let at = if r10 == OWN_FILE_HANDLE { self.own_file_position } else { self.input(r10).map(|f| f.1).unwrap_or(0) };
                    Self::write_guest_u64(guest_mem, r8, at);
                }
                if rdx != 0 {
                    Self::write_guest_u64(guest_mem, rdx, 0);
                    Self::write_guest_u64(guest_mem, rdx + 8, 24);
                }
                status = STATUS_SUCCESS;
            }
            // NtReadFile(File, Event, ApcRoutine, ApcContext, *Iosb, Buffer, Length, *ByteOffset, *Key)
            0x06 => {
                let mut stack = [0u8; 32];
                guest_mem.read_gva(rsp + 0x28, &mut stack);
                let arg = |i: usize| u64::from_le_bytes(stack[8 * i..8 * i + 8].try_into().unwrap());
                let (iosb, buffer, length, offset_at) = (arg(0), arg(1), arg(2) as u32 as usize, arg(3));
                eprintln!("[Syscall 0x06] NtReadFile handle={:#x}, buf={:#x}, len={}", r10, buffer, length);
                let mut done = 0;
                if r10 == OWN_FILE_HANDLE {
                    let mut at = [0u8; 8];
                    let given = offset_at != 0 && guest_mem.read_gva(offset_at, &mut at);
                    let start = match u64::from_le_bytes(at) {
                        v if given && v != 0xFFFF_FFFF_FFFF_FFFE => v, // -2 = the current position
                        _ => self.own_file_position,
                    }.min(self.target_bytes.len() as u64) as usize;
                    done = length.min(self.target_bytes.len() - start);
                    guest_mem.write_gva(buffer, &self.target_bytes[start..start + done]);
                    self.own_file_position = (start + done) as u64;
                }
                if let Some(f) = self.input(r10) {
                    let mut at = [0u8; 8];
                    let given = offset_at != 0 && guest_mem.read_gva(offset_at, &mut at);
                    let start = Some(u64::from_le_bytes(at)).filter(|v| given && *v != 0xFFFF_FFFF_FFFF_FFFE).unwrap_or(f.1).min(f.0.len() as u64) as usize;
                    done = length.min(f.0.len() - start);
                    guest_mem.write_gva(buffer, &f.0[start..start + done]);
                    f.1 = (start + done) as u64;
                }
                // a file the program made itself is empty; other handles read nothing, without an error
                let made = r10 > 0xf11e_0000 && r10 <= 0xf11e_0000 + self.next_virtual_file as u64;
                status = if length != 0 && done == 0 && (made || r10 == OWN_FILE_HANDLE || self.input(r10).is_some()) { STATUS_END_OF_FILE } else { STATUS_SUCCESS };
                if iosb != 0 {
                    Self::write_guest_u64(guest_mem, iosb, status as u64);
                    Self::write_guest_u64(guest_mem, iosb + 8, done as u64);
                }
            }

            // NtSetInformationFile(File, *Iosb, Buffer, Length, Class): only the read position has an effect
            0x27 => {
                let class = Self::read_guest_u32(guest_mem, rsp + 0x28);
                let mut at = [0u8; 8];
                if class == 14 && r10 == OWN_FILE_HANDLE && guest_mem.read_gva(r8, &mut at) {
                    self.own_file_position = u64::from_le_bytes(at);
                }
                if let Some(f) = self.input(r10).filter(|_| class == 14 && guest_mem.read_gva(r8, &mut at)) {
                    f.1 = u64::from_le_bytes(at);
                }
                if rdx != 0 {
                    Self::write_guest_u64(guest_mem, rdx, 0);
                    Self::write_guest_u64(guest_mem, rdx + 8, 0);
                }
                status = STATUS_SUCCESS;
            }
            // NtOpenFile, NtCreateFile

            0x33 | 0x55 => {
                let mut path_name = String::new();
                if r8 != 0 {
                    let mut obj_attr = [0u8; 48];
                    if guest_mem.read_gva(r8, &mut obj_attr) {
                        let uni_str_ptr = u64::from_le_bytes(obj_attr[16..24].try_into().unwrap());
                        if uni_str_ptr != 0 {
                            let mut uni_str = [0u8; 16];
                            if guest_mem.read_gva(uni_str_ptr, &mut uni_str) {
                                let len = u16::from_le_bytes(uni_str[0..2].try_into().unwrap()) as usize;
                                let buf_ptr = u64::from_le_bytes(uni_str[8..16].try_into().unwrap());
                                if buf_ptr != 0 && len > 0 && len < 512 {
                                    let mut name_bytes = vec![0u8; len];
                                    if guest_mem.read_gva(buf_ptr, &mut name_bytes) {
                                        path_name = String::from_utf16_lossy(
                                            &name_bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()
                                        );
                                        eprintln!("[Syscall File Probe] SSN: {:#x}, Path: '{}'", ssn, path_name);
                                    }
                                }
                            }
                        }
                    }
                }
                let lower = path_name.to_lowercase();
                if lower.contains("titanhide") {
                    status = if crate::wrong::is("titanhide") { STATUS_SUCCESS } else { STATUS_OBJECT_NAME_NOT_FOUND };
                } else if lower.contains("vcruntime140") {
                    let handle = 0xba5e0004u64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 {
                        Self::write_guest_u64(guest_mem, r9, 0);
                        Self::write_guest_u64(guest_mem, r9 + 8, 1);
                    }
                    status = STATUS_SUCCESS;
                } else if lower.contains("ucrtbase") {
                    let handle = 0xba5e0005u64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 {
                        Self::write_guest_u64(guest_mem, r9, 0);
                        Self::write_guest_u64(guest_mem, r9 + 8, 1);
                    }
                    status = STATUS_SUCCESS;
                } else if lower.contains("ole32") {
                    let handle = 0xba5e0006u64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 { Self::write_guest_u64(guest_mem, r9, 0); Self::write_guest_u64(guest_mem, r9 + 8, 1); }
                    status = STATUS_SUCCESS;
                } else if lower.contains("combase") {
                    let handle = 0xba5e0007u64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 { Self::write_guest_u64(guest_mem, r9, 0); Self::write_guest_u64(guest_mem, r9 + 8, 1); }
                    status = STATUS_SUCCESS;
                } else if lower.contains("user32") {
                    let handle = 0xba5e0008u64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 { Self::write_guest_u64(guest_mem, r9, 0); Self::write_guest_u64(guest_mem, r9 + 8, 1); }
                    status = STATUS_SUCCESS;
                } else if lower.contains("advapi32") {
                    let handle = 0xba5e0009u64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 { Self::write_guest_u64(guest_mem, r9, 0); Self::write_guest_u64(guest_mem, r9 + 8, 1); }
                    status = STATUS_SUCCESS;
                } else if lower.contains("ws2_32") {
                    let handle = 0xba5e000au64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 { Self::write_guest_u64(guest_mem, r9, 0); Self::write_guest_u64(guest_mem, r9 + 8, 1); }
                    status = STATUS_SUCCESS;
                } else if lower.contains("bcrypt") {
                    let handle = 0xba5e000bu64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 { Self::write_guest_u64(guest_mem, r9, 0); Self::write_guest_u64(guest_mem, r9 + 8, 1); }
                    status = STATUS_SUCCESS;
                } else if lower.contains("shell32") {
                    let handle = 0xba5e000cu64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 { Self::write_guest_u64(guest_mem, r9, 0); Self::write_guest_u64(guest_mem, r9 + 8, 1); }
                    status = STATUS_SUCCESS;
                } else if lower.contains("oleaut32") {
                    let handle = 0xba5e000du64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 { Self::write_guest_u64(guest_mem, r9, 0); Self::write_guest_u64(guest_mem, r9 + 8, 1); }
                    status = STATUS_SUCCESS;
                } else if lower.contains("kernelbase") {
                    let handle = 0xba5e0003u64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 {
                        Self::write_guest_u64(guest_mem, r9, 0);
                        Self::write_guest_u64(guest_mem, r9 + 8, 1);
                    }
                    status = STATUS_SUCCESS;
                } else if lower.contains("kernel32") {
                    let handle = 0xba5e0002u64;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 {
                        Self::write_guest_u64(guest_mem, r9, 0);
                        Self::write_guest_u64(guest_mem, r9 + 8, 1);
                    }
                    status = STATUS_SUCCESS;
                } else if let Some(path) = crate::x86::syscall::find_input(&path_name) {
                    let data = if path.is_file() { std::fs::read(&path).unwrap_or_default() } else { Vec::new() };
                    let handle = INPUT_FILE + self.inputs.len() as u64;
                    eprintln!("[Syscall {:#x}] '{}' -> {} from --files: {} ({} bytes), handle {:#x}", ssn, path_name,
                        if path.is_dir() { "folder" } else { "file" }, path.display(), data.len(), handle);
                    self.inputs.push((data, 0));
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 { Self::write_guest_u64(guest_mem, r9, 0); Self::write_guest_u64(guest_mem, r9 + 8, 1); }
                    status = STATUS_SUCCESS;
                } else if crate::x86::syscall::is_own_file(&path_name) {
                    let handle = OWN_FILE_HANDLE;
                    self.own_file_position = 0;
                    if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                    if r9 != 0 {
                        Self::write_guest_u64(guest_mem, r9, 0);
                        Self::write_guest_u64(guest_mem, r9 + 8, 1);
                    }
                    status = STATUS_SUCCESS;
                } else {
                    // NtCreateFile with a disposition that creates (FILE_SUPERSEDE 0, FILE_CREATE 2, FILE_OPEN_IF 3,
                    // FILE_OVERWRITE_IF 5): Windows creates the object, so answer success with a virtual handle and
                    // FILE_CREATED. Nothing is created on the host; later reads of it find an empty object.
                    let disposition = if ssn == 0x55 { Self::read_guest_u32(guest_mem, rsp + 0x40) } else { 1 };
                    let options = if ssn == 0x55 { Self::read_guest_u32(guest_mem, rsp + 0x48) } else { 0 };
                    if ssn == 0x55 && matches!(disposition, 0 | 2 | 3 | 5) && !path_name.is_empty() {
                        self.next_virtual_file += 1;
                        let handle = 0xf11e_0000u64 + self.next_virtual_file as u64;
                        if r10 != 0 { Self::write_guest_u64(guest_mem, r10, handle); }
                        if r9 != 0 {
                            Self::write_guest_u64(guest_mem, r9, 0);
                            Self::write_guest_u64(guest_mem, r9 + 8, 2); // FILE_CREATED
                        }
                        eprintln!("[Syscall 0x55] NtCreateFile('{}', disposition={}, {}) -> virtual {} {:#x} (nothing written to the host)",
                            path_name, disposition, if options & 1 != 0 { "directory" } else { "file" },
                            if options & 1 != 0 { "directory" } else { "file" }, handle);
                        status = STATUS_SUCCESS;
                    } else {
                        status = STATUS_OBJECT_NAME_NOT_FOUND;
                    }
                }
            }
            // NtQueryAttributesFile
            0x3D => {
                let mut name = String::new();
                if r10 != 0 {
                    let mut obj_attr = [0u8; 48];
                    if guest_mem.read_gva(r10, &mut obj_attr) {
                        let uni_str_ptr = u64::from_le_bytes(obj_attr[16..24].try_into().unwrap());
                        if uni_str_ptr != 0 {
                            let mut uni_str = [0u8; 16];
                            if guest_mem.read_gva(uni_str_ptr, &mut uni_str) {
                                let len = u16::from_le_bytes(uni_str[0..2].try_into().unwrap()) as usize;
                                let buf_ptr = u64::from_le_bytes(uni_str[8..16].try_into().unwrap());
                                if buf_ptr != 0 && len > 0 && len < 512 {
                                    let mut name_bytes = vec![0u8; len];
                                    if guest_mem.read_gva(buf_ptr, &mut name_bytes) {
                                        name = String::from_utf16_lossy(
                                            &name_bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()
                                        );
                                        eprintln!("[Syscall 0x3D] NtQueryAttributesFile Path: '{}'", name);
                                    }
                                }
                            }
                        }
                    }
                }
                let lower = name.to_lowercase();
                if lower.contains("titanhide") {
                    status = STATUS_OBJECT_NAME_NOT_FOUND;
                } else if let Some(attributes) = crate::x86::syscall::attributes_of(&name) {
                    if rdx != 0 {
                        Self::write_guest_u32(guest_mem, rdx + 0x20, attributes);
                    }
                    status = STATUS_SUCCESS;
                } else {
                    status = STATUS_OBJECT_NAME_NOT_FOUND;
                }
            }
            // NtCreateSection
            0x4A => {
                let mut file_handle_bytes = [0u8; 8];
                let file_handle = if guest_mem.read_gva(rsp + 0x38, &mut file_handle_bytes) {
                    u64::from_le_bytes(file_handle_bytes)
                } else {
                    0
                };
                // NtCreateSection(*Handle=r10, Access=rdx, ObjAttr=r8, *MaximumSize=r9, Protect, Attributes, File=0):
                // a pagefile-backed section (shared memory, e.g. CreateToolhelp32Snapshot's buffer) is fresh zeroed
                // memory of MaximumSize. It was answered with ntdll's file view (the default below).
                if file_handle == 0 && r9 != 0 {
                    let mut sz_b = [0u8; 8];
                    guest_mem.read_gva(r9, &mut sz_b);
                    let size = (u64::from_le_bytes(sz_b) + 0xFFF) & !0xFFF;
                    if size > 0 && size <= 0x1000_0000 {
                        self.anon_sections.push(size);
                        let h = 0xcafe_1000u64 + self.anon_sections.len() as u64;
                        if r10 != 0 { Self::write_guest_u64(guest_mem, r10, h); }
                        eprintln!("[Syscall 0x4A] NtCreateSection(pagefile-backed, size {:#x}) -> SecHandle={:#x}", size, h);
                        status = STATUS_SUCCESS;
                        return self.finish_syscall(vcpu, ssn, status, rip);
                    }
                }
                let sec_handle = match file_handle {
                    0xba5e0001 => 0xcafe0000, // target exe raw file view
                    0xba5e0002 => 0xcafe0002, // kernel32
                    0xba5e0003 => 0xcafe0003, // kernelbase
                    0xba5e0004 => 0xcafe0004, // vcruntime140
                    0xba5e0005 => 0xcafe0005, // ucrtbase
                    0xba5e0006 => 0xcafe0006, // ole32
                    0xba5e0007 => 0xcafe0007, // combase
                    0xba5e0008 => 0xcafe0008, // user32
                    0xba5e0009 => 0xcafe0009, // advapi32
                    0xba5e000a => 0xcafe000a, // ws2_32
                    0xba5e000b => 0xcafe000b, // bcrypt
                    0xba5e000c => 0xcafe000c, // shell32
                    0xba5e000d => 0xcafe000d, // oleaut32
                    _ => 0xcafe0001,          // default / ntdll
                };
                eprintln!("[Syscall 0x4A] NtCreateSection FileHandle={:#x} -> SecHandle={:#x}", file_handle, sec_handle);
                if r10 != 0 {
                    Self::write_guest_u64(guest_mem, r10, sec_handle);
                }
                status = STATUS_SUCCESS;
            }
            0x1C | 0x2A => {

                status = STATUS_SUCCESS;

            }

            // NtRaiseHardError

            0x176 => {

                let mut msg = String::new();

                if r9 != 0 {

                    let mut p1_bytes = [0u8; 8];

                    if guest_mem.read_gva(r9, &mut p1_bytes) {

                        let p1 = u64::from_le_bytes(p1_bytes);

                        if p1 != 0 {

                            let mut u_len_bytes = [0u8; 2];

                            let mut u_buf_bytes = [0u8; 8];

                            if guest_mem.read_gva(p1, &mut u_len_bytes) && guest_mem.read_gva(p1 + 8, &mut u_buf_bytes) {

                                let u_len = u16::from_le_bytes(u_len_bytes) as usize;

                                let u_buf = u64::from_le_bytes(u_buf_bytes);

                                if u_buf != 0 && u_len > 0 && u_len < 1024 {

                                    let mut text_bytes = vec![0u8; u_len];

                                    if guest_mem.read_gva(u_buf, &mut text_bytes) {

                                        let chars: Vec<u16> = text_bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();

                                        msg = String::from_utf16_lossy(&chars);

                                    }

                                }

                            }

                        }

                    }

                }

                eprintln!("\n[!!! Message box of the protector: NtRaiseHardError (0x176) !!!]");

                self.last_message = msg.clone();

                eprintln!("  Status={:#x}, Message='{}'", r10, msg);

                eprintln!("  Callstack around RSP={:#x}:", rsp);

                for i in 0..16 {

                    let mut b = [0u8; 8];

                    guest_mem.read_gva(rsp + (i * 8), &mut b);

                    eprintln!("    [+{:02x}] {:#x}", i * 8, u64::from_le_bytes(b));

                }

                eprintln!();

                status = STATUS_SUCCESS;

            }

            // NtSetInformationThread

            0x0D => {

                eprintln!("[Syscall 0x0D] NtSetInformationThread handle={:#x}, class={} ({:#x}), buf={:#x}, len={:#x}", r10, rdx, rdx, r8, r9);

                status = STATUS_SUCCESS;

            }

            // NtGetContextThread

            0xFB => {

                if rdx != 0 {

                    // Clear DR0-DR3, DR6, DR7

                    Self::write_guest_u64(guest_mem, rdx + 0x48, 0);

                    Self::write_guest_u64(guest_mem, rdx + 0x50, 0);

                    Self::write_guest_u64(guest_mem, rdx + 0x58, 0);

                    Self::write_guest_u64(guest_mem, rdx + 0x60, 0);

                    Self::write_guest_u64(guest_mem, rdx + 0x68, 0);

                    Self::write_guest_u64(guest_mem, rdx + 0x70, 0);

                }

                status = STATUS_SUCCESS;

            }

            // NtSetContextThread

            0x19B => {

                status = STATUS_SUCCESS;

            }

            // NtDelayExecution

            0x34 => {

                status = STATUS_SUCCESS;

            }

            // NtWriteFile

            0x08 => {

                if r10 == 0xefee_edec_ebea_e9e8 {

                    status = STATUS_INVALID_HANDLE;

                } else {

                    let mut stack_args = [0u8; 32];

                    if guest_mem.read_gva(rsp + 0x28, &mut stack_args) {

                        let buf_ptr = u64::from_le_bytes(stack_args[8..16].try_into().unwrap());

                        let buf_len = u32::from_le_bytes(stack_args[16..20].try_into().unwrap()) as usize;
                        let p_iosb = u64::from_le_bytes(stack_args[0..8].try_into().unwrap());

                        if p_iosb != 0 {

                            Self::write_guest_u64(guest_mem, p_iosb, 0);

                            Self::write_guest_u64(guest_mem, p_iosb + 8, buf_len as u64);

                        }


                        if buf_ptr != 0 && buf_len > 0 && buf_len < 4096 {

                            let mut out_bytes = vec![0u8; buf_len];

                            if guest_mem.read_gva(buf_ptr, &mut out_bytes) {

                                crate::x86::syscall::print(r10, &out_bytes);

                                let text = String::from_utf8_lossy(&out_bytes);

                                println!("\n=======================================================");

                                println!(">>> [APPLICATION OUTPUT CAPTURED (NtWriteFile)]: {} <<<", text.trim());

                                println!("=======================================================\n");

                            }

                        }

                    }

                    status = STATUS_SUCCESS;

                }

            }

            // NtClose

            0x0F => {

                if r10 == 0xefee_edec_ebea_e9e8 {

                    status = STATUS_INVALID_HANDLE;

                } else {

                    status = STATUS_SUCCESS;

                }

            }

            // NtTerminateProcess

            0x2C => {

                println!("[*] Guest called NtTerminateProcess (ExitStatus = {:#x})", rdx);

                self.process_terminated = true;

                status = STATUS_SUCCESS;

            }

            // NtDeviceIoControlFile to the console driver: there is no console, so the program must use its output handles

            0x07 if crate::x86::syscall::program_runs() && Self::read_guest_u32(guest_mem, rsp + 0x30) == crate::x86::syscall::CONSOLE_REQUEST => {

                status = STATUS_INVALID_HANDLE;

            }

            // NtQueryVolumeInformationFile(file, *iosb, buffer, length, FileFsDeviceInformation): GetFileType asks for the device type

            0x49 if Self::read_guest_u32(guest_mem, rsp + 0x28) == 4 && r9 >= 8 => {

                let disk = r10 == OWN_FILE_HANDLE || (r10 >= INPUT_FILE && r10 < INPUT_FILE + self.inputs.len() as u64) || (r10 >> 16 == 0xf11e);

                Self::write_guest_u64(guest_mem, r8, if disk { 0x07 } else { 0x50 }); // FILE_DEVICE_DISK, FILE_DEVICE_CONSOLE

                if rdx != 0 {

                    Self::write_guest_u64(guest_mem, rdx, 0);

                    Self::write_guest_u64(guest_mem, rdx + 8, 8);

                }

                status = STATUS_SUCCESS;

            }

            n if crate::x86::syscall::program_runs() && crate::trace_id::opens_by_name(n) => {

                eprintln!("[Syscall] {:#x} opens something by name -> not found", n);

                status = STATUS_OBJECT_NAME_NOT_FOUND;

            }

            n if crate::token::handles(n) => {

                let mut a = [r10, rdx, r8, r9, 0, 0, 0, 0];
                for (i, v) in a.iter_mut().enumerate().skip(4) {
                    let mut b = [0u8; 8];
                    guest_mem.read_gva(rsp + 8 + 8 * i as u64, &mut b);
                    *v = u64::from_le_bytes(b);
                }
                status = crate::token::handle(guest_mem, n, a, true).unwrap_or(STATUS_SUCCESS);

            }

            // before the entry point too: a protector that hears "success" has found the key of a virtual machine

            n if Some(n) == crate::trace_id::number_of("NtOpenKeyEx") => {

                status = STATUS_OBJECT_NAME_NOT_FOUND;

            }

            _ => {

                let mut ret = [0u8; 8];
                guest_mem.read_gva(rsp, &mut ret);
                let texts = crate::handlers::describe::texts_of(guest_mem, &[r10, rdx, r8, r9], true, ssn >= 0x1000);
                eprintln!("[Syscall] Unhandled SSN: {:#x} (r10={:#x} rdx={:#x} r8={:#x} r9={:#x} caller={:#x}{}) -> STATUS_SUCCESS, outputs untouched",
                    ssn, r10, rdx, r8, r9, u64::from_le_bytes(ret), if texts.is_empty() { String::new() } else { format!(", texts: {}", texts.join(" | ")) });
                if ssn >= 0x1000 && !texts.is_empty() {
                    self.last_message = texts.join(" | ");
                }

                status = STATUS_SUCCESS;

            }

        }

        self.finish_syscall(vcpu, ssn, status, rip)

    }

    /// Why a run ended before the entry point, with the last text the protector gave to a window: usually its error message.
    pub fn protector_ended(&self) -> String {
        let text = self.last_message.replace(['\r', '\n'], " ");
        if text.is_empty() { "the protector ended the process".into() } else { format!("the protector ended the process, last text for a window: {}", text) }
    }

    /// Return to the guest: status in RAX, RIP past the 2-byte trap instruction.
    fn finish_syscall(&mut self, vcpu: &crate::hypervisor::Vcpu, ssn: u32, status: u32, rip: u64) -> Result<u32, i32> {

        eprintln!("[Syscall Return] SSN: {:#x} -> status: {:#x}", ssn, status);

        let write_names = [WHvX64RegisterRax, WHvX64RegisterRip];

        let write_vals = [

            WHV_REGISTER_VALUE { Reg64: status as u64 },

            WHV_REGISTER_VALUE { Reg64: rip + 2 },

        ];

        vcpu.set_registers(&write_names, &write_vals)?;

        Ok(status)

    }

    fn write_guest_u8(mem: &mut GuestMemoryManager, gva: u64, val: u8) {

        mem.write_gva(gva, &[val]);

    }

    fn write_guest_u32(mem: &mut GuestMemoryManager, gva: u64, val: u32) {

        mem.write_gva(gva, &val.to_le_bytes());

    }

    fn write_guest_u64(mem: &mut GuestMemoryManager, gva: u64, val: u64) {

        mem.write_gva(gva, &val.to_le_bytes());

    }

    fn read_guest_u32(mem: &GuestMemoryManager, gva: u64) -> u32 {

        let mut buf = [0u8; 4];

        if mem.read_gva(gva, &mut buf) {

            u32::from_le_bytes(buf)

        } else {

            0

        }

    }

}
