use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    ReadProcessMemory, WaitForDebugEvent, ContinueDebugEvent, DebugActiveProcessStop,
    DEBUG_EVENT,
};
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, TerminateProcess,
    DEBUG_ONLY_THIS_PROCESS, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

const DBG_CONTINUE: i32 = 0x00010002;

pub struct MemoryRegion {
    pub base_address: u64,
    pub size: usize,
    pub protect: u32,
    pub data: Vec<u8>,
    /// MEMORY_BASIC_INFORMATION of the shadow region, kept so NtQueryVirtualMemory can answer truthfully
    pub alloc_base: u64,
    pub alloc_protect: u32,
    pub mem_type: u32,
}

pub struct ShadowProcess {
    pub process_handle: HANDLE,
    pub thread_handle: HANDLE,
    pub pid: u32,
}

#[repr(C)]
struct ThreadBasicInformation {
    exit_status: i32,
    teb_base_address: *mut std::ffi::c_void,
    unique_process_id: usize,
    unique_thread_id: usize,
    affinity_mask: usize,
    priority: i32,
    base_priority: i32,
}

type NtQueryInformationThreadFn = unsafe extern "system" fn(
    thread_handle: HANDLE,
    thread_information_class: u32,
    thread_information: *mut std::ffi::c_void,
    thread_information_length: u32,
    return_length: *mut u32,
) -> i32;

type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut std::ffi::c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

impl ShadowProcess {
    /// Start notepad.exe without a window and let the Windows loader finish. It is never given the sample.
    pub fn spawn_and_initialize_ldr(is_64: bool) -> Result<Self, u32> {
        let dummy_path = if is_64 {
            "C:\\Windows\\System32\\notepad.exe"
        } else {
            "C:\\Windows\\SysWOW64\\notepad.exe"
        };
        let mut wide_cmd: Vec<u16> = OsStr::new(dummy_path).encode_wide().chain(std::iter::once(0)).collect();

        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        // no window on the desktop: the helper is only a source of memory (main.rs removes this flag from the copy)
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = 0; // SW_HIDE
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        let success = unsafe {
            CreateProcessW(
                std::ptr::null(),
                wide_cmd.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DEBUG_ONLY_THIS_PROCESS,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            )
        };

        if success == 0 {
            return Err(unsafe { windows_sys::Win32::Foundation::GetLastError() });
        }

        unsafe {
            let mut evt: DEBUG_EVENT = std::mem::zeroed();
            loop {
                if WaitForDebugEvent(&mut evt, 500) == 0 {
                    break;
                }
                ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, DBG_CONTINUE);
            }
            DebugActiveProcessStop(pi.dwProcessId);
        }

        Ok(Self {
            process_handle: pi.hProcess,
            thread_handle: pi.hThread,
            pid: pi.dwProcessId,
        })
    }

    pub fn get_teb_address(&self) -> Option<u64> {
        unsafe {
            let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
            if ntdll.is_null() {
                return None;
            }
            let func_ptr = GetProcAddress(ntdll, b"NtQueryInformationThread\0".as_ptr());
            if func_ptr.is_none() {
                return None;
            }
            let nt_query_thread: NtQueryInformationThreadFn = std::mem::transmute(func_ptr);

            let mut tbi: ThreadBasicInformation = std::mem::zeroed();
            let status = nt_query_thread(
                self.thread_handle,
                0,
                &mut tbi as *mut _ as *mut std::ffi::c_void,
                std::mem::size_of::<ThreadBasicInformation>() as u32,
                std::ptr::null_mut(),
            );

            if status == 0 {
                Some(tbi.teb_base_address as u64)
            } else {
                None
            }
        }
    }

    pub fn get_wow64_peb_teb(&self) -> (Option<u64>, Option<u64>) {
        unsafe {
            let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
            if ntdll.is_null() {
                return (None, None);
            }
            let func_ptr = GetProcAddress(ntdll, b"NtQueryInformationProcess\0".as_ptr());
            if func_ptr.is_none() {
                return (None, None);
            }
            let nt_query_proc: NtQueryInformationProcessFn = std::mem::transmute(func_ptr);

            let mut peb32_ptr: u64 = 0;
            let status = nt_query_proc(
                self.process_handle,
                26, // ProcessWow64Information
                &mut peb32_ptr as *mut _ as *mut std::ffi::c_void,
                std::mem::size_of::<u64>() as u32,
                std::ptr::null_mut(),
            );

            if status != 0 || peb32_ptr == 0 {
                return (None, None);
            }

            let peb32 = peb32_ptr;
            let peb32_bytes = (peb32 as u32).to_le_bytes();

            // Scan low committed regions to locate 32-bit TEB
            let mut teb32: Option<u64> = None;
            let mut addr = 0u64;
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();

            while VirtualQueryEx(
                self.process_handle,
                addr as *const _,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            ) != 0 {
                let base = mbi.BaseAddress as u64;
                let size = mbi.RegionSize;
                if mbi.State == MEM_COMMIT && base < 0x8000_0000 && size <= 0x100000 {
                    let mut buf = vec![0u8; size];
                    let mut read = 0;
                    if ReadProcessMemory(
                        self.process_handle,
                        base as *const _,
                        buf.as_mut_ptr() as *mut _,
                        size,
                        &mut read,
                    ) != 0 && read == size {
                        for i in 0..size.saturating_sub(0x34) {
                            if buf[i + 0x30..i + 0x34] == peb32_bytes {
                                let cand = base + i as u64;
                                let self_bytes = (cand as u32).to_le_bytes();
                                if buf[i + 0x18..i + 0x1C] == self_bytes {
                                    teb32 = Some(cand);
                                    break;
                                }
                            }
                        }
                    }
                }
                if teb32.is_some() {
                    break;
                }
                addr = base + size as u64;
            }

            (Some(peb32), teb32)
        }
    }

    /// Stop all threads of the helper process, so its memory does not change while it is copied.
    pub fn suspend(&self) {
        type NtSuspendProcessFn = unsafe extern "system" fn(HANDLE) -> i32;
        unsafe {
            let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
            let status = GetProcAddress(ntdll, b"NtSuspendProcess\0".as_ptr())
                .map(|f| std::mem::transmute::<_, NtSuspendProcessFn>(f)(self.process_handle)).unwrap_or(-1);
            if status != 0 {
                eprintln!("[-] The helper process could not be frozen ({:#x}): its memory is copied while it runs", status);
            }
        }
    }

    pub fn read_committed_regions(&self) -> Vec<MemoryRegion> {
        let mut regions = Vec::new();
        let mut address = 0u64;

        loop {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let result = unsafe {
                VirtualQueryEx(
                    self.process_handle,
                    address as *const _,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };

            if result == 0 {
                break;
            }

            let base = mbi.BaseAddress as u64;
            let size = mbi.RegionSize;

            if mbi.State == MEM_COMMIT && size > 0 {
                let mut buffer = vec![0u8; size];
                let mut bytes_read = 0usize;
                let ok = unsafe {
                    ReadProcessMemory(
                        self.process_handle,
                        base as *const _,
                        buffer.as_mut_ptr() as *mut _,
                        size,
                        &mut bytes_read,
                    )
                };

                if ok != 0 && bytes_read > 0 {
                    buffer.truncate(bytes_read);
                    regions.push(MemoryRegion {
                        base_address: base,
                        size: bytes_read,
                        protect: mbi.Protect,
                        data: buffer,
                        alloc_base: mbi.AllocationBase as u64,
                        alloc_protect: mbi.AllocationProtect,
                        mem_type: mbi.Type,
                    });
                }
            }

            let next = base.saturating_add(size as u64);
            if next <= address || next >= 0x7FFF_FFFF_0000 {
                break;
            }
            address = next;
        }

        regions
    }
}

impl Drop for ShadowProcess {
    fn drop(&mut self) {
        if !self.process_handle.is_null() {
            unsafe {
                TerminateProcess(self.process_handle, 0);
                CloseHandle(self.thread_handle);
                CloseHandle(self.process_handle);
            }
        }
    }
}
