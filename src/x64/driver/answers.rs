//! Answers for the kernel functions a driver calls.
//!
//! `RUNS_ITSELF` lists functions that only compute something or work on memory the driver has passed. Their real code
//! runs in the guest. All others are answered here. Files and registry keys of the real system are never opened, apart
//! from the kernel files listed in `system_file`, which are only read.

use std::rc::Rc;

use crate::x64::driver::kernel::{ansi, d, q, unicode, w, Callback, Kernel, Notify, Object, Work, OTHER_PID, OTHER_TID, PARENT_PID};
use crate::hypervisor::GuestMemoryManager;

const SUCCESS: u64 = 0;
const TIMEOUT: u64 = 0x102;
const NO_MORE_ENTRIES: u64 = 0x8000_001A;
const NOT_IMPLEMENTED: u64 = 0xC000_0002;
const INVALID_INFO_CLASS: u64 = 0xC000_0003;
const LENGTH_MISMATCH: u64 = 0xC000_0004;
const INVALID_HANDLE: u64 = 0xC000_0008;
const INVALID_PARAMETER: u64 = 0xC000_000D;
const END_OF_FILE: u64 = 0xC000_0011;
const TOO_SMALL: u64 = 0xC000_0023;
const NAME_NOT_FOUND: u64 = 0xC000_0034;
const NO_MEMORY: u64 = 0xC000_009A;
const NOT_FOUND: u64 = 0xC000_0225;

/// A function that waits this often without ever ending is stopped, the next one gets its turn.
pub const MAX_WAITS: u32 = 50;

const RUNS_ITSELF: &[&str] = &[
    "memcpy", "memmove", "memset", "memcmp", "memcpy_s", "memmove_s", "RtlCompareMemory", "RtlZeroMemory", "RtlFillMemory", "RtlCopyMemory",
    "strlen", "strnlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat", "strncat", "strchr", "strrchr", "strstr", "strcpy_s", "strncpy_s",
    "strcat_s", "strncat_s", "_stricmp", "_strnicmp", "_strlwr", "_strupr", "wcslen", "wcsnlen", "wcscmp", "wcsncmp", "wcscpy", "wcsncpy", "wcscat", "wcsncat",
    "wcschr", "wcsrchr", "wcsstr", "wcscpy_s", "wcsncpy_s", "wcscat_s", "wcsncat_s", "_wcsicmp", "_wcsnicmp", "_wcslwr", "_wcsupr", "atoi", "atol", "_atoi64",
    "_wtoi", "_wtol", "strtoul", "strtol", "wcstoul", "tolower", "toupper", "towlower", "towupper", "isdigit", "isspace", "isxdigit", "qsort", "bsearch",
    "sprintf", "sprintf_s", "swprintf", "swprintf_s", "vsprintf_s", "vswprintf_s", "_snprintf", "_snprintf_s", "_snwprintf", "_snwprintf_s",
    "_vsnprintf", "_vsnprintf_s", "_vsnwprintf", "_vsnwprintf_s", "_itoa", "_itoa_s", "_itow", "_itow_s", "_i64toa_s", "_ui64toa_s", "_ultow_s",
    "RtlInitUnicodeString", "RtlInitUnicodeStringEx", "RtlInitAnsiString", "RtlInitAnsiStringEx", "RtlInitString", "RtlCompareUnicodeString",
    "RtlCompareUnicodeStrings", "RtlEqualUnicodeString", "RtlCompareString", "RtlEqualString", "RtlPrefixUnicodeString", "RtlPrefixString",
    "RtlSuffixUnicodeString", "RtlFindUnicodeSubstring", "RtlCopyUnicodeString", "RtlCopyString", "RtlAppendUnicodeToString",
    "RtlAppendUnicodeStringToString", "RtlUpcaseUnicodeChar", "RtlDowncaseUnicodeChar", "RtlUpperChar", "RtlHashUnicodeString",
    "RtlUnicodeStringToInteger", "RtlImageNtHeader", "RtlImageNtHeaderEx", "RtlImageDirectoryEntryToData", "RtlFindExportedRoutineByName",
    "RtlTimeToTimeFields", "RtlTimeFieldsToTime", "RtlTimeToSecondsSince1970", "RtlSecondsSince1970ToTime",
    "RtlInitializeBitMap", "RtlSetBits", "RtlClearBits", "RtlSetBit", "RtlClearBit", "RtlTestBit", "RtlClearAllBits", "RtlSetAllBits",
    "RtlCreateSecurityDescriptor", "RtlSetDaclSecurityDescriptor", "RtlLengthSid", "RtlLengthRequiredSid", "RtlInitializeSid", "RtlSubAuthoritySid",
    "RtlEqualSid", "RtlValidSid", "RtlCreateAcl", "RtlAddAccessAllowedAce", "RtlInitializeGenericTableAvl", "RtlInitializeGenericTable",
    "RtlNumberGenericTableElementsAvl", "RtlNumberGenericTableElements", "RtlIsGenericTableEmptyAvl", "RtlIsGenericTableEmpty",
    "RtlGetElementGenericTableAvl", "RtlLookupElementGenericTableAvl",
    "InitializeSListHead", "ExpInterlockedPushEntrySList", "ExpInterlockedPopEntrySList", "ExpInterlockedFlushSList", "ExQueryDepthSList",
    "ExInterlockedInsertTailList", "ExInterlockedInsertHeadList", "ExInterlockedRemoveHeadList",
    "KeInitializeEvent", "KeInitializeMutex", "KeInitializeMutant", "KeInitializeSemaphore", "KeInitializeTimer", "KeInitializeTimerEx",
    "KeInitializeSpinLock", "KeInitializeDpc", "KeInitializeThreadedDpc", "KeInitializeApc", "KeClearEvent", "KeReadStateEvent",
    "KeAcquireSpinLockRaiseToDpc", "KeAcquireSpinLockAtDpcLevel", "KeReleaseSpinLock", "KeReleaseSpinLockFromDpcLevel", "KeGetCurrentIrql",
    "KfRaiseIrql", "KeRaiseIrqlToDpcLevel", "PsGetProcessId", "PsGetThreadId", "PsGetThreadProcessId", "PsGetProcessImageFileName",
    "PsGetProcessPeb", "PsGetProcessWow64Process", "PsGetProcessCreateTimeQuadPart", "PsGetProcessInheritedFromUniqueProcessId",
    "PsGetProcessSectionBaseAddress", "PsGetProcessDebugPort", "PsGetProcessExitStatus", "IoGetTopLevelIrp", "IoSetTopLevelIrp",
    "__chkstk", "__C_specific_handler",
];

pub struct Call<'a> {
    pub name: &'a str,
    pub args: [u64; 4],
    pub rsp: u64,
}

impl Call<'_> {
    /// Argument by position, the first is 0.
    pub fn arg(&self, mem: &GuestMemoryManager, i: usize) -> u64 {
        if i < 4 { self.args[i] } else { q(mem, self.rsp + 8 + i as u64 * 8) }
    }
}

pub enum Answer {
    /// Return to the driver with this value.
    Value(u64),
    /// The real code of the function runs.
    Real,
    /// The function the driver runs in does not go on.
    End(&'static str),
    /// Nothing is known about this function. It returns 0.
    Unknown,
}
use Answer::{End, Value};

/// How many arguments to show in the log.
pub fn argument_count(name: &str) -> usize {
    match name {
        "ZwClose" | "ObfDereferenceObject" | "ObfReferenceObject" | "ExFreePool" | "MmGetSystemRoutineAddress" | "MmIsAddressValid"
            | "PsSetLoadImageNotifyRoutine" | "PsSetCreateThreadNotifyRoutine" | "PsGetProcessId" | "MmGetPhysicalAddress" | "wcslen" | "strlen" => 1,
        "ExFreePoolWithTag" | "FltGetRoutineAddress" | "IoCreateSymbolicLink" | "ObRegisterCallbacks" | "PsSetCreateProcessNotifyRoutineEx"
            | "PsSetCreateProcessNotifyRoutine" | "PsLookupProcessByProcessId" | "PsLookupThreadByThreadId" | "RtlPcToFileHeader" => 2,
        "ExAllocatePool2" | "ExAllocatePoolWithTag" | "ZwOpenKey" | "KeDelayExecutionThread" | "FltRegisterFilter" => 3,
        "IoCreateDevice" | "PsCreateSystemThread" | "ObReferenceObjectByHandle" | "CmRegisterCallbackEx" => 7,
        "ZwOpenFile" | "ZwQueryValueKey" => 6,
        "ZwCreateSection" | "ZwMapViewOfSection" => 7,
        "KeWaitForSingleObject" => 5,
        "ZwCreateFile" => 11,
        "ZwReadFile" | "ZwWriteFile" => 9,
        _ => 4,
    }
}

/// Driver call log only: for a file function, a short note that names the path the driver asked for. It reads the same
/// OBJECT_ATTRIBUTES the answer uses, so the Length field and whether the name is printable do not matter. For a read or
/// a write it shows the path the handle was opened with, when that is known. None for any other function.
pub fn file_note(name: &str, k: &Kernel, mem: &GuestMemoryManager, call: &Call) -> Option<String> {
    // Zw and Nt are the same for a driver, as in `answer`
    let name = name.strip_prefix("Zw").map(|n| format!("Nt{}", n)).unwrap_or_else(|| name.to_string());
    let (path, raw) = match name.as_str() {
        // the third argument is a POBJECT_ATTRIBUTES; its ObjectName (+0x10) is the UNICODE_STRING with the path
        "NtOpenFile" | "NtCreateFile" | "IoCreateFile" | "IoCreateFileEx" =>
            (unicode(mem, q(mem, call.args[2] + 0x10)), object_name_raw(mem, call.args[2])),
        // the file is named by its handle, the first argument; show the path it was opened with, if it is still known
        "NtReadFile" | "NtWriteFile" => match k.handles.get(&(call.args[0] & 0xFFFF_FFFF)) {
            Some(Object::File { path, .. }) => (path.clone(), Vec::new()),
            _ => return None,
        },
        _ => return None,
    };
    let mut note = format!("file L\"{}\"", escape_path(&path));
    // a scrambled path can consist of valid Unicode characters. The log then shows those and not the exact bytes, so for any non-ASCII path add the raw ObjectName bytes in hex, losslessly.
    let printable = path.chars().all(|c| (0x20..=0x7e).contains(&(c as u32)));
    if !printable && !raw.is_empty() {
        note.push_str(" raw=");
        for byte in &raw { note.push_str(&format!("{:02x}", byte)); }
    }
    Some(note)
}

/// Raw bytes of the ObjectName buffer of an OBJECT_ATTRIBUTES, for a file open. `oa_ptr` is the POBJECT_ATTRIBUTES, its
/// ObjectName (a PUNICODE_STRING) is at +0x10. The UNICODE_STRING is Length (u16 bytes) at +0, MaximumLength at +2,
/// Buffer (u64) at +8. Empty on any null pointer, zero length or read failure. The read is capped so a garbage Length
/// cannot over-read.
fn object_name_raw(mem: &GuestMemoryManager, oa_ptr: u64) -> Vec<u8> {
    if oa_ptr == 0 { return Vec::new(); }
    let name_ptr = q(mem, oa_ptr + 0x10);
    if name_ptr == 0 { return Vec::new(); }
    let length = (w(mem, name_ptr) as usize).min(0x400);
    let buffer = q(mem, name_ptr + 8);
    if length == 0 || buffer == 0 { return Vec::new(); }
    let mut buf = vec![0u8; length];
    if mem.read_gva(buffer, &mut buf) { buf } else { Vec::new() }
}

/// Keeps the printable characters of a path and turns every other one into `\xNN` (or `\u{NNNN}`), so a non-printable
/// or partly-garbage name still prints in full and is never dropped. U+FFFD marks bytes that were not valid UTF-16.
fn escape_path(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c == '\u{FFFD}' || c.is_control() {
            let n = c as u32;
            if n <= 0xFF { out.push_str(&format!("\\x{:02x}", n)); } else { out.push_str(&format!("\\u{{{:04x}}}", n)); }
        } else {
            out.push(c);
        }
    }
    out
}

fn put(mem: &mut GuestMemoryManager, at: u64, value: u64) {
    if at != 0 { mem.write_gva(at, &value.to_le_bytes()); }
}

fn put32(mem: &mut GuestMemoryManager, at: u64, value: u32) {
    if at != 0 { mem.write_gva(at, &value.to_le_bytes()); }
}

pub fn answer(k: &mut Kernel, mem: &mut GuestMemoryManager, call: &Call) -> Answer {
    if RUNS_ITSELF.contains(&call.name) {
        return Answer::Real;
    }
    let [a, b, c, e] = call.args;
    // Nt and Zw are the same for a driver
    let name = call.name.strip_prefix("Zw").map(|n| format!("Nt{}", n)).unwrap_or_else(|| call.name.to_string());
    Value(match name.as_str() {
        // --- memory
        "ExAllocatePool" | "ExAllocatePoolWithTag" | "ExAllocatePoolWithQuotaTag" | "ExAllocatePool2" | "ExAllocatePool3"
            | "ExAllocatePoolWithTagPriority" => k.allocate(mem, b),
        "MmAllocateNonCachedMemory" | "MmAllocateContiguousMemory" | "MmAllocateContiguousMemorySpecifyCache" => k.allocate(mem, a.max(0x1000)),
        "MmAllocateMappingAddress" => 0,
        "ExFreePool" | "ExFreePoolWithTag" | "ExFreePool2" | "MmFreeNonCachedMemory" | "MmFreeContiguousMemory"
            | "MmFreeContiguousMemorySpecifyCache" => {
            k.release(a);
            0
        }
        "MmIsAddressValid" | "MmIsNonPagedSystemAddressValid" => mem.translate_gva(a).is_some() as u64,
        "MmGetPhysicalAddress" => mem.translate_gva(a).unwrap_or(0),
        "MmMapIoSpace" | "MmMapIoSpaceEx" => k.view(mem, a, b),
        "MmUnmapIoSpace" => 0,
        "MmCopyMemory" => {
            // the source is a value of 8 bytes, physical with flag 1
            let source = if e & 1 != 0 { k.view(mem, b, c) } else { b };
            let done = copy(mem, a, source, c);
            put(mem, call.arg(mem, 4), if done { c } else { 0 });
            if done { SUCCESS } else { INVALID_PARAMETER }
        }
        "MmCopyVirtualMemory" => {
            // process, address, process, address, size, mode, copied
            let n = call.arg(mem, 4);
            let done = copy(mem, e, b, n);
            put(mem, call.arg(mem, 6), if done { n } else { 0 });
            if done { SUCCESS } else { 0x8000_000D }
        }
        "ProbeForRead" | "ProbeForWrite" => 0,
        "IoAllocateMdl" => {
            let m = k.allocate(mem, 0x30 + 8 * ((b & 0xFFF_FFFF) / 0x1000 + 2));
            mem.write_gva(m + 8, &0x38u16.to_le_bytes());
            for (at, v) in [(0x10, k.process), (0x18, a), (0x20, a & !0xFFF)] { put(mem, m + at, v); }
            put32(mem, m + 0x28, b as u32);
            put32(mem, m + 0x2C, (a & 0xFFF) as u32);
            m
        }
        "MmBuildMdlForNonPagedPool" | "MmProbeAndLockPages" | "MmMapLockedPages" | "MmMapLockedPagesSpecifyCache" => {
            let start = q(mem, a + 0x20);
            let at = start + d(mem, a + 0x2C) as u64;
            for i in 0..((at & 0xFFF) + d(mem, a + 0x28) as u64 + 0xFFF) >> 12 {
                let page = mem.translate_gva(start + (i << 12)).unwrap_or(0) >> 12;
                put(mem, a + 0x30 + i * 8, page);
            }
            let flags = w(mem, a + 0xA) | 7; // mapped, locked
            mem.write_gva(a + 0xA, &flags.to_le_bytes());
            put(mem, a + 0x18, at);
            at
        }
        "IoFreeMdl" => {
            k.release(a);
            0
        }
        "MmUnmapLockedPages" | "MmUnlockPages" | "MmProtectMdlSystemAddress" | "MmLockPagableDataSection" | "MmUnlockPagableImageSection"
            | "MmPageEntireDriver" | "MmResetDriverPaging" => 0,

        // --- finding functions and modules
        "MmGetSystemRoutineAddress" => {
            let n = unicode(mem, a);
            k.modules.iter().filter(|m| ["ntoskrnl.exe", "hal.dll"].contains(&m.name.to_lowercase().as_str())).find_map(|m| m.by_name.get(&n).copied()).unwrap_or(0)
        }
        "FltGetRoutineAddress" => k.export(&ansi(mem, a)).unwrap_or(0),
        "RtlPcToFileHeader" => {
            let base = if k.in_driver(a) { k.driver.0 } else { k.module_at(a).map(|m| m.base).unwrap_or(0) };
            put(mem, b, base);
            base
        }
        "NtQuerySystemInformation" => system_information(k, mem, a as u32, b, c, e),
        "RtlGetVersion" => {
            let build = Kernel::build(mem);
            for (i, v) in [10, 0, build, 2].into_iter().enumerate() { put32(mem, a + 4 + i as u64 * 4, v); }
            if d(mem, a) >= 0x11C {
                mem.write_gva(a + 0x14, &[0; 0x108]);
                mem.write_gva(a + 0x11A, &[1]); // workstation
            }
            SUCCESS
        }
        "PsGetVersion" => {
            for (at, v) in [(a, 10), (b, 0), (c, Kernel::build(mem))] { put32(mem, at, v); }
            1
        }
        "RtlLookupFunctionEntry" => 0,

        // --- processor, thread, process
        "PsGetCurrentProcess" | "IoGetCurrentProcess" => k.current.map_or(k.process, |c| c.0),
        // the process a thread belongs to, as written in the thread (ApcState.Process)
        "PsGetThreadProcess" | "IoThreadToProcess" => match q(mem, a + 0x220) { 0 => k.process, p => p },
        "KeGetCurrentThread" | "PsGetCurrentThread" => k.thread,
        "PsGetCurrentProcessId" | "PsGetCurrentThreadProcessId" => k.current.map_or(4, |c| c.1),
        "PsGetCurrentThreadId" => 0x64,
        "PsIsSystemThread" => 1,
        "ExGetPreviousMode" | "KeAreApcsDisabled" | "KeAreAllApcsDisabled" | "PsIsProcessBeingDebugged" | "PsGetProcessSessionId"
            | "PsGetProcessSessionIdEx" | "PsIsProtectedProcess" | "PsIsProtectedProcessLight" | "PsIsThreadTerminating" => 0,
        "PsLookupProcessByProcessId" if a == 4 => {
            put(mem, b, k.process);
            SUCCESS
        }
        "PsLookupProcessByProcessId" if a == OTHER_PID && k.other.is_some() => {
            put(mem, b, k.other.unwrap().0);
            SUCCESS
        }
        "PsLookupProcessByProcessId" if a == PARENT_PID && k.parent.is_some() => {
            put(mem, b, k.parent.unwrap().0);
            SUCCESS
        }
        "PsLookupThreadByThreadId" if a == OTHER_TID && k.other.is_some() => {
            put(mem, b, k.other.unwrap().1);
            SUCCESS
        }
        "PsLookupProcessByProcessId" | "PsLookupThreadByThreadId" => 0xC000_000B, // no such process
        "KeQueryActiveProcessorCount" | "KeQueryActiveProcessorCountEx" | "KeQueryMaximumProcessorCount" | "KeQueryMaximumProcessorCountEx"
            | "KeQueryActiveProcessors" => 1,
        "KeGetCurrentProcessorNumberEx" => {
            put32(mem, a, 0);
            0
        }
        "KeSetSystemAffinityThreadEx" => 1,
        "IoGetStackLimits" => {
            use crate::x64::driver::layout::{STACK_SIZE, STACK_TOP};
            put(mem, a, STACK_TOP - STACK_SIZE);
            put(mem, b, STACK_TOP);
            0
        }
        "IoGetRemainingStackSize" => call.rsp & 0xFFFF,
        "KeStackAttachProcess" | "KeUnstackDetachProcess" | "KeEnterCriticalRegion" | "KeLeaveCriticalRegion" | "KeEnterGuardedRegion"
            | "KeLeaveGuardedRegion" => 0,

        // --- waiting and time
        // a mutex (type 2) is always free, because only one function runs at a time
        "KeWaitForMutexObject" => SUCCESS,
        "KeWaitForSingleObject" if w(mem, a) & 0x7F == 2 => SUCCESS,
        "KeWaitForSingleObject" | "KeWaitForMultipleObjects" | "KeDelayExecutionThread" => {
            k.waits += 1;
            if k.waits > MAX_WAITS {
                return End("it waits again and again");
            }
            let limit = match name.as_str() {
                "KeDelayExecutionThread" => c,
                "KeWaitForSingleObject" => call.arg(mem, 4),
                _ => call.arg(mem, 6),
            };
            // the clock goes on by the time it would have waited
            let ticks = if limit != 0 { (q(mem, limit) as i64).wrapping_neg().clamp(0, 600_000_000) as u64 } else { 0 };
            k.time += ticks + 10;
            if name != "KeDelayExecutionThread" && ticks != 0 { TIMEOUT } else { SUCCESS }
        }
        "KeSetEvent" | "KeResetEvent" => {
            let before = d(mem, a + 4);
            put32(mem, a + 4, (name == "KeSetEvent") as u32);
            before as u64
        }
        "KeReleaseMutex" | "KeReleaseSemaphore" | "ExReleaseFastMutex" | "ExAcquireFastMutex" | "ExAcquireFastMutexUnsafe" | "ExReleaseFastMutexUnsafe"
            | "KeAcquireGuardedMutex" | "KeReleaseGuardedMutex" | "ExReleaseResourceLite" | "ExInitializeResourceLite" | "ExDeleteResourceLite"
            | "ExAcquirePushLockExclusiveEx" | "ExReleasePushLockExclusiveEx" | "ExAcquirePushLockSharedEx" | "ExReleasePushLockSharedEx" => 0,
        "ExAcquireResourceExclusiveLite" | "ExAcquireResourceSharedLite" | "ExTryToAcquireFastMutex" => 1,
        "KeQuerySystemTime" | "KeQuerySystemTimePrecise" => {
            k.time += 100;
            put(mem, a, k.time);
            0
        }
        "KeQueryInterruptTime" | "KeQueryUnbiasedInterruptTime" => {
            k.time += 100;
            k.time & 0xFF_FFFF_FFFF
        }
        "KeQueryPerformanceCounter" => {
            k.time += 10;
            put(mem, a, 10_000_000);
            k.time & 0xFFFF_FFFF_FFFF
        }
        "KeQueryTimeIncrement" => 156_250,
        "ExSystemTimeToLocalTime" => {
            let t = q(mem, a);
            put(mem, b, t);
            0
        }
        "RtlRandomEx" | "RtlRandom" => {
            k.seed = k.seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (k.seed >> 1) as u64
        }

        // --- threads and work items: they run after DriverEntry
        "PsCreateSystemThread" | "PsCreateSystemThreadEx" | "IoCreateSystemThread" => {
            let start = if name == "IoCreateSystemThread" { [call.arg(mem, 6), call.arg(mem, 7)] } else { [call.arg(mem, 5), call.arg(mem, 6)] };
            let h = k.handle(Object::Thread);
            put(mem, if name == "IoCreateSystemThread" { b } else { a }, h);
            later(k, "system thread", start[0], [start[1], 0, 0, 0]);
            SUCCESS
        }
        "PsTerminateSystemThread" => return End("the thread has ended itself"),
        "IoAllocateWorkItem" => k.allocate(mem, 0x60),
        "IoQueueWorkItem" => {
            later(k, "work item", b, [q(mem, a), e, 0, 0]);
            0
        }
        "ExQueueWorkItem" => {
            later(k, "work item", q(mem, a + 0x10), [q(mem, a + 0x18), 0, 0, 0]);
            0
        }
        "KeSetTimer" | "KeSetTimerEx" => {
            let dpc = if name == "KeSetTimer" { c } else { e };
            if dpc != 0 {
                later(k, "timer", q(mem, dpc + 0x18), [dpc, q(mem, dpc + 0x20), 0, 0]);
            }
            0
        }
        "KeInsertQueueDpc" => {
            later(k, "DPC", q(mem, a + 0x18), [a, q(mem, a + 0x20), b, c]);
            1
        }
        "IoFreeWorkItem" | "KeCancelTimer" | "KeFlushQueuedDpcs" => 0,

        // --- objects and handles
        "ObReferenceObjectByHandle" => {
            let o = match k.object(a) {
                Some(Object::Thread) => k.thread,
                Some(Object::Process) => k.process,
                Some(o) => {
                    let path = if let Object::File { path, .. } = o { Some(path.clone()) } else { None };
                    let at = k.allocate(mem, 0x100);
                    if let Some(p) = path {
                        mem.write_gva(at, &5u16.to_le_bytes()); // type of a file object
                        k.file_objects.insert(at, p);
                    }
                    at
                }
                None if a == u64::MAX => k.process,
                None if a == u64::MAX - 1 => k.thread,
                None => return Value(INVALID_HANDLE),
            };
            put(mem, call.arg(mem, 4), o);
            SUCCESS
        }
        "ObOpenObjectByPointer" => {
            let o = if a == k.process { Object::Process } else if a == k.thread { Object::Thread } else { Object::Other };
            let h = k.handle(o);
            put(mem, call.arg(mem, 6), h);
            SUCCESS
        }
        "IoQueryFileDosDeviceName" => {
            let Some(path) = k.file_objects.get(&a).cloned() else { return Value(INVALID_PARAMETER) };
            let path = path.replace("\\SystemRoot", crate::system::windows_dir()).replace("\\??\\", "");
            let text = k.unicode_string(mem, &path);
            let at = k.data(mem, &text);
            put(mem, b, at);
            SUCCESS
        }
        "ObfReferenceObject" | "ObfDereferenceObject" | "ObReferenceObjectByPointer" | "ObDereferenceObjectDeferDelete" => 0,
        "ObReferenceObjectByName" | "IoGetDeviceObjectPointer" => NAME_NOT_FOUND,
        "NtClose" | "ObCloseHandle" => if k.handles.remove(&(a & 0xFFFF_FFFF)).is_some() { SUCCESS } else { INVALID_HANDLE },

        // --- devices
        "IoCreateDevice" | "IoCreateDeviceSecure" => {
            let device = k.allocate(mem, 0x150 + (b & 0xFFFF));
            mem.write_gva(device, &0x0150_0003u32.to_le_bytes());
            for (at, v) in [(8, a), (0x10, q(mem, a + 8)), (0x40, if b != 0 { device + 0x150 } else { 0 })] { put(mem, device + at, v); }
            put32(mem, device + 0x30, 0x80); // still being set up
            put32(mem, device + 0x48, e as u32);
            mem.write_gva(device + 0x4C, &[1]);
            put(mem, a + 8, device);
            put(mem, call.arg(mem, if name == "IoCreateDevice" { 6 } else { 8 }), device);
            k.devices.push(device);
            k.registered.push(format!("device {}", if c != 0 { unicode(mem, c) } else { "without a name".into() }));
            SUCCESS
        }
        "IoCreateSymbolicLink" => {
            k.registered.push(format!("symbolic link {} -> {}", unicode(mem, a), unicode(mem, b)));
            SUCCESS
        }
        "IoDeleteDevice" | "IoDeleteSymbolicLink" | "IofCompleteRequest" => 0,
        "IoRegisterShutdownNotification" => {
            k.registered.push("shutdown notification".into());
            SUCCESS
        }

        // --- callbacks
        "PsSetCreateProcessNotifyRoutine" | "PsSetCreateProcessNotifyRoutineEx" | "PsSetCreateProcessNotifyRoutineEx2" => {
            let (f, remove) = if name.ends_with('2') { (b, c) } else { (a, b) };
            if remove & 0xFF == 0 { notify(k, "start and end of every process", f, Notify::Process { ex: name != "PsSetCreateProcessNotifyRoutine" }); }
            SUCCESS
        }
        "PsSetCreateThreadNotifyRoutine" | "PsSetCreateThreadNotifyRoutineEx" => {
            notify(k, "start and end of every thread", if name.ends_with("Ex") { b } else { a }, Notify::Thread);
            SUCCESS
        }
        "PsSetLoadImageNotifyRoutine" | "PsSetLoadImageNotifyRoutineEx" => {
            notify(k, "every loaded EXE, DLL and driver", a, Notify::Image);
            SUCCESS
        }
        "ObRegisterCallbacks" => {
            let altitude = unicode(mem, a + 8);
            let context = q(mem, a + 0x18);
            for i in 0..w(mem, a + 2).min(8) as u64 {
                let o = q(mem, a + 0x20) + i * 0x20;
                // ObjectType is a pointer to the type variable: POBJECT_TYPE *
                let kind = match q(mem, o) {
                    p if Some(p) == k.export("PsProcessType") => "process",
                    p if Some(p) == k.export("PsThreadType") => "thread",
                    _ => "other object",
                };
                for (when, at) in [("before", 0x10), ("after", 0x18)] {
                    let f = q(mem, o + at);
                    if f == 0 { continue; }
                    let text = format!("{} a {} handle is opened (altitude {})", when, kind, altitude);
                    if kind == "other object" { callback(k, &text, f); } else { notify(k, &text, f, Notify::Handle { after: when == "after", thread: kind == "thread", context }); }
                }
            }
            let h = k.allocate(mem, 0x40);
            put(mem, b, h);
            SUCCESS
        }
        "CmRegisterCallback" | "CmRegisterCallbackEx" => {
            callback(k, "every registry access", a);
            put(mem, if name.ends_with("Ex") { call.arg(mem, 4) } else { c }, 0x1D0_0000_0001);
            SUCCESS
        }
        "FltRegisterFilter" => {
            let f = k.allocate(mem, 0x200);
            put(mem, c, f);
            let mut o = q(mem, b + 0x10);
            for _ in 0..64 {
                let mut major = [0u8; 1];
                if o == 0 || !mem.read_gva(o, &mut major) || major[0] == 0x80 { break; }
                for (when, at) in [("before", 8), ("after", 0x10)] {
                    let f = q(mem, o + at);
                    if f != 0 { callback(k, &format!("{} file request {}", when, file_request(major[0])), f); }
                }
                o += 0x20;
            }
            SUCCESS
        }
        "FltStartFiltering" => {
            k.registered.push("the file filter was started".into());
            SUCCESS
        }
        "FltCreateCommunicationPort" => {
            let h = k.handle(Object::Other);
            put(mem, b, h);
            let port = if c != 0 { unicode(mem, q(mem, c + 0x10)) } else { String::new() };
            k.registered.push(format!("communication port {}", port));
            SUCCESS
        }
        "FltBuildDefaultSecurityDescriptor" => {
            let s = k.allocate(mem, 0x40);
            put(mem, a, s);
            SUCCESS
        }
        "KeRegisterBugCheckReasonCallback" | "KeRegisterBugCheckCallback" => {
            callback(k, "a blue screen", b);
            1
        }
        "ObUnRegisterCallbacks" | "CmUnRegisterCallback" | "PsRemoveCreateThreadNotifyRoutine" | "PsRemoveLoadImageNotifyRoutine"
            | "FltUnregisterFilter" | "FltFreeSecurityDescriptor" | "FltCloseCommunicationPort" | "KeDeregisterBugCheckReasonCallback" => 0,

        // --- registry: only the driver's own service key exists
        "NtOpenKey" | "NtCreateKey" | "NtOpenKeyEx" => {
            let path = unicode(mem, q(mem, c + 0x10));
            let own = unicode(mem, k.registry_path).to_lowercase();
            if !path.to_lowercase().replace("controlset001", "currentcontrolset").starts_with(&own) && name != "NtCreateKey" {
                return Value(NAME_NOT_FOUND);
            }
            let h = k.handle(Object::Key);
            put(mem, a, h);
            SUCCESS
        }
        "NtQueryValueKey" => {
            let service = k.driver_name.clone();
            match unicode(mem, b).to_lowercase().as_str() {
                "imagepath" => {
                    let text: Vec<u8> = format!("\\SystemRoot\\System32\\drivers\\{}\0", service).encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
                    key_value(mem, c as u32, e, call.arg(mem, 4), call.arg(mem, 5), 2, &text)
                }
                "type" => key_value(mem, c as u32, e, call.arg(mem, 4), call.arg(mem, 5), 4, &1u32.to_le_bytes()),
                "start" => key_value(mem, c as u32, e, call.arg(mem, 4), call.arg(mem, 5), 4, &3u32.to_le_bytes()),
                _ => NAME_NOT_FOUND,
            }
        }
        "NtSetValueKey" | "NtDeleteKey" | "NtDeleteValueKey" | "NtFlushKey" => SUCCESS,
        "NtEnumerateKey" | "NtEnumerateValueKey" => NO_MORE_ENTRIES,

        // --- files: the driver itself and a few kernel files, read only
        "NtOpenFile" | "NtCreateFile" | "IoCreateFile" | "IoCreateFileEx" => {
            let path = unicode(mem, q(mem, c + 0x10));
            let Some(data) = system_file(k, &path) else { return Value(NAME_NOT_FOUND) };
            let h = k.handle(Object::File { data, position: 0, path });
            put(mem, a, h);
            put(mem, e, SUCCESS);
            put(mem, e + 8, 1); // opened
            SUCCESS
        }
        "NtReadFile" => {
            // handle, event, routine, context, status block, buffer, length, offset
            let (status, buffer, length, offset) = (call.arg(mem, 4), call.arg(mem, 5), call.arg(mem, 6) as u32 as u64, call.arg(mem, 7));
            let wanted = if offset != 0 { Some(q(mem, offset)).filter(|o| *o >> 63 == 0) } else { None };
            let Some(Object::File { data, position, .. }) = k.object(a) else { return Value(INVALID_HANDLE) };
            let from = wanted.unwrap_or(*position).min(data.len() as u64);
            let part = &data[from as usize..(from + length).min(data.len() as u64) as usize];
            *position = from + part.len() as u64;
            let ok = mem.write_gva(buffer, part);
            let result = if !ok { 0xC000_0005 } else if part.is_empty() && length != 0 { END_OF_FILE } else { SUCCESS };
            put(mem, status, result);
            put(mem, status + 8, if ok { part.len() as u64 } else { 0 });
            result
        }
        "NtQueryInformationFile" => {
            let Some(Object::File { data, position, .. }) = k.object(a) else { return Value(INVALID_HANDLE) };
            let (size, position) = (data.len() as u64, *position);
            match call.arg(mem, 4) as u32 {
                5 => { // FileStandardInformation
                    put(mem, c, (size + 0xFFF) & !0xFFF);
                    put(mem, c + 8, size);
                    put(mem, c + 0x10, 1);
                }
                14 => put(mem, c, position),
                _ => return Value(INVALID_INFO_CLASS),
            }
            put(mem, b, SUCCESS);
            put(mem, b + 8, 0x18);
            SUCCESS
        }
        "NtWriteFile" => {
            // nothing is written, but the driver is told so
            let n = call.arg(mem, 6) as u32 as u64;
            put(mem, call.arg(mem, 4), SUCCESS);
            put(mem, call.arg(mem, 4) + 8, n);
            SUCCESS
        }
        "NtCreateSection" => {
            let image = call.arg(mem, 5) & 0x100_0000 != 0;
            let file = call.arg(mem, 6);
            let data = match k.object(file) {
                Some(Object::File { data, .. }) => data.clone(),
                _ => Rc::new(vec![0; q(mem, e).clamp(0x1000, 0x100_0000) as usize]),
            };
            let h = k.handle(Object::Section { data, image });
            put(mem, a, h);
            SUCCESS
        }
        "NtMapViewOfSection" => {
            // section, process, address, zero bits, commit, offset, size, ...
            let Some(Object::Section { data, image }) = k.object(a) else { return Value(INVALID_HANDLE) };
            let (data, image) = (data.clone(), *image);
            let Some((at, size)) = k.map_section(mem, &data, image) else { return Value(NO_MEMORY) };
            put(mem, c, at);
            put(mem, call.arg(mem, 6), size);
            SUCCESS
        }
        "NtUnmapViewOfSection" | "MmUnmapViewOfSection" => SUCCESS,
        "NtOpenSection" | "NtOpenDirectoryObject" | "NtOpenEvent" | "NtOpenSymbolicLinkObject" => NAME_NOT_FOUND,
        "NtQueryDirectoryObject" | "NtQueryDirectoryFile" => NO_MORE_ENTRIES,

        // --- text with memory from the pool
        "RtlAnsiStringToUnicodeString" => {
            let mut text = vec![0u8; w(mem, b) as usize];
            mem.read_gva(q(mem, b + 8), &mut text);
            let mut wide: Vec<u8> = text.iter().flat_map(|c| [*c, 0]).collect();
            let n = wide.len() as u16;
            wide.extend([0, 0]);
            string_result(k, mem, a, &wide, n, c & 0xFF != 0)
        }
        "RtlUnicodeStringToAnsiString" => {
            let mut text: Vec<u8> = unicode(mem, b).chars().map(|c| if c.is_ascii() { c as u8 } else { b'?' }).collect();
            let n = text.len() as u16;
            text.push(0);
            string_result(k, mem, a, &text, n, c & 0xFF != 0)
        }
        "RtlFreeUnicodeString" | "RtlFreeAnsiString" => {
            k.release(q(mem, a + 8));
            mem.write_gva(a, &[0; 16]);
            0
        }

        "ExInitializeNPagedLookasideList" | "ExInitializePagedLookasideList" | "ExInitializeLookasideListEx" => 0,
        "KdDisableDebugger" => 0xC000_0354, // no debugger there
        "KdRefreshDebuggerNotPresent" => 1,
        "ZwSystemDebugControl" | "NtSystemDebugControl" => 0xC000_0354,
        "DbgPrint" | "DbgPrintEx" | "vDbgPrintEx" => {
            let text = ansi(mem, if name == "DbgPrint" { a } else { c });
            println!("[Driver] {}", text.trim_end());
            SUCCESS
        }
        "KeBugCheck" | "KeBugCheckEx" => return End("the driver has asked for a blue screen"),
        "SeLocateProcessImageName" => NOT_FOUND,
        "MmLoadSystemImage" | "MmUnloadSystemImage" | "NtLoadDriver" | "NtUnloadDriver" => NOT_IMPLEMENTED,
        _ => return Answer::Unknown,
    })
}

fn later(k: &mut Kernel, what: &str, start: u64, args: [u64; 4]) {
    let what = format!("{} at {}", what, k.name(start));
    k.registered.push(what.clone());
    k.work.push_back(Work { what, start, args });
}

fn callback(k: &mut Kernel, when: &str, function: u64) {
    let line = format!("callback for {}: {}", when, k.name(function));
    k.registered.push(line);
}

/// A callback `--events` can call later.
fn notify(k: &mut Kernel, when: &str, function: u64, kind: Notify) {
    callback(k, when, function);
    k.callbacks.push(Callback { kind, function });
}

fn copy(mem: &mut GuestMemoryManager, to: u64, from: u64, n: u64) -> bool {
    if from == 0 || n > 0x1000_0000 {
        return false;
    }
    let mut b = vec![0u8; n as usize];
    mem.read_gva(from, &mut b) && mem.write_gva(to, &b)
}

/// Fills the ANSI_STRING or UNICODE_STRING at `to`. `bytes` ends with a zero that `length` does not count.
fn string_result(k: &mut Kernel, mem: &mut GuestMemoryManager, to: u64, bytes: &[u8], length: u16, allocate: bool) -> u64 {
    if allocate {
        let at = k.data(mem, bytes);
        if at == 0 { return NO_MEMORY; }
        mem.write_gva(to + 2, &(bytes.len() as u16).to_le_bytes());
        put(mem, to + 8, at);
    } else if (w(mem, to + 2) as usize) < bytes.len() {
        return 0x8000_0005; // buffer overflow
    } else {
        let at = q(mem, to + 8);
        mem.write_gva(at, bytes);
    }
    mem.write_gva(to, &length.to_le_bytes());
    SUCCESS
}

/// KEY_VALUE_FULL_INFORMATION (1) and KEY_VALUE_PARTIAL_INFORMATION (2).
fn key_value(mem: &mut GuestMemoryManager, class: u32, buffer: u64, length: u64, needed: u64, kind: u32, data: &[u8]) -> u64 {
    if class != 2 {
        return INVALID_PARAMETER;
    }
    let mut out = vec![0u8; 4];
    out.extend(kind.to_le_bytes());
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(data);
    put32(mem, needed, out.len() as u32);
    if (length as u32 as usize) < out.len() {
        return TOO_SMALL;
    }
    mem.write_gva(buffer, &out);
    SUCCESS
}

/// The driver's own file or a kernel file the guest uses.
fn system_file(k: &Kernel, path: &str) -> Option<Rc<Vec<u8>>> {
    let name = path.rsplit('\\').next()?.to_lowercase();
    if name == k.driver_name.to_lowercase() {
        return Some(k.driver_file.clone());
    }
    if name == "ntdll.dll" {
        return std::fs::read(crate::system::system32("ntdll.dll")).ok().map(Rc::new);
    }
    let m = k.modules.iter().find(|m| m.name.to_lowercase() == name)?;
    std::fs::read(&m.path).ok().map(Rc::new)
}

fn file_request(major: u8) -> String {
    match major {
        0 => "open".into(),
        2 => "close".into(),
        3 => "read".into(),
        4 => "write".into(),
        6 => "change of file information (rename, delete)".into(),
        0xFF => "map as program".into(),
        n => format!("{:#x}", n),
    }
}

fn system_information(k: &mut Kernel, mem: &mut GuestMemoryManager, class: u32, buffer: u64, length: u64, needed: u64) -> u64 {
    let data = match class {
        0 => { // SystemBasicInformation
            let mut b = vec![0u8; 0x40];
            for (at, v) in [(4usize, 156_250u32), (8, 0x1000), (0xC, 0x7_FFFF), (0x10, 1), (0x14, 0x7_FFFF), (0x18, 0x1_0000)] {
                b[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
            b[0x38] = 1; // processors
            b
        }
        5 => { // SystemProcessInformation: Idle and System, one thread each
            let mut b = Vec::new();
            for (id, name) in [(0u64, ""), (4, "System")] {
                let mut p = vec![0u8; 0x150];
                if id == 0 { p[..4].copy_from_slice(&0x150u32.to_le_bytes()); }
                p[4..8].copy_from_slice(&1u32.to_le_bytes());
                if !name.is_empty() {
                    let text = k.unicode_string(mem, name);
                    p[0x38..0x48].copy_from_slice(&text);
                }
                p[0x50..0x58].copy_from_slice(&id.to_le_bytes());
                p[0x128..0x130].copy_from_slice(&id.to_le_bytes()); // client id of the thread
                p[0x130..0x138].copy_from_slice(&if id == 0 { 0 } else { 0x64u64 }.to_le_bytes());
                b.extend(p);
            }
            b
        }
        11 => { // SystemModuleInformation
            let list = k.loaded();
            let mut b = vec![0u8; 8];
            b[..4].copy_from_slice(&(list.len() as u32).to_le_bytes());
            for (i, (_, path, base, size)) in list.iter().enumerate() {
                let mut m = [0u8; 0x128];
                m[0x10..0x18].copy_from_slice(&base.to_le_bytes());
                m[0x18..0x1C].copy_from_slice(&(*size as u32).to_le_bytes());
                m[0x20..0x22].copy_from_slice(&(i as u16).to_le_bytes());
                m[0x22..0x24].copy_from_slice(&(i as u16).to_le_bytes());
                m[0x24..0x26].copy_from_slice(&1u16.to_le_bytes());
                m[0x26..0x28].copy_from_slice(&(path.rfind('\\').map(|p| p + 1).unwrap_or(0) as u16).to_le_bytes());
                let n = path.len().min(255);
                m[0x28..0x28 + n].copy_from_slice(&path.as_bytes()[..n]);
                b.extend(m);
            }
            b
        }
        0x23 => vec![0, 1], // SystemKernelDebuggerInformation: off, not present
        0x67 => [8u32.to_le_bytes(), 1u32.to_le_bytes()].concat(), // SystemCodeIntegrityInformation: only signed drivers
        0x95 => vec![0, 0, 0], // SystemKernelDebuggerInformationEx
        _ => return INVALID_INFO_CLASS,
    };
    put32(mem, needed, data.len() as u32);
    if (length as u32 as usize) < data.len() {
        return LENGTH_MISMATCH;
    }
    if mem.write_gva(buffer, &data) { SUCCESS } else { 0xC000_0005 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x64::driver::layout::DRIVER;

    fn call(k: &mut Kernel, mem: &mut GuestMemoryManager, name: &str, args: [u64; 4]) -> u64 {
        match answer(k, mem, &Call { name, args, rsp: 0 }) {
            Value(v) => v,
            _ => panic!("{} has no answer", name),
        }
    }

    #[test]
    fn answers() {
        let mut mem = GuestMemoryManager::new(128 << 20).unwrap();
        let mut k = Kernel::new(&mut mem, Vec::new(), (DRIVER, 0x1000), "test.sys", DRIVER, b"MZ file");
        // the module list needs two calls, as on Windows
        let n = k.allocate(&mut mem, 8);
        assert_eq!(call(&mut k, &mut mem, "ZwQuerySystemInformation", [11, 0, 0, n]), LENGTH_MISMATCH);
        let size = d(&mem, n) as u64;
        let list = call(&mut k, &mut mem, "ExAllocatePool", [0, size, 0, 0]);
        assert_eq!(call(&mut k, &mut mem, "NtQuerySystemInformation", [11, list, size, n]), SUCCESS);
        assert_eq!((d(&mem, list), q(&mem, list + 8 + 0x10)), (1, DRIVER));
        // text conversion there and back
        let text = k.unicode_string(&mut mem, "abc");
        let (from, to) = (k.data(&mut mem, &text), k.allocate(&mut mem, 16));
        assert_eq!(call(&mut k, &mut mem, "RtlUnicodeStringToAnsiString", [to, from, 1, 0]), SUCCESS);
        assert_eq!((w(&mem, to), ansi(&mem, q(&mem, to + 8))), (3, "abc".to_string()));
        assert!(matches!(answer(&mut k, &mut mem, &Call { name: "wcslen", args: [0; 4], rsp: 0 }), Answer::Real));
        assert!(matches!(answer(&mut k, &mut mem, &Call { name: "NoSuchFunction", args: [0; 4], rsp: 0 }), Answer::Unknown));
        assert!(system_file(&k, "\\SystemRoot\\System32\\drivers\\test.sys").is_some());
        assert!(system_file(&k, "\\??\\C:\\Users\\someone\\secret.txt").is_none());
    }

    #[test]
    fn file_note_shows_the_path_and_escapes_non_text() {
        let mut mem = GuestMemoryManager::new(128 << 20).unwrap();
        let mut k = Kernel::new(&mut mem, Vec::new(), (DRIVER, 0x1000), "test.sys", DRIVER, b"MZ file");
        // builds an OBJECT_ATTRIBUTES in guest memory: Length at +0, ObjectName (a UNICODE_STRING) at +0x10
        let oa = |k: &mut Kernel, mem: &mut GuestMemoryManager, length: u32, path: &str| -> u64 {
            let us = k.unicode_string(mem, path); // 16-byte UNICODE_STRING, its text in the pool
            let name = k.data(mem, &us);
            let at = k.allocate(mem, 0x30);
            put32(mem, at, length);
            put(mem, at + 0x10, name);
            at
        };
        // a printable path, OBJECT_ATTRIBUTES.Length = 0x30 as usual
        let a = oa(&mut k, &mut mem, 0x30, "\\??\\C:\\x.txt");
        let note = file_note("ZwOpenFile", &k, &mem, &Call { name: "ZwOpenFile", args: [0, 0, a, 0], rsp: 0 }).unwrap();
        assert!(note.contains("\\??\\C:\\x.txt"), "got {}", note);
        // a non-printable byte (U+0007) must be escaped, not dropped, and the Length need not be 0x30
        let b = oa(&mut k, &mut mem, 0x10, "a\u{7}b");
        let note = file_note("NtCreateFile", &k, &mem, &Call { name: "NtCreateFile", args: [0, 0, b, 0], rsp: 0 }).unwrap();
        assert!(note.contains("a\\x07b"), "the bell byte must become \\x07, got {}", note);
        assert!(!note.contains('\u{7}'), "the bell byte must not print raw, got {}", note);
        // a function that opens no file is not annotated
        assert!(file_note("ExAllocatePool", &k, &mem, &Call { name: "ExAllocatePool", args: [0; 4], rsp: 0 }).is_none());
    }

    #[test]
    fn file_note_appends_raw_bytes_for_obfuscated_path() {
        let mut mem = GuestMemoryManager::new(128 << 20).unwrap();
        let mut k = Kernel::new(&mut mem, Vec::new(), (DRIVER, 0x1000), "test.sys", DRIVER, b"MZ file");
        // builds an OBJECT_ATTRIBUTES whose ObjectName (a UNICODE_STRING) is at +0x10, as the open arm reads it
        let oa = |k: &mut Kernel, mem: &mut GuestMemoryManager, path: &str| -> u64 {
            let us = k.unicode_string(mem, path);
            let name = k.data(mem, &us);
            let at = k.allocate(mem, 0x30);
            put32(mem, at, 0x30);
            put(mem, at + 0x10, name);
            at
        };
        // an obfuscated path of valid high-Unicode glyphs: the note must carry the raw UTF-16 bytes in hex
        let path = "\u{4e2d}\u{6587}";
        let a = oa(&mut k, &mut mem, path);
        let note = file_note("NtOpenFile", &k, &mem, &Call { name: "NtOpenFile", args: [0, 0, a, 0], rsp: 0 }).unwrap();
        let want: String = path.encode_utf16().flat_map(|c| c.to_le_bytes()).map(|b| format!("{:02x}", b)).collect();
        assert!(note.contains(&format!("raw={}", want)), "want raw={} in {}", want, note);
        // a plain ASCII path gets no raw suffix
        let b = oa(&mut k, &mut mem, "\\SystemRoot\\system32\\ntoskrnl.exe");
        let note = file_note("NtOpenFile", &k, &mem, &Call { name: "NtOpenFile", args: [0, 0, b, 0], rsp: 0 }).unwrap();
        assert!(!note.contains("raw="), "an ASCII path must have no raw suffix, got {}", note);
    }
}
