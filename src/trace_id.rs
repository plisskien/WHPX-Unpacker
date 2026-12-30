//! Behaviour fingerprint: the system calls a protector's start-up code makes, as short readable tokens.
//!
//! Section names, sizes, keys and the code itself differ in every protected file, but the order of the protector's
//! own checks (debugger queries, file opens, section maps, protection changes) belongs to its version. The core
//! records one token per system call and prints the list at the end of a run, so two runs can be compared by eye.
//!
//! Not recorded, because they depend on the state of the heap and not on the protector: NtAllocateVirtualMemory,
//! NtFreeVirtualMemory, NtQueryVirtualMemory. Equal neighbours are folded into one token.
//! System call numbers are those of Windows 11 24H2 (build 26100), like in `x64/syscall.rs`.

use crate::template::SyscallContext;
use crate::hypervisor::GuestMemoryManager;

/// UNICODE_STRING at `p` as text (empty if unreadable).
fn unicode_string(mem: &GuestMemoryManager, p: u64) -> String {
    let mut us = [0u8; 16];
    if p == 0 || !mem.read_gva(p, &mut us) {
        return String::new();
    }
    let len = u16::from_le_bytes([us[0], us[1]]) as usize;
    let buf = u64::from_le_bytes(us[8..16].try_into().unwrap());
    if buf == 0 || len == 0 || len > 1024 {
        return String::new();
    }
    let mut b = vec![0u8; len];
    if !mem.read_gva(buf, &mut b) {
        return String::new();
    }
    String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
}

/// Last path element of the ObjectName in the OBJECT_ATTRIBUTES at `p`, `SELF` for the protected file itself.
fn object_name(mem: &GuestMemoryManager, p: u64, own_name: &str) -> String {
    let mut oa = [0u8; 48];
    if p == 0 || !mem.read_gva(p, &mut oa) {
        return "?".into();
    }
    let full = unicode_string(mem, u64::from_le_bytes(oa[16..24].try_into().unwrap())).to_lowercase();
    let last = full.rsplit('\\').next().unwrap_or("").to_string();
    if last == own_name.to_lowercase() { "SELF".into() } else { last }
}

/// Token of one system call, None if it is not part of the fingerprint.
pub fn token(c: &SyscallContext, mem: &GuestMemoryManager, own_name: &str) -> Option<String> {
    Some(match c.ssn {
        0x18 | 0x1E | 0x23 => return None,
        0x0D => format!("SetInformationThread:{}", c.rdx),
        0x0F => if c.r10 == 0xdead_c0de || c.r10 == 0xefee_edec_ebea_e9e8 { "Close:invalid".into() } else { "Close".into() },
        0x10 => format!("QueryObject:{}", c.rdx),
        0x12 => format!("OpenKey:{}", object_name(mem, c.r8, own_name)),
        0x17 => format!("QueryValueKey:{}", unicode_string(mem, c.rdx).to_lowercase()),
        0x19 => format!("QueryInformationProcess:{}", c.rdx),
        0x25 => format!("QueryInformationThread:{}", c.rdx),
        0x28 => "MapViewOfSection".into(),
        0x2A => "UnmapViewOfSection".into(),
        0x2C => "TerminateProcess".into(),
        0x31 => "QueryPerformanceCounter".into(),
        0x33 => format!("OpenFile:{}", object_name(mem, c.r8, own_name)),
        0x34 => "DelayExecution".into(),
        0x36 => format!("QuerySystemInformation:{}", c.r10),
        0x37 => format!("OpenSection:{}", object_name(mem, c.r8, own_name)),
        0x3D => format!("QueryAttributesFile:{}", object_name(mem, c.r10, own_name)),
        0x3A => "WriteVirtualMemory".into(),
        0x4A => "CreateSection".into(),
        0x50 => "ProtectVirtualMemory".into(),
        0x55 => format!("CreateFile:{}", object_name(mem, c.r8, own_name)),
        0x90 => "AreMappedFilesTheSame".into(),
        0xAB => "CreateDebugObject".into(),
        0xFB => "GetContextThread".into(),
        0x1C => format!("SetInformationProcess:{}", c.rdx),
        0x43 | 0xA5 => "Continue".into(),
        0x175 => "RaiseException".into(),
        0x176 => "RaiseHardError".into(),
        n => format!("ssn_{:#x}", n),
    })
}

/// Names of all system calls of this Windows, read from its own ntdll and win32u, the one for windows (index = number).
pub fn syscall_names() -> std::collections::HashMap<u32, String> {
    let mut m = std::collections::HashMap::new();
    for dll in ["ntdll.dll", "win32u.dll"] {
        names_in(dll, &mut m);
    }
    m
}

fn names_in(dll: &str, m: &mut std::collections::HashMap<u32, String>) {
    let Ok(b) = std::fs::read(crate::system::system32(dll)) else { return };
    let Ok(pe) = goblin::pe::PE::parse(&b) else { return };
    for e in &pe.exports {
        if let (Some(n), Some(o)) = (e.name, e.offset) {
            if n.starts_with("Nt") && b.get(o..o + 4) == Some(&[0x4C, 0x8B, 0xD1, 0xB8]) {
                m.insert(u32::from_le_bytes(b[o + 4..o + 8].try_into().unwrap()), n.to_string());
            }
        }
    }
}

/// Number of a system call on this Windows. Most numbers never change, but those after about 0xC0 do.
pub fn number_of(name: &str) -> Option<u32> {
    static NUMBERS: std::sync::OnceLock<std::collections::HashMap<String, u32>> = std::sync::OnceLock::new();
    NUMBERS.get_or_init(|| syscall_names().into_iter().map(|(n, s)| (s, n)).collect()).get(name).copied()
}

/// True for the system calls that open something by its name and that no handler answers: keys, mutexes, events. Nothing
/// of that kind exists in the guest, so a program that asks must hear "not found".
pub fn opens_by_name(ssn: u32) -> bool {
    const NAMES: &[&str] = &["NtOpenKey", "NtOpenKeyEx", "NtOpenKeyTransacted", "NtOpenKeyTransactedEx", "NtOpenMutant", "NtOpenEvent",
        "NtOpenEventPair", "NtOpenSemaphore", "NtOpenTimer", "NtOpenJobObject", "NtOpenIoCompletion", "NtOpenKeyedEvent",
        "NtOpenSymbolicLinkObject", "NtOpenDirectoryObject"];
    static NUMBERS: std::sync::OnceLock<std::collections::HashSet<u32>> = std::sync::OnceLock::new();
    NUMBERS.get_or_init(|| syscall_names().into_iter().filter(|(_, n)| NAMES.contains(&n.as_str())).map(|(s, _)| s).collect()).contains(&ssn)
}

/// Add a token, folding equal neighbours.
pub fn push(trace: &mut Vec<String>, t: String) {
    if trace.last() != Some(&t) {
        trace.push(t);
    }
}
