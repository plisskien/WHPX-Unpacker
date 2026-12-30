//! Access tokens: who the program runs as. For 32- and 64-bit programs.
//!
//! The answers describe a made-up standard user without administrator rights. A program that asks "am I an administrator?"
//! hears no, as it would from a user who starts it with a double click. Themida 3.2 (32-bit) asks for the groups before the
//! entry point and does not go on without an answer.

use crate::hypervisor::GuestMemoryManager;
use crate::trace_id::number_of;

const STATUS_NO_TOKEN: u32 = 0xC000_007C;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;

const TOKEN: u32 = 0x7E00_0020;
const THREAD: u32 = 0x7E00_0024;

/// The authority and the numbers of a SID: S-1-5-32-545 is `(5, &[32, 545])`.
type Sid = (u8, &'static [u32]);

const USER: Sid = (5, &[21, 1004336348, 1177238915, 682003330, 1001]);
const PRIMARY_GROUP: Sid = (5, &[21, 1004336348, 1177238915, 682003330, 513]);
const MEDIUM: Sid = (16, &[8192]);
const ENABLED: u32 = 7; // SE_GROUP_MANDATORY, ENABLED_BY_DEFAULT, ENABLED
const INTEGRITY: u32 = 0x60;
/// Primary group, everyone, users, interactive, authenticated users, this organization, medium integrity.
const GROUPS: &[(Sid, u32)] = &[(PRIMARY_GROUP, ENABLED), ((1, &[0]), ENABLED), ((5, &[32, 545]), ENABLED), ((5, &[4]), ENABLED),
    ((5, &[11]), ENABLED), ((5, &[15]), ENABLED), (MEDIUM, INTEGRITY)];
/// LUID and attributes: shut down, change notify (the only one that is on), undock, increase working set, time zone.
const PRIVILEGES: &[(u32, u32)] = &[(19, 0), (23, 3), (25, 0), (33, 0), (34, 0)];

fn sid((authority, numbers): Sid) -> Vec<u8> {
    let mut b = vec![1, numbers.len() as u8, 0, 0, 0, 0, 0, authority];
    b.extend(numbers.iter().flat_map(|n| n.to_le_bytes()));
    b
}

/// `count` (if there is one), then SID_AND_ATTRIBUTES (or only pointers), then the SIDs they point to.
fn list(at: u64, wide: bool, count: bool, attributes: bool, entries: &[(Sid, u32)]) -> Vec<u8> {
    let pointer = if wide { 8 } else { 4 };
    let head = if count { pointer } else { 0 };
    let each = if attributes { 2 * pointer } else { pointer };
    let mut b = vec![0u8; head + each * entries.len()];
    if count {
        b[..4].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    }
    for (n, (s, a)) in entries.iter().enumerate() {
        let (e, to) = (head + n * each, at + b.len() as u64);
        b[e..e + pointer].copy_from_slice(&to.to_le_bytes()[..pointer]);
        if attributes {
            b[e + pointer..e + pointer + 4].copy_from_slice(&a.to_le_bytes());
        }
        b.extend(sid(*s));
    }
    b
}

/// What NtQueryInformationToken writes to a buffer at `at`.
fn information(class: u64, at: u64, wide: bool) -> Option<Vec<u8>> {
    let one = |v: u32| Some(v.to_le_bytes().to_vec());
    match class {
        1 => Some(list(at, wide, false, true, &[(USER, 0)])),
        2 => Some(list(at, wide, true, true, GROUPS)),
        3 => {
            let mut b = (PRIVILEGES.len() as u32).to_le_bytes().to_vec();
            b.extend(PRIVILEGES.iter().flat_map(|(luid, a)| [*luid, 0, *a]).flat_map(|v| v.to_le_bytes()));
            Some(b)
        }
        4 => Some(list(at, wide, false, false, &[(USER, 0)])),          // TokenOwner
        5 => Some(list(at, wide, false, false, &[(PRIMARY_GROUP, 0)])), // TokenPrimaryGroup
        8 => one(1),                                                    // TokenType: primary
        12 => one(1),                                                   // TokenSessionId
        18 => one(1),                                                   // TokenElevationType: default
        20 | 21 | 23 | 24 | 26 | 29 => one(0),                          // elevated, restricted, virtualization, UI access, app container
        25 => Some(list(at, wide, false, true, &[(MEDIUM, INTEGRITY)])),
        _ => None,
    }
}

/// The system calls that `handle` answers.
pub fn handles(ssn: u32) -> bool {
    matches!(ssn, 0x00 | 0x21 | 0x24 | 0x2F | 0x30 | 0x42) || ["NtOpenProcessToken", "NtOpenThread"].iter().any(|n| number_of(n) == Some(ssn))
}

/// The rights that a security descriptor gives to the user: the entries of its list in their order, as Windows does it.
fn granted(mem: &GuestMemoryManager, descriptor: u64, wanted: u32, wide: bool) -> u32 {
    let bytes = |at: u64, n: usize| { let mut b = vec![0u8; n]; mem.read_gva(at, &mut b).then_some(b) };
    let number = |b: &[u8]| b.iter().rev().fold(0u64, |v, x| v << 8 | *x as u64);
    let Some(control) = bytes(descriptor + 2, 2).map(|b| number(&b)) else { return 0 };
    // relative (0x8000): an offset, otherwise a pointer
    let list = if control & 0x8000 != 0 { bytes(descriptor + 16, 4).map(|b| number(&b)).filter(|o| *o != 0).map(|o| descriptor + o) }
        else if wide { bytes(descriptor + 32, 8).map(|b| number(&b)) } else { bytes(descriptor + 16, 4).map(|b| number(&b)) };
    let Some(list) = list.filter(|a| *a != 0 && control & 4 != 0) else { return wanted }; // no list: everybody may do everything
    let count = bytes(list + 4, 2).map(|b| number(&b)).unwrap_or(0);
    let (mut at, mut given, mut denied) = (list + 8, 0u32, 0u32);
    for _ in 0..count.min(1000) {
        let Some(head) = bytes(at, 8) else { break };
        let size = number(&head[2..4]);
        let mask = number(&head[4..8]) as u32;
        let who = bytes(at + 8, (size as usize).saturating_sub(8)).unwrap_or_default();
        if size >= 16 && [(USER, 0)].iter().chain(GROUPS).any(|(s, _)| who.starts_with(&sid(*s))) {
            match head[0] {
                0 => given |= mask & !denied,
                1 => denied |= mask & !given,
                _ => {}
            }
        }
        at += size.max(8);
    }
    given & wanted
}

/// Answer a system call about tokens, and NtOpenThread. `a`: its first eight arguments. None = it is another call.
pub fn handle(mem: &mut GuestMemoryManager, ssn: u32, a: [u64; 8], wide: bool) -> Option<u32> {
    let open = |mem: &mut GuestMemoryManager, at: u64, handle: u32| {
        let ok = mem.write_gva(at, &(handle as u64).to_le_bytes()[..if wide { 8 } else { 4 }]);
        if ok { 0 } else { STATUS_ACCESS_VIOLATION }
    };
    Some(if ssn == 0x24 || ssn == 0x2F {
        STATUS_NO_TOKEN // NtOpenThreadToken(Ex): the thread impersonates nobody
    } else if ssn == 0x30 {
        open(mem, a[3], TOKEN) // NtOpenProcessTokenEx(Process, Access, Attributes, *Token)
    } else if Some(ssn) == number_of("NtOpenProcessToken") {
        open(mem, a[2], TOKEN)
    } else if Some(ssn) == number_of("NtOpenThread") {
        open(mem, a[0], THREAD)
    } else if ssn == 0x42 {
        open(mem, a[5], TOKEN) // NtDuplicateToken(Token, Access, Attributes, EffectiveOnly, Type, *New)
    } else if ssn == 0 {
        // NtAccessCheck(Descriptor, Token, Wanted, Mapping, Privileges, *Length, *Granted, *Status)
        let wanted = a[2] as u32;
        let given = granted(mem, a[0], wanted, wide);
        let yes = given == wanted;
        mem.write_gva(a[6], &(if yes { given } else { 0 }).to_le_bytes());
        mem.write_gva(a[7], &(if yes { 0 } else { STATUS_ACCESS_DENIED }).to_le_bytes());
        0
    } else if ssn == 0x21 {
        // NtQueryInformationToken(Token, Class, Buffer, Length, *ReturnLength)
        let [_, class, buffer, length, needed, ..] = a;
        let Some(b) = information(class & 0xFFFF_FFFF, buffer, wide) else {
            eprintln!("[Syscall 0x21] NtQueryInformationToken class {} is not modelled -> STATUS_INVALID_INFO_CLASS", class);
            return Some(STATUS_INVALID_INFO_CLASS);
        };
        if needed != 0 {
            mem.write_gva(needed, &(b.len() as u32).to_le_bytes());
        }
        if (length & 0xFFFF_FFFF) < b.len() as u64 {
            STATUS_BUFFER_TOO_SMALL
        } else if mem.write_gva(buffer, &b) {
            0
        } else {
            STATUS_ACCESS_VIOLATION
        }
    } else {
        return None;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_in_both_sizes() {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x10_0000, 0x1000, None, 2);
        for (wide, pointer) in [(false, 4usize), (true, 8)] {
            let ask = |mem: &mut GuestMemoryManager, length| handle(mem, 0x21, [TOKEN as u64, 2, 0x10_0100, length, 0x10_0000, 0, 0, 0], wide);
            assert_eq!(ask(&mut mem, 0), Some(STATUS_BUFFER_TOO_SMALL));
            let mut n = [0u8; 4];
            mem.read_gva(0x10_0000, &mut n);
            let n = u32::from_le_bytes(n) as usize;
            assert_eq!(ask(&mut mem, n as u64), Some(0));
            let mut b = vec![0u8; n];
            mem.read_gva(0x10_0100, &mut b);
            assert_eq!(b[0] as usize, GROUPS.len());
            // the second one is S-1-1-0
            let e = pointer + 2 * pointer;
            let mut p = [0u8; 8];
            p[..pointer].copy_from_slice(&b[e..e + pointer]);
            let at = u64::from_le_bytes(p) as usize - 0x10_0100;
            assert_eq!(b[at..at + 12], [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
            assert_eq!(b[e + pointer], ENABLED as u8);
            // the last SID ends where the answer ends
            assert_eq!(b[n - 4..], 8192u32.to_le_bytes());
        }
        assert_eq!(handle(&mut mem, 0x24, [0; 8], false), Some(STATUS_NO_TOKEN));
        assert_eq!(handle(&mut mem, 0x18, [0; 8], false), None);
    }

    #[test]
    fn is_the_user_in_a_group() {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x10_0000, 0x1000, None, 2);
        // how CheckTokenMembership asks: a list with one entry that gives right 1 to the group
        for (group, member) in [((5, &[32, 545][..]), true), ((5, &[32, 544][..]), false)] {
            let who = sid(group);
            let mut b = vec![1u8, 0, 4, 0]; // a list is present, pointers
            b.resize(20, 0);
            b[16..20].copy_from_slice(&0x10_0100u32.to_le_bytes());
            mem.write_gva(0x10_0000, &b);
            let mut l = vec![2u8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 8 + who.len() as u8, 0, 1, 0, 0, 0];
            l.extend(&who);
            mem.write_gva(0x10_0100, &l);
            assert_eq!(handle(&mut mem, 0, [0x10_0000, TOKEN as u64, 1, 0, 0, 0, 0x10_0200, 0x10_0204], false), Some(0));
            let mut r = [0u8; 8];
            mem.read_gva(0x10_0200, &mut r);
            assert_eq!(r[..4] == [1, 0, 0, 0] && r[4..] == [0; 4], member);
        }
    }
}
