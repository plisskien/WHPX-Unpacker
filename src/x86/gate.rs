//! Where the system calls of a 32-bit program leave the guest.
//!
//! ntdll32's stubs end in `jmp [Wow64Transition]`, which is a far jump (EA) to selector 0x33, 64-bit code, inside
//! wow64cpu.dll. There Windows continues with `jmp [r15+0F8h]` into the 64-bit part of WOW64. That instruction is
//! replaced with `out 77h, al`, the trap the 64-bit path uses as well. The far jump itself is not changed.

use crate::x64::exception::{Exception, Interrupted};
use crate::x64::syscall::SyscallHandler;
use crate::hypervisor::{GuestMemoryManager, Vcpu};
use crate::template::{PackerAddon, SyscallContext};
use crate::x86::threads::Threads;
use crate::x86::{exception, loader, syscall};
use windows_sys::Win32::System::Hypervisor::*;

pub struct Gate {
    /// Address of the replaced 64-bit instruction.
    pub address: u64,
    /// ntdll32!KiUserExceptionDispatcher
    pub dispatcher: u64,
    /// Control Flow Guard bitmap of the 32-bit address space (base, size).
    pub cfg_bitmap: Option<(u64, u64)>,
    /// 32-bit TEB of the running thread.
    pub teb: u64,
    /// ntdll32!NtTerminateThread
    pub exit_thread: u64,
    /// Set when the original program runs (--run-original). Before that, new threads are only recorded.
    pub threads: Option<Threads>,
}

/// What the main loop does after a system call.
pub enum Next {
    Go,
    Stop(String),
}

fn u32_at(mem: &GuestMemoryManager, a: u64) -> u64 {
    let mut b = [0u8; 4];
    if mem.read_gva(a, &mut b) { u32::from_le_bytes(b) as u64 } else { 0 }
}

/// Find the far jump of the copied process and put the trap behind it.
pub fn install(mem: &mut GuestMemoryManager, peb: u64, teb: u64) -> Result<Gate, String> {
    let ntdll = loader::module_base(mem, peb, "ntdll.dll");
    if ntdll == 0 {
        return Err("the 32-bit ntdll.dll is not in the module list of the helper process".into());
    }
    let export = |n: &str| loader::export_rva("ntdll.dll", n).map(|r| ntdll + r as u64)
        .ok_or_else(|| format!("the 32-bit ntdll.dll has no export {}", n));
    let jump = u32_at(mem, export("Wow64Transition")?);
    let mut b = [0u8; 7];
    if !mem.read_gva(jump, &mut b) || b[0] != 0xEA || b[5..7] != [0x33, 0] {
        return Err(format!("no far jump to 64-bit code at Wow64Transition ({:#x}: {:02x?})", jump, b));
    }
    let address = u32::from_le_bytes(b[1..5].try_into().unwrap()) as u64;
    if !mem.write_gva(address, &[0xE6, 0x77]) {
        return Err(format!("the 64-bit side of the WOW64 jump ({:#x}) is not mapped", address));
    }
    let cfg_bitmap = export("LdrSystemDllInitBlock").ok().and_then(|a| find_cfg_bitmap(mem, a));
    Ok(Gate { address, dispatcher: export("KiUserExceptionDispatcher")?, cfg_bitmap, teb,
        exit_thread: export("NtTerminateThread")?, threads: None })
}

/// The init block holds (bitmap address, bitmap size) as two u64. One bit pair covers 16 bytes, so 2 GB of address
/// space need 32 MB and 4 GB need 64 MB. No other field pair of the block has such a size.
fn find_cfg_bitmap(mem: &GuestMemoryManager, block: u64) -> Option<(u64, u64)> {
    let mut b = [0u8; 0x100];
    if !mem.read_gva(block, &mut b) {
        return None;
    }
    let q = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    (0..0xF0).step_by(4).map(|o| (q(o), q(o + 8)))
        .find(|&(a, s)| (s == 0x200_0000 || s == 0x400_0000) && a != 0 && a & 0xFFFF == 0 && a + s <= 0x1_0000_0000)
}

/// The bitmap was copied to another address: tell ntdll. False = its init block does not name the old one.
pub fn move_cfg_bitmap(mem: &mut GuestMemoryManager, peb: u64, from: u64, to: u64) -> bool {
    let ntdll = loader::module_base(mem, peb, "ntdll.dll");
    let Some(block) = loader::export_rva("ntdll.dll", "LdrSystemDllInitBlock").filter(|_| ntdll != 0).map(|r| ntdll + r as u64) else { return false };
    if find_cfg_bitmap(mem, block).is_none_or(|(a, _)| a != from) {
        return false;
    }
    let old = from.to_le_bytes();
    let mut b = [0u8; 0x100];
    mem.read_gva(block, &mut b);
    (0..0xF8).step_by(4).filter(|o| b[*o..*o + 8] == old).all(|o| mem.write_gva(block + o as u64, &to.to_le_bytes()))
}

/// Mark `size` bytes at `base` as valid call targets, as the kernel does for an image without CFG data.
pub fn allow_calls(mem: &mut GuestMemoryManager, bitmap: Option<(u64, u64)>, base: u64, size: u64) {
    let Some((start, len)) = bitmap else { return };
    let (from, to) = (base / 64, ((base + size + 63) / 64).min(len));
    if from >= to {
        return;
    }
    // new pages are filled completely, like the pages mapped on demand in the main loop
    let mut page = (start + from) & !0xFFF;
    while page < start + to {
        if mem.translate_gva(page).is_none() {
            mem.ensure_virtual_memory(page, 0x1000, crate::hypervisor::paging::PAGE_WRITABLE);
            mem.write_gva(page, &[0xFF; 0x1000]);
        }
        page += 0x1000;
    }
    mem.write_gva(start + from, &vec![0xFF; (to - from) as usize]);
}

/// One system call. The CPU stands in 64-bit mode at `gate.address`; ESP is the program's:
/// [esp] = return into ntdll's stub, [esp+4] = return address of the stub's caller, [esp+8] = first argument.
pub fn on_call(gate: &mut Gate, vcpu: &Vcpu, mem: &mut GuestMemoryManager, h: &mut SyscallHandler, addon: &mut dyn PackerAddon,
    names: &std::collections::HashMap<u32, String>, number: u64, image: (u64, usize)) -> Next {
    let mut v = [unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() }; 3];
    for (n, v) in [WHvX64RegisterRax, WHvX64RegisterRsp, WHvX64RegisterRflags].iter().zip(v.iter_mut()) {
        let _ = vcpu.get_registers(&[*n], std::slice::from_mut(v));
    }
    let [rax, rsp, rflags] = v.map(|x| unsafe { x.Reg64 });
    let esp = rsp & 0xFFFF_FFFF;
    let ssn = rax as u32 & 0xFFFF; // the upper half selects a fast path inside WOW64
    let back = u32_at(mem, esp);
    let args = esp + 8;
    let a = |mem: &GuestMemoryManager, n: u64| u32_at(mem, args + 4 * n);
    let ctx = SyscallContext { ssn, r10: a(mem, 0), rdx: a(mem, 1), r8: a(mem, 2), r9: a(mem, 3), rsp: esp,
        target_image_base: image.0, target_image_size: image.1 };
    let own = back >= image.0 && back < image.0 + image.1 as u64;
    println!("[Call {:>4}] {:<30} {} ({:#x}, {:#x}, {:#x}, {:#x})", number, names.get(&ssn).map(|s| s.as_str()).unwrap_or("?"),
        if own { "by the protector directly" } else { "through a Windows DLL    " }, ctx.r10, ctx.rdx, ctx.r8, ctx.r9);

    match ssn {
        // NtContinue, NtContinueEx
        0x43 | 0xA5 => {
            return match exception::resume_context(vcpu, mem, ctx.r10) {
                Some(to) => {
                    println!("[Exception] NtContinue -> {:#x} (RVA {:+#x})", to, to.wrapping_sub(image.0) as i64);
                    Next::Go
                }
                None => Next::Stop("NtContinue with an unreadable context".into()),
            };
        }
        // NtRaiseException(record, context, first chance)
        0x175 => {
            println!("[Exception] NtRaiseException code {:#x}, first chance {}", u32_at(mem, ctx.r10), ctx.r8 & 0xFF != 0);
            if ctx.r8 & 0xFF != 0 && exception::deliver_given(vcpu, mem, gate.dispatcher, ctx.r10, ctx.rdx) {
                return Next::Go;
            }
            return Next::Stop("an exception nobody handled (second chance)".into());
        }
        // a debugger makes NtClose raise an exception for an invalid handle
        0x0F if ctx.r10 == 0xdead_c0de && crate::wrong::is("close-exception") => {
            let at = Interrupted { rip: back, rsp: esp + 4, rflags };
            let ex = Exception { code: 0xC000_0008, address: back, params: vec![] };
            if exception::deliver(vcpu, mem, gate.dispatcher, &at, &ex) {
                return Next::Go;
            }
        }
        _ => {}
    }

    let status = addon.on_syscall(&ctx, mem)
        .unwrap_or_else(|| syscall::handle(h, mem, &syscall::Call32 { ssn, args, teb: gate.teb }));
    eprintln!("[Syscall Return] SSN: {:#x} -> status: {:#x}", ssn, status);
    crate::x64::exception::set64(vcpu, WHvX64RegisterRax, status as u64);
    exception::enter_user(vcpu, back, esp + 4, rflags);
    if let Some(t) = gate.threads.as_mut() {
        let at = Interrupted { rip: back, rsp: esp + 4, rflags };
        match ssn {
            // NtCreateThreadEx(*handle, access, attributes, process, start, argument, flags, zero bits, stack size, maximum, list)
            0xC9 if ctx.r9 == 0xFFFF_FFFF => {
                h.pending_threads.clear();
                let (start, argument, flags, list) = (a(mem, 4), a(mem, 5), a(mem, 6), a(mem, 10));
                match t.create(vcpu, mem, gate.teb, start, argument, flags & 1 != 0) {
                    Some((handle, id)) => {
                        mem.write_gva(ctx.r10, &handle.to_le_bytes());
                        // PS_ATTRIBUTE_LIST { size, { attribute, size, pointer, returned }... }: the client id
                        let count = if list != 0 { u32_at(mem, list).min(0x200).saturating_sub(4) / 16 } else { 0 };
                        for at in (0..count).map(|n| list + 4 + 16 * n) {
                            let to = u32_at(mem, at + 8);
                            if u32_at(mem, at) == 0x1_0003 && to != 0 {
                                let process = u32_at(mem, gate.teb + 0x20) as u32;
                                mem.write_gva(to, &process.to_le_bytes());
                                mem.write_gva(to + 4, &id.to_le_bytes());
                            }
                        }
                    }
                    None => println!("[Thread] too many threads, {:#x} is not run", start),
                }
            }
            // NtResumeThread(handle, *previous count)
            0x52 => if let (Some(was), true) = (t.resume(ctx.r10 as u32), ctx.rdx != 0) {
                mem.write_gva(ctx.rdx, &(was as u32).to_le_bytes());
            },
            // NtQueryInformationThread(ThreadAmILastThread): the last one ends the process
            0x25 if ctx.rdx == 12 => { mem.write_gva(ctx.r8, &(t.is_last() as u32).to_le_bytes()); }
            // NtWaitForSingleObject
            0x04 => {
                let waits = t.wait_for(&[ctx.r10], false, ctx.r8 as u32);
                t.give_turn(vcpu, mem, &mut gate.teb, &at, waits);
            }
            // NtWaitForMultipleObjects(count, handles, any, alertable, *timeout)
            0x5B => {
                let handles: Vec<u64> = (0..ctx.r10.min(64)).map(|n| u32_at(mem, ctx.rdx + 4 * n)).collect();
                let waits = t.wait_for(&handles, ctx.r8 & 0xFF != 0, a(mem, 4) as u32);
                t.give_turn(vcpu, mem, &mut gate.teb, &at, waits);
            }
            // NtDelayExecution, NtYieldExecution, NtWaitForAlertByThreadId
            0x34 | 0x46 | 0x1E4 => t.give_turn(vcpu, mem, &mut gate.teb, &at, Default::default()),
            // NtTerminateThread(0 or -2 = this thread)
            0x53 if matches!(ctx.r10, 0 | 0xFFFF_FFFE) => {
                if !t.end_current(vcpu, mem, &mut gate.teb) {
                    return Next::Stop("the last thread that could run has ended".into());
                }
            }
            _ => {}
        }
    }
    if ssn == 0x176 {
        return Next::Stop(format!("the protector showed an error message: '{}'", h.last_message.replace(['\r', '\n'], " ")));
    }
    if h.process_terminated {
        return Next::Stop(if gate.threads.is_some() { "the program ended the process".into() } else { h.protector_ended() });
    }
    Next::Go
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_cfg_bitmap_pair() {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x40_0000, 0x1000, None, 2);
        mem.write_gva(0x40_0000 + 0xC4, &0x00cd_0000u64.to_le_bytes());
        mem.write_gva(0x40_0000 + 0xCC, &0x0200_0000u64.to_le_bytes());
        assert_eq!(find_cfg_bitmap(&mem, 0x40_0000), Some((0x00cd_0000, 0x0200_0000)));
        assert_eq!(find_cfg_bitmap(&mem, 0x90_0000), None);
    }

    #[test]
    fn allowed_calls_set_every_bit_of_the_range() {
        let mut mem = GuestMemoryManager::new(16 << 20).unwrap();
        mem.map_virtual_memory(0x100_0000, 0x1000, None, 2); // a bitmap page that exists already and is zero
        allow_calls(&mut mem, Some((0x100_0000, 0x200_0000)), 0x1_0000, 0x1000);
        let mut b = [0u8; 0x42];
        assert!(mem.read_gva(0x100_0000 + 0x400 - 1, &mut b));
        assert_eq!((b[0], b[0x41]), (0, 0));
        assert!(b[1..0x41].iter().all(|x| *x == 0xFF));
        allow_calls(&mut mem, None, 0x1_0000, 0x1000);
    }
}
