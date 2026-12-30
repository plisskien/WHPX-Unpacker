//! Threads of a 64-bit EXE behind its entry point (`--run-original`). The 32-bit side is `x86/threads.rs`.
//!
//! There is one virtual CPU, so the threads take turns. The turn changes when a thread sleeps, waits or ends. A thread
//! that never does that keeps the CPU. A thread that was created suspended starts with ResumeThread.
//!
//! Every thread has its own stack, TEB and static TLS data. DLLs and TLS callbacks are not told about new and ended
//! threads, and the exit code of a thread is lost. A wait for a thread ends when that thread has ended. Every other wait
//! succeeds at once.

use std::collections::VecDeque;

use crate::bypasses::loader::list_modules64;
use crate::hypervisor::paging::PAGE_WRITABLE;
use crate::hypervisor::{GuestMemoryManager, Vcpu};
use crate::x64::exception::{self, Interrupted};
use crate::x64::syscall::{vad_seed, MEM_COMMIT, MEM_PRIVATE};

/// Nothing is mapped here: a thread function returns to it.
pub const THREAD_DONE: u64 = 0x7FF1_0000_0000;
/// Each thread gets a block: 1 MB of stack, its TEB, an activation context stack, and its TLS data.
const BLOCKS: u64 = 0x30_0000_0000;
const BLOCK_SIZE: u64 = 0x40_0000;
const STACK_SIZE: u64 = 0x10_0000;
const TEB_SIZE: u64 = 0x2000;
const TLS_SPACE: u64 = 0x10_0000;
/// Threads that live at the same time. The block of one that has ended is used again.
const MAX_THREADS: u64 = 16;
/// Static TLS data of the main thread.
const MAIN_TLS: u64 = BLOCKS - BLOCK_SIZE;
const TLS_ENTRIES: u64 = 0x200;
const FIRST_HANDLE: u32 = 0x7E00_0010;

/// The threads a thread waits for: all of the list, or one of them. An empty list = it can run.
#[derive(Default, Clone)]
pub struct Wait {
    pub handles: Vec<u32>,
    pub any: bool,
}

impl Wait {
    pub fn over(&self) -> bool {
        self.handles.is_empty()
    }

    pub fn ended(&mut self, handle: u32) {
        if self.any && self.handles.contains(&handle) {
            self.handles.clear();
        }
        self.handles.retain(|h| *h != handle);
    }

    /// NtWaitForMultipleObjects: `alive` gives the handle of a thread that still runs. Everything else is signalled.
    pub fn several(handles: &[u64], any: bool, alive: impl Fn(u64) -> u32) -> Self {
        let handles: Vec<u32> = handles.iter().map(|h| alive(*h)).collect();
        if any && handles.contains(&0) { Self::default() } else { Self { handles: handles.into_iter().filter(|h| *h != 0).collect(), any } }
    }
}

struct Thread {
    context: Vec<u8>,
    teb: u64,
    handle: u32,
    waits: Wait,
    suspended: bool,
}

pub struct Threads {
    main_teb: u64,
    current: u32,
    teb: u64,
    others: VecDeque<Thread>,
    made: u64,
    blocks: u64,
    free: Vec<u64>,
    /// Where the thread goes on that got its turn last. Read by the call log, which must not show it as a call.
    pub switched_to: Option<u64>,
}

fn u64_at(mem: &GuestMemoryManager, a: u64) -> u64 {
    let mut b = [0u8; 8];
    if mem.read_gva(a, &mut b) { u64::from_le_bytes(b) } else { 0 }
}

fn put(mem: &mut GuestMemoryManager, a: u64, v: u64) {
    mem.write_gva(a, &v.to_le_bytes());
}

/// Zeroed memory, also where a thread has used it before.
pub fn fresh(mem: &mut GuestMemoryManager, a: u64, size: u64) {
    mem.ensure_virtual_memory(a, size as usize, PAGE_WRITABLE);
    mem.write_gva(a, &vec![0u8; size as usize]);
}

/// (start and end of the data, address of the index, size of the zeros behind the data) of a module's TLS directory.
fn tls_directory(mem: &GuestMemoryManager, base: u64, wide: bool) -> Option<(u64, u64, u64, u64)> {
    let (step, directories) = if wide { (8, 112) } else { (4, 96) };
    let pointer = |a: u64| if wide { u64_at(mem, a) } else { u64_at(mem, a) & 0xFFFF_FFFF };
    let mut b = [0u8; 4];
    mem.read_gva(base + 0x3C, &mut b);
    let nt = base + u32::from_le_bytes(b) as u64;
    mem.read_gva(nt + 24 + directories + 9 * 8, &mut b);
    let d = base + u32::from_le_bytes(b) as u64;
    (d != base && pointer(d + 2 * step) != 0)
        .then(|| (pointer(d), pointer(d + step), pointer(d + 2 * step), u64_at(mem, d + 4 * step) & 0xFFFF_FFFF))
}

/// Give the program itself static TLS data, as the Windows loader does before the first instruction: a free index, and
/// the data for the main thread. The modules around it come from another process and have theirs already. `slot`: where
/// the TEB holds the address of the array.
pub fn give_program_tls(mem: &mut GuestMemoryManager, slot: u64, modules: &[u64], program: u64, area: u64, wide: bool) {
    let Some((_, _, index_at, _)) = tls_directory(mem, program, wide) else { return };
    let step = if wide { 8 } else { 4 };
    let used = modules.iter().filter(|m| **m != program).filter_map(|m| tls_directory(mem, *m, wide))
        .map(|d| (u64_at(mem, d.2) & 0xFFFF_FFFF) + 1).filter(|n| *n < TLS_ENTRIES).max().unwrap_or(0);
    let mut old = vec![0u8; (used * step) as usize];
    let array = if wide { u64_at(mem, slot) } else { u64_at(mem, slot) & 0xFFFF_FFFF };
    if array != 0 {
        mem.read_gva(array, &mut old);
    }
    mem.write_gva(index_at, &(used as u32).to_le_bytes());
    fresh(mem, area, TLS_SPACE.min(0x4_0000));
    make_tls(mem, &[program], area, TLS_SPACE.min(0x4_0000), wide);
    mem.write_gva(area, &old);
    mem.write_gva(slot, &area.to_le_bytes()[..step as usize]);
}

/// The static TLS data of a new thread at `area`: an array with one pointer per module, then a fresh copy of each
/// module's data.
pub fn make_tls(mem: &mut GuestMemoryManager, modules: &[u64], area: u64, space: u64, wide: bool) {
    let step = if wide { 8 } else { 4 };
    let mut next = area + TLS_ENTRIES * step;
    for &base in modules {
        let Some((start, end, index_at, zero)) = tls_directory(mem, base, wide) else { continue };
        let index = u64_at(mem, index_at) & 0xFFFF_FFFF;
        let size = end.wrapping_sub(start);
        if index >= TLS_ENTRIES || size.saturating_add(zero) > area + space - next {
            continue;
        }
        let mut data = vec![0u8; size as usize];
        mem.read_gva(start, &mut data);
        mem.write_gva(next, &data);
        mem.write_gva(area + step * index, &next.to_le_bytes()[..step as usize]);
        next += (size + zero + 0x3F) & !0x3F;
    }
}

impl Threads {
    /// Call it at the entry point: the main thread gets its static TLS data.
    pub fn new(mem: &mut GuestMemoryManager, main_teb: u64, program: u64) -> Self {
        let modules: Vec<u64> = list_modules64(mem, main_teb).into_iter().map(|m| m.1).collect();
        give_program_tls(mem, main_teb + 0x58, &modules, program, MAIN_TLS, true);
        Self { main_teb, current: 0, teb: main_teb, others: VecDeque::new(), made: 0, blocks: 0, free: Vec::new(), switched_to: None }
    }

    /// TEB of the thread that runs.
    pub fn teb(&self) -> u64 {
        self.teb
    }

    pub fn is_last(&self) -> bool {
        self.others.is_empty()
    }

    /// Queue a new thread. Returns its handle, id and TEB. None = too many threads.
    fn create(&mut self, vcpu: &Vcpu, mem: &mut GuestMemoryManager, start: u64, argument: u64, suspended: bool) -> Option<(u32, u64, u64)> {
        let again = self.free.pop();
        if again.is_none() && self.blocks == MAX_THREADS {
            return None;
        }
        let block = again.unwrap_or(BLOCKS + self.blocks * BLOCK_SIZE);
        self.made += 1;
        let top = block + STACK_SIZE;
        let (teb, activation) = (top + 0x1000, top + 0x1000 + TEB_SIZE);
        let tls = activation + 0x1000;
        fresh(mem, block, tls + TLS_SPACE - block);
        if again.is_none() {
            self.blocks += 1;
            vad_seed(block, tls + TLS_SPACE - block, block, 0x04, 0x04, MEM_COMMIT, MEM_PRIVATE);
        }
        let mut old = vec![0u8; TEB_SIZE as usize];
        mem.read_gva(self.main_teb, &mut old);
        mem.write_gva(teb, &old);
        let modules: Vec<u64> = list_modules64(mem, self.main_teb).into_iter().map(|m| m.1).collect();
        make_tls(mem, &modules, tls, TLS_SPACE, true);

        let id = (u64_at(mem, self.main_teb + 0x48) & 0xFFFF_FFFF) + 4 * self.made;
        // StackBase, StackLimit, Self, ClientId.UniqueThread, TLS array, activation contexts, DeallocationStack,
        // TlsExpansionSlots, FlsData
        for (o, v) in [(0x08, top), (0x10, block), (0x30, teb), (0x48, id), (0x58, tls), (0x2C8, activation), (0x1478, block), (0x1780, 0), (0x17C8, 0)] {
            put(mem, teb + o, v);
        }
        mem.write_gva(teb + 0x68, &[0u8; 4]); // LastErrorValue
        mem.write_gva(teb + 0x1480, &[0u8; 64 * 8]); // TlsSlots
        // an empty ACTIVATION_CONTEXT_STACK: no frame, a list that points to itself, next cookie, id
        put(mem, activation + 0x08, activation + 0x08);
        put(mem, activation + 0x10, activation + 0x08);
        put(mem, activation + 0x18, 1 << 32);
        put(mem, activation + 0x20, 1);

        // as after a call: RSP = 8 mod 16, the return address on top, room for four arguments above it
        let rsp = top - 0x108;
        put(mem, rsp, THREAD_DONE);
        let mut context = exception::save(vcpu, &Interrupted { rip: start, rsp, rflags: 0x202 });
        context[0x78..0x98].fill(0); // RAX RCX RDX RBX
        context[0xA0..0xF8].fill(0); // RBP to R15
        context[0x80..0x88].copy_from_slice(&argument.to_le_bytes()); // RCX
        let handle = FIRST_HANDLE + 4 * self.made as u32;
        println!("[Thread] #{} created{}: start {:#x}, argument {:#x}, TEB {:#x}", self.made, if suspended { " suspended" } else { "" }, start, argument, teb);
        self.others.push_back(Thread { context, teb, handle, waits: Wait::default(), suspended });
        Some((handle, id, teb))
    }

    fn start_next(&mut self, vcpu: &Vcpu) -> bool {
        let Some(i) = self.others.iter().position(|t| t.waits.over() && !t.suspended) else { return false };
        let t = self.others.remove(i).unwrap();
        self.current = t.handle;
        self.teb = t.teb;
        exception::set_gs_base(vcpu, t.teb);
        self.switched_to = Some(exception::load(vcpu, &t.context));
        true
    }

    /// The current thread sleeps or waits for others. It goes on at `at` when it is its turn.
    fn give_turn(&mut self, vcpu: &Vcpu, at: &Interrupted, waits: Wait) -> bool {
        if !self.others.iter().any(|t| t.waits.over() && !t.suspended) {
            return false;
        }
        let me = Thread { context: exception::save(vcpu, at), teb: self.teb, handle: self.current, waits, suspended: false };
        self.start_next(vcpu);
        self.others.push_back(me);
        true
    }

    /// The current thread ends. False = no other thread can run.
    pub fn end_current(&mut self, vcpu: &Vcpu) -> bool {
        println!("[Thread] {} ended", if self.current == 0 { "main thread".to_string() } else { format!("#{}", (self.current - FIRST_HANDLE) / 4) });
        for t in self.others.iter_mut() {
            t.waits.ended(self.current);
        }
        if self.current != 0 {
            self.free.push(BLOCKS + (self.teb - BLOCKS) / BLOCK_SIZE * BLOCK_SIZE);
        }
        self.start_next(vcpu)
    }

    /// The thread that has this handle and has not ended, 0 = none.
    fn alive(&self, handle: u64) -> u32 {
        self.others.iter().find(|t| t.handle as u64 == handle).map(|t| t.handle).unwrap_or(0)
    }

    /// After a system call was answered: do what it means for the threads. RAX holds the answer already, `at` is where
    /// the caller goes on. False = the last thread that could run has ended.
    pub fn after_call(&mut self, vcpu: &Vcpu, mem: &mut GuestMemoryManager, c: &crate::template::SyscallContext, at: &Interrupted) -> bool {
        let arg = |mem: &GuestMemoryManager, n: u64| u64_at(mem, c.rsp + 8 * n); // n counts from 1; from 5 on they are on the stack
        match c.ssn {
            // NtCreateThreadEx(*handle, access, attributes, process, start, argument, flags, zero bits, stack size, maximum, list)
            0xC9 if c.r9 == u64::MAX => {
                let (start, argument, flags, list) = (arg(mem, 5), arg(mem, 6), arg(mem, 7), arg(mem, 11));
                let Some((handle, id, teb)) = self.create(vcpu, mem, start, argument, flags & 1 != 0) else {
                    println!("[Thread] too many threads, {:#x} is not run", start);
                    return true;
                };
                put(mem, c.r10, handle as u64);
                // PS_ATTRIBUTE_LIST { size, { attribute, size, pointer, returned }... }: client id and TEB address
                let count = if list != 0 { (u64_at(mem, list).min(0x400).saturating_sub(8)) / 32 } else { 0 };
                for a in (0..count).map(|n| list + 8 + 32 * n) {
                    let to = u64_at(mem, a + 16);
                    match u64_at(mem, a) {
                        0x1_0003 if to != 0 => {
                            let process = u64_at(mem, self.main_teb + 0x40);
                            put(mem, to, process);
                            put(mem, to + 8, id);
                        }
                        0x1_0004 if to != 0 => put(mem, to, teb),
                        _ => {}
                    }
                }
            }
            // NtResumeThread(handle, *previous count)
            0x52 => {
                if let Some(t) = self.others.iter_mut().find(|t| t.handle as u64 == c.r10) {
                    let was = std::mem::take(&mut t.suspended);
                    if c.rdx != 0 {
                        mem.write_gva(c.rdx, &(was as u32).to_le_bytes());
                    }
                }
            }
            // NtQueryInformationThread(ThreadAmILastThread): the last one ends the process
            0x25 if c.rdx == 12 => { mem.write_gva(c.r8, &(self.is_last() as u32).to_le_bytes()); }
            // NtWaitForSingleObject(handle, alertable, *timeout)
            0x04 => {
                let waits = if c.r8 == 0 { Wait::several(&[c.r10], false, |h| self.alive(h)) } else { Wait::default() };
                self.give_turn(vcpu, at, waits);
            }
            // NtWaitForMultipleObjects(count, handles, any, alertable, *timeout)
            0x5B => {
                let handles: Vec<u64> = (0..c.r10.min(64)).map(|n| u64_at(mem, c.rdx + 8 * n)).collect();
                let waits = if arg(mem, 5) == 0 { Wait::several(&handles, c.r8 & 0xFF != 0, |h| self.alive(h)) } else { Wait::default() };
                self.give_turn(vcpu, at, waits);
            }
            // NtDelayExecution, NtYieldExecution, NtWaitForAlertByThreadId
            0x34 | 0x46 | 0x1E4 => { self.give_turn(vcpu, at, Wait::default()); }
            // NtTerminateThread(0 or -2 = this thread)
            0x53 if matches!(c.r10, 0 | 0xFFFF_FFFF_FFFF_FFFE) => return self.end_current(vcpu),
            _ => {}
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thread_gets_its_own_tls_data() {
        let mut mem = GuestMemoryManager::new(32 << 20).unwrap();
        let (base, area) = (0x1_4000_0000u64, 0x30_0000_0000u64);
        mem.map_virtual_memory(base, 0x3000, None, PAGE_WRITABLE);
        mem.map_virtual_memory(area, TLS_SPACE as usize, None, PAGE_WRITABLE);
        mem.write_gva(base + 0x3C, &0x80u32.to_le_bytes());
        mem.write_gva(base + 0x80 + 24 + 112 + 72, &0x1000u32.to_le_bytes());
        for (o, v) in [(0u64, base + 0x2000), (8, base + 0x2008), (16, base + 0x1100), (32, 0x20)] {
            put(&mut mem, base + 0x1000 + o, v);
        }
        mem.write_gva(base + 0x1100, &3u32.to_le_bytes());
        mem.write_gva(base + 0x2000, b"template");
        make_tls(&mut mem, &[base], area, TLS_SPACE, true);
        let array = area;
        // the program itself: index 0 to 3 are taken by the module above
        let (program, main) = (0x1_5000_0000u64, area + 0x20_0000);
        let image: Vec<u8> = { let mut v = vec![0u8; 0x3000]; mem.read_gva(base, &mut v); v };
        mem.map_virtual_memory(program, 0x3000, Some(&image), PAGE_WRITABLE);
        for (o, v) in [(0u64, program + 0x2000), (8, program + 0x2008), (16, program + 0x1100)] {
            put(&mut mem, program + 0x1000 + o, v);
        }
        put(&mut mem, program + 0x1200, array); // stands for the slot in the TEB
        give_program_tls(&mut mem, program + 0x1200, &[base, program], program, main, true);
        assert_eq!((u64_at(&mem, program + 0x1100) as u32, u64_at(&mem, program + 0x1200)), (4, main));
        assert_eq!(u64_at(&mem, main + 3 * 8), u64_at(&mem, array + 3 * 8), "the other module keeps its data");
        assert_eq!(u64_at(&mem, u64_at(&mem, main + 4 * 8)), u64::from_le_bytes(*b"template"));
        let data = u64_at(&mem, array + 3 * 8);
        assert!(data > array && data != base + 0x2000);
        assert_eq!((u64_at(&mem, data), u64_at(&mem, data + 8)), (u64::from_le_bytes(*b"template"), 0));
        assert_eq!(u64_at(&mem, array), 0, "no module has index 0");
    }

    #[test]
    fn waits_end_when_the_threads_end() {
        let alive = |h: u64| if h > 100 { h as u32 } else { 0 };
        let mut all = Wait::several(&[101, 102, 5], false, alive);
        all.ended(101);
        assert!(!all.over(), "one thread still runs");
        all.ended(102);
        assert!(all.over());
        let mut any = Wait::several(&[101, 102], true, alive);
        any.ended(102);
        assert!(any.over());
        assert!(Wait::several(&[101, 5], true, alive).over(), "an event counts as signalled");
    }
}
