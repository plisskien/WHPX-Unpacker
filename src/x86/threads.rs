//! Threads of a 32-bit program behind its entry point (`--run-original`).
//!
//! There is one virtual CPU, so the threads take turns. The turn changes when a thread sleeps, waits or ends. A thread
//! that never does that keeps the CPU. A thread that was created suspended starts with ResumeThread.
//!
//! Every thread has its own stack, TEB and static TLS data. DLLs and TLS callbacks are not told about new and ended
//! threads, and the exit code of a thread is lost.
//!
//! A wait for a thread ends when that thread has ended. Every other wait succeeds at once, as before.

use std::collections::VecDeque;

use crate::x64::exception::Interrupted;
use crate::x64::syscall::{vad_seed, MEM_COMMIT, MEM_PRIVATE};
use crate::x64::threads::{fresh, give_program_tls, make_tls, Wait};
use crate::bypasses::loader::parse_peb32_modules;
use crate::hypervisor::{GuestMemoryManager, Vcpu};
use crate::x86::{exception, process};

/// Each thread gets a block with 512 KB of stack, its TEBs and its TLS data behind it. The blocks end below the
/// synthetic code pages, the last one holds the TLS data of the main thread.
const BLOCKS: u64 = 0x2F20_0000;
const BLOCK_SIZE: u64 = 0x10_0000;
const STACK_SIZE: u64 = 0x8_0000;
/// Threads that live at the same time. The block of one that has ended is used again.
const MAX_THREADS: u64 = 11;
const MAIN_TLS: u64 = BLOCKS + MAX_THREADS * BLOCK_SIZE;
/// The 64-bit TEB of a WOW64 thread takes two pages, the 32-bit one lies behind it.
const TEB32: u64 = 0x2000;
const FIRST_HANDLE: u32 = 0x7E00_0010;
const TLS_SPACE: u64 = 0x4_0000;

struct Thread {
    context: exception::Context,
    teb: u64,
    handle: u32,
    waits: Wait,
    suspended: bool,
}

pub struct Threads {
    gdt_gpa: u64,
    exit_thread: u32,
    current: u32,
    others: VecDeque<Thread>,
    made: u64,
    blocks: u64,
    free: Vec<u64>,
    /// Where the thread goes on that got its turn last. Read by the call log, which must not show it as a call.
    pub switched_to: Option<u64>,
}

fn put(mem: &mut GuestMemoryManager, a: u64, v: u64) {
    mem.write_gva(a, &(v as u32).to_le_bytes());
}

fn modules(mem: &GuestMemoryManager, teb: u64) -> Vec<u64> {
    let mut b = [0u8; 4];
    mem.read_gva(teb + 0x30, &mut b);
    parse_peb32_modules(mem, u32::from_le_bytes(b) as u64).into_iter().map(|m| m.1 as u64).collect()
}

impl Threads {
    /// Call it at the entry point: the main thread gets its static TLS data. `exit_thread` = ntdll32!NtTerminateThread,
    /// where a thread function returns to.
    pub fn new(mem: &mut GuestMemoryManager, gdt_gpa: u64, exit_thread: u64, main_teb: u64, program: u64) -> Self {
        let modules = modules(mem, main_teb);
        give_program_tls(mem, main_teb + 0x2C, &modules, program, MAIN_TLS, false);
        Self { gdt_gpa, exit_thread: exit_thread as u32, current: 0, others: VecDeque::new(), made: 0, blocks: 0, free: Vec::new(), switched_to: None }
    }

    /// Queue a new thread. Returns its handle and id, None = too many threads.
    pub fn create(&mut self, vcpu: &Vcpu, mem: &mut GuestMemoryManager, main_teb: u64, start: u64, argument: u64, suspended: bool) -> Option<(u32, u32)> {
        let again = self.free.pop();
        if again.is_none() && self.blocks == MAX_THREADS {
            return None;
        }
        let block = again.unwrap_or(BLOCKS + self.blocks * BLOCK_SIZE);
        self.made += 1;
        let (top, tebs) = (block + STACK_SIZE, block + STACK_SIZE);
        let teb = tebs + TEB32;
        let activation = teb + 0x1000;
        let tls = activation + 0x1000;
        fresh(mem, block, tls + TLS_SPACE - block);
        if again.is_none() {
            self.blocks += 1;
            vad_seed(block, tls + TLS_SPACE - block, block, 0x04, 0x04, MEM_COMMIT, MEM_PRIVATE);
        }
        let mut old = vec![0u8; TEB32 as usize + 0x1000];
        mem.read_gva(main_teb - TEB32, &mut old);
        mem.write_gva(tebs, &old);

        let mut id = [0u8; 4];
        let modules = modules(mem, main_teb);
        make_tls(mem, &modules, tls, TLS_SPACE, false);
        mem.read_gva(main_teb + 0x24, &mut id);
        let id = u32::from_le_bytes(id) + 4 * self.made as u32;
        let seh = process::final_seh_handler(mem, main_teb);
        let record = top - 0x20;
        put(mem, record, 0xFFFF_FFFF);
        put(mem, record + 4, seh);
        // ExceptionList, StackBase, StackLimit, Self, thread id, TLS array, LastError, activation contexts, DeallocationStack
        for (o, v) in [(0x00, record), (0x04, top), (0x08, block), (0x18, teb), (0x24, id as u64),
            (0x2C, tls), (0x34, 0), (0x1A8, activation), (0xE0C, block), (0xF94, 0), (0xFB4, 0)] {
            put(mem, teb + o, v);
        }
        mem.write_gva(teb + 0xE10, &[0u8; 64 * 4]); // TlsSlots
        // an empty ACTIVATION_CONTEXT_STACK: no frame, a list that points to itself, next cookie, id
        for (o, v) in [(0x04, activation + 4), (0x08, activation + 4), (0x10, 1), (0x14, 1)] {
            put(mem, activation + o, v);
        }

        // the thread function returns (ret 4) into NtTerminateThread(0, 0)
        let esp = top - 0x100;
        put(mem, esp, self.exit_thread as u64);
        put(mem, esp + 4, argument);
        let context = exception::new_thread(&exception::save(vcpu, &Interrupted { rip: start, rsp: esp, rflags: 0x202 }));
        let handle = FIRST_HANDLE + 4 * self.made as u32;
        println!("[Thread] #{} created{}: start {:#x}, argument {:#x}, TEB {:#x}", self.made, if suspended { " suspended" } else { "" }, start, argument, teb);
        self.others.push_back(Thread { context, teb, handle, waits: Wait::default(), suspended });
        Some((handle, id))
    }

    pub fn is_last(&self) -> bool {
        self.others.is_empty()
    }

    /// The thread that has this handle and has not ended, 0 = none.
    fn alive(&self, handle: u64) -> u32 {
        self.others.iter().find(|t| t.handle as u64 == handle).map(|t| t.handle).unwrap_or(0)
    }

    /// NtResumeThread. True = it was suspended.
    pub fn resume(&mut self, handle: u32) -> Option<bool> {
        self.others.iter_mut().find(|t| t.handle == handle).map(|t| std::mem::take(&mut t.suspended))
    }

    fn start_next(&mut self, vcpu: &Vcpu, mem: &mut GuestMemoryManager, teb: &mut u64) -> bool {
        let Some(i) = self.others.iter().position(|t| t.waits.over() && !t.suspended) else { return false };
        let t = self.others.remove(i).unwrap();
        self.current = t.handle;
        *teb = t.teb;
        process::set_teb(vcpu, mem, self.gdt_gpa, t.teb);
        self.switched_to = exception::load(vcpu, &t.context);
        true
    }

    /// The current thread sleeps or waits for others. It goes on at `at` when it is its turn.
    pub fn give_turn(&mut self, vcpu: &Vcpu, mem: &mut GuestMemoryManager, teb: &mut u64, at: &Interrupted, waits: Wait) {
        if !self.others.iter().any(|t| t.waits.over() && !t.suspended) {
            return;
        }
        let me = Thread { context: exception::save(vcpu, at), teb: *teb, handle: self.current, waits, suspended: false };
        self.start_next(vcpu, mem, teb);
        self.others.push_back(me);
    }

    /// The current thread ends. False = no other thread can run.
    pub fn end_current(&mut self, vcpu: &Vcpu, mem: &mut GuestMemoryManager, teb: &mut u64) -> bool {
        println!("[Thread] {} ended", if self.current == 0 { "main thread".to_string() } else { format!("#{}", (self.current - FIRST_HANDLE) / 4) });
        for t in self.others.iter_mut() {
            t.waits.ended(self.current);
        }
        if self.current != 0 {
            self.free.push(BLOCKS + (*teb - BLOCKS) / BLOCK_SIZE * BLOCK_SIZE);
        }
        self.start_next(vcpu, mem, teb)
    }

    /// What a wait for these handles has to wait for. `timeout`: address of the time-out, 0 = for ever.
    pub fn wait_for(&self, handles: &[u64], any: bool, timeout: u32) -> Wait {
        if timeout == 0 { Wait::several(handles, any, |h| self.alive(h)) } else { Wait::default() }
    }
}
