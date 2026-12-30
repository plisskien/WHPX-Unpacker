//! 32-bit (x86) programs, the way 64-bit Windows runs them (WOW64).
//!
//! The guest stays in long mode and the program runs in compatibility mode, as on real Windows, so paging, the
//! no-execute trap on the original code and the dump are shared with the 64-bit path. What differs is in this folder:
//!
//! | File | What it does |
//! | --- | --- |
//! | `layout.rs` | Addresses below 4 GB and the segment selectors |
//! | `loader.rs` | PEB32, module list, imports, clean copies of the SysWOW64 DLLs |
//! | `syscall.rs` | System calls with 4-byte arguments and 32-bit structures |
//! | `process.rs` | Copies the 32-bit helper process, maps the file, stack and start registers |
//! | `gate.rs` | Where system calls leave the guest |
//! | `exception.rs` | Exceptions with the x86 CONTEXT |
//! | `api_trace.rs` | Log of calls into DLLs behind the entry point (`--run-original`) |
//! | `threads.rs` | Threads that take turns behind the entry point (`--run-original`) |
//! | `window.rs` | Answers for window functions behind the entry point (`--run-original`) |
//!
//! A program that switches to 64-bit mode itself and uses `syscall` takes the ordinary 64-bit path.

pub mod api_trace;
pub mod exception;
pub mod gate;
pub mod layout;
pub mod loader;
pub mod process;
pub mod syscall;
pub mod threads;
pub mod window;
