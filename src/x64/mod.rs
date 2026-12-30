//! 64-bit (x64) programs, and 64-bit kernel drivers in `driver`.
//!
//! | File | What it does |
//! | --- | --- |
//! | `modules.rs` | Adds the system DLLs a program imports to the module lists of the guest |
//! | `syscall.rs` | System calls |
//! | `exception.rs` | Exceptions with the x64 CONTEXT |
//! | `api_trace.rs` | Log of calls into DLLs behind the entry point (`--run-original`) |
//! | `driver/` | Kernel drivers (`.sys`), which run in ring 0 of the guest |
//!
//! The parts both kinds of programs use are outside: `hypervisor`, `handlers`, `bypasses`, `network.rs`.

pub mod api_trace;
pub mod driver;
pub mod exception;
pub mod modules;
pub mod syscall;
pub mod threads;
