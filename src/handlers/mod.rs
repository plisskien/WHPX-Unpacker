//! VM exits that are the same for all kinds of files: CPUID, MSRs, I/O ports. `describe` makes register values readable
//! for the logs. System calls are in `x64/syscall.rs` and `x86/syscall.rs`.

pub mod cpuid;
pub mod ioport;
pub mod msr;
pub mod describe;

pub use cpuid::handle_cpuid;
pub use ioport::handle_io_port;
pub use msr::handle_msr;
pub use describe::describe_arg;
