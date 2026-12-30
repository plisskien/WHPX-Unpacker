//! 64-bit kernel drivers (.sys).
//!
//! The driver runs in ring 0 of the guest, next to a copy of the real `ntoskrnl.exe` that is only read from disk. Nothing
//! is loaded into the Windows this tool runs on, and no call is passed on to it.
//!
//! Either the driver or the kernel is executable, never both. So each call into the kernel faults once and is seen here,
//! also calls from virtualized code. What happens then is decided in `answers.rs`: plain helper functions run their real
//! code, everything else gets an answer from this tool.
//!
//! | File | What is in it |
//! | --- | --- |
//! | `layout.rs` | Guest addresses |
//! | `cpu.rs` | Descriptor tables and registers of a processor in ring 0 |
//! | `image.rs` | Loading and relocating the driver and the kernel files |
//! | `kernel.rs` | Memory pool, handles, the objects a driver looks at |
//! | `answers.rs` | Answers for kernel functions |
//! | `events.rs` | `--events`: made-up events for the registered callbacks and device requests |
//! | `run.rs` | The run loop, the log, the dumps, and `--follow` (reuses `src/follow.rs`) |

mod answers;
mod cpu;
mod events;
mod image;
mod kernel;
mod layout;
mod run;

pub use run::{parse_coverage_list, run};
