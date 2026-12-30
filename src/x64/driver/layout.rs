//! Guest addresses of a driver run.

/// The driver, on its own 2 MB blocks: the no-execute bit is switched per block.
pub const DRIVER: u64 = 0xFFFF_F806_8000_0000;
/// The kernel files follow each other from here, each on its own 2 MB blocks.
pub const KERNEL: u64 = 0xFFFF_F803_1000_0000;
pub const LARGE_PAGE: u64 = 0x20_0000;

pub const POOL: u64 = 0xFFFF_A000_1000_0000;
pub const POOL_SIZE: u64 = 0x4000_0000;
/// Views made with MmMapIoSpace.
pub const VIEWS: u64 = 0xFFFF_D080_0000_0000;

/// Views of sections in the user part of the system process.
pub const USER_VIEWS: u64 = 0x0000_01F0_0000_0000;

pub const STACK_TOP: u64 = 0xFFFF_B000_0010_0000;
pub const STACK_SIZE: u64 = 0x1_0000;

/// Processor block, descriptor tables, exception stubs.
pub const SYSTEM: u64 = 0xFFFF_C000_0000_0000;
pub const KPCR: u64 = SYSTEM;
pub const GDT: u64 = SYSTEM + 0x1_0000;
pub const TSS: u64 = SYSTEM + 0x1_1000;
pub const IDT: u64 = SYSTEM + 0x1_2000;
/// Stack of the exception stubs.
pub const FAULT_STACK_TOP: u64 = SYSTEM + 0x1_8000;
/// A function that was started by this tool returns to it.
pub const RETURNED: u64 = SYSTEM + 0x1_9000;

pub const SHARED_DATA: u64 = 0xFFFF_F780_0000_0000;
