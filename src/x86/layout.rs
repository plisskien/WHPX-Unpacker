//! Guest addresses for 32-bit programs (everything below 4 GB) and the selectors of a WOW64 thread.

/// Selectors a 32-bit program sees on 64-bit Windows.
pub const CS32: u16 = 0x23;
pub const DS32: u16 = 0x2B;
pub const FS32: u16 = 0x53;

/// The protected file as it is on disk (view of section 0xcafe0000).
pub const OWN_FILE: u64 = 0x3000_0000;
/// Strings and other data the emulator adds for the PEB and the loader lists.
pub const LOADER_DATA: u64 = 0x2F00_0000;
pub const LOADER_DATA_SIZE: u64 = 0x10_0000;
/// SysWOW64 DLLs the program imports and the helper process does not have.
pub const EXTRA_DLLS: u64 = 0x5000_0000;
pub const EXTRA_DLLS_END: u64 = 0x5F00_0000;

/// Section handle, DLL and address of its clean view. The handles are the ones the 64-bit handler uses.
pub const VIEWS: [(u64, &str, u64); 13] = [
    (0xcafe_0001, "ntdll.dll", 0x3800_0000),
    (0xcafe_0002, "kernel32.dll", 0x3900_0000),
    (0xcafe_0003, "kernelbase.dll", 0x3A00_0000),
    (0xcafe_0004, "vcruntime140.dll", 0x3B00_0000),
    (0xcafe_0005, "ucrtbase.dll", 0x3C00_0000),
    (0xcafe_0006, "ole32.dll", 0x3D00_0000),
    (0xcafe_0007, "combase.dll", 0x3E00_0000),
    (0xcafe_0008, "user32.dll", 0x3F00_0000),
    (0xcafe_0009, "advapi32.dll", 0x4000_0000),
    (0xcafe_000a, "ws2_32.dll", 0x4100_0000),
    (0xcafe_000b, "bcrypt.dll", 0x4200_0000),
    (0xcafe_000c, "shell32.dll", 0x4300_0000),
    (0xcafe_000d, "oleaut32.dll", 0x4500_0000),
];

/// The Control Flow Guard bitmap (32 MB), if Windows has put the helper's one where the program goes. Free up to MORE_ALLOC in
/// `syscall.rs`.
pub const CFG_BITMAP: u64 = 0x4600_0000;
pub const CFG_BITMAP_SIZE: u64 = 0x200_0000;

/// Highest user address of a 32-bit program without the large-address flag.
pub const USER_SPACE_END: u64 = 0x7FFF_0000;
