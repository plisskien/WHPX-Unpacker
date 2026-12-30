//! `--wrong a,b`: answer the named checks of a protector wrongly on purpose, as a debugger, a virtual machine or a
//! patched file would. If the protector then stops, it really makes that check; if it goes on, it does not (or
//! ignores the result). The check lists at the top of the templates were made with this. `follow-check` is no lie to the protector:
//! it lets the guest run every instruction of `--follow` and compares it with what `interpret.rs` makes of it.
use std::sync::OnceLock;

static SET: OnceLock<Vec<String>> = OnceLock::new();

pub const NAMES: &[&str] = &[
    "peb-debugged", "nt-global-flag", "heap-flags", "debug-port", "debug-object", "debug-object-type", "kernel-debugger",
    "shared-kd", "thread-hidden", "titanhide", "driver-list", "close-exception", "trap-cpuid", "trap-lost", "debug-registers",
    "cpuid-hypervisor", "cpuid-vendor", "smbios-vm", "own-file", "image-memory", "follow-check",
];

pub fn init(list: &[String]) -> Result<(), String> {
    if let Some(bad) = list.iter().find(|x| !NAMES.contains(&x.as_str())) {
        return Err(format!("--wrong {}: unknown check, known are {}", bad, NAMES.join(", ")));
    }
    let _ = SET.set(list.to_vec());
    Ok(())
}

pub fn is(name: &str) -> bool {
    debug_assert!(NAMES.contains(&name));
    SET.get().map(|s| s.iter().any(|x| x == name)).unwrap_or(false)
}
