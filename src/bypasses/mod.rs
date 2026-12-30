//! Protector detection (`check`), the guest loader (`loader`) and the templates, one folder per protector.
//!
//! How to add a template: `wiki/Write-a-template-with-AI.md`.

pub mod check;
pub mod loader;
pub mod vmprotect;
pub mod themida;

use std::path::Path;
use goblin::pe::PE;
use crate::template::PackerAddon;

pub use check::{check_protector_with_hints, ProtectorType, DetectionInfo};
pub use vmprotect::{Vmp3120, Vmp38, Vmp3910};
pub use themida::Themida3;

/// All templates. Auto mode tries every one of them, best match with the file layout first.
pub const TEMPLATES: &[&str] = &["vmp3_12_0", "vmp3_9_4_and_3_10_4", "vmp3_8_1_and_3_8_4",
    "themida3_1_8_0_and_3_2_2_22_and_3_2_4_52"];

/// Retrieve a profile addon by name.
pub fn get_profile(name: &str) -> Option<Box<dyn PackerAddon>> {
    match name.to_lowercase().as_str() {
        "vmp3_12_0" => Some(Box::new(Vmp3120)),
        "vmp3_9_4_and_3_10_4" | "vmp3_9_10" | "vmp3_9_4" | "vmp3_10_4" => Some(Box::new(Vmp3910)),
        "vmp3_8_1_and_3_8_4" | "vmp3_8" | "vmp3_8_1" | "vmp3_8_4" => Some(Box::new(Vmp38)),
        "themida3_1_8_0_and_3_2_2_22_and_3_2_4_52" | "themida" | "themida3_1_8_0" | "themida3_2_2_22"
            | "themida3_2_4_52" => Some(Box::new(Themida3)),
        _ => None,
    }
}

/// Automatically detect protector and instantiate the corresponding addon profile with hints.
pub fn auto_detect_addon_with_hints(
    path: &Path,
    bytes: &[u8],
    pe: &PE,
    die_hint: Option<&str>,
    family_hint: Option<&str>,
) -> (Box<dyn PackerAddon>, DetectionInfo) {
    let info = check_protector_with_hints(path, bytes, pe, die_hint, family_hint);
    let addon: Box<dyn PackerAddon> = match info.protector {
        ProtectorType::Themida => Box::new(Themida3),
        // The runner tries every template. This one, the best fit by file layout, is used when the runner is
        // skipped (trace and breakpoint options).
        _ => crate::runner::rank_versions(TEMPLATES, pe, bytes).first()
            .and_then(|t| get_profile(t.0)).unwrap_or_else(|| Box::new(Vmp3120)),
    };
    (addon, info)
}

/// "auto" and every template with its description.
pub fn list_profiles() -> Vec<(&'static str, &'static str)> {
    let mut v = vec![("auto", "Tries every template, best match first, until one reaches the entry point")];
    v.extend(TEMPLATES.iter().filter_map(|n| Some((*n, get_profile(n)?.description()))));
    v
}
