use std::path::Path;
use goblin::pe::PE;

/// Supported protector engine and version targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectorType {
    /// VMProtect 3.x min protection: plain entry in file-backed .text, virtualized .vmp0 blocks.
    Vmp3Min,
    /// VMProtect with a packed layout: .text without file data. The version is not decided here.
    VmpPacked,
    /// VMProtect code pattern without a packed layout. The version is not decided here.
    VmpPattern,
    /// Themida 3.x (SecureEngine): .themida / .boot sections, encrypted original sections, entry in .boot.
    Themida,
    /// Ordinary PE without a protector stub.
    NotPacked,
    /// Unsupported or unrecognized protector template.
    Unknown,
}

/// Comprehensive detection assessment result.
#[derive(Debug, Clone)]
pub struct DetectionInfo {
    pub protector: ProtectorType,
    pub is_64bit: bool,
    pub reason: String,
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Analyzes PE headers, signatures, DIE hints, imports, and exports to select the optimal bypass profile.
pub fn check_protector_with_hints(
    path: &Path,
    bytes: &[u8],
    pe: &PE,
    die_hint: Option<&str>,
    family_hint: Option<&str>,
) -> DetectionInfo {
    let is_64 = pe.is_64;
    let entry_rva = pe.entry;

    // 1. Locate entry point section and check if plain code
    let mut entry_sec_name: Option<String> = None;
    let mut entry_in_plain_code = false;
    let mut has_packed_text = false;
    let mut numbered_section_collision = false;

    // DIE Numbered Section Collision detection:
    // Identifies sequential numbered sections (e.g. prefix0 + prefix1) even if section names are completely randomized!
    for s in &pe.sections {
        if let Ok(name) = s.name() {
            let n = name.to_lowercase();
            if n.ends_with('0') && n.len() >= 2 {
                let prefix = &n[..n.len() - 1];
                let peer = format!("{}1", prefix);
                if pe.sections.iter().any(|other| other.name().ok().map(|x| x.to_lowercase()) == Some(peer.clone())) {
                    numbered_section_collision = true;
                }
            }
        }
    }

    for sec in &pe.sections {
        let name = sec.name().unwrap_or("").to_lowercase();
        let v_start = sec.virtual_address as usize;
        let v_end = v_start + sec.virtual_size as usize;

        if entry_rva >= v_start && entry_rva < v_end {
            entry_sec_name = Some(if name.is_empty() { "<unnamed>".to_string() } else { name.clone() });
            let is_code_perm = (sec.characteristics & (0x20 | 0x2000_0000)) != 0;
            let is_file_backed = sec.size_of_raw_data > 0;
            if is_code_perm && is_file_backed {
                let off = sec.pointer_to_raw_data as usize;
                let raw = sec.size_of_raw_data as usize;
                if off + raw <= bytes.len() {
                    let ent = crate::shannon_entropy(&bytes[off..off + raw.min(0x10000)]);
                    if ent < 7.0 {
                        entry_in_plain_code = true;
                    }
                }
            }
        }

        if (name == ".text" || name == "code") && sec.size_of_raw_data == 0 {
            has_packed_text = true;
        }
    }

    // 2. Signature Scanning across binary bytes:
    // VMProtect Signatures:
    let has_vmp_vm_pattern = contains_subslice(bytes, &[0x03, 0x32, 0xd8, 0x7e]); // 0x7ED83203

    // VMProtect "pack the output file" with renamed sections (the author picks the names). Structural proof, independent of names:
    // original .text without file data + a non-standard executable section of packed data (entropy >= 7.5)
    // + (a non-standard virtual-only executable section > 1 MB, or one import per DLL = import protection).
    let std_names = [".text", "code", ".code", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".idata", ".edata",
                     ".tls", ".fptable", ".00cfg", ".gfids", ".crt", ".bss", "_rdata", ".didat", ".retplne"];
    let is_nonstd = |n: &str| !std_names.contains(&n);
    let mut packed_data_sec = false;
    let mut vm_virtual_sec = false;
    for s in &pe.sections {
        let n = s.name().unwrap_or("").to_lowercase();
        let exec = (s.characteristics & 0x2000_0000) != 0;
        if !is_nonstd(&n) || !exec {
            continue;
        }
        if s.size_of_raw_data == 0 && s.virtual_size > (1 << 20) {
            vm_virtual_sec = true;
        }
        let off = s.pointer_to_raw_data as usize;
        let raw = s.size_of_raw_data as usize;
        if raw >= 0x10000 && off + raw <= bytes.len()
            && crate::shannon_entropy(&bytes[off..off + raw.min(0x100000)]) >= 7.5 {
            packed_data_sec = true;
        }
    }
    let mut per_dll: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for imp in &pe.imports {
        *per_dll.entry(imp.dll.to_lowercase()).or_insert(0) += 1;
    }
    let one_import_per_dll = !per_dll.is_empty() && per_dll.values().all(|&n| n == 1);
    // Entry point in a non-standard executable section that has file data (the start-up stub), next to the empty
    // original .text and the empty VM section: enough without the entropy limit. VMProtect's mutated and virtualised
    // code pulls the average of the stub section down to about 7.1 .. 7.3.
    let entry_in_stub = pe.sections.iter().any(|s| {
        let n = s.name().unwrap_or("").to_lowercase();
        is_nonstd(&n) && s.characteristics & 0x2000_0000 != 0 && s.size_of_raw_data >= 0x10000
            && entry_rva >= s.virtual_address as usize
            && entry_rva < s.virtual_address as usize + s.virtual_size as usize
    });
    let renamed_vmp_layout = has_packed_text
        && ((packed_data_sec && (vm_virtual_sec || one_import_per_dll)) || (vm_virtual_sec && entry_in_stub));
    if renamed_vmp_layout {
        println!("[*] Structural VMProtect packed layout: .text without file data, packed exec section, vm_virtual_sec={}, one_import_per_dll={}",
            vm_virtual_sec, one_import_per_dll);
    }

    // Hints from DIE or CLI:
    let die_lower = die_hint.unwrap_or("").to_lowercase();
    let family_lower = family_hint.unwrap_or("").to_lowercase();

    let die_is_vmp = die_lower.contains("vmprotect") || family_lower == "vmp" || family_lower == "vmprotect";

    let die_is_themida = die_lower.contains("themida") || die_lower.contains("winlicense")
        || die_lower.contains("securengine") || family_lower == "themida";

    // Themida / WinLicense (SecureEngine): the ".themida" and ".boot" section names are a definitive fingerprint.
    // The original program sections are present but encrypted; the entry point lives in .boot. There is no need to
    // require the hint, the section names alone identify it.
    let mut has_themida_sec = false;
    let mut has_boot_sec = false;
    for s in &pe.sections {
        let n = s.name().unwrap_or("").to_lowercase();
        if n.contains("themida") {
            has_themida_sec = true;
        }
        if n == ".boot" {
            has_boot_sec = true;
        }
    }

    // 3. Decision Matrix:

    // Case 0: Themida 3.x (checked first; its section names do not clash with VMProtect layouts).
    if die_is_themida || has_themida_sec || (has_boot_sec && !entry_in_plain_code) {
        return DetectionInfo {
            protector: ProtectorType::Themida,
            is_64bit: is_64,
            reason: format!(
                "Themida 3.x SecureEngine detected (die_hint={}, .themida={}, .boot={}, entry_sec='{}')",
                die_is_themida, has_themida_sec, has_boot_sec,
                entry_sec_name.clone().unwrap_or_else(|| "unknown".to_string())
            ),
        };
    }

    // Case 1: VMProtect Family (by DIE hint, VM handler pattern, or numbered collision)
    let is_vmp_family = die_is_vmp || has_vmp_vm_pattern || numbered_section_collision
        || renamed_vmp_layout;

    if is_vmp_family {
        // Sub-case 2A: VMProtect Min-Protection
        // Plain entry point in file-backed uncompressed code section with normal entropy
        if entry_in_plain_code && !has_packed_text && !renamed_vmp_layout {
            return DetectionInfo {
                protector: ProtectorType::Vmp3Min,
                is_64bit: is_64,
                reason: "VMProtect 3.x min-protection (plain entry point in file-backed uncompressed code)".to_string(),
            };
        }

        // Sub-case 2B: packed VMProtect
        if has_packed_text || numbered_section_collision || !entry_in_plain_code {
            let ep_sec = entry_sec_name.clone().unwrap_or_else(|| "unknown".to_string());
            return DetectionInfo {
                protector: ProtectorType::VmpPacked,
                is_64bit: is_64,
                reason: format!(
                    "packed VMProtect layout, version not decided here (vmp_pattern={}, collision={}, renamed_layout={}, entry_sec='{}')",
                    has_vmp_vm_pattern, numbered_section_collision, renamed_vmp_layout, ep_sec
                ),
            };
        }

        // Sub-case 2C: VMProtect code pattern, no packed layout
        return DetectionInfo {
            protector: ProtectorType::VmpPattern,
            is_64bit: is_64,
            reason: format!(
                "VMProtect code pattern, version not decided here (pattern_7ed={})",
                has_vmp_vm_pattern
            ),
        };
    }

    // Case 2: ordinary executable
    if entry_in_plain_code && !has_packed_text {
        return DetectionInfo {
            protector: ProtectorType::NotPacked,
            is_64bit: is_64,
            reason: "Standard executable with uncompressed headers and file-backed sections".to_string(),
        };
    }

    // Default: Unknown / unsupported protector
    DetectionInfo {
        protector: ProtectorType::Unknown,
        is_64bit: is_64,
        reason: format!("Unknown or unsupported protector variant for {:?}", path.file_name()),
    }
}
