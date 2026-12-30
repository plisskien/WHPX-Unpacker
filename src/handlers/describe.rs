//! Readable text for a register value (string, UNICODE_STRING, bytes), for the logging breakpoints.

use crate::hypervisor::GuestMemoryManager;

fn is_text_byte(b: u8) -> bool {
    (0x20..0x7F).contains(&b) || b == b'\t' || b == b'\r' || b == b'\n'
}

/// Reads up to `len` bytes at `gva`, shrinking the request until it fits in mapped memory.
fn read_best_effort(guest_mem: &GuestMemoryManager, gva: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let mut n = len;
    while n > 0 {
        if guest_mem.read_gva(gva, &mut buf[..n]) {
            buf.truncate(n);
            return buf;
        }
        // Retry with whatever remains in the first page
        let to_page_end = (0x1000 - (gva & 0xFFF)) as usize;
        n = if n > to_page_end { to_page_end } else { n / 2 };
    }
    Vec::new()
}

/// Heuristically describes what a raw argument value points at in guest memory:
/// OBJECT_ATTRIBUTES, UNICODE_STRING, a NUL-terminated ANSI string or a NUL-terminated UTF-16 string.
/// Returns None for small integers and for pointers that do not look like text.
pub fn describe_arg(guest_mem: &GuestMemoryManager, val: u64) -> Option<String> {
    if val < 0x10000 {
        return None;
    }
    let head = read_best_effort(guest_mem, val, 0x40);
    if head.len() < 4 {
        return None;
    }

    let read_ptr = |off: usize| -> u64 {
        if head.len() >= off + 8 {
            u64::from_le_bytes(head[off..off + 8].try_into().unwrap())
        } else {
            0
        }
    };

    // OBJECT_ATTRIBUTES { Length = 0x30, RootDirectory, ObjectName*, ... }
    if head.len() >= 0x18 && u32::from_le_bytes(head[0..4].try_into().unwrap()) == 0x30 {
        let name_ptr = read_ptr(0x10);
        if name_ptr >= 0x10000 {
            if let Some(s) = read_unicode_struct_text(guest_mem, name_ptr) {
                return Some(format!("OBJECT_ATTRIBUTES.ObjectName L\"{}\"", s));
            }
        }
    }

    // UNICODE_STRING { Length, MaximumLength, pad, Buffer* }
    if let Some(s) = read_unicode_struct_text(guest_mem, val) {
        return Some(format!("UNICODE_STRING L\"{}\"", s));
    }

    // NUL-terminated ANSI
    let ansi_len = head.iter().take_while(|b| is_text_byte(**b)).count();
    if ansi_len >= 4 && (ansi_len == head.len() || head[ansi_len] == 0) {
        let full = read_best_effort(guest_mem, val, 256);
        let n = full.iter().take_while(|b| is_text_byte(**b)).count();
        return Some(format!("ANSI \"{}\"", String::from_utf8_lossy(&full[..n])));
    }

    // NUL-terminated UTF-16
    let wide_len = head.chunks_exact(2).take_while(|c| c[1] == 0 && is_text_byte(c[0])).count();
    if wide_len >= 4 && (wide_len * 2 + 1 >= head.len() || head[wide_len * 2] == 0) {
        let full = read_best_effort(guest_mem, val, 512);
        let chars: Vec<u16> = full
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|c| *c != 0)
            .collect();
        return Some(format!("WIDE L\"{}\"", String::from_utf16_lossy(&chars)));
    }

    None
}

/// The texts that the arguments of a call lead to: directly, or through a LARGE_STRING { Length, MaximumLength, Buffer }, as
/// the calls for windows use it. `window`: only then a LARGE_STRING is looked for.
pub fn texts_of(guest_mem: &GuestMemoryManager, args: &[u64], wide: bool, window: bool) -> Vec<String> {
    args.iter().filter_map(|a| {
        if let Some(t) = describe_arg(guest_mem, *a) {
            return Some(t);
        }
        let mut b = [0u8; 16];
        if !window || *a < 0x10000 || !guest_mem.read_gva(*a, &mut b) {
            return None;
        }
        let n = u32::from_le_bytes(b[..4].try_into().unwrap());
        let at = if wide { u64::from_le_bytes(b[8..].try_into().unwrap()) } else { u32::from_le_bytes(b[8..12].try_into().unwrap()) as u64 };
        if (2..0x800).contains(&n) { describe_arg(guest_mem, at) } else { None }
    }).collect()
}

/// Reads a UNICODE_STRING at `gva` if it is structurally valid and its buffer is mostly printable.
fn read_unicode_struct_text(guest_mem: &GuestMemoryManager, gva: u64) -> Option<String> {
    let mut hdr = [0u8; 16];
    if !guest_mem.read_gva(gva, &mut hdr) {
        return None;
    }
    let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
    let max = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
    let buf_ptr = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    if len < 2 || len % 2 != 0 || len > 0x800 || max < len || buf_ptr < 0x10000 {
        return None;
    }
    let raw = read_best_effort(guest_mem, buf_ptr, len);
    if raw.len() < len {
        return None;
    }
    let chars: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let printable = chars.iter().filter(|c| **c >= 0x20 && **c < 0x7F).count();
    if printable * 10 < chars.len() * 8 {
        return None;
    }
    Some(String::from_utf16_lossy(&chars))
}
