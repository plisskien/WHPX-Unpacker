//! Scrambled samples: live malware is kept on disk only as "SCRAMBLED-SAMPLE\n" + 64 key bytes + XOR data, so it can
//! never be started by accident. `read` undoes that in memory only; once a scrambled target was read, `write` stores
//! every dump in the same form.
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

const MAGIC: &[u8] = b"SCRAMBLED-SAMPLE\n";
static SEALED: AtomicBool = AtomicBool::new(false);

fn xor(data: &mut [u8], key: &[u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i % key.len()];
    }
}

pub fn read<P: AsRef<Path>>(path: P) -> std::io::Result<Vec<u8>> {
    let raw = std::fs::read(path)?;
    if !raw.starts_with(MAGIC) || raw.len() < MAGIC.len() + 64 {
        return Ok(raw);
    }
    SEALED.store(true, Ordering::Relaxed);
    let (key, body) = raw[MAGIC.len()..].split_at(64);
    let mut out = body.to_vec();
    xor(&mut out, key);
    Ok(out)
}

pub fn write<P: AsRef<Path>>(path: P, data: &[u8]) -> std::io::Result<()> {
    if !SEALED.load(Ordering::Relaxed) {
        return std::fs::write(path, data);
    }
    let key: Vec<u8> = (0..64u32).map(|i| (i.wrapping_mul(151).wrapping_add(93) & 0xff) as u8 | 1).collect();
    let mut out = [MAGIC, &key].concat();
    let start = out.len();
    out.extend_from_slice(data);
    xor(&mut out[start..], &key);
    std::fs::write(path, out)
}