//! Loading the driver and the kernel files as the Windows loader does: sections at their addresses, relocated.

use std::collections::HashMap;
use std::error::Error;
use std::path::PathBuf;

use goblin::pe::PE;

use crate::x64::driver::layout::*;
use crate::hypervisor::paging::PAGE_WRITABLE;
use crate::hypervisor::GuestMemoryManager;

pub struct Module {
    pub name: String,
    pub path: PathBuf,
    pub base: u64,
    pub size: u64,
    /// address -> name
    pub exports: HashMap<u64, String>,
    pub by_name: HashMap<String, u64>,
    /// A page without code or data, in a 2 MB block without code. That block stays executable.
    pub free_page: Option<u64>,
}

impl Module {
    /// Address and size of the parts that hold code, without the block of the free page.
    pub fn code_blocks(&self) -> Vec<(u64, u64)> {
        let end = self.base + self.size;
        match self.free_page {
            Some(p) => {
                let block = p & !(LARGE_PAGE - 1);
                [(self.base, block.saturating_sub(self.base)), (block + LARGE_PAGE, end.saturating_sub(block + LARGE_PAGE))]
                    .into_iter().filter(|b| b.1 != 0).collect()
            }
            None => vec![(self.base, self.size)],
        }
    }
    pub fn contains(&self, a: u64) -> bool {
        a >= self.base && a < self.base + self.size
    }
}

pub fn size_of_image(pe: &PE) -> u64 {
    pe.header.optional_header.map(|h| h.windows_fields.size_of_image as u64).unwrap_or(0)
}

/// The image at `base`, or why it cannot be moved there.
pub fn relocated(pe: &PE, bytes: &[u8], base: u64) -> Result<Vec<u8>, String> {
    let opt = pe.header.optional_header.ok_or("no optional header")?;
    let size = (size_of_image(pe) as usize + 0xFFF) & !0xFFF;
    if size == 0 || size > 0x2000_0000 {
        return Err(format!("the image size {:#x} makes no sense", size));
    }
    let mut img = vec![0u8; size];
    let head = (opt.windows_fields.size_of_headers as usize).min(bytes.len()).min(size);
    img[..head].copy_from_slice(&bytes[..head]);
    for s in &pe.sections {
        let (va, off) = (s.virtual_address as usize, s.pointer_to_raw_data as usize);
        if va >= size || off >= bytes.len() {
            continue;
        }
        let virtual_size = if s.virtual_size == 0 { s.size_of_raw_data } else { s.virtual_size } as usize;
        let n = (s.size_of_raw_data as usize).min((virtual_size + 0xFFF) & !0xFFF).min(bytes.len() - off).min(size - va);
        img[va..va + n].copy_from_slice(&bytes[off..off + n]);
    }
    let delta = base.wrapping_sub(opt.windows_fields.image_base);
    if delta != 0 {
        match opt.data_directories.get_base_relocation_table().filter(|d| d.size != 0) {
            Some(dir) => relocate(&mut img, dir.virtual_address as usize, dir.size as usize, delta)?,
            None if pe.header.coff_header.characteristics & 1 != 0 => return Err("its relocations were removed".into()),
            None => {} // no absolute addresses in it
        }
        // Windows writes the real base into the header, too
        let at = u32::from_le_bytes(img[0x3C..0x40].try_into().unwrap()) as usize + 0x30;
        img.get_mut(at..at + 8).ok_or("bad header")?.copy_from_slice(&base.to_le_bytes());
    }
    Ok(img)
}

fn relocate(img: &mut [u8], start: usize, size: usize, delta: u64) -> Result<(), String> {
    let end = start.saturating_add(size).min(img.len());
    let mut at = start;
    while at + 8 <= end {
        let u32_at = |img: &[u8], a: usize| u32::from_le_bytes(img[a..a + 4].try_into().unwrap()) as usize;
        let (page, block) = (u32_at(img, at), u32_at(img, at + 4));
        if block < 8 {
            break;
        }
        for e in (at + 8..(at + block).min(end).saturating_sub(1)).step_by(2) {
            let v = u16::from_le_bytes([img[e], img[e + 1]]) as usize;
            let a = page + (v & 0xFFF);
            match v >> 12 {
                0 => {}
                10 if a + 8 <= img.len() => {
                    let p = u64::from_le_bytes(img[a..a + 8].try_into().unwrap()).wrapping_add(delta);
                    img[a..a + 8].copy_from_slice(&p.to_le_bytes());
                }
                t => return Err(format!("relocation of type {} at {:#x}", t, a)),
            }
        }
        at += block;
    }
    Ok(())
}

fn free_page(pe: &PE, img: &[u8]) -> Option<u64> {
    let block = LARGE_PAGE as usize;
    let code = |from: usize| pe.sections.iter().any(|s| s.characteristics & 0x2000_0000 != 0
        && (s.virtual_address as usize) < from + block && (s.virtual_address + s.virtual_size) as usize > from);
    (0..img.len() / block).map(|b| b * block).filter(|b| !code(*b))
        .flat_map(|b| (b..b + block).step_by(0x1000).rev())
        .find(|p| *p != 0 && img[*p..*p + 0x1000].iter().all(|x| *x == 0)).map(|p| p as u64)
}

/// Finds a kernel file in System32.
fn find(name: &str) -> Option<PathBuf> {
    if name.contains(['\\', '/']) {
        return None;
    }
    let system = PathBuf::from(crate::system::system32(""));
    [system.join(name), system.join("drivers").join(name)].into_iter().find(|p| p.is_file())
}

/// Maps the kernel files `names`. A name that does not exist is reported and left out.
pub fn load_kernel(mem: &mut GuestMemoryManager, names: &[String]) -> Result<Vec<Module>, Box<dyn Error>> {
    let mut out: Vec<Module> = Vec::new();
    let mut base = KERNEL;
    for name in names {
        if out.iter().any(|m| m.name.eq_ignore_ascii_case(name)) {
            continue;
        }
        let Some(path) = find(name) else {
            println!("[!] {} not found, calls into it will fail", name);
            continue;
        };
        let bytes = std::fs::read(&path)?;
        let pe = PE::parse(&bytes).map_err(|e| format!("{}: {}", name, e))?;
        let img = relocated(&pe, &bytes, base).map_err(|e| format!("{}: {}", name, e))?;
        mem.map_virtual_memory(base, img.len(), Some(&img), PAGE_WRITABLE);
        let mut m = Module { name: name.clone(), path, base, size: img.len() as u64, exports: HashMap::new(), by_name: HashMap::new(),
            free_page: free_page(&pe, &img).map(|p| base + p) };
        for e in pe.exports.iter().filter(|e| e.reexport.is_none() && e.rva != 0) {
            if let Some(n) = e.name {
                m.exports.entry(base + e.rva as u64).or_insert_with(|| n.to_string());
                m.by_name.insert(n.to_string(), base + e.rva as u64);
            }
        }
        base += (m.size + 2 * LARGE_PAGE - 1) & !(LARGE_PAGE - 1);
        out.push(m);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relocation_adds_the_difference() {
        let mut img = vec![0u8; 0x3000];
        img[0x1010..0x1018].copy_from_slice(&0x1_4000_1234u64.to_le_bytes());
        // one block for page 0x1000: entry 0x010 of type 10, one padding entry
        img[0x2000..0x200C].copy_from_slice(&[0, 0x10, 0, 0, 12, 0, 0, 0, 0x10, 0xA0, 0, 0]);
        relocate(&mut img, 0x2000, 12, 0x1000_0000).unwrap();
        assert_eq!(img[0x1010..0x1018], 0x1_5000_1234u64.to_le_bytes());
        img[0x2008..0x200A].copy_from_slice(&[0x10, 0x30]); // a type that does not exist in 64-bit files
        assert!(relocate(&mut img, 0x2000, 12, 1).is_err());
    }
}
