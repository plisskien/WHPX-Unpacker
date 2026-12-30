use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};

pub const PAGE_PRESENT: u64 = 1 << 0;
pub const PAGE_WRITABLE: u64 = 1 << 1;
pub const PAGE_USER: u64 = 1 << 2;

/// Guest addresses below this hold the emulator's own tables. Nothing of the program may be mapped there.
pub const SYSTEM_AREA_END: u64 = 0x4_0000;

pub struct GuestMemoryManager {
    host_base: *mut u8,
    size: usize,
    pub next_alloc_gpa: u64,
    pub pml4_gpa: u64,
}

impl GuestMemoryManager {
    pub fn new(size: usize) -> Result<Self, String> {
        let host_base = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        } as *mut u8;

        if host_base.is_null() {
            return Err("Failed to allocate guest physical memory via VirtualAlloc".to_string());
        }

        let pml4_gpa = 0x1000;
        let mut mgr = Self {
            host_base,
            size,
            next_alloc_gpa: SYSTEM_AREA_END,
            pml4_gpa,
        };

        mgr.write_phys(pml4_gpa, &[0u8; 4096]);
        mgr.identity_map_system_area();

        Ok(mgr)
    }

    pub fn host_ptr(&self) -> *const u8 {
        self.host_base
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn alloc_page(&mut self) -> u64 {
        let gpa = self.next_alloc_gpa;
        self.next_alloc_gpa += 4096;
        assert!((self.next_alloc_gpa as usize) <= self.size, "Guest physical memory exhausted!");
        unsafe {
            std::ptr::write_bytes(self.host_base.add(gpa as usize), 0, 4096);
        }
        gpa
    }

    pub fn read_phys(&self, gpa: u64, buf: &mut [u8]) {
        assert!((gpa as usize + buf.len()) <= self.size);
        unsafe {
            std::ptr::copy_nonoverlapping(self.host_base.add(gpa as usize), buf.as_mut_ptr(), buf.len());
        }
    }

    pub fn write_phys(&mut self, gpa: u64, data: &[u8]) {
        assert!((gpa as usize + data.len()) <= self.size);
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), self.host_base.add(gpa as usize), data.len());
        }
    }

    fn read_phys_u64(&self, gpa: u64) -> u64 {
        let mut bytes = [0u8; 8];
        self.read_phys(gpa, &mut bytes);
        u64::from_ne_bytes(bytes)
    }

    fn write_phys_u64(&mut self, gpa: u64, val: u64) {
        self.write_phys(gpa, &val.to_ne_bytes());
    }

    /// Map the emulator's own tables and stubs (page tables, GDT, IDT, ring 0 stack) at their physical address, for
    /// ring 0 only. Page 0 stays unmapped, so that a null pointer faults as on Windows. The rest of the low addresses
    /// is free: 32-bit programs have their stack and heaps there.
    fn identity_map_system_area(&mut self) {
        let pdpt_gpa = 0x2000;
        let pd_gpa = 0x3000;
        let pt_gpa = 0x4000;

        for table in [pdpt_gpa, pd_gpa, pt_gpa] {
            self.write_phys(table, &[0u8; 4096]);
        }

        self.write_phys_u64(self.pml4_gpa, pdpt_gpa | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER);
        self.write_phys_u64(pdpt_gpa, pd_gpa | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER);
        self.write_phys_u64(pd_gpa, pt_gpa | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER);

        for page in 1..SYSTEM_AREA_END / 4096 {
            self.write_phys_u64(pt_gpa + page * 8, page * 4096 | PAGE_PRESENT | PAGE_WRITABLE);
        }
    }

    pub fn map_page(&mut self, gva: u64, gpa: u64, flags: u64) {
        let pml4_idx = ((gva >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((gva >> 30) & 0x1FF) as usize;
        let pd_idx   = ((gva >> 21) & 0x1FF) as usize;
        let pt_idx   = ((gva >> 12) & 0x1FF) as usize;

        let pml4_entry_addr = self.pml4_gpa + (pml4_idx as u64 * 8);
        let pml4_entry = self.read_phys_u64(pml4_entry_addr);
        let pdpt_gpa = if (pml4_entry & PAGE_PRESENT) == 0 {
            let new_pdpt = self.alloc_page();
            self.write_phys_u64(pml4_entry_addr, new_pdpt | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER);
            new_pdpt
        } else {
            pml4_entry & 0x000F_FFFF_FFFF_F000
        };

        let pdpt_entry_addr = pdpt_gpa + (pdpt_idx as u64 * 8);
        let pdpt_entry = self.read_phys_u64(pdpt_entry_addr);
        let pd_gpa = if (pdpt_entry & PAGE_PRESENT) == 0 {
            let new_pd = self.alloc_page();
            self.write_phys_u64(pdpt_entry_addr, new_pd | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER);
            new_pd
        } else {
            pdpt_entry & 0x000F_FFFF_FFFF_F000
        };

        let pd_entry_addr = pd_gpa + (pd_idx as u64 * 8);
        let pd_entry = self.read_phys_u64(pd_entry_addr);
        let pt_gpa = if (pd_entry & PAGE_PRESENT) == 0 {
            let new_pt = self.alloc_page();
            self.write_phys_u64(pd_entry_addr, new_pt | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER);
            new_pt
        } else {
            pd_entry & 0x000F_FFFF_FFFF_F000
        };

        let pt_entry_addr = pt_gpa + (pt_idx as u64 * 8);
        self.write_phys_u64(pt_entry_addr, (gpa & 0x000F_FFFF_FFFF_F000) | flags | PAGE_PRESENT | PAGE_USER);
    }

    pub fn ensure_virtual_memory(&mut self, gva_start: u64, size: usize, flags: u64) {
        let page_start = gva_start & !0xFFF;
        let page_end = (gva_start + size as u64 + 0xFFF) & !0xFFF;
        let num_pages = ((page_end - page_start) / 4096) as usize;

        for i in 0..num_pages {
            let cur_gva = page_start + (i as u64 * 4096);
            if self.translate_gva(cur_gva).is_none() {
                let phys_gpa = self.alloc_page();
                self.map_page(cur_gva, phys_gpa, flags | PAGE_WRITABLE);
            }
        }
    }

    pub fn map_virtual_memory(&mut self, gva_start: u64, size: usize, data: Option<&[u8]>, flags: u64) {
        let page_start = gva_start & !0xFFF;
        let page_end = (gva_start + size as u64 + 0xFFF) & !0xFFF;
        let num_pages = ((page_end - page_start) / 4096) as usize;

        for i in 0..num_pages {
            let cur_gva = page_start + (i as u64 * 4096);
            let phys_gpa = self.alloc_page();

            if let Some(d) = data {
                let chunk_start_in_range = cur_gva.saturating_sub(gva_start) as usize;
                let chunk_end_in_range = ((cur_gva + 4096).saturating_sub(gva_start) as usize).min(d.len());

                if chunk_start_in_range < d.len() {
                    let page_offset = if cur_gva < gva_start { (gva_start - cur_gva) as usize } else { 0 };
                    let to_copy = chunk_end_in_range - chunk_start_in_range;
                    if to_copy > 0 {
                        let chunk = &d[chunk_start_in_range..chunk_start_in_range + to_copy];
                        self.write_phys(phys_gpa + page_offset as u64, chunk);
                    }
                }
            }

            self.map_page(cur_gva, phys_gpa, flags | PAGE_WRITABLE);
        }
    }

    /// Set or clear the no-execute bit of every mapped 4 KB page in the range. Call it before the vCPU runs
    /// (no TLB flush is done). A later `map_page` of the same address clears the bit again.
    pub fn set_no_execute(&mut self, gva_start: u64, size: u64, on: bool) -> usize {
        const NX: u64 = 1 << 63;
        let table = |e: u64| e & 0x000F_FFFF_FFFF_F000;
        let mut done = 0;
        let mut gva = gva_start & !0xFFF;
        while gva < gva_start + size {
            let mut t = self.pml4_gpa;
            let mut ok = true;
            for shift in [39, 30, 21] {
                let e = self.read_phys_u64(t + ((gva >> shift) & 0x1FF) * 8);
                if e & PAGE_PRESENT == 0 || (shift != 39 && e & (1 << 7) != 0) {
                    ok = false;
                    break;
                }
                t = table(e);
            }
            if ok {
                let a = t + ((gva >> 12) & 0x1FF) * 8;
                let e = self.read_phys_u64(a);
                if e & PAGE_PRESENT != 0 {
                    self.write_phys_u64(a, if on { e | NX } else { e & !NX });
                    done += 1;
                }
            }
            gva += 0x1000;
        }
        done
    }

    /// Set or clear the no-execute bit of all 2 MB blocks that the range touches, without changing the bits of their
    /// pages. The CPU can still have the old translation.
    pub fn set_no_execute_blocks(&mut self, gva_start: u64, size: u64, on: bool) {
        const NX: u64 = 1 << 63;
        let table = |e: u64| e & 0x000F_FFFF_FFFF_F000;
        for block in gva_start >> 21..=(gva_start + size.max(1) - 1) >> 21 {
            let gva = block << 21;
            let pml4_entry = self.read_phys_u64(self.pml4_gpa + ((gva >> 39) & 0x1FF) * 8);
            if pml4_entry & PAGE_PRESENT == 0 { continue; }
            let pdpt_entry = self.read_phys_u64(table(pml4_entry) + ((gva >> 30) & 0x1FF) * 8);
            if pdpt_entry & PAGE_PRESENT == 0 || pdpt_entry & (1 << 7) != 0 { continue; }
            let at = table(pdpt_entry) + ((gva >> 21) & 0x1FF) * 8;
            let e = self.read_phys_u64(at);
            if e & PAGE_PRESENT != 0 {
                self.write_phys_u64(at, if on { e | NX } else { e & !NX });
            }
        }
    }

    /// Physical address of the page table entry of a mapped 4 KB page.
    pub fn entry_address(&self, gva: u64) -> Option<u64> {
        let mut t = self.pml4_gpa;
        for shift in [39, 30, 21] {
            let e = self.read_phys_u64(t + ((gva >> shift) & 0x1FF) * 8);
            if e & PAGE_PRESENT == 0 || (shift != 39 && e & (1 << 7) != 0) {
                return None;
            }
            t = e & 0x000F_FFFF_FFFF_F000;
        }
        let at = t + ((gva >> 12) & 0x1FF) * 8;
        (self.read_phys_u64(at) & PAGE_PRESENT != 0).then_some(at)
    }

    pub fn entry(&self, at: u64) -> u64 {
        self.read_phys_u64(at)
    }

    /// The CPU can still have the old translation.
    pub fn set_entry(&mut self, at: u64, value: u64) {
        self.write_phys_u64(at, value);
    }

    pub fn translate_gva(&self, gva: u64) -> Option<u64> {
        let pml4_idx = ((gva >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((gva >> 30) & 0x1FF) as usize;
        let pd_idx   = ((gva >> 21) & 0x1FF) as usize;
        let pt_idx   = ((gva >> 12) & 0x1FF) as usize;
        let offset   = gva & 0xFFF;

        let pml4_entry = self.read_phys_u64(self.pml4_gpa + (pml4_idx as u64 * 8));
        if (pml4_entry & PAGE_PRESENT) == 0 { return None; }
        let pdpt_gpa = pml4_entry & 0x000F_FFFF_FFFF_F000;

        let pdpt_entry = self.read_phys_u64(pdpt_gpa + (pdpt_idx as u64 * 8));
        if (pdpt_entry & PAGE_PRESENT) == 0 { return None; }
        if (pdpt_entry & (1 << 7)) != 0 {
            let base_gpa = pdpt_entry & 0x000F_FFFF_C000_0000;
            return Some(base_gpa + (gva & 0x3FFF_FFFF));
        }
        let pd_gpa = pdpt_entry & 0x000F_FFFF_FFFF_F000;

        let pd_entry = self.read_phys_u64(pd_gpa + (pd_idx as u64 * 8));
        if (pd_entry & PAGE_PRESENT) == 0 { return None; }
        if (pd_entry & (1 << 7)) != 0 {
            let base_gpa = pd_entry & 0x000F_FFFF_FFE0_0000;
            return Some(base_gpa + (gva & 0x1F_FFFF));
        }
        let pt_gpa = pd_entry & 0x000F_FFFF_FFFF_F000;

        let pt_entry = self.read_phys_u64(pt_gpa + (pt_idx as u64 * 8));
        if (pt_entry & PAGE_PRESENT) == 0 { return None; }
        let page_gpa = pt_entry & 0x000F_FFFF_FFFF_F000;

        Some(page_gpa + offset)
    }

    pub fn read_gva(&self, mut gva: u64, buf: &mut [u8]) -> bool {
        let mut read = 0;
        while read < buf.len() {
            let offset_in_page = (gva & 0xFFF) as usize;
            let bytes_in_page = (4096 - offset_in_page).min(buf.len() - read);

            let gpa = match self.translate_gva(gva) {
                Some(p) => p,
                None => return false,
            };

            self.read_phys(gpa, &mut buf[read..read + bytes_in_page]);
            read += bytes_in_page;
            gva += bytes_in_page as u64;
        }
        true
    }

    pub fn write_gva(&mut self, mut gva: u64, data: &[u8]) -> bool {
        let mut written = 0;
        while written < data.len() {
            let offset_in_page = (gva & 0xFFF) as usize;
            let bytes_in_page = (4096 - offset_in_page).min(data.len() - written);

            let gpa = match self.translate_gva(gva) {
                Some(p) => p,
                None => return false,
            };

            self.write_phys(gpa, &data[written..written + bytes_in_page]);
            written += bytes_in_page;
            gva += bytes_in_page as u64;
        }
        true
    }
}

impl Drop for GuestMemoryManager {
    fn drop(&mut self) {
        if !self.host_base.is_null() {
            unsafe {
                VirtualFree(self.host_base as *mut _, 0, MEM_RELEASE);
            }
        }
    }
}
