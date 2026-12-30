//! Builds the guest for a 32-bit file: a copy of the 32-bit notepad.exe, the target, a stack and the start registers.

use std::error::Error;
use std::path::Path;

use crate::x64::syscall::{vad_seed, MEM_COMMIT, MEM_PRIVATE};
use crate::hypervisor::paging::{PAGE_WRITABLE, SYSTEM_AREA_END};
use crate::hypervisor::{GdtBuilder, GuestMemoryManager, Vcpu};
use crate::shadow::process::MemoryRegion;
use crate::shadow::ShadowProcess;
use crate::template::{GuestSetupContext, PackerAddon, TargetType};
use crate::x86::{gate, layout};
use crate::DLL_RETURN_TRAP_32;
use windows_sys::Win32::System::Hypervisor::{WHvX64RegisterFs, WHV_REGISTER_VALUE, WHV_X64_SEGMENT_REGISTER};

const STACK_SIZE: u64 = 0x10_0000;
/// The helper process gets random addresses. The target's range is reserved in it, but what Windows has put there before
/// that (the first stack, for example) stays. Then a new one is started.
const HELPER_TRIES: usize = 60;

pub struct Prepared {
    pub esp: u64,
    pub teb: u64,
    pub peb: u64,
    pub gate: gate::Gate,
}

pub struct Target<'a> {
    pub pe: &'a goblin::pe::PE<'a>,
    pub bytes: &'a [u8],
    pub path: &'a Path,
    pub kind: TargetType,
    pub image_base: u64,
    pub entry: u64,
    pub image_size: usize,
}

fn u32_at(mem: &GuestMemoryManager, a: u64) -> u64 {
    let mut b = [0u8; 4];
    if mem.read_gva(a, &mut b) { u32::from_le_bytes(b) as u64 } else { 0 }
}

fn overlaps(regions: &[MemoryRegion], base: u64, size: u64) -> bool {
    regions.iter().any(|r| base < r.base_address + r.size as u64 && r.base_address < base + size)
}

/// First free range for the stack, low in memory as on Windows.
fn free_stack(regions: &[MemoryRegion], image: (u64, u64)) -> Option<u64> {
    (0x10_0000..layout::LOADER_DATA - STACK_SIZE).step_by(0x1_0000)
        .find(|&b| !overlaps(regions, b, STACK_SIZE) && (b + STACK_SIZE <= image.0 || b >= image.0 + image.1))
}

/// Takes the image of notepad.exe out of the copy if it lies in `image`, where an EXE goes. Windows picks one address for
/// notepad.exe and keeps it while the file is in use, so a new helper does not help. An EXE takes its place in the PEB and
/// the module list. True = it was taken out.
fn drop_helper_image(regions: &mut Vec<MemoryRegion>, peb: u64, image: (u64, u64)) -> bool {
    let Some(own) = regions.iter().find(|r| peb >= r.base_address && peb + 0xC <= r.base_address + r.size as u64).map(|r| {
        let at = (peb - r.base_address) as usize + 8; // PEB32.ImageBaseAddress
        u32::from_le_bytes(r.data[at..at + 4].try_into().unwrap()) as u64
    }) else { return false };
    let hit = own != 0 && regions.iter().any(|r| r.alloc_base == own && r.base_address < image.1 && image.0 < r.base_address + r.size as u64);
    if hit {
        regions.retain(|r| r.alloc_base != own);
    }
    hit
}

/// Start 32-bit notepads until one leaves the target's address range and the emulator's own areas free. The third value is
/// where the Control Flow Guard bitmap was, if it had to move to `layout::CFG_BITMAP`.
fn helper(t: &Target) -> Result<(ShadowProcess, Vec<MemoryRegion>, Option<u64>), Box<dyn Error>> {
    let size = (t.image_size as u64 + 0xFFF) & !0xFFF;
    let keep_free = [(t.image_base, t.image_base + size), (layout::LOADER_DATA, layout::EXTRA_DLLS_END)];
    for turn in 1..=HELPER_TRIES {
        let shadow = ShadowProcess::spawn_and_initialize_ldr(false, &keep_free)
            .map_err(|e| format!("Failed to spawn the 32-bit helper process: Windows Error {}", e))?;
        shadow.suspend();
        let mut regions = shadow.read_committed_regions();
        regions.retain(|r| r.base_address < 0x8000_0000);
        if let (TargetType::Exe, Some(peb)) = (t.kind, shadow.get_wow64_peb_teb().0) {
            if drop_helper_image(&mut regions, peb, (t.image_base, t.image_base + size)) {
                println!("[*] notepad.exe itself lies where the target goes, it is left out of the copy");
            }
        }
        // the kernel maps the bitmap when it makes the process, low in memory, so a large target always meets it
        let bitmap = shadow.mapped_block(layout::CFG_BITMAP_SIZE).filter(|b| *b < t.image_base + size && t.image_base < b + layout::CFG_BITMAP_SIZE);
        let needed = [(t.image_base, size), (0, SYSTEM_AREA_END), (layout::LOADER_DATA, layout::EXTRA_DLLS_END - layout::LOADER_DATA)];
        let in_the_way = regions.iter().filter(|r| Some(r.alloc_base) != bitmap)
            .find(|r| needed.iter().any(|(at, n)| r.base_address < at + n && *at < r.base_address + r.size as u64)).map(|r| r.base_address);
        let Some(used) = in_the_way else {
            if let Some(b) = bitmap {
                for r in regions.iter_mut().filter(|r| r.alloc_base == b) {
                    r.base_address = r.base_address - b + layout::CFG_BITMAP;
                    r.alloc_base = layout::CFG_BITMAP;
                }
            }
            println!("[+] 32-bit helper process {} copied ({} regions, attempt {})", shadow.pid, regions.len(), turn);
            return Ok((shadow, regions, bitmap));
        };
        println!("[*] The helper process uses {:#x}, which the guest needs, starting another one ({}/{})", used, turn, HELPER_TRIES);
    }
    Err(format!("no helper process left {:#x}..{:#x} free", t.image_base, t.image_base + size).into())
}

/// The last record of the thread's SEH chain points to ntdll's final handler. ntdll checks that a chain ends there.
pub fn final_seh_handler(mem: &GuestMemoryManager, teb: u64) -> u64 {
    let mut r = u32_at(mem, teb);
    for _ in 0..64 {
        let next = u32_at(mem, r);
        if next == 0xFFFF_FFFF {
            return u32_at(mem, r + 4);
        }
        if next == 0 {
            break;
        }
        r = next;
    }
    0
}

pub fn prepare(mem: &mut GuestMemoryManager, gdt_gpa: u64, t: &Target, addon: &dyn PackerAddon) -> Result<Prepared, Box<dyn Error>> {
    let limit = t.image_base + t.image_size as u64;
    if t.image_base < 0x1_0000 || (limit > layout::LOADER_DATA && t.image_base < layout::EXTRA_DLLS_END) || limit > 0x7000_0000 {
        return Err(format!("32-bit image at {:#x}..{:#x}: this address range is not supported", t.image_base, limit).into());
    }
    println!("[*] Starting the 32-bit helper process (SysWOW64 notepad.exe)...");
    let (shadow, regions, moved_bitmap) = helper(t)?;
    let peb = shadow.get_wow64_peb_teb().0.ok_or("the helper process has no 32-bit PEB")?;
    for r in &regions {
        mem.map_virtual_memory(r.base_address, r.size, Some(&r.data), PAGE_WRITABLE);
        vad_seed(r.base_address, r.size as u64, r.alloc_base, r.alloc_protect, r.protect, MEM_COMMIT, r.mem_type);
    }
    if let Some(from) = moved_bitmap {
        if !gate::move_cfg_bitmap(mem, peb, from, layout::CFG_BITMAP) {
            return Err("the Control Flow Guard bitmap lies where the target goes and could not be moved".into());
        }
        println!("[*] Control Flow Guard bitmap moved from {:#x} to {:#x}, the target goes there", from, layout::CFG_BITMAP);
    }
    // the 32-bit TEB of a WOW64 thread lies two pages behind the 64-bit one
    let teb = shadow.get_teb_address().map(|a| a + 0x2000)
        .filter(|a| u32_at(mem, a + 0x18) == *a && u32_at(mem, a + 0x30) == peb)
        .or_else(|| shadow.get_wow64_peb_teb().1).ok_or("the helper process has no 32-bit TEB")?;
    println!("[+] TEB32 {:#x}, PEB32 {:#x}", teb, peb);

    mem.write_gva(peb + 0x02, &[0]); // BeingDebugged
    mem.write_gva(peb + 0x68, &[0; 4]); // NtGlobalFlag
    if t.kind == TargetType::Exe {
        mem.write_gva(peb + 0x08, &(t.image_base as u32).to_le_bytes());
    }

    let mut kuser = [0u8; 4096];
    unsafe {
        std::ptr::copy_nonoverlapping(0x7FFE_0000 as *const u8, kuser.as_mut_ptr(), 4096);
    }
    kuser[0x2D4] = 0; // KdDebuggerEnabled
    if crate::wrong::is("shared-kd") { kuser[0x2D4] = 3; }
    mem.map_virtual_memory(0x7FFE_0000, 0x1000, Some(&kuser), PAGE_WRITABLE);

    // target: headers and sections
    let header = t.pe.header.optional_header.map(|h| h.windows_fields.size_of_headers as usize).unwrap_or(0x1000).min(t.bytes.len());
    mem.map_virtual_memory(t.image_base, header, Some(&t.bytes[..header]), PAGE_WRITABLE);
    for s in &t.pe.sections {
        let from = (s.pointer_to_raw_data as usize).min(t.bytes.len());
        let to = from + (s.size_of_raw_data as usize).min(t.bytes.len() - from);
        let size = (s.virtual_size as usize).max(4096);
        mem.map_virtual_memory(t.image_base + s.virtual_address as u64, size, Some(&t.bytes[from..to]), PAGE_WRITABLE);
    }
    println!("[+] Target 32-bit PE mapped at {:#x}", t.image_base);
    crate::seed_image_vad(t.pe, t.image_base, t.image_size as u64);

    let gate = gate::install(mem, peb, teb)?;
    gate::allow_calls(mem, gate.cfg_bitmap, t.image_base, t.image_size as u64);
    println!("[+] WOW64 system calls trapped at {:#x}, exception dispatcher {:#x}, CFG bitmap {:x?}",
        gate.address, gate.dispatcher, gate.cfg_bitmap);

    addon.on_guest_setup(&mut GuestSetupContext {
        guest_mem: &mut *mem,
        target_path: t.path,
        target_bytes: t.bytes,
        target_type: t.kind,
        image_base: t.image_base,
        entry_point: t.entry,
        image_size: t.image_size,
        peb_address: peb,
        teb_address: teb,
    })?;
    if crate::wrong::is("image-memory") {
        if let Some(s) = t.pe.sections.iter().rev().find(|s| s.size_of_raw_data > 0x1_0000) {
            mem.write_gva(t.image_base + s.virtual_address as u64 + s.size_of_raw_data as u64 / 2, &[0xCC; 4]);
        }
    }

    // stack and NT_TIB
    let low = free_stack(&regions, (t.image_base, (t.image_size as u64 + 0xFFFF) & !0xFFFF)).ok_or("no free range for the stack")?;
    let top = low + STACK_SIZE;
    let seh = final_seh_handler(mem, teb);
    mem.map_virtual_memory(low, STACK_SIZE as usize, None, PAGE_WRITABLE);
    vad_seed(low, STACK_SIZE, low, 0x04, 0x04, MEM_COMMIT, MEM_PRIVATE);
    let mut put = |a: u64, v: u64| { mem.write_gva(a, &(v as u32).to_le_bytes()); };
    put(teb + 0x04, top); // StackBase
    put(teb + 0x08, low); // StackLimit
    put(teb + 0xE0C, low); // DeallocationStack
    let record = top - 0x20;
    put(record, 0xFFFF_FFFF);
    put(record + 4, seh);
    put(teb, record); // ExceptionList

    // entry: the return address is a trap, DllMain gets its three arguments
    let esp = top - 0x100;
    put(esp, DLL_RETURN_TRAP_32);
    if t.kind == TargetType::Dll {
        put(esp + 4, t.image_base);
        put(esp + 8, 1); // DLL_PROCESS_ATTACH
        put(esp + 12, 0);
    }
    mem.map_virtual_memory(DLL_RETURN_TRAP_32, 0x1000, Some(&[0xE6, 0x78]), PAGE_WRITABLE); // out 78h, al
    vad_seed(DLL_RETURN_TRAP_32, 0x1000, DLL_RETURN_TRAP_32, 0x20, 0x20, MEM_COMMIT, MEM_PRIVATE);

    mem.write_phys(gdt_gpa + (layout::FS32 as u64 & !7), &GdtBuilder::user_data32(teb as u32).to_le_bytes());
    println!("[+] 32-bit stack {:#x}..{:#x}, ESP {:#x}, final SEH handler {:#x}", low, top, esp, seh);
    Ok(Prepared { esp, teb, peb, gate })
}

/// Make another TEB32 the current one: the FS register and the descriptor it is loaded from.
pub fn set_teb(vcpu: &Vcpu, mem: &mut GuestMemoryManager, gdt_gpa: u64, teb: u64) {
    mem.write_phys(gdt_gpa + (layout::FS32 as u64 & !7), &GdtBuilder::user_data32(teb as u32).to_le_bytes());
    let _ = vcpu.set_registers(&[WHvX64RegisterFs], &[WHV_REGISTER_VALUE { Segment: segments(teb)[2] }]);
}

/// CS, SS/DS/ES/GS and FS of a WOW64 thread.
pub fn segments(teb: u64) -> [WHV_X64_SEGMENT_REGISTER; 3] {
    [GdtBuilder::make_segment(layout::CS32, 0, 0xFFFF_FFFF, 0xC0FB),
     GdtBuilder::make_segment(layout::DS32, 0, 0xFFFF_FFFF, 0xC0F3),
     GdtBuilder::make_segment(layout::FS32, teb, 0xFFFF_FFFF, 0xC0F3)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_image_makes_room_for_the_target() {
        let region = |base: u64, alloc_base: u64, data: Vec<u8>| MemoryRegion { base_address: base, size: data.len(), protect: 2, data, alloc_base, alloc_protect: 2, mem_type: 0x100_0000 };
        let copy = || {
            let mut peb = vec![0u8; 0x1000];
            peb[8..12].copy_from_slice(&0x5A_0000u32.to_le_bytes());
            vec![region(0x5A_0000, 0x5A_0000, vec![0; 0x1000]), region(0x5A_1000, 0x5A_0000, vec![0; 0x1000]),
                region(0x90_0000, 0x90_0000, vec![0; 0x1000]), region(0x20_0000, 0x20_0000, peb)]
        };
        let mut r = copy();
        assert!(drop_helper_image(&mut r, 0x20_0000, (0x40_0000, 0x100_0000)));
        // only notepad is taken out: other memory in the way still means another helper
        assert_eq!(r.iter().map(|r| r.base_address).collect::<Vec<_>>(), vec![0x90_0000, 0x20_0000]);
        let mut r = copy();
        assert!(!drop_helper_image(&mut r, 0x20_0000, (0x1000_0000, 0x1100_0000)));
        assert_eq!(r.len(), 4);
    }
}
