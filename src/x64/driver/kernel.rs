//! What a driver sees of the kernel: memory pool, handles, processor block, thread, process, module list.

use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use crate::x64::driver::image::{self, Module};
use crate::x64::driver::layout::*;
use crate::hypervisor::paging::PAGE_WRITABLE;
use crate::hypervisor::GuestMemoryManager;

/// Guest memory that must stay free for page tables when a driver allocates without end.
const RESERVE: u64 = 64 << 20;
const OBJECT_TYPES: [&str; 12] = ["PsProcessType", "PsThreadType", "PsJobType", "IoFileObjectType", "IoDriverObjectType", "IoDeviceObjectType",
    "MmSectionObjectType", "ExEventObjectType", "ExSemaphoreObjectType", "SeTokenObjectType", "ExDesktopObjectType", "CmKeyObjectType"];

/// What a handle stands for.
#[derive(Clone)]
pub enum Object {
    Thread,
    Process,
    Key,
    File { data: Rc<Vec<u8>>, position: u64, path: String },
    /// A file to map, as an image or as it is.
    Section { data: Rc<Vec<u8>>, image: bool },
    Other,
}

/// A function the driver has asked to be called later.
pub struct Work {
    pub what: String,
    pub start: u64,
    pub args: [u64; 4],
}

/// What a registered callback is told about. `--events` calls it with a made-up event of this kind.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Notify {
    /// PsSetCreateProcessNotifyRoutine (false) or its Ex/Ex2 forms (true)
    Process { ex: bool },
    Thread,
    Image,
    /// ObRegisterCallbacks, before or after a handle to a process or thread is opened, with its RegistrationContext
    Handle { after: bool, thread: bool, context: u64 },
}

pub struct Callback {
    pub kind: Notify,
    pub function: u64,
}

/// Process and thread id of the made-up process that `--events` announces, and of the process that starts it.
pub const OTHER_PID: u64 = 0x1A2C;
pub const OTHER_TID: u64 = 0x1A30;
pub const PARENT_PID: u64 = 0x1000;
pub const PARENT_TID: u64 = 0x1004;

pub struct Kernel {
    pub modules: Vec<Module>,
    pub driver: (u64, u64),
    pub driver_name: String,
    pub driver_file: Rc<Vec<u8>>,
    pub thread: u64,
    pub process: u64,
    pub driver_object: u64,
    pub registry_path: u64,
    pub handles: HashMap<u64, Object>,
    /// File objects made for a handle -> path.
    pub file_objects: HashMap<u64, String>,
    pub work: VecDeque<Work>,
    /// What the driver has registered, in plain words.
    pub registered: Vec<String>,
    /// Registered callbacks that `--events` can call.
    pub callbacks: Vec<Callback>,
    /// Device objects the driver has created.
    pub devices: Vec<u64>,
    /// Process and thread object of the made-up process of `--events`, once it exists, and of its parent.
    pub other: Option<(u64, u64)>,
    pub parent: Option<(u64, u64)>,
    /// The current process (object, id) while `--events` runs an event in its context. None = System.
    pub current: Option<(u64, u64)>,
    /// Waits and sleeps since the current function was started.
    pub waits: u32,
    pub time: u64,
    pub seed: u32,
    next_handle: u64,
    next_block: u64,
    next_view: u64,
    next_user: u64,
    blocks: HashMap<u64, u64>,
    free: HashMap<u64, Vec<u64>>,
}

pub fn q(mem: &GuestMemoryManager, a: u64) -> u64 {
    let mut b = [0u8; 8];
    if mem.read_gva(a, &mut b) { u64::from_le_bytes(b) } else { 0 }
}

pub fn d(mem: &GuestMemoryManager, a: u64) -> u32 {
    q(mem, a) as u32
}

pub fn w(mem: &GuestMemoryManager, a: u64) -> u16 {
    let mut b = [0u8; 2];
    if mem.read_gva(a, &mut b) { u16::from_le_bytes(b) } else { 0 }
}

/// Text of a UNICODE_STRING.
pub fn unicode(mem: &GuestMemoryManager, a: u64) -> String {
    let mut b = vec![0u8; w(mem, a) as usize];
    mem.read_gva(q(mem, a + 8), &mut b);
    String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
}

pub fn ansi(mem: &GuestMemoryManager, a: u64) -> String {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while out.len() < 300 && mem.read_gva(a + out.len() as u64, &mut b) && b[0] != 0 {
        out.push(b[0]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

impl Kernel {
    /// `file` is the driver as it lies on disk, `driver` where it is mapped and how large it is.
    pub fn new(mem: &mut GuestMemoryManager, modules: Vec<Module>, driver: (u64, u64), driver_name: &str, entry: u64, file: &[u8]) -> Self {
        mem.map_virtual_memory(KPCR, 0x1000, None, PAGE_WRITABLE);
        mem.map_virtual_memory(STACK_TOP - STACK_SIZE, (STACK_SIZE + 0x1000) as usize, None, PAGE_WRITABLE);
        let mut k = Self {
            modules, driver, driver_name: driver_name.to_string(), driver_file: Rc::new(file.to_vec()), thread: 0, process: 0, driver_object: 0, registry_path: 0,
            handles: HashMap::new(), file_objects: HashMap::new(), work: VecDeque::new(), registered: Vec::new(), callbacks: Vec::new(),
            devices: Vec::new(), other: None, parent: None, current: None, waits: 0, time: 0, seed: 0x1234_5678,
            next_handle: 0x8000_1000, next_block: POOL, next_view: VIEWS, next_user: USER_VIEWS, blocks: HashMap::new(), free: HashMap::new(),
        };
        k.shared_data(mem);
        k.thread = k.allocate(mem, 0x1000);
        k.process = k.allocate(mem, 0x1000);
        k.thread_and_process(mem);
        for (at, v) in [(0, GDT), (8, TSS), (0x18, KPCR), (0x20, KPCR + 0x180), (0x38, IDT), (0x188, k.thread), (0x198, k.thread)] {
            mem.write_gva(KPCR + at, &v.to_le_bytes());
        }
        k.variables(mem);
        k.module_list(mem);
        k.driver_object(mem, entry);
        k
    }

    fn shared_data(&mut self, mem: &mut GuestMemoryManager) {
        let mut page = [0u8; 0x1000];
        // SharedUserData is readable at the same address in every process
        unsafe { std::ptr::copy_nonoverlapping(0x7FFE_0000 as *const u8, page.as_mut_ptr(), page.len()) };
        page[0x2D4] = 0; // KdDebuggerEnabled
        self.time = u64::from_le_bytes(page[0x14..0x1C].try_into().unwrap());
        mem.map_virtual_memory(SHARED_DATA, page.len(), Some(&page), PAGE_WRITABLE);
    }

    pub fn build(mem: &GuestMemoryManager) -> u32 {
        d(mem, SHARED_DATA + 0x260)
    }

    /// Address of an exported function or variable of any loaded kernel file.
    pub fn export(&self, name: &str) -> Option<u64> {
        self.modules.iter().find_map(|m| m.by_name.get(name).copied())
    }

    pub fn module_at(&self, a: u64) -> Option<&Module> {
        self.modules.iter().find(|m| m.contains(a))
    }

    pub fn in_driver(&self, a: u64) -> bool {
        a >= self.driver.0 && a < self.driver.0 + self.driver.1
    }

    /// Readable form of an address.
    pub fn name(&self, a: u64) -> String {
        if self.in_driver(a) {
            return format!("driver+{:#x}", a - self.driver.0);
        }
        match self.module_at(a) {
            Some(m) => m.exports.get(&a).map(|n| format!("{}!{}", m.name, n)).unwrap_or_else(|| format!("{}+{:#x}", m.name, a - m.base)),
            None => format!("{:#x}", a),
        }
    }

    /// 0 when there is no memory left.
    pub fn allocate(&mut self, mem: &mut GuestMemoryManager, size: u64) -> u64 {
        // from one page on, blocks start at a page, as on Windows
        let size = if size >= 0x1000 { size.saturating_add(0xFFF) & !0xFFF } else { (size.max(1) + 0x1F) & !0xF };
        if let Some(a) = self.free.get_mut(&size).and_then(|v| v.pop()) {
            mem.write_gva(a, &vec![0u8; size as usize]);
            self.blocks.insert(a, size);
            return a;
        }
        let start = if size >= 0x1000 { (self.next_block + 0xFFF) & !0xFFF } else { self.next_block };
        let left = (mem.size() as u64).saturating_sub(mem.next_alloc_gpa + RESERVE);
        if size > left || start + size > POOL + POOL_SIZE {
            return 0;
        }
        // small blocks do not cross a page border
        let start = if size < 0x1000 && start >> 12 != (start + size - 1) >> 12 { (start + 0xFFF) & !0xFFF } else { start };
        mem.ensure_virtual_memory(start, size as usize, PAGE_WRITABLE);
        self.next_block = start + size;
        self.blocks.insert(start, size);
        start
    }

    pub fn release(&mut self, a: u64) {
        if let Some(size) = self.blocks.remove(&a) {
            self.free.entry(size).or_default().push(a);
        }
    }

    /// Blocks in use, for the dump: address, size.
    pub fn allocations(&self) -> Vec<(u64, u64)> {
        let mut v: Vec<_> = self.blocks.iter().map(|(a, s)| (*a, *s)).collect();
        v.sort();
        v
    }

    pub fn data(&mut self, mem: &mut GuestMemoryManager, bytes: &[u8]) -> u64 {
        let a = self.allocate(mem, bytes.len() as u64);
        mem.write_gva(a, bytes);
        a
    }

    /// The 16 bytes of a UNICODE_STRING with its text in the pool.
    pub fn unicode_string(&mut self, mem: &mut GuestMemoryManager, s: &str) -> [u8; 16] {
        let mut b = utf16(s);
        let n = b.len() as u16;
        b.extend([0, 0]);
        let at = self.data(mem, &b);
        let mut out = [0u8; 16];
        out[..2].copy_from_slice(&n.to_le_bytes());
        out[2..4].copy_from_slice(&(n + 2).to_le_bytes());
        out[8..].copy_from_slice(&at.to_le_bytes());
        out
    }

    /// Second address for physical memory. 0 for memory the guest does not have.
    pub fn view(&mut self, mem: &mut GuestMemoryManager, physical: u64, size: u64) -> u64 {
        let first = physical & !0xFFF;
        let Some(end) = physical.checked_add(size).filter(|e| *e <= mem.size() as u64 && size != 0) else { return 0 };
        let at = self.next_view;
        let pages = (end - first + 0xFFF) >> 12;
        for i in 0..pages {
            mem.map_page(at + (i << 12), first + (i << 12), PAGE_WRITABLE);
        }
        self.next_view += (pages + 1) << 12;
        at + (physical & 0xFFF)
    }

    /// Maps a file into the user part of the system process: address and size, or None if there is no room.
    pub fn map_section(&mut self, mem: &mut GuestMemoryManager, data: &[u8], as_image: bool) -> Option<(u64, u64)> {
        let at = self.next_user;
        let image = if as_image { goblin::pe::PE::parse(data).ok().and_then(|pe| image::relocated(&pe, data, at).ok())? } else { data.to_vec() };
        let size = (image.len() as u64 + 0xFFF) & !0xFFF;
        if size == 0 || size + RESERVE > (mem.size() as u64).saturating_sub(mem.next_alloc_gpa) {
            return None;
        }
        mem.map_virtual_memory(at, size as usize, Some(&image), PAGE_WRITABLE);
        self.next_user += (size + 0x1_FFFF) & !0xFFFF;
        Some((at, size))
    }

    pub fn handle(&mut self, o: Object) -> u64 {
        self.next_handle += 4;
        self.handles.insert(self.next_handle, o);
        // handles of the kernel are negative
        0xFFFF_FFFF_0000_0000 | self.next_handle
    }

    pub fn object(&mut self, handle: u64) -> Option<&mut Object> {
        self.handles.get_mut(&(handle & 0xFFFF_FFFF))
    }

    /// Offset of a field, read from the code of a small export like PsGetProcessId: `mov rax, [rcx+offset]` or `lea`.
    fn field(&self, mem: &GuestMemoryManager, export: &str) -> Option<u64> {
        let mut b = [0u8; 8];
        mem.read_gva(self.export(export)?, &mut b);
        let offset = match b[..3] {
            [0x48, 0x8B | 0x8D, 0x81] => u32::from_le_bytes(b[3..7].try_into().unwrap()) as u64,
            [0x48, 0x8B | 0x8D, 0x41] => b[3] as u64,
            _ => return None,
        };
        Some(offset).filter(|o| *o < 0xFF0)
    }

    fn thread_and_process(&mut self, mem: &mut GuestMemoryManager) {
        let (t, p) = (self.thread, self.process);
        mem.write_gva(t, &[6]);
        mem.write_gva(p, &[3]);
        for (at, v) in [(0x28, STACK_TOP), (0x30, STACK_TOP - STACK_SIZE), (0x38, STACK_TOP), (0xB8, p), (0x220, p)] {
            mem.write_gva(t + at, &v.to_le_bytes());
        }
        for (base, export, value) in [(t, "PsGetThreadId", 0x64u64), (t, "PsGetThreadProcessId", 4), (p, "PsGetProcessId", 4)] {
            if let Some(o) = self.field(mem, export) {
                mem.write_gva(base + o, &value.to_le_bytes());
            }
        }
        if let Some(o) = self.field(mem, "PsGetProcessImageFileName") {
            mem.write_gva(p + o, b"System\0");
        }
    }

    /// A second process with one thread, copied from the System process with its own ids and image name. Only
    /// `--events` makes it; it is announced to the driver's callbacks.
    pub fn other_process(&mut self, mem: &mut GuestMemoryManager, image: &str) -> (u64, u64) {
        if let Some(o) = self.other {
            return o;
        }
        let parent = self.fake_process(mem, "explorer.exe", PARENT_PID, PARENT_TID, 0);
        self.parent = Some(parent);
        let o = self.fake_process(mem, image, OTHER_PID, OTHER_TID, PARENT_PID);
        self.other = Some(o);
        o
    }

    /// While `Some`, this process (object, id) is the current one instead of System, and the current thread belongs to it.
    pub fn set_current(&mut self, mem: &mut GuestMemoryManager, current: Option<(u64, u64)>) {
        self.current = current;
        let p = current.map_or(self.process, |c| c.0);
        for at in [0xB8u64, 0x220] {
            mem.write_gva(self.thread + at, &p.to_le_bytes());
        }
    }

    fn fake_process(&mut self, mem: &mut GuestMemoryManager, image: &str, pid: u64, tid: u64, parent: u64) -> (u64, u64) {
        let (t, p) = (self.allocate(mem, 0x1000), self.allocate(mem, 0x1000));
        for (from, to) in [(self.thread, t), (self.process, p)] {
            let mut b = vec![0u8; 0x1000];
            mem.read_gva(from, &mut b);
            mem.write_gva(to, &b);
        }
        for at in [0xB8u64, 0x220] {
            mem.write_gva(t + at, &p.to_le_bytes());
        }
        for (base, export, value) in [(t, "PsGetThreadId", tid), (t, "PsGetThreadProcessId", pid), (p, "PsGetProcessId", pid),
            (p, "PsGetProcessInheritedFromUniqueProcessId", parent)] {
            if let Some(o) = self.field(mem, export) {
                mem.write_gva(base + o, &value.to_le_bytes());
            }
        }
        if let Some(o) = self.field(mem, "PsGetProcessImageFileName") {
            let mut name = [0u8; 15];
            for (i, c) in image.bytes().take(14).enumerate() { name[i] = c; }
            mem.write_gva(p + o, &name);
        }
        (p, t)
    }

    /// Exported variables that the kernel fills in while it starts.
    fn variables(&mut self, mem: &mut GuestMemoryManager) {
        let build = Self::build(mem);
        for (name, value) in [
            ("KdDebuggerEnabled", vec![0]),
            ("KdDebuggerNotPresent", vec![1]),
            ("KdEnteredDebugger", vec![0]),
            ("InitSafeBootMode", vec![0; 4]),
            ("NtGlobalFlag", vec![0; 4]),
            ("NtBuildNumber", (0xF000_0000 | build).to_le_bytes().to_vec()),
            ("KeNumberProcessors", vec![1]),
            ("MmHighestUserAddress", 0x7FFF_FFFE_FFFFu64.to_le_bytes().to_vec()),
            ("MmUserProbeAddress", 0x7FFF_FFFF_0000u64.to_le_bytes().to_vec()),
            ("MmSystemRangeStart", 0xFFFF_8000_0000_0000u64.to_le_bytes().to_vec()),
            ("PsInitialSystemProcess", self.process.to_le_bytes().to_vec()),
        ] {
            if let Some(a) = self.export(name) {
                mem.write_gva(a, &value);
            }
        }
        for name in OBJECT_TYPES {
            let Some(a) = self.export(name) else { continue };
            let object = self.allocate(mem, 0x400);
            let short = name.trim_start_matches(|c| "PsIoMmExSeCm".contains(c)).trim_end_matches("ObjectType").trim_end_matches("Type");
            let text = self.unicode_string(mem, short);
            mem.write_gva(object, &object.to_le_bytes());
            mem.write_gva(object + 8, &object.to_le_bytes());
            mem.write_gva(object + 0x10, &text);
            mem.write_gva(a, &object.to_le_bytes());
        }
    }

    /// Name, path, base and size of every loaded module, the driver last.
    pub fn loaded(&self) -> Vec<(String, String, u64, u64)> {
        let mut v: Vec<_> = self.modules.iter().map(|m| {
            let dir = if m.path.parent().is_some_and(|p| p.ends_with("drivers")) { "\\SystemRoot\\System32\\drivers\\" } else { "\\SystemRoot\\system32\\" };
            (m.name.clone(), format!("{}{}", dir, m.name), m.base, m.size)
        }).collect();
        v.push((self.driver_name.clone(), format!("\\SystemRoot\\System32\\drivers\\{}", self.driver_name), self.driver.0, self.driver.1));
        v
    }

    fn module_list(&mut self, mem: &mut GuestMemoryManager) {
        let Some(head) = self.export("PsLoadedModuleList") else { return };
        let mut last = head;
        for (name, path, base, size) in self.loaded() {
            let e = self.allocate(mem, 0x120);
            let (full, short) = (self.unicode_string(mem, &path), self.unicode_string(mem, &name));
            mem.write_gva(e + 0x30, &base.to_le_bytes());
            mem.write_gva(e + 0x40, &(size as u32).to_le_bytes());
            mem.write_gva(e + 0x48, &full);
            mem.write_gva(e + 0x58, &short);
            mem.write_gva(last, &e.to_le_bytes());
            mem.write_gva(e + 8, &last.to_le_bytes());
            last = e;
        }
        mem.write_gva(last, &head.to_le_bytes());
        mem.write_gva(head + 8, &last.to_le_bytes());
    }

    fn driver_object(&mut self, mem: &mut GuestMemoryManager, entry: u64) {
        let service = self.driver_name.trim_end_matches(".sys").to_string();
        let o = self.allocate(mem, 0x200);
        let extension = self.allocate(mem, 0x60);
        let name = self.unicode_string(mem, &format!("\\Driver\\{}", service));
        mem.write_gva(o, &0x0150_0004u32.to_le_bytes()); // type 4, size 0x150
        mem.write_gva(o + 0x10, &2u32.to_le_bytes()); // legacy driver
        mem.write_gva(o + 0x38, &name);
        for (at, v) in [(0x18, self.driver.0), (0x20, self.driver.1), (0x30, extension), (0x58, entry)] {
            mem.write_gva(o + at, &v.to_le_bytes());
        }
        // the entry of the driver in the module list is the last one
        if let Some(head) = self.export("PsLoadedModuleList") {
            mem.write_gva(o + 0x28, &q(mem, head + 8).to_le_bytes());
        }
        let invalid = self.export("IopInvalidDeviceRequest").or_else(|| self.export("IoInvalidDeviceRequest")).unwrap_or(0);
        for i in 0..28 {
            mem.write_gva(o + 0x70 + i * 8, &invalid.to_le_bytes());
        }
        mem.write_gva(extension, &o.to_le_bytes());
        self.driver_object = o;
        let path = self.unicode_string(mem, &format!("\\Registry\\Machine\\System\\CurrentControlSet\\Services\\{}", service));
        self.registry_path = self.data(mem, &path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kernel() -> (GuestMemoryManager, Kernel) {
        let mut mem = GuestMemoryManager::new(128 << 20).unwrap();
        let k = Kernel::new(&mut mem, Vec::new(), (DRIVER, 0x1000), "test.sys", DRIVER, &[]);
        (mem, k)
    }

    #[test]
    fn pool_gives_freed_memory_back_empty() {
        let (mut mem, mut k) = kernel();
        let a = k.allocate(&mut mem, 0x30);
        mem.write_gva(a, &[1; 0x30]);
        k.release(a);
        assert_eq!(k.allocate(&mut mem, 0x30), a);
        assert_eq!(q(&mem, a), 0);
        assert_eq!(k.allocate(&mut mem, 0x1001) & 0xFFF, 0);
        assert_eq!(k.allocate(&mut mem, u64::MAX), 0);
    }

    #[test]
    fn view_shows_the_same_memory() {
        let (mut mem, mut k) = kernel();
        let a = k.allocate(&mut mem, 0x2000);
        let p = mem.translate_gva(a + 0x10).unwrap();
        let v = k.view(&mut mem, p, 8);
        mem.write_gva(v, &7u64.to_le_bytes());
        assert_eq!(q(&mem, a + 0x10), 7);
        assert_eq!(k.view(&mut mem, 0xFFFF_FFFF_F000, 0x1000), 0);
    }

    #[test]
    fn driver_object_describes_the_driver() {
        let (mem, k) = kernel();
        assert_eq!(q(&mem, k.driver_object + 0x18), DRIVER);
        assert_eq!(unicode(&mem, k.driver_object + 0x38), "\\Driver\\test");
        assert!(unicode(&mem, k.registry_path).ends_with("\\Services\\test"));
    }
}
