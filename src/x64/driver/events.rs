//! `--events`: after DriverEntry and its threads, call what the driver has registered with made-up events, so that
//! the code behind its callbacks and device requests runs too.
//!
//! The events are plain and the same every time: a process starts (`notepad.exe` by default, or the image that
//! `--events-image` names), gets a thread, loads its image, a handle to it and to its thread is opened, the driver's
//! device is opened, sent the DeviceIoControl codes of `--ioctl`, a read and a write request, and closed, and the
//! thread and the process end.
//! **They are invented inputs.** What the driver does with them is real code of the driver, but on Windows the same
//! callback can see very different values. The process that starts it, opens the handles and sends the device requests
//! is a made-up explorer.exe. Each event runs in the process where it happens on Windows, on the one processor of the
//! guest.

use crate::x64::driver::kernel::{q, Kernel, Notify, Work, OTHER_PID, OTHER_TID, PARENT_PID, PARENT_TID};
use crate::hypervisor::GuestMemoryManager;
use crate::IoctlCaller;

pub const IMAGE: &str = "notepad.exe";
const ALL_ACCESS: u32 = 0x1F_FFFF;
/// Where the made-up image lies in its process.
const IMAGE_BASE: u64 = 0x7FF6_1234_0000;
const IMAGE_SIZE: u64 = 0x3_C000;
const IRP_SIZE: u64 = 0xD0;
const STACK_LOCATION: u64 = 0x48;

/// What to read after an event ran.
pub enum Check {
    /// A handle callback may take rights away: the access mask at this address was `given`.
    Access { at: u64, given: u32 },
    /// A device request: the IRP and its buffer.
    Request { irp: u64, buffer: u64 },
}

pub struct Step {
    pub work: Work,
    pub check: Option<Check>,
    /// The process (object, id) that is current while it runs. None = System.
    pub context: Option<(u64, u64)>,
    /// The function returns nothing (VOID), so RAX means nothing.
    pub void: bool,
    /// For `--follow`: guest memory that is the outside input of this event (address, length, name), such as the
    /// IoControlCode and the input buffer of a device request. Empty for events without such input.
    pub input: Vec<(u64, u64, String)>,
}

fn put(mem: &mut GuestMemoryManager, at: u64, v: u64) {
    mem.write_gva(at, &v.to_le_bytes());
}

fn put32(mem: &mut GuestMemoryManager, at: u64, v: u32) {
    mem.write_gva(at, &v.to_le_bytes());
}

/// UNICODE_STRING in the pool, its address.
fn text(k: &mut Kernel, mem: &mut GuestMemoryManager, s: &str) -> u64 {
    let u = k.unicode_string(mem, s);
    k.data(mem, &u)
}

/// The process identity that `--events` invents: (leaf name, FullImageName NT path, Win32 command line). `None`
/// keeps the default `notepad.exe` under System32. A path that holds a backslash is used whole and its last part is
/// the leaf name. A plain name with no backslash is placed under System32, like the default.
pub fn identity(image: Option<&str>) -> (String, String, String) {
    match image {
        None => (
            IMAGE.to_string(),
            format!("\\Device\\HarddiskVolume3\\Windows\\System32\\{}", IMAGE),
            format!("\"{}\"", crate::system::system32(IMAGE)),
        ),
        Some(s) if s.contains('\\') => {
            let leaf = s.rsplit('\\').next().filter(|p| !p.is_empty()).unwrap_or(s).to_string();
            (leaf, s.to_string(), format!("\"{}\"", win32_path(s)))
        }
        Some(s) => (
            s.to_string(),
            format!("\\Device\\HarddiskVolume3\\Windows\\System32\\{}", s),
            format!("\"{}\"", crate::system::system32(s)),
        ),
    }
}

/// The Win32 form of an NT path. A leading `\Device\HarddiskVolumeN` becomes drive `C:`. Anything else is kept as is.
fn win32_path(nt: &str) -> String {
    if let Some(rest) = nt.strip_prefix("\\Device\\HarddiskVolume") {
        let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        return format!("C:{}", rest);
    }
    nt.to_string()
}

/// The events in the order they are called. `ioctls` are the DeviceIoControl codes to send. `image` sets the invented
/// process, `None` keeps the default `notepad.exe`. `caller` picks the process the device requests come from: the
/// parent process, the child process (`image`), or the System context. `input_bytes` (`--ioctl-input`) are written over
/// the start of each device request input buffer (DeviceIoControl, read, write), the rest stays zero. Empty keeps the
/// all zero buffer.
pub fn steps(k: &mut Kernel, mem: &mut GuestMemoryManager, ioctls: &[u32], image: Option<&str>, caller: IoctlCaller, input_bytes: &[u8]) -> Vec<Step> {
    let (leaf, full_path, command_line) = identity(image);
    let (process, thread) = k.other_process(mem, &leaf);
    let parent = Some((k.parent.unwrap().0, PARENT_PID));
    let child = Some((process, OTHER_PID));
    // the context the device requests run in: parent, child, or System (None). Only the device requests use it.
    let device_context = match caller {
        IoctlCaller::Parent => parent,
        IoctlCaller::Child => child,
        IoctlCaller::System => None,
    };
    let path = text(k, mem, &full_path);
    let command = text(k, mem, &command_line);
    let callbacks: Vec<(Notify, u64)> = k.callbacks.iter().map(|c| (c.kind, c.function)).collect();
    let mut out = Vec::new();
    // the --follow input of each device request, in order; set on the request steps after `step` is done with `out`
    let mut device_inputs: Vec<Vec<(u64, u64, String)>> = Vec::new();
    let mut step = |k: &Kernel, what: &str, start: u64, args: [u64; 4], check: Option<Check>, context: Option<(u64, u64)>, void: bool| {
        out.push(Step { work: Work { what: format!("event {} -> {}", what, k.name(start)), start, args }, check, context, void, input: Vec::new() });
    };

    // a process starts
    for &(kind, f) in &callbacks {
        if let Notify::Process { ex } = kind {
            if ex {
                // PS_CREATE_NOTIFY_INFO
                let info = k.allocate(mem, 0x48);
                put(mem, info, 0x48);
                put32(mem, info + 8, 1); // FileOpenNameAvailable
                for (at, v) in [(0x10, PARENT_PID), (0x18, PARENT_PID), (0x20, PARENT_TID), (0x30, path), (0x38, command)] {
                    put(mem, info + at, v);
                }
                step(k, &format!("process {} starts", leaf), f, [process, OTHER_PID, info, 0], None, parent, true);
            } else {
                step(k, &format!("process {} starts", leaf), f, [PARENT_PID, OTHER_PID, 1, 0], None, parent, true);
            }
        }
    }
    for &(kind, f) in &callbacks {
        if kind == Notify::Thread {
            step(k, "its first thread starts", f, [OTHER_PID, OTHER_TID, 1, 0], None, parent, true);
        }
    }
    for &(kind, f) in &callbacks {
        if kind == Notify::Image {
            // IMAGE_INFO: Properties, ImageBase, ImageSelector, ImageSize, ImageSectionNumber
            let info = k.allocate(mem, 0x28);
            put(mem, info + 8, IMAGE_BASE);
            put(mem, info + 0x18, IMAGE_SIZE);
            step(k, &format!("{} is loaded into its process", leaf), f, [path, OTHER_PID, info, 0], None, child, true);
        }
    }

    // a handle to the process, then to its thread, is opened with all rights (from user mode)
    for want_thread in [false, true] {
        let object = if want_thread { thread } else { process };
        let ty = k.export(if want_thread { "PsThreadType" } else { "PsProcessType" }).map(|v| q(mem, v)).unwrap_or(0);
        let what = if want_thread { "thread" } else { "process" };
        for &(kind, f) in &callbacks {
            let Notify::Handle { after, thread: t, context } = kind else { continue };
            if t != want_thread {
                continue;
            }
            if !after {
                // OB_PRE_OPERATION_INFORMATION and OB_PRE_CREATE_HANDLE_INFORMATION
                let params = k.allocate(mem, 8);
                put32(mem, params, ALL_ACCESS);
                put32(mem, params + 4, ALL_ACCESS);
                let info = k.allocate(mem, 0x28);
                put32(mem, info, 1); // OB_OPERATION_HANDLE_CREATE, not a kernel handle
                for (at, v) in [(8, object), (0x10, ty), (0x20, params)] {
                    put(mem, info + at, v);
                }
                step(k, &format!("before a handle to the {} of {} is opened", what, leaf), f, [context, info, 0, 0], Some(Check::Access { at: params, given: ALL_ACCESS }), parent, false);
            } else {
                // OB_POST_OPERATION_INFORMATION and OB_POST_CREATE_HANDLE_INFORMATION
                let params = k.allocate(mem, 8);
                put32(mem, params, ALL_ACCESS);
                let info = k.allocate(mem, 0x30);
                put32(mem, info, 1);
                for (at, v) in [(8, object), (0x10, ty), (0x28, params)] {
                    put(mem, info + at, v);
                }
                step(k, &format!("after a handle to the {} of {} was opened", what, leaf), f, [context, info, 0, 0], Some(Check::Access { at: params, given: ALL_ACCESS }), parent, true);
            }
        }
    }

    // requests to the driver's first device: open, DeviceIoControl, read, write, close
    if let Some(&device) = k.devices.first() {
        let file = k.allocate(mem, 0xD8);
        mem.write_gva(file, &[5, 0, 0xD8, 0]); // FILE_OBJECT
        put(mem, file + 8, device);
        let mut requests: Vec<(u8, u32, String)> = vec![(0, 0, "open".into())];
        requests.extend(ioctls.iter().map(|c| (0xE, *c, format!("DeviceIoControl {:#x}", c))));
        requests.push((3, 0, "read".into()));
        requests.push((4, 0, "write".into()));
        requests.push((2, 0, "close".into()));
        for (major, code, what) in requests {
            let f = q(mem, k.driver_object + 0x70 + 8 * major as u64);
            if !k.in_driver(f) {
                continue;
            }
            let (irp, buffer, input) = request(k, mem, device, file, major, code, input_bytes);
            step(k, &format!("device request: {}", what), f, [device, irp, 0, 0], Some(Check::Request { irp, buffer }), device_context, false);
            device_inputs.push(input); // for --follow: the code and buffer this request brings in, set on the step below
        }
    }

    // the thread and the process end
    for &(kind, f) in &callbacks {
        if kind == Notify::Thread {
            step(k, "its thread ends", f, [OTHER_PID, OTHER_TID, 0, 0], None, child, true);
        }
    }
    for &(kind, f) in &callbacks {
        if let Notify::Process { ex } = kind {
            let args = if ex { [process, OTHER_PID, 0, 0] } else { [PARENT_PID, OTHER_PID, 0, 0] };
            step(k, &format!("process {} ends", leaf), f, args, None, child, true);
        }
    }
    // now that `step` no longer borrows `out`, hand each device request its --follow input (same order)
    let mut inputs = device_inputs.into_iter();
    for s in out.iter_mut().filter(|s| matches!(s.check, Some(Check::Request { .. }))) {
        if let Some(input) = inputs.next() {
            s.input = input;
        }
    }
    out
}

/// An IRP with two stack locations, the current one for the driver. Buffered I/O: input and output share a page.
/// The third value is the outside input of the request, for `--follow`: (guest address, length, name). `input_bytes`
/// (`--ioctl-input`) are written over the start of a DeviceIoControl, read or write input buffer, the rest stays zero.
fn request(k: &mut Kernel, mem: &mut GuestMemoryManager, device: u64, file: u64, major: u8, code: u32, input_bytes: &[u8]) -> (u64, u64, Vec<(u64, u64, String)>) {
    let buffer = k.allocate(mem, 0x1000);
    let irp = k.allocate(mem, IRP_SIZE + 2 * STACK_LOCATION);
    let location = irp + IRP_SIZE;
    mem.write_gva(irp, &6u16.to_le_bytes());
    mem.write_gva(irp + 2, &((IRP_SIZE + 2 * STACK_LOCATION) as u16).to_le_bytes());
    mem.write_gva(irp + 0x40, &[1, 0, 2, 1]); // RequestorMode user, PendingReturned, StackCount 2, CurrentLocation 1
    for (at, v) in [(0x18, buffer), (0x70, buffer), (0x98, k.thread), (0xB8, location), (0xC0, file)] {
        put(mem, irp + at, v);
    }
    mem.write_gva(location, &[major]);
    let mut input = Vec::new();
    // the transfer length of a request that carries a buffer, same size as the ioctl input buffer
    const BUFFER_LEN: u32 = 0x100;
    if major == 0xE {
        put32(mem, location + 8, 0x1000); // OutputBufferLength
        put32(mem, location + 0x10, BUFFER_LEN); // InputBufferLength
        put32(mem, location + 0x18, code);
        put(mem, location + 0x20, buffer);
        // where this request wrote its code and its input buffer, so --follow can seed them as the dispatch's input
        input.push((location + 0x18, 4, "IoControlCode".to_string()));
        input.push((buffer, BUFFER_LEN as u64, "input buffer".to_string()));
    } else if major == 3 || major == 4 {
        // read (3) and write (4) share the Parameters layout: Length at +0x8, ByteOffset (left zero) at +0x10
        put32(mem, location + 8, BUFFER_LEN); // Read.Length or Write.Length
        // where this request wrote its buffer and its length, so --follow can seed them as the dispatch's input
        input.push((buffer, BUFFER_LEN as u64, "input buffer".to_string()));
        input.push((location + 8, 4, "length".to_string()));
    }
    // --ioctl-input: the configured bytes over the start of the zeroed buffer of the requests that carry one (a write
    // handler reads the client's data out of this buffer); open and close keep the all zero buffer
    if matches!(major, 0xE | 3 | 4) && !input_bytes.is_empty() {
        mem.write_gva(buffer, input_bytes);
    }
    put(mem, location + 0x28, device);
    put(mem, location + 0x30, file);
    (irp, buffer, input)
}

/// What the event left behind, in plain words.
pub fn result(mem: &GuestMemoryManager, check: &Check) -> String {
    let d = |a: u64| { let mut b = [0u8; 4]; mem.read_gva(a, &mut b); u32::from_le_bytes(b) };
    match *check {
        Check::Access { at, given } => {
            let now = d(at);
            if now == given { format!("access left as asked ({:#x})", given) } else { format!("access changed from {:#x} to {:#x} (removed {:#x})", given, now, given & !now) }
        }
        Check::Request { irp, buffer } => {
            let (status, information) = (d(irp + 0x30), q(mem, irp + 0x38));
            let mut b = vec![0u8; information.min(64) as usize];
            mem.read_gva(buffer, &mut b);
            format!("IoStatus {:#x}, {} bytes back{}", status, information,
                if b.is_empty() { String::new() } else { format!(": {}", b.iter().map(|x| format!("{:02x}", x)).collect::<Vec<_>>().join(" ")) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x64::driver::layout::DRIVER;

    #[test]
    fn events_follow_what_was_registered() {
        let mut mem = GuestMemoryManager::new(128 << 20).unwrap();
        let mut k = Kernel::new(&mut mem, Vec::new(), (DRIVER, 0x10000), "test.sys", DRIVER, &[]);
        let (f1, f2, f3) = (DRIVER + 0x100, DRIVER + 0x200, DRIVER + 0x300);
        for (kind, f) in [(Notify::Process { ex: true }, f1), (Notify::Handle { after: false, thread: false, context: 0x77 }, f2), (Notify::Thread, f3)] {
            k.callbacks.push(crate::x64::driver::kernel::Callback { kind, function: f });
        }
        let s = steps(&mut k, &mut mem, &[], None, IoctlCaller::Parent, &[]);
        let order: Vec<u64> = s.iter().map(|x| x.work.start).collect();
        // start of process and thread, handle, end of thread and process
        assert_eq!(order, vec![f1, f3, f2, f3, f1]);
        let (process, _) = k.other.unwrap();
        assert_eq!(s[0].work.args[0], process);
        assert_eq!(s[0].work.args[1], OTHER_PID);
        assert_eq!(q(&mem, s[0].work.args[2]), 0x48);
        assert_eq!(s[2].work.args[0], 0x77);
        assert_eq!(s[4].work.args[2], 0, "a process that ends has no create information");
        // a callback that takes rights away is reported
        let Some(Check::Access { at, .. }) = &s[2].check else { panic!() };
        mem.write_gva(*at, &0x1F_FFFEu32.to_le_bytes());
        assert_eq!(result(&mem, s[2].check.as_ref().unwrap()), "access changed from 0x1fffff to 0x1ffffe (removed 0x1)");
    }

    /// Read back a UNICODE_STRING (Length at 0, Buffer at 8) as text.
    fn read_unicode(mem: &GuestMemoryManager, us: u64) -> String {
        let mut len = [0u8; 2];
        mem.read_gva(us, &mut len);
        let mut bytes = vec![0u8; u16::from_le_bytes(len) as usize];
        mem.read_gva(q(mem, us + 8), &mut bytes);
        let words: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&words)
    }

    #[test]
    fn events_image_sets_path_and_leaf() {
        let full = "\\Device\\HarddiskVolume3\\Program Files\\MyApp\\app.exe";
        // identity: a full path is kept whole, its leaf is the name, the command line is the Win32 form
        let (leaf, path, command) = identity(Some(full));
        assert_eq!(leaf, "app.exe");
        assert_eq!(path, full);
        assert_eq!(command, "\"C:\\Program Files\\MyApp\\app.exe\"");
        // a plain name with no backslash goes under System32, like the default
        let (leaf, path, _) = identity(Some("app.exe"));
        assert_eq!(leaf, "app.exe");
        assert_eq!(path, "\\Device\\HarddiskVolume3\\Windows\\System32\\app.exe");

        // the invented process-notify FullImageName and the image-notify arg1 carry the full path, descriptions the leaf
        let mut mem = GuestMemoryManager::new(128 << 20).unwrap();
        let mut k = Kernel::new(&mut mem, Vec::new(), (DRIVER, 0x10000), "test.sys", DRIVER, &[]);
        let (f_proc, f_img) = (DRIVER + 0x100, DRIVER + 0x200);
        for (kind, f) in [(Notify::Process { ex: true }, f_proc), (Notify::Image, f_img)] {
            k.callbacks.push(crate::x64::driver::kernel::Callback { kind, function: f });
        }
        let s = steps(&mut k, &mut mem, &[], Some(full), IoctlCaller::Parent, &[]);
        // order: process start (f_proc), image load (f_img), process end (f_proc)
        assert_eq!(s[0].work.start, f_proc);
        assert_eq!(s[1].work.start, f_img);
        // process-notify PS_CREATE_NOTIFY_INFO: ImageFileName at 0x30 is the FullImageName
        assert_eq!(read_unicode(&mem, q(&mem, s[0].work.args[2] + 0x30)), full);
        assert!(s[0].work.what.contains("app.exe"), "{}", s[0].work.what);
        // image-notify arg1 is the FullImageName UNICODE_STRING
        assert_eq!(read_unicode(&mem, s[1].work.args[0]), full);
        assert!(s[1].work.what.contains("app.exe"), "{}", s[1].work.what);
    }

    #[test]
    fn ioctl_caller_picks_the_device_request_context() {
        // run --events with one ioctl and read the context of each device-request step (open, the ioctl, close)
        let contexts = |caller: IoctlCaller| -> (Vec<Option<(u64, u64)>>, (u64, u64), (u64, u64)) {
            let mut mem = GuestMemoryManager::new(128 << 20).unwrap();
            let mut k = Kernel::new(&mut mem, Vec::new(), (DRIVER, 0x10000), "test.sys", DRIVER, &[]);
            // a device whose open/close/DeviceIoControl dispatch routines lie inside the driver
            let device = k.allocate(&mut mem, 0x100);
            k.devices.push(device);
            for major in [0u64, 2, 0xE] {
                mem.write_gva(k.driver_object + 0x70 + 8 * major, &(DRIVER + 0x400).to_le_bytes());
            }
            let s = steps(&mut k, &mut mem, &[0x222000], Some("\\Device\\HarddiskVolume3\\MyApp\\app.exe"), caller, &[]);
            let parent = (k.parent.unwrap().0, PARENT_PID);
            let child = (k.other.unwrap().0, OTHER_PID);
            let ctx = s.iter().filter(|x| matches!(x.check, Some(Check::Request { .. }))).map(|x| x.context).collect();
            (ctx, parent, child)
        };

        let (ctx, parent, _) = contexts(IoctlCaller::Parent);
        assert_eq!(ctx.len(), 3, "open, one ioctl, close");
        assert!(ctx.iter().all(|c| *c == Some(parent)), "default sends from the parent process: {:?}", ctx);

        let (ctx, _, child) = contexts(IoctlCaller::Child);
        assert!(ctx.iter().all(|c| *c == Some(child)), "child sends from the child process: {:?}", ctx);

        let (ctx, ..) = contexts(IoctlCaller::System);
        assert!(ctx.iter().all(|c| c.is_none()), "system sends from the System context: {:?}", ctx);
    }

    #[test]
    fn ioctl_input_fills_only_the_device_request_buffer() {
        let mut mem = GuestMemoryManager::new(128 << 20).unwrap();
        let mut k = Kernel::new(&mut mem, Vec::new(), (DRIVER, 0x10000), "test.sys", DRIVER, &[]);
        // a device whose open/close/DeviceIoControl dispatch routines lie inside the driver
        let device = k.allocate(&mut mem, 0x100);
        k.devices.push(device);
        for major in [0u64, 2, 0xE] {
            mem.write_gva(k.driver_object + 0x70 + 8 * major, &(DRIVER + 0x400).to_le_bytes());
        }
        // a pseudo handle at offset 8, like a driver's IOCTL handler reads out of the input buffer
        let bytes: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        let s = steps(&mut k, &mut mem, &[0x222000], None, IoctlCaller::Parent, &bytes);
        // the device requests in order: open, the ioctl, close
        let buffers: Vec<u64> = s.iter().filter_map(|x| match x.check {
            Some(Check::Request { buffer, .. }) => Some(buffer),
            _ => None,
        }).collect();
        assert_eq!(buffers.len(), 3, "open, one ioctl, close");
        let read16 = |buffer: u64| { let mut b = [0u8; 16]; mem.read_gva(buffer, &mut b); b };
        // open (first) and close (last) have no input buffer set: their buffers stay all zero
        assert_eq!(read16(buffers[0]), [0u8; 16], "open buffer stays zero");
        assert_eq!(read16(buffers[2]), [0u8; 16], "close buffer stays zero");
        // the DeviceIoControl buffer begins with the bytes
        assert_eq!(read16(buffers[1]), bytes, "DeviceIoControl buffer begins with the bytes");
        // and the rest of the DeviceIoControl input buffer stays zero
        let mut rest = [1u8; 16];
        mem.read_gva(buffers[1] + bytes.len() as u64, &mut rest);
        assert_eq!(rest, [0u8; 16], "the rest of the input buffer stays zero");
    }

    #[test]
    fn events_sends_read_and_write_only_when_registered() {
        // the major byte at the stack location, and the Length field at location + 0x8, of a request's IRP
        let major = |mem: &GuestMemoryManager, irp: u64| { let mut b = [0u8; 1]; mem.read_gva(irp + IRP_SIZE, &mut b); b[0] };
        let length = |mem: &GuestMemoryManager, irp: u64| { let mut b = [0u8; 4]; mem.read_gva(irp + IRP_SIZE + 8, &mut b); u32::from_le_bytes(b) };
        // the device-request steps of a run, with their name and IRP (args[1])
        let requests = |s: &[Step]| -> Vec<(String, u64)> {
            s.iter().filter(|x| matches!(x.check, Some(Check::Request { .. }))).map(|x| (x.work.what.clone(), x.work.args[1])).collect()
        };

        // a device that registers open, close, DeviceIoControl, read and write, all inside the driver
        let mut mem = GuestMemoryManager::new(128 << 20).unwrap();
        let mut k = Kernel::new(&mut mem, Vec::new(), (DRIVER, 0x10000), "test.sys", DRIVER, &[]);
        let device = k.allocate(&mut mem, 0x100);
        k.devices.push(device);
        for m in [0u64, 2, 3, 4, 0xE] {
            mem.write_gva(k.driver_object + 0x70 + 8 * m, &(DRIVER + 0x400).to_le_bytes());
        }
        let s = steps(&mut k, &mut mem, &[0x222000], None, IoctlCaller::Parent, &[]);
        let reqs = requests(&s);
        // order: open, the ioctl, read, write, close
        assert_eq!(reqs.len(), 5, "open, one ioctl, read, write, close");
        assert!(reqs[2].0.contains("device request: read"), "{}", reqs[2].0);
        assert!(reqs[3].0.contains("device request: write"), "{}", reqs[3].0);
        assert!(reqs[4].0.contains("device request: close"), "{}", reqs[4].0);
        // read: major byte 3, length 0x100 at location + 0x8
        assert_eq!(major(&mem, reqs[2].1), 3);
        assert_eq!(length(&mem, reqs[2].1), 0x100);
        // write: major byte 4, length 0x100
        assert_eq!(major(&mem, reqs[3].1), 4);
        assert_eq!(length(&mem, reqs[3].1), 0x100);
        // --follow seeds of the read step: the input buffer and the length
        let read_step = s.iter().find(|x| x.work.what.contains("device request: read")).unwrap();
        assert!(read_step.input.iter().any(|(_, len, name)| *len == 0x100 && name == "input buffer"), "{:?}", read_step.input);
        assert!(read_step.input.iter().any(|(_, len, name)| *len == 4 && name == "length"), "{:?}", read_step.input);

        // a device that registers only open, close and DeviceIoControl: the in_driver guard sends no read or write
        let mut mem = GuestMemoryManager::new(128 << 20).unwrap();
        let mut k = Kernel::new(&mut mem, Vec::new(), (DRIVER, 0x10000), "test.sys", DRIVER, &[]);
        let device = k.allocate(&mut mem, 0x100);
        k.devices.push(device);
        for m in [0u64, 2, 0xE] {
            mem.write_gva(k.driver_object + 0x70 + 8 * m, &(DRIVER + 0x400).to_le_bytes());
        }
        let s = steps(&mut k, &mut mem, &[0x222000], None, IoctlCaller::Parent, &[]);
        let reqs = requests(&s);
        assert_eq!(reqs.len(), 3, "open, one ioctl, close only");
        assert!(reqs.iter().all(|(n, _)| !n.contains("read") && !n.contains("write")), "no read or write: {:?}", reqs);
    }
}
