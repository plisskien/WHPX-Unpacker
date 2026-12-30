//! The real side of `--real-network` for HTTP: one request, made by the tool with the WinHTTP of this PC, so that HTTPS
//! works although the guest has no LSA. `http.rs` decides which hosts are asked.
//!
//! Redirects are not followed here, because every new host has to be checked first. The user's logon is never sent, no
//! proxy is used, and cookies live only as long as this run.

use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{GetLastError, SYSTEMTIME};
use windows_sys::Win32::Networking::WinHttp::*;

const MAX_BODY: usize = 64 << 20;
const MAX_TIME: Duration = Duration::from_secs(60);
const DECOMPRESS_ALL: u32 = 3; // gzip and deflate

/// How long Windows itself waits: name lookup, connection, sending, receiving.
const TIMEOUTS: [i32; 4] = [30_000, 60_000, 30_000, 30_000];

/// An HTTP answer. The first line of `lines` is the status line, the others are the headers.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Response {
    pub status: u16,
    pub lines: Vec<String>,
    pub body: Vec<u8>,
}

pub struct Request<'a> {
    pub verb: &'a str,
    pub secure: bool,
    pub host: &'a str,
    pub port: u16,
    pub path: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
    /// Certificate errors the program itself chose to ignore (SECURITY_FLAG_IGNORE_*).
    pub ignore: u32,
    /// The program asked for gzip and deflate to be unpacked.
    pub decompress: bool,
}

/// A WinHTTP handle of this process, closed when it goes away. Kept as a number so that it can live in the global state.
#[derive(Default)]
struct Owned(usize);

impl Owned {
    fn new(h: *mut core::ffi::c_void) -> Result<Self, u32> {
        if h.is_null() { Err(unsafe { GetLastError() }) } else { Ok(Self(h as usize)) }
    }

    fn get(&self) -> *mut core::ffi::c_void {
        self.0 as *mut _
    }

    fn set(&self, option: u32, value: u32) -> Result<(), u32> {
        check(unsafe { WinHttpSetOption(self.get(), option, &value as *const u32 as *const _, 4) })
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { WinHttpCloseHandle(self.get()) };
        }
    }
}

fn check(ok: i32) -> Result<(), u32> {
    if ok == 0 { Err(unsafe { GetLastError() }) } else { Ok(()) }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

#[derive(Default)]
pub struct Client {
    session: Option<Owned>,
    /// What was wrong with the certificate in the last request (WINHTTP_CALLBACK_STATUS_FLAG_*), 0 = nothing.
    pub certificate: u32,
}

/// WinHTTP reports only here what is wrong with a certificate. `context` is the address of `Client::certificate`.
unsafe extern "system" fn secure_failure(_: *mut core::ffi::c_void, context: usize, _: u32, info: *mut core::ffi::c_void, size: u32) {
    if context != 0 && !info.is_null() && size >= 4 {
        *(context as *mut u32) = *(info as *const u32);
    }
}

impl Client {
    /// Sends the request and reads the whole answer. The error is a WinHTTP code, which the guest gets as it is.
    pub fn fetch(&mut self, r: &Request) -> Result<Response, u32> {
        self.certificate = 0;
        if self.session.is_none() {
            let s = Owned::new(unsafe { WinHttpOpen(null(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0) })?;
            check(unsafe { WinHttpSetTimeouts(s.get(), TIMEOUTS[0], TIMEOUTS[1], TIMEOUTS[2], TIMEOUTS[3]) })?;
            self.session = Some(s);
        }
        let Some(session) = &self.session else { return Err(ERROR_WINHTTP_INTERNAL_ERROR) };
        let connection = Owned::new(unsafe { WinHttpConnect(session.get(), wide(r.host).as_ptr(), r.port, 0) })?;
        // the path goes out as the program wrote it
        let flags = if r.secure { WINHTTP_FLAG_SECURE } else { 0 } | WINHTTP_FLAG_ESCAPE_DISABLE;
        let q = Owned::new(unsafe {
            WinHttpOpenRequest(connection.get(), wide(r.verb).as_ptr(), wide(r.path).as_ptr(), null(), null(), null(), flags)
        })?;
        q.set(WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION)?;
        if r.secure && r.ignore != 0 {
            q.set(WINHTTP_OPTION_SECURITY_FLAGS, r.ignore)?;
        }
        if r.decompress {
            q.set(WINHTTP_OPTION_DECOMPRESSION, DECOMPRESS_ALL)?;
        }
        let headers: String = r.headers.iter()
            .filter(|h| !h.0.eq_ignore_ascii_case("content-length")) // WinHTTP writes its own
            .map(|(n, v)| format!("{}: {}\r\n", n, v)).collect();
        unsafe { WinHttpSetStatusCallback(q.get(), Some(secure_failure), WINHTTP_CALLBACK_FLAG_SECURE_FAILURE, 0) };
        // synchronous calls: the callback runs on this thread, before they return
        let context = &mut self.certificate as *mut u32 as usize;
        let head = wide(&headers);
        let (text, chars) = if headers.is_empty() { (null(), 0) } else { (head.as_ptr(), head.len() as u32 - 1) };
        let body = if r.body.is_empty() { null() } else { r.body.as_ptr() as *const _ };
        let n = r.body.len() as u32;
        check(unsafe { WinHttpSendRequest(q.get(), text, chars, body, n, n, context) })?;
        check(unsafe { WinHttpReceiveResponse(q.get(), null_mut()) })?;

        let mut size = 0u32;
        unsafe { WinHttpQueryHeaders(q.get(), WINHTTP_QUERY_RAW_HEADERS_CRLF, null(), null_mut(), &mut size, null_mut()) };
        let mut raw = vec![0u16; size as usize / 2 + 1];
        check(unsafe { WinHttpQueryHeaders(q.get(), WINHTTP_QUERY_RAW_HEADERS_CRLF, null(), raw.as_mut_ptr() as *mut _, &mut size, null_mut()) })?;
        let raw = String::from_utf16_lossy(&raw[..size as usize / 2]);
        let lines: Vec<String> = raw.split("\r\n").filter(|l| !l.is_empty()).map(|l| l.to_string()).collect();

        let mut out = Vec::new();
        let start = Instant::now();
        let mut part = vec![0u8; 0x1_0000];
        loop {
            let mut got = 0u32;
            check(unsafe { WinHttpReadData(q.get(), part.as_mut_ptr() as *mut _, part.len() as u32, &mut got) })?;
            if got == 0 {
                break;
            }
            out.extend_from_slice(&part[..got as usize]);
            if out.len() > MAX_BODY || start.elapsed() > MAX_TIME {
                return Err(ERROR_WINHTTP_TIMEOUT);
            }
        }
        Ok(Response { status: super::http::status_of(&lines), lines, body: out })
    }
}

/// An HTTP date as the 16 bytes of a SYSTEMTIME.
pub fn system_time(text: &str) -> Option<[u8; 16]> {
    let mut t: SYSTEMTIME = unsafe { std::mem::zeroed() };
    check(unsafe { WinHttpTimeToSystemTime(wide(text).as_ptr(), &mut t) }).ok()?;
    let mut b = [0u8; 16];
    for (i, v) in [t.wYear, t.wMonth, t.wDayOfWeek, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds].iter().enumerate() {
        b[2 * i..2 * i + 2].copy_from_slice(&v.to_le_bytes());
    }
    Some(b)
}
