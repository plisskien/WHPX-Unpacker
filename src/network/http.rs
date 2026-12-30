//! WinHTTP (`winhttp.dll`) and WinINet (`wininet.dll`) for `--fake-network` and `--real-network`.
//!
//! The calls are answered as a whole, above TLS. So the log shows the full URL, the headers and the data also for HTTPS,
//! and nothing in the guest needs Schannel.
//!
//! A request goes out when the program asks for the answer (WinHttpReceiveResponse, HttpSendRequest, HttpEndRequest,
//! InternetOpenUrl). For a host on `--allow-host` the tool makes it (`client.rs`), otherwise the answer comes from
//! `--fake-reply`. Without a reply the connection closes, as for a plain socket. Redirects are followed here, so that
//! each new host is checked again.
//!
//! Every call finishes before it returns, also in asynchronous mode. Status callbacks are never called.

use std::collections::HashMap;
use std::net::{Ipv4Addr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use super::client::{self, Client, Request, Response};
use super::{d, dump, rp, w32, wp, Call, Mode, Net, Reply};
use crate::hypervisor::GuestMemoryManager;

const INVALID_HANDLE: u32 = 6;
const INVALID_PARAMETER: u32 = 87;
const INSUFFICIENT_BUFFER: u32 = 122;
const NO_MORE_ITEMS: u32 = 259;
// the numbers from 12000 on are the same in both libraries
const INVALID_URL: u32 = 12005;
const UNRECOGNIZED_SCHEME: u32 = 12006;
const WRONG_HANDLE_TYPE: u32 = 12018;
const WRONG_HANDLE_STATE: u32 = 12019;
const CANNOT_CONNECT: u32 = 12029;
const CONNECTION_CLOSED: u32 = 12030;
const HEADER_NOT_FOUND: u32 = 12150;
const HEADER_ALREADY_EXISTS: u32 = 12155;
const REDIRECT_FAILED: u32 = 12156;
const NO_PROXY_FOUND: u32 = 12180;

const FLAG_SECURE: u32 = 0x0080_0000;
const FLAG_ASYNC: u32 = 0x1000_0000;
const INET_NO_AUTO_REDIRECT: u32 = 0x0020_0000;
const INET_IGNORE_CERTIFICATE: u32 = 0x3000;
/// Unknown issuer, wrong usage, wrong name, wrong date.
const SECURITY_IGNORE: u32 = 0x3300;

const OPTION_SECURITY_FLAGS: u32 = 31;
const OPTION_URL: u32 = 34;
const OPTION_INET_PROXY: u32 = 38;
const OPTION_INET_CONNECTED_STATE: u32 = 50;
const OPTION_DISABLE_FEATURE: u32 = 63;
const OPTION_INET_DECODING: u32 = 65;
const OPTION_REDIRECT_POLICY: u32 = 88;
const OPTION_DECOMPRESSION: u32 = 118;

const MAX_TEXT: usize = 0x1_0000;
const MAX_DATA: u64 = 64 << 20;
const MAX_REDIRECTS: usize = 10;
const MAX_DOWNLOADS: usize = 1000;
/// What the two "how much is there" functions report at most, as Windows does.
const AVAILABLE: usize = 0x2000;

#[derive(Clone, Copy, Default, PartialEq, Debug)]
enum Kind {
    #[default]
    Session,
    Connection,
    Request,
}

#[derive(Default)]
struct Handle {
    kind: Kind,
    parent: u64,
    /// WinINet, not WinHTTP
    inet: bool,
    flags: u32,
    agent: String,
    host: String,
    port: u16,
    secure: bool,
    verb: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// The program has sent the request and may ask for the answer.
    sent: bool,
    response: Option<Response>,
    /// How much of the answer's body was read.
    at: usize,
    options: HashMap<u32, Vec<u8>>,
}

#[derive(Default)]
pub struct Http {
    handles: HashMap<u64, Handle>,
    last: u64,
    client: Client,
    /// Bodies that came from real servers, for `<name>_download_<n>.bin`.
    pub downloads: Vec<Vec<u8>>,
}

/// Positions (start, length) of the parts of a URL.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Url {
    secure: bool,
    /// Windows takes FTP URLs apart too. Requests are made for HTTP only.
    ftp: bool,
    scheme: (usize, usize),
    user: (usize, usize),
    password: (usize, usize),
    host: (usize, usize),
    port: u16,
    path: (usize, usize),
    extra: (usize, usize),
}

fn parse_url(u: &[u16]) -> Result<Url, u32> {
    let is = |i: usize, c: char| u.get(i) == Some(&(c as u16));
    let colon = (0..u.len()).find(|i| is(*i, ':')).ok_or(UNRECOGNIZED_SCHEME)?;
    let (secure, ftp) = match String::from_utf16_lossy(&u[..colon]).to_ascii_lowercase().as_str() {
        "http" => (false, false),
        "https" => (true, false),
        "ftp" => (false, true),
        _ => return Err(UNRECOGNIZED_SCHEME),
    };
    if !is(colon + 1, '/') || !is(colon + 2, '/') {
        return Err(INVALID_URL);
    }
    let start = colon + 3;
    let end = (start..u.len()).find(|i| is(*i, '/') || is(*i, '?') || is(*i, '#')).unwrap_or(u.len());
    let (mut user, mut password, mut host_at) = ((0, 0), (0, 0), start);
    if let Some(at) = (start..end).rev().find(|i| is(*i, '@')) {
        let split = (start..at).find(|i| is(*i, ':'));
        user = (start, split.unwrap_or(at) - start);
        password = split.map(|s| (s + 1, at - s - 1)).unwrap_or((0, 0));
        host_at = at + 1;
    }
    let after_bracket = (host_at..end).rev().find(|i| is(*i, ']')).unwrap_or(host_at);
    let port_colon = (after_bracket..end).find(|i| is(*i, ':'));
    let host = (host_at, port_colon.unwrap_or(end) - host_at);
    let port = match port_colon.map(|c| String::from_utf16_lossy(&u[c + 1..end])).filter(|p| !p.is_empty()) {
        Some(p) => p.parse().map_err(|_| INVALID_URL)?,
        None => if secure { 443 } else if ftp { 21 } else { 80 },
    };
    if host.1 == 0 {
        return Err(INVALID_URL);
    }
    let extra = (end..u.len()).find(|i| is(*i, '?') || is(*i, '#')).unwrap_or(u.len());
    Ok(Url { secure, ftp, scheme: (0, colon), user, password, host, port, path: (end, extra - end), extra: (extra, u.len() - extra) })
}

fn part(u: &[u16], (at, n): (usize, usize)) -> String {
    String::from_utf16_lossy(&u[at..at + n])
}

/// Path and query as they are sent.
fn target(u: &[u16], url: &Url) -> String {
    let all = part(u, (url.path.0, url.path.1 + url.extra.1));
    let all = all.split('#').next().unwrap_or("");
    if all.starts_with('/') { all.to_string() } else { format!("/{}", all) }
}

pub fn status_of(lines: &[String]) -> u16 {
    lines.first().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn unchunk(b: &[u8]) -> Vec<u8> {
    let (mut out, mut at) = (Vec::new(), 0);
    while let Some(n) = b[at..].windows(2).position(|w| w == b"\r\n") {
        let size = String::from_utf8_lossy(&b[at..at + n]).split(';').next().and_then(|s| usize::from_str_radix(s.trim(), 16).ok()).unwrap_or(0);
        let from = at + n + 2;
        if size == 0 {
            break;
        }
        let to = from.saturating_add(size).min(b.len());
        out.extend_from_slice(&b[from..to]);
        at = (to + 2).min(b.len());
    }
    out
}

/// The file of `--fake-reply`: a whole HTTP answer if it starts with `HTTP/`, else the body of a 200 answer.
fn parse_response(b: &[u8]) -> Response {
    let head = if b.starts_with(b"HTTP/") {
        b.windows(4).position(|w| w == b"\r\n\r\n").map(|i| (i, i + 4)).or_else(|| b.windows(2).position(|w| w == b"\n\n").map(|i| (i, i + 2)))
    } else {
        None
    };
    let Some((end, start)) = head else {
        return Response { status: 200, lines: vec!["HTTP/1.1 200 OK".into(), format!("Content-Length: {}", b.len())], body: b.to_vec() };
    };
    let lines: Vec<String> = String::from_utf8_lossy(&b[..end]).lines().map(|l| l.to_string()).collect();
    let mut body = b[start..].to_vec();
    if header(&lines[1..], "Transfer-Encoding", 0).is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
        body = unchunk(&body);
    } else if let Some(n) = header(&lines[1..], "Content-Length", 0).and_then(|v| v.parse::<usize>().ok()) {
        body.truncate(n);
    }
    Response { status: status_of(&lines), lines, body }
}

/// Value of the `index`-th header of this name.
fn header(lines: &[String], name: &str, index: usize) -> Option<String> {
    lines.iter().filter_map(|l| l.split_once(':')).filter(|(n, _)| n.trim().eq_ignore_ascii_case(name)).nth(index).map(|(_, v)| v.trim().to_string())
}

/// "Name: value" lines.
fn header_list(text: &str) -> Vec<(String, String)> {
    text.lines().filter_map(|l| l.split_once(':')).map(|(n, v)| (n.trim().to_string(), v.trim().to_string())).filter(|h| !h.0.is_empty()).collect()
}

/// The header behind a WINHTTP_QUERY_ / HTTP_QUERY_ number (they are the same).
fn query_name(n: u32) -> Option<&'static str> {
    Some(match n {
        0 => "MIME-Version", 1 => "Content-Type", 2 => "Content-Transfer-Encoding", 3 => "Content-ID", 4 => "Content-Description",
        5 => "Content-Length", 6 => "Content-Language", 7 => "Allow", 8 => "Public", 9 => "Date", 10 => "Expires", 11 => "Last-Modified",
        12 => "Message-ID", 13 => "URI", 14 => "Derived-From", 15 => "Cost", 16 => "Link", 17 => "Pragma", 23 => "Connection",
        24 => "Accept", 25 => "Accept-Charset", 26 => "Accept-Encoding", 27 => "Accept-Language", 28 => "Authorization",
        29 => "Content-Encoding", 30 => "Forwarded", 31 => "From", 32 => "If-Modified-Since", 33 => "Location", 34 => "Orig-URI",
        35 => "Referer", 36 => "Retry-After", 37 => "Server", 38 => "Title", 39 => "User-Agent", 40 => "WWW-Authenticate",
        41 => "Proxy-Authenticate", 42 => "Accept-Ranges", 43 => "Set-Cookie", 44 => "Cookie", 46 => "Refresh",
        47 => "Content-Disposition", 48 => "Age", 49 => "Cache-Control", 50 => "Content-Base", 51 => "Content-Location",
        52 => "Content-MD5", 53 => "Content-Range", 54 => "ETag", 55 => "Host", 56 => "If-Match", 57 => "If-None-Match",
        58 => "If-Range", 59 => "If-Unmodified-Since", 60 => "Max-Forwards", 61 => "Proxy-Authorization", 62 => "Range",
        63 => "Transfer-Encoding", 64 => "Upgrade", 65 => "Vary", 66 => "Via", 67 => "Warning", 68 => "Expect",
        69 => "Proxy-Connection", 70 => "Unless-Modified-Since",
        _ => return None,
    })
}

/// Text at `p` up to its 0 or `max` characters. ANSI text is taken byte by byte.
fn units(mem: &GuestMemoryManager, p: u64, max: usize, unicode: bool) -> Vec<u16> {
    let size = if unicode { 2 } else { 1 };
    let mut out = Vec::new();
    let mut b = [0u8; 2];
    while p != 0 && out.len() < max.min(MAX_TEXT) && mem.read_gva(p + out.len() as u64 * size, &mut b[..size as usize]) && b != [0, 0] {
        out.push(u16::from_le_bytes(b));
    }
    out
}

fn text(mem: &GuestMemoryManager, p: u64, unicode: bool) -> String {
    String::from_utf16_lossy(&units(mem, p, MAX_TEXT, unicode))
}

/// Text with a length argument: -1 (and 0 for a URL) means up to its 0.
fn length(n: u64) -> usize {
    if n as u32 == u32::MAX { MAX_TEXT } else { n as u32 as usize }
}

fn blob(mem: &GuestMemoryManager, p: u64, n: u64) -> Vec<u8> {
    let n = n as u32 as u64;
    if p == 0 || n == 0 || n > MAX_DATA {
        return Vec::new();
    }
    let mut b = vec![0u8; n as usize];
    if !mem.read_gva(p, &mut b) {
        b.clear();
    }
    b
}

fn encode(s: &str, unicode: bool) -> Vec<u8> {
    if unicode {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    } else {
        s.chars().map(|c| if (c as u32) < 256 { c as u8 } else { b'?' }).collect()
    }
}

/// Text into a buffer whose size in bytes is at `size`. Afterwards that is the length without the 0, or what is needed.
fn put_text(mem: &mut GuestMemoryManager, buf: u64, size: u64, s: &str, unicode: bool) -> Result<u64, u32> {
    let mut b = encode(s, unicode);
    let zero = if unicode { 2 } else { 1 };
    let n = b.len();
    b.resize(n + zero, 0);
    if buf == 0 || (d(mem, size) as usize) < b.len() {
        w32(mem, size, b.len() as u32);
        return Err(INSUFFICIENT_BUFFER);
    }
    mem.write_gva(buf, &b);
    w32(mem, size, n as u32);
    Ok(1)
}

fn put_bytes(mem: &mut GuestMemoryManager, buf: u64, size: u64, b: &[u8]) -> Result<u64, u32> {
    let room = d(mem, size) as usize;
    w32(mem, size, b.len() as u32);
    if buf == 0 || room < b.len() {
        return Err(INSUFFICIENT_BUFFER);
    }
    mem.write_gva(buf, b);
    Ok(1)
}

/// WinHttpCrackUrl / InternetCrackUrl: fills URL_COMPONENTS.
fn crack(mem: &mut GuestMemoryManager, wide: bool, inet: bool, unicode: bool, at: u64, n: u64, out: u64) -> Result<u64, u32> {
    let u = units(mem, at, if n as u32 == 0 { MAX_TEXT } else { length(n) }, unicode);
    let url = parse_url(&u)?;
    let size = if unicode { 2 } else { 1 };
    // offsets of: scheme, number of the scheme, host, port, user, password, path, extra
    let o: [u64; 8] = if wide { [8, 20, 24, 36, 40, 56, 72, 88] } else { [4, 12, 16, 24, 28, 36, 44, 52] };
    let ps = if wide { 8 } else { 4 };
    let wants = |mem: &GuestMemoryManager, o: u64| rp(mem, wide, out + o) != 0 || d(mem, out + o + ps) != 0;
    // a caller that does not ask for the query gets it as a part of the path
    let path = if wants(mem, o[7]) { url.path } else { (url.path.0, url.path.1 + url.extra.1) };
    let mut result = Ok(1);
    for (o, (from, n)) in [(o[0], url.scheme), (o[2], url.host), (o[4], url.user), (o[5], url.password), (o[6], path), (o[7], url.extra)] {
        let (p, room) = (rp(mem, wide, out + o), d(mem, out + o + ps) as usize);
        if room == 0 {
            continue;
        }
        if p == 0 {
            // no buffer: a pointer into the URL itself
            wp(mem, wide, out + o, if from == 0 && n == 0 { 0 } else { at + from as u64 * size });
        } else if room <= n {
            w32(mem, out + o + ps, n as u32 + 1);
            result = Err(INSUFFICIENT_BUFFER);
            continue;
        } else {
            let mut b = encode(&part(&u, (from, n)), unicode);
            b.resize(b.len() + size as usize, 0);
            mem.write_gva(p, &b);
        }
        w32(mem, out + o + ps, n as u32);
    }
    w32(mem, out + o[1], match (url.ftp, inet) { (true, true) => 1, (true, false) => 3, (_, true) => 3 + url.secure as u32, _ => 1 + url.secure as u32 });
    // WinHTTP knows no usual port for FTP
    let port = if url.ftp && !inet && url.port == 21 { 0 } else { url.port };
    mem.write_gva(out + o[3], &port.to_le_bytes());
    result
}

impl Http {
    fn add(&mut self, h: Handle) -> u64 {
        self.last = if self.last == 0 { 0x00CC_0004 } else { self.last + 4 };
        self.handles.insert(self.last, h);
        self.last
    }

    fn of_kind(&mut self, h: u64, kind: Kind) -> Result<&mut Handle, u32> {
        let x = self.handles.get_mut(&h).ok_or(INVALID_HANDLE)?;
        if x.kind == kind { Ok(x) } else { Err(WRONG_HANDLE_TYPE) }
    }

    fn request(&mut self, h: u64) -> Result<&mut Handle, u32> {
        self.of_kind(h, Kind::Request)
    }

    /// A number set with WinHttpSetOption / InternetSetOption on this handle or the ones it was made from.
    fn option(&self, mut h: u64, option: u32) -> Option<u32> {
        while let Some(x) = self.handles.get(&h) {
            if let Some(v) = x.options.get(&option).filter(|v| v.len() >= 4) {
                return Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
            }
            h = x.parent;
        }
        None
    }

    fn agent(&self, mut h: u64) -> String {
        while let Some(x) = self.handles.get(&h) {
            if x.kind == Kind::Session {
                return x.agent.clone();
            }
            h = x.parent;
        }
        String::new()
    }

    /// The next bytes of the answer.
    fn read(&mut self, h: u64, n: usize) -> Result<Vec<u8>, u32> {
        let x = self.request(h)?;
        let r = x.response.as_ref().ok_or(WRONG_HANDLE_STATE)?;
        let end = x.at.saturating_add(n).min(r.body.len());
        let out = r.body[x.at..end].to_vec();
        x.at = end;
        Ok(out)
    }

    fn left(&mut self, h: u64) -> Result<usize, u32> {
        let x = self.request(h)?;
        Ok(x.response.as_ref().ok_or(WRONG_HANDLE_STATE)?.body.len() - x.at)
    }
}

fn url_of(secure: bool, host: &str, port: u16, path: &str) -> String {
    let (scheme, usual) = if secure { ("https", 443) } else { ("http", 80) };
    if port == usual { format!("{}://{}{}", scheme, host, path) } else { format!("{}://{}:{}{}", scheme, host, port, path) }
}

/// Why Windows does not accept a certificate (WINHTTP_CALLBACK_STATUS_FLAG_*).
fn certificate_problem(flags: u32) -> String {
    let names = [(0x01, "revocation not checked"), (0x02, "invalid"), (0x04, "revoked"), (0x08, "issuer not trusted"), (0x10, "for another name"),
        (0x20, "expired or not valid yet"), (0x8000_0000, "TLS handshake failed")];
    format!("certificate: {}", names.iter().filter(|n| flags & n.0 != 0).map(|n| n.1).collect::<Vec<_>>().join(", "))
}

/// WinHTTP has one code for all certificate errors, WinINet has one for each.
fn inet_error(e: u32, certificate: u32) -> u32 {
    if e != 12175 {
        return e;
    }
    match certificate {
        c if c & 0x04 != 0 => 12170, // revoked
        c if c & 0x08 != 0 => 12045, // issuer
        c if c & 0x10 != 0 => 12038, // name
        c if c & 0x20 != 0 => 12037, // date
        _ => 12157,                  // ERROR_INTERNET_SECURITY_CHANNEL_ERROR
    }
}

impl Net {
    fn http_allowed(&self, host: &str) -> bool {
        match host.parse::<Ipv4Addr>() {
            Ok(ip) => self.allowed(ip),
            Err(_) => self.name_allowed(host),
        }
    }

    /// The bytes of `--fake-reply` for this request. An entry with the right path wins over one for the whole host.
    fn http_reply(&self, host: &str, port: u16, path: &str) -> Option<Vec<u8>> {
        let name = host.parse::<Ipv4Addr>().ok().and_then(|ip| self.names.get(&ip));
        let path = path.split('?').next().unwrap_or("");
        let fits = |r: &&super::FakeReply| (r.port == 0 || r.port == port) && (r.host.eq_ignore_ascii_case(host) || name.is_some_and(|n| r.host.eq_ignore_ascii_case(n)));
        let mut all = self.cfg.replies.iter().filter(fits);
        all.clone().find(|r| r.path.as_deref() == Some(path)).or_else(|| all.find(|r| r.path.is_none())).map(|r| r.data.clone())
    }

    /// Makes the request of handle `h`, follows redirects and keeps the answer.
    fn http_send(&mut self, h: u64) -> Result<(), u32> {
        let (security, feature, policy) = (self.http.option(h, OPTION_SECURITY_FLAGS), self.http.option(h, OPTION_DISABLE_FEATURE), self.http.option(h, OPTION_REDIRECT_POLICY));
        let decompress = self.http.option(h, OPTION_DECOMPRESSION).or_else(|| self.http.option(h, OPTION_INET_DECODING)).unwrap_or(0) != 0;
        let agent = self.http.agent(h);
        let x = self.http.request(h)?;
        if !x.sent {
            return Err(WRONG_HANDLE_STATE);
        }
        let inet = x.inet;
        let ignore = (security.unwrap_or(0) | if inet { x.flags & INET_IGNORE_CERTIFICATE } else { 0 }) & SECURITY_IGNORE;
        let follow = if inet { x.flags & INET_NO_AUTO_REDIRECT == 0 } else { feature.unwrap_or(0) & 2 == 0 && policy != Some(0) };
        let (mut secure, mut host, mut port) = (x.secure, x.host.clone(), x.port);
        let (mut verb, mut path, mut body, mut headers) = (x.verb.clone(), x.path.clone(), x.body.clone(), x.headers.clone());
        if !agent.is_empty() && !headers.iter().any(|h| h.0.eq_ignore_ascii_case("user-agent")) {
            headers.insert(0, ("User-Agent".into(), agent));
        }
        for _ in 0..=MAX_REDIRECTS {
            let real = self.http_allowed(&host);
            let url = url_of(secure, &host, port, &path);
            let note = if real { "REAL (on --allow-host)" } else if self.cfg.mode == Mode::Real { "fake (not on --allow-host)" } else { "fake" };
            let shown: String = headers.iter().map(|(n, v)| format!("    {}: {}\n", n, v)).collect();
            self.log(format!("http      request {:#x}  {} {}    {} bytes    {}\n{}{}", h, verb, url, body.len(), note, shown, dump(&body)));
            let answer = if real {
                self.http.client.fetch(&Request { verb: &verb, secure, host: &host, port, path: &path, headers: &headers, body: &body, ignore, decompress })
            } else {
                self.http_reply(&host, port, &path).map(|b| parse_response(&b)).ok_or(CONNECTION_CLOSED)
            };
            let r = match answer {
                Ok(r) => r,
                Err(e) => {
                    let certificate = if real { self.http.client.certificate } else { 0 };
                    let e = if inet { inet_error(e, certificate) } else { e };
                    self.log(format!("http      request {:#x}  no answer from {}    {}", h, url,
                        if certificate != 0 { format!("REAL, error {}: {}", e, certificate_problem(certificate)) } else if real { format!("REAL, error {}", e) } else { "fake, no --fake-reply for it: the connection closes".to_string() }));
                    return Err(e);
                }
            };
            let mut saved = String::new();
            if real && !r.body.is_empty() && self.http.downloads.len() < MAX_DOWNLOADS {
                self.http.downloads.push(r.body.clone());
                saved = format!(", saved as download {}", self.http.downloads.len());
            }
            let shown: String = r.lines.iter().map(|l| format!("    {}\n", l)).collect();
            self.log(format!("http      answer  {:#x}  {} from {}    {} bytes{}    {}\n{}{}", h, r.status, url, r.body.len(), saved, if real { "REAL" } else { "fake" }, shown, dump(&r.body)));

            let to = if follow && matches!(r.status, 301 | 302 | 303 | 307 | 308) { r.lines.get(1..).and_then(|l| header(l, "Location", 0)) } else { None };
            if let Some(to) = to {
                let full = if to.contains("://") {
                    to
                } else if to.starts_with("//") {
                    format!("{}:{}", if secure { "https" } else { "http" }, to)
                } else if to.starts_with('/') {
                    url_of(secure, &host, port, &to)
                } else {
                    let base = path.split('?').next().unwrap_or("/");
                    url_of(secure, &host, port, &format!("{}{}", &base[..base.rfind('/').map(|i| i + 1).unwrap_or(0)], to))
                };
                let u: Vec<u16> = full.encode_utf16().collect();
                let next = parse_url(&u)?;
                if next.ftp {
                    return Err(REDIRECT_FAILED);
                }
                // WinHTTP does not go from https to http by itself, WinINet does
                if inet || !secure || next.secure {
                    let new_host = part(&u, next.host);
                    if !new_host.eq_ignore_ascii_case(&host) {
                        headers.retain(|h| !["authorization", "cookie", "host"].contains(&h.0.to_ascii_lowercase().as_str()));
                    }
                    if r.status == 303 || (matches!(r.status, 301 | 302) && verb == "POST") {
                        verb = if verb == "HEAD" { verb } else { "GET".into() };
                        body.clear();
                        headers.retain(|h| !h.0.to_ascii_lowercase().starts_with("content-"));
                    }
                    (secure, host, port, path) = (next.secure, new_host, next.port, target(&u, &next));
                    continue;
                }
            }
            let x = self.http.request(h)?;
            // WinHttpQueryOption(URL) returns the address the answer came from
            x.options.insert(OPTION_URL, encode(&url, true));
            x.response = Some(r);
            x.at = 0;
            return Ok(());
        }
        Err(REDIRECT_FAILED)
    }

    /// WinHttpQueryHeaders and HttpQueryInfo.
    fn http_query(&mut self, mem: &mut GuestMemoryManager, h: u64, level: u32, name: String, buf: u64, size: u64, index: u64, unicode: bool) -> Result<u64, u32> {
        let x = self.http.request(h)?;
        let lines: Vec<String> = if level & 0x8000_0000 != 0 {
            [format!("{} {} HTTP/1.1", x.verb, x.path)].into_iter().chain(x.headers.iter().map(|(n, v)| format!("{}: {}", n, v))).collect()
        } else {
            x.response.as_ref().ok_or(WRONG_HANDLE_STATE)?.lines.clone()
        };
        let first = lines.first().cloned().unwrap_or_default();
        let at = if index != 0 { d(mem, index) } else { 0 };
        let what = level & 0xFFFF;
        let value = match what {
            18 => first.split_whitespace().next().map(|s| s.to_string()),
            19 => first.split_whitespace().nth(1).map(|s| s.to_string()),
            20 => Some(first.splitn(3, ' ').nth(2).unwrap_or("").to_string()),
            21 => Some(lines.iter().map(|l| format!("{}\0", l)).collect()),
            22 => Some(lines.iter().map(|l| format!("{}\r\n", l)).collect::<String>() + "\r\n"),
            45 => Some(x.verb.clone()),
            _ => {
                let name = if what == 0xFFFF { name } else { query_name(what).ok_or(HEADER_NOT_FOUND)?.to_string() };
                let v = header(lines.get(1..).unwrap_or(&[]), &name, at as usize);
                if v.is_some() {
                    w32(mem, index, at + 1);
                }
                v
            }
        }.ok_or(HEADER_NOT_FOUND)?;
        if level & 0x2000_0000 != 0 {
            let n = value.trim().parse::<u64>().map_err(|_| HEADER_NOT_FOUND)?;
            return put_bytes(mem, buf, size, &(n as u32).to_le_bytes());
        }
        if level & 0x0800_0000 != 0 {
            let n = value.trim().parse::<u64>().map_err(|_| HEADER_NOT_FOUND)?;
            return put_bytes(mem, buf, size, &n.to_le_bytes());
        }
        if level & 0x4000_0000 != 0 {
            return put_bytes(mem, buf, size, &client::system_time(&value).ok_or(HEADER_NOT_FOUND)?);
        }
        put_text(mem, buf, size, &value, unicode)
    }

    fn http_open_url(&mut self, session: u64, u: &[u16], headers: Vec<(String, String)>, mut flags: u32) -> Result<u64, u32> {
        self.http.of_kind(session, Kind::Session)?;
        let url = parse_url(u)?;
        if url.ftp {
            self.log(format!("http      InternetOpenUrl {}: FTP is not supported", String::from_utf16_lossy(u)));
            return Err(CANNOT_CONNECT);
        }
        if url.secure {
            flags |= FLAG_SECURE;
        }
        let h = self.http.add(Handle { kind: Kind::Request, parent: session, inet: true, flags, host: part(u, url.host), port: url.port, secure: url.secure,
            verb: "GET".into(), path: target(u, &url), headers, sent: true, ..Default::default() });
        self.http_send(h).map(|_| h).inspect_err(|_| {
            self.http.handles.remove(&h);
        })
    }

    /// The answer for one call into winhttp.dll or wininet.dll, None = it runs.
    pub(super) fn http_handle(&mut self, mem: &mut GuestMemoryManager, c: &Call) -> Option<Reply> {
        let (inet, f) = match c.name.strip_prefix("winhttp.dll!") {
            Some(f) => (false, f),
            None => (true, c.name.strip_prefix("wininet.dll!")?),
        };
        // WinHTTP has only wide functions, WinINet has most of them twice
        let (f, unicode) = match (inet, f.strip_suffix('W'), f.strip_suffix('A')) {
            (true, Some(f), _) => (f, true),
            (true, _, Some(f)) => (f, false),
            (i, ..) => (f, !i),
        };
        let w = c.wide;
        let args: Vec<u64> = (0..9).map(|n| c.arg(mem, n)).collect();
        let a = |n: usize| args[n];
        let n32 = |n: usize| args[n] as u32;
        // number of stack values, and the value or the error
        let (count, result): (u32, Result<u64, u32>) = match f {
            "WinHttpOpen" | "InternetOpen" => {
                let agent = text(mem, a(0), unicode);
                let is_async = n32(4) & FLAG_ASYNC != 0;
                let h = self.http.add(Handle { kind: Kind::Session, inet, flags: n32(4), agent: agent.clone(), ..Default::default() });
                self.log(format!("http      session {:#x}  {} agent \"{}\"{}    {} network", h, if inet { "WinINet" } else { "WinHTTP" }, agent,
                    if is_async { ", asynchronous: its status callback is not called" } else { "" },
                    if self.cfg.mode == Mode::Fake { "fake" } else { "real for --allow-host, fake for the rest" }));
                (5, Ok(h))
            }
            "WinHttpConnect" | "InternetConnect" => {
                let host = text(mem, a(1), unicode);
                let (port, service) = (a(2) as u16, if inet { n32(5) } else { 3 });
                let r = if let Err(e) = self.http.of_kind(a(0), Kind::Session) {
                    Err(e)
                } else if service != 3 {
                    self.log(format!("http      InternetConnect {}:{}  service {} (1 = FTP, 2 = Gopher) is not supported", host, port, service));
                    Err(CANNOT_CONNECT)
                } else {
                    if inet && a(3) != 0 {
                        let user = text(mem, a(3), unicode);
                        self.log(format!("http      InternetConnect {}:{}  user \"{}\", which is not sent", host, port, user));
                    }
                    Ok(self.http.add(Handle { kind: Kind::Connection, parent: a(0), inet, host, port, ..Default::default() }))
                };
                (if inet { 8 } else { 4 }, r)
            }
            "WinHttpOpenRequest" | "HttpOpenRequest" => {
                let (verb, object, referrer) = (text(mem, a(1), unicode), text(mem, a(2), unicode), text(mem, a(4), unicode));
                let flags = n32(6);
                let secure = flags & FLAG_SECURE != 0;
                let r = self.http.of_kind(a(0), Kind::Connection).map(|x| (x.host.clone(), x.port)).map(|(host, port)| {
                    self.http.add(Handle {
                        kind: Kind::Request, parent: a(0), inet, flags, host, secure,
                        port: if port != 0 { port } else if secure { 443 } else { 80 },
                        verb: if verb.is_empty() { "GET".into() } else { verb },
                        path: if object.starts_with('/') { object } else { format!("/{}", object) },
                        headers: if referrer.is_empty() { Vec::new() } else { vec![("Referer".into(), referrer)] },
                        ..Default::default()
                    })
                });
                (if inet { 8 } else { 7 }, r)
            }
            "WinHttpAddRequestHeaders" | "HttpAddRequestHeaders" => {
                let new = header_list(&String::from_utf16_lossy(&units(mem, a(1), length(a(2)), unicode)));
                let how = n32(3);
                let r = self.http.request(a(0)).and_then(|x| {
                    for h in new {
                        let known = x.headers.iter().any(|o| o.0.eq_ignore_ascii_case(&h.0));
                        if how & 0x1000_0000 != 0 && known {
                            return Err(HEADER_ALREADY_EXISTS);
                        }
                        if how & 0x8000_0000 != 0 {
                            x.headers.retain(|o| !o.0.eq_ignore_ascii_case(&h.0));
                        }
                        if !h.1.is_empty() {
                            x.headers.push(h);
                        }
                    }
                    Ok(1)
                });
                (4, r)
            }
            "WinHttpSendRequest" | "HttpSendRequest" | "HttpSendRequestEx" => {
                // HttpSendRequestEx: INTERNET_BUFFERS { size, next, headers, their length, total, data, its length, ... }
                let (head, head_len, data, data_len) = if f != "HttpSendRequestEx" {
                    (a(1), a(2), a(3), a(4))
                } else if a(1) == 0 {
                    (0, 0, 0, 0)
                } else if w {
                    (rp(mem, w, a(1) + 16), d(mem, a(1) + 24) as u64, rp(mem, w, a(1) + 32), d(mem, a(1) + 40) as u64)
                } else {
                    (rp(mem, w, a(1) + 8), d(mem, a(1) + 12) as u64, rp(mem, w, a(1) + 20), d(mem, a(1) + 24) as u64)
                };
                let new = header_list(&String::from_utf16_lossy(&units(mem, head, length(head_len), unicode)));
                let body = blob(mem, data, data_len);
                let r = self.http.request(a(0)).map(|x| {
                    for h in new {
                        x.headers.retain(|o| !o.0.eq_ignore_ascii_case(&h.0));
                        x.headers.push(h);
                    }
                    x.body = body;
                    x.sent = true;
                    x.response = None;
                });
                let r = if f == "HttpSendRequest" { r.and_then(|_| self.http_send(a(0))) } else { r };
                (if inet { 5 } else { 7 }, r.map(|_| 1))
            }
            "WinHttpWriteData" | "InternetWriteFile" => {
                let data = blob(mem, a(1), a(2));
                let r = self.http.request(a(0)).and_then(|x| if x.sent { Ok(x) } else { Err(WRONG_HANDLE_STATE) }).map(|x| {
                    x.body.extend_from_slice(&data);
                    data.len() as u32
                });
                if let Ok(n) = r {
                    w32(mem, a(3), n);
                }
                (4, r.map(|_| 1))
            }
            "WinHttpReceiveResponse" => (2, self.http_send(a(0)).map(|_| 1)),
            "HttpEndRequest" => (4, self.http_send(a(0)).map(|_| 1)),
            "WinHttpQueryDataAvailable" | "InternetQueryDataAvailable" => {
                let r = self.http.left(a(0)).map(|n| w32(mem, a(1), n.min(AVAILABLE) as u32));
                (if inet { 4 } else { 2 }, r.map(|_| 1))
            }
            "WinHttpReadData" | "InternetReadFile" => {
                let r = self.http.read(a(0), n32(2) as usize).map(|b| {
                    mem.write_gva(a(1), &b);
                    w32(mem, a(3), b.len() as u32);
                });
                (4, r.map(|_| 1))
            }
            "InternetReadFileEx" => {
                // INTERNET_BUFFERS: data and its length
                let (p, n) = if w { (a(1) + 32, a(1) + 40) } else { (a(1) + 20, a(1) + 24) };
                let r = self.http.read(a(0), d(mem, n) as usize).map(|b| {
                    mem.write_gva(rp(mem, w, p), &b);
                    w32(mem, n, b.len() as u32);
                });
                (4, r.map(|_| 1))
            }
            "InternetSetFilePointer" => {
                let r = self.http.request(a(0)).and_then(|x| {
                    let n = x.response.as_ref().ok_or(WRONG_HANDLE_STATE)?.body.len() as i64;
                    let from = match n32(3) { 0 => 0, 1 => x.at as i64, 2 => n, _ => return Err(INVALID_PARAMETER) };
                    x.at = (from + n32(1) as i32 as i64).clamp(0, n) as usize;
                    Ok(x.at as u64)
                });
                // the error value of this function is -1
                return Some(match r {
                    Ok(value) => Reply { count: 5, value, error: None, wait: false },
                    Err(e) => Reply { count: 5, value: 0xFFFF_FFFF, error: Some(e), wait: false },
                });
            }
            "WinHttpQueryHeaders" => {
                let name = text(mem, a(2), true);
                (6, self.http_query(mem, a(0), n32(1), name, a(3), a(4), a(5), true))
            }
            "HttpQueryInfo" => {
                // a custom header's name comes in the buffer
                let name = if n32(1) & 0xFFFF == 0xFFFF { text(mem, a(2), unicode) } else { String::new() };
                (5, self.http_query(mem, a(0), n32(1), name, a(2), a(3), a(4), unicode))
            }
            "InternetOpenUrl" => {
                let u = units(mem, a(1), MAX_TEXT, unicode);
                let headers = header_list(&String::from_utf16_lossy(&units(mem, a(2), length(a(3)), unicode)));
                (6, self.http_open_url(a(0), &u, headers, n32(4)))
            }
            "WinHttpCloseHandle" | "InternetCloseHandle" => (1, self.http.handles.remove(&a(0)).map(|_| 1).ok_or(INVALID_HANDLE)),
            "WinHttpSetOption" | "InternetSetOption" | "InternetSetOptionEx" => {
                let v = blob(mem, a(2), a(3));
                if let Some(x) = self.http.handles.get_mut(&a(0)) {
                    x.options.insert(n32(1), v);
                }
                (if f == "InternetSetOptionEx" { 5 } else { 4 }, Ok(1))
            }
            "WinHttpQueryOption" | "InternetQueryOption" => {
                let known = self.http.handles.get(&a(0)).and_then(|x| x.options.get(&n32(1))).cloned();
                let r = match n32(1) {
                    OPTION_URL => match (known, self.http.request(a(0))) {
                        (Some(u), _) => Ok(String::from_utf16_lossy(&u.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())),
                        (None, Ok(x)) => Ok(url_of(x.secure, &x.host, x.port, &x.path)),
                        (None, Err(e)) => Err(e),
                    }.and_then(|u| put_text(mem, a(2), a(3), &u, unicode)),
                    // INTERNET_PROXY_INFO: direct
                    OPTION_INET_PROXY if inet => {
                        let mut b = vec![0u8; if w { 24 } else { 12 }];
                        b[0] = 1;
                        put_bytes(mem, a(2), a(3), &b)
                    }
                    OPTION_INET_CONNECTED_STATE if inet => put_bytes(mem, a(2), a(3), &1u32.to_le_bytes()),
                    _ => put_bytes(mem, a(2), a(3), &known.unwrap_or(vec![0u8; 4])),
                };
                (4, r)
            }
            "WinHttpCrackUrl" | "InternetCrackUrl" => (4, crack(mem, w, inet, unicode, a(0), a(1), a(3))),
            "WinHttpSetTimeouts" => (5, Ok(1)),
            "WinHttpSetCredentials" => (6, Ok(1)),
            // the return value is the callback set before
            "WinHttpSetStatusCallback" => (4, Ok(0)),
            "InternetSetStatusCallback" => (2, Ok(0)),
            "WinHttpCheckPlatform" => (0, Ok(1)),
            "WinHttpGetIEProxyConfigForCurrentUser" => {
                mem.write_gva(a(0), &vec![0u8; if w { 32 } else { 16 }]);
                (1, Ok(1))
            }
            "WinHttpGetDefaultProxyConfiguration" => {
                let mut b = vec![0u8; if w { 24 } else { 12 }];
                b[0] = 1; // WINHTTP_ACCESS_TYPE_NO_PROXY
                mem.write_gva(a(0), &b);
                (1, Ok(1))
            }
            "WinHttpSetDefaultProxyConfiguration" => (1, Ok(1)),
            "WinHttpGetProxyForUrl" => (4, Err(NO_PROXY_FOUND)),
            "InternetGetConnectedState" | "InternetGetConnectedStateEx" => {
                w32(mem, a(0), 0x02); // INTERNET_CONNECTION_LAN
                let ex = f == "InternetGetConnectedStateEx";
                if ex && a(1) != 0 && n32(2) != 0 {
                    mem.write_gva(a(1), &[0u8; 2][..if unicode { 2 } else { 1 }]);
                }
                (if ex { 4 } else { 2 }, Ok(1))
            }
            "InternetAttemptConnect" => (1, Ok(0)), // ERROR_SUCCESS
            "InternetCheckConnection" => {
                let u = units(mem, a(0), MAX_TEXT, unicode);
                let to = parse_url(&u).ok().map(|x| (part(&u, x.host), x.port));
                let real = to.as_ref().is_some_and(|t| self.http_allowed(&t.0));
                let ok = !real || to.as_ref().and_then(|t| (t.0.as_str(), t.1).to_socket_addrs().ok()).and_then(|mut i| i.find(|x| x.is_ipv4()))
                    .is_some_and(|x| TcpStream::connect_timeout(&x, Duration::from_secs(10)).is_ok());
                self.log(format!("http      InternetCheckConnection {} -> {}    {}", String::from_utf16_lossy(&u), ok, if real { "REAL (on --allow-host)" } else { "fake" }));
                (3, if ok { Ok(1) } else { Err(CANNOT_CONNECT) })
            }
            "InternetGetLastResponseInfo" => {
                w32(mem, a(0), 0);
                (3, put_text(mem, a(1), a(2), "", unicode))
            }
            "InternetGetCookie" => (4, Err(NO_MORE_ITEMS)),
            "InternetSetCookie" => (3, Ok(1)),
            "DeleteUrlCacheEntry" => (1, Err(2)), // ERROR_FILE_NOT_FOUND
            _ => return None,
        };
        Some(match result {
            Ok(value) => Reply { count, value, error: None, wait: false },
            Err(e) => Reply { count, value: 0, error: Some(e), wait: false },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Config, FakeReply};
    use super::*;
    use std::io::{Read, Write};

    const STACK: u64 = 0x10_0000;
    const TEXT: u64 = 0x20_0000;
    const OUT: u64 = 0x21_0000;

    struct Guest {
        mem: GuestMemoryManager,
        net: Net,
        wide: bool,
        next: u64,
    }

    impl Guest {
        fn new(wide: bool, mode: Mode, allow: &[&str], replies: &[(&str, &[u8])]) -> Self {
            let mut mem = GuestMemoryManager::new(32 << 20).unwrap();
            for at in [STACK, TEXT, OUT] {
                mem.map_virtual_memory(at, 0x1_0000, None, 2);
            }
            let replies = replies.iter().map(|(target, data)| {
                let (host, port, path) = super::super::parse_target(target).unwrap();
                FakeReply { host, port, path, data: data.to_vec() }
            }).collect();
            Guest { mem, net: Net::new(Config { mode, allow: allow.iter().map(|s| s.to_string()).collect(), replies }), wide, next: TEXT }
        }

        fn text(&mut self, s: &str, unicode: bool) -> u64 {
            let at = self.next;
            let mut b = encode(s, unicode);
            b.extend([0, 0]);
            self.mem.write_gva(at, &b);
            self.next += (b.len() as u64 + 15) & !15;
            at
        }

        fn call(&mut self, name: &str, args: &[u64]) -> Reply {
            for (i, v) in args.iter().enumerate() {
                if self.wide {
                    self.mem.write_gva(STACK + 8 * (i as u64 + 1), &v.to_le_bytes());
                } else {
                    self.mem.write_gva(STACK + 4 + 4 * i as u64, &(*v as u32).to_le_bytes());
                }
            }
            let first: Vec<u64> = args.iter().take(6).copied().collect();
            let r = self.net.handle(&mut self.mem, &Call { name, wide: self.wide, sp: STACK, args: &first }).expect(name);
            assert_eq!(r.count as usize, args.len(), "{} removes the wrong number of stack values", name);
            r
        }

        fn ok(&mut self, name: &str, args: &[u64]) -> u64 {
            let r = self.call(name, args);
            assert_eq!(r.error, None, "{}", name);
            assert_ne!(r.value, 0, "{}", name);
            r.value
        }

        fn read(&mut self, at: u64, n: u32) -> Vec<u8> {
            blob(&self.mem, at, n as u64)
        }

        /// A whole WinHTTP request; the status and the body, or the error of WinHttpReceiveResponse.
        fn winhttp(&mut self, secure: bool, host: &str, port: u16, path: &str, data: &[u8], ignore: u32) -> Result<(u32, Vec<u8>), u32> {
            let (agent, host) = (self.text("Agent/1", true), self.text(host, true));
            let (verb, path) = (self.text(if data.is_empty() { "GET" } else { "POST" }, true), self.text(path, true));
            let head = self.text("X-Test: one\r\nX-More: two", true);
            let s = self.ok("winhttp.dll!WinHttpOpen", &[agent, 0, 0, 0, 0]);
            let c = self.ok("winhttp.dll!WinHttpConnect", &[s, host, port as u64, 0]);
            let q = self.ok("winhttp.dll!WinHttpOpenRequest", &[c, verb, path, 0, 0, 0, if secure { FLAG_SECURE as u64 } else { 0 }]);
            if ignore != 0 {
                w32(&mut self.mem, OUT, ignore);
                self.ok("winhttp.dll!WinHttpSetOption", &[q, 31, OUT, 4]);
            }
            // half of the data with the request, half behind it
            let half = data.len() / 2;
            self.mem.write_gva(OUT, data);
            self.ok("winhttp.dll!WinHttpSendRequest", &[q, head, 0xFFFF_FFFF, OUT, half as u64, data.len() as u64, 0]);
            if !data.is_empty() {
                self.ok("winhttp.dll!WinHttpWriteData", &[q, OUT + half as u64, (data.len() - half) as u64, OUT + 0x800]);
            }
            let r = self.call("winhttp.dll!WinHttpReceiveResponse", &[q, 0]);
            if let Some(e) = r.error {
                return Err(e);
            }
            w32(&mut self.mem, OUT + 0x10, 4);
            self.ok("winhttp.dll!WinHttpQueryHeaders", &[q, 19 | 0x2000_0000, 0, OUT, OUT + 0x10, 0]);
            let status = d(&self.mem, OUT);
            let mut body = Vec::new();
            loop {
                self.ok("winhttp.dll!WinHttpQueryDataAvailable", &[q, OUT]);
                let n = d(&self.mem, OUT);
                self.ok("winhttp.dll!WinHttpReadData", &[q, OUT + 0x1000, n as u64, OUT + 4]);
                let got = d(&self.mem, OUT + 4);
                if got == 0 {
                    break;
                }
                body.extend(self.read(OUT + 0x1000, got));
            }
            for h in [q, c, s] {
                self.ok("winhttp.dll!WinHttpCloseHandle", &[h]);
            }
            Ok((status, body))
        }
    }

    #[test]
    fn a_winhttp_request_is_logged_and_answered() {
        for wide in [false, true] {
            let mut g = Guest::new(wide, Mode::Fake, &[], &[("cdn.example:443", b"whole host"), ("cdn.example:443/a.bin", b"MZ payload")]);
            assert_eq!(g.winhttp(true, "cdn.example", 443, "/a.bin?id=5", b"secret data", 0), Ok((200, b"MZ payload".to_vec())));
            assert_eq!(g.winhttp(true, "CDN.example", 443, "/other", b"", 0), Ok((200, b"whole host".to_vec())));
            let log = g.net.log.join("\n");
            assert!(log.contains("POST https://cdn.example/a.bin?id=5    11 bytes    fake"), "{}", log);
            assert!(log.contains("User-Agent: Agent/1") && log.contains("X-More: two") && log.contains("secret data"), "{}", log);
            assert!(!log.contains("REAL"));
            // no reply for this host: closed, as for a socket
            assert_eq!(g.winhttp(false, "other.example", 80, "/", b"", 0), Err(CONNECTION_CLOSED));
            assert!(g.net.http.downloads.is_empty());
        }
    }

    #[test]
    fn wininet_reads_a_recorded_answer() {
        let recorded = b"HTTP/1.1 404 Not Here\r\nContent-Type: text/plain\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        for (wide, unicode) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut g = Guest::new(wide, Mode::Fake, &[], &[("c2.example:8080", recorded)]);
            let x = |f: &str| format!("wininet.dll!{}{}", f, if unicode { "W" } else { "A" });
            let (agent, host, path) = (g.text("Mozilla", unicode), g.text("c2.example", unicode), g.text("gate.php", unicode));
            let (verb, head) = (g.text("POST", unicode), g.text("Content-Type: application/json\r\n", unicode));
            let s = g.ok(&x("InternetOpen"), &[agent, 0, 0, 0, 0]);
            let c = g.ok(&x("InternetConnect"), &[s, host, 8080, 0, 0, 3, 0, 0]);
            let q = g.ok(&x("HttpOpenRequest"), &[c, verb, path, 0, 0, 0, 0, 0]);
            g.mem.write_gva(OUT, b"{}");
            g.ok(&x("HttpSendRequest"), &[q, head, 32, OUT, 2]);
            assert!(g.net.log.join("\n").contains("POST http://c2.example:8080/gate.php    2 bytes    fake\n    User-Agent: Mozilla\n    Content-Type: application/json"));
            // both cookies, one after the other, then no more
            w32(&mut g.mem, OUT + 4, 0);
            for v in ["a=1", "b=2"] {
                w32(&mut g.mem, OUT, 100);
                g.ok(&x("HttpQueryInfo"), &[q, 43, OUT + 0x20, OUT, OUT + 4]);
                assert_eq!(text(&g.mem, OUT + 0x20, unicode), v);
                assert_eq!(d(&g.mem, OUT), if unicode { 6 } else { 3 }, "length without the 0");
            }
            assert_eq!(g.call(&x("HttpQueryInfo"), &[q, 43, OUT + 0x20, OUT, OUT + 4]).error, Some(HEADER_NOT_FOUND));
            // too small: the needed size
            w32(&mut g.mem, OUT, 2);
            assert_eq!(g.call(&x("HttpQueryInfo"), &[q, 20, OUT + 0x20, OUT, 0]).error, Some(INSUFFICIENT_BUFFER));
            assert_eq!(d(&g.mem, OUT), if unicode { 18 } else { 9 }, "\"Not Here\" with its 0");
            // a custom header, whose name comes in the buffer
            let name = encode("content-type\0", unicode);
            g.mem.write_gva(OUT + 0x20, &name);
            w32(&mut g.mem, OUT, 100);
            g.ok(&x("HttpQueryInfo"), &[q, 0xFFFF, OUT + 0x20, OUT, 0]);
            assert_eq!(text(&g.mem, OUT + 0x20, unicode), "text/plain");
            g.ok("wininet.dll!InternetReadFile", &[q, OUT + 0x100, 4, OUT]);
            assert_eq!((d(&g.mem, OUT), g.read(OUT + 0x100, 4)), (4, b"abcd".to_vec()));
            g.ok("wininet.dll!InternetReadFile", &[q, OUT + 0x100, 4, OUT]);
            assert_eq!((d(&g.mem, OUT), g.read(OUT + 0x100, 1)), (1, b"e".to_vec()));
            g.ok("wininet.dll!InternetReadFile", &[q, OUT + 0x100, 4, OUT]);
            assert_eq!(d(&g.mem, OUT), 0, "the end is a success with 0 bytes");
        }
    }

    #[test]
    fn redirects_are_followed_and_checked() {
        let go = b"HTTP/1.1 302 Found\r\nLocation: https://b.example/x/y\r\n\r\n";
        let back = b"HTTP/1.1 302 Found\r\nLocation: http://c.example/\r\n\r\n";
        let mut g = Guest::new(true, Mode::Fake, &[], &[("a.example:80", go), ("b.example:443", b"end"), ("s.example:443", back), ("c.example:80", b"plain")]);
        assert_eq!(g.winhttp(false, "a.example", 80, "/", b"data", 0), Ok((200, b"end".to_vec())));
        assert!(g.net.log.join("\n").contains("GET https://b.example/x/y    0 bytes"), "a POST becomes a GET");
        // WinHTTP stays on https, WinINet goes on
        assert_eq!(g.winhttp(true, "s.example", 443, "/", b"", 0), Ok((302, Vec::new())));
        let (agent, url) = (g.text("a", true), g.text("https://s.example/", true));
        let s = g.ok("wininet.dll!InternetOpenW", &[agent, 0, 0, 0, 0]);
        let q = g.ok("wininet.dll!InternetOpenUrlW", &[s, url, 0, 0, 0, 0]);
        g.ok("wininet.dll!InternetReadFile", &[q, OUT + 0x100, 100, OUT]);
        assert_eq!(g.read(OUT + 0x100, 5), b"plain");
        // the program can turn redirects off
        let q = g.ok("wininet.dll!InternetOpenUrlW", &[s, url, 0, 0, INET_NO_AUTO_REDIRECT as u64, 0]);
        w32(&mut g.mem, OUT + 0x10, 4);
        g.ok("wininet.dll!HttpQueryInfoW", &[q, 19 | 0x2000_0000, OUT, OUT + 0x10, 0]);
        assert_eq!(d(&g.mem, OUT), 302);
    }

    /// A server on this PC that answers one connection per entry and returns the requests.
    fn server(answers: Vec<String>) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || answers.into_iter().map(|a| {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let (mut got, mut b) = (Vec::new(), [0u8; 4096]);
            loop {
                let n = s.read(&mut b).unwrap_or(0);
                got.extend_from_slice(&b[..n]);
                let head = got.windows(4).position(|w| w == b"\r\n\r\n");
                let text = String::from_utf8_lossy(&got).to_string();
                let length = text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").and_then(|v| v.parse::<usize>().ok())).unwrap_or(0);
                if n == 0 || head.is_some_and(|h| got.len() >= h + 4 + length) {
                    break;
                }
            }
            s.write_all(a.replace("PORT", &port.to_string()).as_bytes()).unwrap();
            String::from_utf8_lossy(&got).to_string()
        }).collect());
        (port, t)
    }

    #[test]
    fn real_requests_go_only_to_allowed_hosts() {
        // 127.0.0.1 is allowed; "localhost" is the same server, but not on the list
        let (port, t) = server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nreal".into(),
            "HTTP/1.1 302 Found\r\nLocation: http://localhost:PORT/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        ]);
        // security software can hold the first connection of a new program for half a minute: do that one here
        let warm = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = warm.local_addr().unwrap();
        let echo = std::thread::spawn(move || warm.accept().unwrap().0.write_all(b"x"));
        assert_eq!(TcpStream::connect(at).unwrap().read(&mut [0u8; 1]).unwrap(), 1);
        echo.join().unwrap().unwrap();
        let mut g = Guest::new(true, Mode::Real, &["127.0.0.1"], &[]);
        assert_eq!(g.winhttp(false, "127.0.0.1", port, "/p?q=%41", b"body", 0), Ok((200, b"real".to_vec())));
        assert_eq!(g.net.http.downloads, vec![b"real".to_vec()]);
        assert_eq!(g.winhttp(false, "127.0.0.1", port, "/r", b"", 0), Err(CONNECTION_CLOSED));
        let seen = t.join().unwrap();
        assert!(seen[0].starts_with("POST /p?q=%41 HTTP/1.1\r\n") && seen[0].ends_with("\r\n\r\nbody"), "{}", seen[0]);
        assert!(seen[0].contains("User-Agent: Agent/1") && seen[0].contains("X-Test: one"), "{}", seen[0]);
        let log = g.net.log.join("\n");
        assert!(log.contains(&format!("GET http://localhost:{}/x    0 bytes    fake (not on --allow-host)", port)), "{}", log);
    }

    #[test]
    fn crack_url_does_what_windows_does() {
        use windows_sys::Win32::Networking::WinHttp::{WinHttpCrackUrl, URL_COMPONENTS};
        for s in ["http://a.example", "https://a.example/", "HTTPS://user:pw@a.example:8443/x/y.bin?q=1&r=2#z", "http://a.example?x=1", "http://a.example/p",
            "ftp://a.example/", "nothing", "http:/x", "http://"] {
            for ask_extra in [false, true] {
                let mut g = Guest::new(true, Mode::Fake, &[], &[]);
                let at = g.text(s, true);
                let host: Vec<u16> = s.encode_utf16().chain([0]).collect();
                let mut c: URL_COMPONENTS = unsafe { std::mem::zeroed() };
                c.dwStructSize = std::mem::size_of::<URL_COMPONENTS>() as u32;
                (c.dwSchemeLength, c.dwHostNameLength, c.dwUserNameLength, c.dwPasswordLength, c.dwUrlPathLength) = (1, 1, 1, 1, 1);
                c.dwExtraInfoLength = ask_extra as u32;
                let raw = unsafe { std::slice::from_raw_parts(&c as *const _ as *const u8, std::mem::size_of_val(&c)) }.to_vec();
                g.mem.write_gva(OUT, &raw);
                let real = unsafe { WinHttpCrackUrl(host.as_ptr(), 0, 0, &mut c) };
                let ours = g.call("winhttp.dll!WinHttpCrackUrl", &[at, 0, 0, OUT]);
                assert_eq!(ours.value, real as u64, "{}", s);
                if real == 0 {
                    continue;
                }
                let base = host.as_ptr() as u64;
                let m = &g.mem;
                assert_eq!((d(m, OUT + 20), d(m, OUT + 36) as u16), (c.nScheme as u32, c.nPort), "{}", s);
                for (name, o, p, n) in [("scheme", 8, c.lpszScheme, c.dwSchemeLength), ("host", 24, c.lpszHostName, c.dwHostNameLength), ("user", 40, c.lpszUserName, c.dwUserNameLength),
                    ("password", 56, c.lpszPassword, c.dwPasswordLength), ("path", 72, c.lpszUrlPath, c.dwUrlPathLength), ("extra", 88, c.lpszExtraInfo, c.dwExtraInfoLength)] {
                    assert_eq!(d(m, OUT + o + 8), n, "length of {} in {}", name, s);
                    if n != 0 {
                        assert_eq!(rp(m, true, OUT + o) - at, p as u64 - base, "{} in {}", name, s);
                    }
                }
            }
        }
    }

    #[test]
    fn crack_url_copies_into_buffers_for_32_bit() {
        let mut g = Guest::new(false, Mode::Fake, &[], &[]);
        let url = g.text("https://a.example:8443/x?y", false);
        g.mem.write_gva(OUT, &[0u8; 60]);
        for (o, room) in [(16u64, 10u32), (44, 3)] {
            w32(&mut g.mem, OUT + o, (OUT + 0x100 + o) as u32);
            w32(&mut g.mem, OUT + o + 4, room);
        }
        // "/x?y" does not fit into 3, "a.example" just fits into 10
        assert_eq!(g.call("wininet.dll!InternetCrackUrlA", &[url, 0, 0, OUT]).error, Some(INSUFFICIENT_BUFFER));
        assert_eq!(d(&g.mem, OUT + 48), 5);
        w32(&mut g.mem, OUT + 20, 10);
        g.ok("wininet.dll!InternetCrackUrlA", &[url, 0, 0, OUT]);
        assert_eq!((text(&g.mem, OUT + 0x110, false), text(&g.mem, OUT + 0x12C, false)), ("a.example".into(), "/x?y".into()));
        assert_eq!((d(&g.mem, OUT + 12), d(&g.mem, OUT + 24) as u16), (4, 8443));
    }

    #[test]
    fn dates_and_wrong_handles() {
        let mut g = Guest::new(true, Mode::Fake, &[], &[("a.example:0", b"HTTP/1.1 200 OK\r\nDate: Tue, 02 Jan 2024 03:04:05 GMT\r\n\r\n")]);
        let (agent, url) = (g.text("a", true), g.text("http://a.example/", true));
        let s = g.ok("wininet.dll!InternetOpenW", &[agent, 0, 0, 0, 0]);
        let q = g.ok("wininet.dll!InternetOpenUrlW", &[s, url, 0, 0, 0, 0]);
        w32(&mut g.mem, OUT + 0x40, 16);
        g.ok("wininet.dll!HttpQueryInfoW", &[q, 9 | 0x4000_0000, OUT, OUT + 0x40, 0]);
        let t: Vec<u16> = g.read(OUT, 16).chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(t, vec![2024, 1, 2, 2, 3, 4, 5, 0]);
        assert_eq!(g.call("wininet.dll!InternetReadFile", &[s, OUT, 1, OUT]).error, Some(WRONG_HANDLE_TYPE));
        assert_eq!(g.call("wininet.dll!InternetReadFile", &[1, OUT, 1, OUT]).error, Some(INVALID_HANDLE));
        assert!(g.net.handle(&mut g.mem, &Call { name: "winhttp.dll!WinHttpCreateUrl", wide: true, sp: STACK, args: &[] }).is_none());
    }
}
