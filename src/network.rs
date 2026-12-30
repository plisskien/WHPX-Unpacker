//! `--fake-network` and `--real-network`: the network calls (WinSock in `ws2_32.dll`, WinHTTP, WinINet) of a program
//! behind its entry point (`--run-original`), for 32- and 64-bit programs. This file has WinSock, `network/http.rs` the
//! calls of WinHTTP and WinINet, and `network/client.rs` the real HTTP requests.
//!
//! Without either option nothing changes: the guest has no network, WinSock calls run their real code and fail.
//!
//! `--fake-network`: the calls are answered here and **nothing leaves this PC**. Every name resolves to an address of
//! 198.18.0.0/15 (a range reserved for tests, never routed), every connection succeeds, and everything the program sends
//! is written to `<name>_network.txt`. Replies come from `--fake-reply host:port=file`; without one, a TCP connection is
//! closed by the other side and a UDP read times out. Connections between sockets of the program itself (127.0.0.1,
//! as curl makes for its wake-up pair) are joined inside the guest.
//!
//! `--real-network`: the same, but connections and name lookups for the hosts of `--allow-host` go to the real network
//! from this PC. Everything else stays fake, so nothing leaves the PC except to the allowed hosts. `main.rs` asks for
//! `--i-accept-real-network-risk` and, on a terminal, a typed confirmation before it turns this on.

mod client;
mod http;

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Mutex;
use std::time::Duration;

use crate::hypervisor::paging::PAGE_WRITABLE;
use crate::hypervisor::GuestMemoryManager;

/// Guest memory for the answers that live on (hostent, addrinfo): free in the address map of `x86/layout.rs`, and
/// far above anything a 64-bit program uses.
const SCRATCH32: u64 = 0x2F80_0000;
const SCRATCH64: u64 = 0x7FF2_0000_0000;
const SCRATCH_SIZE: u64 = 0x10_0000;
/// First socket handle; handles go up in steps of 4 like kernel handles.
const SOCKET_BASE: u64 = 0x4E00;
/// 198.18.0.0, the first fake address.
const FAKE_NET: u32 = 0xC612_0000;
const DUMP_LIMIT: usize = 4096;

const WSAEWOULDBLOCK: u32 = 10035;
const WSAENOTSOCK: u32 = 10038;
const WSAEOPNOTSUPP: u32 = 10045;
const WSAECONNRESET: u32 = 10054;
const WSAENOTCONN: u32 = 10057;
const WSAETIMEDOUT: u32 = 10060;
const WSAECONNREFUSED: u32 = 10061;
const WSAHOST_NOT_FOUND: u32 = 11001;

const FD_READ: u32 = 0x01;
const FD_WRITE: u32 = 0x02;
const FD_ACCEPT: u32 = 0x08;
const FD_CONNECT: u32 = 0x10;
const FD_CLOSE: u32 = 0x20;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mode {
    Fake,
    Real,
}

/// Bytes the server at `host:port` sends (port 0 = any port). `host` is a name the program looks up or an address.
#[derive(Clone, Debug, PartialEq)]
pub struct FakeReply {
    pub host: String,
    pub port: u16,
    /// Only for this path of a WinHTTP or WinINet request (without the query).
    pub path: Option<String>,
    pub data: Vec<u8>,
}

pub struct Config {
    pub mode: Mode,
    /// Hosts (names or IPv4 addresses) that `--real-network` really connects to.
    pub allow: Vec<String>,
    pub replies: Vec<FakeReply>,
}

/// `host:port` or `host:port/path`.
fn parse_target(s: &str) -> Option<(String, u16, Option<String>)> {
    let (address, path) = match s.split_once('/') {
        Some((a, p)) => (a, Some(format!("/{}", p))),
        None => (s, None),
    };
    let (host, port) = address.rsplit_once(':')?;
    Some((host.to_string(), port.parse().ok()?, path))
}

/// `host:port[/path]=file`.
pub fn parse_reply(s: &str) -> Result<FakeReply, String> {
    let bad = || format!("--fake-reply {}: expected host:port=file or host:port/path=file", s);
    let (target, file) = s.split_once('=').ok_or_else(bad)?;
    let (host, port, path) = parse_target(target).ok_or_else(bad)?;
    let data = std::fs::read(file).map_err(|e| format!("--fake-reply {}: cannot read {}: {}", s, file, e))?;
    Ok(FakeReply { host, port, path, data })
}

/// A call into a DLL as the call log sees it.
pub struct Call<'a> {
    pub name: &'a str,
    /// 64-bit program
    pub wide: bool,
    /// Stack pointer at the call (the return address is at `sp`).
    pub sp: u64,
    /// The first arguments; more are read from the stack.
    pub args: &'a [u64],
}

impl Call<'_> {
    /// Argument `n`, the first is 0.
    fn arg(&self, mem: &GuestMemoryManager, n: usize) -> u64 {
        if n < self.args.len() {
            return self.args[n];
        }
        if self.wide { q(mem, self.sp + 8 * (n as u64 + 1)) } else { d(mem, self.sp + 4 + 4 * n as u64) as u64 }
    }
}

/// How the call returns: stack values to remove (32-bit stdcall), the value, and the error for WSAGetLastError.
#[derive(Debug, PartialEq)]
pub struct Reply {
    pub count: u32,
    pub value: u64,
    pub error: Option<u32>,
    /// Nothing was ready: let the other threads run before the call returns (as a real wait would).
    pub wait: bool,
}

#[derive(Default)]
struct Sock {
    tcp: bool,
    nonblocking: bool,
    local: Option<(Ipv4Addr, u16)>,
    peer: Option<(Ipv4Addr, u16)>,
    listening: bool,
    /// Connections from the program to this listening socket, waiting for accept().
    pending: VecDeque<u64>,
    /// The other end, when both ends are sockets of the program.
    link: Option<u64>,
    /// TCP bytes still to be read.
    inbox: VecDeque<u8>,
    /// UDP datagrams still to be read, with their sender.
    datagrams: VecDeque<((Ipv4Addr, u16), Vec<u8>)>,
    /// The other side has closed.
    eof: bool,
    tcp_real: Option<TcpStream>,
    udp_real: Option<UdpSocket>,
}

pub struct Net {
    cfg: Config,
    socks: HashMap<u64, Sock>,
    next_sock: u64,
    /// Address -> the name the program asked for.
    names: HashMap<Ipv4Addr, String>,
    /// Name -> its fake address.
    fake: HashMap<String, Ipv4Addr>,
    next_port: u16,
    /// Base, next free byte.
    scratch: Option<(u64, u64)>,
    log: Vec<String>,
    http: http::Http,
}

static NET: Mutex<Option<Net>> = Mutex::new(None);

/// Turns the network handling on for this run.
pub fn configure(cfg: Config) {
    if let Ok(mut n) = NET.lock() {
        *n = Some(Net::new(cfg));
    }
}

/// The answer for a call into ws2_32.dll, winhttp.dll or wininet.dll, or None to let it run.
pub fn answer(mem: &mut GuestMemoryManager, call: &Call) -> Option<Reply> {
    NET.lock().ok()?.as_mut()?.handle(mem, call)
}

/// What the network log holds so far; it is written to `<name>_network.txt`.
pub fn take_log() -> Vec<String> {
    NET.lock().ok().and_then(|mut n| n.as_mut().map(|n| std::mem::take(&mut n.log))).unwrap_or_default()
}

/// Bodies of real WinHTTP and WinINet answers; they are written to `<name>_download_<n>.bin`.
pub fn take_downloads() -> Vec<Vec<u8>> {
    NET.lock().ok().and_then(|mut n| n.as_mut().map(|n| std::mem::take(&mut n.http.downloads))).unwrap_or_default()
}

fn d(mem: &GuestMemoryManager, a: u64) -> u32 {
    let mut b = [0u8; 4];
    if mem.read_gva(a, &mut b) { u32::from_le_bytes(b) } else { 0 }
}

fn q(mem: &GuestMemoryManager, a: u64) -> u64 {
    let mut b = [0u8; 8];
    if mem.read_gva(a, &mut b) { u64::from_le_bytes(b) } else { 0 }
}

fn w16(mem: &mut GuestMemoryManager, a: u64, v: u16) {
    if a != 0 { mem.write_gva(a, &v.to_le_bytes()); }
}

fn w32(mem: &mut GuestMemoryManager, a: u64, v: u32) {
    if a != 0 { mem.write_gva(a, &v.to_le_bytes()); }
}

/// Pointer-sized read and write.
fn rp(mem: &GuestMemoryManager, wide: bool, a: u64) -> u64 {
    if wide { q(mem, a) } else { d(mem, a) as u64 }
}

fn wp(mem: &mut GuestMemoryManager, wide: bool, a: u64, v: u64) {
    if a == 0 {
        return;
    }
    if wide { mem.write_gva(a, &v.to_le_bytes()); } else { mem.write_gva(a, &(v as u32).to_le_bytes()); }
}

fn bytes(mem: &GuestMemoryManager, a: u64, n: u64) -> Vec<u8> {
    let mut b = vec![0u8; n.min(1 << 20) as usize];
    if a == 0 || !mem.read_gva(a, &mut b) {
        b.clear();
    }
    b
}

fn cstr(mem: &GuestMemoryManager, a: u64) -> String {
    let mut out = Vec::new();
    let mut c = [0u8; 1];
    while a != 0 && out.len() < 512 && mem.read_gva(a + out.len() as u64, &mut c) && c[0] != 0 {
        out.push(c[0]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn wstr(mem: &GuestMemoryManager, a: u64) -> String {
    let mut out = Vec::new();
    let mut c = [0u8; 2];
    while a != 0 && out.len() < 512 && mem.read_gva(a + 2 * out.len() as u64, &mut c) && c != [0, 0] {
        out.push(u16::from_le_bytes(c));
    }
    String::from_utf16_lossy(&out)
}

/// IPv4 address and port of a sockaddr; an IPv6 address mapped to IPv4 (::ffff:a.b.c.d) counts as IPv4.
fn sockaddr(mem: &GuestMemoryManager, a: u64) -> Option<(Ipv4Addr, u16)> {
    let b = bytes(mem, a, 24);
    if b.len() < 16 {
        return None;
    }
    let port = u16::from_be_bytes([b[2], b[3]]);
    match u16::from_le_bytes([b[0], b[1]]) {
        2 => Some((Ipv4Addr::new(b[4], b[5], b[6], b[7]), port)),
        23 if b.len() >= 24 && b[8..18].iter().all(|x| *x == 0) && b[18] == 0xFF && b[19] == 0xFF => Some((Ipv4Addr::new(b[20], b[21], b[22], b[23]), port)),
        23 if b.len() >= 24 && b[8..23].iter().all(|x| *x == 0) && b[23] == 1 => Some((Ipv4Addr::LOCALHOST, port)),
        _ => None,
    }
}

fn write_sockaddr(mem: &mut GuestMemoryManager, a: u64, (ip, port): (Ipv4Addr, u16)) {
    if a == 0 {
        return;
    }
    let mut b = [0u8; 16];
    b[..2].copy_from_slice(&2u16.to_le_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip.octets());
    mem.write_gva(a, &b);
}

/// Hex and text, 16 bytes a line.
fn dump(b: &[u8]) -> String {
    let mut out = String::new();
    for (i, c) in b.chunks(16).take(DUMP_LIMIT / 16).enumerate() {
        let hex: Vec<String> = c.iter().map(|x| format!("{:02x}", x)).collect();
        let text: String = c.iter().map(|x| if (0x20..0x7F).contains(x) { *x as char } else { '.' }).collect();
        out.push_str(&format!("    {:04x}  {:<48}  {}\n", i * 16, hex.join(" "), text));
    }
    if b.len() > DUMP_LIMIT {
        out.push_str(&format!("    ... {} more bytes\n", b.len() - DUMP_LIMIT));
    }
    out
}

fn is_fake(ip: Ipv4Addr) -> bool {
    u32::from(ip) & 0xFFFE_0000 == FAKE_NET
}

/// Port of a getaddrinfo service.
fn service_port(s: &str) -> u16 {
    match s.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        other => other.parse().unwrap_or(0),
    }
}

impl Net {
    pub fn new(cfg: Config) -> Self {
        Self { cfg, socks: HashMap::new(), next_sock: SOCKET_BASE, names: HashMap::new(), fake: HashMap::new(), next_port: 49_152, scratch: None, log: Vec::new(), http: http::Http::default() }
    }

    fn log(&mut self, s: String) {
        if self.log.len() < 200_000 {
            self.log.push(s);
        }
    }

    fn alloc(&mut self, mem: &mut GuestMemoryManager, wide: bool, n: u64) -> u64 {
        let (base, next) = match self.scratch {
            Some(s) => s,
            None => {
                let base = if wide { SCRATCH64 } else { SCRATCH32 };
                mem.map_virtual_memory(base, SCRATCH_SIZE as usize, None, PAGE_WRITABLE);
                (base, base)
            }
        };
        let at = (next + 15) & !15;
        if at + n > base + SCRATCH_SIZE {
            return 0;
        }
        self.scratch = Some((base, at + n));
        at
    }

    fn new_sock(&mut self, tcp: bool) -> u64 {
        self.next_sock += 4;
        self.socks.insert(self.next_sock, Sock { tcp, ..Default::default() });
        self.next_sock
    }

    /// Name (address):port.
    fn who(&self, (ip, port): (Ipv4Addr, u16)) -> String {
        match self.names.get(&ip) {
            Some(n) => format!("{} ({}):{}", n, ip, port),
            None => format!("{}:{}", ip, port),
        }
    }

    fn name_allowed(&self, name: &str) -> bool {
        self.cfg.mode == Mode::Real && self.cfg.allow.iter().any(|h| h.eq_ignore_ascii_case(name))
    }

    /// Connections to this address go to the real network.
    fn allowed(&self, ip: Ipv4Addr) -> bool {
        if self.cfg.mode != Mode::Real || is_fake(ip) {
            return false;
        }
        let name = self.names.get(&ip);
        self.cfg.allow.iter().any(|h| name.is_some_and(|n| h.eq_ignore_ascii_case(n)) || *h == ip.to_string())
    }

    fn reply_for(&self, (ip, port): (Ipv4Addr, u16)) -> Option<Vec<u8>> {
        let name = self.names.get(&ip);
        self.cfg.replies.iter().find(|r| r.path.is_none() && (r.port == 0 || r.port == port) && (name.is_some_and(|n| r.host.eq_ignore_ascii_case(n)) || r.host == ip.to_string()))
            .map(|r| r.data.clone())
    }

    /// The address for a name: a fake one, or with --real-network a real one for an allowed name.
    fn resolve(&mut self, name: &str) -> Option<Ipv4Addr> {
        if let Ok(ip) = name.parse::<Ipv4Addr>() {
            return Some(ip);
        }
        if name.eq_ignore_ascii_case("localhost") {
            return Some(Ipv4Addr::LOCALHOST);
        }
        if self.name_allowed(name) {
            let found = (name, 0).to_socket_addrs().ok().and_then(|mut it| it.find_map(|a| if let SocketAddr::V4(v) = a { Some(*v.ip()) } else { None }));
            match found {
                Some(ip) => {
                    self.names.insert(ip, name.to_string());
                    self.log(format!("dns       {} -> {}    REAL lookup (on --allow-host)", name, ip));
                    return Some(ip);
                }
                None => {
                    self.log(format!("dns       {} -> not found    REAL lookup (on --allow-host)", name));
                    return None;
                }
            }
        }
        let key = name.to_ascii_lowercase();
        let ip = match self.fake.get(&key) {
            Some(ip) => *ip,
            None => {
                let ip = Ipv4Addr::from(FAKE_NET + 1 + self.fake.len() as u32);
                self.fake.insert(key, ip);
                self.log(format!("dns       {} -> {}    fake", name, ip));
                ip
            }
        };
        self.names.insert(ip, name.to_string());
        Some(ip)
    }

    /// The local address of a socket, given one if it has none.
    fn ensure_local(&mut self, s: u64, loopback: bool) -> (Ipv4Addr, u16) {
        let port = self.next_port;
        let Some(sock) = self.socks.get_mut(&s) else { return (Ipv4Addr::UNSPECIFIED, 0) };
        if let Some(l) = sock.local.filter(|l| l.1 != 0) {
            return l;
        }
        let ip = sock.local.map(|l| l.0).filter(|ip| !ip.is_unspecified()).unwrap_or(if loopback { Ipv4Addr::LOCALHOST } else { Ipv4Addr::new(10, 0, 2, 15) });
        sock.local = Some((ip, port));
        self.next_port = self.next_port.wrapping_add(1).max(49_152);
        (ip, port)
    }

    fn connect(&mut self, s: u64, to: (Ipv4Addr, u16)) -> Result<(), u32> {
        let Some(tcp) = self.socks.get(&s).map(|x| x.tcp) else { return Err(WSAENOTSOCK) };
        // a listening socket of the program itself
        if tcp && (to.0.is_loopback() || to.0.is_unspecified()) {
            let listener = self.socks.iter().find(|(_, x)| x.listening && x.local.map(|l| l.1) == Some(to.1)).map(|(k, _)| *k);
            if let Some(l) = listener {
                let mine = self.ensure_local(s, true);
                let other = self.new_sock(true);
                let l_local = self.socks[&l].local;
                if let Some(o) = self.socks.get_mut(&other) {
                    o.local = l_local;
                    o.peer = Some(mine);
                    o.link = Some(s);
                }
                if let Some(me) = self.socks.get_mut(&s) {
                    me.peer = Some((Ipv4Addr::LOCALHOST, to.1));
                    me.link = Some(other);
                }
                if let Some(x) = self.socks.get_mut(&l) {
                    x.pending.push_back(other);
                }
                self.log(format!("connect   socket {:#x} -> 127.0.0.1:{}    inside the guest (listening socket {:#x})", s, to.1, l));
                return Ok(());
            }
        }
        self.ensure_local(s, to.0.is_loopback());
        if tcp && self.allowed(to.0) {
            match TcpStream::connect_timeout(&SocketAddr::from(to), Duration::from_secs(10)) {
                Ok(t) => {
                    let _ = t.set_read_timeout(Some(Duration::from_secs(10)));
                    let _ = t.set_write_timeout(Some(Duration::from_secs(10)));
                    let line = format!("connect   socket {:#x} -> {}    REAL (on --allow-host)", s, self.who(to));
                    if let Some(x) = self.socks.get_mut(&s) {
                        x.tcp_real = Some(t);
                        x.peer = Some(to);
                    }
                    self.log(line);
                    Ok(())
                }
                Err(e) => {
                    let line = format!("connect   socket {:#x} -> {}    REAL, failed: {}", s, self.who(to), e);
                    self.log(line);
                    Err(WSAECONNREFUSED)
                }
            }
        } else {
            let reply = if tcp { self.reply_for(to) } else { None };
            let line = format!("connect   socket {:#x} -> {}    fake{}{}", s, self.who(to),
                if self.cfg.mode == Mode::Real && !is_fake(to.0) { " (not on --allow-host)" } else { "" },
                reply.as_ref().map(|r| format!(", {} reply bytes queued", r.len())).unwrap_or_default());
            if let Some(x) = self.socks.get_mut(&s) {
                x.peer = Some(to);
                if let Some(r) = reply {
                    x.inbox.extend(r);
                }
            }
            self.log(line);
            Ok(())
        }
    }

    fn send(&mut self, s: u64, data: &[u8]) -> Result<usize, u32> {
        let Some(sock) = self.socks.get_mut(&s) else { return Err(WSAENOTSOCK) };
        if let Some(other) = sock.link {
            if let Some(o) = self.socks.get_mut(&other) {
                o.inbox.extend(data);
            }
            self.log(format!("send      socket {:#x} -> socket {:#x}    {} bytes inside the guest", s, other, data.len()));
            return Ok(data.len());
        }
        let peer = sock.peer;
        let real = match sock.tcp_real.as_mut() {
            Some(t) => Some(t.write_all(data).map_err(|e| e.to_string())),
            None => None,
        };
        let to = peer.map(|p| self.who(p)).unwrap_or_else(|| "(not connected)".into());
        match real {
            Some(Err(e)) => {
                self.log(format!("send      socket {:#x} -> {}    REAL, failed: {}", s, to, e));
                Err(WSAECONNRESET)
            }
            r => {
                self.log(format!("send      socket {:#x} -> {}    {} bytes{}\n{}", s, to, data.len(), if r.is_some() { "    REAL" } else { "" }, dump(data)));
                Ok(data.len())
            }
        }
    }

    fn recv(&mut self, s: u64, max: usize) -> Result<Vec<u8>, u32> {
        let Some(sock) = self.socks.get_mut(&s) else { return Err(WSAENOTSOCK) };
        let out: Result<Vec<u8>, u32> = if !sock.inbox.is_empty() {
            let n = max.min(sock.inbox.len());
            Ok(sock.inbox.drain(..n).collect())
        } else if let Some(t) = sock.tcp_real.as_mut() {
            let mut b = vec![0u8; max.min(1 << 20)];
            match t.read(&mut b) {
                Ok(n) => {
                    b.truncate(n);
                    Ok(b)
                }
                Err(_) => Err(if sock.nonblocking { WSAEWOULDBLOCK } else { WSAETIMEDOUT }),
            }
        } else if sock.link.is_some() && !sock.eof {
            Err(WSAEWOULDBLOCK)
        } else {
            // the fake server has nothing more to say
            Ok(Vec::new())
        };
        let peer = sock.peer;
        let from = peer.map(|p| self.who(p)).unwrap_or_else(|| "(not connected)".into());
        match &out {
            Ok(b) if b.is_empty() => self.log(format!("recv      socket {:#x} <- {}    0 bytes: closed by the other side", s, from)),
            Ok(b) => self.log(format!("recv      socket {:#x} <- {}    {} bytes\n{}", s, from, b.len(), dump(b))),
            Err(e) => self.log(format!("recv      socket {:#x} <- {}    no data (error {})", s, from, e)),
        }
        out
    }

    fn sendto(&mut self, s: u64, data: &[u8], to: (Ipv4Addr, u16)) -> Result<usize, u32> {
        if self.socks.get(&s).is_some_and(|x| x.tcp) {
            return self.send(s, data);
        }
        if !self.socks.contains_key(&s) {
            return Err(WSAENOTSOCK);
        }
        self.ensure_local(s, to.0.is_loopback());
        let who = self.who(to);
        if self.allowed(to.0) {
            let sock = self.socks.get_mut(&s).unwrap();
            if sock.udp_real.is_none() {
                sock.udp_real = UdpSocket::bind("0.0.0.0:0").ok();
                if let Some(u) = &sock.udp_real {
                    let _ = u.set_read_timeout(Some(Duration::from_secs(5)));
                }
            }
            let r = sock.udp_real.as_ref().map(|u| u.send_to(data, SocketAddr::from(to)));
            match r {
                Some(Ok(n)) => {
                    self.log(format!("sendto    socket {:#x} -> {}    {} bytes    REAL\n{}", s, who, n, dump(data)));
                    Ok(n)
                }
                _ => {
                    self.log(format!("sendto    socket {:#x} -> {}    REAL, failed", s, who));
                    Err(WSAECONNRESET)
                }
            }
        } else {
            let reply = self.reply_for(to);
            let line = format!("sendto    socket {:#x} -> {}    {} bytes    fake{}\n{}", s, who, data.len(),
                reply.as_ref().map(|r| format!(", {} reply bytes queued", r.len())).unwrap_or_default(), dump(data));
            if let Some(r) = reply {
                self.socks.get_mut(&s).unwrap().datagrams.push_back((to, r));
            }
            self.log(line);
            Ok(data.len())
        }
    }

    fn recvfrom(&mut self, s: u64, max: usize) -> Result<(Vec<u8>, Option<(Ipv4Addr, u16)>), u32> {
        if self.socks.get(&s).is_some_and(|x| x.tcp) {
            let peer = self.socks[&s].peer;
            return self.recv(s, max).map(|b| (b, peer));
        }
        let Some(sock) = self.socks.get_mut(&s) else { return Err(WSAENOTSOCK) };
        let out = if let Some((from, mut b)) = sock.datagrams.pop_front() {
            b.truncate(max);
            Ok((b, Some(from)))
        } else if let Some(u) = &sock.udp_real {
            let mut b = vec![0u8; max.min(1 << 16)];
            match u.recv_from(&mut b) {
                Ok((n, SocketAddr::V4(v))) => {
                    b.truncate(n);
                    Ok((b, Some((*v.ip(), v.port()))))
                }
                _ => Err(WSAETIMEDOUT),
            }
        } else {
            Err(if sock.nonblocking { WSAEWOULDBLOCK } else { WSAETIMEDOUT })
        };
        match &out {
            Ok((b, from)) => {
                let f = from.map(|f| self.who(f)).unwrap_or_default();
                self.log(format!("recvfrom  socket {:#x} <- {}    {} bytes\n{}", s, f, b.len(), dump(b)));
            }
            Err(e) => self.log(format!("recvfrom  socket {:#x}    no data (error {})", s, e)),
        }
        out
    }

    fn close(&mut self, s: u64) -> bool {
        let Some(sock) = self.socks.remove(&s) else { return false };
        if let Some(o) = sock.link.and_then(|o| self.socks.get_mut(&o)) {
            o.eof = true;
        }
        self.log(format!("close     socket {:#x}", s));
        true
    }

    /// select / WSAPoll / WSAEnumNetworkEvents: data, a connection to accept or the end of the stream can be read.
    fn readable(&self, s: u64) -> bool {
        let Some(x) = self.socks.get(&s) else { return true };
        if x.listening {
            return !x.pending.is_empty();
        }
        if x.tcp {
            if !x.inbox.is_empty() || x.eof {
                return true;
            }
            if let Some(t) = &x.tcp_real {
                let _ = t.set_read_timeout(Some(Duration::from_millis(200)));
                let r = t.peek(&mut [0u8; 1]).is_ok();
                let _ = t.set_read_timeout(Some(Duration::from_secs(10)));
                return r;
            }
            // a fake server has finished at once: the end of the stream can be read
            return x.link.is_none() && x.peer.is_some();
        }
        if !x.datagrams.is_empty() {
            return true;
        }
        if let Some(u) = &x.udp_real {
            let _ = u.set_read_timeout(Some(Duration::from_millis(200)));
            let r = u.peek_from(&mut [0u8; 1]).is_ok();
            let _ = u.set_read_timeout(Some(Duration::from_secs(5)));
            return r;
        }
        false
    }

    fn closed(&self, s: u64) -> bool {
        self.socks.get(&s).is_some_and(|x| x.tcp && !x.listening && x.inbox.is_empty() && (x.eof || (x.link.is_none() && x.tcp_real.is_none() && x.peer.is_some())))
    }

    fn hostent(&mut self, mem: &mut GuestMemoryManager, wide: bool, name: &str, ip: Ipv4Addr) -> u64 {
        let ps = if wide { 8 } else { 4 };
        let head = if wide { 32 } else { 16 };
        let at = self.alloc(mem, wide, head + name.len() as u64 + 1 + 8 + 3 * ps + 16);
        if at == 0 {
            return 0;
        }
        let name_at = at + head;
        let mut nb = name.as_bytes().to_vec();
        nb.push(0);
        mem.write_gva(name_at, &nb);
        let ip_at = (name_at + nb.len() as u64 + 7) & !7;
        mem.write_gva(ip_at, &ip.octets());
        let aliases = ip_at + 8;
        wp(mem, wide, aliases, 0);
        let list = aliases + ps;
        wp(mem, wide, list, ip_at);
        wp(mem, wide, list + ps, 0);
        wp(mem, wide, at, name_at);
        wp(mem, wide, at + ps, aliases);
        let (kind, list_at) = if wide { (16, 24) } else { (8, 12) };
        w16(mem, at + kind, 2);
        w16(mem, at + kind + 2, 4);
        wp(mem, wide, at + list_at, list);
        at
    }

    fn addrinfo(&mut self, mem: &mut GuestMemoryManager, wide: bool, ip: Ipv4Addr, port: u16, socktype: u32, protocol: u32) -> u64 {
        let head = if wide { 48 } else { 32 };
        let at = self.alloc(mem, wide, head + 16);
        if at == 0 {
            return 0;
        }
        let sa = at + head;
        write_sockaddr(mem, sa, (ip, port));
        w32(mem, at, 0);
        w32(mem, at + 4, 2);
        w32(mem, at + 8, socktype);
        w32(mem, at + 12, protocol);
        if wide {
            for (o, v) in [(16, 16), (24, 0), (32, sa), (40, 0)] {
                wp(mem, true, at + o, v);
            }
        } else {
            for (o, v) in [(16, 16), (20, 0), (24, sa), (28, 0)] {
                w32(mem, at + o, v as u32);
            }
        }
        at
    }

    fn fdset(mem: &GuestMemoryManager, wide: bool, p: u64) -> Vec<u64> {
        if p == 0 {
            return Vec::new();
        }
        let (off, ps) = if wide { (8, 8) } else { (4, 4) };
        (0..d(mem, p).min(64) as u64).map(|i| rp(mem, wide, p + off + i * ps)).collect()
    }

    fn put_fdset(mem: &mut GuestMemoryManager, wide: bool, p: u64, v: &[u64]) {
        if p == 0 {
            return;
        }
        let (off, ps) = if wide { (8, 8) } else { (4, 4) };
        w32(mem, p, v.len() as u32);
        for (i, s) in v.iter().enumerate() {
            wp(mem, wide, p + off + i as u64 * ps, *s);
        }
    }

    /// WSABUF array: address and length of each buffer.
    fn wsabufs(mem: &GuestMemoryManager, wide: bool, p: u64, n: u64) -> Vec<(u64, u32)> {
        let size = if wide { 16 } else { 8 };
        (0..n.min(64)).map(|i| {
            let e = p + i * size;
            (rp(mem, wide, e + if wide { 8 } else { 4 }), d(mem, e))
        }).collect()
    }

    /// The answer for one call into ws2_32.dll, winhttp.dll or wininet.dll, None = it runs.
    pub fn handle(&mut self, mem: &mut GuestMemoryManager, c: &Call) -> Option<Reply> {
        let Some(f) = c.name.strip_prefix("ws2_32.dll!").or_else(|| c.name.strip_prefix("wsock32.dll!")) else {
            return self.http_handle(mem, c);
        };
        let w = c.wide;
        // the most arguments a handled function has is 9
        let args: Vec<u64> = (0..10).map(|n| c.arg(mem, n)).collect();
        let a = |n: usize| args[n];
        let ok = |count: u32, value: u64| Some(Reply { count, value, error: None, wait: false });
        // int -1 (SOCKET_ERROR), INVALID_SOCKET is all ones
        let fail = |count: u32, e: u32| Some(Reply { count, value: 0xFFFF_FFFF, error: Some(e), wait: false });
        let bad_socket = |count: u32, e: u32| Some(Reply { count, value: if w { u64::MAX } else { 0xFFFF_FFFF }, error: Some(e), wait: false });
        match f {
            "WSAStartup" => {
                let (version, data) = (a(0), a(1));
                // sizeof(WSADATA): 400 for a 32-bit program, 408 for a 64-bit one; writing more breaks its stack
                mem.write_gva(data, &vec![0u8; if w { 408 } else { 400 }]);
                w16(mem, data, (version as u16).min(0x0202));
                w16(mem, data + 2, 0x0202);
                self.log(format!("startup   WinSock {:#06x}    {} network", version as u16, if self.cfg.mode == Mode::Fake { "fake" } else { "real for --allow-host, fake for the rest" }));
                ok(2, 0)
            }
            "WSACleanup" => ok(0, 0),
            "socket" | "WSASocketA" | "WSASocketW" => {
                let (af, kind, protocol) = (a(0) as u32, a(1) as u32, a(2) as u32);
                let s = self.new_sock(kind == 1);
                self.log(format!("socket    {:#x}    family {} type {} protocol {}", s, af, kind, protocol));
                ok(if f == "socket" { 3 } else { 6 }, s)
            }
            "closesocket" => if self.close(a(0)) { ok(1, 0) } else { fail(1, WSAENOTSOCK) },
            "shutdown" => ok(2, 0),
            "bind" => {
                let s = a(0);
                let Some((ip, port)) = sockaddr(mem, a(1)) else { return fail(3, WSAEOPNOTSUPP) };
                let port = if port == 0 { let p = self.next_port; self.next_port = self.next_port.wrapping_add(1).max(49_152); p } else { port };
                match self.socks.get_mut(&s) {
                    Some(x) => {
                        x.local = Some((ip, port));
                        ok(3, 0)
                    }
                    None => fail(3, WSAENOTSOCK),
                }
            }
            "listen" => match self.socks.get_mut(&a(0)) {
                Some(x) => {
                    x.listening = true;
                    ok(2, 0)
                }
                None => fail(2, WSAENOTSOCK),
            },
            "accept" => {
                let (l, addr, len) = (a(0), a(1), a(2));
                match self.socks.get_mut(&l).and_then(|x| x.pending.pop_front()) {
                    Some(s) => {
                        let peer = self.socks.get(&s).and_then(|x| x.peer).unwrap_or((Ipv4Addr::LOCALHOST, 0));
                        write_sockaddr(mem, addr, peer);
                        w32(mem, len, 16);
                        self.log(format!("accept    socket {:#x} -> new socket {:#x}    inside the guest", l, s));
                        ok(3, s)
                    }
                    None => bad_socket(3, WSAEWOULDBLOCK),
                }
            }
            "connect" | "WSAConnect" => {
                let count = if f == "connect" { 3 } else { 7 };
                let Some(to) = sockaddr(mem, a(1)) else { return fail(count, WSAEOPNOTSUPP) };
                match self.connect(a(0), to) {
                    Ok(()) => ok(count, 0),
                    Err(e) => fail(count, e),
                }
            }
            "getsockname" | "getpeername" => {
                let s = a(0);
                let Some(x) = self.socks.get(&s) else { return fail(3, WSAENOTSOCK) };
                let v = if f == "getsockname" { Some(x.local.unwrap_or((Ipv4Addr::UNSPECIFIED, 0))) } else { x.peer };
                match v {
                    Some(v) => {
                        write_sockaddr(mem, a(1), v);
                        w32(mem, a(2), 16);
                        ok(3, 0)
                    }
                    None => fail(3, WSAENOTCONN),
                }
            }
            "send" => {
                let data = bytes(mem, a(1), a(2) as u32 as u64);
                match self.send(a(0), &data) {
                    Ok(n) => ok(4, n as u64),
                    Err(e) => fail(4, e),
                }
            }
            "sendto" => {
                let s = a(0);
                let data = bytes(mem, a(1), a(2) as u32 as u64);
                let to = if a(4) != 0 { sockaddr(mem, a(4)) } else { self.socks.get(&s).and_then(|x| x.peer) };
                let r = match to {
                    Some(to) => self.sendto(s, &data, to),
                    None => self.send(s, &data),
                };
                match r {
                    Ok(n) => ok(6, n as u64),
                    Err(e) => fail(6, e),
                }
            }
            "recv" => {
                let (s, buf, len) = (a(0), a(1), a(2) as u32 as usize);
                match self.recv(s, len) {
                    Ok(b) => {
                        mem.write_gva(buf, &b);
                        ok(4, b.len() as u64)
                    }
                    Err(e) => fail(4, e),
                }
            }
            "recvfrom" => {
                let (s, buf, len, from, fromlen) = (a(0), a(1), a(2) as u32 as usize, a(4), a(5));
                match self.recvfrom(s, len) {
                    Ok((b, src)) => {
                        mem.write_gva(buf, &b);
                        if let Some(src) = src {
                            write_sockaddr(mem, from, src);
                            w32(mem, fromlen, 16);
                        }
                        ok(6, b.len() as u64)
                    }
                    Err(e) => fail(6, e),
                }
            }
            "WSASend" | "WSASendTo" => {
                let s = a(0);
                let data: Vec<u8> = Self::wsabufs(mem, w, a(1), a(2)).into_iter().flat_map(|(p, n)| bytes(mem, p, n as u64)).collect();
                let (count, to) = if f == "WSASend" { (7, None) } else { (9, sockaddr(mem, a(5))) };
                let to = to.or_else(|| self.socks.get(&s).and_then(|x| x.peer));
                let r = match to {
                    Some(to) if f == "WSASendTo" => self.sendto(s, &data, to),
                    _ => self.send(s, &data),
                };
                match r {
                    Ok(n) => {
                        w32(mem, a(3), n as u32);
                        ok(count, 0)
                    }
                    Err(e) => fail(count, e),
                }
            }
            "WSARecv" | "WSARecvFrom" => {
                let s = a(0);
                let bufs = Self::wsabufs(mem, w, a(1), a(2));
                let total: usize = bufs.iter().map(|b| b.1 as usize).sum();
                let count = if f == "WSARecv" { 7 } else { 9 };
                let r = if f == "WSARecv" { self.recv(s, total).map(|b| (b, None)) } else { self.recvfrom(s, total) };
                match r {
                    Ok((b, src)) => {
                        let mut at = 0;
                        for (p, n) in bufs {
                            let k = (n as usize).min(b.len() - at);
                            mem.write_gva(p, &b[at..at + k]);
                            at += k;
                        }
                        w32(mem, a(3), b.len() as u32);
                        if let (Some(src), "WSARecvFrom") = (src, f) {
                            write_sockaddr(mem, a(5), src);
                            w32(mem, a(6), 16);
                        }
                        ok(count, 0)
                    }
                    Err(e) => fail(count, e),
                }
            }
            "select" => {
                let (r, wr, ex) = (a(1), a(2), a(3));
                let reads: Vec<u64> = Self::fdset(mem, w, r).into_iter().filter(|s| self.readable(*s)).collect();
                let writes = Self::fdset(mem, w, wr);
                Self::put_fdset(mem, w, r, &reads);
                Self::put_fdset(mem, w, ex, &[]);
                let n = (reads.len() + writes.len()) as u64;
                Some(Reply { count: 5, value: n, error: None, wait: n == 0 })
            }
            "WSAPoll" => {
                let (p, n) = (a(0), a(1).min(1024));
                let size = if w { 16 } else { 8 };
                let ps = if w { 8 } else { 4 };
                let mut ready = 0;
                for i in 0..n {
                    let e = p + i * size;
                    let s = rp(mem, w, e);
                    let events = d(mem, e + ps) as u16;
                    let mut re = events & 0x0010;
                    if self.readable(s) {
                        re |= events & 0x0300;
                    }
                    if self.closed(s) {
                        re |= 0x0002;
                    }
                    w16(mem, e + ps + 2, re);
                    ready += (re != 0) as u64;
                }
                Some(Reply { count: 3, value: ready, error: None, wait: ready == 0 })
            }
            "ioctlsocket" => {
                let (s, cmd, arg) = (a(0), a(1) as u32, a(2));
                let Some(x) = self.socks.get_mut(&s) else { return fail(3, WSAENOTSOCK) };
                match cmd {
                    0x8004_667E => x.nonblocking = d(mem, arg) != 0,
                    0x4004_667F => {
                        let n = if x.tcp { x.inbox.len() } else { x.datagrams.front().map(|g| g.1.len()).unwrap_or(0) };
                        w32(mem, arg, n as u32);
                    }
                    _ => {}
                }
                ok(3, 0)
            }
            "setsockopt" => ok(5, 0),
            "getsockopt" => {
                let (s, name, val, len) = (a(0), a(2) as u32, a(3), a(4));
                let Some(x) = self.socks.get(&s) else { return fail(5, WSAENOTSOCK) };
                let v = match name {
                    0x1008 => if x.tcp { 1 } else { 2 },
                    0x1001 | 0x1002 => 0x1_0000,
                    _ => 0,
                };
                w32(mem, val, v);
                w32(mem, len, 4);
                ok(5, 0)
            }
            "WSAIoctl" => {
                let (code, out, outlen, returned) = (a(1) as u32, a(4), a(5) as u32, a(6));
                match code {
                    // SIO_GET_EXTENSION_FUNCTION_POINTER (ConnectEx and friends): not offered
                    0xC800_0006 => fail(9, WSAEOPNOTSUPP),
                    // SIO_IDEAL_SEND_BACKLOG_QUERY
                    0x4004_747B if outlen >= 4 => {
                        w32(mem, out, 0x1_0000);
                        w32(mem, returned, 4);
                        ok(9, 0)
                    }
                    _ => {
                        w32(mem, returned, 0);
                        ok(9, 0)
                    }
                }
            }
            "WSAEventSelect" => ok(3, 0),
            "WSAEnumNetworkEvents" => {
                let (s, out) = (a(0), a(2));
                let mut ev = FD_WRITE | FD_CONNECT;
                if self.readable(s) {
                    ev |= FD_READ;
                }
                if self.closed(s) {
                    ev |= FD_CLOSE;
                }
                if self.socks.get(&s).is_some_and(|x| x.listening && !x.pending.is_empty()) {
                    ev |= FD_ACCEPT;
                }
                mem.write_gva(out, &[0u8; 44]);
                w32(mem, out, ev);
                ok(3, 0)
            }
            "WSAWaitForMultipleEvents" => ok(5, 0),
            "gethostbyname" => {
                let name = cstr(mem, a(0));
                match self.resolve(&name) {
                    Some(ip) => {
                        let h = self.hostent(mem, w, &name, ip);
                        ok(1, h)
                    }
                    None => Some(Reply { count: 1, value: 0, error: Some(WSAHOST_NOT_FOUND), wait: false }),
                }
            }
            "gethostname" => {
                let (buf, len) = (a(0), a(1) as u32 as usize);
                let name = b"whpx-guest\0";
                if len < name.len() {
                    return fail(2, 10014);
                }
                mem.write_gva(buf, name);
                ok(2, 0)
            }
            "getaddrinfo" | "GetAddrInfoW" => {
                let (node, service, hints, result) = (a(0), a(1), a(2), a(3));
                let unicode = f == "GetAddrInfoW";
                let read = |p: u64| if unicode { wstr(mem, p) } else { cstr(mem, p) };
                let (node_name, service_name) = (read(node), read(service));
                let (family, socktype, protocol) = if hints != 0 { (d(mem, hints + 4), d(mem, hints + 8), d(mem, hints + 12)) } else { (0, 0, 0) };
                let socktype = if socktype == 0 { 1 } else { socktype };
                let protocol = if protocol == 0 { if socktype == 2 { 17 } else { 6 } } else { protocol };
                let ip = if node == 0 { Some(Ipv4Addr::UNSPECIFIED) } else if family == 23 { None } else { self.resolve(&node_name) };
                match ip {
                    Some(ip) => {
                        let r = self.addrinfo(mem, w, ip, service_port(&service_name), socktype, protocol);
                        wp(mem, w, result, r);
                        ok(4, 0)
                    }
                    None => {
                        wp(mem, w, result, 0);
                        Some(Reply { count: 4, value: WSAHOST_NOT_FOUND as u64, error: Some(WSAHOST_NOT_FOUND), wait: false })
                    }
                }
            }
            "freeaddrinfo" | "FreeAddrInfoW" => ok(1, 0),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STACK: u64 = 0x10_0000;
    const DATA: u64 = 0x20_0000;

    fn memory() -> GuestMemoryManager {
        let mut mem = GuestMemoryManager::new(32 << 20).unwrap();
        mem.map_virtual_memory(STACK, 0x1000, None, 2);
        mem.map_virtual_memory(DATA, 0x10000, None, 2);
        mem
    }

    fn fake() -> Net {
        Net::new(Config { mode: Mode::Fake, allow: Vec::new(), replies: Vec::new() })
    }

    /// Calls `name` with these arguments (32-bit: all on the stack).
    fn call(net: &mut Net, mem: &mut GuestMemoryManager, wide: bool, name: &str, args: &[u64]) -> Reply {
        let first: Vec<u64> = args.iter().take(6).copied().collect();
        for (i, v) in args.iter().enumerate() {
            if wide {
                mem.write_gva(STACK + 8 * (i as u64 + 1), &v.to_le_bytes());
            } else {
                mem.write_gva(STACK + 4 + 4 * i as u64, &(*v as u32).to_le_bytes());
            }
        }
        net.handle(mem, &Call { name: &format!("ws2_32.dll!{}", name), wide, sp: STACK, args: &first }).expect(name)
    }

    fn sockaddr_in(mem: &mut GuestMemoryManager, at: u64, ip: [u8; 4], port: u16) {
        write_sockaddr(mem, at, (Ipv4Addr::from(ip), port));
    }

    #[test]
    fn names_resolve_to_fake_addresses_and_requests_are_logged() {
        for wide in [false, true] {
            let mut mem = memory();
            let mut net = Net::new(Config { mode: Mode::Fake, allow: Vec::new(),
                replies: vec![FakeReply { host: "update.example".into(), port: 443, path: None, data: b"HELLO".to_vec() }] });
            mem.write_gva(DATA, b"update.example\0");
            mem.write_gva(DATA + 0x20, b"443\0");
            let r = call(&mut net, &mut mem, wide, "getaddrinfo", &[DATA, DATA + 0x20, 0, DATA + 0x40]);
            assert_eq!(r.value, 0);
            let ai = rp(&mem, wide, DATA + 0x40);
            let sa = rp(&mem, wide, ai + if wide { 32 } else { 24 });
            assert_eq!(d(&mem, ai + 4), 2, "AF_INET");
            assert_eq!(sockaddr(&mem, sa), Some((Ipv4Addr::new(198, 18, 0, 1), 443)));
            // the same name keeps its address
            let r = call(&mut net, &mut mem, wide, "gethostbyname", &[DATA]);
            let list = rp(&mem, wide, r.value + if wide { 24 } else { 12 });
            assert_eq!(bytes(&mem, rp(&mem, wide, list), 4), vec![198, 18, 0, 1]);
            assert_eq!(cstr(&mem, rp(&mem, wide, r.value)), "update.example");
            let s = call(&mut net, &mut mem, wide, "socket", &[2, 1, 6]).value;
            assert_eq!(call(&mut net, &mut mem, wide, "connect", &[s, sa, 16]).value, 0);
            mem.write_gva(DATA + 0x100, b"GET / HTTP/1.1\r\n");
            assert_eq!(call(&mut net, &mut mem, wide, "send", &[s, DATA + 0x100, 16, 0]).value, 16);
            assert_eq!(call(&mut net, &mut mem, wide, "recv", &[s, DATA + 0x200, 100, 0]).value, 5);
            assert_eq!(bytes(&mem, DATA + 0x200, 5), b"HELLO");
            // then the fake server has closed the connection
            assert_eq!(call(&mut net, &mut mem, wide, "recv", &[s, DATA + 0x200, 100, 0]).value, 0);
            let log = net.log.join("\n");
            assert!(log.contains("update.example -> 198.18.0.1"), "{}", log);
            assert!(log.contains("GET / HTTP/1.1"), "{}", log);
            assert_eq!(call(&mut net, &mut mem, wide, "closesocket", &[s]).value, 0);
            assert_eq!(call(&mut net, &mut mem, wide, "closesocket", &[s]).error, Some(WSAENOTSOCK));
        }
    }

    #[test]
    fn a_socket_pair_of_the_program_is_joined_inside_the_guest() {
        // what curl's Curl_socketpair does
        let (mut mem, mut net) = (memory(), fake());
        let l = call(&mut net, &mut mem, false, "socket", &[2, 1, 6]).value;
        sockaddr_in(&mut mem, DATA, [127, 0, 0, 1], 0);
        assert_eq!(call(&mut net, &mut mem, false, "bind", &[l, DATA, 16]).value, 0);
        mem.write_gva(DATA + 0x30, &16u32.to_le_bytes());
        assert_eq!(call(&mut net, &mut mem, false, "getsockname", &[l, DATA, DATA + 0x30]).value, 0);
        let (_, port) = sockaddr(&mem, DATA).unwrap();
        assert_ne!(port, 0);
        assert_eq!(call(&mut net, &mut mem, false, "listen", &[l, 1]).value, 0);
        let c = call(&mut net, &mut mem, false, "socket", &[2, 1, 0]).value;
        assert_eq!(call(&mut net, &mut mem, false, "connect", &[c, DATA, 16]).value, 0);
        // the listening socket is readable: a connection waits
        mem.write_gva(DATA + 0x40, &1u32.to_le_bytes());
        mem.write_gva(DATA + 0x44, &(l as u32).to_le_bytes());
        assert_eq!(call(&mut net, &mut mem, false, "select", &[0, DATA + 0x40, 0, 0, 0]).value, 1);
        let s = call(&mut net, &mut mem, false, "accept", &[l, 0, 0]).value;
        assert_ne!(s as u32, u32::MAX);
        // the peer of the accepted socket is the connecting socket
        call(&mut net, &mut mem, false, "getsockname", &[c, DATA + 0x100, DATA + 0x30]);
        call(&mut net, &mut mem, false, "getpeername", &[s, DATA + 0x200, DATA + 0x30]);
        assert_eq!(sockaddr(&mem, DATA + 0x100), sockaddr(&mem, DATA + 0x200));
        mem.write_gva(DATA + 0x300, b"x");
        assert_eq!(call(&mut net, &mut mem, false, "send", &[c, DATA + 0x300, 1, 0]).value, 1);
        assert_eq!(call(&mut net, &mut mem, false, "recv", &[s, DATA + 0x400, 8, 0]).value, 1);
        // nothing more yet: would block; after the other end is closed: end of stream
        assert_eq!(call(&mut net, &mut mem, false, "recv", &[s, DATA + 0x400, 8, 0]).error, Some(WSAEWOULDBLOCK));
        call(&mut net, &mut mem, false, "closesocket", &[c]);
        assert_eq!(call(&mut net, &mut mem, false, "recv", &[s, DATA + 0x400, 8, 0]), Reply { count: 4, value: 0, error: None, wait: false });
        // nothing has left the guest
        assert!(!net.log.join("\n").contains("REAL"));
    }

    #[test]
    fn udp_datagrams_get_the_reply_or_time_out() {
        for wide in [false, true] {
            let mut mem = memory();
            let mut net = Net::new(Config { mode: Mode::Fake, allow: Vec::new(), replies: vec![FakeReply { host: "198.18.0.1".into(), port: 0, path: None, data: vec![1, 2, 3] }] });
            let s = call(&mut net, &mut mem, wide, "socket", &[2, 2, 17]).value;
            mem.write_gva(DATA, b"master.example\0");
            call(&mut net, &mut mem, wide, "gethostbyname", &[DATA]);
            sockaddr_in(&mut mem, DATA + 0x100, [198, 18, 0, 1], 2302);
            mem.write_gva(DATA + 0x200, b"PING");
            assert_eq!(call(&mut net, &mut mem, wide, "sendto", &[s, DATA + 0x200, 4, 0, DATA + 0x100, 16]).value, 4);
            assert_eq!(call(&mut net, &mut mem, wide, "recvfrom", &[s, DATA + 0x300, 64, 0, DATA + 0x400, DATA + 0x420]).value, 3);
            assert_eq!(sockaddr(&mem, DATA + 0x400), Some((Ipv4Addr::new(198, 18, 0, 1), 2302)));
            assert_eq!(call(&mut net, &mut mem, wide, "recvfrom", &[s, DATA + 0x300, 64, 0, 0, 0]).error, Some(WSAETIMEDOUT));
            assert!(net.log.join("\n").contains("master.example (198.18.0.1):2302    4 bytes    fake"));
        }
    }

    #[test]
    fn scattered_buffers_and_poll() {
        for wide in [false, true] {
            let (mut mem, mut net) = (memory(), fake());
            let s = call(&mut net, &mut mem, wide, "socket", &[2, 1, 6]).value;
            sockaddr_in(&mut mem, DATA, [198, 18, 0, 9], 80);
            call(&mut net, &mut mem, wide, "connect", &[s, DATA, 16]);
            // two WSABUFs: "ab" and "cd"
            let size = if wide { 16 } else { 8 };
            mem.write_gva(DATA + 0x500, b"ab");
            mem.write_gva(DATA + 0x600, b"cd");
            for (i, (p, n)) in [(DATA + 0x500, 2u32), (DATA + 0x600, 2)].iter().enumerate() {
                let e = DATA + 0x100 + i as u64 * size;
                w32(&mut mem, e, *n);
                wp(&mut mem, wide, e + if wide { 8 } else { 4 }, *p);
            }
            assert_eq!(call(&mut net, &mut mem, wide, "WSASend", &[s, DATA + 0x100, 2, DATA + 0x700, 0, 0, 0]).value, 0);
            assert_eq!(d(&mem, DATA + 0x700), 4);
            assert!(net.log.join("\n").contains("61 62 63 64"));
            // poll: writable, and the fake server has closed (readable, hung up)
            let ps = if wide { 8 } else { 4 };
            wp(&mut mem, wide, DATA + 0x800, s);
            w16(&mut mem, DATA + 0x800 + ps, 0x0310);
            assert_eq!(call(&mut net, &mut mem, wide, "WSAPoll", &[DATA + 0x800, 1, 0]).value, 1);
            assert_eq!(d(&mem, DATA + 0x800 + ps) >> 16, 0x0312);
        }
    }

    #[test]
    fn real_network_only_for_allowed_hosts() {
        let mut net = Net::new(Config { mode: Mode::Real, allow: vec!["Allowed.Example".into(), "203.0.113.7".into()], replies: Vec::new() });
        net.names.insert(Ipv4Addr::new(203, 0, 113, 5), "allowed.example".into());
        net.names.insert(Ipv4Addr::new(203, 0, 113, 6), "other.example".into());
        assert!(net.allowed(Ipv4Addr::new(203, 0, 113, 5)));
        assert!(!net.allowed(Ipv4Addr::new(203, 0, 113, 6)));
        assert!(net.allowed(Ipv4Addr::new(203, 0, 113, 7)));
        // fake addresses never leave the guest, even for an allowed name
        net.names.insert(Ipv4Addr::new(198, 18, 0, 1), "allowed.example".into());
        assert!(!net.allowed(Ipv4Addr::new(198, 18, 0, 1)));
        // a name that is not allowed gets a fake address, without a lookup
        assert_eq!(net.resolve("other.example"), Some(Ipv4Addr::new(198, 18, 0, 1)));
        // in fake mode nothing is allowed
        let mut f = fake();
        f.names.insert(Ipv4Addr::new(203, 0, 113, 5), "allowed.example".into());
        assert!(!f.allowed(Ipv4Addr::new(203, 0, 113, 5)));
    }

    #[test]
    fn replies_are_read_from_their_file() {
        let p = std::env::temp_dir().join(format!("whpx-reply-{}.bin", std::process::id()));
        std::fs::write(&p, b"ok").unwrap();
        let r = parse_reply(&format!("wt1.example:2302={}", p.display())).unwrap();
        assert_eq!(r, FakeReply { host: "wt1.example".into(), port: 2302, path: None, data: b"ok".to_vec() });
        assert_eq!(parse_target("a.example:80/x/y.bin"), Some(("a.example".into(), 80, Some("/x/y.bin".into()))));
        assert!(parse_reply("wt1.example=x").is_err());
        assert!(parse_reply("wt1.example:x=y").is_err());
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn a_wait_with_nothing_ready_lets_other_threads_run() {
        // curl waits on its wake-up socket while the resolver thread works: the wait must give that thread a turn
        let (mut mem, mut net) = (memory(), fake());
        let l = call(&mut net, &mut mem, false, "socket", &[2, 1, 6]).value;
        sockaddr_in(&mut mem, DATA, [127, 0, 0, 1], 0);
        call(&mut net, &mut mem, false, "bind", &[l, DATA, 16]);
        call(&mut net, &mut mem, false, "getsockname", &[l, DATA, 0]);
        call(&mut net, &mut mem, false, "listen", &[l, 1]);
        let c = call(&mut net, &mut mem, false, "socket", &[2, 1, 0]).value;
        call(&mut net, &mut mem, false, "connect", &[c, DATA, 16]);
        mem.write_gva(DATA + 0x40, &1u32.to_le_bytes());
        mem.write_gva(DATA + 0x44, &(c as u32).to_le_bytes());
        let r = call(&mut net, &mut mem, false, "select", &[0, DATA + 0x40, 0, 0, DATA + 0x80]);
        assert_eq!((r.value, r.wait), (0, true));
        assert_eq!(d(&mem, DATA + 0x40), 0, "the read set is emptied");
        // once something is ready there is no wait
        let s = call(&mut net, &mut mem, false, "accept", &[l, 0, 0]).value;
        mem.write_gva(DATA + 0x300, b"!");
        call(&mut net, &mut mem, false, "send", &[s, DATA + 0x300, 1, 0]);
        mem.write_gva(DATA + 0x40, &1u32.to_le_bytes());
        mem.write_gva(DATA + 0x44, &(c as u32).to_le_bytes());
        let r = call(&mut net, &mut mem, false, "select", &[0, DATA + 0x40, 0, 0, DATA + 0x80]);
        assert_eq!((r.value, r.wait), (1, false));
    }

    #[test]
    fn startup_writes_exactly_one_wsadata() {
        // a stack cookie right behind the structure must stay intact (sizeof(WSADATA) is 400 / 408)
        for (wide, size) in [(false, 400u64), (true, 408)] {
            let (mut mem, mut net) = (memory(), fake());
            mem.write_gva(DATA + size, &0xA5A5_A5A5u32.to_le_bytes());
            assert_eq!(call(&mut net, &mut mem, wide, "WSAStartup", &[0x202, DATA]).value, 0);
            assert_eq!(d(&mem, DATA + size), 0xA5A5_A5A5);
            assert_eq!(d(&mem, DATA), 0x0202_0202);
        }
    }

    #[test]
    fn other_dlls_are_not_touched() {
        let (mut mem, mut net) = (memory(), fake());
        assert!(net.handle(&mut mem, &Call { name: "kernel32.dll!CreateFileW", wide: false, sp: STACK, args: &[] }).is_none());
        assert!(net.handle(&mut mem, &Call { name: "ws2_32.dll!htons", wide: false, sp: STACK, args: &[] }).is_none());
    }
}
