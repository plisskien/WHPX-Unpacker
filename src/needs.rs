//! `<name>_needs.txt`: what a `--run-original` run asked for and did not get, where it stopped, and what to try next.
//!
//! It is made from the call log, the network log and, with `--coverage`, the open branches. The functions in `WANTS` say
//! how a call fails and which argument names the thing it wanted. Lines that start with `try:` hold options that can be
//! copied as they are, except for words in <angle brackets>.

use std::collections::{HashMap, HashSet};
use std::fmt::Write;

use crate::bypasses::loader::is_safe_system_dll;
use crate::coverage::{is_noise, Report};
use crate::Args;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fails {
    Zero,
    MinusOne,
    NonZero,
    /// Worth a line whatever it returns.
    Always,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
enum Kind { File, Registry, Dll, Function, Object, Service, Network, Process, Thread, Setting, Window, Device, Other }

use Fails::*;
use Kind::*;

/// Function without its A/W ending, number of arguments (0 = the caller cleans the stack), the arguments that name
/// the thing, how it fails, kind, and what `--answer` writes for a success.
const WANTS: &[(&str, u32, &[usize], Fails, Kind, &str)] = &[
    ("CreateFile", 7, &[0], MinusOne, File, "0x5c0001"),
    ("OpenFile", 3, &[0], MinusOne, File, ""),
    ("GetFileAttributes", 1, &[0], MinusOne, File, "0x20"),
    ("GetFileAttributesEx", 3, &[0], Zero, File, ""),
    ("FindFirstFile", 2, &[0], MinusOne, File, ""),
    ("FindFirstFileEx", 6, &[0], MinusOne, File, ""),
    ("CopyFile", 3, &[0, 1], Zero, File, "1"),
    ("SetCurrentDirectory", 1, &[0], Zero, File, "1"),
    ("GetPrivateProfileString", 6, &[5, 0, 1], Zero, File, ""),
    ("GetFileVersionInfoSize", 2, &[0], Zero, File, ""),
    ("PathFileExists", 1, &[0], Zero, File, "1"),
    ("PathIsDirectory", 1, &[0], Zero, File, "1"),
    ("fopen", 0, &[0], Zero, File, ""),
    ("_wfopen", 0, &[0], Zero, File, ""),
    ("fopen_s", 0, &[1], NonZero, File, ""),
    ("_wfopen_s", 0, &[1], NonZero, File, ""),
    ("_open", 0, &[0], MinusOne, File, ""),
    ("_wopen", 0, &[0], MinusOne, File, ""),
    ("RegOpenKeyEx", 5, &[0, 1], NonZero, Registry, "0&5:#0x5c0001"),
    ("RegOpenKey", 3, &[0, 1], NonZero, Registry, "0&3:#0x5c0001"),
    ("RegQueryValueEx", 6, &[1], NonZero, Registry, "0&4:#<type>&5:<data>&6:#<size>"),
    ("RegGetValue", 7, &[0, 1, 2], NonZero, Registry, "0&5:#<type>&6:<data>"),
    ("SHGetValue", 6, &[0, 1, 2], NonZero, Registry, "0&4:#<type>&5:<data>&6:#<size>"),
    ("LoadLibrary", 1, &[0], Zero, Dll, ""),
    ("LoadLibraryEx", 3, &[0], Zero, Dll, ""),
    ("GetModuleHandle", 1, &[0], Zero, Dll, ""),
    ("GetProcAddress", 2, &[1], Zero, Function, ""),
    ("OpenMutex", 3, &[2], Zero, Object, "0x5c0001"),
    ("OpenEvent", 3, &[2], Zero, Object, "0x5c0001"),
    ("OpenSemaphore", 3, &[2], Zero, Object, "0x5c0001"),
    ("OpenFileMapping", 3, &[2], Zero, Object, "0x5c0001"),
    ("WaitNamedPipe", 2, &[0], Zero, Object, "1"),
    ("CallNamedPipe", 7, &[0], Zero, Object, "1"),
    ("OpenProcess", 3, &[2], Zero, Object, "0x5c0001"),
    ("CreateToolhelp32Snapshot", 2, &[0], MinusOne, Object, "0x5c0001"),
    ("OpenSCManager", 3, &[0, 1], Zero, Service, "0x5c0001"),
    ("OpenService", 3, &[1], Zero, Service, "0x5c0002"),
    ("StartService", 3, &[], Zero, Service, "1"),
    ("StartServiceCtrlDispatcher", 1, &[], Zero, Service, "1"),
    ("QueryServiceStatus", 2, &[], Zero, Service, "1&2+4:#4"),
    ("GetEnvironmentVariable", 3, &[0], Zero, Setting, "<length>&2:<text>"),
    ("getenv", 0, &[0], Zero, Setting, ""),
    ("_wgetenv", 0, &[0], Zero, Setting, ""),
    ("GetComputerName", 2, &[], Zero, Setting, "1&1:<text>&2:#<length>"),
    ("GetUserName", 2, &[], Zero, Setting, "1&1:<text>&2:#<length>"),
    ("CryptAcquireContext", 5, &[1, 2], Zero, Other, ""),
    ("CoCreateInstance", 5, &[], NonZero, Other, ""),
    ("FindWindow", 2, &[0, 1], Zero, Window, "0x5c0001"),
    ("FindWindowEx", 4, &[2, 3], Zero, Window, "0x5c0001"),
    ("MessageBox", 4, &[2, 1], Always, Window, "6"),
    ("DeviceIoControl", 8, &[1], Zero, Device, "1&5:x:<output bytes>"),
    ("CreateProcess", 10, &[0, 1], Always, Process, ""),
    ("ShellExecute", 6, &[2, 3], Always, Process, ""),
    ("ShellExecuteEx", 1, &[], Always, Process, ""),
    ("WinExec", 2, &[0], Always, Process, ""),
    ("system", 0, &[0], Always, Process, ""),
    ("CreateThread", 6, &[2, 3], Always, Thread, ""),
    ("_beginthreadex", 0, &[2, 3], Always, Thread, ""),
    ("_beginthread", 0, &[0, 2], Always, Thread, ""),
    ("getaddrinfo", 4, &[0, 1], NonZero, Network, ""),
    ("GetAddrInfo", 4, &[0, 1], NonZero, Network, ""),
    ("gethostbyname", 1, &[0], Zero, Network, ""),
    ("connect", 3, &[], MinusOne, Network, ""),
    ("WSAConnect", 7, &[], MinusOne, Network, ""),
    ("WSAStartup", 2, &[], NonZero, Network, ""),
    ("DnsQuery_", 6, &[0], NonZero, Network, ""),
    ("InternetConnect", 8, &[1], Zero, Network, ""),
    ("InternetOpenUrl", 6, &[1], Zero, Network, ""),
    ("HttpSendRequest", 5, &[], Zero, Network, ""),
    ("WinHttpConnect", 4, &[1], Zero, Network, ""),
    ("WinHttpSendRequest", 7, &[], Zero, Network, ""),
    ("WinHttpReceiveResponse", 2, &[], Zero, Network, ""),
    ("URLDownloadToFile", 5, &[1, 2], NonZero, Network, ""),
    ("InternetCheckConnection", 3, &[0], Zero, Network, ""),
];

type Want = (&'static str, u32, &'static [usize], Fails, Kind, &'static str);

fn want(name: &str) -> Option<&'static Want> {
    let f = name.rsplit('!').next()?;
    WANTS.iter().find(|w| f == w.0 || (f.len() == w.0.len() + 1 && f.starts_with(w.0) && f.ends_with(['A', 'W'])))
}

fn failed(how: Fails, value: u64) -> bool {
    match how {
        Zero => value == 0, // a handle or a pointer can have a low half of zero
        MinusOne => value as u32 == u32::MAX,
        NonZero => value as u32 != 0,
        Always => false,
    }
}

/// True if this function has failed with this result.
pub fn call_failed(name: &str, value: u64) -> bool {
    want(name).is_some_and(|w| failed(w.3, value))
}

/// The last column of a `ret` line: the error of a function that failed. `last` is the thread's last error.
pub fn error_column(name: &str, value: u64, last: u32) -> String {
    match want(name) {
        Some(w) if failed(w.3, value) => format!("\terror {}", if w.3 == NonZero { value as u32 } else { last }),
        _ => String::new(),
    }
}

fn error_text(code: u64) -> &'static str {
    match code {
        2 => " (file not found)",
        3 => " (path not found)",
        5 => " (access denied)",
        6 => " (wrong handle)",
        87 => " (wrong parameter)",
        126 => " (module not found)",
        127 => " (function not found)",
        203 => " (variable not found)",
        1060 => " (no such service)",
        1063 => " (not started as a service)",
        1722 => " (service manager not reachable)",
        10060 => " (time-out)",
        11001 | 11002 | 11004 => " (host not found)",
        12007 => " (host not found)",
        12029 | 12030 => " (no connection)",
        _ => "",
    }
}

/// One finished call of the log.
struct Call {
    line: usize,
    back: u64,
    name: String,
    args: Vec<String>,
    result: Option<String>,
    error: Option<u64>,
}

fn number(s: &str) -> u64 {
    let s = s.split(' ').next().unwrap_or("");
    s.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()).unwrap_or(0)
}

/// The text of `0x1234 L"text"`, with its escapes undone.
fn text(s: &str) -> Option<String> {
    let from = s.find('"')? + 1;
    let inner = s[from..].strip_suffix('"')?;
    let mut out = String::new();
    let mut c = inner.chars();
    while let Some(x) = c.next() {
        if x != '\\' {
            out.push(x);
            continue;
        }
        match c.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(x) => out.push(x),
            None => {}
        }
    }
    Some(out)
}

/// Split the argument column at its commas, but not inside texts.
fn split_args(s: &str) -> Vec<String> {
    let (mut out, mut one, mut quoted, mut escaped) = (Vec::new(), String::new(), false, false);
    for c in s.chars() {
        if c == ',' && !quoted {
            out.push(std::mem::take(&mut one).trim().to_string());
            continue;
        }
        if c == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = c == '\\' && !escaped;
        one.push(c);
    }
    out.push(one.trim().to_string());
    out
}

fn read(lines: &[String]) -> Vec<Call> {
    let mut calls: Vec<Call> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    for (n, l) in lines.iter().enumerate() {
        let c: Vec<&str> = l.split('\t').collect();
        if c.len() < 4 {
            continue;
        }
        match c[0] {
            "call" => {
                open.push(calls.len());
                calls.push(Call { line: n + 1, back: number(c[1]), name: c[2].into(), args: split_args(c[3]), result: None, error: None });
            }
            "ret" => {
                let back = number(c[1]);
                if let Some(i) = open.iter().rposition(|i| calls[*i].back == back && calls[*i].name == c[2]) {
                    let call = &mut calls[open.remove(i)];
                    call.result = Some(c[3].into());
                    call.error = c.get(5).and_then(|e| e.strip_prefix("error ")).and_then(|e| e.parse().ok());
                }
            }
            _ => {}
        }
    }
    calls
}

fn root_key(v: u64) -> Option<&'static str> {
    Some(match v as u32 {
        0x8000_0000 => "HKCR",
        0x8000_0001 => "HKCU",
        0x8000_0002 => "HKLM",
        0x8000_0003 => "HKU",
        _ => return None,
    })
}

/// The last part of the path that is worth copying into the folder of --files.
fn input_path(path: &str) -> String {
    let parts: Vec<&str> = path.trim_start_matches(r"\\?\").split(['\\', '/']).filter(|p| !p.is_empty() && !p.ends_with(':') && *p != "." && *p != "..").collect();
    parts[parts.len().saturating_sub(2)..].join("\\")
}

struct Found {
    kind: Kind,
    what: String,
    how: String,
    line: usize,
    times: usize,
    tries: Vec<String>,
}

pub struct Run<'a> {
    pub args: &'a Args,
    pub calls: &'a [String],
    pub net: &'a [String],
    pub reason: &'a str,
    pub wide: bool,
    pub dll: bool,
    /// Image of the program: base, end.
    pub image: (u64, u64),
    pub coverage: Option<&'a Report>,
    /// What it wrote to its standard output and error.
    pub printed: String,
    /// --answer entries that were never used.
    pub unused: Vec<String>,
    /// With --watch: input that was compared with something, and the protected function that did it.
    pub compared: Option<Vec<(Option<u64>, String)>>,
}

/// Return addresses of the calls that failed, for the order of the open branches.
pub fn failed_calls(lines: &[String]) -> HashSet<u64> {
    read(lines).iter().filter(|c| c.result.as_ref().is_some_and(|r| call_failed(&c.name, number(r)))).map(|c| c.back).collect()
}

/// Return addresses of the calls that ask for something from outside the program.
pub fn asking_calls(lines: &[String]) -> HashSet<u64> {
    const READS: &[&str] = &["ReadFile", "recv", "recvfrom", "WSARecv", "InternetReadFile", "WinHttpReadData", "RegEnumValue", "GetComputerNameEx",
        "GetVolumeInformation", "GetAdaptersInfo", "GetSystemInfo", "GlobalMemoryStatusEx", "GetLocalTime", "GetSystemTime", "GetCursorPos", "GetUserDefaultLangID"];
    let asks = |n: &str| want(n).is_some_and(|w| !matches!(w.4, Function | Thread)) || n.rsplit('!').next().is_some_and(|f| READS.contains(&f.trim_end_matches(['A', 'W'])));
    read(lines).iter().filter(|c| asks(&c.name)).map(|c| c.back).collect()
}

/// `--answer` for this call: the text argument tells several calls of one function apart, if it is a constant of the
/// program.
fn answer(c: &Call, w: &Want, image: (u64, u64)) -> Option<String> {
    if w.5.is_empty() {
        return None;
    }
    let which = w.2.iter().map(|n| (n + 1, c.args.get(*n).map(|a| number(a)).unwrap_or(0))).find(|(_, v)| *v >= image.0 && *v < image.1)
        .map(|(n, v)| format!("?{}:{:#x}", n, v)).unwrap_or_default();
    // no text for a buffer the program did not give
    let mut parts = w.5.split('&');
    let mut out = parts.next()?.to_string();
    for p in parts {
        let n: usize = p.split([':', '+']).next()?.parse().ok()?;
        if n <= c.args.len() && c.args.get(n - 1).is_some_and(|a| number(a) != 0) {
            write!(out, "&{}", p).ok()?;
        }
    }
    Some(format!("--answer \"{}:{}{}={}\"", c.name, w.1, which, out))
}

fn collect(run: &Run, calls: &[Call]) -> Vec<Found> {
    let mut found: Vec<Found> = Vec::new();
    // what worked at another time is not missing
    let key = |c: &Call, w: &Want| format!("{:?} {}", w.4, w.2.iter().filter_map(|n| c.args.get(*n)).map(|a| text(a).unwrap_or_else(|| a.clone())).collect::<Vec<_>>().join(" "));
    let worked: HashSet<String> = calls.iter().filter_map(|c| {
        let w = want(&c.name)?;
        (w.3 != Always && !w.2.is_empty() && !failed(w.3, number(c.result.as_deref()?))).then(|| key(c, w).to_lowercase())
    }).collect();
    // calls the program was still in when an exception ended the run
    let ended_inside = |c: &Call| c.result.is_none() && run.reason.contains("exception");
    // a thread that runs is entered from outside of the program
    let entered: HashSet<u64> = run.calls.iter().filter_map(|l| l.strip_prefix("enter\t")).map(|l| number(l.split('\t').next().unwrap_or(""))).collect();
    let never_ran = |start: u64| start >= run.image.0 && start < run.image.1 && !entered.contains(&start);
    for c in calls {
        let Some(w) = want(&c.name) else { continue };
        let Some(result) = c.result.as_deref().or((w.3 == Always).then_some("no return")).or(ended_inside(c).then_some("")) else { continue };
        if (w.3 != Always && !result.is_empty() && !failed(w.3, number(result))) || worked.contains(&key(c, w).to_lowercase()) {
            continue;
        }
        let shown: Vec<String> = w.2.iter().filter_map(|n| c.args.get(*n)).map(|a| match (text(a), w.4) {
            (Some(t), _) => t,
            (None, Registry) => root_key(number(a)).map(String::from).unwrap_or_else(|| format!("(key {})", a)),
            (None, _) => a.clone(),
        }).filter(|t| t != "0x0").collect();
        let first = shown.first().cloned().unwrap_or_default();
        let lower = first.to_lowercase();
        // the C runtime looks for optional parts of Windows
        if matches!(w.4, Dll | Function) && (lower.starts_with("api-ms-") || lower.starts_with("ext-ms-") || lower.starts_with("mscoree") || lower == "corexitprocess") {
            continue;
        }
        if c.name.contains("!CreateFile") && lower.starts_with("con") && lower.ends_with('$') {
            continue;
        }
        let mut kind = w.4;
        let mut tries = Vec::new();
        match kind {
            File if first.starts_with(r"\\.\") && first.to_lowercase().contains("pipe") => { kind = Object; tries.extend(answer(c, w, run.image)); }
            File if first.starts_with(r"\\.\") => { kind = Device; tries.extend(answer(c, w, run.image)); }
            File if !first.is_empty() => match &run.args.files {
                Some(d) => tries.push(format!("put a copy at {}", d.join(input_path(&first)).display())),
                None => tries.push(format!("--files <folder>    with a copy of the file as <folder>\\{}", input_path(&first))),
            },
            Dll if run.args.load_dll.iter().any(|d| d.eq_ignore_ascii_case(&first)) => {}
            Dll => {
                let name = lower.rsplit('\\').next().unwrap_or("").to_string();
                let name = if name.contains('.') { name } else { name + ".dll" };
                tries.push(if is_safe_system_dll(&name) { format!("--load-dll {}", name) }
                    else { format!("nothing yet: {} is not on the tool's list of system DLLs. If it belongs to the program, analyse it as a sample of its own", name) });
            }
            Service if w.0 == "StartServiceCtrlDispatcher" && run.wide => { if !run.args.service { tries.push("--service".into()) } }
            Network if !run.args.fake_network && !run.args.real_network => {
                tries.push(format!("--fake-network{}", if c.name.starts_with("winhttp") || c.name.starts_with("wininet") || c.name.starts_with("ws2_32") { "" } else { "    (this function itself is not answered)" }));
            }
            Process => tries.push("nothing runs: programs the sample starts do not exist in the guest. Analyse that file on its own, or, if it starts itself again, use --command-line with these arguments".into()),
            Thread if run.dll && run.wide && !run.args.run_threads => tries.push("--run-threads".into()),
            Thread if run.dll && !run.wide => tries.push("nothing yet: threads of a 32-bit DLL do not run. Read this function in the dump".into()),
            Thread if !run.dll && never_ran(number(&first)) => tries.push("nothing: it never got its turn (the program ended or never waited, or the thread was not resumed). Read this function in the dump".into()),
            Thread => continue,
            _ => tries.extend(answer(c, w, run.image)),
        }
        let how = format!("{} {}{}", c.name, match w.3 { Always => "was called".to_string(), _ if result.is_empty() => "did not return, the run ended inside it".to_string(), _ => format!("failed with {}", result.split(' ').next().unwrap_or("")) },
            c.error.filter(|e| *e != 0).map(|e| format!(", error {}{}", e, error_text(e))).unwrap_or_default());
        let what = if shown.is_empty() { c.name.rsplit('!').next().unwrap_or("").to_string() } else { shown.join("  ") };
        match found.iter_mut().find(|f| f.kind == kind && f.what == what) {
            Some(f) => f.times += 1,
            None => found.push(Found { kind, what, how: format!("{}, from {:#x}", how, c.back), line: c.line, times: 1, tries }),
        }
    }
    found.extend(network(run));
    found
}

/// Servers that were asked and have no answer yet.
fn network(run: &Run) -> Vec<Found> {
    let mut out: Vec<Found> = Vec::new();
    let mut add = |what: String, how: &str, t: String| if !out.iter().any(|f| f.what == what) {
        out.push(Found { kind: Network, what, how: how.into(), line: 0, times: 1, tries: vec![t] });
    };
    for l in run.net {
        if let Some((_, url)) = l.split_once("no answer from ") {
            let mut p = url.split("    ");
            let (url, why) = (p.next().unwrap_or("").to_string(), p.next().unwrap_or("").to_string());
            // scheme://host[:port]/path?query
            let Some((scheme, rest)) = url.split_once("://") else { continue };
            let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
            let host = if host.contains(':') { host.to_string() } else { format!("{}:{}", host, if scheme == "https" { 443 } else { 80 }) };
            add(url.clone(), &why, format!("--fake-reply \"{}/{}=<file with the answer>\"", host, path.split('?').next().unwrap_or("")));
        } else if l.starts_with("recv") && (l.contains("closed by the other side") || l.contains("no data (error")) {
            let Some(from) = l.split("<- ").nth(1).and_then(|r| r.split("    ").next()) else { continue };
            // name (address):port, or address:port
            let port = from.rsplit(':').next().unwrap_or("");
            let host = from.split([' ', ':']).next().unwrap_or("");
            add(format!("{}:{}", host, port), "the program waited for data and got none", format!("--fake-reply \"{}:{}=<file with the answer>\"", host, port));
        }
    }
    out
}

/// "-x", "--deep", "/silent": looks like something from a command line.
fn is_option(t: &str) -> bool {
    let name = t.trim_start_matches(['-', '/']);
    name.len() < t.len() && t.len() - name.len() <= 2 && (1..24).contains(&name.len()) && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '=' | ':'))
}

fn title(k: Kind) -> &'static str {
    match k {
        File => "file", Registry => "registry", Dll => "DLL", Function => "function", Object => "object", Service => "service",
        Network => "network", Process => "starts a program", Thread => "thread", Setting => "setting", Window => "window",
        Device => "device", Other => "other",
    }
}

fn short(c: &Call) -> String {
    let n = want(&c.name).map(|w| w.1 as usize).filter(|n| *n > 0).unwrap_or(4).min(c.args.len());
    let s = c.args[..n].iter().map(|a| text(a).map(|t| format!("\"{}\"", t.escape_debug())).unwrap_or_else(|| a.clone())).collect::<Vec<_>>().join(", ");
    let s: String = s.chars().take(160).collect();
    format!("line {:>5}  {}({}) = {}{}", c.line, c.name, s, c.result.as_deref().unwrap_or("did not return"),
        c.error.filter(|e| *e != 0).map(|e| format!("  error {}{}", e, error_text(e))).unwrap_or_default())
}

/// What is known about each virtualized function that ran: arguments, result, calls it made, compares.
fn protected(run: &Run) -> String {
    struct Function { times: usize, first: Vec<(String, Option<String>)>, inside: Vec<String> }
    let mut all: Vec<(u64, Function)> = Vec::new();
    let mut running: Vec<u64> = Vec::new();
    let name = |s: &str| s.strip_prefix("protected+").map(number);
    for l in run.calls {
        let c: Vec<&str> = l.split('\t').collect();
        match c[0] {
            "enter" | "ret" if c.len() > 3 => {
                let Some(f) = name(c[2]) else { continue };
                if !all.iter().any(|x| x.0 == f) { all.push((f, Function { times: 0, first: vec![], inside: vec![] })); }
                if c[0] == "enter" {
                    // one that starts while another one runs: it is called by it, or by a DLL function or thread it uses
                    let label = format!("+{:#x}", f);
                    if let Some((_, x)) = running.last().filter(|o| **o != f).and_then(|o| all.iter_mut().find(|x| x.0 == *o)) {
                        if !x.inside.contains(&label) { x.inside.push(label); }
                    }
                    running.push(f);
                } else if let Some(at) = running.iter().rposition(|r| *r == f) {
                    running.remove(at);
                }
                let Some((_, x)) = all.iter_mut().find(|x| x.0 == f) else { continue };
                if c[0] == "enter" {
                    x.times += 1;
                    if x.first.len() < 3 { x.first.push((c[3].into(), None)); }
                } else if let Some(open) = x.first.iter_mut().rev().find(|c| c.1.is_none()) {
                    open.1 = Some(c[3].into());
                }
            }
            "call" if c.len() > 4 => {
                let Some(f) = c[4].split(' ').next_back().and_then(name) else { continue };
                let short = c[2].rsplit('!').next().unwrap_or("").to_string();
                if let Some((_, x)) = all.iter_mut().find(|x| x.0 == f).filter(|_| !is_noise(c[2]) && c[2].contains('!')) {
                    if !x.inside.contains(&short) { x.inside.push(short); }
                }
            }
            _ => {}
        }
    }
    let mut o = String::new();
    let compared = run.compared.as_deref().unwrap_or(&[]);
    if all.is_empty() && compared.is_empty() {
        return o;
    }
    let base = run.image.0;
    if !all.is_empty() {
        let _ = writeln!(o, "\n== Protected functions that ran ({})", all.len());
        let _ = writeln!(o, "Their code is bytecode, so this is what they did. Up to four arguments are shown, also if the function has less.");
        for (f, x) in all.iter().take(40) {
            let _ = writeln!(o, "+{:#x}  {} call{}", f, x.times, if x.times == 1 { "" } else { "s" });
            for (args, result) in &x.first {
                let _ = writeln!(o, "    ({}) = {}", args, result.as_deref().unwrap_or("did not return"));
            }
            if !x.inside.is_empty() {
                let _ = writeln!(o, "    calls: {}", x.inside.iter().take(20).cloned().collect::<Vec<_>>().join(", "));
            }
            for c in compared.iter().filter(|c| c.0 == Some(base + f)) {
                let _ = writeln!(o, "    compares {}", c.1);
            }
        }
        let silent: Vec<u64> = all.iter().filter(|(f, x)| x.inside.is_empty() && !compared.iter().any(|c| c.0 == Some(base + f))).map(|x| x.0).collect();
        if let Some(f) = silent.first().filter(|_| run.args.follow.is_none()) {
            let _ = writeln!(o, "try: --follow +{:#x}    to see what a function calculates that calls nothing and compares nothing{}", f,
                if silent.len() > 1 { format!(". Also: {}", silent[1..].iter().take(12).map(|f| format!("+{:#x}", f)).collect::<Vec<_>>().join(", ")) } else { String::new() });
        }
        if run.compared.is_none() {
            let _ = writeln!(o, "try: --watch auto    to see what they read and compare");
        }
    }
    let rest: Vec<_> = compared.iter().filter(|c| c.0.is_none_or(|f| !all.iter().any(|x| base + x.0 == f))).collect();
    if !rest.is_empty() {
        let _ = writeln!(o, "\n== Input that readable code compared");
        for c in rest { let _ = writeln!(o, "{}", c.1); }
    }
    o
}

pub fn report(run: &Run) -> String {
    let calls = read(run.calls);
    let mut found = collect(run, &calls);
    found.sort_by_key(|f| (f.tries.iter().all(|t| t.starts_with("nothing")), f.kind, f.line));
    let mut o = String::new();
    let _ = writeln!(o, "# What this run needs next. Lines with \"try:\" are options for the next run. Replace <words in brackets>.");
    let _ = writeln!(o, "# A value you invent shows which code belongs to it, not what the real system would answer.\n");

    let _ = writeln!(o, "== Where it stopped");
    let _ = writeln!(o, "{}", run.reason);
    if let Some(c) = calls.iter().rev().find(|c| c.result.is_none() && ["!ExitProcess", "!TerminateProcess", "!RtlExitUserProcess"].iter().any(|n| c.name.ends_with(n))) {
        let code = if c.name.ends_with("!TerminateProcess") { c.args.get(1) } else { c.args.first() };
        let _ = writeln!(o, "exit code {}", code.map(|s| s.as_str()).unwrap_or("?"));
    }
    if run.reason.contains("limit") || calls.last().is_some_and(|c| c.result.is_none() && c.name.contains("Wait")) {
        let mut n: HashMap<(&str, u64), usize> = HashMap::new();
        for c in &calls {
            *n.entry((&c.name, c.back)).or_default() += 1;
        }
        let mut n: Vec<_> = n.into_iter().filter(|x| x.1 > 20).collect();
        n.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        for ((name, back), times) in n.into_iter().take(5) {
            let _ = writeln!(o, "repeated: {} from {:#x}, {} times", name, back, times);
        }
    }
    // VMProtect calls a copy of a system call stub of its own
    let last: Vec<&Call> = calls.iter().rev().filter(|c| !is_noise(&c.name) && c.name.contains('!')).take(12).collect();
    if !last.is_empty() {
        let _ = writeln!(o, "last calls, without those of the C runtime:");
        for c in last.iter().rev() {
            let _ = writeln!(o, "  {}", short(c));
        }
    }

    // text for a console window goes past the output handles
    let console = calls.iter().filter(|c| c.name.contains("!WriteConsole") && !c.name.contains("Output")).filter_map(|c| text(c.args.get(1)?)).collect::<String>();
    let printed: Vec<&str> = run.printed.lines().chain(console.lines()).filter(|l| !l.trim().is_empty()).collect();
    if !printed.is_empty() {
        let _ = writeln!(o, "\n== What the program printed{}", if printed.len() > 40 { format!(" (the last 40 of {} lines)", printed.len()) } else { String::new() });
        for l in &printed[printed.len().saturating_sub(40)..] {
            let _ = writeln!(o, "  {}", l.chars().take(200).collect::<String>());
        }
    }

    let _ = writeln!(o, "\n== Asked for and not there ({})", found.len());
    for f in found.iter().take(60) {
        let _ = writeln!(o, "{:<10} {}", title(f.kind), f.what.escape_debug().to_string().replace("\\\\", "\\").replace("\\\"", "\"").replace("\\'", "'"));
        let _ = writeln!(o, "           {}{}{}", f.how, if f.line > 0 { format!(", line {}", f.line) } else { String::new() }, if f.times > 1 { format!(", {} times", f.times) } else { String::new() });
        for t in &f.tries {
            let _ = writeln!(o, "           try: {}", t);
        }
    }
    if found.is_empty() {
        let _ = writeln!(o, "nothing that this report knows about");
    }
    if !run.unused.is_empty() {
        let _ = writeln!(o, "\n== Inputs without an effect");
        for u in &run.unused {
            let _ = writeln!(o, "never used: {}", u);
        }
    }

    o += &protected(run);

    let _ = writeln!(o, "\n== Open branches");
    match run.coverage {
        None => { let _ = writeln!(o, "not measured. Add --coverage auto to see which code never ran, and what it would do"); }
        Some(r) => {
            let good: Vec<_> = r.open.iter().filter(|b| b.score > 0).collect();
            let _ = writeln!(o, "ran: {} of {} functions, {} of {} blocks. {} branches went only one way, {} of them lead to texts or functions of interest.",
                r.functions.0, r.functions.1, r.blocks.0, r.blocks.1, r.open.len(), good.len());
            let _ = writeln!(o, "The first 25, the most promising first (addresses are RVAs, all of them are in the coverage file):");
            for b in good.iter().take(25) {
                let _ = writeln!(o, "+{:#x} in {}: {}{}", b.at, b.function, b.test, b.after.as_ref().map(|a| format!("   after {}", a.0)).unwrap_or_default());
                let _ = writeln!(o, "    {} +{:#x}. Behind it: {} blocks", if b.jumped { "never jumped to" } else { "always jumped over" }, b.unseen, b.blocks);
                let apis: Vec<&str> = b.apis.iter().filter(|a| !is_noise(a)).take(8).map(|s| s.as_str()).collect();
                if !b.near.is_empty() {
                    let _ = writeln!(o, "    texts used right before it: {}", b.near.iter().take(6).map(|t| format!("\"{}\"", t)).collect::<Vec<_>>().join(", "));
                    for t in b.near.iter().filter(|t| is_option(t)).take(2) {
                        let _ = writeln!(o, "    try: --command-line \"{}\"    if this is an option of the program", t);
                    }
                }
                if !apis.is_empty() {
                    let _ = writeln!(o, "    calls: {}", apis.join(", "));
                }
                if !b.texts.is_empty() {
                    let _ = writeln!(o, "    texts: {}", b.texts.iter().take(6).map(|t| format!("\"{}\"", t)).collect::<Vec<_>>().join(", "));
                }
            }
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn lines(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    fn make(options: &[&str], calls: &[&str], net: &[&str], wide: bool) -> String {
        let args = Args::parse_from(["x", "--target", "a.exe"].iter().chain(options));
        let (calls, net) = (lines(calls), lines(net));
        report(&Run { args: &args, calls: &calls, net: &net, reason: "the program ended the process", wide, dll: false, image: (0x40_0000, 0x42_0000),
            coverage: None, printed: "hello\r\n\r\n".into(), unused: vec![], compared: Some(vec![(Some(0x40_1100), "\"h\" of \"hunter\" (argument 1 of +0x1100) with \"opal\" (image+0x2000+0x0)".into())]) })
    }

    #[test]
    fn a_missing_file_names_the_option() {
        let r = make(&[], &["call\t0x401040\tkernel32.dll!CreateFileW\t0x411170 L\"C:\\\\any\\\\My, App\\\\en.ini\", 0x80000000, 0x1, 0x0, 0x3, 0x0\t",
            "ret\t0x401040\tkernel32.dll!CreateFileW\t0xffffffff\t\terror 2", "call\t0x4063f4\tkernel32.dll!ExitProcess\t0x1, 0x0\t"], &[], false);
        assert!(r.contains("file       C:\\any\\My, App\\en.ini"), "{}", r);
        assert!(r.contains("try: --files <folder>    with a copy of the file as <folder>\\My, App\\en.ini"), "{}", r);
        assert!(r.contains("== What the program printed\n  hello\n\n=="), "{}", r);
        assert!(r.contains("error 2 (file not found)") && r.contains("exit code 0x1"), "{}", r);
    }

    #[test]
    fn what_worked_later_is_not_missing() {
        let r = make(&[], &["call\t0x401040\tkernel32.dll!LoadLibraryA\t0x411170 \"version.dll\"\t", "ret\t0x401040\tkernel32.dll!LoadLibraryA\t0x0\t",
            "call\t0x401050\tkernel32.dll!LoadLibraryW\t0x411190 L\"VERSION.dll\"\t", "ret\t0x401050\tkernel32.dll!LoadLibraryW\t0x70000000\t"], &[], false);
        assert!(r.contains("not there (0)"), "{}", r);
    }

    #[test]
    fn answers_are_ready_to_copy() {
        let r = make(&[], &["call\t0x401040\tkernel32.dll!OpenMutexA\t0x1f0001, 0x0, 0x411170 \"Gate\", 0x1\t", "ret\t0x401040\tkernel32.dll!OpenMutexA\t0x0\t\terror 2",
            "call\t0x401080\tadvapi32.dll!RegQueryValueExA\t0x5c0001, 0x411180 \"Level\", 0x0, 0x0, 0x19ff00, 0x19ff04\t", "ret\t0x401080\tadvapi32.dll!RegQueryValueExA\t0x2\t"], &[], false);
        assert!(r.contains("try: --answer \"kernel32.dll!OpenMutexA:3?3:0x411170=0x5c0001\""), "{}", r);
        assert!(r.contains("try: --answer \"advapi32.dll!RegQueryValueExA:6?2:0x411180=0&5:<data>&6:#<size>\""), "{}", r);
    }

    #[test]
    fn servers_without_an_answer_are_listed() {
        let r = make(&["--fake-network"], &[], &["recv      socket 0x4e04 <- maze.test (198.18.0.1):4444    0 bytes: closed by the other side",
            "http      request 0xcc000c  no answer from https://cdn.test/a/b?v=1    fake, no --fake-reply for it: the connection closes"], true);
        assert!(r.contains("try: --fake-reply \"maze.test:4444=<file with the answer>\""), "{}", r);
        assert!(r.contains("try: --fake-reply \"cdn.test:443/a/b=<file with the answer>\""), "{}", r);
    }

    #[test]
    fn options_are_recognised() {
        for (t, yes) in [("--deep", true), ("/silent", true), ("-k", true), ("---x", false), ("deep", false), ("/a/b.txt", false), ("- no", false), ("-", false)] {
            assert_eq!(is_option(t), yes, "{}", t);
        }
    }

    #[test]
    fn protected_functions_are_described() {
        let r = make(&[], &["enter\t0x401100\tprotected+0x1100\t0x2000 \"hunter\", 0x1\t0x401050",
            "call\t0x501100\tkernel32.dll!CreateFileA\t0x411170 \"C:\\x\", 0x0\t0x401050 protected+0x1100", "ret\t0x501100\tkernel32.dll!CreateFileA\t0x44\t",
            "ret\t0x401050\tprotected+0x1100\t0x0\t"], &[], false);
        assert!(r.contains("== Protected functions that ran (1)") && r.contains("+0x1100  1 call\n    (0x2000 \"hunter\", 0x1) = 0x0\n    calls: CreateFileA\n    compares \"h\" of"), "{}", r);
        assert!(!make(&[], &[], &[], false).contains("== Protected"));
    }

    #[test]
    fn threads_and_noise() {
        let calls = ["call\t0x401040\tkernel32.dll!CreateThread\t0x0, 0x0, 0x401200, 0x0, 0x0, 0x0\t", "ret\t0x401040\tkernel32.dll!CreateThread\t0x7e000004\t",
            "call\t0x401050\tkernel32.dll!LoadLibraryExW\t0x1 L\"api-ms-win-core-x\", 0x0\t", "ret\t0x401050\tkernel32.dll!LoadLibraryExW\t0x0\t"];
        assert!(make(&[], &calls, &[], true).contains("it never got its turn"));
        let ran: Vec<&str> = calls.iter().copied().chain(["enter\t0x401200\t\t\t"]).collect();
        assert!(make(&[], &ran, &[], false).contains("not there (0)"));
    }
}
