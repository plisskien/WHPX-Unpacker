//! "Try every template": for `--addon auto` on a packed file.
//!
//! 1. The templates are ordered: first those of the detected protector, then by how well the file on disk fits them
//!    (`static_fingerprint`). That also names the probable version, or the versions that look the same. If the
//!    protector was not recognised, all templates are tried anyway.
//! 2. Each one runs in its own process with its own time limit, one after another, until one stops exactly at the
//!    original entry point.
//! 3. There is no general fall-back profile: if no template reaches the entry point, the best partial dump is kept.
//!
//! Limits: `--timeout` per template (default 15 s), `--total-timeout` for all of them (default 90 s, enough for every
//! template and the second try). The best partial dump is still written when the time is up.

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{bypasses, Args};

pub struct Outcome {
    pub oep: Option<u64>,
    pub text_filled: u32,
    pub reason: String,
    pub trace: Vec<String>,
}

/// The options of this run on one line, so that a later run can be compared with it. Words with spaces are quoted.
fn command() -> String {
    std::env::args().skip(1).map(|a| if a.is_empty() || a.contains([' ', '\t']) { format!("\"{}\"", a.replace('"', "\\\"")) } else { a })
        .collect::<Vec<_>>().join(" ").replace(['\r', '\n'], " ")
}

/// Written by the run of one template next to its dump, read back by `run_all`.
pub fn write_result(out: &Path, stem: &str, profile: &str, o: &Outcome) {
    let s = format!("profile={}\noep={}\ntext_filled={}\nreason={}\ntrace={}\ncommand={}\n", profile,
        o.oep.map(|x| format!("{:#x}", x)).unwrap_or_default(), o.text_filled,
        o.reason.replace(['\r', '\n'], " "), o.trace.join("|"), command());
    let _ = fs::write(out.join(format!("{}_result.txt", stem)), s);
}

fn read_result(p: &Path) -> Option<Outcome> {
    let txt = fs::read_to_string(p).ok()?;
    let get = |k: &str| txt.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").to_string();
    Some(Outcome {
        oep: u64::from_str_radix(get("oep=").trim_start_matches("0x"), 16).ok(),
        text_filled: get("text_filled=").parse().unwrap_or(0),
        reason: get("reason="),
        trace: get("trace=").split('|').filter(|x| !x.is_empty()).map(String::from).collect(),
    })
}

/// Children die with this process (for example when a script stops it on a time limit).
fn kill_children_with_us() {
    use windows_sys::Win32::System::JobObjects::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info as *const _ as *const _,
            std::mem::size_of_val(&info) as u32);
        AssignProcessToJobObject(job, GetCurrentProcess());
        // the handle stays open until this process ends
    }
}

/// Templates with their fit to the file on disk (0..=100), best first.
pub fn rank_versions(templates: &[&'static str], pe: &goblin::pe::PE, bytes: &[u8]) -> Vec<(&'static str, u32, String)> {
    let mut v: Vec<_> = templates.iter().filter_map(|n| {
        let (fit, why) = bypasses::get_profile(n)?.static_fingerprint(pe, bytes);
        Some((*n, fit, why))
    }).collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.1));
    v
}

/// The version(s) the best-fitting template covers (e.g. "3.9.4 or 3.10.4"), None if no version fits.
pub fn version_name(ranked: &[(&'static str, u32, String)]) -> Option<String> {
    let (name, fit, _) = ranked.first()?;
    if *fit == 0 {
        return None;
    }
    let label = bypasses::get_profile(name).map(|a| a.covers().to_string()).unwrap_or_default();
    Some(if label.is_empty() { name.trim_start_matches("vmp").replace('_', ".") } else { label })
}

/// Time for the next try: its own limit, inside what is left of the total. None = no useful time left.
fn time_for(own: Duration, left: Duration) -> Option<Duration> {
    let t = own.min(left);
    (t >= Duration::from_secs(1)).then_some(t)
}

/// `detected`: the protector the file was recognised as, None = not recognised.
pub fn run_all(args: &Args, detected: Option<&str>, pe: &goblin::pe::PE, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    kill_children_with_us();
    let start = Instant::now();
    let stem = args.target.file_stem().unwrap_or_default().to_string_lossy().to_string();
    let mut ranked = rank_versions(bypasses::TEMPLATES, pe, bytes);
    let family = |n: &str| bypasses::get_profile(n).map(|t| t.family()).unwrap_or_default();
    ranked.sort_by_key(|x| Some(family(x.0)) != detected); // stable: keeps the order by fit
    let version = version_name(&ranked);
    let mut order: Vec<&str> = ranked.iter().map(|x| x.0).collect();
    println!("[*] Templates in the order they will be tried: {}", order.join(", "));
    // A run can fail by chance (the guest starts from a copy of a live process), so the best template gets a second try.
    if detected.is_some() {
        order.push(ranked[0].0);
    }

    let total = Duration::from_secs(args.total_timeout.max(1));
    let own = match args.timeout {
        None => Duration::from_secs(15),
        Some(0) => total,
        Some(t) => Duration::from_secs(t),
    };
    let mut table: Vec<String> = Vec::new();
    let mut best: Option<(&str, Outcome, std::path::PathBuf)> = None;
    for (turn, name) in order.iter().copied().enumerate() {
        let Some(limit) = time_for(own, total.saturating_sub(start.elapsed())) else {
            table.push(format!("{:<20} not tried: total time limit of {}s", name, total.as_secs()));
            continue;
        };
        let again = order[..turn].contains(&name);
        let out = args.out.join(format!("try_{}{}", name, if again { "_again" } else { "" }));
        fs::create_dir_all(&out)?;
        let _ = fs::remove_file(out.join(format!("{}_result.txt", stem)));
        let t0 = Instant::now();
        println!("[*] Trying template '{}' (limit {}s) ...", name, limit.as_secs());
        let mut child = Command::new(std::env::current_exe()?)
            .arg("--target").arg(&args.target).arg("--out").arg(&out).arg("--smbios").arg(&args.smbios)
            .args(["--profile", name, "--target-type", &args.target_type])
            .args(["--timeout", &limit.as_secs().to_string(), "--max-exits", &args.max_exits.to_string()])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
        while child.try_wait()?.is_none() {
            // the run stops itself at `limit`; a hanging one is ended after a short time for writing its dump
            if t0.elapsed() > limit + Duration::from_secs(3) {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let o = read_result(&out.join(format!("{}_result.txt", stem)))
            .unwrap_or(Outcome { oep: None, text_filled: 0, reason: "no result (crash or time limit)".into(), trace: vec![] });
        println!("    {} after {:.1}s: {}", if o.oep.is_some() { "OK" } else { "no entry point" }, t0.elapsed().as_secs_f64(), o.reason);
        table.push(format!("{:<20} {:<14} code present {:>3}%  {:.1}s  {}", name,
            o.oep.map(|x| format!("{:#x}", x)).unwrap_or("-".into()), o.text_filled, t0.elapsed().as_secs_f64(), o.reason));
        let better = match &best {
            None => true,
            Some((_, b, _)) => (o.oep.is_some(), o.text_filled) > (b.oep.is_some(), b.text_filled),
        };
        let done = o.oep.is_some();
        if better {
            best = Some((name, o, out));
        }
        if done {
            break;
        }
    }

    let (name, o, dir) = best.ok_or("no template ran")?;
    println!("\n================ Template results ================");
    for l in &table {
        println!("  {}", l);
    }
    match &version {
        _ if detected.is_none() => println!("[!] Protector not recognised, all templates were tried. Which section holds the original code is a guess, so check the address yourself"),
        Some(v) => println!("[+] Probable version, by the file layout: {} {} ({})", family(ranked[0].0), v, ranked[0].2),
        None => println!("[-] Version not recognised: the file layout fits none of the templates"),
    }
    println!("==================================================");

    for e in fs::read_dir(&dir)?.flatten() {
        let f = e.file_name().to_string_lossy().to_string();
        if f.contains("_unpacked_") && f.ends_with(".bin") {
            fs::copy(e.path(), args.out.join(&f))?;
            println!("[+] Dump of template '{}' -> {:?}", name, args.out.join(&f));
        }
    }
    write_result(&args.out, &stem, name, &o);
    // the final result, easy to read for scripts
    println!("[*] Active Addon Profile: '{}' - template chosen by the runner", name);
    match o.oep {
        Some(x) => println!("[*** OEP REACHED at {:#x} (template {}) ***]", x, name),
        None => println!("[-] No template found the entry point: the dump is PARTIAL ({})", o.reason),
    }
    Ok(())
}
