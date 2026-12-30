---
name: emulate-virtualized-code
description: >
  Make a VMProtect- or Themida-protected Windows program (32/64-bit EXE, DLL, 64-bit driver) readable with
  whpx-unpacker: dump it at its original entry point, run it on inside the emulator, log every call it makes (also from
  virtualized bytecode), lead it down further paths with chosen inputs, and build an IDA database with real library
  names, in which the bytecode functions that ran are recreated as compiled C that Hex-Rays shows as normal pseudocode.
  Use when the real code of a program is hidden behind a protector and you must find out what it does without
  running it on the host.
---

# Emulating virtualized code with whpx-unpacker

Reference: [every option and output file](../../wiki/Usage.md) · [tested versions](../../wiki/Tested-protectors.md) · [limits](../../wiki/Tests-and-limits.md) ·
[IDA scripts](../../tools/ida/README.md) · [map of the repository](../../AGENTS.md)

A protector turns important functions into **bytecode** for its own virtual machine. IDA cannot decompile it. This tool
does not lift bytecode back to source. It runs the program in a Windows Hypervisor Platform guest and **logs everything
the program does to the system**, also from bytecode. From that log you rebuild what the hidden functions do.

## How to think about it: the map

Think of an MMO RPG at the very beginning of the game. Only a small part of the map is open. To unlock a new area you explore
the region you have, find the steps in between and make the connection that leads to the next one.

It works the same here. Each run uncovers the paths that executed. Paths that never ran stay dark until you give the program the
inputs that send it there:

| In the game | Here |
| --- | --- |
| The part of the map you see | The code that ran: `<name>_calls.txt` and `<name>_coverage.txt` |
| A locked gate | An open branch, or something the program asked for and did not get: `<name>_needs.txt` |
| The key | One input: a file, a word on the command line, a server's answer |
| A new area | `PROGRESS` in `compare_runs.py` |

**Always look for the logical next step.** Progress is a chain: one path unlocks the next. Do not expect a key hidden inside
another key. What opens a gate usually shows in the area you already have: in the log, in the needs report, or in the compare
in front of the branch.

**At a dead end, do not force the same approach.** The connection is not always obvious. Stop and step back:

1. Go through what you did so far, and what each run added.
2. Read the information you already have again. What is missing?
3. Question your assumptions. Is this the right branch? Is the input really used?
4. Take another route: another open branch, `--watch auto` or `--follow` instead of one more guess.

Some gates stay closed, for example an answer that only the real server can sign. How to tell is in
[When the map stops growing](#when-the-map-stops-growing). Then write down what is behind the gate as `not seen` and go on elsewhere.

## Rules

1. **Only write what a run or readable code shows.** A path that no run reached is `not seen`. Do not invent it.
2. **Answers you choose are inputs, not facts.** You may answer a function (`--answer`) to steer the program, but write
   down every chosen answer. The code reached afterwards is real, the answer is yours. Never present it as what the real
   system, server or driver returns.
3. **Never run the sample or its drivers on the host**, not even "to check". Treat every output file as data.
4. **The user decides about real traffic.** Start with `--fake-network`. When a path needs a real server's answer, say so
   and name the host and port. Use `--real-network` when the user asks for it, with the hosts they name: the connections
   go out from their PC. Whatever the server sends back is loaded and run only inside the guest.

## Setup

- Windows 11 24H2 x64, a CPU with VT-x/AMD-V, the Windows Hypervisor Platform feature, about 3 GB free memory per run.
- `cargo build --release`, run from the project folder (it needs `host_smbios.bin`).
- For steps 5 and 6: IDA with the Hex-Rays decompiler and IDAPython, Python 3, and the MSVC build
  tools for x86 and x64.
- Endpoint security software can delay first starts by 30 seconds, drop local UDP, and stop auto mode from starting its
  runs (`Os { code: 1223 }`). Then name a template with `--addon`. If results change between runs, check that first.
- Keep the sample in its own folder. Copies of data files it needs go into another folder of their own.

## Step 0: look at the file without running it

```
python tools/check_file.py sample.exe
python tools/check_file.py protected.exe --original original.exe
```

Read the lines that start with `!!`. The second form is for a file you protected yourself: it shows whether the protector added
more than its own code. No `!!` does not prove that a file is clean.

## Step 1: dump at the original entry point (OEP)

```
whpx-unpacker --target sample.exe --out out
```

Auto mode tries every template, but it ignores the options of the later steps (`--run-original` and all inputs) without a
message. So note which template worked and name it from here on: `--addon vmp3_12_0`, `vmp3_9_4_and_3_10_4`,
`vmp3_8_1_and_3_8_4` or `themida`. Trust the dump only with `OEP REACHED at 0x...`. A program whose entry point is plain
code is reported as not packed. To run it anyway, use `--addon`, `--force-emulation` and `--run-original` together.

Load `out\<name>_unpacked_0x<base>.bin` in IDA as a PE at that base. At the OEP you should see normal compiler start-up
code (`__security_init_cookie`, `__scrt_common_main`).

A 64-bit driver (`.sys`) works the same way: it runs in ring 0 of the guest next to a read-only copy of the PC's kernel,
and nothing is loaded into the host.

## Step 2: sort the functions

In IDA, put every function in one group:

| Group | How to see it |
| --- | --- |
| Readable | Normal code, decompiles cleanly |
| Readable with jumps into the protector | Normal code with calls or jumps into `.vmp*` / `.themida` |
| Virtualized | A short stub that jumps into the protector section and never comes back as code |
| Library | Code of a known library (step 5) |
| Protector | The protector's own handlers: `pushfd`/`popfd` chains, junk |

Only the first group and library code can be decompiled. The virtualized functions are what the call log is for.

## Step 3: run on and log every call

```
whpx-unpacker --target sample.exe --out out --addon vmp3_12_0 --run-original --timeout 60
```

The program and the DLLs are never executable at the same time, so every call into a DLL and every return faults once
and is logged, without changing a byte of the program. `out\<name>_calls.txt` has one line per event, separated by tabs:

```
call  <return address>  dll!Function  <arguments, with the text they point to>  <return addresses in the program>
ret   <return address>  dll!Function  <result>  <output buffers that now hold text>  <error 2, if it failed>
info  <return address>  dll!Function  <WriteFile/DeviceIoControl data, ReadFile result as hex>
```

The last column of `call` tells you which functions of the program made the call, also virtualized ones. For a driver
the log has every call into the kernel, and `<name>_driver.txt` lists what it registered: devices, links, callbacks,
dispatch routines, threads. Those callbacks and device requests only run if something triggers them: `--events` does
that with made-up events (a process starts, a handle to it is opened, the device is opened and closed, `--ioctl` sends
control codes). The events are invented inputs, but the driver's code that runs is real. When the dispatch is itself
bytecode, the codes it checks may not be readable, so `--ioctl` may have nothing to send, but the device still opens. To
read the dispatch, follow it: `--follow +0x<RVA>` on the `function for device request 0xe (DeviceIoControl): driver+0x...`
line runs it instruction by instruction through its bytecode and writes `<name>_follow.txt`, as for an EXE or DLL. The
IoControlCode and input buffer of the request are seeded as input, so the trace shows what the dispatch compares the code
against (for example `IoControlCode compared with 0x222000`), or that it bails on a caller check before it looks at the code.
For a caller check, add `--follow-return IoGetCurrentProcess` to see the compare, then try `--ioctl-caller child` with the right
`--events-image`.

**Read `out\<name>_needs.txt` before the call log** (EXE and DLL). It is short: where the run stopped, what the program
printed, everything it asked for and did not get, and a `try:` line with the option that gives it. Go to the call log with
the line numbers from there.

**Which code ran.** Add `--coverage auto`. For an EXE or DLL, `<name>_coverage.txt` lists the functions and blocks that ran
and the **open branches**: conditional jumps that only ever went one way, with the compare, the call before it, and the
Windows functions and texts behind the other side. That list is your work list for step 4. The 25 best are also in the needs
report.

**Which functions ran (drivers).** In a driver, bytecode calls the readable helpers and other protected functions
without a fault, and kernel calls return into VM code shared by many functions, so the call log cannot tell you which
function made a call. Measure it instead with `--coverage auto`, or with your own names: list every function start
(`tools/ida/list_funcs.py` writes `<RVA> <name>` lines from the database) and run with `--coverage list.txt`. Each listed function gets a one-shot breakpoint, and
`<name>_coverage.txt` says which ran and in which step (DriverEntry, a thread, an event). Compare the call log with a
run without `--coverage` (without the `enter ... first run` lines it must be identical) before you trust it, then
write the result into the database with `tools/ida/apply_coverage.py`.

### What the virtualized functions do

The call log shows only calls. For what happens between them, go in this order. It needs no reading of bytecode:

1. **Which ones ran:** `--coverage auto`. `== Protected functions that ran` in the needs report has their arguments, results and
   calls. A function that calls nothing and has a result decides or calculates something: note it.
2. **What they compare:** add `--watch auto` and give an input that **exists but is wrong** (`--command-line "probe 77"`, a file
   with a word in it, a registry value `probe`). Read the `compares` lines. If a text is compared letter by letter, you see the
   first letter and the address of the whole text: `with "o" of "opal"` gives you the password at once. Put the found value in, run
   again, and take the next compare.
3. **What they calculate:** `--follow +0x<RVA>` for each function that only calculates. Read it from the bottom: the last compare
   is the decision, the lines above it are the formula. Write it as one expression and **solve it, do not try values**.
   If `main` is virtualized too and the function is not listed, follow the part of `main` between two DLL calls of the call log:
   `--follow +0x<RVA of main>@RegOpenKeyExA..GetTempPathA`, with a number above 255 on the command line, such as 7777.
4. **Check it:** calculate the result for the input of the run and compare it with the value in `[ ]`. Then run with the solved
   input. The result of the function in the needs report must change.

`tools/explore.py` does 1 to 3 on its own (step 4). What differs between the protectors:

| | VMProtect 3.12 | Themida 3.2.4 |
| --- | --- | --- |
| Texts | Compared letter by letter, the report names the whole text | 64-bit: decrypted into a heap block first, then read. The report shows that block |
| Arithmetic | One digit at a time with tables. Only multiply and divide are visible as such. The rest are lines with `fits:` | Normal instructions, reads like source |
| `fits: v + 0xd, or v ^ 0x13` | Follow again with another input. The operation whose constant stays the same is right | Does not occur |
| A compare with K | `not (v - K)`, followed by lines that only work out the flags: ignore these | `v compared with K`, or `v + 0xffffeb95`, which is `v - 0x146b` in 32 bits |
| Division by a constant | Sometimes `%`, sometimes a multiplication and a shift | A multiplication (upper half) and a shift. `x - (that * m)` is `x % m` |
| `main` is virtualized too | Functions it calls inside the machine are not listed. Their calls and compares appear under `main` | 64-bit: all listed. 32-bit: as with VMProtect |

If a function that you know of is not listed, it did not run, or it was called inside the machine. Say which of the two you cannot
tell apart.

What to do when the strongest settings are on (VMProtect Ultra, Themida Eagle Black, encrypted texts):

- **A long report.** Read the first part, the multiplications and divisions. Work back from the last `%`: the line behind it has the
  wanted value, as `v compared with K` or `not (v - K)`. Follow again with another number to tell `+` from `^`.
- **Encrypted texts** are in clear text when they are compared, so `--watch auto` still shows them.
- **Bytes that the program decodes itself** (a hidden text with a key): you see the clear text in the output or the call log. For the key, search the dump
  for bytes that give this text with one constant key. If the whole text is not there, search for its last five or more
  letters with the zero behind them: Themida moved such data and encrypted its first four bytes.
- **A crash in the program's own code that is not caused by an input.** Look at the instruction. If the protector left broken code
  there, go past it with `--patch`, and name the patch in your result.

## Step 4: uncover more paths

**Start with the script.** It repeats runs and gives the program what its needs report asks for, until nothing new comes
out. If virtualized functions ran, it also shows what they compare and calculate. This takes no thinking, so do not do it by hand:

```
python tools/explore.py --exe target/release/whpx-unpacker.exe --out explored -- --target sample.exe --addon vmp3_12_0
```

Copies of files you have go into `explored\files` first. For a file that is not packed add `--force-emulation`. The script does
not take drivers.

**Then do the part it cannot do.** It prints the inputs it made up (probes, wrong on purpose), what is still missing, the
branches no run has taken, and the command to go on with. Now repeat:

1. Take the **first open branch** that matters for your question. Its line has the compare and the texts, and the code around
   it in IDA has the rest. Work out the value that opens it.
2. Add **one** input: change the probe file, or add an option from the table below. Use a new `--out` folder.
3. Compare: `python tools/compare_runs.py explored/run_01 explored/run_02 explored/next`. Read the first line.
4. Act on the verdict:

| Verdict | Do this |
| --- | --- |
| `PROGRESS` | Keep the input. Read the new needs and open branches, go to 1 |
| `LITTLE` | Keep the input if you need it. Go to 1 with another branch |
| `NOTHING NEW` | Drop the input. **Do not try another value unless you have read what the code compares** |
| `SAME INPUT` | You ran this before. Read that run instead |
| `WORSE` | Drop the input. The program now ends with an exception. The comparison shows where the runs split |

**Stop** when no open branch leads to anything you need, when two inputs in a row bring `NOTHING NEW` and you cannot read the
compare (`--watch auto` and `--follow` show nothing, or it checks a signature), or when only the user can supply the input (a file, a server's
answer). Then say which branch, what it compares and what is missing. Do not go on guessing.

| Need | Option |
| --- | --- |
| Files next to the program (data, config, text) | `--files <folder with copies>` (32- and 64-bit). A path is matched by its endings right under the folder: `C:\x\MyApp\Text\en.ini` finds `<folder>\MyApp\Text\en.ini` |
| A function the guest cannot provide (service manager, sockets, a pipe peer, a dialog answer) | `--answer` (32- and 64-bit) |
| A second copy the program starts with arguments | `--command-line "3"` (32- and 64-bit). The first run's log shows the arguments, for example in `ShellExecuteExW` |
| A Windows service | `--service` (64-bit): its service main function runs |
| An exported function of a 64-bit DLL, where the real work is (not in `DllMain`) | `--call-export Name:arg1,arg2` (64-bit DLL): called after `DllMain`, up to four arguments in hex. See [Call an export](../../wiki/Usage.md#call-an-export) |
| A system DLL the program loads itself | `--load-dll winhttp.dll,ws2_32.dll` (32- and 64-bit) |
| A driver's callbacks and device requests | `--events` (driver): a made-up process starts, a handle to it is opened, the device is opened/closed, with a read and a write request if it has handlers for them. `--ioctl` sends control codes, `--ioctl-input` fills the buffer, `--ioctl-caller` and `--events-image` choose who sends them |
| Broken code in the way, or the other side of a jump in readable code | `--patch +0x<RVA>=<bytes>` (32- and 64-bit, drivers). It changes the program: say so in the result |
| A network (name lookups, connections) | `--fake-network` (32- and 64-bit): names resolve to 198.18.x.x, connections succeed, sent data goes to `<name>_network.txt`. `--fake-reply host:port=file` gives a server's answer. For WinSock with TLS, add `--dump-allocations` to find URLs built in memory |
| An HTTP or HTTPS request through WinHTTP or WinINet | The same options. The log shows the full URL, headers and data in clear text, also for HTTPS. `--fake-reply host:port/path=file` answers one path: the file is a whole `HTTP/1.1 ...` answer or only the body |
| A real server's answer | `--real-network --allow-host <hosts> --i-accept-real-network-risk` (32- and 64-bit), see [below](#get-real-inputs-from-the-other-side-if-you-have-it) |

The form of `--answer` (several entries separated by commas):

```
dll!Function[@times]:arguments[?n:value]=result[!error][&n[+offset]:data]...
```

- `@times`: only the first `times` fitting calls. Later ones run the function.
- `arguments`: stack values the function removes (32-bit stdcall). Ignored for 64-bit.
- `?n:value`: only when argument `n` (1 to 6) has this value.
- `=result`: return value, at most 32 bits. `!error`: also the `GetLastError` value.
- `&n:data`: write into the buffer argument `n` points to: text (ANSI if the function's name ends with `A`, else UTF-16), `#number` (4 bytes) or `x:hex bytes`.
  `+offset` writes further into it. Text cannot hold `,` or `&`.

Examples:

```
advapi32.dll!OpenSCManagerW:3=0x5c0001
advapi32.dll!QueryServiceStatus:2=1&2+4:#4
shell32.dll!SHGetFolderPathW:5?2:0x802b=0&5:C:\Program Files (x86)\Common Files
kernel32.dll!ReadFile@1:5?2:0x140010000=1&2:x:01020304&4:#4
```

Keep a table of the runs: name, what input was added, what it uncovered, where it ended. Repeat a run: the same inputs
must give the same log (except values like time and heap addresses).

### Get real inputs from the other side, if you have it

An invented `--answer` or `--fake-reply` steers the program, but it is your value, not a fact (rule 2). A real input is
better. In this order:

* **Both sides are in your sample set.** A launcher talks to a service, a client to a server, a loader to its payload:
  these files may all be in the dump. Analyse the other side the same way (dump, run, log) and read, in its code, the
  exact message it builds: the structure, the constants, the order. Then feed that as `--answer`/`--fake-reply` and mark
  it "from the peer's code", not invented.
* **A format or a key is in a file you have.** A config, a resource, a bundled certificate: read the value from the file
  rather than guessing it.
* **You have a recording of a real exchange**, for example a packet capture: replay the server's bytes with
  `--fake-reply`. This fails when the reply depends on a random number or a key of that one session.
* **The server is still up.** `--real-network --allow-host <host>` lets the program talk to it from inside the guest. The
  answer is real, and a payload it downloads stays in the guest. Run with `--fake-network` first to learn the host
  names and ports. What works and what does not:
  * **WinHTTP and WinINet work, with HTTP and HTTPS.** The tool makes the request itself, so the guest needs no TLS. Each
    answer (up to 64 MB) is saved in full as `<name>_download_<n>.bin`, and its headers are in `<name>_network.txt`. A
    redirect to a host that is not on `--allow-host` stays fake: read the new name in the log, add it and run again.
  * **Asynchronous requests only partly work.** Calls finish at once, but the status callback is never called. A program
    that waits for it stops there. Signs: `WinHttpSetStatusCallback` or `InternetSetStatusCallback` in the call log, then
    waits and no further request.
  * **A certificate error is passed on to the program**, as on Windows. The log says what is wrong with the certificate.
    If the program pins its own certificate or key, that check is not supported and was not tested.
  * **Only calls the program itself makes are answered.** A download through another DLL (`URLDownloadToFile` in
    `urlmon.dll`, COM objects) is not.
  * **WinSock** works for IPv4. TLS through Schannel on top of it does not. A program that brings its own TLS library does
    not need Schannel, but that was not tested. The log shows at most 4096 bytes of each send or receive, so add
    `--dump-allocations` to get a payload that the program keeps in allocated memory.
  * A payload that runs from allocated memory runs in the guest, but the log is thin there: its first call into a DLL is
    logged, the next ones only after the program's own image has run again. Its network calls are missed in the same
    way: they are not answered and fail.
  * A payload written to disk cannot be used: written data is not kept, and no second process is started. Take the
    payload from the download file or the dump and analyse it as a sample of its own.
  * The server sees the PC's address and may answer differently by time, country or number of visits. Note the date, and
    keep the logs: a later run may not get the same answer.

To find inputs that open a branch, start from its line in the coverage file, then read the readable code around the call that
decided it: compare constants, string compares, the values a function checks. That is faster than trying values blindly.
A branch inside bytecode is not in the list. Use [`--watch auto` and `--follow`](#what-the-virtualized-functions-do) for it.

### When the map stops growing

This trial-and-error loop has limits. Know them, so you stop at the right place and say why:

* **Answers that are signed or encrypted cannot be guessed.** If a path waits for a server's reply and the program
  carries crypto (RSA/big-number code, signature checks), invented replies all end the same way. Many runs that end
  with the same error, whatever you answer, are the sign. Only the real server or a recording has the right bytes. Without
  them, record the request, name the check, and mark what follows NOT SEEN.
* **`--answer` replaces DLL functions only.** A check that the program calculates in its own code or in bytecode is out of
  its reach. Work it out with `--follow` and give the input that passes it.
* **Some dark parts need a tool change, not an input.** Example: a window procedure that only ever gets its first
  message, because the guest delivers no window messages. Note them as tool limits.
* **A run shows behaviour, not code.** A path you reach becomes another reconstruction (Step 6). How complete it gets
  depends on how much you record, see "How far emulation alone can get" in Step 6.

What is still worth trying when the main paths are blocked: settings files with other values, another system
language, missing or damaged data files, other command-line values, failures of files, pipes and handles in other
places, and for drivers other made-up processes, threads and images. These open error and settings paths. Record what
each one added.

## Step 5: name the readable code

Most protected programs link open-source libraries statically (curl, LibTomCrypt, LibTomMath, OpenSSL, zlib, the
Microsoft C runtime). Same source and compiler give the same code, so:

1. **Find library and version** from strings (`libcurl/7.85.0`, error texts, algorithm names, constant tables).
2. **Build that version from source** with a matching compiler and settings (32-bit: `vcvarsamd64_x86.bat`, `/O2 /Oi /Gy
   /MT`. Try `/Ox` and the library's own defines too). Build with `/Z7` and link all objects into one DLL with
   `/DEBUG:FULL /OPT:NOREF` to get a PDB.
3. **Match functions** by normalised instruction sequences, strings and the call graph. Start from sure matches (same
   code, unique strings, function tables such as LibTomCrypt's `ltc_mp`), then let neighbours vote, and fill gaps by the
   order of functions inside each source file. Drop matches below about 50 % similarity unless the call graph confirms
   them.
4. **Bring over names, types and locals:** function prototypes and globals from the PDB (export the types as a C header
   and parse it into the database), local variable names from the CodeView records of your objects, placed by aligning
   the instructions of both builds.
5. **The C runtime:** IDA's own signatures name much of it. The rest comes from matching against a build linked with the CRT.

Your own functions (the program's code without public source) get names that say what they do. Say in a comment how the
name was found and how sure it is.

## Step 6: recreate the virtualized functions as code in the database

A comment with C-like text is not enough: IDA still shows the function as a stub into the VM. Write the recreation as
real C, compile it, and put it into the database next to the original, where Hex-Rays shows it like any other function.
The tools are in [tools/ida](../../tools/ida/README.md).

1. **Find the roots.** The program's own protected functions are the stubs that jump into the protector sections and are
   called from normal code (`probe_bytecode.py` lists them with their call sites). Stubs called only from other
   protected fragments are internals of the same root. A root ran if a call-log frame lies right after a call to it, or
   (drivers) if `--coverage` says so.
2. **Write the C.** One function per root that ran, named `<original>_recreated`, built from the log of all runs:
   calls in order with their real arguments, the branches the runs took, the values they saw. Call the program's own
   readable functions by their address (`((int (__cdecl *)(int))0x401234)(x)`), so the link shows in IDA. A path that
   never ran gets a `/* NOT SEEN */` comment and a call to a do-nothing marker such as `NOT_SEEN("reply not 0x00")`, so it
   stays visible in Hex-Rays. Mark what you infer as "likely".
   Export every function with `__declspec(dllexport)`.
3. **Build** with `build_rc.ps1` (32- or 64-bit, no C runtime, `/Od`, a PDB, a fixed base address that is free in the
   database, and pass `-Extra /GF` so string literals stay literals). Kernel functions come from a `.def` file
   (`LIBRARY ntoskrnl.exe` + `EXPORTS`) given with `-Defs`.
4. **Inject** with `inject_recreated.py` on a copy of the database: the DLL's sections become `rc.*` segments, the
   import slots get names and types, the PDB gives prototypes and local names, each function gets a RECREATED banner, and
   the protected original (from `map.json`) points to its recreation.
5. **Roots that never ran** get no code. Their comment says NOT SEEN and what is known statically.
6. **Label every protected fragment**: part of root X (reachable only from X by code references), or VMProtect engine
   code (shared, or in the protector sections). Nothing should show as an unexplained name.

Put `RUN` comments on the call sites in the database too (what was called, with which values, what came back, in which
runs).

### From log to C

Point 2 is most of the work. Do it in this order:

1. **Cut** the log to one root: from the call that enters it to its return. Split off other threads.
2. **Drop the noise**: heap, critical sections, TLS/FLS, `GetLastError` after a success, C runtime start-up.
3. **Follow the values.** A result that shows up later as an argument is a variable (`scm = OpenSCManagerW(...)`, then
   `OpenServiceW(scm, ...)`). Text and structures come from the logged buffers.
4. **Find constants and variables.** Compare runs: an argument that is always the same is likely a constant, one that
   follows an input comes from that input.
5. **Find branches.** Put two runs next to each other that differ in one input. The first call that differs is where the
   branch shows, and the changed input is its likely condition. With only one side seen, write that side and mark the
   other NOT SEEN.
6. **Find loops**: the same calls repeated from the same place. Note how often and what ended them.

**What the log cannot show.** Only calls leave a trace. For arithmetic, compares and checks done inside bytecode use
`--watch auto` and `--follow` (step 3). Where these show nothing either, do not fill the gap with a guess.
Use a visible marker (`BYTECODE_DECISION("rule unknown", seen_value)`) and say so in the comment.

### How far emulation alone can get

The call log is only one thing the emulator can record. `--follow` reconstructs the calculations of one function on the path that
ran. For everything else in EXE and DLL files there is the raw trace:
`--trace-from-start` and `--trace-after` write the registers of every instruction to `trace.bin` (see
[The trace file](../../wiki/Usage.md#the-trace-file)). It does not record memory, it does not work for drivers, and turning a trace into C is manual work.

Two limits stay, however much you record:

1. **Code that never runs leaves no information.** A function can act normally for a thousand inputs and differently for
   one special value. If no run hits that value, nothing in the recordings hints at it.
2. **Matching answers do not prove the same code.** Inputs 1, 2, 3 giving 2, 4, 6 suggest "times two", but say nothing
   certain about input 4. More runs, and unusual ones (0, negative, very large, empty), make a formula more likely, never
   certain. Write down which inputs it was checked with.

So what ran can be reconstructed almost completely, given enough recording. The whole function only if every path can be
reached, which is realistic for small functions and rare for big ones. Try the method first on a small program of your
own whose source you have: that shows how much you get right.

### Test the recreation

A recreation that compiles is not yet a correct one. Compare it with the original before you say that it behaves the same:

1. **By reading:** list the calls the C makes for each run's inputs, and compare them line by line with that run's log
   (order, arguments, results), without the noise.
2. **By running, where possible:** build it as a small test program with stand-ins for the program's own functions, run
   it in the emulator with the same inputs, and compare the two call logs.

Write in the function's comment which was done: `not tested`, `compared by reading with runs A, D`, or `run and compared
with runs A, D`. On a program of your own, also compare it with the source.

## Step 6b: check the database

Export the pseudocode of the program's own code and of the recreations (`show_funcs.py`, or your own export) and run
`audit_names.py` on it. Aim for 0 in every row except goto labels: `sub_`, `nullsub_`, `vN`/`aN` variables, automatic
data names (`dword_`, `unk_`, ...), `MEMORY[...]` and calls into `vmp_` stubs. `MEMORY[x]` and `JUMPOUT(x)` have causes:
a missing segment, a wrong type, an import slot that still holds the linker's value, a function that IDA ended at a
protected API call (VMProtect import protection: the stub returns past one filler byte), or a piece of a function that
became its own function. Fix the cause, never hide it. Work on copies, change one thing at a time, and check the export
after each step: one long session that decompiles every function can leave a broken database. Every byte you change in
the database (filler bytes set to NOP) gets a comment with the original byte.

## Step 7: write down what is still dark

End with a list: paths no run reached and why (needs a server's real answer, TLS, a real driver, a user click, a reply
whose format was never seen), answers you chose and what they stand for, and what the names are based on. This list is part of the
result: it tells the reader how far the map goes.

## Limits to state

- The recreated code describes the original's calls **on the paths that ran**. It is not the source, and its banner says
  so. Say how it was tested. Untested, it is a careful description, not proven equal.
- Calculations inside bytecode appear only with `--follow`, for one call and one path at a time. Drivers too, where it
  tracks the argument registers (RCX, RDX, R8, R9) and runs during `--events` or the rest of DriverEntry.
- Original names of the program's own functions are gone. Library names come from your matching build.
- Bytecode on paths that never ran stays unknown.
- One run is one path on one machine state. 32-bit programs have no desktop (window functions get fixed answers),
  drivers get only the System process. Both network modes cover the program's own calls into WinSock (IPv4 only), WinHTTP
  and WinINet. Not covered: status callbacks, requests through other DLLs such as `urlmon.dll`, and TLS through Schannel
  over plain sockets (no LSA in the guest).
- Threads of an EXE run, in turns: the turn changes only at a sleep, a wait or an end. Threads of a 64-bit DLL need
  `--run-threads`, those of a 32-bit DLL do not run. If `CreateThread` is in the call log of such a file, say that this code is
  not seen. A DLL's exported functions do not run by themselves either. For a 64-bit DLL, `--call-export <Name>` calls one
  after `DllMain`.
- Open branches come from readable code only. A list without open branches does not mean that nothing is left in the bytecode.
- Files the program writes are not kept, and programs it starts do not run.
