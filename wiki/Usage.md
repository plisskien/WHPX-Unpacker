# Usage

[Home](README.md) · **Usage** · [How it works](How-it-works.md) · [After the dump](After-the-dump.md) · [Tested protectors](Tested-protectors.md) · [Tests and limits](Tests-and-limits.md) · [Write a template](Write-a-template-with-AI.md) · [Contributing](Contributing.md)

## Requirements

* **Windows 11 24H2 x64 (build 26100).** This is the only version it was tested on. Windows can be on any drive.
* A CPU with VT-x or AMD-V, turned on in the BIOS.
* The Windows Hypervisor Platform feature.
* About 3 GB of free memory.
* `notepad.exe` in the Windows system folder and the Microsoft Visual C++ runtime. The tool starts Notepad without a window and
  closes it again.
* Rust with the MSVC toolchain, to build it.

The tool itself does not need administrator rights. Run it from the project folder so it finds `host_smbios.bin`, or
give the path with `--smbios`.

## Examples

```powershell
# unpack: try every template
whpx-unpacker --target packed.exe --out out

# unpack with one template and log what the program does behind its entry point
whpx-unpacker --target packed.exe --out out --addon vmp3_12_0 --run-original

# the same, and see where it connects. Nothing leaves the PC
whpx-unpacker --target packed.exe --out out --addon vmp3_12_0 --run-original --fake-network --dump-allocations

# run a file that is not packed, and log its calls
whpx-unpacker --target hello.exe --out out --addon vmp3_12_0 --force-emulation --run-original

# the same, and measure which code ran and which branches are still open
whpx-unpacker --target packed.exe --out out --addon vmp3_12_0 --run-original --coverage auto

# what do the virtualized functions compare their input with?
whpx-unpacker --target packed.exe --out out --addon vmp3_12_0 --run-original --coverage auto --watch auto --command-line "probe 77"

# what does the virtualized function at RVA 0x11b0 calculate?
whpx-unpacker --target packed.exe --out out --addon vmp3_12_0 --run-original --coverage auto --command-line "probe 77" --follow +0x11b0

# the same for a part of a virtualized main: only what happens between these two DLL calls
whpx-unpacker --target packed.exe --out out --addon vmp3_12_0 --run-original --coverage auto --command-line "probe 7777" --follow +0x1390@RegOpenKeyExA..GetTempPathA

# let a script run it again and again with the inputs it asks for
python tools/explore.py --exe target/release/whpx-unpacker.exe --out explored -- --target packed.exe --addon vmp3_12_0

# a 64-bit Windows service that loads WinSock itself
whpx-unpacker --target service.exe --out out --addon vmp3_12_0 --run-original --service --load-dll ws2_32.dll

# a 64-bit DLL: run DllMain, then call an exported function and log what it does
whpx-unpacker --target packed.dll --out out --addon vmp3_12_0 --run-original --call-export Init:0x1,0x0

# a kernel driver: unpack it, run DriverEntry, then its callbacks, and measure which functions ran
whpx-unpacker --target driver.sys --out out --run-original --events --coverage auto

# a kernel driver: follow its DeviceIoControl dispatch, also through its bytecode, for one IOCTL code
whpx-unpacker --target driver.sys --out out --run-original --events --ioctl 0x222000 --follow +0x1200 --timeout 120
```

`whpx-unpacker` stands for `.\target\release\whpx-unpacker.exe`.

## Options

`--help` prints the same list in short form.

### Input and output

| Option | What it does |
| --- | --- |
| `-t`, `--target file.exe` | The file to unpack: EXE, DLL, or a 64-bit kernel driver (`.sys`, see [Kernel drivers](Tests-and-limits.md#kernel-drivers)) |
| `--target-type auto` | Says what the file is if its name is misleading: `exe`, `dll` or `driver`. By default the tool looks at the file name and the PE header |
| `-o`, `--out folder` | Where all results go. The default is `./dumps`. See [Output files](#output-files) |
| `-l`, `--log file` | Another place for the execution log |
| `-s`, `--smbios file` | The SMBIOS table the guest sees. The default is `host_smbios.bin` in the current folder. See [below](#about-host_smbiosbin) |
| `--dump-allocations` | Also saves memory that was allocated outside the image. Needs a named template |

### Template and protector

| Option | What it does |
| --- | --- |
| `-a`, `--addon auto` | Tries every template, best match first, until one works. This is the default |
| `--addon vmp3_12_0` | Uses only this template: `vmp3_12_0`, `vmp3_9_4_and_3_10_4`, `vmp3_8_1_and_3_8_4` or `themida`. One version is enough as a name too, for example `vmp3_10_4` |
| `--profile name` | The same as `--addon`. If both are given, this one counts |
| `--family themida` | Auto mode: the protector you know it is, so its templates are tried first. The other value is `vmprotect` |
| `--die "VMProtect(3.X)"` | The same hint as the text that Detect It Easy (DIE) prints for the file |
| `--force-emulation` | Runs a file whose entry point is plain code, which otherwise counts as not packed. Needs a named template |

### Limits

| Option | What it does |
| --- | --- |
| `--timeout 60` | Time limit in seconds for one run. The default is 15 per template in auto mode, otherwise 60. With a named template or a driver, `0` means no limit |
| `--total-timeout 120` | Auto mode only. Time limit in seconds for all templates together. The default is 90 |
| `--max-exits 2000000` | Stops after this many VM exits. This is the default. A long `--run-original` run may need more |

### Run on behind the entry point

| Option | What it does |
| --- | --- |
| `--run-original` | Writes the dump, then lets the program run on inside the guest and logs its calls. See [Let the program run on](#let-the-program-run-on) |
| `--run-threads` | 64-bit DLL, only together with `--run-original`. Runs the threads the DLL created, one after another, when its entry point has returned |
| `--call-export Init:0x1,0x0` | 64-bit DLL, only with `--run-original`. Calls this export by name after `DllMain` returns, then logs what it does. See [Call an export](#call-an-export) |
| `--files`, `--answer`, `--command-line`, `--service`, `--load-dll` | Inputs for the program. See [Uncover more paths](#uncover-more-paths) |
| `--coverage auto` | Measures which code ran, and lists the branches that are still open. See [Which code ran](#which-code-ran) |
| `--watch auto` | Shows what virtualized functions read and compare. See [Virtualized functions](#virtualized-functions) |
| `--follow +0x11b0` | Shows what one function calculates, also if it is bytecode. See [Virtualized functions](#virtualized-functions) |
| `--follow-return IoGetCurrentProcess` | 64-bit driver, with `--follow`. Tracks what this kernel function returns, so the trace shows what the driver compares it with. Repeatable. See [Virtualized functions](#virtualized-functions) |
| `--patch +0x17ec=9090` | Writes these bytes over the program at its entry point, after the dump. See [Change the program](#change-the-program) |
| `--events`, `--ioctl`, `--events-image`, `--ioctl-caller`, `--ioctl-input` | Drivers. See [Uncover more paths](#uncover-more-paths) |
| `--fake-network`, `--fake-reply`, `--real-network`, `--allow-host`, `--i-accept-real-network-risk` | See [The network](#the-network) |

### Find out why a run fails

| Option | What it does |
| --- | --- |
| `-b`, `--breakpoint 0x140001000` | Stops at this address and writes a dump |
| `--trace-bp 0x140001000` | Logs the registers and the memory they point to each time this address runs, and goes on. Up to three addresses, with commas |
| `--trace-from-start` | Records the registers for every instruction from the start to `trace.bin`. See [The trace file](#the-trace-file) |
| `--trace-after 5` | The same, but starts after 5 seconds at full speed |
| `--trace-count 100000` | How many instructions to record. If the run ends first, the part recorded so far is saved |
| `--step` | Runs instruction by instruction and writes each address to the log. Very slow |
| `--sample-ms 20` | Looks at the registers every 20 ms and lists the memory pages where the program spends its time. Good for endless loops |
| `--no-time-synth` | Freezes the clock in the shared user data page. To test if a timing loop is the problem |
| `--wrong smbios-vm` | Gives one wrong answer on purpose. If the protector then stops, it makes that check. See [below](#checks-for---wrong) |

Tracing and stepping use the CPU's trap flag. Protectors look for it, so such a run usually ends early.

### Auto mode or one template

**In auto mode only `--target`, `--target-type`, `--smbios`, `--timeout` and `--max-exits` reach the runs of the templates.**
`--family` and `--die` change the order. All other options that change a run, such as `--run-original`,
`--dump-allocations`, `--files`, `--answer`, `--patch`, the network options and `--wrong`, are ignored **without a message**. So work in
two steps: find the template in auto mode, then name it with `--addon`.

`--breakpoint`, `--trace-bp`, `--trace-from-start`, `--trace-after`, `--step` and `--run-threads` switch the trying off. The
best matching template then runs once. If the protector was not recognised, you have to name a template.

Drivers use no templates, so `--addon` has no effect on them and none is needed.

### Which option works for which file

| Option | 32-bit EXE/DLL | 64-bit EXE/DLL | 64-bit driver |
| --- | --- | --- | --- |
| Unpack and dump | yes | yes | yes |
| Templates, `--addon`, `--force-emulation` | yes | yes | no, not needed |
| `--run-original`, `--dump-allocations` | yes | yes | yes |
| `--answer`, network options | yes | yes | no |
| `--files`, `--command-line` | yes | yes | no |
| `--coverage` | yes, with `--run-original` | yes, with `--run-original` | yes, with `--run-original`. Functions only |
| `--watch` | yes, with `--run-original --coverage auto` | yes, with `--run-original --coverage auto` | no |
| `--follow` | yes, with `--run-original --coverage auto` | yes, with `--run-original --coverage auto` | yes, with `--run-original` (add `--events --ioctl` for the device dispatch) |
| `--follow-return` | no | no | yes, with `--follow` |
| `--patch` | yes, with `--run-original` | yes, with `--run-original` | yes, with `--run-original`, packed or not. The RVA is relative to the driver base |
| `--load-dll` | yes | yes | no |
| `--service` | no | yes | no |
| Threads of the program | EXE: yes, with `--run-original`. DLL: no, the run ends with `DllMain` | EXE: yes, with `--run-original`. DLL: with `--run-original --run-threads` | yes, with `--run-original` |
| `--call-export` | no | yes, with `--run-original` (DLL only) | no |
| `--events`, `--ioctl` | no | no | yes, with `--run-original` |
| `--events-image` | no | no | yes, with `--events` |
| `--ioctl-caller` | no | no | yes, with `--events` |
| `--ioctl-input` | no | no | yes, with `--events` |
| Breakpoints, traces, `--step`, `--sample-ms` | yes | yes | no |
| `--wrong` | yes | yes | only the `cpuid-` names |

32-bit and ARM64 drivers are not supported.

### Checks for --wrong

Several names are separated with commas.

| Name | The protector sees |
| --- | --- |
| `peb-debugged`, `nt-global-flag`, `heap-flags` | The marks a debugger leaves in the process |
| `debug-port`, `debug-object`, `debug-object-type`, `thread-hidden` | A debugger in the answers of system calls |
| `kernel-debugger`, `shared-kd` | A kernel debugger |
| `titanhide`, `driver-list` | The driver of a tool that hides debuggers |
| `close-exception`, `trap-cpuid`, `trap-lost`, `debug-registers` | Exceptions that behave as under a debugger or a VM |
| `cpuid-hypervisor`, `cpuid-vendor`, `smbios-vm` | A virtual machine |
| `own-file`, `image-memory` | A changed file, or a changed image in memory |
| `follow-check` | Nothing. This one tests the tool: with `--follow`, the guest runs every instruction and the tool compares the result with its own. Slow |

## Output files

`<name>` is the name of the target without its extension.

| File | When | What is in it |
| --- | --- | --- |
| `<name>_unpacked_0x<base>.bin` | always, except for a driver that is not packed and runs on | The dump. File offsets are the same as RVAs. Trust it only with `OEP REACHED` |
| `<name>_execution.log` | always | Everything the tool printed |
| `<name>_result.txt` | after a run | For scripts: `profile` (the template), `oep` (empty = not reached), `text_filled` (percent of the original code section that is not zero), `reason` (why the run ended), `trace` (the protector's system calls), `command` (the options of this run) |
| `try_<template>\` | auto mode | The files of each try. The best dump is copied to the output folder |
| `<name>_ran_0x<base>.bin` | `--run-original` | The image after the run |
| `<name>_calls.txt` | `--run-original`, drivers always | The call log |
| `<name>_needs.txt` | `--run-original`, EXE and DLL | **Read this first.** What the program asked for and did not get, and the option that gives it. See [below](#what-the-program-needs) |
| `<name>_driver.txt` | drivers | What the driver did and registered, and kernel functions without an answer |
| `<name>_coverage.txt` | `--coverage` | Which functions and blocks ran, and the open branches. See [Which code ran](#which-code-ran) |
| `<name>_watch.txt` | `--watch` | Who read and wrote the watched memory, and what was there |
| `<name>_follow.txt` | `--follow` | The calculations of one function call |
| `<name>_network.txt` | network options | Name lookups, connections, HTTP requests and what was sent and received |
| `<name>_download_<n>.bin` | `--real-network` | The complete body of a real server's answer to a WinHTTP or WinINet request. The number is in `<name>_network.txt` |
| `<name>_alloc_0x<address>.bin` | `--dump-allocations` | One allocated memory region |
| `trace.bin` | traces | The registers of every recorded instruction |

An older run in the same folder is overwritten, so use a new folder for each run you want to keep.

## Read the output

A good run ends with this line:

```
[*** OEP REACHED at 0x1400149f0 (template vmp3_12_0) ***]
```

| You see | It means |
| --- | --- |
| `OEP REACHED` | The dump was taken at the first original instruction |
| `PARTIAL` | No template worked. A dump is written, but do not trust it |
| `Image is not packed` | There was nothing to unpack. The file is dumped without running anything. To run it anyway, see [below](#run-a-file-that-is-not-packed) |
| `Protector not recognised` | All templates were tried anyway. The tool had to guess where the original code is, so check the address yourself, even with `OEP REACHED` |

The tool writes a dump and exits with code 0 even when no template worked. A script should read `oep=` in
`<name>_result.txt`. Exit code 1 means that the tool stopped with an error, for example because of a wrong option. The message "Successfully dumped decrypted PE
image" only means that a file was written.

## Let the program run on

With `--run-original` the tool does not stop at the entry point. **Name a template with `--addon`**, or the option is ignored
(not needed for a driver). The program runs on in the guest until it ends or the time
limit is reached. You get these extra files:

| File | What is in it |
| --- | --- |
| `<name>_ran_0x<base>.bin` | The image after the run, with the data the program has set up |
| `<name>_calls.txt` | Every call into a DLL with its arguments (32-bit: the first six stack values, 64-bit: RCX, RDX, R8, R9 and two stack values), the text they point to and the result. Drivers: every call into the kernel |
| `<name>_driver.txt` | Drivers only. What the driver registered: devices, callbacks, dispatch routines, threads |

This shows what virtualized functions do, because their calls are logged too. It does not turn them back into code. The
log always shows six values, also for functions with fewer parameters. After 500 calls from one place it stops logging that
place.

The columns of `<name>_calls.txt` are separated with tabs:

```
call  <return address>  dll!Function  <arguments, with the text they point to>  <return addresses in the program>
ret   <return address>  dll!Function  <result>  <output buffers that now hold text>  <error 2, if the call failed>
```

For a driver, the last column of a `call` line names the file that `ZwOpenFile`, `ZwCreateFile`, `IoCreateFile`, `ZwReadFile` or
`ZwWriteFile` asks for, as `file L"..."`. Control characters are escaped as `\xNN`. If the path is not plain ASCII, `raw=<hex>`
follows with its exact UTF-16 bytes, so you can decode a scrambled name yourself. Read and write calls have no `raw=`, take it from the
call that opened the file.

**Behind the entry point the guest says "not found" for what it does not have**: files, registry keys, mutexes, events and
sections with a name. So a failed call in the log is a place where an input can help.

### What the program needs

`<name>_needs.txt` sums up the log of an EXE or DLL, so you do not have to search it:

| Part | What is in it |
| --- | --- |
| Where it stopped | The reason, the calls the run ended in, and the last calls without those of the C runtime |
| What the program printed | The last 40 lines of its console output |
| Asked for and not there | Every missing file, registry value, DLL, object, service, setting or server, the call that asked for it, and a `try:` line |
| Inputs without an effect | Your `--answer` entries that no call used |
| Protected functions that ran | With `--coverage`: each virtualized function with its arguments, result, the calls it made and, with `--watch auto`, what it compared |
| Input that readable code compared | With `--watch auto` |
| Open branches | With `--coverage`: the 25 most promising ones |

A `try:` line holds options you can copy into the next run. Replace the words in `<brackets>`:

```
file       C:\ProgramData\Maze\config.ini
           kernel32.dll!CreateFileW failed with 0xffffffffffffffff, error 2 (file not found), from 0x14000106c, line 781
           try: --files <folder>    with a copy of the file as <folder>\Maze\config.ini
```

The report knows a fixed list of Windows functions (`WANTS` in `src/needs.rs`). A failed call that is not in it is only in
the call log.

### Which code ran

`--coverage auto` finds the functions of the program itself and sets a one-shot breakpoint on each. In an EXE or DLL it
does that for every block of readable code. Give it a file instead of `auto` to name the functions yourself, one line
each: `<RVA in hex> [name]`.

`<name>_coverage.txt` has one line per item, with tabs between the columns:

```
ran      <RVA>  <name>  <when: the line of the call log, or for a driver DriverEntry, a thread, an event>
not run  <RVA>  <name>
open     <RVA>  <function>  <the side that never ran>  <compare>  <call before it>  <blocks behind it>  <Windows functions>  <texts>  <texts used right before it>
block    <RVA>  <function>  <ran or not>
```

**An open branch** is a conditional jump that only ever went one way. These lines are the places where another input can
show something new. They are sorted: first those behind a failed call, then those that lead to Windows functions and texts.
A driver has only the `ran` and `not run` lines.

Limits: bytecode is not decoded, so a virtualized function counts only as its stub. A program that checks its own code
could see the breakpoints.

### Virtualized functions

Bytecode cannot be decompiled, but its effects can be seen. These three steps show most of what a small virtualized function
does. All of them need `--run-original --coverage auto`.

**1. Which ones ran.** `--coverage auto` recognises functions of which only a jump into the protector is left. The call log
then has a line when one starts and when it returns, and the needs report sums them up:

```
enter  <address of the function>  protected+0x<RVA>  <arguments>  <return address>
ret    <return address>  protected+0x<RVA>  <result>
```

**2. What they compare: `--watch auto`.** It hides the program's constants and everything the program gets from outside
(command line, files, registry, network), so each access is noticed. If a virtualized function compares your word with a
password, both turn up side by side in the needs report. Give an input that exists but is wrong, or there is nothing to compare:

```
+0x1213  1 call
    (0x3741369 "probe", 0x0, 0x2, 0x373a7d8) = 0x0
    compares "p" of "probe" (argument 1 of +0x1213) with "o" of "opal" (image+0x17000+0x220)
```

`<name>_watch.txt` has every access. Instead of `auto` you can name what to watch, separated with commas: `data`, `input`,
`peb`, `teb`, `shared` (the shared user data page), `heap`, `<address>:<length>` or `+<RVA>:<length>`, both in hex. The last
six also act before the entry point: they show which fields a protector looks at.

**3. What they calculate: `--follow +0x<RVA>`.** It runs one call of the function instruction by instruction and keeps track of
which value was made from which input. The junk of the virtual machine falls away, because it does not depend on the input.
`#2` behind the address takes the second call. This is a real result, for `(n * 7919 + 13) % 10007 == 5227` with n = 77 in a
function virtualized with Themida:

```
  arg1 = 0x4d
  v424 = arg1 * 0x1eef    [0x94de3]
  v425 = v424 + 0xd    [0x94df0]
  v426 = 0x68c8c4ad * (upper half) v425    [0x3cef5]
  v428 = v426 >> 0xc    [0x3c]
  v429 = v428 * 0x2717    [0x92964]
  v430 = v425 - v429    [0x248c]
  v431 = v430 compared with 0x146b    [0x1021]
+0x11ef: the function returns  <- v432
```

The value in `[ ]` is the one of this run. VMProtect 3.12 calculates one digit at a time with tables. Such a calculation is one
line, `digit by digit from v442`, with the operations that fit: `v442 + 0xd, or v442 ^ 0x13`. **Which one is right shows a
second run with another input**: only the real one keeps its constant. VMProtect subtracts as `not (a - b)`.

If the strongest virtual machines (VMProtect Ultra, Themida Eagle Black) give more than 100 results, the report starts with the
multiplications and divisions and the lines around them. Read these first, most of the rest only confuses.

**If `main` is virtualized too**, a function that it calls inside the virtual machine has no address you could follow. Follow
a part of `main` instead: `--follow +0x<RVA of main>@<DLL function>..<DLL function>`. It starts when the first DLL function
returns and ends when the second one is called. `#2` behind a DLL function takes its second call. Take the two calls around the
calculation from the call log. The numbers of `--command-line` count as the input, but only those above 255, because the tool
finds them by their value: use a number that is easy to tell apart, such as 7777.

**On a 64-bit driver** `--follow +0x<RVA>` works too, with `--run-original`. The RVA is the one the run log prints as
`driver+0x...`. The function runs during the rest of DriverEntry, or during the device requests of `--events`. To follow the
dispatch of a device, add `--events --ioctl <code>` and take the RVA from the line `function for device request 0xe
(DeviceIoControl): driver+0x...`. `#2` behind the RVA takes the second time that function runs, because `open` often runs it
first. The engine follows the function through its bytecode and tracks the argument registers, RCX (DeviceObject) and RDX
(Irp), the same way as for EXE and DLL files. For a `--ioctl` request it also seeds the IoControlCode and the input buffer the
request wrote, so the trace shows which codes the dispatch accepts, for example `IoControlCode compared with 0x222000`. The
result is `<name>_follow.txt`.

A handler often checks who called it: it calls `IoGetCurrentProcess` and compares the result with a pointer it stored for the
trusted process. `--follow` tracks the results of most kernel calls by itself, as `result of ...`. It leaves out a list of functions that
are usually noise, and everything with `GetCurrent` in its name is on it. `--follow-return IoGetCurrentProcess` brings that
result back. This is from a small test driver:

```
  IoGetCurrentProcess return = 0xffffa0001000a000
  v70 = IoGetCurrentProcess return compared with 0xffffa0001000a000    [0x0]
+0x1082: set to 1 if equal/zero: 1  <- v70
```

You see the value it is compared with, not where the driver keeps it. Use the bare function name, repeat the option for more than
one. If a function has two names, such as `PsGetCurrentProcess` and `IoGetCurrentProcess`, both work and the trace shows one of
them. A name that the kernel files do not export gives a warning. 64-bit drivers only.

Limits:

* Only the path that ran is seen, with one input.
* A virtualized function that another one calls inside the virtual machine may not be noticed. Its calls and compares are then
  listed under the outer function. This happens when `main` is virtualized too (seen with VMProtect and 32-bit Themida).
* `--follow` stops after 2,000,000,000 instructions or 1,000,000 calculations. A function in a strong virtual machine can need 80
  million instructions, that took about 25 seconds. Give such a run a longer `--timeout`.
* Texts in VMProtect give long reports (138 and 241 lines for a hash of six letters). To see a compare of texts, use `--watch auto`.
* Instructions that `--follow` does not know are named in the report.
* Watching stops for a page that the virtual machine uses all the time. The file lists it as `given up`.

### Call an export

A DLL does its real work in its exported functions, not in `DllMain`. For a 64-bit DLL, `--call-export` calls one of them
after `DllMain` has returned, then logs what it does like any other `--run-original` call. It needs `--run-original` and a
named template.

```powershell
whpx-unpacker --target packed.dll --out out --addon vmp3_12_0 --run-original --call-export Init:0x1,0x0
```

The value is `Name` or `Name:arg1,arg2,...` with up to four arguments in hex. A missing argument is 0. The first four
arguments go in `RCX`, `RDX`, `R8` and `R9`, as the 64-bit calling convention wants, and a trap takes the place of the
return address, so the tool knows when the export returns. `GetVer` on its own calls the export with no arguments. Repeat
the option to call several exports one after another.

The export is looked up by name in the unpacked image. If the name is not there, the tool prints the names it found and
stops. If `DllMain` returns before any original code ran, nothing is called and `oep=` stays empty, because the image may
still be packed. `--answer`, `--coverage`, `--fake-network` and `--load-dll` work as in a normal run, so you can fake a device or a
file the export opens and let it go on. The export and the calls it makes are in `<name>_calls.txt`, and `--coverage auto`
counts the code it ran. The result is in the `RETURNED (RAX = ...)` line of the output. If the export ends with a jump into a
DLL function, the call log has the `call` line of that function but no `ret` line, so take the result from `RETURNED`.

### Change the program

`--patch <RVA>=<bytes>`, both in hex and several with commas, writes over the program in the guest when it reaches its entry
point. The dump is written before that and does not change. Use it to get past code that crashes, or to turn a jump around:

```
--patch +0x17ec=909090909090,+0x1204=eb
```

**Change only what you must.** VMProtect leaves a jump of 5 bytes at the start of a virtualized function and may use the bytes behind it
for itself, so a longer patch there can crash the program. What you see afterwards is a changed program. Write down each patch and why it was needed. It needs `--run-original`. In a
driver the RVA is relative to the driver base, like `--follow`. The bytes are written after the driver is unpacked, before its
original code runs. In a driver that is not packed they are there from the start.

### Run a file that is not packed

You can also use the tool to log what an ordinary program does. An EXE or DLL that is not packed is only dumped by
default. To run it, use three options together:

```powershell
whpx-unpacker --target hello.exe --out out --addon vmp3_12_0 --force-emulation --run-original
```

Which template you name does not matter. A driver needs only `--run-original`. All inputs of
[Uncover more paths](#uncover-more-paths) work the same way as for a packed file.

### What does not run

* **Threads of a DLL**, because the run ends when `DllMain` returns. For a 64-bit DLL add `--run-threads`.
* **Exported functions of a DLL.** Only its entry point runs. For a 64-bit DLL, `--call-export` calls one by name after
  `DllMain`. See [Call an export](#call-an-export).

The threads of an EXE take turns on one processor. The turn changes when a thread sleeps, waits or ends, so a thread that
only calculates keeps the others waiting. `<name>_needs.txt` names threads that never got a turn.

A 32-bit program has no desktop. Window functions get fixed answers, so a program that waits for a click goes no further.

## Uncover more paths

One run shows one path through the program. Code on paths that did not run stays unknown. Each input that changes a
branch shows more of it. These options give the program those inputs. **Nothing is written to the real disk, registry or
network**: files the program creates, copies or deletes exist only in the guest. The one exception is `--real-network`,
which you have to confirm (see [The network](#the-network)).

### Do not go in circles

Two scripts (Python 3, nothing to install) do the repeating part. Neither knows what the program means, they only save runs:

```powershell
# rounds of: run, read the needs report, add what it asks for. Stops when nothing new comes out
python tools/explore.py --exe target/release/whpx-unpacker.exe --out explored -- --target packed.exe --addon vmp3_12_0

# did the last input change anything? One folder per run, oldest first
python tools/compare_runs.py explored/run_01 explored/run_02 explored/next
```

`explore.py` adds `--run-original` and `--coverage auto`. For a file that is not packed, add `--force-emulation`. Where a
value is unknown it uses a probe, for example an empty file or the text `probe`. **A probe is wrong on purpose**: the program
then goes on to the place that compares it, and the open branches show the right value if it is in readable code. If virtualized
functions ran, one more run with `--watch auto` shows what they compare, and one run with `--follow` for each function that only
calculates (six at most, `--follow 0` before the `--` turns that off). An input
that makes the program crash is taken back. The script never uses `--real-network`. Put files you have into
`explored\files` before you start. At the end it prints the inputs it made up, what is still open and the command to go on.

The first line of `compare_runs.py` is the verdict:

| Verdict | It means |
| --- | --- |
| `PROGRESS` | New code ran, or a new need was found. Go on from here |
| `LITTLE` | No new code, but calls that were not seen before, for example with other texts |
| `NOTHING NEW` | The input changed nothing worth knowing. Do not try variants of it, choose another open branch |
| `SAME INPUT` | This run had the same options as an earlier one. If it still went another way, something in the program is random or depends on the time |
| `WORSE` | Nothing new, and now the program ends with an exception. Take the last input back |
| `FIRST RUN` | There is nothing to compare with |

It also shows where the last run took another way than the one before, and which branches no run has taken.

### The inputs

| Option | What it does |
| --- | --- |
| `--files folder` | 32- and 64-bit. The program may read the files of this folder, for example a copy of the data folder it expects next to it. A path it opens is looked up by its endings, right under the folder: `C:\any\where\MyApp\Text\en.ini` finds `folder\MyApp\Text\en.ini`, else `folder\Text\en.ini`, else `folder\en.ini`. Paths with `..` or a `:` (other than the drive) are refused, and nothing outside the folder is ever opened. Read only |
| `--answer ...` | 32- and 64-bit. A DLL function does not run, it returns the value you give. See below |
| `--command-line "3"` | 32- and 64-bit. Words after the program's path on its command line, for a program that starts itself again with arguments. The log of the first run shows them. If they start with a dash, write `--command-line="--word"` |
| `--service` | 64-bit. When the program calls `StartServiceCtrlDispatcher`, its service main function runs (argument count 1, the service name), as the service manager would do |
| `--load-dll winhttp.dll,ws2_32.dll` | 32- and 64-bit. Adds system DLLs to the guest, for a program that loads them itself (`LoadLibrary`). 64-bit: at the entry point, with `--run-original`. 32-bit: from the start. Only DLLs of a fixed list (`SAFE_SYSTEM_DLLS` in `src/bypasses/loader.rs`) |
| `--events` | Driver, with `--run-original`. After `DriverEntry` and its threads, calls what the driver registered (process/thread/image notifications, handle callbacks, the device's open/control/close, and a read and a write request when the driver registered those handlers) with made-up events, so that code runs too |
| `--ioctl 0x222000,...` | With `--events`: the DeviceIoControl codes to send to the driver's device |
| `--events-image <path>` | With `--events`: the full NT image path of the invented process, so a driver can recognise it as a particular program, for example `\Device\HarddiskVolume3\Program Files\MyApp\app.exe`. The leaf name after the last backslash is the process name, used in the event lines. A plain name with no backslash is placed under System32. Default `notepad.exe` |
| `--ioctl-caller <who>` | With `--events`: which process the device requests (open, the `--ioctl` codes, read, write, close) come from. A driver's handler can check the caller with `IoGetCurrentProcess`. `parent` (default) is the invented parent process, `child` is the invented child process that `--events-image` names, `system` is the System context. Only the device requests change, every other event keeps its context |
| `--ioctl-input <hex>` | With `--events`: bytes written at the start of each device request input buffer (DeviceIoControl, write and read, over the zeros), so the driver's handler reads them, for example a kernel handle at offset 8 with `0000000000000000ffffffffffffffff`. An even number of hex digits, an optional `0x` prefix. Up to `0x100` bytes, the rest of the buffer stays zero. Default: all zero |
| `--fake-network` | 32- and 64-bit. The program's WinSock, WinHTTP and WinINet calls are answered inside the tool. Nothing leaves the PC. See below |
| `--fake-reply host:port=file` | With a network option: what the server at `host:port` answers (port 0 = any port). `host:port/path=file` is for one path of a WinHTTP or WinINet request |
| `--real-network` | 32- and 64-bit. Like `--fake-network`, but the hosts of `--allow-host` are really reached. See below |

For a driver, `--events` makes a made-up process start (with a made-up `explorer.exe` as its parent), load its
image, have a handle to it opened, open the driver's device, receive the `--ioctl` codes, a read and a write request
when the driver registered those handlers, and end. The process is
`notepad.exe` under System32 by default. Use `--events-image` to give it another identity, so a driver that only answers a
particular program recognises it. Each event runs in the process where it
would happen on Windows. By default the device requests come from the parent process. Use `--ioctl-caller child` to send
them from the invented program itself, or `--ioctl-caller system` to send them from the System process. The events are invented inputs. The driver's code that runs is real, but on a real system the
same callback sees different values. A driver whose dispatch routines are themselves VMProtect bytecode will run that
bytecode under the events, but the codes it accepts may not be visible in readable code to pass to `--ioctl`.

### --answer

```
dll!Function[@times]:arguments[?n:value]=result[!error][&n[+offset]:data]...
```

| Part | Meaning |
| --- | --- |
| `dll!Function` | As the call log writes it, for example `advapi32.dll!OpenSCManagerW`. Not case sensitive |
| `@times` | Only the first `times` fitting calls get this answer, later ones run the function |
| `arguments` | 32-bit: how many stack values the function removes (stdcall). Ignored for 64-bit files |
| `?n:value` | Only when argument `n` (1 to 6) has this value |
| `=result` | The return value, decimal or `0x` hex, at most 32 bits. `-1` is `0xffffffff` |
| `!error` | Also sets the value `GetLastError` returns |
| `&n:data` | Writes into the buffer argument `n` points to: text (with its 0, ANSI if the function's name ends with `A`, else UTF-16), `#number` (4 bytes) or `x:hex bytes`. `+offset` writes further into the buffer |

Several answers are separated with commas, so text in `&n:` cannot hold `,` or `&`. For the same function the first
fitting entry wins. Examples:

```
advapi32.dll!OpenSCManagerW:3=0x5c0001
advapi32.dll!QueryServiceStatus:2=1&2+4:#4
shell32.dll!SHGetFolderPathW:5?2:0x802b=0&5:C:\Program Files (x86)\Common Files
kernel32.dll!ReadFile@1:5?2:0x140010000=1&2:x:01020304&4:#4
```

Work in small steps: run, read `<name>_needs.txt`, add one input, run again, compare. **An answer you invent shows which code belongs to it, not what the real system would
return.** Keep a list of the runs and their inputs, and write down which paths stayed unknown.

### The network

Without a network option the guest has no network: network calls run their real code and fail, and a program usually
stops at its first name lookup. The network options answer the calls the program makes into `ws2_32.dll` (WinSock),
`winhttp.dll` and `wininet.dll` instead. They need `--run-original`.

**`--fake-network`** (start with this one). Nothing leaves your PC.

* Every host name resolves to a test address of 198.18.0.0/15, a range that is never routed. The first name gets
  198.18.0.1, the next 198.18.0.2, and so on.
* Every connection succeeds. What the program sends is written to `<name>_network.txt`, as hex and text.
* What comes back is up to you: `--fake-reply cdn.example.com:443=reply.bin` makes that server answer with the bytes of
  `reply.bin` (for UDP, once per datagram sent). Without a reply, a TCP server closes the connection after the
  program's request and a UDP read times out.
* Connections between the program's own sockets (on 127.0.0.1, as curl makes for its wake-up pair) are joined inside
  the guest, so they work as on Windows.

A fake run is enough to learn which hosts a program contacts, on which ports, and what it sends first. If it uses
WinSock with TLS, add `--dump-allocations`: requests are often built in memory the program allocates, and a search of
those dumps can find the full URL. For WinHTTP and WinINet the URL is in the log anyway.

**`--real-network`**. Use it when a path needs the real answer of a server. The hosts listed in `--allow-host` are really
looked up and connected to. Every other host stays fake.

```
--real-network --allow-host cdn.example.com,203.0.113.7 --i-accept-real-network-risk
```

The program still runs only in the guest. The tool makes the connection and copies the server's bytes into guest memory,
so a downloaded payload is loaded and run there, not in your Windows. What does reach the outside:

* The server sees your PC's IP address and everything the program sends to it. The program can read the environment
  variables of the window you started the tool in, for example your Windows user name, and send them too.
* `--allow-host` takes any address, also one of your PC or your local network (`127.0.0.1`, `192.168.x.x`). Then the
  program reaches the services there.

The tool stops before it runs anything if `--allow-host` or `--i-accept-real-network-risk` is missing. On a terminal it
also asks you to type `I ACCEPT`.

What happens to a downloaded payload:

| The program | Result |
| --- | --- |
| downloads it with WinHTTP or WinINet from a real server | The tool saves it as `<name>_download_<n>.bin`, whatever the program does with it |
| keeps it in memory it allocated | `--dump-allocations` writes that memory to files |
| runs it from that memory | It runs in the guest. Its first call into a DLL is logged, the next ones only after the program's own image has run again. Network calls that are not logged are not answered either, and fail |
| writes it to a file | The write succeeds, but the data is not kept, so reading the file back does not return the payload |
| starts it as a new process | Nothing runs. There is only one process in the guest |

The first row was tested with a small test program, the others come from the code. None was tested with a real downloader.
To analyse a payload further, take the download file or the dump and give it to the tool as a file of its own.

#### WinHTTP and WinINet

These calls are answered as a whole, above TLS. So `<name>_network.txt` shows the full URL, the headers and the data in
clear text, also for HTTPS.

```powershell
# answer two paths of one server, nothing leaves the PC
whpx-unpacker --target packed.exe --out out --addon vmp3_12_0 --run-original --load-dll winhttp.dll,wininet.dll --fake-network --fake-reply "cdn.example.com:443/config=config.txt,cdn.example.com:443/file=answer.bin"
```

* **Load the DLLs.** A program that loads `winhttp.dll` or `wininet.dll` itself needs `--load-dll`. If it imports them, it
  does not.
* **The reply file** is either a whole HTTP answer, if it starts with `HTTP/` (status line, headers, empty line, body), or
  only the body, which then arrives with status 200. An entry with the right path wins over one for the whole host. The
  part of the URL after `?` is not compared.
* **Without a reply** the request fails with error 12030, as when the server closes the connection.
* **With `--real-network`** the tool makes the request with the WinHTTP of your PC. It uses no proxy and does not send your
  Windows logon. Cookies are kept for this run only.
* **Redirects** are followed. If the new host is not on `--allow-host`, that request stays fake: the log shows the
  name, so you can add it and run again.
* **Certificates** are checked by Windows. An error goes to the program and its reason to the log. It is ignored only if
  the program itself asks for that. For this check Windows may contact the issuer of the certificate, which is not on
  your list.

What does not work:

* Status callbacks are never called. In asynchronous mode every call finishes at once, so a program that waits for its
  callback goes no further.
* Requests that go through another DLL, for example `URLDownloadToFile` in `urlmon.dll`, or through COM.
* FTP and WebSocket.
* A login that the program sets with `WinHttpSetCredentials` or `InternetConnect` is not sent. An `Authorization` header
  that it writes itself is.
* Real answers over 64 MB, or that take longer than 60 seconds to download. The program gets a timeout (12002) and nothing
  is saved.

Limits of both modes:

* `<name>_network.txt` shows at most the first 4096 bytes of each send and receive, and of each HTTP body.
* Only calls the program itself makes are answered, not calls from inside another DLL.
* WinSock is IPv4 only. An IPv6 name lookup finds nothing, so programs fall back to IPv4.
* TLS over plain sockets does not work with Schannel: it needs the Windows security service (LSA), which the guest does
  not have. Such a program stops at its handshake. Its `_network.txt` still shows where it connected.
* The program runs on one processor, and threads change only when one sleeps or waits. `select` and `WSAPoll` with
  nothing ready make the thread wait 1 ms so that other threads can run.

## The trace file

A traced run usually does not reach the entry point, so do not use its dump. `trace.bin` has 144 bytes for every
instruction. That is 18 values of 8 bytes, in this order:

```
rip rsp rflags rax rcx rdx rbx rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15
```

## Scrambled samples

The tool can read a sample that is stored in a scrambled form, so that nobody can start it by accident. The file is the line
`SCRAMBLED-SAMPLE` with a line feed, 64 key bytes, and the program XORed with that key. It is restored in memory only, and
all dumps of that run are written in the same form. The logs are not scrambled. This Python script converts in both
directions:

```python
import os, sys
MAGIC = b"SCRAMBLED-SAMPLE\n"
data = open(sys.argv[1], "rb").read()
packed = data.startswith(MAGIC)
key = data[len(MAGIC):][:64] if packed else os.urandom(64)
body = data[len(MAGIC) + 64:] if packed else data
out = bytes(b ^ key[i % 64] for i, b in enumerate(body))
open(sys.argv[2], "wb").write(out if packed else MAGIC + key + out)
```

This is a protection against accidents, not encryption.

## About host_smbios.bin

Protectors read the SMBIOS table to spot virtual machines. The included file comes from a real ASUS laptop. Its serial
numbers, UUID and asset numbers were replaced with dummy values.

Malware could learn to recognise this public file. For real work, use a table from your own physical PC with `--smbios`,
and do not publish that one because it identifies your machine. The file must be the full output of
`GetSystemFirmwareTable` for `RSMB`, including the 8 byte header. Without any file the tool still runs, and one VMProtect
and one Themida test file unpacked that way.

## Before you share anything

The log files contain full paths from your PC, which can include your Windows user name. Remove them before you post a
log. Do not upload dumps of live malware to public places.
