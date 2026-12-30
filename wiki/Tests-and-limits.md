# Tests and limits

[Home](README.md) · [Usage](Usage.md) · [How it works](How-it-works.md) · [After the dump](After-the-dump.md) · [Tested protectors](Tested-protectors.md) · **Tests and limits** · [Write a template](Write-a-template-with-AI.md) · [Contributing](Contributing.md)

## What works, tested on hello worlds

Small programs built for these tests, run on Windows 11 24H2 (LTSC, build 26100) with an AMD CPU. Every dump was compared
with the original program. "Identical" means that no byte of `.text` and `.data` differs. The simple test packer encrypts
`.text` and has its own start-up code. It is not a commercial protector.

| File | Not packed, only dumped | Not packed, run on | Simple test packer | VMProtect and Themida |
| --- | --- | --- | --- | --- |
| 64-bit EXE | Identical | Runs to its end, exit code 0 | Entry point reached, identical, runs to its end | [The versions below](#protector-versions), and [virtualized functions](#virtualized-functions-the-test-with-eleven-points) |
| 32-bit EXE | Identical | Runs to its end, exit code 0 | Entry point reached, identical, runs to its end | VMProtect 3.12.0 and Themida 3.2.4: [unpacked and run to the end](#virtualized-functions-the-test-with-eleven-points) |
| 64-bit DLL | Identical | `DllMain` runs and returns, its thread runs with `--run-threads` | Entry point reached, identical, `DllMain` returns | Not tested |
| 32-bit DLL | Identical | `DllMain` runs and returns, its thread does not run | Entry point reached, identical, `DllMain` returns | Not tested |
| 64-bit driver | Identical | `DriverEntry` returns success, its thread and events run | Entry point reached, identical, runs on | One VMProtect driver reaches its original code. Version not confirmed, not compared |
| 32-bit driver | Not supported | Not supported | Not supported | Not supported |

The EXE files were built with the C runtime linked in and with the C runtime as a DLL, plus one 64-bit Rust program. The
packed EXE files were run with each of the four templates, the packed DLL files with `vmp3_12_0`. Drivers use no template.

A file that is not packed runs on only with
[the right options](Usage.md#run-a-file-that-is-not-packed): `--addon`, `--force-emulation` and `--run-original`.

### Options

Each test program returns 0 only if it got what it expected. Most of them are not packed. The template, trace,
step, clock and log options were run on the packed hello world.

| What | 32-bit EXE | 64-bit EXE |
| --- | --- | --- |
| `--run-original`: `printf`, exception handlers (`__try`), reading its own file | works | works |
| [Threads](#threads): 8 checks | 8 of 8 | 8 of 8 |
| `--answer`, `--load-dll`, `--dump-allocations` | works | works |
| `--files`, `--command-line` | works | works |
| `<name>_needs.txt`, `--coverage auto`, [the test with ten rooms](#finding-the-way-the-test-with-ten-rooms) | works | works |
| `--coverage` with a list of functions | not run | works |
| `--service` | not supported | works |
| `--fake-network`: WinSock (TCP, UDP), WinHTTP, WinINet | works | works |
| `--real-network` to a server on the same PC: WinSock, WinHTTP, WinINet | works | works |
| `--breakpoint`, `--trace-bp`, `--trace-from-start`, `--sample-ms`, `--no-time-synth`, `--max-exits`, `--log`, `--profile`, a short template name such as `vmp3_10_4` | works | works |
| Auto mode, `--family`, `--die`, on the packed EXE and DLL files | works | works |
| `--step` | works, but too slow to reach the entry point in 10 seconds | the same |
| [Scrambled samples](Usage.md#scrambled-samples) | works | works |

For the hello world driver, `--events`, `--ioctl` and `--coverage` work: all 10 made-up events ran to their end, the two
control codes got the right answers, and the coverage list names the 8 functions that ran and the one that did not. That was before
`--events` also sent read and write requests. The newer driver options have [their own test](#the-newer-driver-options).

**`--call-export`** was tested with small 64-bit DLL files that are not packed: an export with two arguments, one without, one that
ends with a jump into a DLL function, a name that does not exist, and a DLL whose `DllMain` never reaches original code. Not
tested: a packed DLL.

Not tested: `--trace-after` recorded nothing, because the hello worlds end before the first second is over.

### Finding the way: the test with ten rooms

A small test program (not packed, not in this repository) has ten "rooms". Each opens only with the right input: a file with
a certain text, a registry value, a system DLL, a server's answer, a word on the command line, a mutex, an environment
variable, a file that must exist, a thread, and a computer name of which the program compares only a hash. The question was how
far you get with the reports, without the source.

| Step | 32-bit | 64-bit |
| --- | --- | --- |
| [`explore.py`](Usage.md#do-not-go-in-circles) alone, 3 runs of about 1 second | 5 of 10 rooms | 5 of 10 rooms |
| What it lists as the first five open branches | exactly the five other rooms, each with the value or the hash it compares | the same |
| One more run with these values | 10 of 10 rooms | 10 of 10 rooms |

This is a friendly test: the program is tiny and its compares are in readable code. **The same person wrote the program and
the reports**, and the computer name for the hash was known, not calculated. In a real program a compare inside bytecode does
not show up as an open branch, and there are far more branches.

Also tested: `explore.py` on the packed 64-bit hello world, on the 32- and 64-bit hello world DLL, and on a program that
crashes with one of two inputs: it took back that input and kept the other one. For programs protected with VMProtect and Themida
see the next section.

**Does `--coverage` change the run?** The call log with and without it had the same calls for the hello worlds, the packed
ones, the DLL files, the threads, the ten rooms and the driver. In the Rust program one line differed by a heap address.
The packed and the plain hello world EXE gave the same counts (32-bit: 898 of 5,050 blocks, 64-bit: 803 of 5,213). For the
32-bit EXE it is sometimes 886 instead of 898, also with an older version of the tool: a routine that copies memory then takes another
way, probably because of the heap addresses. For the 32-bit DLL they were a little different (680 plain and 668 packed, of 4,761), and the reason was not looked into.

### Virtualized functions: the test with eleven points

A test program written for this (not in this repository) has 14 small functions: a file, a registry value, a password, a formula,
a hash, a server, files it writes, a thread, a switch, a hidden text and a sort with a callback. It counts points, 11 if every
input is right. It was protected with VMProtect 3.12.0 and Themida 3.2.4 (the version of the SDK folder, the exact build was not
checked), each as 32- and 64-bit file, in three ways: only packed, the functions virtualized, and `main` virtualized too. Default
virtualization settings. That gives 12 files.

| What | VMProtect 32-bit | VMProtect 64-bit | Themida 32-bit | Themida 64-bit |
| --- | --- | --- | --- | --- |
| Unpacked | 3 of 3, exact entry point | 3 of 3, exact entry point | 3 of 3, stops at `__security_init_cookie`, see below | 3 of 3, exact entry point |
| Runs to its end, no inputs: 4 points like the original | 3 of 3 | 3 of 3 | 3 of 3 | 3 of 3 |
| Runs with all right inputs: 11 points | 3 of 3 | 3 of 3 | 3 of 3 | 2 of 3, the third had 10 (*) |
| `--watch auto` with a wrong word shows the password | its first letter | its first letter | its first letter | the whole word |
| `--follow` on the formula | every step and constant, `+ 13` and the wanted value as one of up to three choices | the same | every step and constant | every step and constant |
| `--follow` on the hash | the multiplications and the result | the multiplications and the result | complete | complete |

(*) One point depends on whether the process id is odd. That is a flaw of the test program, not of the tool.

* **32-bit Themida** keeps the entry point (a call and a jump) to itself, so the first original code is the function it calls.
* **If only the functions are virtualized**, those that ran are listed one by one. **If `main` is virtualized too**, calls between
  them can stay inside the virtual machine: then only `main`, the thread and the sort callback were listed for VMProtect, and
  `main` and the thread for 32-bit Themida. Themida 64-bit still showed all 13.
* **`explore.py` alone** ran on four of the files. It answered the file and the registry key with probes, and printed the compares
  and calculations. It does not work out the right inputs from them. That is left to you or an AI.

**The same person wrote the test program and the tool.** The functions are tiny. Expect less from a real program.

### The blind test

12 more files with random secret values, also with the strongest virtual machines and encrypted texts. 132 of 132 values were found
before the answers were opened. How it was done and what it does not prove: [Tested protectors](Tested-protectors.md#the-blind-test).

### Threads

The test program checks threads that run and take turns, their registers, `__declspec(thread)` data, a C runtime thread
(`_beginthreadex`), a suspended thread, `GetLastError` per thread, and a thread that runs on after the main thread has
ended. Limits:

* The turn changes only when a thread sleeps, waits or ends.
* At most 16 threads at the same time in a 64-bit program, 11 in a 32-bit one.
* Exit codes of threads are lost. DLLs and TLS callbacks are not told about threads.
* Only a wait for a thread really waits. A wait for an event, a mutex or another object succeeds at once, and
  `WaitForMultipleObjects` for any of several objects always returns the first one.
* The x87 registers are not kept when the turn changes.

## Protector versions

**Only the exact versions in this table were tested.** There was one file per version, a small x64 hello world. All of
them were made from the same original program, and every dump was compared with it. A version that is not listed is
untested, even if it lies between two listed ones.

**Settings of these files, VMProtect and Themida: all protection options on, no function virtualized.** Virtualized
functions were tested with other files: [Tested protectors](Tested-protectors.md#settings).

| Protector version | Template | Stopped at | Changed bytes in `.text` | Result |
| --- | --- | --- | --- | --- |
| VMProtect 3.8.1 | `vmp3_8_1_and_3_8_4` | Entry point | 602 | Unpacked |
| VMProtect 3.8.4 | `vmp3_8_1_and_3_8_4` | Entry point | 596 | Unpacked |
| VMProtect 3.9.4 | `vmp3_9_4_and_3_10_4` | Entry point | 604 | Unpacked |
| VMProtect 3.10.4 | `vmp3_9_4_and_3_10_4` | Entry point | 608 | Unpacked |
| VMProtect 3.12.0 | `vmp3_12_0` | Entry point | 613 | Unpacked |
| Themida 3.1.8.0 | `themida3_1_8_0_and_3_2_2_22_and_3_2_4_52` | TLS callback | 18 | Unpacked |
| Themida 3.2.2.22 | `themida3_1_8_0_and_3_2_2_22_and_3_2_4_52` | TLS callback | 18 | Unpacked |
| Themida 3.2.4.52 | `themida3_1_8_0_and_3_2_2_22_and_3_2_4_52` | TLS callback | 18 | Unpacked |
| None, the original program | none | not run | 0 | Reported as not packed |

`.text` is 87,624 bytes long.

* **VMProtect:** all changed bytes are import references. 115 of 135 now go through the protector. Nothing else in
  `.text` is different.
* **Themida:** the 18 bytes are the original entry point. That function is virtualized and now starts with a jump into
  `.themida`.
* Initialized data in `.data` is identical in every dump.

**These files were tested before 32-bit files and drivers were added, and not again since.** The new version also changed
[parts that 64-bit files use](How-it-works.md#details-to-know-before-you-change-the-core). As a check, another packed
64-bit program was run before and after those changes with all four templates: same entry point, and `.text`, `.rdata` and
`.data` identical.

All tests on this page ran on Windows 11 24H2 (build 26100). The tests of 32-bit files, drivers and the options for more
paths ran on the LTSC edition with an AMD CPU. Intel CPUs were not tested with them.

## 32-bit files

A 32-bit file runs in the same guest in compatibility mode, like a 32-bit program on 64-bit Windows. The code is in
`src/x86`. VMProtect 3.12.0 and Themida 3.2.4 were tested with
[three files each](#virtualized-functions-the-test-with-eleven-points). Other versions were not tested with 32-bit files.

What else was tested, on Windows 11 24H2:

| File | Result |
| --- | --- |
| Hello world EXE, C runtime linked in | Stopped at `mainCRTStartup`, `.text` identical with the original (80,220 bytes), 10 of 10 runs |
| Hello world EXE, C runtime as a DLL | Stopped at `mainCRTStartup`, `.text` identical (3,697 bytes), 10 of 10 runs. Works with each of the four templates |
| Hello world DLL | Stopped at `_DllMainCRTStartup`, `.text` identical (76,620 bytes), 10 of 10 runs |
| A 32-bit program protected with VMProtect, not a hello world | `OEP REACHED` with the `vmp3_12_0` template, 10 of 10 runs. Exact version **not confirmed**, **not compared**, there is no original |

The hello worlds are encrypted with a simple XOR, not with a commercial protector, and are not part of this repository.
The two EXE files also run to their end with `--run-original`. Before they decrypt themselves they check what protectors
check: exceptions, debugger queries, memory queries, their own file, selectors and the way into the 64-bit system call
code. The checks also pass on real Windows. With `--wrong`, the 32-bit test file notices `peb-debugged`,
`debug-port`, `debug-object`, `close-exception` and `trap-lost`, but not `trap-cpuid` and `own-file`.

**The address clash.** The guest is a copy of a 32-bit `notepad.exe`, and Windows can put notepad or its 32 MB Control Flow Guard
table where your file has to go. Then the run failed with `no helper process left`. On the test PC this hit all six
[protected 32-bit files](#virtualized-functions-the-test-with-eleven-points). The tool now makes room. After the fix each of the six ran three
times: 18 of 18 reached the entry point, ran to the end and got the same 4 points as the original. The six 64-bit files were run once
more too, with the same result.

Limits of 32-bit files:

* A 32-bit DLL needs notepad as its host process. If notepad itself lies where the DLL has to go, the tool can only start another
  one, and that can still fail.
* The entry points (DllMain) of system DLLs that the tool adds to the guest are not run.
* Threads run only with `--run-original`, not with `--run-threads`. See [Threads](#threads).
* For a DLL the run ends when `DllMain` returns, so a thread it created does not run.
* With `--run-original` there is no desktop. Window functions get fixed answers.
* `NtSetContextThread` has no effect, and `NtProtectVirtualMemory` does not change the page tables.
* The image must lie below 0x2F000000 or between 0x5F000000 and 0x70000000. Relocation is not supported.
* Programs that can use more than 2 GB of addresses still get only 2 GB.

## Inputs for more paths

`--files`, `--answer`, `--command-line`, `--service` and `--load-dll` (see [Usage](Usage.md#uncover-more-paths)) were
tested with the [small programs above](#options). Before that, all but the 32-bit `--load-dll` were used on two programs
protected with VMProtect (exact version not confirmed), a 32-bit program and a 64-bit Windows
service, both with the `vmp3_12_0` template. Repeated runs gave the same call log. Limits:

* `--files` gives data files. A DLL that the program loads from that folder was not tested.
* What a program prints is in `<name>_needs.txt` only if it goes through the C runtime linked into the program, or directly
  through `WriteFile` or `WriteConsole`. With the C runtime as a DLL it is in the call log only.
* The program sees the environment variables of the window the tool was started in.
* `--answer` gives at most 32 bits. A 64-bit function gets the value zero-extended in RAX.
* An answered function does not run, so nothing it would have done on its own (other output buffers, handles, events)
  happens.
* A 64-bit program that calls the real `WSAStartup` crashes in the guest. Use `--fake-network`. The needs report says so.
* A service run with `--service` is one thread. The service control handler is not called.
* The 64-bit call log needs the program and every DLL in different 2 MB blocks. If they share one, no log is written.

### The network

`--fake-network` and `--real-network` (see [Usage](Usage.md#the-network)) were tested with:

* **Unit tests** for a fake name lookup, a request and its reply, a socket pair joined inside the guest, UDP, `WSASend`
  with `WSAPoll`, the size of `WSADATA` (400 bytes for 32-bit, 408 for 64-bit), a wait when nothing is ready, the
  `--allow-host` check, reply files, and calls into other DLLs staying untouched.
* **A small test program**, as 32-bit and as 64-bit file, that looks up a host, sends `hello` over TCP and `ping` over UDP, and
  exits with 0 only when both get an answer. With `--fake-network` and `--fake-reply` for both ports it exits with 0
  and the log shows both requests and replies. With `--real-network --allow-host 127.0.0.1` against a local echo server it
  also exits with 0. With `--fake-network` and no reply it exits with 1 (TCP closed, UDP timed out). Without `--i-accept-real-network-risk`, without `--allow-host`, or with `--fake-reply` but no network
  option, the tool stops with a message before it creates any file.
* **The same two protected programs** with `--fake-network` only. A name lookup, a socket pair inside the guest, a
  connection on port 443 and a UDP socket worked. TLS stopped in Schannel, which needs the LSA.

**WinHTTP and WinINet** were tested with unit tests (requests, recorded answers, redirects, the `--allow-host` check, URL
parsing, wrong handles) and with a small unprotected test program, as 32-bit and as 64-bit file. It loads both DLLs
itself, sends one WinHTTP POST and one WinINet GET, and exits with 0 only when both answers are right. One run each:

| Run | 32-bit | 64-bit |
| --- | --- | --- |
| `--fake-network` with replies | both answers right | both answers right |
| `--fake-network` without a reply | both requests fail, as intended | not run |
| `--real-network`, HTTP server on the same PC | both answers right, the 100,002-byte download saved in full | the same |
| `--real-network`, HTTPS with a self-signed certificate, the program ignores certificate errors | both answers right | both answers right |
| The same, the program checks the certificate | not run | both refused: 12175 (WinHTTP), 12045 (WinINet) |

Not tested: a real downloader, a server on the Internet, and a program protected with VMProtect or Themida that makes
these calls. What is not supported is in [Usage](Usage.md#winhttp-and-wininet).

### Security software

Security software can change these results. While an endpoint protection product checked the test programs, their first
start and the first connection of a new program took about 30 seconds, UDP datagrams to 127.0.0.1 were lost (also
natively, outside the tool), and auto mode sometimes could not start its runs: it ended with `Os { code: 1223 }`. A run with
a named template (`--addon`) still works then, because it starts no second copy of the tool. On another day auto mode worked
on the same PC.

## Kernel drivers

A 64-bit `.sys` file runs in ring 0 of the guest, next to a copy of the real `ntoskrnl.exe` of the PC (plus `hal.dll`,
`CI.dll`, `cng.sys` and `FLTMGR.SYS`), which is only read from disk. **Nothing is loaded into the Windows the tool runs
on, and no call is passed on to it.** The code is in `src/x64/driver`. Templates are not used for drivers.

Either the driver or the kernel is executable, never both, so every call into the kernel faults once. Plain helper
functions (string, list and memory functions) run their real code, all other kernel functions get an answer from the
tool. If the driver's own code is marked as packed, the first fetch of it is the original entry point, as for an EXE.

**No version of VMProtect or Themida is confirmed for drivers yet** (see also [three real files](Tested-protectors.md#three-real-files)), because there was no packed hello world driver with
its original. What was tested, on Windows 11 24H2:

| File | Result |
| --- | --- |
| A hello world driver, not packed | `.text` identical, `DriverEntry` and its system thread run to the end with `--run-original`, and so do all [events, control codes and coverage](#options) |
| The same driver encrypted with a simple XOR | stopped at `DriverEntry` (the original entry point), `.text` identical, all 19 checks pass |
| A 64-bit driver protected with VMProtect, not a hello world | first original instruction reached, `DriverEntry` returns success, 10 of 10 runs identical. Exact version **not confirmed**, **not compared**, there is no original |

The hello world driver is not part of this repository. Before it decrypts itself, it checks what a protector in a driver
checks: the IDT and the kernel image behind it, kernel functions found by name in the export table, the module list, pool
memory and a second mapping of it, `KdDebuggerNotPresent` and the debugger flag in `KUSER_SHARED_DATA`, the hypervisor
bit of CPUID, control registers and the `LSTAR` MSR, the System process, the processor block in `GS`, the performance
counter and the `DRIVER_OBJECT` it gets. The system thread is started by the plain part of the driver. **It was never run
on real Windows**, because that needs test signing.

`--events` was tested on the VMProtect driver: process, thread and image notifications, handle callbacks and device
open/close each ran to their end with made-up events, and the run stayed reproducible. The events are invented inputs (a
`notepad.exe` under a made-up `explorer.exe`). `--ioctl` was tested with hello world drivers, not with a protected one.

`--coverage` was tested on the same driver with `--events`. The `int3` breakpoints did not change what the driver did:
without the lines `--coverage` adds, its call log is identical to a run without the option, line for line. Limits: a
function counts only when its first instruction runs (a jump into its middle is not seen), each function is reported
once, and a driver that checks its own code bytes could see the breakpoints before they are hit.

`--follow` for drivers is new. It reuses the same engine as for EXE and DLL files (`src/follow.rs`). The function begins at
an int3, the trap flag single-steps it through its bytecode, and kernel calls in between are left to the normal answer path.
Besides the argument registers (RCX, RDX, R8, R9) it seeds the IoControlCode and input buffer of a `--ioctl` request as
input, from the addresses `events.rs` wrote them to, so the trace can show which codes the dispatch accepts. A unit test
(`seeded_memory_is_followed_like_an_argument`) checks that a seeded value flows into a compare. An earlier version without the
seeding was run on one VMProtect driver: the dispatch was followed but only the empty R8 and R9 were tracked, which is why the
seeding was added. The seeding now works on a small test driver, see below. **It was not run on a protected driver yet.** On a driver
`--watch` does not work.

### The newer driver options

Tested with one more small driver, plain and encrypted with a simple XOR. It answers one control code, checks its caller, does a bit of
math on the input buffer and opens two files, one with a scrambled name. It is not part of this repository.

| Option | What the test showed |
| --- | --- |
| `--follow` with `--ioctl` and `--ioctl-input` | The trace has `IoControlCode compared with 0x222000` and the math on the input buffer |
| `--follow-return` | The compare with the trusted process shows up. Without the option it does not |
| `--events-image`, `--ioctl-caller` | The driver trusts the process that `--events-image` names. `child` is accepted, `parent` and `system` are not |
| `--events` | The read and the write request reach their handlers |
| `--patch` | The changed function returns the new value, in the plain and in the encrypted driver |
| `--coverage auto` together with `--follow` | All functions are counted, also the followed one |
| File paths in the call log | The scrambled path has `raw=` with the right bytes |

An AI wrote this driver just for the check, and none of its code is virtualized.

With `--run-original` you get these extra files:

| File | What is in it |
| --- | --- |
| `<name>_calls.txt` | Every call into the kernel, its arguments, the answer and where in the driver it came from |
| `<name>_driver.txt` | What the driver registered: devices, links, callbacks, dispatch routines, system threads |
| `<name>_ran_0x<base>.bin` | The image after `DriverEntry` and its system threads |

Limits of drivers:

* One processor. Registered callbacks and dispatch routines (IRPs) are only called with `--events`. Filters are listed but
  never called.
* Exceptions (SEH) inside the driver are not handled.
* No `<name>_needs.txt` is written, and `--coverage` measures functions, not blocks or open branches.
* There is only the System process, and no network. Of the files only the kernel files above can be opened, and only for
  reading. Every other path is "not found". Of the registry only the driver's own service key exists, with `Type` and
  `Start`. Other objects (devices of other drivers, events, sections by name) are "not found".
* A kernel function without an answer returns 0, and the tool prints `No answer for ...`.
* Only x64 drivers. 32-bit and ARM64 drivers are refused.
* Only the kernel of Windows 11 24H2 (build 26100) is supported. Other builds have other offsets in the objects the tool
  builds.

## The version the tool prints is a guess

The tool knows only the versions above. It cannot tell 3.8.1 from 3.8.4 or 3.9.4 from 3.10.4, so it prints both. For
Themida it cannot tell the version at all, because it only looks at section names. An untested version can look like a
tested one, so do not use this line as proof of the version. The template name in the result is no proof either.

## Limits

**What it does not do**

* **It does not undo virtualization.** Those functions stay bytecode.
* **It finds only virtualized functions that ran**, with `--run-original --coverage auto`.
* **It does not rebuild imports.** On VMProtect, the original `.pdata` and `.reloc` contents are not restored either.
* **It does not catch payloads that load later.** The tool stops before the program downloads or unpacks a second stage.
  `--run-original` runs on, and `--fake-network` shows where it connects and what it sends, but a download needs a reply
  you supply (`--fake-reply`) or the real server (`--real-network`). HTTPS works through WinHTTP and WinINet, but not
  through Schannel over plain sockets. What the guest does with a downloaded payload is in
  [The network](Usage.md#the-network).

**Where it can fail**

* **Real malware.** The protector versions were tested with tiny programs. Malware is larger and may use checks that are not handled.
* **Other Windows versions.** System call numbers, the reported build number and the memory range used for Control Flow
  Guard are fixed to Windows 11 24H2.
* **Other Windows editions.** The tool was tested on an edition with the classic Notepad (LTSC). Home and Pro use the
  Notepad app from the Microsoft Store. That was not tested, and the tool may fail or show a window there.
* **Other protector versions.** Only the versions in the test table are known to work.
* **Other file types.** The protector versions above were tested with 64-bit EXE files, and only VMProtect 3.12.0 and Themida 3.2.4 also with 32-bit ones. DLL files were tested only with
  the simple test packer, not with VMProtect or Themida. For kernel drivers see [above](#kernel-drivers).
* **Unknown packers.** Auto mode still tries every template, but it has to guess which section holds the original code. If
  the file starts inside its own code section there is nothing to catch, and the tool stops with an error.
* **Renamed Themida sections.** The detection uses the names `.themida` and `.boot`. A test file whose section names were
  changed after packing did not unpack with any template, because the protector ended the process.
* **Unknown system calls** are answered with "success". This can send the protector down a wrong path.
* **Bad luck.** A run can fail by chance. If auto mode recognises the protector, it tries the best template twice. If you
  still get no `OEP REACHED`, run it again.

Two dumps of one file are not identical, because protector memory changes between runs. In a repeated test the original
sections stayed the same.
