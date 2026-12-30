# How it works

[Home](README.md) · [Usage](Usage.md) · **How it works** · [After the dump](After-the-dump.md) · [Tested protectors](Tested-protectors.md) · [Tests and limits](Tests-and-limits.md) · [Write a template](Write-a-template-with-AI.md) · [Contributing](Contributing.md)

Protectors do two different things, and only one of them is solved by a dump.

| | Packing | Virtualization |
| --- | --- | --- |
| What happens | The real code is encrypted on disk and decrypted in memory at start | Chosen functions are turned into bytecode for the protector's own VM |
| After the dump | Normal x86 or x64 code | Still bytecode |
| What you do | Read it | Emulate or trace that function, then analyse the trace |

## The steps

1. **Pick a template.** You name one, or auto mode tries all of them, best match with the file layout first, until one
   reaches the entry point.
2. **Build a guest.** The tool creates a VM with one CPU and 3 GB of memory through the Windows Hypervisor Platform. The
   code runs on the real CPU, so it is fast.
3. **Fake a Windows process.** The guest gets system DLLs, a PEB and TEB, a loaded module list, bound imports and
   exception handling. The process layout is copied from a clean `notepad.exe` that the tool starts
   without a window, freezes and closes.
4. **Answer the checks.** The protector asks if it is being debugged, if it is in a VM and if its file was changed. It
   gets the answers of a normal PC. The top of every template lists the checks.
5. **Catch the entry point.** The original code section is marked as not executable. The protector can decrypt it and
   write to it, but the first attempt to run it stops the VM. That address is the entry point, or a TLS callback if the
   program has one that runs first.
6. **Dump.** The full image is written to disk. Section headers are fixed so tools can open it as a normal PE file.

By default the original program never gets to run, because the tool stops before its first instruction. With
`--run-original` it runs on inside the guest, and its calls are logged (see [Usage](Usage.md#let-the-program-run-on)).

## How the tool finds the next step

One run shows one path. Four parts work together so that the next run is not a guess:

1. **The needs report** (`src/needs.rs`) reads the call log. For each Windows function it knows how a failure looks and
   which argument names the missing thing, and writes the option that supplies it.
2. **Block coverage** (`src/coverage.rs`) decodes the readable code at the entry point and puts a one-shot `int3` on every
   block. A conditional jump that went only one way is an open branch. The report shows what it compares and what lies behind
   the other side.
3. **Virtualized functions** (`src/protected.rs`, `src/watch.rs`, `src/follow.rs`). A function whose first instructions lead into
   the protector is recognised when it is entered. `--watch` clears the user bit of a page, so each access faults, is written
   down, and that one instruction runs. No byte of the program changes. `--follow` sets the trap flag for one call and tracks,
   byte by byte, which value was made from which input. Values that only choose the next step of the virtual machine are dropped.
   Each step in the guest costs an exit, so `src/interpret.rs` carries out the ordinary instructions of the protector outside
   the guest: some 3 million per second instead of 125,000. What it does not know, the guest runs.
4. **The scripts** `tools/explore.py` and `tools/compare_runs.py` repeat runs and say whether an input added anything.

How to use them is in [Usage](Usage.md#uncover-more-paths).

## What leaves the guest

Your sample runs only inside the guest. System calls are answered by the tool. Files the sample tries to create or write
do not reach your disk, and there is no network: with `--fake-network` its network calls are answered inside the tool.

`--real-network` is the one exception. The tool then opens connections from your PC to the hosts you list, and copies the
answers into guest memory. A payload that arrives this way runs only in the guest. Answers to WinHTTP and WinINet
requests are also saved in the output folder, as files that nothing starts. See [The network](Usage.md#the-network).

The wall between the sample and your Windows is the Windows hypervisor plus the code of this tool, which reads guest
memory to answer calls. A sample could get out only through a bug in one of them.

## 32-bit programs

* The guest is a copy of the 32-bit `notepad.exe`. The long-mode guest, the paging, the no-execute trap and the dump are
  the same as for 64-bit files, and so are the templates. For a 32-bit file their set-up calls the 32-bit loader.
* System calls are caught behind the far jump of `Wow64Transition`, at the first 64-bit instruction in `wow64cpu.dll`. The
  jump itself stays unchanged, because a protector can look at it.
* Exceptions go through the real 32-bit `KiUserExceptionDispatcher`.

## Kernel drivers

* The guest gets the driver, `ntoskrnl.exe`, `hal.dll`, `CI.dll`, `cng.sys`, `FLTMGR.SYS` and the other files the driver
  imports, relocated to kernel addresses. Imports are bound and the security cookie is set.
* Either the driver or the kernel is executable, never both, so every call into the kernel faults once and is seen, also
  a call from virtualized code. Plain helpers (strings, lists, memory, time) run their real code. All others get an answer
  from the tool: pool, handles, the System process, the module list, the driver's own service key, events, timers, threads.
* The driver's own code is marked no-execute at first, so its first fetch is the original entry point, as for an EXE.
* The IDT stubs lie in a free page of `ntoskrnl.exe`, because protectors read the IDT to find the kernel.
* `--follow` works on a driver function too, reusing `src/follow.rs`. An int3 at the function begins the follow, the trap
  flag single-steps it through its bytecode, and a kernel call in between is left to the normal answer path and picked up
  again on return. It is meant for the device dispatch of `--events`, with the Irp in RDX. The request's IoControlCode and
  input buffer are seeded as input (`follow::Follow::seed`) from the addresses `events.rs` wrote them to, so the trace shows
  which codes the dispatch compares against. `--follow-return` does the same for the result of a kernel function that the trace
  leaves out as noise, for example `IoGetCurrentProcess`. The result is `<name>_follow.txt`.

## Details to know before you change the core

* **Low memory.** Only the first 256 KB are mapped for the page tables, GDT and IDT, for ring 0 only, and page 0 is not
  mapped. So a write to a null pointer faults, and a program cannot overwrite the page tables.
* **Addresses of the helper process.** Windows places its memory at random. A 64-bit helper that uses an address the tool
  needs is closed and started again (`ShadowProcess::spawn_outside`). For a 32-bit file that is not enough, because Windows keeps
  the address of notepad for new processes and maps the Control Flow Guard table low in memory. So `src/x86/process.rs`
  reserves the range of the target before the DLLs load, leaves notepad out if an EXE takes its place, and moves the table to
  `layout::CFG_BITMAP`. In a 32-bit guest, modules in the first 2 MB are
  left out of the call log, because their block also holds the tool's own page tables.
* **The debugger mark of the helper.** The tool starts `notepad.exe` as its debugger, so Windows sets `NtGlobalFlag` in its PEB.
  A 32-bit process has two PEBs, and both must be cleaned: Themida 3.2.4 reads the 64-bit one, one page below the other.
* **The first code is not always the entry point.** VMProtect 3.12 runs pieces of its own in the original code section, and
  32-bit Themida keeps the first two instructions of the entry point to itself. `src/entry.rs` decides. In the second case the
  tool stops at `__security_init_cookie` and says so.
* **The trap flag of the tool** must never reach the program: `pushf` would save it, and VMProtect looks at the saved flags.
* **Instructions outside the guest.** `src/interpret.rs` does the arithmetic on the real CPU, so that the flags are exact. After you
  change it, run a protected file with `--follow` and `--wrong follow-check`: the guest then runs each instruction too, and
  every difference is printed. A group of steps can end at the address where it began, so always write the registers back.
* **GDT.** The TSS has selector 0x40, as on Windows. 0x53 is the 32-bit TEB.
* **Registers.** `vcpu.rs` copies register values through 16-byte aligned buffers. The WHPX functions use aligned SSE moves,
  but the type in `windows-sys` is only 8-byte aligned. Without the copy the tool crashes at random with 0xC0000005.
* **`WSADATA`** is 400 bytes for a 32-bit program and 408 for a 64-bit one. Writing the larger one overflows a 32-bit stack.
* **`select` with nothing ready** must make the thread wait (1 ms), because threads change only when one waits. Without it,
  curl spins for ever.
* **WinHTTP and WinINet are answered above TLS.** The guest has no LSA, so their real code could not finish a handshake.
  With `--real-network`, the WinHTTP of the PC makes the request. It does not follow redirects: `http.rs` does, so that
  each new host is checked against `--allow-host`.
* **The 32-bit program and every DLL added to its guest** must be entered in ntdll's table of exception handlers
  (`KiUserInvertedFunctionTable`). Otherwise the program's own `__try` handlers do not run, and `GetProcAddress` ends the
  program when it is used on such a DLL. An entry of notepad that overlaps the program is taken out. The first entry
  of the table, ntdll itself, is stored plainly, the others are encoded with the cookie in the shared user data page.
* **The check for a terminal** (`I ACCEPT`) runs in its own thread with a time limit, because it can block for ever when
  the input is a pipe.
* **Two kinds of answers.** Up to the entry point the protector asks, and unknown things get the answer it expects. Behind it
  (`program_runs()` in `src/x86/syscall.rs`) the program asks, and what the guest does not have is "not found". Do not mix
  them: a wrong "yes" hides a branch, and a changed answer before the entry point can stop the unpacking.
* **Threads** take turns on the one virtual CPU, at a sleep, a wait or an end. The program's static TLS data is set up at the
  entry point. Without it, `__declspec(thread)` variables read the data of another module.
* **Shared code in open branches.** Nearly every branch reaches `printf` or `malloc` some way. Blocks that many open branches
  reach are left out of the order, or the list would show the C runtime first.
* **`--files`** refuses `..`, wildcards and path parts such as `C:Windows`, and uses a result only if it lies inside the
  folder after links are resolved.

## Why there are templates

**All four templates run the same code today.** They differ only in how they recognise a version. In a cross test every
template unpacked all 8 packed test files. They are separate so that a version that needs special handling can get it
without breaking the others. It also means that if one template fails on your file, the others will probably fail too.

## Source code

Most modules start with a comment that explains them. [AGENTS.md](../AGENTS.md) has the same map with links, and says which
page to update when you change something.

| Path | What it is |
| --- | --- |
| `src/main.rs` | Options, guest set-up, main loop and dump |
| `src/x86` | 32-bit programs: loader, system calls, exceptions, threads, call log |
| `src/x64` | 64-bit programs: system DLLs, system calls, exceptions, threads, call log |
| `src/x64/driver` | 64-bit kernel drivers (`.sys`). 32-bit drivers are not supported |
| `src/network.rs` | The fake and the real network, for 32- and 64-bit programs: options, log and WinSock |
| `src/network` | WinHTTP and WinINet: `http.rs` answers the calls, `client.rs` makes the real requests |
| `src/bypasses` | The templates, the detection and the guest loader |
| `src/template.rs` | The interface of a template |
| `src/runner.rs` | Auto mode, tries the templates one after another |
| `src/needs.rs` | `<name>_needs.txt`: what the program asked for and did not get |
| `src/coverage.rs` | `--coverage` for EXE and DLL files: blocks and open branches |
| `src/entry.rs` | Is the first code in the original section the program, or a piece of the protector? |
| `src/protected.rs` | Virtualized functions: when one starts and returns, with arguments and result |
| `src/watch.rs` | `--watch`: who reads and writes a piece of memory |
| `src/follow.rs` | `--follow`: what one function calculates from its input |
| `src/interpret.rs` | Carries out ordinary instructions for `--follow` without the guest |
| `src/token.rs` | Answers about the user's rights |
| `src/handlers` | Answers to CPUID, MSR and I/O port access |
| `src/hypervisor` | Memory, CPU and segments of the guest |
| `src/dumper` | Writes the image and fixes its section headers |
| `src/wrong.rs` | The checks of `--wrong` |
| `src/trace_id.rs` | The list of system calls in `<name>_result.txt` |
| `src/sealed.rs` | Reads and writes [scrambled samples](Usage.md#scrambled-samples) |
| `src/shadow` | The copy of the `notepad.exe` process |
| `src/system.rs` | Finds the Windows folder of the PC |
| [tools/ida](../tools/ida/README.md) | IDA scripts for recreated functions and coverage results |
| `tools/check_file.py` | Looks at a file without running it |
| `tools/compare_dump.py` | Compares a dump with the original program |
| `tools/explore.py`, `tools/compare_runs.py` | Repeat runs with the inputs the program asks for, and compare the runs |
