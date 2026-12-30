<p align="center">
  <img src="assets/logo.png" width="420" alt="WHPX Unpacker logo: dump.exe in a police mugshot, crime: escaped at OEP">
</p>

<h1 align="center">WHPX Unpacker</h1>

<p align="center">
  <b>A malware analysis tool. It unpacks VMProtect and Themida files, then emulates their virtualized code and logs what it does, so you, or an AI, can read the real code.</b>
</p>

**For support, questions, discussion and sharing samples, visit the forum thread on
[hackvshack.net](https://hackvshack.net/threads/whpx-unpacker.15990/).**

> ### We need your samples and templates
>
> Every protector version can behave differently, and one person cannot test them all. You can help in two ways:
>
> * **Share test files.** Please use only a hello world: the original program as the reference, and the same program
>   packed or virtualized with all settings on. No hello world or no reference, but you know the exact version? You can
>   still send your files. Just say so and write down
>   [what you know about them](wiki/Contributing.md#no-hello-world-or-no-reference).
> * **Write a template** for a version that is missing. You can do it with an AI, and the wiki shows how.
>
> Start here: [Contributing](wiki/Contributing.md) and [Write a template with AI](wiki/Write-a-template-with-AI.md).
>
> VMProtect and Themida work today. **Any other commercial packer or virtualizer is welcome too**, for example Enigma.

## What's new

Big update, mostly for drivers and DLL files:

* **DLL exports.** `--call-export` calls an export of a 64-bit DLL after `DllMain`. That is where the real work usually is.
* **`--follow` works on 64-bit drivers.** You see which IOCTL codes the dispatch checks and what it does with your buffer. Add
  `--follow-return` if the handler looks at who is calling.
* **You control the made-up device requests.** `--events-image` picks the process, `--ioctl-caller` picks who sends the request and
  `--ioctl-input` fills the buffer. `--events` now sends read and write requests too.
* **`--patch` works on drivers**, packed or not.
* **The driver call log shows file paths**, also scrambled ones, with the raw bytes next to them.
* **32-bit EXE files start again.** Windows sometimes put the helper process right where your file has to go, and the run
  died with `no helper process left`. Fixed.

The new driver and DLL parts were tested with small test files, not with VMProtect or Themida ones. What was run and what was not is in
[Tests and limits](wiki/Tests-and-limits.md). If something breaks on your file, post it in the thread.

## What it does

Malware authors pack their files so that scanners and analysts only see the protector. This tool runs the protector
inside a small hardware VM, stops at the first instruction of the original program and writes the decrypted image to
disk. You open that image in IDA or Ghidra, or give the code to an AI.

**First it unpacks, then it emulates.** Unpacking gives you the normal code. Functions that were turned into bytecode
(**virtualization**) stay bytecode in the dump, and the tool does not translate them back. Instead it can let the program
run on in the guest and log every call it makes, also from bytecode, so you can see what those functions do and recreate
them:

| What | Option | Files |
| --- | --- | --- |
| Run on after the entry point and log every call into a DLL (or, for a driver, into the kernel) | `--run-original` | 32- and 64-bit EXE/DLL, drivers |
| Lead the program down further paths: its data files, fixed answers for chosen functions, a command line, a Windows service, system DLLs, a chosen export of a 64-bit DLL | `--files`, `--answer`, `--command-line`, `--service`, `--load-dll`, `--call-export` | see [Uncover more paths](wiki/Usage.md#uncover-more-paths) |
| Answer its network calls (WinSock, WinHTTP, WinINet) inside the tool, so nothing leaves the PC, or let it reach the real hosts you list | `--fake-network`, `--fake-reply`, `--real-network` | 32- and 64-bit, see [The network](wiki/Usage.md#the-network) |
| Call a driver's callbacks and device requests with made-up events, and choose the process, the caller and the input buffer | `--events`, `--ioctl`, `--events-image`, `--ioctl-caller`, `--ioctl-input` | drivers |
| Report what the program asked for and did not get, with the option that gives it | `--run-original` writes `<name>_needs.txt` | 32- and 64-bit EXE/DLL |
| Measure which code ran and which branches are still open, so you know what to try next | `--coverage auto` | 32- and 64-bit EXE/DLL. Drivers: functions only |
| Show what a virtualized function compares its input with, and what it calculates | `--watch auto`, `--follow` | 32- and 64-bit EXE/DLL. `--follow` also 64-bit drivers, there with `--follow-return`. See [Virtualized functions](wiki/Usage.md#virtualized-functions) |
| Change bytes of the program in the guest, to get past code that crashes or to turn a jump around | `--patch` | 32- and 64-bit EXE/DLL, drivers |
| Repeat runs with the inputs it asks for, and see whether an input added anything | [`tools/explore.py`, `tools/compare_runs.py`](wiki/Usage.md#do-not-go-in-circles) | 32- and 64-bit EXE/DLL |

With the logs you recreate the virtualized functions as C, compile them and put them into the IDA database next to the
originals, where Hex-Rays shows them as normal code, marked as recreations: [tools/ida](tools/ida/README.md).

> The sample runs only inside the guest. The dump of a malicious file still holds its code, so do not start it. What the
> guest can and cannot reach is in [How it works](wiki/How-it-works.md#what-leaves-the-guest).

## Tested versions

Tested with one packed hello world per version, compared with the original program. All files, VMProtect and Themida,
were packed with **all protection options on, but no function was virtualized**. The newest two, VMProtect 3.12.0 and Themida 3.2.4,
were also tested with virtualized functions, their strongest virtual machines and encrypted texts. **All versions, settings and results:
[Tested protectors](wiki/Tested-protectors.md).**

**A version that is not listed is untested**, even if it lies between two listed ones.

| Protector | Exact versions | Template |
| --- | --- | --- |
| VMProtect | 3.8.1, 3.8.4 | `vmp3_8_1_and_3_8_4` |
| VMProtect | 3.9.4, 3.10.4 | `vmp3_9_4_and_3_10_4` |
| VMProtect | 3.12.0 | `vmp3_12_0` |
| Themida | 3.1.8.0, 3.2.2.22, 3.2.4.52 | `themida3_1_8_0_and_3_2_2_22_and_3_2_4_52`, or just `themida` |
| Any other packer or virtualizer | none | none yet, you can add one |

The table is for 64-bit EXE files. **32-bit EXE files were tested with VMProtect 3.12.0 and Themida 3.2.4 only.** DLL files and
drivers are new. This is what works on small hello world programs, compared with the original:

| File type | Not packed | Simple test packer, not a commercial one | VMProtect and Themida |
| --- | --- | --- | --- |
| 64-bit EXE | Dump identical, runs to its end | Unpacked, identical, runs to its end | The versions above |
| 32-bit EXE | Dump identical, runs to its end | Unpacked, identical, runs to its end | VMProtect 3.12.0 and Themida 3.2.4: unpacked, runs to its end, [virtualized functions too](wiki/Tests-and-limits.md#virtualized-functions-the-test-with-eleven-points) |
| 32- and 64-bit DLL | Dump identical, `DllMain` runs, 64-bit: exports too | Unpacked, identical, `DllMain` runs | Not tested |
| 64-bit driver, `.sys` | Dump identical, `DriverEntry`, thread and events run | Unpacked, identical, runs on | One VMProtect driver reached its original code, version not confirmed |
| 32-bit driver | Not supported | Not supported | Not supported |

**Blind test:** 12 small EXE files with random secret values were protected with VMProtect 3.12.0 and Themida 3.2.4, also with their
strongest virtual machines. An AI found 132 of 132 values with this tool, while the answers were locked with a
password. A second AI watched it and found no cheating: [how it was done](wiki/Tested-protectors.md#the-blind-test).

**Three real files:** a 32-bit program, a 64-bit service and a 64-bit driver from an unknown company with an eye in its logo 👀 The OEP was
reached in all three, although they are heavily virtualized. The VMProtect 3.12.0 template worked for the program and the service, the driver needs none. There is no original to compare with:
[details](wiki/Tested-protectors.md#three-real-files).

Which option was tested with which file is in
[Tests and limits](wiki/Tests-and-limits.md#options).

## Quick start

You need Windows 11 24H2 x64, a CPU with virtualization turned on, about 3 GB of free memory and Rust with the MSVC
toolchain. Turn on the hypervisor once in an administrator PowerShell, then restart:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform
```

Build and run it from the project folder:

```powershell
cargo build --release
.\target\release\whpx-unpacker.exe --target C:\samples\packed.exe --out .\dumps
```

It tries every template until one works. To use only one, add `--addon vmp3_12_0`. **You need that for `--run-original` and
the other options in the table above**, because auto mode ignores them (drivers need no template). All options and examples
are in [Usage](wiki/Usage.md).

**Trust the dump only if you see `OEP REACHED`.** The tool also writes a dump when it fails.

## After the dump

1. Go to the address from the `OEP REACHED` line. The PE header still points to the protector.
2. Read the normal code first.
3. Find the functions that are still virtualized. With `--run-original --coverage auto` the needs report lists those that ran.
4. Emulate those, then analyse the result, for example with an AI. `--watch auto` and `--follow` show what they compare and
   calculate. `--run-original` lets the program run on and logs
   every call it makes, also from virtualized code. `<name>_needs.txt` then says what it was missing, and `--files` /
   `--answer` lead it down further paths. See [Uncover more paths](wiki/Usage.md#uncover-more-paths).
5. Recreate the virtualized functions that ran as code in the database, and check it with the name audit:
   [tools/ida](tools/ida/README.md).

If something was not analysed, say so. **Unknown is not the same as clean.**

**For AI agents:** [AGENTS.md](AGENTS.md) is the map of this repository.
[skills/emulate-virtualized-code/SKILL.md](skills/emulate-virtualized-code/SKILL.md) walks through the whole method, from the dump to a readable IDA database with the virtualized functions rebuilt from their runs.

## Main limits

* The protector versions in the table were tested only with tiny programs, and only on Windows 11 24H2.
* **32-bit (x86) files are new.** Two protector versions were tested with them, see
  [32-bit files](wiki/Tests-and-limits.md#32-bit-files).
* Imports are not rebuilt.
* The guest has no real network unless you turn on `--real-network`. Both network modes cover WinSock (IPv4 only), WinHTTP
  and WinINet, also with HTTPS. Status callbacks of WinHTTP and WinINet are never called, and TLS through Schannel over
  plain sockets does not work. See [The network](wiki/Usage.md#the-network).
* A run shows only the paths that ran. Code on other paths, also recreated code, stays unknown.
* **64-bit kernel drivers (`.sys`) are new.** They run in ring 0 of the guest only, never in your Windows. No packed driver
  with a known protector version was tested yet, see [Kernel drivers](wiki/Tests-and-limits.md#kernel-drivers).
* **DLL files** were tested with a simple test packer only, not with VMProtect or Themida.
* **Threads** of an EXE take turns on one processor. Threads of a 32-bit DLL do not run.

## Wiki

Start at the [wiki home page](wiki/README.md), or go straight to a page:

| Page | What is in it |
| --- | --- |
| [Contributing](wiki/Contributing.md) | What to send, the rules, and what you must disclose |
| [Write a template with AI](wiki/Write-a-template-with-AI.md) | Step by step, with a prompt you can copy |
| [How it works](wiki/How-it-works.md) | The guest, the checks and how the entry point is caught |
| [Usage](wiki/Usage.md) | Every option and output file, examples, the network, tracing, the SMBIOS file |
| [After the dump](wiki/After-the-dump.md) | How to analyse the result |
| [Tested protectors](wiki/Tested-protectors.md) | Every protector version and setting that was tested, three real files, the blind test |
| [Tests and limits](wiki/Tests-and-limits.md) | Exact test results and everything it cannot do |
| [tools/ida](tools/ida/README.md) | Recreated bytecode in IDA, coverage results, the name audit |
| [The full method](skills/emulate-virtualized-code/SKILL.md) | From the dump to a readable IDA database |
| [AGENTS.md](AGENTS.md) | Map of the repository and rules, for AI agents |

## License

MIT, see [LICENSE](LICENSE). You can use, change, share and sell this code. You must keep the copyright notice and the
license text in every copy. There is no warranty.
