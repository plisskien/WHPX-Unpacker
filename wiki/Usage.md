# Usage

## Requirements

* **Windows 11 24H2 x64 (build 26100).** This is the only version it was tested on.
* A CPU with VT-x or AMD-V, turned on in the BIOS.
* The Windows Hypervisor Platform feature.
* About 3 GB of free memory.
* `C:\Windows\System32\notepad.exe` and the Microsoft Visual C++ runtime. The tool starts Notepad without a window and
  closes it again.
* Rust with the MSVC toolchain, to build it.

The tool itself does not need administrator rights. Run it from the project folder so it finds `host_smbios.bin`, or
give the path with `--smbios`.

## Options

| Option | What it does |
| --- | --- |
| `--target file.exe` | The file to unpack |
| `--out folder` | Where the dump and the log go. The default is `./dumps` |
| `--addon auto` | Tries every template, best match first, until one works. This is the default |
| `--addon vmp3_12_0` | Uses only the template you name. All names are in the [test table](Tests-and-limits.md) |
| `--family themida` | Tells the tool which protector it is, so its template is tried first. The other value is `vmprotect` |
| `--timeout 60` | Time limit in seconds for one template. The default is 15 in auto mode and 60 if you name a template. `0` means no limit |
| `--total-timeout 120` | Auto mode only. Time limit in seconds for all templates together. The default is 90 |
| `--trace-from-start` | Records the registers for every instruction of the protector start code to `trace.bin` |
| `--trace-count 100000` | How many instructions to record. If the time limit comes first, the part recorded so far is saved |
| `--trace-bp 0x140001000` | Logs the registers each time this address runs, and goes on. Up to three addresses, with commas |
| `--breakpoint 0x140001000` | Stops at this address and writes a dump |
| `--dump-allocations` | Also saves memory the protector allocated outside the image. Name a template when you use it |
| `--wrong smbios-vm` | Gives one wrong answer on purpose, to test if a protector makes that check |

Large files may need higher time limits. The full list is in `--help`.

## Read the output

A good run ends with this line:

```
[*** OEP REACHED at 0x1400149f0 (template vmp3_12_0) ***]
```

| You see | It means |
| --- | --- |
| `OEP REACHED` | The dump was taken at the first original instruction |
| `PARTIAL` | No template worked. A dump is written, but do not trust it |
| `Image is not packed` | There was nothing to unpack. The file is dumped without running anything |
| `Protector not recognised` | All templates were tried anyway. The tool had to guess where the original code is, so check the address yourself, even with `OEP REACHED` |

The tool writes a dump and exits with code 0 even when no template worked. The message "Successfully dumped decrypted PE
image" only means that a file was written.

## The trace file

A traced run usually does not reach the entry point, so do not use its dump. `trace.bin` has 144 bytes for every
instruction. That is 18 values of 8 bytes, in this order:

```
rip rsp rflags rax rcx rdx rbx rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15
```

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
