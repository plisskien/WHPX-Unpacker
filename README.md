<p align="center">
  <img src="assets/logo.png" width="420" alt="WHPX Unpacker logo: dump.exe in a police mugshot, crime: escaped at OEP">
</p>

<h1 align="center">WHPX Unpacker</h1>

<p align="center">
  <b>A malware analysis tool. It unpacks VMProtect and Themida files so you, or an AI, can read the real code.</b>
</p>

---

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

## What it does

Malware authors pack their files so that scanners and analysts only see the protector. This tool runs the protector
inside a small hardware VM, stops at the first instruction of the original program and writes the decrypted image to
disk. You open that image in IDA or Ghidra, or give the code to an AI.

It removes **packing**. It does not undo **virtualization**. Functions that were turned into bytecode stay bytecode, and
you have to emulate or trace those yourself.

> Use it only on files you are allowed to analyse. The dump of a malicious file is still malicious. A hypervisor is not
> a guarantee, so use a separate analysis machine for real malware.

## Tested versions

Tested with one packed hello world per version, compared with the original program. All files, VMProtect and Themida,
were packed with **all protection options on and default virtualization settings**.

**A version that is not listed is untested**, even if it lies between two listed ones.

| Protector | Exact versions | Template |
| --- | --- | --- |
| VMProtect | 3.8.1, 3.8.4 | `vmp3_8_1_and_3_8_4` |
| VMProtect | 3.9.4, 3.10.4 | `vmp3_9_4_and_3_10_4` |
| VMProtect | 3.12.0 | `vmp3_12_0` |
| Themida | 3.1.8.0, 3.2.2.22, 3.2.4.52 | `themida3_1_8_0_and_3_2_2_22_and_3_2_4_52`, or just `themida` |
| Any other packer or virtualizer | none | none yet, you can add one |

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

It tries every template until one works. To use only one, add `--addon vmp3_12_0`. To change the time limits, add
`--timeout 60` for one template or `--total-timeout 120` for all of them.

**Trust the dump only if you see `OEP REACHED`.** The tool also writes a dump when it fails.

## After the dump

1. Go to the address from the `OEP REACHED` line. The PE header still points to the protector.
2. Read the normal code first.
3. Find the functions that are still virtualized. The tool does not list them.
4. Emulate those, then analyse the result, for example with an AI.

If something was not analysed, say so. **Unknown is not the same as clean.**

## Main limits

* Tested only with tiny hello world programs, only 64-bit EXE files, and only on Windows 11 24H2.
* Imports are not rebuilt.
* Kernel drivers and packed 32-bit files are refused. DLL files are untested.

## Wiki

| Page | What is in it |
| --- | --- |
| [Contributing](wiki/Contributing.md) | What to send, the rules, and what you must disclose |
| [Write a template with AI](wiki/Write-a-template-with-AI.md) | Step by step, with a prompt you can copy |
| [How it works](wiki/How-it-works.md) | The guest, the checks and how the entry point is caught |
| [Usage](wiki/Usage.md) | The important options, reading the output, tracing, the SMBIOS file |
| [After the dump](wiki/After-the-dump.md) | How to analyse the result |
| [Tests and limits](wiki/Tests-and-limits.md) | Exact test results and everything it cannot do |

## License

MIT, see [LICENSE](LICENSE). You can use, change, share and sell this code. You must keep the copyright notice and the
license text in every copy. There is no warranty.
