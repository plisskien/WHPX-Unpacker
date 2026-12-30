# Tested protectors

[Home](README.md) · [Usage](Usage.md) · [How it works](How-it-works.md) · [After the dump](After-the-dump.md) · **Tested protectors** · [Tests and limits](Tests-and-limits.md) · [Write a template](Write-a-template-with-AI.md) · [Contributing](Contributing.md)

Which protector, which version, which settings, and what came out. A version that is not on this page is untested. All tests ran on
Windows 11 24H2 (build 26100).

## Overview

| Protector | Exact version | Files | Settings | Compared with the original | Result |
| --- | --- | --- | --- | --- | --- |
| VMProtect | 3.8.1, 3.8.4, 3.9.4, 3.10.4 | One 64-bit hello world EXE for each version | All protection options on, **no function virtualized** | Yes | Unpacked |
| VMProtect | 3.12.0 | One 64-bit hello world EXE | All protection options on, **no function virtualized** | Yes | Unpacked |
| VMProtect | 3.12.0 | 6 test programs, EXE, 32- and 64-bit | All protection options on. 2 files only packed, 4 with virtualized functions (default virtualization) | Yes | Unpacked, run to the end, virtualized functions read |
| VMProtect | 3.12.0 | 6 [blind test](#the-blind-test) files, EXE, 32- and 64-bit | All protection options on, functions virtualized (default or Ultra), encrypted texts | No, the answers were compared | 66 of 66 values right |
| Themida | 3.1.8.0, 3.2.2.22, 3.2.4.52 | One 64-bit hello world EXE for each version | All protection options on, **no function virtualized** | Yes | Unpacked |
| Themida | 3.2.4 (1) | 6 test programs, EXE, 32- and 64-bit | All protection options on. 2 files only packed, 4 with virtualized functions (default virtualization) | Yes | Unpacked, run to the end, virtualized functions read |
| Themida | 3.2.4 (1) | 6 [blind test](#the-blind-test) files, EXE, 32- and 64-bit | All protection options on, functions virtualized (default or Eagle Black), encrypted texts | No, the answers were compared | 66 of 66 values right |
| VMProtect | Not known | 3 [real files](#three-real-files): EXE, service, driver | Heavily virtualized, the exact settings are not known | No, there is no original | OEP reached in all three, and they ran on |

(1) The exact build was not written down.

VMProtect 3.12.0 and Themida 3.2.4 are the newest versions that the tool supports, and the newest ones we have. So the hardest tests
were made with them. The changed bytes for each hello world are in [Tests and limits](Tests-and-limits.md#protector-versions).

## The hello world files

One small 64-bit program that prints a text, built once and then protected with each of the 8 versions.

* **No virtualization was applied.** All protection options of the protector were on, but no function was selected for virtualization. So
  these files show that the tool gets through the protector and unpacks the program. They do not show how it handles virtualized code.
* **The protector still changed a few bytes by itself.** VMProtect sends 115 of the 135 import references through its own code. Themida
  turned the entry point, 18 bytes, into its own bytecode, although nobody selected it.
* **Every dump was compared with the original program.** Apart from these places, the code was identical, and so was the initialized data.

Virtualized functions were tested with other files: the 12 test programs, the [blind test](#the-blind-test) and the
[three real files](#three-real-files).

## Settings

| Setting | VMProtect | Themida |
| --- | --- | --- |
| All protection options of the program on | Tested | Tested |
| Only packed, no function virtualized | Tested with all 5 versions | Tested with all versions in the list |
| Functions with default virtualization | Tested with 3.12.0 | Tested with 3.2.4 |
| Strongest virtual machine | Ultra: tested with 3.12.0 | Eagle Black: tested with 3.2.4 |
| Encrypted texts | Tested with 3.12.0 | Tested with 3.2.4. Two 64-bit files needed [`--patch`](Usage.md#change-the-program) |
| `main` virtualized too | Tested with 3.12.0 | Tested with 3.2.4 |
| Single protection options turned off | Not tested | Not tested |
| Themida virtual machines other than the default one and Eagle Black | | Not tested |

**DLL files and drivers** were not tested with a known version of VMProtect or Themida. A 32-bit driver is not supported.

## Three real files

They come from an unknown company with an eye in its logo 👀

**The OEP was reached in all three, although the files are heavily virtualized.**

| File | Type | Template | What worked |
| --- | --- | --- | --- |
| Program | 32-bit EXE | `vmp3_12_0` | OEP reached in 10 of 10 runs. It ran on in the guest, and its calls were logged |
| Service | 64-bit EXE | `vmp3_12_0` | OEP reached. Its service function ran with `--service`, and its calls were logged |
| Driver | 64-bit `.sys` | None, drivers do not need one | OEP reached, `DriverEntry` returned success, 10 of 10 runs identical. Its callbacks ran with `--events` |

* **There is no original to compare with.** So nobody can say that the dumps are complete.
* **The version is not known.** That the 3.12.0 template works does not prove that it is 3.12.0.
* **The exact settings are not known.** Many of their own functions are bytecode. These functions stay bytecode in the dump. What they do shows
  in the call log, for the paths that ran.

## The blind test

**The question:** can an AI find secret values in protected files with this tool alone, without seeing the answers?

**The result: 132 of 132 values were right.**

### How it was done

1. **Build.** An AI (Claude) wrote a small test program and a build script. The script chose new random values for each file, wrote the
   answers to a text file and did not show them.
2. **Protect.** The maintainer protected the 12 files with VMProtect 3.12.0 and Themida 3.2.4.
3. **Lock.** The maintainer removed the unprotected files, packed the answers into a ZIP with a password, and checked the log of the AI: it
   had not opened them. The AI did not know the password.
4. **Solve.** The AI got only the 12 protected files. It ran them only in the guest and saved its answers for all 12 to a file.
5. **Compare.** Only then it got the password. A script compared every value.

**Checked for cheating:** another AI, Claude Sonnet 5.6, watched the test to see if the first one cheats. It found no cheating.

### The files

12 files: VMProtect and Themida, 32- and 64-bit, each in three ways. All other protection options were on.

| Name | Functions | Texts | `main` |
| --- | --- | --- | --- |
| `strings` | Default virtual machine | Encrypted | Readable |
| `strong` | VMProtect Ultra, Themida Eagle Black | Plain | Readable |
| `all` | VMProtect Ultra, Themida Eagle Black | Encrypted | Virtualized |

### What had to be found

11 values in each file: a password, a formula with its constants, a number that fits it, a number in a settings file, a registry value, a
server with its port, the answer of that server, what the last check wants, a hidden text, how many files the program writes, and the
constants of a hash.

| | Result |
| --- | --- |
| Values | 132 of 132 right |
| Files that ran to their end with all inputs right | 12 of 12, two of them with `--patch` |
| Extra: the key of the hidden text | 10 of 12. After the comparison a better search found the other two |

### What it does not prove

* **The AI knew what kind of checks there are**, because it had written the program. Only the values were secret. An unknown program is harder.
* **The hash constants** were calculated from the results the program prints for short words, not read from the bytecode.
* **The tool was improved during the test.** At first `--follow` could not get through the strongest virtual machines. The new version
  has had no blind test of its own.
* **Two 64-bit Themida files with encrypted texts crashed** in the guest, at the start mark of the text encryption. `--patch` got past
  it. It looks like a fault in the protected files, but nobody tried them on real Windows.
* **[`explore.py`](Usage.md#do-not-go-in-circles) alone** was tried on two files with the strongest virtual machines. It showed the
  password in both, but not the formula.
