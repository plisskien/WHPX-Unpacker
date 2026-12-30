# Contributing

[Home](README.md) · [Usage](Usage.md) · [How it works](How-it-works.md) · [After the dump](After-the-dump.md) · [Tested protectors](Tested-protectors.md) · [Tests and limits](Tests-and-limits.md) · [Write a template](Write-a-template-with-AI.md) · **Contributing**

Everybody is welcome. You can send test files, a template, or both.

**Every commercial packer and virtualizer is welcome.** VMProtect and Themida already have templates. Enigma and all
others do not have one yet.

What helps most:

* Any version that is not in the list of [tested protectors](Tested-protectors.md).
* A second file for a version that is already listed. Most versions have only one.
* Files with virtualized functions.
* Any protector that has no template yet, for example Enigma.

## Share test files

Please use only a **hello world that you built yourself**, and send the original with it as the reference. Send one zip
file with:

| File | What it is |
| --- | --- |
| `reference.exe` | The original program, not protected |
| `packed.exe` | The same program, packed with **all protection settings on** |
| `virtualized.exe` | The same program with at least one of its own functions virtualized, if you can make it |
| the source code | So that everybody can see what the program does |
| `info.txt` | See below |

Build the program **once** and protect that same file. If you build it again for each version, the code can change and
the comparison is worth less.

Put this in `info.txt`:

```
Protector:              VMProtect
Exact version:          3.10.4
How I know the version: About window of the protector
Settings:               all on, or list what was off
Virtualized functions:  none, or their names and RVAs
Compiler and options:   MSVC x64 release
Runs on normal Windows: yes or no
```

Attach the zip to an issue or a pull request on GitHub, or share it in the forum thread on
[hackvshack.net](https://hackvshack.net/threads/whpx-unpacker.15990/). The same rules apply in both places.

### No hello world or no reference

You can still send your files if you **know the exact version** of the protector. They must be harmless and you must be
allowed to share them. Add these lines to `info.txt`:

```
Hello world:            yes or no. If no, what the program is and what it does
Reference included:     yes or no. If no, why not
How I know the version: About window, project file, or how else
Not known:              everything you are not sure about, for example the settings
```

Without a reference nobody can compare the dump with the original code. Such a version is listed as "not compared". If
you do not know the version, open an issue first and do not guess.

### Rules for files

* **Never send malware.** Send only harmless programs.
* Send only programs that you wrote or that you are allowed to share. No games, cheats or commercial software.
* Use a licensed copy of the protector or its official demo. A pirated copy can infect every file it packs.
* Build EXE files, 64-bit or 32-bit. **32-bit files are needed most**: only VMProtect 3.12.0 and Themida 3.2.4 were tested with them.
* Check the files for personal data first. Compilers can store the full path of your project, which can include your
  Windows user name. A protected file can also contain data about your license.

### If you download test files from here

Treat them as unknown files, even if they look harmless. Do not run them on your normal PC. Scan them, and open them
only as data or in a disposable VM.

## Send a template

[Write a template with AI](Write-a-template-with-AI.md) explains how to make one. A template is accepted when:

1. **The file name lists the exact versions that were tested**, for example `vmp3_9_4_and_3_10_4.rs`. No ranges.
2. **The explanation is at the top and the code is below it.** A reader must understand what is checked and how it is
   answered without reading the code.
3. **It was tested on a hello world and compared with the reference.** See the table below for the exception.
4. **It has no addresses that fit only one file.** It must work for other programs packed with the same version.
5. **Older versions still work.** If you changed code outside your template, run the other templates again and say what
   you could and could not test.
6. **Everything that was not tested is written down.**

### What you must disclose

The best proof is a hello world, its reference and a version you are sure about. Sometimes that is not possible. This is
what counts:

| What you have | Accepted | What to write at the top of the template |
| --- | --- | --- |
| Hello world, reference and exact version | Yes | `Compared with the original, unprotected program.` |
| No reference, but you are sure about the version | Yes | `No reference. The dump was not compared.` and how you know the version |
| Not a hello world, but you are sure about the version | Yes | What kind of program it was, and that it was not a hello world |
| You are not sure about the version | Not yet | Open an issue and share what you found |

An honest "not tested" is fine. A wrong "tested" is not, because people use these dumps to decide if a file is malware.

### Pull request checklist

```
[ ] Protector and exact versions
[ ] How I know the version
[ ] Settings that were on
[ ] Reference: yes or no
[ ] Output of compare_dump.py, or why there is none
[ ] Address in the OEP REACHED line, and what is there in the reference
[ ] Successful runs out of 10
[ ] Windows version and build
[ ] What I did not test
[ ] Written with AI: yes or no
```

By sending code you agree that it is published under the MIT license of this project. Send only test files that you
are allowed to share.
