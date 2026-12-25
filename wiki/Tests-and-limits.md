# Tests and limits

## Test results

**Only the exact versions in this table were tested.** There was one file per version, a small x64 hello world. All of
them were made from the same original program, and every dump was compared with it. A version that is not listed is
untested, even if it lies between two listed ones.

**Settings for all files, VMProtect and Themida: all protection options on, default virtualization settings.** Other
settings were not tested.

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

## The version the tool prints is a guess

The tool knows only the versions above. It cannot tell 3.8.1 from 3.8.4 or 3.9.4 from 3.10.4, so it prints both. For
Themida it cannot tell the version at all, because it only looks at section names. An untested version can look like a
tested one, so do not use this line as proof of the version. The template name in the result is no proof either.

## Limits

**What it does not do**

* **It does not undo virtualization.** Those functions stay bytecode.
* **It does not find virtualized functions for you.**
* **It does not rebuild imports.** On VMProtect, the original `.pdata` and `.reloc` contents are not restored either.
* **It does not catch payloads that load later.** The tool stops before the program downloads or unpacks a second stage.

**Where it can fail**

* **Real malware.** It was tested with one tiny program. Malware is larger and may use checks that are not handled. Except
  for the Themida entry point, the test files have no virtualized functions of their own.
* **Other Windows versions.** System call numbers, the reported build number and the memory range used for Control Flow
  Guard are fixed to Windows 11 24H2.
* **Other Windows editions.** All tests ran on one PC with the LTSC edition, which has the classic Notepad. Home and Pro
  use the Notepad app from the Microsoft Store. That was not tested, and the tool may fail or show a window there.
* **Other protector versions.** Only the versions in the test table are known to work.
* **Other file types.** Only 64-bit EXE files were tested. DLL files are accepted but untested. Kernel drivers and packed
  32-bit files are refused.
* **Unknown packers.** Auto mode still tries every template, but it has to guess which section holds the original code. If
  the file starts inside its own code section there is nothing to catch, and the tool stops with an error.
* **Renamed Themida sections.** The detection uses the names `.themida` and `.boot`. A test file whose section names were
  changed after packing did not unpack with any template, because the protector ended the process.
* **Unknown system calls** are answered with "success". This can send the protector down a wrong path.
* **Bad luck.** A run can fail by chance. If auto mode recognises the protector, it tries the best template twice. If you
  still get no `OEP REACHED`, run it again.

Two dumps of one file are not identical, because protector memory changes between runs. In a repeated test the original
sections stayed the same.
