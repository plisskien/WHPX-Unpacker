# IDA tools: recreated bytecode, coverage and the name audit

[Project page](../../README.md) · [Wiki](../../wiki/README.md) · [The full method](../../skills/emulate-virtualized-code/SKILL.md) ·
[Guide for AI agents](../../AGENTS.md)

Scripts for the last steps of [the skill](../../skills/emulate-virtualized-code/SKILL.md): putting recreations of
virtualized functions into an IDA database as real code, writing a `--coverage` run into it, and checking that nothing
is left with an automatic name. They need IDA with the Hex-Rays decompiler and IDAPython, and run headless with `idat`.

Set `$idat` to the `idat.exe` in your IDA folder and run a script like this. Its arguments are in `idc.ARGV`. **idat saves
the database when it exits**, so always work on a copy:

```powershell
$idat = '<your IDA folder>\idat.exe'
& $idat -A "-S`"script.py`" `"arg1`" `"arg2`"" copy.i64
```

| Script | What it does |
| --- | --- |
| `probe_bytecode.py <out.json> <name regex>` | Lists the functions whose names match (for example the VMProtect stubs) with every call site and the return address after it, to find which protected roots ran |
| `build_rc.ps1 -Src x.c -Out <folder> -Arch x86\|x64 -Base 0x... [-Libs ...] [-Defs x.def] [-Extra /GF]` | Builds the recreation as a DLL with MSVC: no C runtime, `/Od`, a PDB, a fixed base. A `.def` file becomes an import library (for `ntoskrnl.exe` and other kernel modules) |
| `inject_recreated.py <dll> <log> <map.json>` | Adds the DLL's sections as `rc.*` segments at their fixed addresses, names and types the import slots, loads the PDB (prototypes, local names), names each export, puts a RECREATED banner on it and, from `map.json` (`{"WinMain_recreated": {"stub": "0x401000", "note": "runs A, B"}}`), a pointer on the protected original |
| `show_funcs.py <out.c> <name,name \| re:regex>` | Decompiles functions and writes their pseudocode |
| `list_funcs.py <out.txt>` | Every function start in the image's code sections as `<RVA> <name>` lines, for `--coverage <file>`. `--coverage auto` needs no list, but does not know your names |
| `apply_coverage.py <coverage.txt> <calls.txt> <log> dry\|apply [steps.json]` | Writes a `--coverage` result (EXE, DLL or driver) into the function comments: `COVERAGE: RAN ...` with the call-log line and, for a driver, the step, or `COVERAGE: NOT RUN ...`. Logs contradictions with earlier comments. `steps.json` maps steps to the recreation that holds their work |
| `audit_names.py <export.c> ...` | Counts automatic names in a pseudocode export: `sub_`, `nullsub_`, `vN`, `aN`, automatic data names, `MEMORY[`, calls into `vmp_` stubs, goto labels |

## A recreation, in short

```c
#include <windows.h>
static void NOT_SEEN(const char *what) { (void)what; }   // marks a path no run reached; stays visible in Hex-Rays

__declspec(dllexport) DWORD WINAPI window_thread_recreated(void *unused)
{
    HWND dialog = CreateDialogParamW(NULL, MAKEINTRESOURCEW(101), NULL, (DLGPROC)0x401100, 0);
    MSG msg;
    while (GetMessageW(&msg, dialog, 0, 0)) {
        if (!IsDialogMessageW(dialog, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        else NOT_SEEN("IsDialogMessageW returned non-zero");
    }
    NOT_SEEN("the code after the loop");
    return 0;
}
```

```powershell
.\build_rc.ps1 -Src rc.c -Out bin -Arch x86 -Base 0x10000000 -Libs kernel32.lib,user32.lib -Extra /GF
Copy-Item db.i64 work.i64
& $idat -A "-S`"inject_recreated.py`" `"bin\rc.dll`" `"inject.log`" `"map.json`"" work.i64
```

Hex-Rays then shows `window_thread_recreated` with its real prototype, API names and local names, under a banner that
says it is a recreation and not the original code.

## Things that went wrong before (and the fixes in these scripts)

* Import slots that still hold the linker's hint/name address make Hex-Rays print `MEMORY[0x22D2](...)`: the injector
  clears them and puts them in a writable `rc.idata` segment.
* IDA's PDB plugin needs the DLL's path, not the PDB's. Given the PDB, it loads nothing and still reports success.
* A kernel database must get only the kernel type libraries (ntddk/ntapi), or types such as `PIRP` become `PVOID`.
* Without `/GF`, MSVC puts string literals into writable data and Hex-Rays shows names instead of the text.
* When a function has a regular and a repeatable comment, Hex-Rays prints only the regular one: keep one comment.
* Decompiling every function of a large database in one long session once left a broken database (dozens of functions
  failed, offsets became numbers). Change one thing at a time on a copy and check the export after each step.
