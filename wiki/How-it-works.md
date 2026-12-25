# How it works

Protectors do two different things, and only one of them is solved by a dump.

| | Packing | Virtualization |
| --- | --- | --- |
| What happens | The real code is encrypted on disk and decrypted in memory at start | Chosen functions are turned into bytecode for the protector's own VM |
| After the dump | Normal x64 code | Still bytecode |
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

The original program never gets to run, because the tool stops before its first instruction.

## What leaves the guest

Your sample runs only inside the guest. System calls are answered by the tool. Files the sample tries to create or write
do not reach your disk, and there is no network. A hypervisor is still not a guarantee, so use a separate analysis
machine for real malware.

## Why there are templates

**All four templates run the same code today.** They differ only in how they recognise a version. In a cross test every
template unpacked all 8 packed test files. They are separate so that a version that needs special handling can get it
without breaking the others. It also means that if one template fails on your file, the others will probably fail too.

## Source code

| Path | What it is |
| --- | --- |
| `src/bypasses` | The templates, the detection and the guest loader |
| `src/template.rs` | The interface of a template |
| `src/runner.rs` | Auto mode, tries the templates one after another |
| `src/main.rs` | Options, guest set-up, main loop and dump |
| `src/handlers` | Answers to system calls and CPUID |
| `src/guest_exception.rs` | Gives CPU exceptions to the program like Windows does |
| `src/hypervisor` | Memory, CPU and segments of the guest |
| `src/shadow` | The copy of the `notepad.exe` process |
| `tools/compare_dump.py` | Compares a dump with the original program |
