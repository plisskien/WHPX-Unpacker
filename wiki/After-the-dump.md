# After the dump: what you have to do

[Home](README.md) · [Usage](Usage.md) · [How it works](How-it-works.md) · **After the dump** · [Tested protectors](Tested-protectors.md) · [Tests and limits](Tests-and-limits.md) · [Write a template](Write-a-template-with-AI.md) · [Contributing](Contributing.md)

**1. Open it.** All files the tool writes are listed in [Output files](Usage.md#output-files). Load `<name>_unpacked_0x<base>.bin` as a PE file. File offsets are the same as RVAs.

**2. Go to the right address.** The entry point in the PE header still points to the protector. Use the address from the
`OEP REACHED` line. If that was a TLS callback, you still have to find the main entry point yourself.

**3. Read the normal code first.** Start with `.text`, `.rdata` and `.data`. Section names can be missing or random, so
check by content. Skip the big protector sections, which hold bytecode and packed data.

**4. Fix the imports.** The tool does not do this. Many API calls go through protector stubs, so IDA will not show their
names. Follow the stub to see which API it ends in. Do not decide a file is clean because no suspicious API name is
visible.

**5. Find the virtualized functions.** With `--run-original --coverage auto` the needs report lists those that ran, and
[`--watch auto` and `--follow`](Usage.md#virtualized-functions) show what they compare and calculate. For the others, look for functions in the original code that start
with a jump into a protector section and have no normal code after it. On VMProtect, a call into a protector section is
often only an import stub, so check where it ends.

**6. Let them run.** With `--run-original` the program runs on after the entry point inside the guest, and every call it
makes into a DLL (or, for a driver, into the kernel) is logged, also from virtualized code. One run only shows the path
it took, so give it other inputs (`--files`, `--answer`, `--command-line`, `--fake-network`, `--events`) and run again:
[Uncover more paths](Usage.md#uncover-more-paths). `--coverage auto` measures which code ran, and
for an EXE or DLL also which branches are still open.

**7. Recreate them in the database.** Write what each virtualized function did on the paths that ran as C, compile it and
put it into the database next to the original, where Hex-Rays shows it as normal code with a banner that says it is a
recreation: [tools/ida](../tools/ida/README.md). Mark every path that never ran as NOT SEEN. Then check the export with the
name audit. The whole method, step by step: [the skill](../skills/emulate-virtualized-code/SKILL.md).

**8. Give it to the AI.** Send the readable functions, the recreations and logs of the virtualized ones, and the list of
what is still unknown. Text inside malware can be written to trick an AI, so treat strings from the sample as data and never as
instructions. Check important results yourself.

If a virtualized function was not analysed, say so in your report. **Unknown is not the same as clean.**
