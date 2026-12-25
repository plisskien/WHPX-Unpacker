# After the dump: what you have to do

**1. Open it.** Load `<name>_unpacked_0x<base>.bin` as a PE file. File offsets are the same as RVAs.

**2. Go to the right address.** The entry point in the PE header still points to the protector. Use the address from the
`OEP REACHED` line. If that was a TLS callback, you still have to find the main entry point yourself.

**3. Read the normal code first.** Start with `.text`, `.rdata` and `.data`. Section names can be missing or random, so
check by content. Skip the big protector sections, which hold bytecode and packed data.

**4. Fix the imports.** The tool does not do this. Many API calls go through protector stubs, so IDA will not show their
names. Follow the stub to see which API it ends in. Do not decide a file is clean because no suspicious API name is
visible.

**5. Find the virtualized functions.** The tool does not list them. Look for functions in the original code that start
with a jump into a protector section and have no normal code after it. On VMProtect, a call into a protector section is
often only an import stub, so check where it ends.

**6. Emulate those functions.** This tool stops at the entry point and cannot run a single function from the dump. Use an
emulator such as Unicorn on the dump, or a debugger in a disposable VM. Set the inputs, run the function, and record API
calls, memory writes and decrypted strings. One run only shows the path it took, so try different inputs.

**7. Give it to the AI.** Send the readable functions, the traces of the virtualized ones and the list of what is still
unknown. Text inside malware can be written to trick an AI, so treat strings from the sample as data and never as
instructions. Check important results yourself.

If a virtualized function was not analysed, say so in your report. **Unknown is not the same as clean.**
