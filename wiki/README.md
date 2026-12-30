# Wiki

[Project page](../README.md) · [Guide for AI agents](../AGENTS.md)

## Pages

| Page | What is in it |
| --- | --- |
| [Usage](Usage.md) | Every option, every output file, examples |
| [How it works](How-it-works.md) | The guest, the checks, how the entry point is caught, the source code |
| [After the dump](After-the-dump.md) | What to do with the result |
| [Tested protectors](Tested-protectors.md) | Every protector version and setting that was tested, three real files, the blind test |
| [Tests and limits](Tests-and-limits.md) | Exact test results and everything the tool cannot do |
| [Write a template with AI](Write-a-template-with-AI.md) | Add a protector version, step by step |
| [Contributing](Contributing.md) | Send test files or a template |
| [IDA tools](../tools/ida/README.md) | Scripts for recreated functions, coverage and the name audit |
| [The full method](../skills/emulate-virtualized-code/SKILL.md) | From the dump to a readable IDA database, for people and AI agents |

## I want to ...

| Goal | Go to |
| --- | --- |
| unpack a file | [Usage, Examples](Usage.md#examples) |
| know if my protector version was tested | [Tested protectors](Tested-protectors.md) |
| know if the dump is good | [Usage, Read the output](Usage.md#read-the-output) |
| see what a program does behind its entry point | [Usage, Let the program run on](Usage.md#let-the-program-run-on) |
| reach code that did not run | [Usage, Uncover more paths](Usage.md#uncover-more-paths) |
| see where a program connects, without real traffic | [Usage, The network](Usage.md#the-network) |
| analyse a kernel driver | [Usage, Examples](Usage.md#examples) and [Kernel drivers](Tests-and-limits.md#kernel-drivers) |
| find out why a file does not unpack | [Usage, Find out why a run fails](Usage.md#find-out-why-a-run-fails) and [Limits](Tests-and-limits.md#limits) |
| read virtualized functions | [After the dump](After-the-dump.md) and [the full method](../skills/emulate-virtualized-code/SKILL.md) |
