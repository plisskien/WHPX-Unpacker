"""Compare several --run-original runs of one program: did the last input uncover anything new?

    python compare_runs.py run1 run2 [run3 ...]      folders given with --out, oldest first
    python compare_runs.py runs                      one folder that holds the run folders, sorted by time

It reads the text files the tool wrote (<name>_result.txt, _calls.txt, _needs.txt, _coverage.txt) and prints:
the inputs of each run and what each one added, the first place where the last run took another way than the run before
it, the needs that are solved or new, and the branches that are still open in every run. The first line is the verdict.
Give every run its own --out folder and add --coverage auto, or there is little to compare.
"""
import argparse
import re
import shlex
import sys
from pathlib import Path

# Housekeeping of the C runtime, the same idea as `is_noise` in src/coverage.rs. It depends on the environment and the time,
# so two runs that do the same differ here.
NOISE = re.compile(r"CriticalSection|Heap|LastError|Tls|Fls|Pointer|ProcessorFeature|GetCurrent|GetStringType|LCMapString|ByteToWide|"
                   r"WideCharToMulti|GetCPInfo|GetACP|GetOEMCP|IsValidCodePage|GetModuleHandle|StdHandle|GetFileType|FlushFileBuffers|"
                   r"EnvironmentStrings|GetStartupInfo|SListHead|FunctionEntry|FunctionTable|CaptureContext|PerformanceCounter|Tick|"
                   r"SystemTime|SRWLock|GetProcAddress|LocaleInfo|ConditionVariable|InitOnce|Console|GetModuleFileName|LoadLibraryEx|"
                   r"WriteFile|SetFilePointer|FreeLibrary|TerminateProcess|IsDebuggerPresent|ExceptionFilter|VirtualProtect|VirtualQuery|\\.dll\\+0x|^code in the protector$")
OUTPUT_ONLY = {"--out", "--timeout", "--total-timeout", "--smbios", "--target", "--coverage"}


class Run:
    """The files of one run folder."""

    def __init__(self, folder, name=None):
        self.folder = Path(folder)
        found = sorted(self.folder.glob(f"{name or '*'}_result.txt"))
        if not found:
            raise SystemExit(f"{folder}: no {name or '<name>'}_result.txt, so no run ended here")
        if len(found) > 1:
            raise SystemExit(f"{folder}: several programs ({', '.join(f.name for f in found)}), choose one with --name")
        self.name = found[0].name[:-len("_result.txt")]
        self.time = found[0].stat().st_mtime
        result = dict(l.split("=", 1) for l in self.text("result").splitlines() if "=" in l)
        self.reason = result.get("reason", "")
        self.options = options(result.get("command", ""))
        self.calls = self.read_calls()
        self.main_calls = [c for c in self.calls if not NOISE.search(c[1])]
        self.needs, self.tries, self.exit = self.read_needs()
        self.protected = self.read_protected()
        self.read_coverage()

    def text(self, kind):
        try:
            return (self.folder / f"{self.name}_{kind}.txt").read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return ""

    def read_calls(self):
        """[(line, name, return address, texts among the arguments, result)] in the order the calls were made."""
        out, waiting = [], {}
        for n, l in enumerate(self.text("calls").splitlines(), 1):
            c = l.split("\t")
            if len(c) < 4:
                continue
            if c[0] == "call":
                waiting.setdefault((c[1], c[2]), []).append(len(out))
                out.append([n, c[2], c[1], tuple(re.findall(r'"((?:[^"\\]|\\.)*)"', c[3])), "no return"])
            elif c[0] == "ret" and waiting.get((c[1], c[2])):
                error = c[5] if len(c) > 5 else ""
                out[waiting[(c[1], c[2])].pop()][4] = (c[3].split(" ")[0] + " " + error).strip()
        return out

    def read_needs(self):
        needs, tries, code, part = {}, [], "", ""
        for l in self.text("needs").splitlines():
            if l.startswith("== "):
                part = l
            elif l.startswith("exit code "):
                code = l[10:]
            elif part.startswith("== Asked for") and l and not l.startswith((" ", "nothing")):
                needs[re.sub(r"\s+", " ", l)] = []
            elif l.strip().startswith("try: "):
                t = l.strip()[5:]
                tries.append(t)
                if part.startswith("== Asked for") and needs:
                    needs[list(needs)[-1]].append(t)
        return needs, tries, code

    def read_protected(self):
        """The parts of the needs report about functions that are bytecode, and about compares: {title: lines}."""
        out, part = {}, None
        for l in self.text("needs").splitlines():
            if l.startswith("== "):
                part = l if l.startswith(("== Protected functions", "== Input that readable code")) else None
            elif part and l:
                out.setdefault(part, []).append(l)
        return out

    def read_coverage(self):
        self.blocks, self.all_blocks, self.functions, self.open, missed = set(), set(), {}, [], []
        for l in self.text("coverage").splitlines():
            c = l.split("\t")
            if c[0] == "ran":
                self.functions[c[1]] = c[2]
            elif c[0] == "block":
                self.all_blocks.add(c[1])
                if c[3] == "ran":
                    self.blocks.add(c[1])
            elif c[0] == "not run":
                missed.append(c[1])
            elif c[0] == "open" and len(c) >= 9:
                c[7] = ", ".join(n for n in c[7].split(", ") if n and not NOISE.search(n))
                self.open.append({"at": c[1], "function": c[2], "unseen": c[3].split(" ")[0], "side": c[3].split(" ", 1)[1], "test": c[4],
                                  "after": c[5], "blocks": c[6], "calls": c[7], "texts": c[8], "near": c[9] if len(c) > 9 else ""})

        self.unit = "blocks"
        if not self.all_blocks and self.functions:  # a driver: only functions are counted
            self.unit, self.blocks, self.all_blocks = "functions", set(self.functions), set(self.functions) | set(missed)

    def signature(self):
        """Every different call: function, place, and its texts."""
        return {(c[1], c[2], c[3]) for c in self.main_calls}


def options(command):
    """The options of a run as (name, value), without those that change nothing for the program."""
    try:
        # backslashes belong to Windows paths, only \\" is an escape
        words = shlex.split(command.replace("\\", "\\\\").replace('\\\\"', '\\"'))
    except ValueError:
        words = command.split()
    out = []
    for w in words:
        if w.startswith("--") and (not out or out[-1][0] != "--command-line" or out[-1][1]):
            name, _, value = w.partition("=")
            out.append([name, value])
        elif out:
            out[-1][1] = (out[-1][1] + " " + w).strip()
    return [tuple(o) for o in out if o[0] not in OUTPUT_ONLY]


def shown(o):
    return " ".join(x if x == o[0] or not re.search(r"\s", x) else f'"{x}"' for x in o if x) if o[0] != "--command-line" else f'--command-line="{o[1]}"'


def kind_of(result):
    """A result without what changes from run to run: 0, -1 and small numbers stay, addresses do not."""
    value = result.split(" ")[0]
    try:
        v = int(value, 16)
    except ValueError:
        return result
    return result if v < 0x10000 or v in (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF) else "a value" + result[len(value):]


def split(a, b):
    """Number of the first call that is another one, or that gave another result, among `main_calls`."""
    a, b = a.main_calls, b.main_calls
    for n, (x, y) in enumerate(zip(a, b)):
        if x[1:4] != y[1:4] or kind_of(x[4]) != kind_of(y[4]):
            return n
    return None if len(a) == len(b) else min(len(a), len(b))


def line(run, n):
    if n >= len(run.main_calls):
        return "(no more calls)"
    c = run.main_calls[n]
    return f"line {c[0]}  {c[1]}({', '.join(chr(34) + t[:80] + chr(34) for t in c[3])}) = {c[4]}, from {c[2]}"


def gains(runs):
    """For each run: blocks, needs and calls that no run before it had."""
    blocks, needs, calls, out = set(), set(), set(), []
    for r in runs:
        s = r.signature()
        out.append((r.blocks - blocks, [n for n in r.needs if n not in needs], s - calls))
        blocks |= r.blocks
        needs |= set(r.needs)
        calls |= s
    return out


def still_open(runs):
    """Open branches of all runs whose other side ran in none of them, the most promising first."""
    ran = set().union(*(r.blocks for r in runs))
    out, seen = [], set()
    for r in reversed(runs):
        for b in r.open:
            if b["unseen"] not in ran and (b["at"], b["unseen"]) not in seen:
                seen.add((b["at"], b["unseen"]))
                out.append(b)
    return out


def verdict(runs):
    """(word, sentence) about the last run."""
    last, before = runs[-1], runs[:-1]
    if not before:
        return "FIRST RUN", "nothing to compare with yet"
    for n, r in enumerate(before, 1):
        if r.options and sorted(r.options) == sorted(last.options):
            same = split(r, last)
            return ("SAME INPUT", f"run {n} had the same options" + (" and did the same. Change an input" if same is None else ", but the program went another way: something in it is random or depends on time"))
    blocks, needs, calls = gains(runs)[-1]
    if blocks or needs:
        return "PROGRESS", f"{len(blocks)} {last.unit} ran for the first time, {len(needs)} needs are new"
    if "exception" in last.reason and "exception" not in before[-1].reason:
        return "WORSE", "the program now ends with an exception and nothing new ran. Take the last input back"
    if calls:
        return "LITTLE", f"no new code, but {len(calls)} calls that were not seen before (other texts or places)"
    return "NOTHING NEW", "do not give this input again. Take another open branch"


def report(runs, top=15):
    out = []
    word, why = verdict(runs)
    out.append(f"{word}: {why}")
    base = runs[0].options
    out.append("\n== Runs")
    for n, (r, (blocks, needs, calls)) in enumerate(zip(runs, gains(runs)), 1):
        added = [shown(o) for o in r.options if o not in base]
        gone = [shown(o) for o in base if o not in r.options]
        out.append(f"{n:>2}. {r.folder.name}: {len(r.blocks)} {r.unit} ran, {len(blocks)} new; {len(calls)} new calls; "
                   f"{r.reason}{', exit code ' + r.exit if r.exit else ''}")
        if n > 1:
            out.extend(f"      with {a}" for a in added)
            out.extend(f"      without {g}" for g in gone)
    if runs[-1].all_blocks:
        ran = set().union(*(r.blocks for r in runs))
        every = set().union(*(r.all_blocks for r in runs))
        out.append(f"All runs together: {len(ran)} of {len(every)} {runs[-1].unit}")
    else:
        out.append("No coverage in the last run. Add --coverage auto: without it, only the calls can be compared")
    if len(runs) > 1:
        a, b = runs[-2], runs[-1]
        n = split(a, b)
        out.append("\n== Where the last run took another way than the one before it")
        if n is None:
            out.append("nowhere: the same calls with the same results")
        else:
            if n:
                out.append(f"both     {line(b, n - 1)}")
            out.append(f"before   {line(a, n)}")
            out.append(f"now      {line(b, n)}")
        out.append("\n== Needs")
        out.extend(f"solved   {x}" for x in a.needs if x not in b.needs)
        for x in b.needs:
            out.append(f"{'open ' if x in a.needs else 'NEW  '}    {x}")
            out.extend(f"           try: {t}" for t in b.needs[x])
        names = [f"{v} ({k})" for k, v in b.functions.items() if not any(k in r.functions for r in runs[:-1])]
        if names:
            out.append(f"\n== Functions that ran for the first time ({len(names)})")
            out.append(", ".join(names[:40]) + (" ..." if len(names) > 40 else ""))
    good = [b for b in still_open(runs) if b["calls"] or b["texts"] or b["near"]]
    out.append(f"\n== Branches that no run has taken ({len(good)} with calls or texts, the first {min(top, len(good))})")
    for b in good[:top]:
        out.append(f"+{b['at'][2:]} in {b['function']}: {b['test']}{'   after ' + b['after'] if b['after'] else ''}, {b['side']} {b['unseen']}, {b['blocks']} blocks behind it")
        for k, label in (("near", "texts right before"), ("calls", "calls"), ("texts", "texts")):
            if b[k]:
                out.append(f"      {label}: {b[k][:200]}")
    return "\n".join(out)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("folders", nargs="+")
    p.add_argument("--name", help="program name, if a folder holds the output of several")
    p.add_argument("--top", type=int, default=15, help="number of open branches to show")
    a = p.parse_args()
    folders = [Path(f) for f in a.folders]
    if len(folders) == 1 and not list(folders[0].glob("*_result.txt")):
        folders = [f for f in folders[0].iterdir() if f.is_dir() and list(f.glob(f"{a.name or '*'}_result.txt"))]
        runs = sorted((Run(f, a.name) for f in folders), key=lambda r: r.time)
    else:
        runs = [Run(f, a.name) for f in folders]
    if not runs:
        raise SystemExit("no runs found")
    if len({r.name for r in runs}) > 1:
        raise SystemExit("these are runs of different programs: " + ", ".join(sorted({r.name for r in runs})) + ". Choose one with --name")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(report(runs, a.top))


if __name__ == "__main__":
    main()
