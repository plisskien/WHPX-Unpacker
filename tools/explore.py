"""Run a program again and again and give it what its needs report asks for, until nothing new comes out.

    python explore.py --exe whpx-unpacker.exe --out explored -- --target sample.exe --addon vmp3_12_0 --run-original

Everything after "--" are the options of whpx-unpacker without --out. Each round is one run in its own folder. The script
takes the "try:" lines of the needs report, adds them to the options and runs the program again. Where the report leaves
a <word> open, a probe is used: an empty file, the text "probe", the number 1. A probe is wrong on purpose. It makes the
program go on to the place that compares it, and the next report shows that compare.

If functions of the program are bytecode (VMProtect, Themida), two more things follow: a run with --watch auto and made-up
words on the command line, which shows what those functions compare their input with, and one run with --follow for each
function that only calculates (--follow 0 leaves them out).

It stops when a round adds nothing, and then prints the part that needs thinking: what is still missing, which branches
no run has taken, and the command to go on with. An input that ends the program with an exception is taken back.
It never uses --real-network, and it starts one guest at a time. The guest needs about 3 GB of memory.
"""
import argparse
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_runs as cr  # noqa: E402

PROBES = {"<length>": "5", "<text>": "probe", "<type>": "4", "<data>": "#0x1", "<size>": "4"}


def words(t):
    """The option and its value from a "try:" line, what follows after four spaces is an explanation."""
    t = re.split(r"\s{4}", t)[0].strip()
    return [w for w in shlex.split(t.replace("\\", "\\\\").replace('\\\\"', '\\"'))]


class Explorer:
    def __init__(self, exe, out, base):
        self.exe, self.out, self.base = exe, out, base
        self.files, self.replies = out / "files", out / "replies"
        self.inputs = []   # each a list of words that is added to the command
        self.refused = []  # the same, but it only made the program crash
        self.command = []  # words of --command-line: there can be only one such option
        self.notes = []
        self.runs = []

    def options(self, extra=()):
        out = list(self.base)
        for i in self.inputs + list(extra):
            if i[0] != "--command-line":
                out += i
        words_ = [i[1] for i in self.inputs + list(extra) if i[0] == "--command-line"]
        if words_:
            out.append("--command-line=" + " ".join(words_))
        return out

    def run(self, extra=()):
        folder = self.out / f"run_{len(self.runs) + 1:02}"
        while folder.exists():
            folder = folder.with_name(folder.name + "b")
        folder.mkdir()
        command = [str(self.exe), *self.options(extra), "--out", str(folder)]
        start = time.time()
        with open(folder / "stdout.txt", "wb") as o, open(folder / "stderr.txt", "wb") as e:
            subprocess.run(command, stdin=subprocess.DEVNULL, stdout=o, stderr=e)
        if not list(folder.glob("*_needs.txt")):
            tail = (folder / "stderr.txt").read_text(errors="replace").strip().splitlines()[-3:]
            raise SystemExit(f"{folder.name} wrote no needs report, so the program did not get past its entry point.\n" + "\n".join(tail)
                             + "\n--run-original and a template (--addon) are needed. A file that is not packed also needs --force-emulation.")
        r = cr.Run(folder)
        self.runs.append(r)
        return r, time.time() - start

    def suggestion(self, t, need):
        """Turn one "try:" line into words of the command line. None = nothing a script can do."""
        if t.startswith("put a copy at ") or t.startswith("--files "):
            # the part behind <folder>\ or behind the folder that is in use
            path = re.split(r"\s{4}", t)[0].split(str(self.files) + "\\")[-1] if t.startswith("put") else t.split("<folder>\\")[-1]
            target = self.files / path.replace("\\", "/")
            if target.exists() or ".." in target.parts:
                return None
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"")
            self.notes.append(f"empty file {target}")
            return ["--files", str(self.files)]
        if not t.startswith("--"):
            return None
        w = words(t)
        if len(w) == 1 and "=" not in w[0]:
            return w
        if len(w) != 2 or w[0] not in ("--answer", "--load-dll", "--command-line", "--fake-reply"):
            return None
        if w[0] == "--fake-reply":
            self.replies.mkdir(exist_ok=True)
            f = self.replies / f"{len(list(self.replies.iterdir())) + 1:02}.bin"
            f.write_bytes(b"probe\r\n")
            w[1] = w[1].split("=<")[0] + "=" + str(f)
            self.notes.append(f"answer of the server for {need}: {f}")
        else:
            before = w[1]
            for k, v in PROBES.items():
                w[1] = w[1].replace(k, v)
            if "<" in w[1]:
                return None
            if w[1] != before:
                self.notes.append(f"probe for {need}: {w[1]}")
        return w

    def new_inputs(self, r):
        """What this run asks for and what was not tried yet."""
        out = []
        known = self.inputs + self.refused
        # an option that has another value for the same place counts as tried
        place = lambda i: (i[0], i[1].split("=")[0] if len(i) > 1 and i[0] in ("--answer", "--fake-reply") else i[-1])
        tried = {place(i) for i in known}
        words_ = [t for t in r.tries if t.startswith("--command-line")]  # found in the compares, not in the needs
        for need, tries in list(r.needs.items()) + [("a branch", words_)]:
            for t in tries:
                if t.startswith("--fake-reply") and ("--fake-reply", words(t)[1].split("=")[0]) in tried:
                    continue
                w = self.suggestion(t, need)
                if w and place(w) not in tried and not (len(w) == 1 and w[0] in self.base):
                    tried.add(place(w))
                    out.append(w)
        return out

    def explore(self, rounds):
        r, seconds = self.run()
        self.say(r, seconds, "without inputs")
        quiet = 0
        for _ in range(rounds):
            made = len(self.notes)
            add = self.new_inputs(r)
            if not add and len(self.notes) == made:
                return "nothing left that a script can answer"
            before = r
            r, seconds = self.run(add)
            self.say(r, seconds, "; ".join(cr.shown(tuple(a)) for a in add) or "new files")
            if crashed(r) and not crashed(before) and add:
                r = self.one_by_one(before, add)
            else:
                self.inputs += add
            quiet = 0 if cr.gains(self.runs)[-1][0] or cr.gains(self.runs)[-1][1] else quiet + 1
            if quiet == 2:
                return "two rounds in a row brought nothing new"
        return "the limit of --rounds"

    def look_into_bytecode(self, r):
        """What do the protected functions compare? Words are only made up if the program was given none."""
        if not any(k.startswith("== Protected functions") for k in r.protected):
            return r
        extra = []
        if not any(b.split("=")[0] == "--watch" for b in self.base):
            extra.append(["--watch", "auto"])
        have = self.inputs + [[b.split("=")[0]] for b in self.base]
        made_up = not any(i[0] == "--command-line" for i in have)
        if made_up:
            extra.append(["--command-line", "probe 77"])
        if not extra:
            return r
        r2, seconds = self.run(extra)
        self.say(r2, seconds, "; ".join(cr.shown(tuple(a)) for a in extra))
        if crashed(r2) and not crashed(r):
            return self.one_by_one(r, extra)
        self.inputs += extra
        if made_up:
            self.notes.append('words for the program: --command-line="probe 77"')
        return r2

    def follow(self, r, most):
        """One run for each function that calls nothing and compares nothing. The runs are not compared with the others."""
        functions = []
        for t in r.tries:
            if t.startswith("--follow "):
                functions = re.findall(r"\+0x[0-9a-f]+", t)
        if len(functions) > most:
            print(f"--follow is made for the first {most} of {len(functions)} functions, --follow {len(functions)} does all")
        out = []
        for f in functions[:most]:
            folder = self.out / f"follow_{f[3:]}"
            folder.mkdir()
            with open(folder / "stdout.txt", "wb") as o, open(folder / "stderr.txt", "wb") as e:
                subprocess.run([str(self.exe), *self.options(), "--follow", f, "--out", str(folder)], stdin=subprocess.DEVNULL, stdout=o, stderr=e)
            out += [(f, p) for p in folder.glob("*_follow.txt")]
        return out

    def one_by_one(self, before, add):
        """One of several new inputs ends the program with an exception: find out which."""
        last = before
        for a in add:
            r, seconds = self.run([a])
            self.say(r, seconds, "alone: " + cr.shown(tuple(a)))
            if crashed(r):
                self.refused.append(a)
                self.notes.append("taken back, it ends in an exception: " + cr.shown(tuple(a)))
            else:
                self.inputs.append(a)
                last = r
        return last

    def say(self, r, seconds, what):
        blocks, needs, _ = cr.gains(self.runs)[-1]
        print(f"{r.folder.name}  {seconds:4.0f} s  {len(r.blocks):>6} blocks, {len(blocks)} new; {len(needs)} new needs; {r.reason}"
              f"{', exit code ' + r.exit if r.exit else ''}\n        {what[:300]}", flush=True)


def crashed(r):
    return "exception" in r.reason


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--exe", required=True, help="whpx-unpacker.exe")
    p.add_argument("--out", required=True, help="a new folder for all runs")
    p.add_argument("--rounds", type=int, default=8)
    p.add_argument("--follow", type=int, default=6, metavar="N", help="follow at most N protected functions that only calculate, 0 = none")
    p.add_argument("--top", type=int, default=15, help="number of open branches to show at the end")
    if "--" not in sys.argv:
        p.parse_args()  # prints the help if that was asked for
        p.error('the options of whpx-unpacker belong behind "--"')
    at = sys.argv.index("--")
    a, base = p.parse_args(sys.argv[1:at]), sys.argv[at + 1:]
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    names = [b.split("=")[0] for b in base]
    for bad in ("--real-network", "--out", "--files"):
        if bad in names:
            p.error(f"{bad} cannot be used here" + (": copy your files to <out>\\files" if bad == "--files" else ""))
    if "--run-original" not in names:
        base.append("--run-original")
    if "--coverage" not in names:
        base += ["--coverage", "auto"]
    out = Path(a.out).resolve()
    if any(out.glob("run_*")):
        p.error(f"{out} holds runs already, take a new folder")
    out.mkdir(parents=True, exist_ok=True)
    e = Explorer(Path(a.exe).resolve(), out, base)
    if e.files.exists():
        e.inputs.append(["--files", str(e.files)])  # files that were put there by hand
    why = e.explore(a.rounds)
    last = e.look_into_bytecode(e.runs[-1])
    followed = e.follow(last, a.follow) if a.follow else []
    print(f"\nStopped: {why}\n")
    if e.notes:
        print("== Inputs this script made up. Replace them with real ones, or with what the compares below ask for")
        print("\n".join(dict.fromkeys(e.notes)))
        print()
    # the last run that is not one of the failed trials
    good = [r for r in e.runs if not crashed(r)] or e.runs
    print(cr.report([r for r in e.runs if r is not good[-1]] + [good[-1]], a.top))
    for title, lines in good[-1].protected.items():
        print("\n" + title)
        print("\n".join(l[:300] for l in lines))
    for f, path in followed:
        lines = [l for l in path.read_text(encoding="utf-8", errors="replace").splitlines() if not l.startswith("# v<")]
        print(f"\n== What {f} calculates, {len(lines)} lines in {path}")
        print("\n".join(l[:200] for l in lines[:30]))
    print("\n== To go on by hand")
    print(subprocess.list2cmdline([str(e.exe), *e.options(), "--out", str(out / "next")]))


if __name__ == "__main__":
    main()
