"""Look at a program without running it: sections, entry point, imports, resources, data behind the end, hidden programs.

    python check_file.py packed.exe [more.exe ...]
    python check_file.py packed.exe --original original.exe      only what is different from the original

With --original it answers the question "did the protector only protect this file, or is there something else in it?".
Lines that start with "!!" need a look. It only reads the files. No line with "!!" does not prove that a file is clean:
packed code cannot be read this way. A run in the guest shows more, see --run-original.
"""
import argparse
import collections
import hashlib
import math
import re
import struct
import sys
from pathlib import Path

DIRS = "export import resource exception certificate reloc debug arch globalptr tls loadconfig boundimport iat delayimport clr".split()
# functions that a protector does not need, but an added downloader or injector does
NOTABLE = re.compile(
    rb"URLDownloadToFile|WinExec|ShellExecute(?:Ex)?[AW]|CreateRemoteThread|WriteProcessMemory|VirtualAllocEx|InternetOpen(?:Url)?[AW]|WinHttpOpen|"
    rb"SetWindowsHookEx[AW]|NtUnmapViewOfSection|CreateProcess[AW]|RegSetValueEx[AW]|CreateService[AW]|QueueUserAPC|GetAsyncKeyState")
COMMAND = re.compile(rb"(?i)powershell[ -~]{0,50}|cmd(?:\.exe)? /c[ -~]{0,50}|https?://[!-~]{4,80}|schtasks[ -~]{0,40}|\\CurrentVersion\\Run\b")


def entropy(b):
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in collections.Counter(b).values()) if n else 0.0


class Pe:
    def __init__(self, data):
        b = self.b = data
        self.head = struct.unpack_from("<I", b, 0x3C)[0] if b[:2] == b"MZ" and len(b) > 0x40 else 0
        if not self.head or b[self.head:self.head + 4] != b"PE\0\0":
            raise ValueError("not a PE file")
        self.machine, count, self.stamp, _, _, size, self.flags = struct.unpack_from("<HHIIIHH", b, self.head + 4)
        o = self.head + 24
        self.wide = struct.unpack_from("<H", b, o)[0] == 0x20B
        self.entry = struct.unpack_from("<I", b, o + 16)[0]
        self.base = struct.unpack_from("<Q" if self.wide else "<I", b, o + (24 if self.wide else 28))[0]
        d = o + (112 if self.wide else 96)
        n = min(16, struct.unpack_from("<I", b, d - 4)[0])
        self.dirs = [struct.unpack_from("<II", b, d + 8 * i) for i in range(n)] + [(0, 0)] * (16 - n)
        self.sections = []  # name, rva, virtual size, file offset, file size, flags
        for i in range(count):
            q = o + size + 40 * i
            vs, va, rs, ro = struct.unpack_from("<IIII", b, q + 8)
            self.sections.append((b[q:q + 8].rstrip(b"\0").decode("latin1"), va, vs, ro, rs, struct.unpack_from("<I", b, q + 36)[0]))

    def section(self, rva):
        return next((s for s in self.sections if s[1] <= rva < s[1] + max(s[2], s[4])), None)

    def off(self, rva):
        s = self.section(rva)
        return s[3] + rva - s[1] if s and rva - s[1] < s[4] else None

    def text(self, rva):
        at = self.off(rva)
        return self.b[at:self.b.index(b"\0", at)].decode("latin1") if at is not None else "?"

    def imports(self):
        out, at = {}, self.off(self.dirs[1][0]) if self.dirs[1][0] else None
        step, high = (8, 1 << 63) if self.wide else (4, 1 << 31)
        while at is not None and at + 20 <= len(self.b):
            ilt, _, _, name, iat = struct.unpack_from("<IIIII", self.b, at)
            at += 20
            if not name:
                break
            t, names = self.off(ilt or iat), []
            while t is not None and t + step <= len(self.b):
                v = int.from_bytes(self.b[t:t + step], "little")
                t += step
                if not v:
                    break
                names.append(f"#{v & 0xFFFF}" if v & high else self.text((v & 0x7FFFFFFF) + 2))
            out.setdefault(self.text(name).lower(), []).extend(names)
        return out

    def behind(self):
        """Data behind the last section, without the signature."""
        end = max([s[3] + s[4] for s in self.sections if s[4]] or [0])
        return max(0, len(self.b) - end - (self.dirs[4][1] if self.dirs[4][0] else 0))

    def hidden_programs(self):
        out, at = [], self.b.find(b"MZ", 2)
        while at >= 0:
            if at + 0x40 <= len(self.b):
                p = at + struct.unpack_from("<I", self.b, at + 0x3C)[0]
                if p < at + 0x1000 and self.b[p:p + 4] == b"PE\0\0":
                    out.append(at)
            at = self.b.find(b"MZ", at + 2)
        return out


def look(path, ref):
    data = path.read_bytes()
    print(f"\n== {path.name}  {len(data):,} bytes  sha256 {hashlib.sha256(data).hexdigest()}")
    try:
        p = Pe(data)
    except ValueError as e:
        print("  ", e)
        return
    kind = {0x14C: "32-bit", 0x8664: "64-bit", 0xAA64: "ARM64"}.get(p.machine, hex(p.machine))
    where = p.section(p.entry)
    print(f"   {kind} {'DLL' if p.flags & 0x2000 else 'program'}, entry point RVA {p.entry:#x} in {where[0] if where else 'no section'}")
    known = {s[0]: s for s in ref.sections} if ref else {}
    for s in p.sections:
        raw = data[s[3]:s[3] + s[4]]
        note = ""
        if ref and s[0] in known and known[s[0]][1] == s[1]:
            k = known[s[0]]
            old = ref.b[k[3]:k[3] + min(k[2], k[4])]
            note = "same place as in the original, " + ("the same bytes" if raw[:len(old)] == old else "empty in the file" if not raw else "other bytes (packed)")
        elif ref:
            note = "new"
        flags = "".join(c for c, bit in (("R", 30), ("W", 31), ("X", 29)) if s[5] >> bit & 1)
        print(f"   section {s[0] or '(no name)':<10} rva {s[1]:<#10x} size {s[2]:<#10x} in file {s[4]:<#10x} {flags:<3} entropy {entropy(raw):.1f}  {note}")
    bad = []
    mine, theirs = p.imports(), ref.imports() if ref else {}
    for dll, names in mine.items():
        new = [n for n in names if n not in theirs.get(dll, [])]
        if not ref:
            print(f"   imports {dll}: {', '.join(names[:12])}{' ...' if len(names) > 12 else ''}")
        elif new:
            print(f"   new import {dll}: {', '.join(new[:25])}")
    for name, (rva, size) in zip(DIRS, p.dirs):
        if ref and rva and name in ("export", "resource", "tls", "clr") and not ref.dirs[DIRS.index(name)][0]:
            print(f"   new directory: {name}, {size:#x} bytes in {(p.section(rva) or ('no section',))[0]}")
    if p.behind():
        bad.append(f"{p.behind():,} bytes behind the end of the last section, entropy {entropy(data[-p.behind():]):.1f}")
    if where is None:
        bad.append("the entry point lies in no section")
    for at in p.hidden_programs():
        bad.append(f"another program at file offset {at:#x}")
    old = ref.b if ref else b""
    found = {m.decode("latin1") for m in NOTABLE.findall(data)} - {m.decode("latin1") for m in NOTABLE.findall(old)}
    flat = data.replace(b"\0", b"")
    found |= {m.decode("latin1") for x in (data, flat) for m in COMMAND.findall(x)} - {m.decode("latin1") for x in (old, old.replace(b"\0", b"")) for m in COMMAND.findall(x)}
    for f in sorted(found)[:15]:
        bad.append(f"readable text{' that the original does not have' if ref else ''}: {f}")
    print("\n".join("!! " + x for x in bad) or "   nothing that needs a look")


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("files", nargs="+", type=Path)
    a.add_argument("--original", type=Path, help="the same program before it was protected")
    a = a.parse_args()
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ref = Pe(a.original.read_bytes()) if a.original else None
    for f in a.files:
        look(f, ref)


if __name__ == "__main__":
    main()
