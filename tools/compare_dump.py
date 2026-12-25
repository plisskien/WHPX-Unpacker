"""Compare a dump with the original, unprotected program. Reads both files as data and never runs them.

    python compare_dump.py reference.exe packed_unpacked_0x140000000.bin

For every section of the reference it prints how many bytes differ in the dump, and where the differences are.
In the dump the file offset is the same as the RVA. In the reference the section table gives the file offset.
"""
import struct
import sys

if len(sys.argv) != 3:
    sys.exit(__doc__)
ref, dump = (open(p, "rb").read() for p in sys.argv[1:])
if ref[:2] != b"MZ":
    sys.exit("the reference is not a PE file")

pe = struct.unpack_from("<I", ref, 0x3C)[0]
count, opt_size = struct.unpack_from("<H", ref, pe + 6)[0], struct.unpack_from("<H", ref, pe + 20)[0]
print(f"entry point of the reference: RVA {struct.unpack_from('<I', ref, pe + 40)[0]:#x}")

for i in range(count):
    head = pe + 24 + opt_size + 40 * i
    name = ref[head:head + 8].rstrip(b"\0").decode("latin-1")
    vsize, rva, raw_size, raw = struct.unpack_from("<4I", ref, head + 8)
    size = min(vsize, raw_size)
    a, b = ref[raw:raw + size], dump[rva:rva + size]
    if len(b) < size:
        print(f"{name:10} the dump ends before this section")
        continue
    diff = [n for n in range(size) if a[n] != b[n]]
    runs = []
    for n in diff:
        if runs and n - runs[-1][1] <= 8:
            runs[-1][1] = n
        else:
            runs.append([n, n])
    print(f"{name:10} {len(diff):>7} of {size} bytes differ, in {len(runs)} places")
    for start, end in runs[:5]:
        print(f"             RVA {rva + start:#x}, {end - start + 1} bytes")
