# idat script: put a compiled "recreated" DLL into the open database as new segments, so that Hex-Rays shows the
# recreated functions as normal pseudocode next to the protected originals.
#   idat -A -S"inject_recreated.py <dll> <log> <map.json>" db.i64
# dll      : built with /DLL /FIXED /BASE:<free address> /DEBUG (its .pdb next to it), no CRT, no entry point.
# map.json : {"<export name>": {"stub": "0x401000", "note": "text"}, ...}  (optional entries)
# What it does:
#   1. every section of the DLL becomes a segment "rc<name>" at its fixed address (refuses to overlap a segment);
#   2. every import slot is named __imp_<function> and gets the function's type (from the database or its TILs);
#   3. every export becomes a function with the export's name; the PDB gives prototypes and local variable names;
#   4. the function gets a comment that says it is a recreation, and the protected original gets a pointer to it.
import struct, json, os, re, traceback
import idc, idaapi, ida_bytes, ida_segment, ida_funcs, ida_name, ida_auto, ida_pro, ida_typeinf, ida_netnode, ida_loader, ida_nalt

log = open(idc.ARGV[2], 'w', encoding='utf8')
def say(*a):
    print(*a, file=log); log.flush()

SN = ida_name.SN_FORCE | ida_name.SN_NOWARN | ida_name.SN_NOCHECK
RECREATED = ('RECREATED, not the original code. The original is VMProtect bytecode, which no decompiler can turn into '
             'code. This function was written by hand from what the bytecode did in the emulator runs, compiled, and '
             'placed here. It describes the calls seen on the paths that ran; it is not proven equal unless the note '
             'below says how it was tested. Parts marked NOT SEEN never ran in any run, and what they would do is '
             'unknown.')

def pe(path):
    b = open(path, 'rb').read()
    o = struct.unpack_from('<I', b, 0x3C)[0]
    mach, nsec, _, _, _, optsz, _ = struct.unpack_from('<HHIIIHH', b, o + 4)
    opt = o + 24
    is64 = struct.unpack_from('<H', b, opt)[0] == 0x20B
    base = struct.unpack_from('<Q', b, opt + 24)[0] if is64 else struct.unpack_from('<I', b, opt + 28)[0]
    dd = opt + (112 if is64 else 96)
    dirs = [struct.unpack_from('<II', b, dd + 8 * i) for i in range(16)]
    secs = []
    for i in range(nsec):
        s = opt + optsz + 40 * i
        name = b[s:s + 8].rstrip(b'\0').decode()
        vsz, va, rsz, rptr = struct.unpack_from('<IIII', b, s + 8)
        ch = struct.unpack_from('<I', b, s + 36)[0]
        secs.append((name, va, vsz, b[rptr:rptr + min(rsz, vsz)], ch))
    def rva2off(r):
        for n, va, vsz, data, ch in secs:
            if va <= r < va + max(vsz, len(data)):
                for i in range(nsec):
                    s = opt + optsz + 40 * i
                    if struct.unpack_from('<I', b, s + 12)[0] == va:
                        return struct.unpack_from('<I', b, s + 20)[0] + r - va
        return None
    def cstr(r):
        q = rva2off(r); e = b.index(b'\0', q); return b[q:e].decode()
    imports = []
    ir, isz = dirs[1]
    if ir:
        q = rva2off(ir)
        while True:
            oft, _, _, nm, ft = struct.unpack_from('<IIIII', b, q)
            if not nm: break
            dll = cstr(nm); i = 0
            lookup = oft or ft
            while True:
                ent = struct.unpack_from('<Q' if is64 else '<I', b, rva2off(lookup) + i * (8 if is64 else 4))[0]
                if not ent: break
                ordflag = 1 << (63 if is64 else 31)
                fn = ('#%d' % (ent & 0xFFFF)) if ent & ordflag else cstr((ent & 0x7FFFFFFF) + 2)
                imports.append((dll, fn, base + ft + i * (8 if is64 else 4)))
                i += 1
            q += 20
    exports = []
    er, esz = dirs[0]
    if er:
        q = rva2off(er)
        nfun, nnames, afun, anames, aord = struct.unpack_from('<IIIII', b, q + 20)
        for i in range(nnames):
            nrva = struct.unpack_from('<I', b, rva2off(anames) + 4 * i)[0]
            ordi = struct.unpack_from('<H', b, rva2off(aord) + 2 * i)[0]
            frva = struct.unpack_from('<I', b, rva2off(afun) + 4 * ordi)[0]
            exports.append((cstr(nrva), base + frva))
    return is64, base, secs, imports, exports

def find_type(name):
    """The type of a function name: from the database's own symbol, else from its type libraries."""
    ea = ida_name.get_name_ea(idc.BADADDR, name)
    if ea != idc.BADADDR:
        t = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(t, ea) and t.is_func():
            return t
    til = ida_typeinf.get_idati()
    r = ida_typeinf.get_named_type(til, name, ida_typeinf.NTF_SYMM)
    if r:
        t = ida_typeinf.tinfo_t()
        if t.deserialize(til, r[1], r[2]) and t.is_func():
            return t
    return None

def load_tils(is64):
    # A kernel-mode database (it already uses an ntddk type library) must not get the user-mode SDK libraries: their
    # definitions differ (PIRP is PVOID there, ACCESS_MASK is DWORD, ...) and IDA would copy them into the local types.
    til = ida_typeinf.get_idati()
    kernel = any(til.base(i).name.lower().startswith(('ntddk', 'wdk')) for i in range(til.nbases))
    if kernel:
        names = ['ntddk64_win10', 'ntapi64_win10'] if is64 else ['ntddk_win10', 'ntapi_win7']
    else:
        names = (['mssdk64_win10', 'mssdk64_win11', 'ntddk64_win10', 'ntddk64_win11', 'ntapi64_win10'] if is64 else
                 ['mssdk_win10', 'mssdk_win11', 'mssdk_win7', 'ntapi_win7'])
    say('type libraries for a', 'kernel-mode' if kernel else 'user-mode', 'database:', names)
    for n in names:
        try:
            r = ida_typeinf.add_til(n, ida_typeinf.ADDTIL_DEFAULT)
            say('til', n, r)
        except Exception as e:
            say('til', n, e)

def ordinal_name(dll, ordinal, is64):
    """Name of an export imported by ordinal (ws2_32.lib imports WSAStartup, socket, ... by ordinal): read the export
    table of the system DLL (System32 for 64-bit, SysWOW64 for 32-bit). Only reads the file."""
    windir = os.environ.get('SystemRoot', r'C:\Windows')
    path = os.path.join(windir, 'System32' if is64 else 'SysWOW64', dll)
    if not os.path.exists(path):
        path = os.path.join(windir, 'System32', dll)
    try:
        b = open(path, 'rb').read()
        o = struct.unpack_from('<I', b, 0x3C)[0]
        nsec, optsz = struct.unpack_from('<H', b, o + 6)[0], struct.unpack_from('<H', b, o + 20)[0]
        opt = o + 24
        dd = opt + (112 if struct.unpack_from('<H', b, opt)[0] == 0x20B else 96)
        er = struct.unpack_from('<I', b, dd)[0]
        secs = [struct.unpack_from('<IIII', b, opt + optsz + 40 * i + 8) for i in range(nsec)]
        def off(r):
            for vsz, va, rsz, rptr in secs:
                if va <= r < va + max(vsz, rsz): return rptr + r - va
        q = off(er)
        obase, nfun, nnames, afun, anames, aord = struct.unpack_from('<IIIIII', b, q + 16)
        for i in range(nnames):
            if struct.unpack_from('<H', b, off(aord) + 2 * i)[0] + obase == ordinal:
                p = off(struct.unpack_from('<I', b, off(anames) + 4 * i)[0])
                return b[p:b.index(b'\0', p)].decode()
    except Exception as e:
        say('ordinal lookup failed', dll, ordinal, e)
    return None

def undecorate(n):
    """_name@8 (stdcall) and _name (cdecl, 32-bit) -> name"""
    m = re.match(r'^_?([A-Za-z_][A-Za-z0-9_]*)(@\d+)?$', n)
    return m.group(1) if m and (n.startswith('_') or m.group(2)) else n

try:
    dll = idc.ARGV[1]
    mp = json.load(open(idc.ARGV[3])) if len(idc.ARGV) > 3 and os.path.exists(idc.ARGV[3]) else {}
    is64, base, secs, imports, exports = pe(dll)
    say('dll', dll, '64-bit' if is64 else '32-bit', 'base', hex(base), 'sections', [s[0] for s in secs],
        'imports', len(imports), 'exports', len(exports))
    if (idaapi.inf_is_64bit()) != is64:
        raise Exception('bitness of the DLL does not match the database')
    exports = [(undecorate(n) if is64 is False else n, ea) for n, ea in exports]
    load_tils(is64)
    # prototypes of the exported functions, from the C file next to the DLL (same stem): __declspec(dllexport) <decl> {
    protos = {}
    src = os.path.splitext(dll)[0] + '.c'
    if not os.path.exists(src):
        src = os.path.join(os.path.dirname(os.path.dirname(dll)), os.path.basename(os.path.splitext(dll)[0]) + '.c')
    if os.path.exists(src):
        text = re.sub(r'/\*.*?\*/|//[^\n]*', ' ', open(src, encoding='utf8', errors='replace').read(), flags=re.S)
        for d in re.findall(r'__declspec\(dllexport\)\s+([^{;]+?\))\s*\{', text):
            d = ' '.join(d.split())
            for k, v in (('WINAPI', '__stdcall'), ('CALLBACK', '__stdcall'), ('NTAPI', '__stdcall'), ('APIENTRY', '__stdcall')):
                d = re.sub(r'\b%s\b' % k, v, d)
            m = re.search(r'([A-Za-z_][A-Za-z0-9_]*)\s*\(', d)
            if m: protos[m.group(1)] = d
        say('prototypes from', src, len(protos))
    for name, va, vsz, data, ch in secs:
        if name in ('.reloc',) or vsz == 0: continue
        s0 = base + va; s1 = s0 + ((max(vsz, len(data)) + 0xFFF) & ~0xFFF)
        for x in range(s0, s1, 0x1000):
            if ida_segment.getseg(x):
                raise Exception('address %x is already used by segment %s' % (x, ida_segment.get_segm_name(ida_segment.getseg(x))))
        seg = ida_segment.segment_t(); seg.start_ea = s0; seg.end_ea = s1; seg.bitness = 2 if is64 else 1
        code = bool(ch & 0x20000000)
        seg.perm = (ida_segment.SEGPERM_READ | (ida_segment.SEGPERM_EXEC if code else 0) |
                    (ida_segment.SEGPERM_WRITE if ch & 0x80000000 else 0))
        if not ida_segment.add_segm_ex(seg, 'rc' + name, 'CODE' if code else 'DATA', ida_segment.ADDSEG_NOSREG):
            raise Exception('could not add segment for ' + name)
        ida_bytes.put_bytes(s0, data + b'\0' * (s1 - s0 - len(data)))
        idc.set_segm_attr(s0, idc.SEGATTR_COLOR, 0xD0F0D0)
        idc.set_cmt(s0, 'Segment rc%s: RECREATED code (from %s), added to this database. Not part of the original file.'
                    % (name, os.path.basename(dll)), 0)
        say('segment', 'rc' + name, hex(s0), hex(s1))
    typed = 0
    if imports:
        # Give the import slots their own writable segment (rc.idata) when they start a read-only section (MSVC puts
        # the IAT at the start of .rdata), so that the rest of rc.rdata stays read-only and Hex-Rays keeps showing its
        # strings as literals. Otherwise (IAT in the middle) the whole section is made writable below.
        ps = 8 if is64 else 4
        i0 = min(s for _, _, s in imports); i1 = max(s for _, _, s in imports) + 2 * ps
        sg = ida_segment.getseg(i0)
        if sg and sg.start_ea == i0 and not (sg.perm & ida_segment.SEGPERM_WRITE) and i1 < sg.end_ea:
            seg = ida_segment.segment_t(); seg.start_ea = i0; seg.end_ea = i1; seg.bitness = 2 if is64 else 1
            seg.perm = ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE
            if ida_segment.add_segm_ex(seg, 'rc.idata', 'DATA', ida_segment.ADDSEG_NOSREG):
                idc.set_segm_attr(i0, idc.SEGATTR_COLOR, 0xD0F0D0)
                idc.set_cmt(i0, 'Segment rc.idata: import slots of the RECREATED code (from %s). Not part of the '
                            'original file.' % os.path.basename(dll), 0)
                say('segment rc.idata', hex(i0), hex(i1))
    for d, fn, slot in imports:
        if fn.startswith('#'):
            fn = ordinal_name(d, int(fn[1:]), is64) or ('ordinal_%s_%s' % (d.split('.')[0], fn[1:]))
        # the slot holds the linker's hint/name address until the loader fills it: clear it and make it writable,
        # or Hex-Rays treats it as a constant pointer (MEMORY[0x22D2](...))
        ida_bytes.put_bytes(slot, b'\0' * (8 if is64 else 4))
        sg = ida_segment.getseg(slot)
        if sg and not (sg.perm & ida_segment.SEGPERM_WRITE):
            sg.perm |= ida_segment.SEGPERM_WRITE; sg.update()
        ida_bytes.del_items(slot, 0, 8 if is64 else 4)
        (ida_bytes.create_qword if is64 else ida_bytes.create_dword)(slot, 8 if is64 else 4)
        ida_name.set_name(slot, '__imp_' + fn, SN)
        t = find_type(fn)
        if t is not None and ida_typeinf.apply_tinfo(slot, t, ida_typeinf.TINFO_DEFINITE):
            typed += 1
        else:
            say('import without a type:', d, fn)
    say('imports named', len(imports), 'typed', typed)
    for nm, ea in exports:
        ida_funcs.add_func(ea)
    ida_auto.auto_wait()
    # PDB: prototypes and local variable names of the recreated code
    pdb = os.path.splitext(dll)[0] + '.pdb'
    if os.path.exists(pdb):
        # The pdb plugin wants the MODULE's path here (it reads the DLL's debug directory to find and match the PDB).
        # Given the .pdb path it compares the PDB with the database's own input file, prints "PDB signature and/or
        # age does not match the input file" and loads nothing, while still returning success.
        lt = ida_typeinf.get_idati()
        def local_types():
            snap = {}
            for o in range(1, ida_typeinf.get_ordinal_limit(lt)):
                t = ida_typeinf.tinfo_t()
                if t.get_numbered_type(lt, o):
                    snap[o] = (ida_typeinf.get_numbered_type_name(lt, o), t,
                               t._print(None, ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_DEF) or '')
            return snap
        before = local_types()
        n = ida_netnode.netnode('$ pdb', 0, True)
        n.altset(0, base)
        n.supset(0, dll)
        ok = ida_loader.load_and_run_plugin('pdb', 3)
        ida_auto.auto_wait()
        say('pdb', pdb, 'plugin ran' if ok else 'NOT loaded')
        # The PDB brings the recreation's own declarations of standard types (UNICODE_STRING, ULONGLONG, ...). They
        # must not replace what the database already uses: restore every local type the PDB changed, and delete every
        # new local type that has the name of a type-library type, so that the name means the library's type again.
        # (Copying the library's tinfo into the local slot does not work: for a typedef it is a reference by name, and
        # the local type would then refer to itself, with no size.)
        restored = 0; dropped = []
        for o, (nm, t, txt) in before.items():
            t2 = ida_typeinf.tinfo_t()
            if t2.get_numbered_type(lt, o) and (t2._print(None, ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_DEF) or '') != txt:
                if t.set_numbered_type(lt, o, ida_typeinf.NTF_REPLACE, nm) == 0: restored += 1
                else: say('could not restore local type', o, nm)
        for o in range(1, ida_typeinf.get_ordinal_limit(lt)):
            if o in before: continue
            nm = ida_typeinf.get_numbered_type_name(lt, o)
            if nm and any(ida_typeinf.tinfo_t().get_named_type(lt.base(i), nm) for i in range(lt.nbases)):
                dropped.append((o, nm))
        for o, nm in sorted(dropped, reverse=True):
            if not ida_typeinf.del_numbered_type(lt, o): say('could not delete local type', o, nm)
        say('pdb types: %d new local types, %d of them deleted because the type library has them (%s), %d older ones restored'
            % (ida_typeinf.get_ordinal_limit(lt) - 1 - len(before), len(dropped), ', '.join(n for _, n in dropped), restored))
    for nm, ea in exports:
        f = ida_funcs.get_func(ea)
        if f is None:
            ida_funcs.add_func(ea); f = ida_funcs.get_func(ea)
        ida_name.set_name(ea, nm, SN)
        m = mp.get(nm, {})
        proto = m.get('proto') or protos.get(nm)
        if proto:
            ok = idc.SetType(ea, proto + ';')
            say('prototype', nm, 'applied' if ok else 'NOT applied: ' + proto)
        note = m.get('note', '')
        idc.set_func_cmt(ea, RECREATED + ('\n' + note if note else ''), 1)
        if m.get('stub'):
            st = int(m['stub'], 16)
            old = idc.get_func_cmt(st, 1) or ''
            line = 'PROTECTED (VMProtect bytecode). Readable recreation: %s at 0x%X.' % (nm, ea)
            if line not in old:
                idc.set_func_cmt(st, line + ('\n' + old if old else ''), 1)
        say('function', nm, hex(ea), 'size', hex(f.end_ea - f.start_ea) if f else None)
    ida_auto.auto_wait()
    say('saved', ida_loader.save_database(idc.get_idb_path(), 0))
except Exception:
    say(traceback.format_exc())
log.close()
ida_pro.qexit(0)
