# idat script: list bytecode functions (VMProtect stubs) and every call site of them.
# ARGV[1] = output json, ARGV[2] = regex of names that count as bytecode
import idc, idautils, ida_funcs, ida_pro, ida_auto, ida_name, ida_ua, ida_bytes, ida_segment, json, re
ida_auto.auto_wait()
pat = re.compile(idc.ARGV[2])
res = []
for f in idautils.Functions():
    nm = ida_name.get_name(f)
    if not pat.search(nm):
        continue
    sites = []
    for x in idautils.XrefsTo(f, 0):
        if not x.iscode:
            continue
        ins = ida_ua.insn_t()
        if ida_ua.decode_insn(ins, x.frm) == 0:
            continue
        mnem = ins.get_canon_mnem()
        cf = ida_funcs.get_func(x.frm)
        sites.append({'ea': x.frm, 'ret': x.frm + ins.size, 'mnem': mnem,
                      'caller': ida_name.get_name(cf.start_ea) if cf else None,
                      'caller_ea': cf.start_ea if cf else None})
    fn = ida_funcs.get_func(f)
    seg = ida_segment.getseg(f)
    res.append({'name': nm, 'ea': f, 'end': fn.end_ea if fn else None,
                'seg': ida_segment.get_segm_name(seg) if seg else None,
                'cmt': (idc.get_func_cmt(f, 1) or idc.get_func_cmt(f, 0) or '')[:300], 'sites': sites})
json.dump(res, open(idc.ARGV[1], 'w'), indent=1)
ida_pro.qexit(0)
