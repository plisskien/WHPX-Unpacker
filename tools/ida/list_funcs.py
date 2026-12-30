# idat script: every function start in the image's executable sections (not the added rc.* segments) as
# "<RVA hex>\t<name>" for --coverage.   idat -A -S"list_funcs.py <out.txt>" db.i64
import idc, idautils, ida_segment, ida_name, ida_nalt, ida_pro, ida_auto
ida_auto.auto_wait()
base = ida_nalt.get_imagebase()
out = open(idc.ARGV[1], 'w', encoding='utf8')
n = 0
for f in idautils.Functions():
    s = ida_segment.getseg(f)
    if s is None or not (s.perm & ida_segment.SEGPERM_EXEC):
        continue
    name = ida_segment.get_segm_name(s)
    if name.startswith('rc') or s.type == ida_segment.SEG_XTRN:
        continue
    out.write('%x\t%s\n' % (f - base, ida_name.get_name(f)))
    n += 1
out.write('# %d functions\n' % n)
out.close()
ida_pro.qexit(0)
