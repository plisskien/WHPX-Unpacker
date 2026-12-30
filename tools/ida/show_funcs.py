# idat script: decompile functions by name (comma separated, or a regex with re:) and write the pseudocode.
#   idat -A -S"show_funcs.py <out.c> <names>" db.i64
import re, idc, idautils, ida_name, ida_hexrays, ida_lines, ida_pro, ida_auto
ida_auto.auto_wait(); ida_hexrays.init_hexrays_plugin()
out = open(idc.ARGV[1], 'w', encoding='utf8')
spec = idc.ARGV[2]
if spec.startswith('re:'):
    rx = re.compile(spec[3:])
    eas = [f for f in idautils.Functions() if rx.search(ida_name.get_name(f))]
else:
    eas = [ida_name.get_name_ea(idc.BADADDR, n) for n in spec.split(',')]
for ea in eas:
    out.write('// ==== %X %s\n' % (ea, ida_name.get_name(ea)))
    try:
        out.write(ida_lines.tag_remove(str(ida_hexrays.decompile(ea))) + '\n\n')
    except Exception as e:
        out.write('// decompile failed: %s\n\n' % e)
out.close(); ida_pro.qexit(0)
